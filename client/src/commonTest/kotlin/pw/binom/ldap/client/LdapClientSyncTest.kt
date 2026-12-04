package pw.binom.ldap.client

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import pw.binom.ldap.domain.LdapUuid
import pw.binom.ldap.domain.control.SyncDone
import pw.binom.ldap.domain.control.SyncInfo
import pw.binom.ldap.domain.control.SyncRequest
import pw.binom.ldap.domain.control.SyncRequestMode
import pw.binom.ldap.domain.control.SyncState
import pw.binom.ldap.domain.control.SyncStateType
import pw.binom.ldap.io.LdapFraming
import pw.binom.ldap.protocol.Control
import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.LdapMessage
import pw.binom.ldap.protocol.LdapProtocolOp
import pw.binom.ldap.protocol.LdapResult
import pw.binom.ldap.protocol.PartialAttribute
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope
import pw.binom.ldap.transport.LdapConnectionConfig
import kotlin.concurrent.Volatile
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Consumer side of RFC 4533: what the client makes of a server that answers a
 * synchronized search with Sync State Controls, `syncInfoValue` intermediates and a
 * Sync Done Control. A scripted server emits those exact wire shapes, so the decoder is
 * tested against the protocol rather than against our own server's habits.
 */
class LdapClientSyncTest {
    @Test
    fun refreshDecodesEntriesPhasesAndCookie() {
        val alice = LdapUuid.random()
        val cookie = "cookie-1".encodeToByteArray()

        runSyncTest(
            script = { _ ->
                listOf(
                    info(SyncInfo.RefreshPresent()),
                    entry("uid=alice,ou=people", SyncStateType.ADD, alice, "uid" to "alice"),
                    info(SyncInfo.NewCookie(cookie)),
                    done(ResultCode.SUCCESS, SyncDone(cookie, refreshDeletes = false).toControl()),
                )
            },
        ) { client ->
            val events = client.collectSync("ou=people")
            assertEquals(listOf("RefreshPhase", "Changed", "NewCookie", "End"), events.map { it::class.simpleName })

            val changed = events.require<SyncEvent.Changed>()
            assertEquals("uid=alice,ou=people", changed.objectName)
            assertEquals(alice, changed.entryUuid)
            val aliceValue = changed.attributes
                .single()
                .values
                .single()
                .decodeToString()
            assertEquals("alice", aliceValue)
            assertIs<SyncInfo.RefreshPresent>(events.require<SyncEvent.RefreshPhase>().phase)
            val newCookie = events.require<SyncEvent.NewCookie>().cookie
            assertTrue(cookie.contentEquals(newCookie), "newCookie must carry the offered state")

            val end = events.require<SyncEvent.End>()
            assertEquals(ResultCode.SUCCESS, end.code)
            assertTrue(cookie.contentEquals(end.cookie))
            assertTrue(!end.refreshDeletes)
        }
    }

    @Test
    fun deletionArrivesAsDeletionNotAsAnEntry() {
        val doomed = LdapUuid.random()
        val cookie = "c2".encodeToByteArray()

        runSyncTest(
            script = { _ ->
                listOf(
                    // RFC 4533 §2.3: a deletion is an entry with no name and no
                    // attributes, carrying nothing but the Sync State Control.
                    entry("", SyncStateType.DELETE, doomed),
                    done(ResultCode.SUCCESS, SyncDone(cookie, refreshDeletes = true).toControl()),
                )
            },
        ) { client ->
            val events = client.collectSync("ou=people", cookie = cookie)
            assertEquals(doomed, events.require<SyncEvent.Deleted>().entryUuid)
            assertTrue(events.none { it is SyncEvent.Changed })
            assertTrue(events.require<SyncEvent.End>().refreshDeletes)
        }
    }

    @Test
    fun syncIdSetIsDecodedWithItsExhaustiveFlag() {
        val ids = listOf(LdapUuid.random(), LdapUuid.random())

        runSyncTest(
            script = { _ ->
                listOf(
                    info(SyncInfo.SyncIdSet(refreshDeletes = true, uuids = ids)),
                    done(ResultCode.SUCCESS),
                )
            },
        ) { client ->
            val idSet = client.collectSync("ou=people").require<SyncEvent.IdSet>()
            assertEquals(ids, idSet.entryUuids)
            assertTrue(idSet.refreshDeletes)
        }
    }

    @Test
    fun expiredCookieIsReportedNotSwallowed() {
        runSyncTest(
            script = { _ ->
                listOf(done(ResultCode.ESYNC_REFRESH_REQUIRED, diagnostic = "reload me"))
            },
        ) { client ->
            val events = client.collectSync("ou=people", cookie = "stale".encodeToByteArray())
            val end = events.require<SyncEvent.End>()
            assertEquals(ResultCode.ESYNC_REFRESH_REQUIRED, end.code)
            assertEquals("reload me", end.diagnostic)
            assertEquals(null, end.cookie)
            assertEquals(1, events.size, "a refused round must yield only its terminal event")
        }
    }

    @Test
    fun requestControlCarriesModeCookieAndReloadHint() {
        val cookie = "resume".encodeToByteArray()

        runSyncTest(
            script = { request ->
                sent = SyncRequest.fromControls(request.controls)
                listOf(done(ResultCode.SUCCESS, SyncDone(cookie).toControl()))
            },
        ) { client ->
            client.collectSync("ou=people", cookie = cookie, reloadHint = true)
            val sent = assertNotNull(sent, "the client must send a sync request control")
            assertEquals(SyncRequestMode.REFRESH_ONLY, sent.mode)
            assertTrue(cookie.contentEquals(sent.cookie))
            assertTrue(sent.reloadHint, "reloadHint must reach the server")
            assertTrue(sentCritical, "a server that cannot sync must refuse rather than fake a search")
        }
    }

    @Test
    fun entryWithoutSyncStateIsNotAChangeEvent() {
        runSyncTest(
            script = { _ ->
                listOf(entry("uid=x", state = null, uuid = null), done(ResultCode.SUCCESS))
            },
        ) { client ->
            val events = client.collectSync("ou=people")
            assertTrue(
                events.none {
                    it is SyncEvent.Changed
                },
                "an unsynchronized entry must not masquerade as a change",
            )
            assertEquals(ResultCode.SUCCESS, events.require<SyncEvent.End>().code)
        }
    }

    @Test
    fun ordinarySearchIsUnaffectedBySyncSupport() {
        runSyncTest(
            script = { _ ->
                listOf(entry("uid=x", state = null, uuid = null, "uid" to "x"), done(ResultCode.SUCCESS))
            },
        ) { client ->
            val events = withTimeout(TIMEOUT_MS) {
                val flow = client.search(
                    baseDn = "ou=people",
                    scope = SearchScope.WHOLE_SUBTREE,
                    filter = LdapFilter.Present("uid"),
                )
                flow.toList()
            }
            assertEquals(2, events.size)
            assertIs<LdapResponse.Entry>(events[0])
            assertIs<LdapResponse.Done>(events[1])
        }
    }

    // ---- harness -------------------------------------------------------------

    @Volatile
    private var sent: SyncRequest? = null

    @Volatile
    private var sentCritical: Boolean = false

    private fun runSyncTest(
        script: (LdapMessage) -> List<LdapMessage>,
        block: suspend (LdapClient) -> Unit,
    ) = runBlocking {
        val selector = SelectorManager(Dispatchers.Default)
        val serverSocket = aSocket(selector).tcp().bind("127.0.0.1", 0)
        val port = (serverSocket.localAddress as InetSocketAddress).port
        val accepted = Channel<Unit>(1)

        val server: Job =
            launch(selector.coroutineContext) {
                try {
                    val socket = serverSocket.accept()
                    val input = socket.openReadChannel()
                    val output = socket.openWriteChannel(autoFlush = true)
                    accepted.trySend(Unit)
                    try {
                        while (true) {
                            val request = LdapFraming.read(input)
                            if (request.op is LdapProtocolOp.UnbindRequest) break
                            sentCritical = request.controls.any { it.type == SyncRequest.OID && it.critical }
                            for (reply in script(request)) {
                                // Scripted replies carry a placeholder id; the client
                                // only routes messages matching its own request.
                                LdapFraming.write(output, LdapMessage(request.messageId, reply.op, reply.controls))
                            }
                        }
                    } catch (_: CancellationException) {
                    } catch (_: Throwable) {
                        // The client hung up; the assertions had already run.
                    }
                    runCatching { socket.close() }
                } finally {
                    accepted.trySend(Unit)
                }
            }

        var client: LdapClient? = null
        try {
            client =
                LdapClient.connect(
                    LdapConnectionConfig().apply {
                        host = "127.0.0.1"
                        this.port = port
                        coroutineContext = Dispatchers.Default
                    },
                )
            block(client)
        } finally {
            runCatching { client?.close() }
            server.cancelAndJoin()
            runCatching { serverSocket.close() }
            runCatching { selector.close() }
        }
        Unit
    }

    /** Builds one scripted reply; the server loop stamps it with the real request id. */
    private fun reply(
        op: LdapProtocolOp,
        controls: List<Control> = emptyList(),
    ): LdapMessage = LdapMessage(PLACEHOLDER_ID, op, controls)

    private fun info(
        value: SyncInfo,
    ): LdapMessage = reply(LdapProtocolOp.IntermediateResponse(SyncInfo.OID, value.encode()))

    private fun entry(
        objectName: String,
        state: SyncStateType?,
        uuid: LdapUuid?,
        vararg attributes: Pair<String, String>,
    ): LdapMessage {
        val controls = if (state != null && uuid != null) listOf(SyncState(state, uuid).toControl()) else emptyList()
        return reply(
            LdapProtocolOp.SearchResultEntry(
                objectName,
                attributes.map { PartialAttribute(it.first, listOf(it.second.encodeToByteArray())) },
            ),
            controls,
        )
    }

    private fun done(
        code: ResultCode,
        vararg controls: Control,
        diagnostic: String = "",
    ): LdapMessage = reply(LdapProtocolOp.SearchResultDone(LdapResult(code, "", diagnostic)), controls.toList())

    private suspend fun LdapClient.collectSync(
        baseDn: String,
        cookie: ByteArray? = null,
        reloadHint: Boolean = false,
    ): List<SyncEvent> = withTimeout(TIMEOUT_MS) { syncSearch(baseDn, cookie, reloadHint = reloadHint).toList() }

    private inline fun <reified T : SyncEvent> List<SyncEvent>.require(): T =
        filterIsInstance<T>().firstOrNull()
            ?: throw AssertionError("expected ${T::class.simpleName} among: ${map { it::class.simpleName }}")

    private companion object {
        const val TIMEOUT_MS = 5_000L

        /** Scripted replies are stamped with the served request's id before sending. */
        const val PLACEHOLDER_ID = 1
    }
}
