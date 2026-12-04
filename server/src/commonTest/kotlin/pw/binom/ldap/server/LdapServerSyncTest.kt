package pw.binom.ldap.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import pw.binom.ldap.domain.LdapUuid
import pw.binom.ldap.domain.control.ContentSync
import pw.binom.ldap.domain.control.SyncDone
import pw.binom.ldap.domain.control.SyncInfo
import pw.binom.ldap.domain.control.SyncRequest
import pw.binom.ldap.domain.control.SyncRequestMode
import pw.binom.ldap.domain.control.SyncState
import pw.binom.ldap.domain.control.SyncStateType
import pw.binom.ldap.io.LdapFraming
import pw.binom.ldap.protocol.ChangeOperation
import pw.binom.ldap.protocol.DerefAliases
import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.LdapMessage
import pw.binom.ldap.protocol.LdapProtocolOp
import pw.binom.ldap.protocol.Modification
import pw.binom.ldap.protocol.PartialAttribute
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * RFC 4533 as seen by a real client over a real socket: the sync controls are attached
 * where the RFC puts them, the states say what happened, and the refusals are refusals.
 */
class LdapServerSyncTest {
    private companion object {
        const val TIMEOUT_MS = 15_000L
    }

    private val base = "dc=example,dc=org"

    private fun directory(
        phrasing: SyncPhrasing = SyncPhrasing.STRICT,
    ): InMemoryDirectory =
        InMemoryDirectory(SyncEngineConfig(phrasing = phrasing))
            .put(base, "objectClass" to listOf("top", "domain"), "dc" to listOf("example"))
            .put(
                "ou=people,$base",
                "objectClass" to listOf("top", "organizationalUnit"),
                "ou" to listOf("people"),
            ).put(
                "uid=alice,ou=people,$base",
                "objectClass" to listOf("top", "person"),
                "uid" to listOf("alice"),
                "sn" to listOf("Anderson"),
            ).put(
                "uid=bob,ou=people,$base",
                "objectClass" to listOf("top", "person"),
                "uid" to listOf("bob"),
                "sn" to listOf("Brown"),
            )

    private class Wire(
        val socket: Socket,
        val selector: SelectorManager,
        val input: ByteReadChannel,
        val output: ByteWriteChannel,
    ) {
        suspend fun send(
            message: LdapMessage,
        ) = LdapFraming.write(output, message)

        suspend fun recv(): LdapMessage = withTimeout(TIMEOUT_MS) { LdapFraming.read(input) }

        fun close() {
            runCatching { socket.close() }
            runCatching { selector.close() }
        }
    }

    private suspend fun connect(
        port: Int,
    ): Wire {
        val selector = SelectorManager(Dispatchers.Default)
        val socket = aSocket(selector).tcp().connect(InetSocketAddress("127.0.0.1", port))
        return Wire(socket, selector, socket.openReadChannel(), socket.openWriteChannel(autoFlush = true))
    }

    private fun search(
        id: Int,
        sync: SyncRequest?,
        baseDn: String = base,
        scope: SearchScope = SearchScope.WHOLE_SUBTREE,
        filter: LdapFilter = LdapFilter.Present("objectClass"),
        sizeLimit: Int = 0,
    ): LdapMessage =
        LdapMessage(
            id,
            LdapProtocolOp.SearchRequest(
                baseDn = baseDn,
                scope = scope,
                derefAliases = DerefAliases.NEVER_DEREF_ALIASES,
                sizeLimit = sizeLimit,
                timeLimit = 0,
                typesOnly = false,
                filter = filter,
                attributes = emptyList(),
            ),
            sync?.let { listOf(it.toControl()) } ?: emptyList(),
        )

    /** Everything the server sends for one synchronized search request. */
    private class SyncResponse(
        val entries: List<Pair<String, SyncState>>,
        val intermediates: List<SyncInfo>,
        val done: LdapProtocolOp.SearchResultDone,
        val doneControls: List<pw.binom.ldap.protocol.Control>,
    ) {
        val syncDone: SyncDone? get() = SyncDone.fromControls(doneControls)
    }

    private suspend fun collect(
        wire: Wire,
        messageId: Int,
    ): SyncResponse {
        val entries = mutableListOf<Pair<String, SyncState>>()
        val intermediates = mutableListOf<SyncInfo>()
        while (true) {
            val msg = wire.recv()
            assertEquals(messageId, msg.messageId)
            when (val op = msg.op) {
                is LdapProtocolOp.SearchResultEntry -> {
                    val state = SyncState.fromControls(msg.controls)
                    assertNotNull(state, "every entry of a synchronized search needs a Sync State Control")
                    entries += op.objectName to state
                }
                is LdapProtocolOp.IntermediateResponse ->
                    intermediates += assertNotNull(SyncInfo.fromIntermediate(op.responseName, op.responseValue))
                is LdapProtocolOp.SearchResultDone -> return SyncResponse(entries, intermediates, op, msg.controls)
                else -> error("unexpected message in a sync response: $op")
            }
        }
    }

    @Test
    fun fullRefreshMarksEveryEntryAsAddAndReturnsACookie() = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val wire = connect(server.port)
        try {
            wire.send(search(1, SyncRequest(SyncRequestMode.REFRESH_ONLY)))
            val response = collect(wire, 1)

            assertEquals(ResultCode.SUCCESS, response.done.result.resultCode)
            assertEquals(4, response.entries.size, "root DSE is not part of the content")
            assertTrue(response.entries.all { it.second.state == SyncStateType.ADD })
            // Identity is a real uuid, and it is not derived from the DN.
            assertTrue(response.entries
                .map { it.second.entryUuid }
                .toSet()
                .size == 4)
            val done = assertNotNull(response.syncDone, "SearchResultDone must carry a Sync Done Control")
            assertNotNull(done.cookie)
            assertEquals(false, done.refreshDeletes)
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun deltaReportsOnlyWhatChangedAndInheritsTheCookie() = runBlocking(Dispatchers.Default) {
        val dir = directory()
        val server = LdapServer.start(dir)
        val wire = connect(server.port)
        try {
            wire.send(search(1, SyncRequest(SyncRequestMode.REFRESH_ONLY)))
            val first = collect(wire, 1)
            val cookie = assertNotNull(first.syncDone?.cookie)
            val aliceUuid =
                first.entries
                    .first { it.first.startsWith("uid=alice") }
                    .second.entryUuid

            dir.modify(
                "uid=bob,ou=people,$base",
                listOf(Modification(ChangeOperation.REPLACE, PartialAttribute("sn", listOf("Brown-Smith"
                    .encodeToByteArray())))),
            )

            wire.send(search(2, SyncRequest(SyncRequestMode.REFRESH_ONLY, cookie = cookie)))
            val delta = collect(wire, 2)

            assertEquals(1, delta.entries.size, "only bob changed: ${delta.entries}")
            assertEquals("uid=bob,ou=people,$base", delta.entries.single().first)
            assertEquals(SyncStateType.MODIFY, delta.entries
                .single()
                .second.state)
            // Alice is untouched and must not appear in the delta at all.
            assertTrue(delta.entries.none { it.second.entryUuid == aliceUuid })
            // No present phase in a delta.
            assertTrue(delta.intermediates.none { it is SyncInfo.SyncIdSet && !it.refreshDeletes })
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun deletionTravelsAsStateDeleteInStrictMode() = runBlocking(Dispatchers.Default) {
        val dir = directory()
        val server = LdapServer.start(dir)
        val wire = connect(server.port)
        try {
            wire.send(search(1, SyncRequest(SyncRequestMode.REFRESH_ONLY)))
            val first = collect(wire, 1)
            val cookie = assertNotNull(first.syncDone?.cookie)
            val bobUuid = first.entries
                .first { it.first.startsWith("uid=bob") }
                .second.entryUuid

            dir.delete("uid=bob,ou=people,$base")

            wire.send(search(2, SyncRequest(SyncRequestMode.REFRESH_ONLY, cookie = cookie)))
            val delta = collect(wire, 2)

            val tombstone = delta.entries.single()
            assertEquals(SyncStateType.DELETE, tombstone.second.state)
            assertEquals(bobUuid, tombstone.second.entryUuid)
            assertTrue(tombstone.first.isEmpty(), "RFC 4533 §3.5: the objectName reflects a past DN or is empty")
            assertEquals(true, delta.syncDone?.refreshDeletes)
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun bulkModeCoalescesDeletionsIntoIdSet() = runBlocking(Dispatchers.Default) {
        val dir = directory(SyncPhrasing.MODIFICATIONS_AS_ADD)
        val server = LdapServer.start(dir)
        val wire = connect(server.port)
        try {
            wire.send(search(1, SyncRequest(SyncRequestMode.REFRESH_ONLY)))
            val first = collect(wire, 1)
            val cookie = assertNotNull(first.syncDone?.cookie)
            val bobUuid = first.entries
                .first { it.first.startsWith("uid=bob") }
                .second.entryUuid

            dir.delete("uid=bob,ou=people,$base")

            wire.send(search(2, SyncRequest(SyncRequestMode.REFRESH_ONLY, cookie = cookie)))
            val delta = collect(wire, 2)

            assertTrue(delta.entries.isEmpty(), "deletes must not be sent as entries for this consumer")
            val set = delta.intermediates.filterIsInstance<SyncInfo.SyncIdSet>().single()
            assertTrue(set.refreshDeletes)
            assertEquals(listOf(bobUuid), set.uuids)
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun renameKeepsTheIdentity() = runBlocking(Dispatchers.Default) {
        val dir = directory()
        val server = LdapServer.start(dir)
        val wire = connect(server.port)
        try {
            wire.send(search(1, SyncRequest(SyncRequestMode.REFRESH_ONLY)))
            val first = collect(wire, 1)
            val cookie = assertNotNull(first.syncDone?.cookie)
            val bobEntry = first.entries.first { it.first.startsWith("uid=bob") }

            dir.modifyDn("uid=bob,ou=people,$base", "uid=robert", deleteOldRdn = true, newSuperior = null)

            wire.send(search(2, SyncRequest(SyncRequestMode.REFRESH_ONLY, cookie = cookie)))
            val delta = collect(wire, 2)

            assertEquals(1, delta.entries.size, "a rename is one change: ${delta.entries}")
            val (dn, state) = delta.entries.single()
            assertEquals("uid=robert,ou=people,$base", dn)
            assertEquals(
                bobEntry.second.entryUuid,
                state.entryUuid,
                "the uuid must survive the rename, or the consumer would delete and recreate",
            )
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun unknownCookieIsRefusedWithEsyncRefreshRequired() = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val wire = connect(server.port)
        try {
            wire.send(search(1, SyncRequest(SyncRequestMode.REFRESH_ONLY, cookie = "bogus".encodeToByteArray())))
            val response = collect(wire, 1)
            assertEquals(ResultCode.ESYNC_REFRESH_REQUIRED, response.done.result.resultCode)
            assertTrue(response.entries.isEmpty())
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun reloadHintTurnsAnUnknownCookieIntoAFullRefresh() = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val wire = connect(server.port)
        try {
            wire.send(
                search(
                    1,
                    SyncRequest(SyncRequestMode.REFRESH_ONLY, cookie = "bogus".encodeToByteArray(), reloadHint = true),
                ),
            )
            val response = collect(wire, 1)
            assertEquals(ResultCode.SUCCESS, response.done.result.resultCode)
            assertEquals(4, response.entries.size)
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun refreshAndPersistIsRefusedRatherThanFaked() = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val wire = connect(server.port)
        try {
            wire.send(search(1, SyncRequest(SyncRequestMode.REFRESH_AND_PERSIST)))
            val response = collect(wire, 1)
            assertEquals(ResultCode.UNWILLING_TO_PERFORM, response.done.result.resultCode)
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun sizeLimitOnASynchronizedSearchIsRefused() = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val wire = connect(server.port)
        try {
            wire.send(search(1, SyncRequest(SyncRequestMode.REFRESH_ONLY), sizeLimit = 2))
            val response = collect(wire, 1)
            assertEquals(ResultCode.UNWILLING_TO_PERFORM, response.done.result.resultCode)
            assertTrue(response.entries.isEmpty(), "a truncated delta would be indistinguishable from a full one")
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun directoryWithoutJournalRefusesSync() = runBlocking(Dispatchers.Default) {
        // A directory that does not keep identities cannot honestly serve synchronization.
        val plain =
            object : LdapDirectory by InMemoryDirectory().put(base, "objectClass" to listOf("top", "domain")) {
                override fun syncEngine(): SyncEngine? = null
            }
        val server = LdapServer.start(plain)
        val wire = connect(server.port)
        try {
            wire.send(search(1, SyncRequest(SyncRequestMode.REFRESH_ONLY)))
            val response = collect(wire, 1)
            assertEquals(ResultCode.UNAVAILABLE_CRITICAL_EXTENSION, response.done.result.resultCode)
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun unknownBaseStillAnswersNoSuchObject() = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val wire = connect(server.port)
        try {
            wire.send(search(1, SyncRequest(SyncRequestMode.REFRESH_ONLY), baseDn = "dc=nowhere,dc=org"))
            val response = collect(wire, 1)
            assertEquals(ResultCode.NO_SUCH_OBJECT, response.done.result.resultCode)
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun rootDseAdvertisesTheSyncControls() = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val wire = connect(server.port)
        try {
            wire.send(search(1, null, baseDn = "", scope = SearchScope.BASE_OBJECT))
            val msg = wire.recv()
            val entry = msg.op as LdapProtocolOp.SearchResultEntry
            val supported = entry.attributes
                .first { it.type == "supportedControl" }
                .values
                .map { it.decodeToString() }
            ContentSync.OIDS.forEach {
                assertTrue(it in supported, "$it must be advertised, got $supported")
            }
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun entryUuidAndEntryDnAreOperationalInSelection() = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val wire = connect(server.port)
        try {
            // `*` alone must not reveal operational attributes...
            wire.send(
                LdapMessage(
                    1,
                    LdapProtocolOp.SearchRequest(
                        "uid=alice,ou=people,$base",
                        SearchScope.BASE_OBJECT,
                        DerefAliases.NEVER_DEREF_ALIASES,
                        0,
                        0,
                        false,
                        LdapFilter.Present("objectClass"),
                        listOf("*"),
                    ),
                ),
            )
            val plain = wire.recv().op as LdapProtocolOp.SearchResultEntry
            assertTrue(plain.attributes.none { it.type.equals("entryUUID", true) })
            wire.recv() // done

            // ...and `+` must.
            wire.send(
                LdapMessage(
                    2,
                    LdapProtocolOp.SearchRequest(
                        "uid=alice,ou=people,$base",
                        SearchScope.BASE_OBJECT,
                        DerefAliases.NEVER_DEREF_ALIASES,
                        0,
                        0,
                        false,
                        LdapFilter.Present("objectClass"),
                        listOf("+"),
                    ),
                ),
            )
            val operational = wire.recv().op as LdapProtocolOp.SearchResultEntry
            assertTrue((wire.recv().op as LdapProtocolOp.SearchResultDone).result.resultCode == ResultCode.SUCCESS)
            val uuid = operational.attributes.first { it.type.equals("entryUUID", true) }
            val shown = uuid.values.single().decodeToString()
            val entryUuid = LdapUuid.parse(shown) // must be canonical text, or this throws
            // And it must be the very same identity the synchronization protocol reports.
            wire
                .send(
                    search(
                        3,
                        SyncRequest(SyncRequestMode.REFRESH_ONLY),
                        baseDn = "uid=alice,ou=people,$base",
                        scope = SearchScope.BASE_OBJECT,
                    ),
                )
            val synced = collect(wire, 3)
            assertEquals(entryUuid, synced.entries
                .single()
                .second.entryUuid)
            assertTrue(operational.attributes.any { it.type.equals("entryDN", true) })
        } finally {
            wire.close()
            server.close()
        }
    }
}
