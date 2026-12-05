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
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import pw.binom.ldap.domain.control.PagedResults
import pw.binom.ldap.io.LdapFraming
import pw.binom.ldap.protocol.Authentication
import pw.binom.ldap.protocol.ChangeOperation
import pw.binom.ldap.protocol.DerefAliases
import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.LdapMessage
import pw.binom.ldap.protocol.LdapProtocolOp
import pw.binom.ldap.protocol.Modification
import pw.binom.ldap.protocol.PartialAttribute
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope
import pw.binom.ldap.tls.LdapTlsTunnel
import pw.binom.tls.socket.SSLContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * End-to-end tests of the embedded server, driven through `kldap-core` framing over real
 * sockets — no client module involved, so they run on every target the server supports.
 */
class LdapServerTest {

    private fun directory(): InMemoryDirectory = InMemoryDirectory()
        .put("dc=example,dc=org", "objectClass" to listOf("top", "domain"), "dc" to listOf("example"))
        .put(
            "ou=people,dc=example,dc=org",
            "objectClass" to listOf("top", "organizationalUnit"),
            "ou" to listOf("people"),
        ).put(
            "uid=alice,ou=people,dc=example,dc=org",
            "objectClass" to listOf("top", "person"),
            "uid" to listOf("alice"),
            "sn" to listOf("Anderson"),
            "userPassword" to listOf("secret"),
        )

    /** One client socket to the server, speaking framed LDAP messages. */
    private class Wire(
        val socket: Socket,
        val selector: SelectorManager,
        val rawIn: ByteReadChannel,
        val rawOut: ByteWriteChannel,
    ) {
        suspend fun send(message: LdapMessage) {
            LdapFraming.write(rawOut, message)
        }

        suspend fun recv(): LdapMessage = withTimeout(TIMEOUT_MS) { LdapFraming.read(rawIn) }

        fun close() {
            runCatching { socket.close() }
            runCatching { selector.close() }
        }
    }

    private suspend fun connect(port: Int): Wire {
        val selector = SelectorManager(Dispatchers.Default)
        val socket = aSocket(selector).tcp().connect(InetSocketAddress("127.0.0.1", port))
        return Wire(socket, selector, socket.openReadChannel(), socket.openWriteChannel(autoFlush = true))
    }

    private fun searchRequest(
        id: Int,
        baseDn: String,
        scope: SearchScope,
        filter: LdapFilter,
        controls: List<pw.binom.ldap.protocol.Control> = emptyList(),
    ): LdapMessage = LdapMessage(
        id,
        LdapProtocolOp.SearchRequest(
            baseDn = baseDn,
            scope = scope,
            derefAliases = DerefAliases.NEVER_DEREF_ALIASES,
            sizeLimit = 0,
            timeLimit = 0,
            typesOnly = false,
            filter = filter,
            attributes = emptyList(),
        ),
        controls,
    )

    // ---- tests ----

    @Test
    fun bindAndSearchRoundTrip() = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val wire = connect(server.port)
        try {
            wire.send(
                LdapMessage(
                    1,
                    LdapProtocolOp.BindRequest(
                        3,
                        "uid=alice,ou=people,dc=example,dc=org",
                        Authentication.Simple("secret"),
                    ),
                ),
            )
            val bound = wire.recv()
            assertEquals(1, bound.messageId)
            assertEquals(ResultCode.SUCCESS, bound.op.resultCode())

            wire.send(searchRequest(2, "dc=example,dc=org", SearchScope.WHOLE_SUBTREE, LdapFilter.eq("uid", "alice")))
            val entry = wire.recv().op
            assertTrue(entry is LdapProtocolOp.SearchResultEntry, "expected entry, got $entry")
            entry as LdapProtocolOp.SearchResultEntry
            assertEquals("uid=alice,ou=people,dc=example,dc=org", entry.objectName)
            assertEquals(
                "Anderson",
                entry.attributes
                    .first { it.type == "sn" }
                    .values
                    .single()
                    .decodeToString(),
            )
            val done = wire.recv().op
            assertTrue(done is LdapProtocolOp.SearchResultDone)
            assertEquals(ResultCode.SUCCESS, (done as LdapProtocolOp.SearchResultDone).result.resultCode)
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun wrongPasswordRejected() = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val wire = connect(server.port)
        try {
            wire.send(
                LdapMessage(
                    1,
                    LdapProtocolOp.BindRequest(
                        3,
                        "uid=alice,ou=people,dc=example,dc=org",
                        Authentication.Simple("nope"),
                    ),
                ),
            )
            val resp = wire.recv()
            assertEquals(1, resp.messageId)
            assertEquals(ResultCode.INVALID_CREDENTIALS, resp.op.resultCode())
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun addModifyDeleteRoundTrip() = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val wire = connect(server.port)
        val dn = "uid=carol,ou=people,dc=example,dc=org"
        try {
            wire.send(
                LdapMessage(
                    1,
                    LdapProtocolOp.AddRequest(
                        dn,
                        listOf(
                            PartialAttribute("objectClass", listOf("top", "person").map { it.encodeToByteArray() }),
                            PartialAttribute("uid", listOf("carol".encodeToByteArray())),
                        ),
                    ),
                ),
            )
            assertEquals(ResultCode.SUCCESS, wire.recv().op.resultCode())

            wire.send(
                LdapMessage(
                    2,
                    LdapProtocolOp.ModifyRequest(
                        dn,
                        listOf(Modification(ChangeOperation.REPLACE, PartialAttribute("sn", listOf("Jung"
                            .encodeToByteArray())))),
                    ),
                ),
            )
            assertEquals(ResultCode.SUCCESS, wire.recv().op.resultCode())

            wire.send(searchRequest(3, dn, SearchScope.BASE_OBJECT, LdapFilter.present("objectClass")))
            val entry = wire.recv().op as LdapProtocolOp.SearchResultEntry
            assertEquals("Jung", entry.attributes
                .first { it.type == "sn" }
                .values
                .single()
                .decodeToString())
            wire.recv() // searchResultDone

            wire.send(LdapMessage(4, LdapProtocolOp.DelRequest(dn)))
            assertEquals(ResultCode.SUCCESS, wire.recv().op.resultCode())
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun pagedResultsWalkPages() = runBlocking(Dispatchers.Default) {
        val dir = directory()
        repeat(5) { i ->
            dir.put(
                "uid=u$i,ou=people,dc=example,dc=org",
                "objectClass" to listOf("top", "person"),
                "uid" to listOf("u$i"),
            )
        }
        // present("uid") matches alice + 5 new = 6 entries under ou=people
        val server = LdapServer.start(dir)
        val wire = connect(server.port)
        try {
            val firstPage = exchangePage(wire, requestId = 1, cookie = ByteArray(0))
            assertEquals(2, firstPage.entries, "pageSize=2 must yield exactly 2 entries")
            assertNotNull(firstPage.cookie, "a non-empty cookie must come back while entries remain")

            val secondPage = exchangePage(wire, requestId = 2, cookie = firstPage.cookie!!)
            assertEquals(2, secondPage.entries)
            assertNotNull(secondPage.cookie, "6 total, 4 sent: paging must continue")

            val thirdPage = exchangePage(wire, requestId = 3, cookie = secondPage.cookie!!)
            assertEquals(2, thirdPage.entries)
            assertEquals(null, thirdPage.cookie, "last page must carry an empty cookie")
        } finally {
            wire.close()
            server.close()
        }
    }

    private class Page(val entries: Int, val cookie: ByteArray?)

    private suspend fun exchangePage(wire: Wire, requestId: Int, cookie: ByteArray): Page {
        wire.send(
            searchRequest(
                requestId,
                "ou=people,dc=example,dc=org",
                SearchScope.WHOLE_SUBTREE,
                LdapFilter.present("uid"),
                controls = listOf(PagedResults.request(pageSize = 2, cookie = cookie)),
            ),
        )
        var entries = 0
        while (true) {
            val msg = wire.recv()
            when (val op = msg.op) {
                is LdapProtocolOp.SearchResultEntry -> entries++
                is LdapProtocolOp.SearchResultDone -> {
                    assertEquals(ResultCode.SUCCESS, op.result.resultCode)
                    return Page(entries, PagedResults.cookieFromResponse(msg.controls))
                }
                else -> error("unexpected op while paging: $op")
            }
        }
    }

    @Test
    fun compareRoundTrip() = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val wire = connect(server.port)
        try {
            wire.send(
                LdapMessage(
                    1,
                    LdapProtocolOp.CompareRequest(
                        "uid=alice,ou=people,dc=example,dc=org",
                        "sn",
                        "Anderson".encodeToByteArray(),
                    ),
                ),
            )
            assertEquals(ResultCode.COMPARE_TRUE, wire.recv().op.resultCode())
            wire.send(
                LdapMessage(
                    2,
                    LdapProtocolOp.CompareRequest(
                        "uid=alice,ou=people,dc=example,dc=org",
                        "sn",
                        "Nope".encodeToByteArray(),
                    ),
                ),
            )
            assertEquals(ResultCode.COMPARE_FALSE, wire.recv().op.resultCode())
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun startTlsUpgradeNegotiates() = runBlocking(Dispatchers.Default) {
        val tls = LdapServerTls(listOf(TestCertificates.certificateDer), TestCertificates.privateKeyDer)
        val server = LdapServer.start(directory(), LdapServerConfig(tls = tls))
        val wire = connect(server.port)
        try {
            // RFC 4511: the ExtendedResponse (success) travels in plaintext, the
            // handshake begins after it.
            wire.send(LdapMessage(1, LdapProtocolOp.ExtendedRequest(START_TLS_OID)))
            val resp = wire.recv()
            assertEquals(ResultCode.SUCCESS, resp.op.resultCode())

            val tunnel = LdapTlsTunnel.client(
                rawInput = wire.rawIn,
                rawOutput = wire.rawOut,
                context = Dispatchers.Default,
                sslContext = SSLContext.client(trustAll = true),
                serverName = "test",
            )
            try {
                LdapFraming.write(
                    tunnel.output,
                    LdapMessage(2, LdapProtocolOp
                        .BindRequest(3, "uid=alice,ou=people,dc=example,dc=org", Authentication.Simple("secret"))),
                )
                val bound = withTimeout(TIMEOUT_MS) { LdapFraming.read(tunnel.input) }
                assertEquals(2, bound.messageId)
                assertEquals(ResultCode.SUCCESS, bound.op.resultCode())
            } finally {
                tunnel.close()
            }
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun ldapsModeSpeaksTlsFromFirstByte() = runBlocking(Dispatchers.Default) {
        val tls = LdapServerTls(listOf(TestCertificates.certificateDer), TestCertificates.privateKeyDer)
        val server = LdapServer.start(directory(), LdapServerConfig(tls = tls, ldaps = true))
        val wire = connect(server.port)
        try {
            val tunnel = LdapTlsTunnel.client(
                rawInput = wire.rawIn,
                rawOutput = wire.rawOut,
                context = Dispatchers.Default,
                sslContext = SSLContext.client(trustAll = true),
                serverName = "test",
            )
            try {
                LdapFraming
                    .write(tunnel.output, LdapMessage(1, LdapProtocolOp.BindRequest(3, "", Authentication.Simple(""))))
                val bound = withTimeout(TIMEOUT_MS) { LdapFraming.read(tunnel.input) }
                assertEquals(ResultCode.SUCCESS, bound.op.resultCode())
            } finally {
                tunnel.close()
            }
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun modifyDnRoundTrip() = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val wire = connect(server.port)
        val old = "uid=alice,ou=people,dc=example,dc=org"
        val new = "uid=alice2,ou=people,dc=example,dc=org"
        try {
            wire.send(LdapMessage(1, LdapProtocolOp.ModifyDNRequest(old, "uid=alice2", deleteOldRdn = true)))
            assertEquals(ResultCode.SUCCESS, wire.recv().op.resultCode())

            wire.send(searchRequest(2, new, SearchScope.BASE_OBJECT, LdapFilter.present("objectClass")))
            val entry = wire.recv().op as LdapProtocolOp.SearchResultEntry
            assertEquals(new, entry.objectName)
        } finally {
            wire.close()
            server.close()
        }
    }

    @Test
    fun serverCloseReleasesPort() = runBlocking(Dispatchers.Default) {
        val first = LdapServer.start(directory())
        val port = first.port
        first.close()
        // Rebinding the same port must succeed promptly after close().
        val second = LdapServer.start(directory(), LdapServerConfig(host = "127.0.0.1", port = port))
        try {
            val wire = connect(second.port)
            wire.send(LdapMessage(1, LdapProtocolOp.BindRequest(3, "", Authentication.Simple(""))))
            assertEquals(ResultCode.SUCCESS, wire.recv().op.resultCode())
            wire.close()
        } finally {
            second.close()
        }
    }

    /**
     * The rebind that actually needs SO_REUSEADDR: a server which served a connection and then
     * closed it actively leaves that connection in TIME_WAIT **with the listener's local port**,
     * and a restart on the same port then loses to it. Closing a server that accepted nobody (the
     * case above) creates no TIME_WAIT at all, so it stays green without the option and proves
     * nothing about it.
     */
    @Test
    fun serverCloseReleasesPortAfterServingAConnection() = runBlocking(Dispatchers.Default) {
        val first = LdapServer.start(directory())
        val port = first.port
        val wire = connect(port)
        wire.send(LdapMessage(1, LdapProtocolOp.BindRequest(3, "", Authentication.Simple(""))))
        assertEquals(ResultCode.SUCCESS, wire.recv().op.resultCode())
        // close() while the session socket is still open: the server performs the active close,
        // which is what puts TIME_WAIT on `port`.
        first.close()
        runCatching { wire.close() }

        val second = startOnPortRetrying(port)
        try {
            val reborn = connect(second.port)
            reborn.send(LdapMessage(1, LdapProtocolOp.BindRequest(3, "", Authentication.Simple(""))))
            assertEquals(ResultCode.SUCCESS, reborn.recv().op.resultCode())
            reborn.close()
        } finally {
            second.close()
        }
    }

    /** Restart on [port], giving the kernel a bounded grace period to finish releasing it. */
    private suspend fun startOnPortRetrying(port: Int): LdapServer {
        var last: Throwable? = null
        repeat(50) {
            try {
                return LdapServer.start(directory(), LdapServerConfig(host = "127.0.0.1", port = port))
            } catch (t: Throwable) {
                last = t
                delay(20)
            }
        }
        throw last ?: IllegalStateException("cannot rebind port $port")
    }

    // ---- helpers ----

    private fun LdapProtocolOp.resultCode(): ResultCode = when (this) {
        is LdapProtocolOp.BindResponse -> result.resultCode
        is LdapProtocolOp.SearchResultDone -> result.resultCode
        is LdapProtocolOp.AddResponse -> result.resultCode
        is LdapProtocolOp.ModifyResponse -> result.resultCode
        is LdapProtocolOp.DelResponse -> result.resultCode
        is LdapProtocolOp.ModifyDNResponse -> result.resultCode
        is LdapProtocolOp.CompareResponse -> result.resultCode
        is LdapProtocolOp.ExtendedResponse -> result.resultCode
        else -> error("operation has no result code: $this")
    }

    private companion object {
        const val TIMEOUT_MS = 15_000L
    }
}
