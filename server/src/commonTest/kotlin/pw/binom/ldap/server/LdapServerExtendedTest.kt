package pw.binom.ldap.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import pw.binom.ldap.asn1.BerTag
import pw.binom.ldap.asn1.BerWriter
import pw.binom.ldap.domain.control.PagedResults
import pw.binom.ldap.domain.control.ServerSideSort
import pw.binom.ldap.io.LdapFraming
import pw.binom.ldap.protocol.Authentication
import pw.binom.ldap.protocol.DerefAliases
import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.LdapMessage
import pw.binom.ldap.protocol.LdapProtocolOp
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/**
 * Wire-level behaviour of the server's extended operations: the Root DSE, Who Am I,
 * Password Modify and server-side sorting (alone and combined with paging).
 */
class LdapServerExtendedTest {

    private fun directory(): LdapDirectory = InMemoryDirectory().apply {
        put("dc=example,dc=org", "objectClass" to listOf("top", "domain"), "dc" to listOf("example"))
        put(
            "uid=bob,dc=example,dc=org",
            "objectClass" to listOf("top", "person"),
            "uid" to listOf("bob"),
            "sn" to listOf("Smith"),
            "userPassword" to listOf("pw"),
        )
        put(
            "uid=alice,dc=example,dc=org",
            "objectClass" to listOf("top", "person"),
            "uid" to listOf("alice"),
            "sn" to listOf("Smith"),
        )
        put(
            "uid=carol,dc=example,dc=org",
            "objectClass" to listOf("top", "person"),
            "uid" to listOf("carol"),
            "sn" to listOf("Smith"),
        )
    }

    private class Net(
        val socket: Socket,
        val selector: SelectorManager,
    ) {
        private val input = socket.openReadChannel()
        private val output = socket.openWriteChannel(autoFlush = true)

        suspend fun send(message: LdapMessage) = LdapFraming.write(output, message)

        suspend fun recv(): LdapMessage = withTimeout(15_000L) { LdapFraming.read(input) }

        fun close() {
            runCatching { socket.close() }
            runCatching { selector.close() }
        }
    }

    private suspend fun connect(port: Int): Net {
        val selector = SelectorManager(Dispatchers.Default)
        val socket = aSocket(selector).tcp().connect(InetSocketAddress("127.0.0.1", port))
        return Net(socket, selector)
    }

    private fun search(
        id: Int,
        baseDn: String,
        scope: SearchScope,
        filter: LdapFilter,
        attributes: List<String> = emptyList(),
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
            attributes = attributes,
        ),
        controls,
    )

    private suspend fun Net.bind(dn: String, password: String) {
        send(LdapMessage(1, LdapProtocolOp.BindRequest(3, dn, Authentication.Simple(password))))
        val reply = recv().op as LdapProtocolOp.BindResponse
        assertEquals(ResultCode.SUCCESS, reply.result.resultCode)
    }

    @Test
    fun rootDseDescribesTheServer(): Unit = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val net = connect(server.port)
        try {
            net.send(search(1, "", SearchScope.BASE_OBJECT, LdapFilter.present("objectClass")))
            val op = net.recv().op
            assertTrue(op is LdapProtocolOp.SearchResultEntry, "expected the Root DSE entry, got $op")
            op as LdapProtocolOp.SearchResultEntry
            assertEquals("", op.objectName)

            val attrs = op.attributes.associate { a ->
                a.type.lowercase() to a.values.map { it.decodeToString() }
            }
            val versions = attrs["supportedldapversion"].orEmpty()
            assertTrue(versions.contains("3"), "supportedLDAPVersion must be advertised, got $attrs")
            val extensions = attrs["supportedextension"].orEmpty()
            assertTrue(
                extensions.contains(ExtendedOperations.START_TLS_OID),
                "StartTLS must be advertised: $extensions",
            )
            assertTrue(
                extensions.contains(ExtendedOperations.WHO_AM_I_OID),
                "Who Am I must be advertised: $extensions",
            )
            assertTrue(
                extensions.contains(ExtendedOperations.PASSWORD_MODIFY_OID),
                "Password Modify must be advertised: $extensions",
            )
            val controls = attrs["supportedcontrol"].orEmpty()
            assertTrue(controls.contains(PagedResults.OID), "paging must be advertised: $controls")
            assertTrue(controls.contains(ServerSideSort.OID), "sorting must be advertised: $controls")
            val contexts = attrs["namingcontexts"].orEmpty()
            assertTrue(contexts.contains("dc=example,dc=org"), "namingContexts: $contexts")
        } finally {
            net.close()
            server.close()
        }
    }

    @Test
    fun whoAmIReportsTheBoundIdentity(): Unit = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val net = connect(server.port)
        try {
            net.bind("uid=bob,dc=example,dc=org", "pw")
            net.send(LdapMessage(2, LdapProtocolOp.ExtendedRequest(ExtendedOperations.WHO_AM_I_OID)))
            val op = net.recv().op as LdapProtocolOp.ExtendedResponse
            assertEquals(ResultCode.SUCCESS, op.result.resultCode)
            assertEquals("authzid:dn:uid=bob,dc=example,dc=org", op.responseValue?.decodeToString())
        } finally {
            net.close()
            server.close()
        }
    }

    @Test
    fun whoAmIOnAnAnonymousConnectionHasAnEmptyId(): Unit = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val net = connect(server.port)
        try {
            net.bind("", "")
            net.send(LdapMessage(2, LdapProtocolOp.ExtendedRequest(ExtendedOperations.WHO_AM_I_OID)))
            val op = net.recv().op as LdapProtocolOp.ExtendedResponse
            assertEquals(ResultCode.SUCCESS, op.result.resultCode)
            assertEquals("authzid:", op.responseValue?.decodeToString())
        } finally {
            net.close()
            server.close()
        }
    }

    @Test
    fun passwordModifyChangesTheSecret(): Unit = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val net = connect(server.port)
        try {
            net.bind("uid=bob,dc=example,dc=org", "pw")
            val request = BerWriter.encode {
                writeSequence {
                    tagged(0, "uid=bob,dc=example,dc=org")
                    tagged(1, "pw")
                    tagged(2, "new-secret")
                }
            }
            net.send(
                LdapMessage(2, LdapProtocolOp.ExtendedRequest(ExtendedOperations.PASSWORD_MODIFY_OID, request)),
            )
            val op = net.recv().op as LdapProtocolOp.ExtendedResponse
            assertEquals(ResultCode.SUCCESS, op.result.resultCode)
        } finally {
            net.close()
        }

        // On a fresh connection the new password binds, the old one does not.
        val accepted = connect(server.port)
        try {
            accepted
                .send(LdapMessage(1, LdapProtocolOp
                    .BindRequest(3, "uid=bob,dc=example,dc=org", Authentication.Simple("new-secret"))))
            assertEquals(
                ResultCode.SUCCESS,
                (accepted.recv().op as LdapProtocolOp.BindResponse).result.resultCode,
            )
        } finally {
            accepted.close()
        }
        val rejected = connect(server.port)
        try {
            rejected
                .send(LdapMessage(1, LdapProtocolOp
                    .BindRequest(3, "uid=bob,dc=example,dc=org", Authentication.Simple("pw"))))
            assertEquals(
                ResultCode.INVALID_CREDENTIALS,
                (rejected.recv().op as LdapProtocolOp.BindResponse).result.resultCode,
            )
        } finally {
            rejected.close()
            server.close()
        }
    }

    @Test
    fun passwordModifyRejectsAWrongOldSecret(): Unit = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val net = connect(server.port)
        try {
            net.bind("uid=bob,dc=example,dc=org", "pw")
            val request = BerWriter.encode {
                writeSequence {
                    tagged(0, "uid=bob,dc=example,dc=org")
                    tagged(1, "not-the-password")
                    tagged(2, "whatever")
                }
            }
            net.send(
                LdapMessage(2, LdapProtocolOp.ExtendedRequest(ExtendedOperations.PASSWORD_MODIFY_OID, request)),
            )
            val op = net.recv().op as LdapProtocolOp.ExtendedResponse
            assertEquals(ResultCode.INVALID_CREDENTIALS, op.result.resultCode)
        } finally {
            net.close()
            server.close()
        }
    }

    @Test
    fun serverSideSortOrdersEntries(): Unit = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val net = connect(server.port)
        try {
            net.send(
                search(
                    1,
                    "dc=example,dc=org",
                    SearchScope.WHOLE_SUBTREE,
                    LdapFilter.eq("sn", "Smith"),
                    attributes = listOf("uid"),
                    controls = listOf(ServerSideSort.sort("uid", critical = true)),
                ),
            )
            val order = readOrder(net)
            assertEquals(listOf("alice", "bob", "carol"), order)
        } finally {
            net.close()
            server.close()
        }
    }

    @Test
    fun reverseSortOrdersTheOtherWay(): Unit = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val net = connect(server.port)
        try {
            net.send(
                search(
                    1,
                    "dc=example,dc=org",
                    SearchScope.WHOLE_SUBTREE,
                    LdapFilter.eq("sn", "Smith"),
                    attributes = listOf("uid"),
                    controls = listOf(ServerSideSort.sort("uid", reverse = true, critical = true)),
                ),
            )
            assertEquals(listOf("carol", "bob", "alice"), readOrder(net))
        } finally {
            net.close()
            server.close()
        }
    }

    @Test
    fun sortAppliesBeforePagingSoCookiesStayOrdered(): Unit = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val net = connect(server.port)
        try {
            val (first, cookie) = page(net, ByteArray(0))
            assertEquals(listOf("alice", "bob"), first)
            assertNotNull(cookie, "three entries, page size two: a cookie must come back")
            val (second, lastCookie) = page(net, cookie)
            assertEquals(listOf("carol"), second, "the remaining entry must keep the sort order")
            assertEquals(null, lastCookie, "the last page must carry an empty cookie")
        } finally {
            net.close()
            server.close()
        }
    }

    /** One paged+sorted search round-trip: the uids on this page and the continuation cookie. */
    private suspend fun page(
        net: Net,
        cookie: ByteArray,
    ): Pair<List<String>, ByteArray?> {
        net.send(
            search(
                1,
                "dc=example,dc=org",
                SearchScope.WHOLE_SUBTREE,
                LdapFilter.eq("sn", "Smith"),
                attributes = listOf("uid"),
                controls = listOf(
                    PagedResults.request(pageSize = 2, cookie = cookie),
                    ServerSideSort.sort("uid", critical = true),
                ),
            ),
        )
        val names = ArrayList<String>()
        while (true) {
            val msg = net.recv()
            when (val op = msg.op) {
                is LdapProtocolOp.SearchResultEntry ->
                    names += op.attributes
                        .first { it.type == "uid" }
                        .values
                        .first()
                        .decodeToString()
                is LdapProtocolOp.SearchResultDone -> {
                    assertEquals(ResultCode.SUCCESS, op.result.resultCode)
                    return names to PagedResults.cookieFromResponse(msg.controls)
                }
                else -> Unit
            }
        }
    }

    @Test
    fun unsupportedExtendedRequestIsRefused(): Unit = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory())
        val net = connect(server.port)
        try {
            net.send(LdapMessage(1, LdapProtocolOp.ExtendedRequest("1.2.3.999")))
            val op = net.recv().op as LdapProtocolOp.ExtendedResponse
            assertEquals(ResultCode.OTHER, op.result.resultCode)
        } finally {
            net.close()
            server.close()
        }
    }

    private suspend fun readOrder(net: Net): List<String> {
        val names = ArrayList<String>()
        while (true) {
            when (val op = net.recv().op) {
                is LdapProtocolOp.SearchResultEntry ->
                    names += op.attributes
                        .first { it.type == "uid" }
                        .values
                        .first()
                        .decodeToString()
                is LdapProtocolOp.SearchResultDone -> {
                    assertEquals(ResultCode.SUCCESS, op.result.resultCode)
                    return names
                }
                else -> Unit
            }
        }
    }

    /** Writes a `[n] OCTET STRING` — the IMPLICIT-tagged CHOICE field of an extended value. */
    private fun BerWriter.tagged(
        index: Int,
        value: String,
    ) {
        writeTagged(BerTag.contextSpecific(index, constructed = false)) {
            writeRawBytes(value.encodeToByteArray())
        }
    }
}

private fun assertTrue(
    condition: Boolean,
    message: String,
) {
    if (!condition) throw AssertionError(message)
}
