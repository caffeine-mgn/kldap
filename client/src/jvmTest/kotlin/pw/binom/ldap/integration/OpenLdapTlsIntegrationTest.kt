package pw.binom.ldap.integration

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import pw.binom.ldap.client.LdapClient
import pw.binom.ldap.client.firstString
import pw.binom.ldap.protocol.Authentication
import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.PartialAttribute
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope
import pw.binom.ldap.tls.LdapTlsException
import pw.binom.ldap.transport.LdapConnectionConfig
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * This client's TLS tunnel against a **third-party** server: real slapd 2.6, not our own
 * embedded one.
 *
 * ## Why this suite exists
 *
 * The wire-level and E2E TLS suites (`TlsTransportTest`, `TlsE2eTest`) both talk to *our*
 * server. Two implementations that agree with each other can still disagree with the world:
 * record ordering, alert handling, cipher and TLS-version negotiation, `close_notify` — all of
 * that was only ever exercised against a peer written by the same authors. slapd is the first
 * peer here that was not.
 *
 * ## What it proves, and what it does not
 *
 * Trust and hostname verification are asserted in **both** directions: a connection that the
 * server's real CA authorises must work, and one authorised by a different CA — or under a
 * different name — must be refused. A suite that only tested the positive case would pass with
 * verification silently disabled, which is precisely the bug worth catching.
 *
 * Trust anchors are read out of the running container, so the client is pinned to the authority
 * slapd's certificate actually chains to, not to a lookalike built on the host.
 *
 * Still not covered: client certificates (mTLS) and CRL/OCSP — slapd is configured to ask for
 * neither.
 *
 * Runs under `./gradlew integrationTest`; excluded from `check` by the tag, since it needs a
 * Docker/Podman daemon.
 */
@Tag(INTEGRATION_TAG)
class OpenLdapTlsIntegrationTest {

    /**
     * TLS-enabled slapd, shared by the whole suite: startup costs ~20 s and every case here
     * talks to the same server — only the *client's* trust settings change. Stopped by
     * [stopServer], not by Ryuk alone: the reaper releases a container only once its session
     * times out, so the port should be free the moment the suite ends. Ryuk stays as the
     * backstop for a JVM killed mid-run.
     */
    private val ldap: OpenLdapContainer get() = container

    private fun config(
        ssl: Boolean = false,
        startTls: Boolean = false,
        trustedCa: ByteArray = ldap.caCertificateDer,
        serverName: String = SERVER_NAME,
    ) = LdapConnectionConfig().apply {
        // 127.0.0.1 rather than localhost: inside the container network `localhost` resolves to
        // ::1, while slapd binds IPv4. A TLS suite that failed on that would report a handshake
        // problem where there is only an address-family one.
        host = "127.0.0.1"
        this.ssl = ssl
        this.startTls = startTls
        // Explicit ports: left at 0 the client would pick the standard 636/389, and the
        // container's are randomly mapped host ports.
        port = if (ssl) ldap.ldapsPort else ldap.ldapPort
        this.serverName = serverName
        trustAll = false
        trustedCaCertificates = listOf(trustedCa)
    }

    /** Bind as admin and read one entry back: real request/response traffic through the tunnel. */
    private suspend fun bindAndSearch(
        client: LdapClient,
        uid: String,
    ) {
        val bind = client.bind(ldap.adminDn, Authentication.Simple(ldap.adminPassword))
        assertEquals(ResultCode.SUCCESS, bind.resultCode(), "bind over TLS")

        val add =
            client.add(
                dn = ldap.userDnOf(uid),
                attributes =
                    listOf(
                        PartialAttribute(
                            "objectClass",
                            listOf(
                                "inetOrgPerson".encodeToByteArray(),
                                "organizationalPerson".encodeToByteArray(),
                                "person".encodeToByteArray(),
                                "top".encodeToByteArray(),
                            ),
                        ),
                        PartialAttribute("cn", listOf("TLS $uid".encodeToByteArray())),
                        PartialAttribute("sn", listOf(uid.encodeToByteArray())),
                        PartialAttribute("uid", listOf(uid.encodeToByteArray())),
                    ),
            )
        assertEquals(ResultCode.SUCCESS, add.resultCode(), "add over TLS")

        // A second exchange on the same tunnel: the first one proves the handshake, this one
        // proves the session keeps carrying records after it.
        val found =
            client.searchOne(
                baseDn = ldap.usersBaseDn,
                scope = SearchScope.WHOLE_SUBTREE,
                filter = LdapFilter.EqualityMatch("uid", uid.encodeToByteArray()),
            )
        assertNotNull(found, "entry not found over TLS")
        assertEquals(ldap.userDnOf(uid), found.op.objectName)
        assertEquals("TLS $uid", found.op.firstString("cn"))
    }

    @Test
    fun ldapsWithTrustedCaSucceeds() =
        runBlocking(Dispatchers.Default) {
            withTimeout(TIMEOUT_MS) {
                val client = LdapClient.connect(config(ssl = true))
                try {
                    bindAndSearch(client, "ldaps-${ldap.uniqueSuffix}")
                } finally {
                    client.close()
                }
            }
        }

    @Test
    fun startTlsWithTrustedCaSucceeds() =
        runBlocking(Dispatchers.Default) {
            withTimeout(TIMEOUT_MS) {
                val client = LdapClient.connect(config(startTls = true))
                try {
                    bindAndSearch(client, "starttls-${ldap.uniqueSuffix}")
                } finally {
                    client.close()
                }
            }
        }

    /**
     * A certificate signed by a CA the client has never heard of must be refused — and the
     * refusal must name TLS as the reason. Before the tunnel reported its failures this reached
     * the caller as `EOFException`, which is indistinguishable from a network drop; see the
     * negative cases in [pw.binom.ldap.transport.TlsE2eTest] for the same assertion against our
     * own server.
     */
    @Test
    fun ldapsWithUnknownCaIsRefusedAsTlsFailure() =
        runBlocking(Dispatchers.Default) {
            withTimeout(TIMEOUT_MS) {
                assertRefused(config(ssl = true, trustedCa = ldap.unknownCaCertificateDer))
            }
        }

    @Test
    fun startTlsWithUnknownCaIsRefusedAsTlsFailure() =
        runBlocking(Dispatchers.Default) {
            withTimeout(TIMEOUT_MS) {
                assertRefused(config(startTls = true, trustedCa = ldap.unknownCaCertificateDer))
            }
        }

    /**
     * The certificate is valid, the CA is trusted, and the name is wrong: still refused. This is
     * the case a `trustAll` shortcut would swallow, so it is asserted explicitly rather than
     * assumed from the CA test above.
     */
    @Test
    fun ldapsWithWrongServerNameIsRefusedAsTlsFailure() =
        runBlocking(Dispatchers.Default) {
            withTimeout(TIMEOUT_MS) {
                assertRefused(config(ssl = true, serverName = "server-that-is-not-here.test"))
            }
        }

    @Test
    fun startTlsWithWrongServerNameIsRefusedAsTlsFailure() =
        runBlocking(Dispatchers.Default) {
            withTimeout(TIMEOUT_MS) {
                assertRefused(config(startTls = true, serverName = "server-that-is-not-here.test"))
            }
        }

    /**
     * Connect and bind must fail with [LdapTlsException] carrying a cause.
     *
     * The whole block is wrapped because the refusal surfaces at whichever step negotiates TLS:
     * `connect` for LDAPS, and `connect` or the first request for StartTLS depending on how far
     * the server lets the conversation get. Asserting on one specific call site would make the
     * suite care about timing rather than about the contract.
     */
    private suspend fun assertRefused(config: LdapConnectionConfig) {
        val failure =
            assertFailsWith<LdapTlsException>("TLS refusal expected") {
                val client = LdapClient.connect(config)
                try {
                    client.bind(ldap.adminDn, Authentication.Simple(ldap.adminPassword))
                } finally {
                    runCatching { client.close() }
                }
            }
        // Not enough to know a TLS exception was thrown: a refusal that arrived for an unrelated
        // reason (unreachable port, protocol error) would satisfy that. The chain must actually
        // speak about certificates or the handshake.
        val chain = buildList {
            var current: Throwable? = failure
            while (current != null) {
                add("${current::class.simpleName}: ${current.message}")
                current = current.cause
            }
        }
        val text = chain.joinToString("\n")
        assertTrue(
            TLS_EVIDENCE.any { it in text },
            "refusal must be about TLS/certificates, got:\n$text",
        )
        assertTrue(
            failure.cause !is java.io.EOFException,
            "an EOF must not stand in for a TLS failure: ${failure.cause}",
        )
    }

    companion object {
        /** Must be one of the names in the server certificate's `subjectAltName`. */
        private const val SERVER_NAME = "localhost"

        /** Generous: the first case pays for container startup as well as the handshake. */
        private const val TIMEOUT_MS = 120_000L

        /**
         * Substrings that mark a refusal as genuinely certificate/TLS related, across both TLS
         * backends and both languages this stack reports in: JSSE says `PKIX path building
         * failed`, OpenSSL says `certificate verify failed`, our own bridge wraps the handshake
         * in `TLSHandshakeException` whose Russian messages name the handshake and the
         * certificate. An `EOFException` or a connect failure matches none of them.
         */
        private val TLS_EVIDENCE =
            listOf(
                "PKIX",
                "certificate",
                "Certificate",
                "handshake",
                "Handshake",
                "рукопожатие",
                "сертификат",
                "hostname",
                "SSLHandshake",
                "TLSHandshake",
            )

        /**
         * The delegate is named so [stopServer] can ask whether it was ever initialized: forcing
         * the lazy just to stop it would start a container in order to destroy it.
         */
        private val containerLazy =
            lazy { OpenLdapContainer().apply { withTls() }.also { it.start() } }

        val container: OpenLdapContainer by containerLazy

        @AfterAll
        @JvmStatic
        fun stopServer() {
            if (containerLazy.isInitialized()) containerLazy.value.stop()
        }
    }
}
