package pw.binom.ldap.transport

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import pw.binom.ldap.client.LdapClient
import pw.binom.ldap.client.firstString
import pw.binom.ldap.protocol.Authentication
import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope
import pw.binom.ldap.server.InMemoryDirectory
import pw.binom.ldap.server.LdapServer
import pw.binom.ldap.server.LdapServerConfig
import pw.binom.ldap.server.LdapServerTls
import pw.binom.ldap.tls.LdapTlsException
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * End-to-end TLS: the real [LdapClient] stack against the embedded [LdapServer].
 * Unlike the wire-level server tests, everything here goes through the client's
 * own connect path (`ldapConnect` + StartTLS negotiation + tunnel + framing),
 * which is what an application actually runs.
 */
class TlsE2eTest {

    private fun directory(): InMemoryDirectory =
        InMemoryDirectory().apply {
            put("dc=example,dc=org", "objectClass" to listOf("domain"), "dc" to listOf("example"))
            put(
                "uid=bob,dc=example,dc=org",
                "objectClass" to listOf("inetOrgPerson"),
                "uid" to listOf("bob"),
                "sn" to listOf("Smith"),
                "userPassword" to listOf("secret"),
            )
        }

    private fun serverConfig(
        tls: LdapServerTls?,
        ldaps: Boolean = false,
        requireTlsForSimpleBind: Boolean = false,
    ) = LdapServerConfig(
        tls = tls,
        ldaps = ldaps,
        requireTlsForSimpleBind = requireTlsForSimpleBind,
    )

    private fun clientConfig(
        port: Int,
        ssl: Boolean = false,
        startTls: Boolean = false,
    ) = LdapConnectionConfig().apply {
        host = "127.0.0.1"
        this.port = port
        this.ssl = ssl
        this.startTls = startTls
        serverName = "test"
        trustAll = true
        coroutineContext = Dispatchers.Default
    }

    @Test
    fun startTlsClientBindsAndSearchesThroughTheTunnel(): Unit = runBlocking(Dispatchers.Default) {
        val tls = LdapServerTls(listOf(TEST_CERT_DER), TEST_KEY_DER)
        val server = LdapServer.start(directory(), serverConfig(tls))
        try {
            val client = withTimeout(TIMEOUT_MS) {
                LdapClient.connect(clientConfig(server.port, startTls = true))
            }
            try {
                val bind = withTimeout(TIMEOUT_MS) {
                    client.bind("uid=bob,dc=example,dc=org", Authentication.Simple("secret"))
                }
                assertEquals(ResultCode.SUCCESS, bind.resultCode())

                val events = withTimeout(TIMEOUT_MS) {
                    client.searchAll("dc=example,dc=org", SearchScope.WHOLE_SUBTREE, LdapFilter.eq("uid", "bob"))
                }
                val entry = events.filterIsInstance<pw.binom.ldap.client.LdapResponse.Entry>().single()
                assertEquals("bob", entry.op.firstString("uid"))
                val done = events.filterIsInstance<pw.binom.ldap.client.LdapResponse.Done>().single()
                assertEquals(ResultCode.SUCCESS, done.resultCode())
            } finally {
                client.close()
            }
        } finally {
            server.close()
        }
    }

    @Test
    fun ldapsClientNegotiatesTlsFromTheFirstByte(): Unit = runBlocking(Dispatchers.Default) {
        val tls = LdapServerTls(listOf(TEST_CERT_DER), TEST_KEY_DER)
        val server = LdapServer.start(directory(), serverConfig(tls, ldaps = true))
        try {
            val client = withTimeout(TIMEOUT_MS) {
                LdapClient.connect(clientConfig(server.port, ssl = true))
            }
            try {
                val bind = withTimeout(TIMEOUT_MS) {
                    client.bind("uid=bob,dc=example,dc=org", Authentication.Simple("secret"))
                }
                assertEquals(ResultCode.SUCCESS, bind.resultCode())
            } finally {
                client.close()
            }
        } finally {
            server.close()
        }
    }

    /**
     * RFC 4513 §6.4.1: with `requireTlsForSimpleBind` the plaintext bind must be
     * refused, and the same credentials must succeed once the connection is
     * StartTLS-secured — proving the server sees the upgraded connection as secured.
     */
    @Test
    fun requireTlsRefusesPlaintextAndAcceptsStartTls(): Unit = runBlocking(Dispatchers.Default) {
        val tls = LdapServerTls(listOf(TEST_CERT_DER), TEST_KEY_DER)
        val server = LdapServer.start(directory(), serverConfig(tls, requireTlsForSimpleBind = true))
        try {
            val plain = withTimeout(TIMEOUT_MS) {
                LdapClient.connect(clientConfig(server.port))
            }
            try {
                val refused = withTimeout(TIMEOUT_MS) {
                    plain.bind("uid=bob,dc=example,dc=org", Authentication.Simple("secret"))
                }
                assertEquals(ResultCode.STRONGER_AUTH_REQUIRED, refused.resultCode())
            } finally {
                plain.close()
            }

            val secure = withTimeout(TIMEOUT_MS) {
                LdapClient.connect(clientConfig(server.port, startTls = true))
            }
            try {
                val accepted = withTimeout(TIMEOUT_MS) {
                    secure.bind("uid=bob,dc=example,dc=org", Authentication.Simple("secret"))
                }
                assertEquals(ResultCode.SUCCESS, accepted.resultCode())
            } finally {
                secure.close()
            }
        } finally {
            server.close()
        }
    }

    /** A server without TLS material must refuse StartTLS — and the client must say why. */
    @Test
    fun startTlsAgainstPlainServerFailsWithReason(): Unit = runBlocking(Dispatchers.Default) {
        val server = LdapServer.start(directory(), serverConfig(tls = null))
        try {
            val failure = assertFailsWith<LdapTlsException> {
                runBlocking { ldapConnect(clientConfig(server.port, startTls = true)) }
            }
            assertNotNull(failure.message, "refusal reason must reach the caller")
            assertTrue(
                failure.message!!.contains("StartTLS", ignoreCase = true),
                "unexpected refusal message: ${failure.message}",
            )
        } finally {
            server.close()
        }
    }

    /**
     * Defect №18: a rejected certificate used to reach the caller as
     * `EOFException: Not enough data available` — indistinguishable from a dropped
     * connection. Both TLS refusals must now name the reason, with the original cause.
     */
    @Test
    fun untrustedCertificateIsReportedAsTlsFailure(): Unit = runBlocking(Dispatchers.Default) {
        val tls = LdapServerTls(listOf(TEST_CERT_DER), TEST_KEY_DER)
        val server = LdapServer.start(directory(), serverConfig(tls, ldaps = true))
        try {
            val config = clientConfig(server.port, ssl = true).apply {
                trustAll = false
                // TEST_CERT_DER is self-signed and is NOT pinned as an anchor, so chain
                // validation must reject it.
                trustedCaCertificates = emptyList()
            }
            val client = withTimeout(TIMEOUT_MS) { LdapClient.connect(config) }
            try {
                val failure = assertFailsWith<LdapTlsException> {
                    runBlocking {
                        withTimeout(TIMEOUT_MS) {
                            client.bind("uid=bob,dc=example,dc=org", Authentication.Simple("secret"))
                        }
                    }
                }
                assertNotNull(failure.cause, "the original TLS error must be preserved")
            } finally {
                client.close()
            }
        } finally {
            server.close()
        }
    }

    /** Same contract for hostname verification: wrong name is a TLS failure, not an EOF. */
    @Test
    fun wrongServerNameIsReportedAsTlsFailure(): Unit = runBlocking(Dispatchers.Default) {
        val tls = LdapServerTls(listOf(TEST_CERT_DER), TEST_KEY_DER)
        val server = LdapServer.start(directory(), serverConfig(tls, ldaps = true))
        try {
            val config = clientConfig(server.port, ssl = true).apply {
                // trustAll would disable hostname verification too, so pin the certificate
                // as the anchor instead: the chain validates, the name does not match.
                trustAll = false
                trustedCaCertificates = listOf(TEST_CERT_DER)
                serverName = "not-the-test-name"
            }
            val client = withTimeout(TIMEOUT_MS) { LdapClient.connect(config) }
            try {
                val failure = assertFailsWith<LdapTlsException> {
                    runBlocking {
                        withTimeout(TIMEOUT_MS) {
                            client.bind("uid=bob,dc=example,dc=org", Authentication.Simple("secret"))
                        }
                    }
                }
                assertNotNull(failure.cause, "the original TLS error must be preserved")
            } finally {
                client.close()
            }
        } finally {
            server.close()
        }
    }

    private companion object {
        const val TIMEOUT_MS = 20_000L

        @OptIn(ExperimentalEncodingApi::class)
        val TEST_CERT_DER: ByteArray = Base64.decode(
            "MIIDATCCAemgAwIBAgIUcCH2NxbPwMbHY6kaD/njAU5bZWwwDQYJKoZIhvcNAQELBQAwDzENMAsGA1UEAwwEdGVzdDAgFw0y" +
                "NjEwMTMxMTI5MzlaGA8yMTI2MDkxOTExMjkzOVowDzENMAsGA1UEAwwEdGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC" +
                "AQoCggEBAKwEa2VtqvqaT3Oulr1BkyrN9WBI7OIMXBLiHQgbNeV7SA3Cl2xvv3Ysimy4JuCa1qhZ1TOKJtf2nXqnUfWegm8K" +
                "4LV3TvQpBk0IqZ7p2/XyPdjr6icVCY9sxTmPvIoP8zDeRYL0hTma4I8gP2R4JQhWp8PE2xHjlji9gUTnYR4HpGHFhsmuwYU0" +
                "ynIx8FvYgp5l73xstcKxaWJC28ZQlTtFaFfoCg2BIUMllgYu0thPmkhjCzUM0Qgy4QdrclBw3GGSNzAqGMsPqpCXrOdGUheZ" +
                "j7gsyIikjglPgz0jn/ODJwJMSDgflMEEJgDemW6KCGTCDIihkFQ/YtUX4gQOpFECAwEAAaNTMFEwHQYDVR0OBBYEFBpx3Guc" +
                "yvMzTUb6Rj7rupG6h7VOMB8GA1UdIwQYMBaAFBpx3GucyvMzTUb6Rj7rupG6h7VOMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZI" +
                "hvcNAQELBQADggEBABiJ0AkvFekyOSL4akt1ZOfkeKuzupndtb3CIIUy0Ee5vaIUirbI0Pz13VuS0qJZIYvRaZsQt+G/VTib" +
                "QI6inK1LHVaGn5uLl0e9XjlJoyocCPFmpcpHQ2oOZDUv6l7ZSLMPgaNGumLjZrzSej8nckcPZxXTZ6V0oVtTh5SdTFoBh8mg" +
                "cr9OgjuSqgh3z7ec7eROQlDWm8DJhGK6mIqsn28Hhc+OVZDPlMOUIcgkA72R+hro+lyaK+zQks1Xys+YR4L5FgpGiLVdqpPN" +
                "rrYFU0uil2WzCkenE6Yfsh7mvmF34uoQ1dS94EcU7p4v6IYpoeSjyHzOzyI/HoDkLPSlfIg=",
        )

        @OptIn(ExperimentalEncodingApi::class)
        val TEST_KEY_DER: ByteArray = Base64.decode(
            "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCsBGtlbar6mk9zrpa9QZMqzfVgSOziDFwS4h0IGzXle0gN" +
                "wpdsb792LIpsuCbgmtaoWdUziibX9p16p1H1noJvCuC1d070KQZNCKme6dv18j3Y6+onFQmPbMU5j7yKD/Mw3kWC9IU5muCP" +
                "ID9keCUIVqfDxNsR45Y4vYFE52EeB6RhxYbJrsGFNMpyMfBb2IKeZe98bLXCsWliQtvGUJU7RWhX6AoNgSFDJZYGLtLYT5pI" +
                "Yws1DNEIMuEHa3JQcNxhkjcwKhjLD6qQl6znRlIXmY+4LMiIpI4JT4M9I5/zgycCTEg4H5TBBCYA3pluighkwgyIoZBUP2LV" +
                "F+IEDqRRAgMBAAECggEAFcphiHHCDQjrM65ULhlWeT+p686RI3mJWGMIZnR7+VwKnqOd5wCo8mFmD6usURuMQbtPhL3lecol" +
                "3NnBSioQP9zS5mn8uHVR9QQ56IWbdaaAKzCHcvf5RA/1U/tfWOX4WqJtj89F6Swzci4VmbaWil3f1q7jSXrZFsr6yy28Yb9E" +
                "6JuZsLvTnYEzRNetJ1ULEtw/32JO31Fevh0LWPoFqJHNo7ibQqjSZ5MPkNee5O72+R+C9xshvsKLQwWf7RFmI04QbdRQ8m9C" +
                "nutpHM8KLOaUHDewvTsuHYGrtRPKE7YjovTWKIomtYQCOy5vd7PNhAgI0tCMAZlTvk7aaOFqeQKBgQDVxKTiNBkI+omXw6Wk" +
                "6IgcULaba7qdFe/GLTeuRInCllKfiCdvQriI0kbY9RRcCJEFh3HFYz9PtX1Mvd0m/pwFWkwWZ2GPJQXVueANY76NzDiX2CX2" +
                "iM3vx2pukGYIUseoVCbEUoaeiUPbfwHhZShaQgpantAQQa89xYugfCWanwKBgQDOADfyGHetB5dBDNCwYFAj8o4Awf8tp6FR" +
                "0PTuSuh54Vd8+ENhZfKPq9hKHQf4fYpJQ7vM7HEn9r9iaHzfnoKn467a6dEGQ6pUrdPt9CN1O6ETavrDyVKpFymvI8hpNE56" +
                "o0cXjwApejYXl114Q3+9ELkmE7aGPDZPIdiVabJLDwKBgD0I4GsVpPBDWHXUjr7/BZ3QDdNidu3TDZrv3i4Ls6mzcfPK1DeY" +
                "PUgTgdcAYsfESmPhwEIzjCgeEaCPtU0k9TcyCPd8nQZZ88iKQcaQ7B9gZ+gy9uPlO6dysJjQ8dD+kbMmE8uKJJWva4iIQukw" +
                "EM10fbBSF+YMWxSwCqXPzIzRAoGAQh5p1oep6dyU3KkrVmEjd9ZDY9TgfZvfOG50HwPmCDCerxrULa/WIe0LOAaHZ2eL+iYG" +
                "YijFzQjytrhI1FGBKDf5CIShtXwEcLd2XVrOArPH6H6ezDaTFHi9xVwb2ECUq+I6UEJyz91M/Vd1BcPMfTef5avQGte6qr13" +
                "UcWiF1sCgYADQEvI2fVkPxD4N/qRY6EZlnWdB1vUyQpenFEsySEgRa6aWYRombhUiiOXb1FisAEw44knVTC7sawh8Jn2BXz8" +
                "K+0DNBxL2WOfUqE+XT5DRK479Luvu3zFy628Q/hM1Ebg/9VDl66SD7eBiTREqRSSFArRueDj1kZLSQjylh5b9g==",
        )
    }
}
