package pw.binom.ldap.tls

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import pw.binom.tls.socket.SSLContext
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * In-memory round trip: client tunnel <-> server tunnel wired together with plain
 * [ByteChannel]s, no sockets involved. Proves the tunnel state machine itself.
 */
class TlsTunnelMemoryTest {

    @OptIn(ExperimentalEncodingApi::class)
    @Test
    fun echoRoundTrip() = runBlocking(Dispatchers.Default) {
        val clientToServer = ByteChannel(autoFlush = true)
        val serverToClient = ByteChannel(autoFlush = true)

        val clientCtx = SSLContext.client(trustAll = true)
        val serverCtx = SSLContext.server(listOf(TEST_CERT_DER), TEST_KEY_DER)

        val client = LdapTlsTunnel.client(
            rawInput = serverToClient,
            rawOutput = clientToServer,
            context = Dispatchers.Default,
            sslContext = clientCtx,
            serverName = "test",
        )
        val server = LdapTlsTunnel.server(
            rawInput = clientToServer,
            rawOutput = serverToClient,
            context = Dispatchers.Default,
            sslContext = serverCtx,
        )

        // Echo server side: read whatever arrives, write it straight back.
        val echo = launch {
            val buf = ByteArray(1024)
            while (true) {
                val n = server.input.readAvailable(buf, 0, buf.size)
                if (n <= 0) break
                server.output.writeFully(buf, 0, n)
                server.output.flush()
            }
        }

        withTimeout(10_000) {
            val payload = "secure-ping\n".encodeToByteArray()
            client.output.writeFully(payload, 0, payload.size)
            client.output.flush()

            val got = ByteArray(payload.size)
            var off = 0
            while (off < got.size) {
                delay(10)
                val n = client.input.readAvailable(got, off, got.size - off)
                if (n < 0) break
                if (n > 0) off += n
            }
            assertEquals("secure-ping", got.decodeToString().trim())
        }

        echo.cancel()
        client.close()
        server.close()
    }

    private companion object {
        @OptIn(ExperimentalEncodingApi::class)
        val TEST_CERT_DER: ByteArray = Base64.decode(
            "MIIDATCCAemgAwIBAgIUcCH2NxbPwMbHY6kaD/njAU5bZWwwDQYJKoZIhvcNAQELBQAwDzENMAsGA1UE" +
                "AwwEdGVzdDAgFw0yNjEwMTMxMTI5MzlaGA8yMTI2MDkxOTExMjkzOVowDzENMAsGA1UEAwwEdGVzdDCC" +
                "ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKwEa2VtqvqaT3Oulr1BkyrN9WBI7OIMXBLiHQgb" +
                "NeV7SA3Cl2xvv3Ysimy4JuCa1qhZ1TOKJtf2nXqnUfWegm8K4LV3TvQpBk0IqZ7p2/XyPdjr6icVCY9s" +
                "xTmPvIoP8zDeRYL0hTma4I8gP2R4JQhWp8PE2xHjlji9gUTnYR4HpGHFhsmuwYU0ynIx8FvYgp5l73xs" +
                "tcKxaWJC28ZQlTtFaFfoCg2BIUMllgYu0thPmkhjCzUM0Qgy4QdrclBw3GGSNzAqGMsPqpCXrOdGUheZ" +
                "j7gsyIikjglPgz0jn/ODJwJMSDgflMEEJgDemW6KCGTCDIihkFQ/YtUX4gQOpFECAwEAAaNTMFEwHQYD" +
                "VR0OBBYEFBpx3GucyvMzTUb6Rj7rupG6h7VOMB8GA1UdIwQYMBaAFBpx3GucyvMzTUb6Rj7rupG6h7VO" +
                "MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBABiJ0AkvFekyOSL4akt1ZOfkeKuzupnd" +
                "tb3CIIUy0Ee5vaIUirbI0Pz13VuS0qJZIYvRaZsQt+G/VTibQI6inK1LHVaGn5uLl0e9XjlJoyocCPFm" +
                "pcpHQ2oOZDUv6l7ZSLMPgaNGumLjZrzSej8nckcPZxXTZ6V0oVtTh5SdTFoBh8mgcr9OgjuSqgh3z7ec" +
                "7eROQlDWm8DJhGK6mIqsn28Hhc+OVZDPlMOUIcgkA72R+hro+lyaK+zQks1Xys+YR4L5FgpGiLVdqpPNr" +
                "rYFU0uil2WzCkenE6Yfsh7mvmF34uoQ1dS94EcU7p4v6IYpoeSjyHzOzyI/HoDkLPSlfIg=",
        )

        @OptIn(ExperimentalEncodingApi::class)
        val TEST_KEY_DER: ByteArray = Base64.decode(
            "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCsBGtlbar6mk9zrpa9QZMqzfVgSOzi" +
                "DFwS4h0IGzXle0gNwpdsb792LIpsuCbgmtaoWdUziibX9p16p1H1noJvCuC1d070KQZNCKme6dv18j3Y" +
                "6+onFQmPbMU5j7yKD/Mw3kWC9IU5muCPID9keCUIVqfDxNsR45Y4vYFE52EeB6RhxYbJrsGFNMpyMfBb" +
                "2IKeZe98bLXCsWliQtvGUJU7RWhX6AoNgSFDJZYGLtLYT5pIYws1DNEIMuEHa3JQcNxhkjcwKhjLD6qQ" +
                "l6znRlIXmY+4LMiIpI4JT4M9I5/zgycCTEg4H5TBBCYA3pluighkwgyIoZBUP2LVF+IEDqRRAgMBAAEC" +
                "ggEAFcphiHHCDQjrM65ULhlWeT+p686RI3mJWGMIZnR7+VwKnqOd5wCo8mFmD6usURuMQbtPhL3lecol3" +
                "NnBSioQP9zS5mn8uHVR9QQ56IWbdaaAKzCHcvf5RA/1U/tfWOX4WqJtj89F6Swzci4VmbaWil3f1q7jS" +
                "XrZFsr6yy28Yb9E6JuZsLvTnYEzRNetJ1ULEtw/32JO31Fevh0LWPoFqJHNo7ibQqjSZ5MPkNee5O72+" +
                "R+C9xshvsKLQwWf7RFmI04QbdRQ8m9CnutpHM8KLOaUHDewvTsuHYGrtRPKE7YjovTWKIomtYQCOy5vd" +
                "7PNhAgI0tCMAZlTvk7aaOFqeQKBgQDVxKTiNBkI+omXw6Wk6IgcULaba7qdFe/GLTeuRInCllKfiCdv" +
                "QriI0kbY9RRcCJEFh3HFYz9PtX1Mvd0m/pwFWkwWZ2GPJQXVueANY76NzDiX2CX2iM3vx2pukGYIUseo" +
                "VCbEUoaeiUPbfwHhZShaQgpantAQQa89xYugfCWanwKBgQDOADfyGHetB5dBDNCwYFAj8o4Awf8tp6FR" +
                "0PTuSuh54Vd8+ENhZfKPq9hKHQf4fYpJQ7vM7HEn9r9iaHzfnoKn467a6dEGQ6pUrdPt9CN1O6ETavrD" +
                "yVKpFymvI8hpNE56o0cXjwApejYXl114Q3+9ELkmE7aGPDZPIdiVabJLDwKBgD0I4GsVpPBDWHXUjr7/" +
                "BZ3QDdNidu3TDZrv3i4Ls6mzcfPK1DeYPUgTgdcAYsfESmPhwEIzjCgeEaCPtU0k9TcyCPd8nQZZ88iK" +
                "QcaQ7B9gZ+gy9uPlO6dysJjQ8dD+kbMmE8uKJJWva4iIQukwEM10fbBSF+YMWxSwCqXPzIzRAoGAQh5p" +
                "1oep6dyU3KkrVmEjd9ZDY9TgfZvfOG50HwPmCDCerxrULa/WIe0LOAaHZ2eL+iYGYijFzQjytrhI1FGB" +
                "KDf5CIShtXwEcLd2XVrOArPH6H6ezDaTFHi9xVwb2ECUq+I6UEJyz91M/Vd1BcPMfTef5avQGte6qr13" +
                "UcWiF1sCgYADQEvI2fVkPxD4N/qRY6EZlnWdB1vUyQpenFEsySEgRa6aWYRombhUiiOXb1FisAEw44kn" +
                "VTC7sawh8Jn2BXz8K+0DNBxL2WOfUqE+XT5DRK479Luvu3zFy628Q/hM1Ebg/9VDl66SD7eBiTREqRSS" +
                "FArRueDj1kZLSQjylh5b9g==",
        )
    }
}
