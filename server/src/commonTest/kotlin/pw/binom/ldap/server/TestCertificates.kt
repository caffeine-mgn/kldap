package pw.binom.ldap.server

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Self-signed test material (CN=test), byte-identical to the pair the client TLS tests
 * embed. Public knowledge by design — tests only, never production.
 */
internal object TestCertificates {
    @OptIn(ExperimentalEncodingApi::class)
    val certificateDer: ByteArray = Base64.decode(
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
    val privateKeyDer: ByteArray = Base64.decode(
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
