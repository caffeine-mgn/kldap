package pw.binom.ldap.protocol

import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * `e-syncRefreshRequired` (RFC 4533 §2.6) is result code **4096** — far outside
 * the RFC 4511 range, so it must survive both the enum lookup and the wire
 * round trip of a SearchResultDone.
 */
class EsyncRefreshRequiredTest {

    @Test
    fun codeIs4096() {
        assertEquals(4096, ResultCode.ESYNC_REFRESH_REQUIRED.code)
        assertEquals(ResultCode.ESYNC_REFRESH_REQUIRED, ResultCode.fromCode(4096))
    }

    @Test
    fun searchResultDoneCarriesItOverTheWire() {
        val message =
            LdapMessage(
                messageId = 7,
                op =
                    LdapProtocolOp.SearchResultDone(
                        LdapResult(
                            resultCode = ResultCode.ESYNC_REFRESH_REQUIRED,
                            matchedDn = "",
                            diagnosticMessage = "cookie too old, refresh required",
                        ),
                    ),
            )
        val decoded = LdapMessage.decode(message.encode())
        val done = decoded.op as LdapProtocolOp.SearchResultDone
        assertEquals(7, decoded.messageId)
        assertEquals(ResultCode.ESYNC_REFRESH_REQUIRED, done.result.resultCode)
        assertEquals("cookie too old, refresh required", done.result.diagnosticMessage)
    }

    @Test
    fun unknownLargeCodeStillDegradesToOther() {
        // A code we do not model must not explode — the enum keeps OTHER as the fallback.
        assertEquals(ResultCode.OTHER, ResultCode.fromCode(4097))
    }
}
