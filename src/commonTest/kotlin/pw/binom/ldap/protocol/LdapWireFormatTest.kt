package pw.binom.ldap.protocol

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Wire-format conformance tests.
 *
 * A round trip (encode → decode) also passes when the encoder and the decoder agree on
 * a WRONG layout, so it cannot catch a protocol bug on its own. These tests pin the exact
 * bytes the encoder produces; every expected value is derived by hand from RFC 4511 +
 * X.690 (IMPLICIT TAGS), not read back from the encoder.
 */
class LdapWireFormatTest {

    private fun hex(
        bytes: ByteArray,
    ): String = bytes.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }

    private fun assertWire(
        msg: LdapMessage,
        expected: String,
    ) = assertEquals(expected.uppercase(), hex(msg.encode()).uppercase(), "wire mismatch")

    /**
     * The protocol op classes carry no structural equals, so LDAPResult payloads are
     * compared explicitly instead of comparing the ops themselves.
     */
    private fun resultOf(
        op: LdapProtocolOp,
    ): LdapResult =
        when (op) {
            is LdapProtocolOp.BindResponse -> op.result
            is LdapProtocolOp.SearchResultDone -> op.result
            is LdapProtocolOp.AddResponse -> op.result
            is LdapProtocolOp.DelResponse -> op.result
            is LdapProtocolOp.ModifyResponse -> op.result
            is LdapProtocolOp.ModifyDNResponse -> op.result
            is LdapProtocolOp.CompareResponse -> op.result
            is LdapProtocolOp.ExtendedResponse -> op.result
            else -> error("op carries no LDAPResult: $op")
        }

    // ------------------------------------------------------------------
    // Golden bytes
    // ------------------------------------------------------------------

    @Test
    fun anonymousSimpleBindWire() {
        // LDAPMessage SEQUENCE { INTEGER 1, [APPLICATION 0] { INTEGER 3, OCTET STRING "", [0] "" } }
        // The op tag is 0x60 (constructed), NOT "30 60": IMPLICIT TAGS replaces the CHOICE's
        // inner SEQUENCE tag. Emitting that wrapper is what made a real OpenLDAP answer
        // "protocolError" on the very first bind.
        assertWire(
            LdapMessage(1, LdapProtocolOp.BindRequest(3, "", Authentication.Simple(""))),
            "300C" + "020101" + "6007" + "020103" + "0400" + "8000",
        )
    }

    @Test
    fun delRequestIsPrimitiveImplicitString() {
        // DelRequest ::= [APPLICATION 10] LDAPDN, LDAPDN ::= OCTET STRING. Implicit tagging
        // replaces OCTET STRING, so the tag is PRIMITIVE: 0x40 | 10 = 0x4A, and the DN bytes
        // are the contents verbatim. The broken form was 0x6A wrapping a 0x30 SEQUENCE.
        assertWire(
            LdapMessage(1, LdapProtocolOp.DelRequest("uid=bob")),
            "300C" + "020101" + "4A07" + hex("uid=bob".encodeToByteArray()),
        )
    }

    @Test
    fun abandonRequestIsPrimitiveImplicitInteger() {
        // AbandonRequest ::= [APPLICATION 16] MessageID — implicit INTEGER, so primitive
        // 0x40 | 16 = 0x50 and the contents are only the two's-complement value (5 = 0x01 0x05),
        // with no nested INTEGER TLV.
        assertWire(LdapMessage(300, LdapProtocolOp.AbandonRequest(5)), "3007" + "0202012C" + "500105")
    }

    @Test
    fun searchResultDoneWire() {
        // SearchResultDone ::= [APPLICATION 5] LDAPResult → constructed 0x65.
        assertWire(
            LdapMessage(2, LdapProtocolOp.SearchResultDone(LdapResult(ResultCode.SUCCESS))),
            "300C" + "020102" + "6507" + "0A0100" + "0400" + "0400",
        )
    }

    @Test
    fun compareRequestKeepsInnerSequenceForNamedField() {
        // CompareRequest ::= [APPLICATION 14] SEQUENCE { LDAPDN, ava AttributeValueAssertion }.
        // `ava` is a NAMED component, so its universal SEQUENCE tag (0x30) survives — unlike the
        // anonymous alternatives of `Filter ::= CHOICE`, which are implicit and lose it.
        assertWire(
            LdapMessage(1, LdapProtocolOp.CompareRequest("cn=x", "sn", "a".encodeToByteArray())),
            "3014" + "020101" + "6E0F" + "0404" + "636E3D78" + "3007" + "0402" + "736E" + "0401" + "61",
        )
    }

    @Test
    fun controlIsDirectlyInsideContextTagAndTypeIsOctetString() {
        // controls [0] Controls; Controls ::= SEQUENCE OF Control. Under IMPLICIT TAGS [0]
        // REPLACES the SEQUENCE OF tag, so the Control's own SEQUENCE sits directly inside
        // [0] — there is no extra SEQUENCE layer (the broken form added one).
        // controlType LDAPOID ::= OCTET STRING: the dotted OID is ASCII inside 0x04, not a
        // DER OBJECT IDENTIFIER (0x06); a server rejects the latter.
        val oid = "2.16.840.1.113730.3.4.18".encodeToByteArray() // 24 ASCII bytes
        assertEquals(24, oid.size)
        val bytes = LdapMessage(1, LdapProtocolOp.UnbindRequest, listOf(Control(oid.decodeToString()))).encode()
        assertEquals(
            ("3023" + "020101" + "4200" + "A01C" + "301A" + "0418" + hex(oid)).uppercase(),
            hex(bytes).uppercase(),
        )
    }

    @Test
    fun extendedRequestWire() {
        // ExtendedRequest ::= [APPLICATION 23] SEQUENCE { requestName [0] LDAPOID, ... }.
        // requestName is an implicit OCTET STRING → primitive 0x80, contents are the ASCII OID
        // (StartTLS: 1.3.6.1.4.1.1466.20037 = 22 bytes). No requestValue → element omitted.
        val oid = "1.3.6.1.4.1.1466.20037".encodeToByteArray()
        assertEquals(22, oid.size)
        assertWire(
            LdapMessage(3, LdapProtocolOp.ExtendedRequest("1.3.6.1.4.1.1466.20037")),
            "301D" + "020103" + "7718" + "8016" + hex(oid),
        )
    }

    // ------------------------------------------------------------------
    // Round trips
    // ------------------------------------------------------------------

    @Test
    fun bindResponseWithReferralsAndSaslCredsRoundTrips() {
        val msg =
            LdapMessage(
                9,
                LdapProtocolOp.BindResponse(
                    result =
                        LdapResult(
                            resultCode = ResultCode.STRONGER_AUTH_REQUIRED,
                            diagnosticMessage = "need SASL",
                            referrals = listOf("ldap://ref.example.com/dc=x"),
                        ),
                    serverSaslCreds = byteArrayOf(0x01, 0x02),
                ),
            )
        val op = assertIs<LdapProtocolOp.BindResponse>(LdapMessage.decode(msg.encode()).op)
        assertEquals(ResultCode.STRONGER_AUTH_REQUIRED, op.result.resultCode)
        assertEquals("need SASL", op.result.diagnosticMessage)
        // referral [3] and serverSaslCreds [7] are adjacent OPTIONAL elements. A decoder that
        // reads "whatever is left" as referrals swallows the SASL credentials.
        assertEquals(listOf("ldap://ref.example.com/dc=x"), op.result.referrals)
        assertEquals(2, op.serverSaslCreds?.size)
    }

    @Test
    fun allResponsesRoundTripTheirResult() {
        val cases =
            listOf(
                LdapProtocolOp.AddResponse(LdapResult(ResultCode.ENTRY_ALREADY_EXISTS)),
                LdapProtocolOp.DelResponse(LdapResult(ResultCode.NO_SUCH_OBJECT)),
                LdapProtocolOp.ModifyResponse(LdapResult(ResultCode.SUCCESS)),
                LdapProtocolOp.ModifyDNResponse(LdapResult(ResultCode.SUCCESS)),
                LdapProtocolOp.CompareResponse(LdapResult(ResultCode.COMPARE_FALSE)),
                LdapProtocolOp.SearchResultDone(LdapResult(ResultCode.INSUFFICIENT_ACCESS_RIGHTS)),
                LdapProtocolOp.BindResponse(LdapResult(ResultCode.INVALID_CREDENTIALS)),
                LdapProtocolOp.ExtendedResponse(LdapResult(ResultCode.SUCCESS)),
            )
        for (c in cases) {
            val decoded = LdapMessage.decode(LdapMessage(5, c).encode()).op
            assertEquals(c::class, decoded::class, "decoded op class")
            assertEquals(resultOf(c), resultOf(decoded), "LDAPResult round trip for ${c::class.simpleName}")
        }
    }

    @Test
    fun responsesWithDiagnosticsAndReferralsRoundTrip() {
        val result =
            LdapResult(
                resultCode = ResultCode.REFERRAL,
                matchedDn = "dc=example,dc=com",
                diagnosticMessage = "moved",
                referrals = listOf("ldap://a/dc=x", "ldap://b/dc=y"),
            )
        val decoded = resultOf(LdapMessage.decode(LdapMessage(6, LdapProtocolOp.SearchResultDone(result)).encode()).op)
        assertEquals(result, decoded)
    }

    @Test
    fun modifyDnWithNewSuperiorRoundTrips() {
        val msg =
            LdapMessage(
                11,
                LdapProtocolOp.ModifyDNRequest("uid=a,ou=old,dc=x", "uid=b", true, "ou=new,dc=x"),
            )
        val op = assertIs<LdapProtocolOp.ModifyDNRequest>(LdapMessage.decode(msg.encode()).op)
        assertEquals("uid=a,ou=old,dc=x", op.dn)
        assertEquals("uid=b", op.newRdn)
        assertTrue(op.deleteOldRdn)
        // newSuperior [0] is an implicit OCTET STRING; a decoder that keeps the OCTET STRING
        // tag inside it reads garbage here.
        assertEquals("ou=new,dc=x", op.newSuperior)
    }

    @Test
    fun modifyDnWithoutNewSuperiorStaysNull() {
        val msg = LdapMessage(12, LdapProtocolOp.ModifyDNRequest("uid=a,dc=x", "uid=b", false))
        val op = assertIs<LdapProtocolOp.ModifyDNRequest>(LdapMessage.decode(msg.encode()).op)
        assertNull(op.newSuperior)
    }

    @Test
    fun extendedRequestWithValueRoundTrips() {
        val msg = LdapMessage(13, LdapProtocolOp.ExtendedRequest("1.3.6.1.4.1.1466.20037", byteArrayOf(1, 2, 3)))
        val op = assertIs<LdapProtocolOp.ExtendedRequest>(LdapMessage.decode(msg.encode()).op)
        assertEquals("1.3.6.1.4.1.1466.20037", op.requestName)
        assertTrue(op.requestValue!!.contentEquals(byteArrayOf(1, 2, 3)))
    }

    @Test
    fun extendedResponseWithNamedValueRoundTrips() {
        val msg =
            LdapMessage(
                15,
                LdapProtocolOp.ExtendedResponse(
                    LdapResult(ResultCode.SUCCESS),
                    responseName = "1.3.6.1.4.1.1466.20037",
                    responseValue = byteArrayOf(9),
                ),
            )
        val op = assertIs<LdapProtocolOp.ExtendedResponse>(LdapMessage.decode(msg.encode()).op)
        assertEquals("1.3.6.1.4.1.1466.20037", op.responseName)
        assertTrue(op.responseValue!!.contentEquals(byteArrayOf(9)))
    }

    @Test
    fun intermediateResponseRoundTrips() {
        val msg = LdapMessage(14, LdapProtocolOp.IntermediateResponse("1.3.6.1.4.1.4203.1.11.3", byteArrayOf(1, 2, 3)))
        val op = assertIs<LdapProtocolOp.IntermediateResponse>(LdapMessage.decode(msg.encode()).op)
        assertEquals("1.3.6.1.4.1.4203.1.11.3", op.responseName)
        assertTrue(op.responseValue!!.contentEquals(byteArrayOf(1, 2, 3)))
    }

    @Test
    fun multipleControlsRoundTrip() {
        val msg =
            LdapMessage(
                16,
                LdapProtocolOp.DelRequest("uid=z,dc=x"),
                controls =
                    listOf(
                        Control("2.16.840.1.113730.3.4.18", critical = true, value = byteArrayOf(1, 2, 3, 4, 5)),
                        Control("1.3.6.1.4.1.42.2.27.8.5"),
                    ),
            )
        val decoded = LdapMessage.decode(msg.encode())
        assertEquals(2, decoded.controls.size)
        assertEquals("2.16.840.1.113730.3.4.18", decoded.controls[0].type)
        assertTrue(decoded.controls[0].critical)
        assertEquals(5, decoded.controls[0].value?.size)
        assertEquals("1.3.6.1.4.1.42.2.27.8.5", decoded.controls[1].type)
        assertNull(decoded.controls[1].value)
    }

    @Test
    fun everyOpCarriesItsOwnApplicationTag() {
        // Each protocolOp is tagged with its own APPLICATION number, primitive where the
        // underlying type is a single non-constructed value (Unbind NULL, Del LDAPDN,
        // Abandon MessageID) and constructed otherwise. A universal SEQUENCE (0x30) wrapper
        // is the bug these golden tags lock out.
        val ops: List<LdapProtocolOp> =
            listOf(
                LdapProtocolOp.BindRequest(3, "cn=a", Authentication.Simple("p")),
                LdapProtocolOp.BindResponse(LdapResult(ResultCode.SUCCESS)),
                LdapProtocolOp.UnbindRequest,
                searchRequest(),
                LdapProtocolOp.SearchResultEntry("dc=x", emptyList()),
                LdapProtocolOp.SearchResultDone(LdapResult(ResultCode.SUCCESS)),
                LdapProtocolOp.SearchResultReference(listOf("ldap://x/dc=x")),
                LdapProtocolOp.ModifyRequest("dc=x", emptyList()),
                LdapProtocolOp.ModifyResponse(LdapResult(ResultCode.SUCCESS)),
                LdapProtocolOp.AddRequest("dc=x", emptyList()),
                LdapProtocolOp.AddResponse(LdapResult(ResultCode.SUCCESS)),
                LdapProtocolOp.DelRequest("dc=x"),
                LdapProtocolOp.DelResponse(LdapResult(ResultCode.SUCCESS)),
                LdapProtocolOp.ModifyDNRequest("dc=x", "dc=y", false),
                LdapProtocolOp.ModifyDNResponse(LdapResult(ResultCode.SUCCESS)),
                LdapProtocolOp.CompareRequest("dc=x", "sn", byteArrayOf()),
                LdapProtocolOp.CompareResponse(LdapResult(ResultCode.COMPARE_TRUE)),
                LdapProtocolOp.AbandonRequest(1),
                LdapProtocolOp.ExtendedRequest("1.3.6.1.4.1.1466.20037"),
                LdapProtocolOp.ExtendedResponse(LdapResult(ResultCode.SUCCESS)),
                LdapProtocolOp.IntermediateResponse("1.3.6.1.4.1.4203.1.11.3"),
            )
        val expectedTags =
            intArrayOf(
                0x60, 0x61, 0x42, 0x63, 0x64, 0x65, 0x73, 0x66, 0x67, 0x68, 0x69,
                0x4A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x50, 0x77, 0x78, 0x79,
            )
        assertEquals(expectedTags.size, ops.size)
        for ((i, op) in ops.withIndex()) {
            val bytes = LdapMessage(1, op).encode()
            // Layout: 30 <len> | 02 01 01 (messageId=1) | <op tag> …
            val tag = bytes[5].toInt() and 0xFF
            assertEquals(expectedTags[i], tag, "${op::class.simpleName} application tag")
            // Decoding then re-encoding must be byte-stable, otherwise the decoder lost
            // information (e.g. dropped an OPTIONAL element).
            assertContentEquals(bytes, LdapMessage.decode(bytes).encode(), "${op::class.simpleName} re-encode")
        }
    }

    private fun searchRequest() =
        LdapProtocolOp.SearchRequest(
            baseDn = "dc=x",
            scope = SearchScope.BASE_OBJECT,
            derefAliases = DerefAliases.NEVER_DEREF_ALIASES,
            sizeLimit = 0,
            timeLimit = 0,
            typesOnly = false,
            filter = LdapFilter.Present("objectClass"),
            attributes = emptyList(),
        )
}
