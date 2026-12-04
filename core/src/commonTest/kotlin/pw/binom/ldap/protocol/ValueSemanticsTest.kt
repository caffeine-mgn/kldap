package pw.binom.ldap.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

/**
 * Value semantics of the protocol and domain types.
 *
 * A round-trip test can only assert what it compares: had these types kept identity equality,
 * every `assertEquals(original, decoded)` would have been comparing references and silently
 * passing on unrelated objects. This file pins equality/hashCode for the types that hold
 * byte arrays or lists — the ones where structural equality is easiest to get wrong.
 */
class ValueSemanticsTest {

    /** Two separately built instances with equal parts must be equal AND equally hashed. */
    private fun <T : Any> assertValueSemantics(
        name: String,
        first: T,
        second: T,
        different: T,
    ) {
        assertEquals(first, second, "$name: equal instances must be equal")
        assertEquals(first.hashCode(), second.hashCode(), "$name: equal instances must hash equally")
        assertNotEquals(first, different, "$name: differing instances must not be equal")
        assertEquals(first, first, "$name: must be equal to itself")
    }

    @Test
    fun partialAttributeComparesValuesNotReferences() =
        assertValueSemantics(
            "PartialAttribute",
            PartialAttribute("sn", listOf("Smith".encodeToByteArray(), "A".encodeToByteArray())),
            PartialAttribute("sn", listOf("Smith".encodeToByteArray(), "A".encodeToByteArray())),
            PartialAttribute("sn", listOf("Roe".encodeToByteArray(), "A".encodeToByteArray())),
        )

    @Test
    fun partialAttributeDistinguishesTypeAndValueCount() {
        val one = PartialAttribute("sn", listOf("A".encodeToByteArray()))
        assertNotEquals(one, PartialAttribute("cn", listOf("A".encodeToByteArray())), "attribute type matters")
        assertNotEquals(one, PartialAttribute("sn", emptyList()), "empty values differ from one value")
    }

    @Test
    fun controlCarriesItsValueBytesIntoEquality() =
        assertValueSemantics(
            "Control",
            Control("1.2.840.113556.1.4.319", critical = false, value = byteArrayOf(1, 2)),
            Control("1.2.840.113556.1.4.319", critical = false, value = byteArrayOf(1, 2)),
            Control("1.2.840.113556.1.4.319", critical = false, value = byteArrayOf(1, 3)),
        )

    @Test
    fun controlCriticalityAndTypeParticipateInEquality() {
        val c = Control("1.2.840.113556.1.4.319", critical = false)
        assertNotEquals(c, Control("1.2.840.113556.1.4.319", critical = true), "criticality matters")
        assertNotEquals(c, Control("2.16.840.1.113730.3.4.18", critical = false), "OID matters")
        // a control with no value must not collide with an empty value only if the model says so;
        // both mean "no controlValue", so they are the same control.
        // Absent controlValue and an empty one are different requests on the wire: the encoder
        // writes nothing in the first case and `04 00` in the second.
        assertNotEquals(Control("x", false, null), Control("x", false, ByteArray(0)))
        assertNotEquals(Control("x", false, ByteArray(0)), Control("x", false, null))
    }

    @Test
    fun filtersCompareStructurally() {
        assertValueSemantics(
            "EqualityMatch",
            LdapFilter.EqualityMatch("uid", "admin".encodeToByteArray()),
            LdapFilter.EqualityMatch("uid", "admin".encodeToByteArray()),
            LdapFilter.EqualityMatch("uid", "root".encodeToByteArray()),
        )
        assertValueSemantics(
            "And",
            LdapFilter.And(
                listOf(LdapFilter.Present("uid"), LdapFilter.EqualityMatch("sn", "X".encodeToByteArray())),
            ),
            LdapFilter.And(
                listOf(LdapFilter.Present("uid"), LdapFilter.EqualityMatch("sn", "X".encodeToByteArray())),
            ),
            LdapFilter.And(
                listOf(LdapFilter.Present("uid"), LdapFilter.EqualityMatch("sn", "Y".encodeToByteArray())),
            ),
        )
        assertValueSemantics(
            "Substring",
            LdapFilter.Substring("cn", initial = "ad", any = listOf("m"), final = "n"),
            LdapFilter.Substring("cn", initial = "ad", any = listOf("m"), final = "n"),
            LdapFilter.Substring("cn", initial = "ad", any = listOf("m"), final = "z"),
        )
        assertValueSemantics(
            "GreaterOrEqual",
            LdapFilter.GreaterOrEqual("when", "2024".encodeToByteArray()),
            LdapFilter.GreaterOrEqual("when", "2024".encodeToByteArray()),
            LdapFilter.GreaterOrEqual("when", "2025".encodeToByteArray()),
        )
        assertValueSemantics(
            "ApproxMatch",
            LdapFilter.ApproxMatch("cn", "John".encodeToByteArray()),
            LdapFilter.ApproxMatch("cn", "John".encodeToByteArray()),
            LdapFilter.ApproxMatch("cn", "Jane".encodeToByteArray()),
        )
        assertValueSemantics(
            "LessOrEqual",
            LdapFilter.LessOrEqual("when", "2024".encodeToByteArray()),
            LdapFilter.LessOrEqual("when", "2024".encodeToByteArray()),
            LdapFilter.LessOrEqual("when", "2023".encodeToByteArray()),
        )
        // Present is a data class, so equality comes for free — but pin it: the whole
        // round-trip suite leans on it.
        assertValueSemantics(
            "Present",
            LdapFilter.Present("uid"),
            LdapFilter.Present("uid"),
            LdapFilter.Present("cn"),
        )
    }

    @Test
    fun nestedFilterEqualityWorksWithSingleOperandConstructors() {
        val not1 = LdapFilter.Not(LdapFilter.Present("uid"))
        val not2 = LdapFilter.Not(LdapFilter.Present("uid"))
        val not3 = LdapFilter.Not(LdapFilter.Present("cn"))
        assertEquals(not1, not2)
        assertEquals(not1.hashCode(), not2.hashCode())
        assertNotEquals(not1, not3)

        val or1 = LdapFilter.Or(listOf(LdapFilter.Present("a"), LdapFilter.Present("b")))
        val or2 = LdapFilter.Or(listOf(LdapFilter.Present("a"), LdapFilter.Present("b")))
        assertEquals(or1, or2)
        assertEquals(or1.hashCode(), or2.hashCode())
        // order is significant in a filter tree even if the logical result is the same
        assertNotEquals(or1, LdapFilter.Or(listOf(LdapFilter.Present("b"), LdapFilter.Present("a"))))
    }

    @Test
    fun authenticationComparesCredentialsStructurally() {
        assertValueSemantics(
            "Simple",
            Authentication.Simple("secret"),
            Authentication.Simple("secret"),
            Authentication.Simple("other"),
        )
        val sasl = Authentication.Sasl("DIGEST-MD5", byteArrayOf(1, 2))
        assertEquals(
            sasl,
            Authentication.Sasl("DIGEST-MD5", byteArrayOf(1, 2)),
            "Sasl must compare mechanism and creds",
        )
        assertEquals(sasl.hashCode(), Authentication.Sasl("DIGEST-MD5", byteArrayOf(1, 2)).hashCode())
        assertNotEquals(sasl, Authentication.Sasl("CRAM-MD5", byteArrayOf(1, 2)), "mechanism must participate")
        assertNotEquals(sasl, Authentication.Sasl("DIGEST-MD5", byteArrayOf(1, 3)), "credentials must participate")
        // absent credentials are not the same as empty ones
        assertNotEquals(Authentication.Sasl("EXTERNAL", null), Authentication.Sasl("EXTERNAL", ByteArray(0)))
        assertNotEquals(Authentication.Simple(""), Authentication.Simple("x"))
        assertEquals(Authentication.Simple(""), Authentication.Simple(""), "empty password = anonymous bind")
    }

    @Test
    fun modificationComparesOperationAndAttribute() {
        val m =
            Modification(
                operation = ChangeOperation.REPLACE,
                attribute = PartialAttribute("sn", listOf("X".encodeToByteArray())),
            )
        assertEquals(
            m,
            Modification(
                operation = ChangeOperation.REPLACE,
                attribute = PartialAttribute("sn", listOf("X".encodeToByteArray())),
            ),
        )
        assertEquals(
            m.hashCode(),
            Modification(
                operation = ChangeOperation.REPLACE,
                attribute = PartialAttribute("sn", listOf("X".encodeToByteArray())),
            ).hashCode(),
        )
        assertNotEquals(
            m,
            Modification(
                operation = ChangeOperation.DELETE,
                attribute = m.attribute,
            ),
            "operation must participate in equality",
        )
    }

    @Test
    fun requestOperationsCompareTheirPayloads() {
        val dn = "uid=u,dc=example,dc=com"
        assertEquals(
            LdapProtocolOp.BindRequest(version = 3, name = dn, authentication = Authentication.Simple("p")),
            LdapProtocolOp.BindRequest(version = 3, name = dn, authentication = Authentication.Simple("p")),
        )
        assertNotEquals(
            LdapProtocolOp.BindRequest(version = 3, name = dn, authentication = Authentication.Simple("p")),
            LdapProtocolOp.BindRequest(version = 3, name = dn, authentication = Authentication.Simple("q")),
            "credentials must participate in BindRequest equality",
        )
        assertNotEquals(
            LdapProtocolOp.BindRequest(version = 3, name = dn, authentication = Authentication.Simple("p")),
            LdapProtocolOp.BindRequest(version = 2, name = dn, authentication = Authentication.Simple("p")),
            "LDAP version must participate in BindRequest equality",
        )

        fun search(
            base: String,
            sizeLimit: Int,
        ) = LdapProtocolOp.SearchRequest(
            baseDn = base,
            scope = SearchScope.SINGLE_LEVEL,
            derefAliases = DerefAliases.NEVER_DEREF_ALIASES,
            sizeLimit = sizeLimit,
            timeLimit = 0,
            typesOnly = false,
            filter = LdapFilter.Present("uid"),
            attributes = listOf("uid"),
        )
        assertEquals(search(dn, 0), search(dn, 0), "equal search requests must compare equal")
        assertEquals(search(dn, 0).hashCode(), search(dn, 0).hashCode())
        assertNotEquals(search(dn, 0), search(dn, 10), "sizeLimit must participate in equality")
        assertNotEquals(search(dn, 0), search("dc=other", 0), "base DN must participate in equality")

        assertEquals(LdapProtocolOp.DelRequest(dn), LdapProtocolOp.DelRequest(dn))
        assertNotEquals(LdapProtocolOp.DelRequest(dn), LdapProtocolOp.DelRequest("cn=other"))
        assertEquals(LdapProtocolOp.UnbindRequest, LdapProtocolOp.UnbindRequest)
    }

    @Test
    fun responseOperationsCompareResultAndCredentials() {
        val ok = LdapProtocolOp.BindResponse(LdapResult(ResultCode.SUCCESS, "", ""))
        assertEquals(ok, LdapProtocolOp.BindResponse(LdapResult(ResultCode.SUCCESS, "", "")))
        assertEquals(ok.hashCode(), LdapProtocolOp.BindResponse(LdapResult(ResultCode.SUCCESS, "", "")).hashCode())
        assertNotEquals(
            ok,
            LdapProtocolOp
                .BindResponse(result = LdapResult(ResultCode.SUCCESS, "", ""), serverSaslCreds = byteArrayOf(1)),
            "serverSaslCreds must participate in equality",
        )
        assertNotEquals(ok, LdapProtocolOp.BindResponse(LdapResult(ResultCode.INVALID_CREDENTIALS, "", "")))

        val withReferral = LdapResult(ResultCode.REFERRAL, referrals = listOf("ldap://other.example.com/dc=example"))
        assertEquals(
            withReferral,
            LdapResult(ResultCode.REFERRAL, referrals = listOf("ldap://other.example.com/dc=example")),
        )
        assertNotEquals(withReferral, LdapResult(ResultCode.REFERRAL), "referrals must participate in equality")
    }

    @Test
    fun wholeMessageRoundTripsIntoAnEqualMessage() {
        // Now that the operations carry value equality, a round trip can be asserted as a whole
        // object instead of field by field. This is the strongest form the in-process test can
        // take: any field the decoder drops or mis-orders shows up here as an inequality.
        val messages =
            listOf(
                LdapMessage(1, LdapProtocolOp
                    .BindRequest(version = 3, name = "", authentication = Authentication.Simple(""))),
                LdapMessage(
                    2,
                    LdapProtocolOp.BindResponse(
                        result = LdapResult(ResultCode.SUCCESS, "cn=m", "ok"),
                        serverSaslCreds = byteArrayOf(9, 8, 7),
                    ),
                ),
                LdapMessage(3, LdapProtocolOp.UnbindRequest),
                LdapMessage(
                    4,
                    LdapProtocolOp.SearchRequest(
                        baseDn = "ou=people,dc=example,dc=com",
                        scope = SearchScope.WHOLE_SUBTREE,
                        derefAliases = DerefAliases.DERE_IN_SEARCHING,
                        sizeLimit = 500,
                        timeLimit = 30,
                        typesOnly = true,
                        filter = LdapFilter.Or(
                            listOf(
                                LdapFilter.EqualityMatch("uid", "alice".encodeToByteArray()),
                                LdapFilter.Substring("cn", initial = "Al", any = listOf("ic"), final = "e"),
                                LdapFilter.Present("mail"),
                                LdapFilter.Not(LdapFilter.GreaterOrEqual("age", "30".encodeToByteArray())),
                            ),
                        ),
                        attributes = listOf("uid", "mail", "cn"),
                    ),
                ),
                LdapMessage(
                    5,
                    LdapProtocolOp.SearchResultEntry(
                        objectName = "uid=alice,ou=people,dc=example,dc=com",
                        attributes =
                            listOf(
                                PartialAttribute("uid", listOf("alice".encodeToByteArray())),
                                PartialAttribute("mail", listOf("a@example.com".encodeToByteArray(), "al@example.com"
                                    .encodeToByteArray())),
                            ),
                    ),
                ),
                LdapMessage(6, LdapProtocolOp
                    .SearchResultDone(LdapResult(ResultCode.SUCCESS, "", "", listOf("ldap://h2/dc=x")))),
                LdapMessage(
                    7,
                    LdapProtocolOp.ModifyRequest(
                        dn = "cn=b",
                        changes =
                            listOf(
                                Modification(
                                    ChangeOperation.ADD,
                                    PartialAttribute("sn", listOf("X".encodeToByteArray())),
                                ),
                                Modification(ChangeOperation.DELETE, PartialAttribute("seeAlso", emptyList())),
                            ),
                    ),
                ),
                LdapMessage(8, LdapProtocolOp
                    .AddRequest("cn=n", listOf(PartialAttribute("objectClass", listOf("person".encodeToByteArray()))))),
                LdapMessage(9, LdapProtocolOp.DelRequest("uid=zed,dc=example,dc=com")),
                LdapMessage(10, LdapProtocolOp
                    .ModifyDNRequest("cn=old", newRdn = "cn=new", deleteOldRdn = true, newSuperior = "ou=x")),
                LdapMessage(11, LdapProtocolOp.ModifyDNRequest("cn=old2", newRdn = "cn=old2", deleteOldRdn = false)),
                LdapMessage(12, LdapProtocolOp.CompareRequest("cn=c", "sn", "V".encodeToByteArray())),
                LdapMessage(13, LdapProtocolOp.SearchResultReference(listOf("ldap://h1/dc=a", "ldap://h2/dc=b"))),
                LdapMessage(14, LdapProtocolOp.AbandonRequest(targetMessageId = 12345)),
                LdapMessage(
                    15,
                    LdapProtocolOp.ExtendedRequest("1.3.6.1.4.1.4203.1.11.3", byteArrayOf(1, 2, 3)),
                    controls =
                        listOf(
                            Control("1.2.840.113556.1.4.319", critical = false, value = byteArrayOf(0x30, 0x03)),
                        ),
                ),
            )

        for (original in messages) {
            val decoded = LdapMessage.decode(original.encode())
            val opName = original.op::class.simpleName
            assertEquals(original, decoded, "message ${original.messageId} ($opName) must survive a round trip")
            assertEquals(
                original.hashCode(),
                decoded.hashCode(),
                "equal messages must hash alike: ${original.messageId}",
            )
        }
    }

    @Test
    fun wholeMessageComparesOperationsAndControlsTogether() {
        fun msg(
            cookie: String,
        ) = LdapMessage(
            messageId = 42,
            op = LdapProtocolOp.SearchRequest(
                baseDn = "dc=e",
                scope = SearchScope.SINGLE_LEVEL,
                derefAliases = DerefAliases.DERE_IN_SEARCHING,
                sizeLimit = 100,
                timeLimit = 10,
                typesOnly = false,
                filter = LdapFilter.EqualityMatch("uid", "u".encodeToByteArray()),
                attributes = listOf("uid"),
            ),
            controls = listOf(Control(cookie, critical = false)),
        )
        assertEquals(msg("a"), msg("a"))
        assertEquals(msg("a").hashCode(), msg("a").hashCode())
        assertNotEquals(msg("a"), msg("b"), "controls must participate in message equality")
        assertNotEquals(msg("a"), LdapMessage(messageId = 43, op = msg("a").op), "messageId must participate")
    }
}
