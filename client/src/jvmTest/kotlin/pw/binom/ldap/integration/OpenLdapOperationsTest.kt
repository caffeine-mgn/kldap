package pw.binom.ldap.integration

import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import pw.binom.ldap.client.LdapClient
import pw.binom.ldap.client.LdapResponse
import pw.binom.ldap.client.firstString
import pw.binom.ldap.protocol.Authentication
import pw.binom.ldap.protocol.ChangeOperation
import pw.binom.ldap.protocol.Control
import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.Modification
import pw.binom.ldap.protocol.PartialAttribute
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope
import pw.binom.ldap.transport.LdapConnectionConfig
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * End-to-end tests of every protocol op against a real OpenLDAP server.
 *
 * These exist because round-tripping in-process cannot catch the codec bugs that broke
 * interoperability: `[APPLICATION n]` values wrapped in a redundant SEQUENCE, context tags
 * marked constructed when the underlying type is primitive (`DelRequest`, `newSuperior`,
 * `AbandonRequest`), `controlType` emitted as OBJECT IDENTIFIER instead of OCTET STRING, and
 * referrals read greedily over `serverSaslCreds`. All of that re-decodes happily with our own
 * decoder and is rejected by a real server.
 *
 * Part of the `integrationTest` goal; excluded from `check` by the `@Tag` on the class:
 * ```
 * DOCKER_HOST=unix:///run/podman/podman.sock ./gradlew integrationTest
 * ```
 */
@Tag("integration")
class OpenLdapOperationsTest {

    private fun <R> withClient(
        container: OpenLdapContainer,
        block: suspend (LdapClient) -> R,
    ): R =
        runBlocking {
            val client =
                LdapClient.connect(
                    LdapConnectionConfig().apply {
                        host = container.containerHost
                        port = container.ldapPort
                    },
                )
            try {
                block(client)
            } finally {
                client.close()
            }
        }

    /** Adds an inetOrgPerson with a password under the users OU. */
    private suspend fun addPerson(
        client: LdapClient,
        container: OpenLdapContainer,
        uid: String,
        surname: String = "Doe",
    ) {
        val res =
            client.add(
                dn = container.userDnOf(uid),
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
                        PartialAttribute("cn", listOf("$uid $surname".encodeToByteArray())),
                        PartialAttribute("sn", listOf(surname.encodeToByteArray())),
                        PartialAttribute("uid", listOf(uid.encodeToByteArray())),
                        PartialAttribute("userPassword", listOf("secret".encodeToByteArray())),
                    ),
            )
        assertEquals(ResultCode.SUCCESS, res.resultCode(), "add uid=$uid")
    }

    @Test
    fun anonymousBindSucceeds() {
        OpenLdapContainer.started().use { c ->
            val r = withClient(c) { it.bind("", Authentication.Simple("")) }
            assertEquals(ResultCode.SUCCESS, r.resultCode())
        }
    }

    @Test
    fun compareTrueAndFalseAgainstStoredAttribute() {
        // CompareRequest ::= [APPLICATION 14] SEQUENCE { LDAPDN, ava }. `ava` is a NAMED
        // AttributeValueAssertion, so its inner SEQUENCE tag must survive. Marked implicit
        // (the mistake made for Filter's anonymous CHOICE alternatives) and the server answers
        // protocolError instead of compareTrue.
        OpenLdapContainer.started().use { c ->
            withClient(c) { client ->
                client.bind(c.adminDn, Authentication.Simple(c.adminPassword))
                addPerson(client, c, "cmpuser")
                val dn = c.userDnOf("cmpuser")

                assertEquals(ResultCode.COMPARE_TRUE, client.compare(dn, "sn", "Doe".encodeToByteArray()).resultCode())
                assertEquals(
                    ResultCode.COMPARE_FALSE,
                    client.compare(dn, "sn", "Nope".encodeToByteArray()).resultCode(),
                )
            }
        }
    }

    @Test
    fun modifyReplaceThenVerify() {
        // ModifyRequest nests SEQUENCE OF modification, each SEQUENCE { ENUMERATED, Attribute }.
        OpenLdapContainer.started().use { c ->
            withClient(c) { client ->
                client.bind(c.adminDn, Authentication.Simple(c.adminPassword))
                addPerson(client, c, "moduser")
                val dn = c.userDnOf("moduser")

                val mod =
                    client.modify(
                        dn,
                        listOf(
                            Modification(
                                operation = ChangeOperation.REPLACE,
                                attribute = PartialAttribute("sn", listOf("Roe".encodeToByteArray())),
                            ),
                        ),
                    )
                assertEquals(ResultCode.SUCCESS, mod.resultCode())
                assertEquals("Roe", client
                    .searchOne(dn, SearchScope.BASE_OBJECT, LdapFilter.Present("uid"))
                    ?.op
                    ?.firstString("sn"))
            }
        }
    }

    @Test
    fun modifyDnRenameInPlace() {
        // Without newSuperior the [0] element must be absent altogether.
        OpenLdapContainer.started().use { c ->
            withClient(c) { client ->
                client.bind(c.adminDn, Authentication.Simple(c.adminPassword))
                addPerson(client, c, "renuser")
                val old = c.userDnOf("renuser")

                assertEquals(ResultCode.SUCCESS, client.modifyDn(old, "uid=renuser2", deleteOldRdn = true).resultCode())
                assertNull(
                    client.searchOne(old, SearchScope.BASE_OBJECT, LdapFilter.Present("uid")),
                    "old DN must be gone",
                )
                assertNotNull(
                    client.searchOne(c.userDnOf("renuser2"), SearchScope.BASE_OBJECT, LdapFilter.Present("uid")),
                    "renamed entry must exist",
                )
            }
        }
    }

    @Test
    fun modifyDnWithNewSuperiorMovesEntry() {
        // newSuperior [0] LDAPDN is an implicit OCTET STRING: a PRIMITIVE context tag whose
        // contents are the raw DN bytes. Written constructed, or with a nested OCTET STRING TLV,
        // the server mis-reads the destination.
        OpenLdapContainer.started().use { c ->
            withClient(c) { client ->
                client.bind(c.adminDn, Authentication.Simple(c.adminPassword))

                val target = "ou=moved,${c.baseDn}"
                val mkOu =
                    client
                        .add(target, listOf(PartialAttribute("objectClass", listOf("organizationalUnit"
                            .encodeToByteArray()))))
                assertEquals(ResultCode.SUCCESS, mkOu.resultCode(), "create $target")

                addPerson(client, c, "mvuser")
                val src = c.userDnOf("mvuser")

                assertEquals(
                    ResultCode.SUCCESS,
                    client.modifyDn(src, "uid=mvuser", deleteOldRdn = true, newSuperior = target).resultCode(),
                    "move into $target",
                )
                val atNew = client.searchOne("uid=mvuser,$target", SearchScope.BASE_OBJECT, LdapFilter.Present("uid"))
                assertNotNull(atNew, "entry must be reachable under the new superior")
                assertEquals("uid=mvuser,$target", atNew.op.objectName)
                assertNull(
                    client.searchOne(src, SearchScope.BASE_OBJECT, LdapFilter.Present("uid")),
                    "old DN must be empty",
                )
            }
        }
    }

    @Test
    fun deleteRemovesEntry() {
        // DelRequest ::= [APPLICATION 10] LDAPDN — PRIMITIVE application tag (0x4A) whose
        // contents are the DN itself, not a SEQUENCE-wrapped string.
        OpenLdapContainer.started().use { c ->
            withClient(c) { client ->
                client.bind(c.adminDn, Authentication.Simple(c.adminPassword))
                addPerson(client, c, "deluser")
                val dn = c.userDnOf("deluser")

                assertEquals(ResultCode.SUCCESS, client.delete(dn).resultCode())
                assertNull(
                    client.searchOne(dn, SearchScope.BASE_OBJECT, LdapFilter.Present("uid")),
                    "entry must be gone",
                )
                assertEquals(
                    ResultCode.NO_SUCH_OBJECT,
                    client.delete(dn).resultCode(),
                    "second delete must report noSuchObject",
                )
            }
        }
    }

    @Test
    fun abandonDoesNotBreakTheConnection() {
        // AbandonRequest ::= [APPLICATION 16] MessageID — implicit INTEGER: primitive tag 0x50,
        // contents are only the two's-complement value. There is no response to check, so the
        // observable requirement is that the session keeps serving afterwards.
        OpenLdapContainer.started().use { c ->
            withClient(c) { client ->
                client.bind(c.adminDn, Authentication.Simple(c.adminPassword))
                addPerson(client, c, "abuser")

                client.abandon(messageId = 999_999)

                val found =
                    client.searchOne(
                        baseDn = c.usersBaseDn,
                        scope = SearchScope.SINGLE_LEVEL,
                        filter = LdapFilter.EqualityMatch("uid", "abuser".encodeToByteArray()),
                    )
                assertNotNull(found, "connection must still serve requests after abandon")
            }
        }
    }

    @Test
    fun unknownCriticalControlIsRefusedNotMisparsed() {
        // controlType ::= LDAPOID ::= OCTET STRING of dotted-decimal ASCII. Emitted as a
        // universal OBJECT IDENTIFIER (0x06) the server cannot even decode the Control and
        // answers protocolError(2); encoded correctly it recognises an unsupported OID and
        // refuses per criticality semantics with unavailableCriticalExtension(12).
        OpenLdapContainer.started().use { c ->
            withClient(c) { client ->
                client.bind(c.adminDn, Authentication.Simple(c.adminPassword))
                val events =
                    client.searchAll(
                        baseDn = c.usersBaseDn,
                        scope = SearchScope.SINGLE_LEVEL,
                        filter = LdapFilter.Present("uid"),
                        controls = listOf(Control("1.3.6.1.4.1.99999.1.2.3", critical = true)),
                    )
                val done = events.filterIsInstance<LdapResponse.Done>().single()
                assertEquals(
                    ResultCode.UNAVAILABLE_CRITICAL_EXTENSION,
                    done.resultCode(),
                    "an unsupported critical control must be refused as unsupported, not as a decoding error",
                )
            }
        }
    }

    @Test
    fun pagedControlRoundTripsThroughTheServer() {
        // The strongest control test: we send a paged-results control, the server decodes our
        // OID + criticality + controlValue, and returns ITS OWN control carrying a cookie,
        // which our decoder must read back and we must be able to send again.
        // OID 1.2.840.113556.1.4.319, controlValue = OCTET STRING { SEQUENCE { size INTEGER, cookie OCTET STRING } }.
        OpenLdapContainer.started().use { c ->
            withClient(c) { client ->
                client.bind(c.adminDn, Authentication.Simple(c.adminPassword))
                repeat(5) { i -> addPerson(client, c, "pg$i", surname = "Paged") }

                fun paged(cookie: ByteArray) =
                    Control(
                        type = "1.2.840.113556.1.4.319",
                        critical = false,
                        value = derPagedRequest(pageSize = 2, cookie = cookie),
                    )

                val first =
                    client.searchAll(
                        baseDn = c.usersBaseDn,
                        scope = SearchScope.SINGLE_LEVEL,
                        filter = LdapFilter.EqualityMatch("sn", "Paged".encodeToByteArray()),
                        attributes = listOf("uid"),
                        controls = listOf(paged(ByteArray(0))),
                    )
                assertEquals(
                    ResultCode.SUCCESS,
                    first.filterIsInstance<LdapResponse.Done>().single().resultCode(),
                    "server rejected our paged control",
                )
                val responseControl =
                    first
                        .flatMap { it.message.controls }
                        .firstOrNull { it.type == "1.2.840.113556.1.4.319" }
                assertNotNull(responseControl, "response control with the cookie must reach the caller")

                val cookie = derPagedCookie(responseControl.value!!)
                assertTrue(cookie.isNotEmpty(), "a non-final page must carry a cookie")

                val second =
                    client.searchAll(
                        baseDn = c.usersBaseDn,
                        scope = SearchScope.SINGLE_LEVEL,
                        filter = LdapFilter.EqualityMatch("sn", "Paged".encodeToByteArray()),
                        attributes = listOf("uid"),
                        controls = listOf(paged(cookie)),
                    )
                assertEquals(
                    ResultCode.SUCCESS,
                    second.filterIsInstance<LdapResponse.Done>().single().resultCode(),
                    "server rejected our cookie: ${second.filterIsInstance<LdapResponse.Done>().single().op.result.diagnosticMessage}",
                )
            }
        }
    }

    @Test
    fun fullUserLifecycle() {
        // bind → add → search → compare → bind as the user → delete, one session: the guard that
        // every application tag agrees with the server.
        OpenLdapContainer.started().use { c ->
            withClient(c) { client ->
                assertEquals(ResultCode.SUCCESS, client
                    .bind(c.adminDn, Authentication.Simple(c.adminPassword))
                    .resultCode())

                addPerson(client, c, "lifeuser", surname = "Smith")
                val dn = c.userDnOf("lifeuser")

                val entry =
                    client.searchOne(
                        c.usersBaseDn,
                        SearchScope.SINGLE_LEVEL,
                        LdapFilter.EqualityMatch("uid", "lifeuser".encodeToByteArray()),
                    )
                assertNotNull(entry)
                assertEquals(dn, entry.op.objectName)
                assertEquals("Smith", entry.op.firstString("sn"))
                assertTrue(entry.message.controls.isEmpty())

                assertEquals(
                    ResultCode.COMPARE_TRUE,
                    client.compare(dn, "sn", "Smith".encodeToByteArray()).resultCode(),
                )
                assertEquals(ResultCode.SUCCESS, client.bind(dn, Authentication.Simple("secret")).resultCode())
                assertNotNull(client.searchOne(dn, SearchScope.BASE_OBJECT, LdapFilter.Present("uid")))

                assertEquals(ResultCode.SUCCESS, client
                    .bind(c.adminDn, Authentication.Simple(c.adminPassword))
                    .resultCode())
                assertEquals(ResultCode.SUCCESS, client.delete(dn).resultCode())
            }
        }
    }

    @Test
    fun failedBindResetsTheSessionToUnauthenticated() {
        // RFC 4511 §4.1.6: a failed bind must drop the connection's authentication state.
        // slapd then refuses a write that the same session was allowed to do moments before
        // (reproduced with a hand-rolled BER client too, so it is server behaviour and not a
        // codec bug); re-binding restores access.
        OpenLdapContainer.started().use { c ->
            withClient(c) { client ->
                client.bind(c.adminDn, Authentication.Simple(c.adminPassword))
                addPerson(client, c, "failbind")
                val dn = c.userDnOf("failbind")

                assertEquals(
                    ResultCode.INVALID_CREDENTIALS,
                    client.bind(dn, Authentication.Simple("nope")).resultCode(),
                )
                assertEquals(ResultCode.STRONGER_AUTH_REQUIRED, client.delete(dn).resultCode())

                client.bind(c.adminDn, Authentication.Simple(c.adminPassword))
                assertEquals(ResultCode.SUCCESS, client.delete(dn).resultCode())
            }
        }
    }

    // ------------------------------------------------------------------
    // Minimal BER helpers for the paged-results controlValue
    // ------------------------------------------------------------------

    private fun derLen(
        n: Int,
    ): ByteArray =
        if (n < 0x80) {
            byteArrayOf(n.toByte())
        } else {
            val b = n.toBytesBigEndian()
            byteArrayOf((0x80 or b.size).toByte()) + b
        }

    private fun Int.toBytesBigEndian(): ByteArray {
        val bits = 32 - Integer.numberOfLeadingZeros(this)
        val len = ((bits + 7) / 8).coerceAtLeast(1)
        return ByteArray(len) { i -> (this shr (8 * (len - 1 - i))).toByte() }
    }

    private fun derTlv(
        tag: Int,
        body: ByteArray,
    ): ByteArray = byteArrayOf(tag.toByte()) + derLen(body.size) + body

    private fun derInteger(
        v: Int,
    ): ByteArray = derTlv(0x02, v.toBytesBigEndian())

    /**
     * The controlValue is an OCTET STRING whose CONTENTS are the DER
     * `SEQUENCE { size INTEGER, cookie OCTET STRING }`. The control TLV already supplies that
     * OCTET STRING, so wrapping the sequence in one more would produce
     * "paged results control could not be decoded".
     */
    private fun derPagedRequest(
        pageSize: Int,
        cookie: ByteArray,
    ): ByteArray = derTlv(0x30, derInteger(pageSize) + derTlv(0x04, cookie))

    /** Walks SEQUENCE { size INTEGER, cookie OCTET STRING } and returns the cookie bytes. */
    private fun derPagedCookie(
        value: ByteArray,
    ): ByteArray {
        val c = BerCursor(value)
        c.enter(0x30) // SEQUENCE: check the tag and stay inside it
        c.tlv(0x02) // size
        return c.tlv(0x04) // cookie
    }

    /** Minimal DER walker used to pick the cookie out of a control value. */
    private class BerCursor(
        private val bytes: ByteArray,
    ) {
        private var pos = 0

        private fun byte(): Int {
            require(pos < bytes.size) { "DER truncated at $pos of ${bytes.size}" }
            return bytes[pos++].toInt() and 0xFF
        }

        private fun length(): Int {
            val b = byte()
            if (b < 0x80) return b
            var v = 0
            repeat(b and 0x7F) { v = (v shl 8) or byte() }
            return v
        }

        fun tlv(
            expectedTag: Int,
        ): ByteArray {
            val tag = byte()
            require(tag == expectedTag) { "expected tag 0x${expectedTag.toString(16)}, got 0x${tag.toString(16)}" }
            val len = length()
            require(pos + len <= bytes.size) { "value of $len bytes runs past the end" }
            val v = bytes.copyOfRange(pos, pos + len)
            pos += len
            return v
        }

        /** Checks a constructed tag's header without stepping over its contents. */
        fun enter(
            expectedTag: Int,
        ) {
            val tag = byte()
            require(tag == expectedTag) { "expected tag 0x${expectedTag.toString(16)}, got 0x${tag.toString(16)}" }
            length()
        }
    }
}
