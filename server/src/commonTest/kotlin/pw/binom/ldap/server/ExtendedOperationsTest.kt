package pw.binom.ldap.server

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.runBlocking
import pw.binom.ldap.asn1.BerTag
import pw.binom.ldap.asn1.BerWriter
import pw.binom.ldap.domain.control.ServerSideSort
import pw.binom.ldap.io.LdapFraming
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * The pieces the protocol engine exposes to the server: sort-control decoding, the extended
 * operation values, and the framing size limit. Wire-level behaviour of the same features is
 * covered by [LdapServerExtendedTest].
 */
class ExtendedOperationsTest {

    @Test
    fun sortKeysRoundTrip() {
        val control = ServerSideSort.requestOf(
            listOf(
                ServerSideSort.Key("sn"),
                ServerSideSort.Key("uid", reverse = true),
            ),
        )
        val keys = ExtendedOperations.sortKeys(control)
        assertEquals(listOf("sn", "uid"), keys.map { it.attributeType })
        assertEquals(listOf(false, true), keys.map { it.reverse })
    }

    @Test
    fun sortControlWithoutValueYieldsNoKeys() {
        assertEquals(emptyList(), ExtendedOperations.sortKeys(pw.binom.ldap.protocol
            .Control(ServerSideSort.OID)))
    }

    @Test
    fun passwordModifyRequestParsesAllThreeFields() {
        val value = BerWriter.encode {
            writeSequence {
                writeTagged(BerTag.contextSpecific(0, constructed = false)) {
                    writeRawBytes("uid=bob,dc=example,dc=org".encodeToByteArray())
                }
                writeTagged(BerTag.contextSpecific(1, constructed = false)) {
                    writeRawBytes("old".encodeToByteArray())
                }
                writeTagged(BerTag.contextSpecific(2, constructed = false)) {
                    writeRawBytes("new".encodeToByteArray())
                }
            }
        }
        val request = ExtendedOperations.parsePasswordModify(value)
        assertEquals("uid=bob,dc=example,dc=org", request.userIdentity)
        assertEquals("old", request.oldPassword)
        assertEquals("new", request.newPassword)
    }

    @Test
    fun passwordModifyRequestMayBeEmpty() {
        val request = ExtendedOperations.parsePasswordModify(null)
        assertEquals(null, request.userIdentity)
        assertEquals(null, request.newPassword)
    }

    @Test
    fun generatedPasswordIsEncodedInResponseValue() {
        val bytes = ExtendedOperations.passwordModifyResponseValue("s3cret")
        // RFC 3062: PasswdModifyResponseValue ::= SEQUENCE { genPasswd [0] OCTET STRING OPTIONAL }
        val generated = pw.binom.ldap.asn1.BerReader.of(bytes).seq {
            readTypedBytes(BerTag.contextSpecific(0, constructed = false))
        }
        assertEquals("s3cret", generated.decodeToString())
    }

    @Test
    fun whoAmIValueUsesTheAuthzIdSyntax() {
        assertEquals("authzid:", ExtendedOperations.whoAmIValue(null).decodeToString())
        assertEquals(
            "authzid:dn:uid=bob",
            ExtendedOperations.whoAmIValue("uid=bob").decodeToString(),
        )
    }

    @Test
    fun authzIdDnExtractionHandlesBothForms() {
        assertEquals("uid=bob", ExtendedOperations.authzIdToDn("dn:uid=bob"))
        assertEquals("uid=bob", ExtendedOperations.authzIdToDn("uid=bob"))
        assertEquals(null, ExtendedOperations.authzIdToDn(""))
    }

    @Test
    fun oversizeFrameIsRejectedWithoutReadingTheBody() = runBlocking {
        val channel = ByteChannel()
        val header = byteArrayOf(0x30, 0x82.toByte(), 0xFF.toByte(), 0xFF.toByte()) // SEQUENCE announcing 65535 bytes
        channel.writeFully(header, 0, header.size)
        channel.close()
        val x = assertFailsWith<IllegalArgumentException> {
            LdapFraming.read(channel, maxMessageSize = 16)
        }
        assertEquals(true, x.message?.contains("bytes") == true, "message was: ${x.message}")
    }
}
