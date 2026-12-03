package pw.binom.ldap.domain

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals

class LdapUuidTest {

    @Test
    fun parseAndFormatCanonical() {
        val text = "ac60034b-3498-11ed-a50d-919b4b1a5ec0"
        val uuid = LdapUuid.parse(text)
        assertEquals(text, uuid.toString())
        // Known-correct byte layout (RFC 4122 wire order, MSB first).
        val hex = uuid.bytes.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
        assertEquals("ac60034b349811eda50d919b4b1a5ec0", hex)
    }

    @Test
    fun roundTripBytesToTextToBytes() {
        val raw = ByteArray(16) { (it * 17 + 3).toByte() }
        val uuid = LdapUuid.fromBytes(raw)
        assertContentEquals(raw, uuid.bytes)
        assertEquals(uuid, LdapUuid.parse(uuid.toString()))
    }

    @Test
    fun equalityIsByteEquality() {
        assertEquals(LdapUuid.parse("00000000-0000-4000-8000-000000000000"), LdapUuid
            .parse("00000000-0000-4000-8000-000000000000"))
        assertEquals(
            LdapUuid.parse("00000000-0000-4000-8000-000000000000").hashCode(),
            LdapUuid.parse("00000000-0000-4000-8000-000000000000").hashCode(),
        )
        assertNotEquals(
            LdapUuid.parse("00000000-0000-4000-8000-000000000000"),
            LdapUuid.parse("00000000-0000-4000-8000-000000000001"),
        )
    }

    @Test
    fun parseRejectsBadForms() {
        val rejected =
            listOf(
                "ac60034b349811eda50d919b4b1a5ec0", // no dashes
                "ac60034b-3498-11ed-a50d-919b4b1a5ec", // one char short
                "ac60034b-3498-11ed-a50d-919b4b1a5ecZ", // not hex
                "ac60034b?3498-11ed-a50d-919b4b1a5ec0", // dash out of place
            )
        for (text in rejected) {
            assertFailsWith<IllegalArgumentException>("'$text' must be rejected") { LdapUuid.parse(text) }
        }
        assertFailsWith<IllegalArgumentException> { LdapUuid.fromBytes(ByteArray(15)) }
        assertFailsWith<IllegalArgumentException> { LdapUuid.fromBytes(ByteArray(17)) }
    }

    @Test
    fun randomProducesVersion4VariantAndUnique() {
        val seen = HashSet<LdapUuid>()
        for (i in 0 until 200) {
            val u = LdapUuid.random(Random(i.toLong()))
            val b = u.bytes
            assertEquals(4, b[6].toInt() and 0xF0 shr 4, "version bits")
            assertEquals(0b10, b[8].toInt() and 0xC0 shr 6, "variant bits")
            assertEquals(u, LdapUuid.parse(u.toString()))
            seen += u
        }
        assertEquals(200, seen.size, "random UUIDs must not collide")
    }

    @Test
    fun uppercaseTextIsAcceptedByCanonicalRuleCheck() {
        // Canonical form is lowercase; uppercase must still parse (RFC 4122 §4.1.2
        // text syntax is case-insensitive in practice, and LDAP displays vary).
        val upper = "AC60034B-3498-11ED-A50D-919B4B1A5EC0"
        val parsed = LdapUuid.parse(upper)
        assertEquals(upper.lowercase(), parsed.toString())
    }
}
