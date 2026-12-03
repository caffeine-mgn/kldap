package pw.binom.ldap.domain

/**
 * A 128-bit UUID as LDAP/RFC 4533 use it.
 *
 * RFC 4533 §2.2 carries entryUUIDs on the wire as **16 raw bytes** inside an
 * OCTET STRING (not the 36-character hyphenated text), so this type stores the
 * bytes and offers both forms:
 *
 * - [bytes] — the 16 octets for BER payloads (RFC 4533 controls, syncIdSet sets);
 * - [toString] — canonical lowercase `8-4-4-4-12` text, as `entryUUID` attribute
 *   values are conventionally displayed.
 *
 * Instances are immutable; equality is byte equality.
 */
public class LdapUuid private constructor(
    /** The 16 raw octets, most-significant byte first (RFC 4122 §4.1.1 wire order). */
    public val bytes: ByteArray,
) {
    /** Canonical text form, e.g. `ac60034b-3498-11ed-a50d-919b4b1a5ec0`. */
    override fun toString(): String = buildString(36) {
        for (i in bytes.indices) {
            if (i == 4 || i == 6 || i == 8 || i == 10) append('-')
            val v = bytes[i].toInt() and 0xFF
            append(HEX[dv(v)])
            append(HEX[v and 0x0F])
        }
    }

    override fun equals(other: Any?): Boolean = other is LdapUuid && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = bytes.contentHashCode()

    public companion object {
        private const val HEX = "0123456789abcdef"

        private fun dv(
            v: Int,
        ): Int = v ushr 4

        /**
         * Parses the canonical `8-4-4-4-12` text, case-insensitive. Dashless forms
         * (compact hex, urn:uuid without dashes) are NOT accepted: LDAP attribute
         * values and reference implementations use the dashed canonical form.
         *
         * @throws IllegalArgumentException when [text] is not a canonical UUID.
         */
        public fun parse(text: String): LdapUuid {
            require(text.length == 36) { "UUID must be 36 chars (canonical form), got '$text'" }
            val out = ByteArray(16)
            var bi = 0
            var i = 0
            while (i < 36) {
                if (i == 8 || i == 13 || i == 18 || i == 23) {
                    require(text[i] == '-') { "UUID dash expected at $i in '$text'" }
                    i++
                    continue
                }
                val hi = digit(text[i], i, text)
                val lo = digit(text[i + 1], i + 1, text)
                out[bi++] = ((hi shl 4) or lo).toByte()
                i += 2
            }
            return LdapUuid(out)
        }

        private fun digit(
            c: Char,
            at: Int,
            whole: String,
        ): Int = when (c) {
            in '0'..'9' -> c - '0'
            in 'a'..'f' -> c - 'a' + 10
            in 'A'..'F' -> c - 'A' + 10
            else -> throw IllegalArgumentException("bad hex char '$c' at $at in UUID '$whole'")
        }

        /**
         * Wraps 16 raw [bytes] as used on the wire by RFC 4533 controls.
         *
         * @throws IllegalArgumentException when [bytes] has a length other than 16.
         */
        public fun fromBytes(bytes: ByteArray): LdapUuid {
            require(bytes.size == 16) { "UUID is 16 bytes, got ${bytes.size}" }
            return LdapUuid(bytes.copyOf())
        }

        /** Generates a random (version 4, variant 10xx) UUID. */
        public fun random(
            random: kotlin.random.Random = kotlin.random.Random.Default,
        ): LdapUuid {
            val b = ByteArray(16)
            random.nextBytes(b)
            b[6] = ((b[6].toInt() and 0x0F) or 0x40).toByte() // version 4
            b[8] = ((b[8].toInt() and 0x3F) or 0x80).toByte() // RFC 4122 variant
            return LdapUuid(b)
        }
    }
}
