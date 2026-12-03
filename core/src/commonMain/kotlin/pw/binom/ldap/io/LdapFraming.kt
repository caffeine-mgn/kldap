package pw.binom.ldap.io

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readByte
import io.ktor.utils.io.writeFully
import pw.binom.ldap.protocol.LdapMessage

/**
 * BER framing of LDAP messages over ktor-io channels — the wire codec both a
 * client and a server need: read one [LdapMessage] at a time from a byte stream,
 * write one back.
 *
 * The LDAP message envelope is `SEQUENCE { ... }` (RFC 4511 §4.4). [read] consumes
 * the tag/length prefix, buffers the body and hands it to [LdapMessage.decode];
 * [write] encodes the whole message and flushes it, so one call emits exactly one
 * protocol message.
 */
public object LdapFraming {
    /**
     * Hard ceiling on one LDAP message body. A peer announces its own length in the BER
     * prefix, so without a limit a four-byte header can make the reader allocate gigabytes.
     * 16 MiB is far above any real directory PDU and far below an allocation that hurts.
     */
    public const val MAX_MESSAGE_SIZE: Int = 16 * 1024 * 1024

    /**
     * Reads one full LDAP message (tag + length + body) from [input] and decodes it.
     * Throws if the leading tag is not 0x30 (the LDAPMessage SEQUENCE), if the announced
     * length exceeds [maxMessageSize], or if the stream ends mid-message.
     */
    public suspend fun read(
        input: ByteReadChannel,
        maxMessageSize: Int = MAX_MESSAGE_SIZE,
    ): LdapMessage {
        val tag = input.readByte()
        require(tag == 0x30.toByte()) {
            val t = tag.toInt() and 0xFF
            val hi = (t ushr 4) and 0x0F
            val lo = t and 0x0F
            val hex = charArrayOf(
                if (hi < 10) ('0' + hi) else ('a' + hi - 10),
                if (lo < 10) ('0' + lo) else ('a' + lo - 10),
            ).concatToString()
            "Expected LDAPMessage SEQUENCE tag 0x30, got 0x$hex"
        }
        val length = readBerLength(input)
        require(length in 0..maxMessageSize) {
            "LDAP message length $length exceeds the limit of $maxMessageSize bytes"
        }
        val body = ByteArray(length)
        readFully(input, body, 0, length)

        // Reassemble the full SEQUENCE (tag + length + body) so that the
        // BerReader-based decoder can process it.
        val full = ByteArray(1 + berLengthByteCount(length) + length)
        full[0] = tag
        writeBerLength(full, 1, length)
        body.copyInto(full, 1 + berLengthByteCount(length))
        return LdapMessage.decode(full)
    }

    /** Encodes [message] and writes exactly one frame to [output], flushing at the end. */
    public suspend fun write(
        output: ByteWriteChannel,
        message: LdapMessage,
    ) {
        val bytes = message.encode()
        output.writeFully(bytes, 0, bytes.size)
        output.flush()
    }

    /**
     * BER length octet(s) reader — short and long form. Rejects the
     * indefinite form (0x80): LDAP servers and clients both use definite lengths.
     */
    private suspend fun readBerLength(input: ByteReadChannel): Int {
        val first = input.readByte().toInt() and 0xFF
        if ((first and 0x80) == 0) return first
        val count = first and 0x7F
        require(count != 0) {
            "Indefinite BER length (0x80) is not supported; LDAP never emits it"
        }
        require(count in 1..4) { "BER length too long: $count bytes" }
        var length = 0
        for (i in 0 until count) {
            length = (length shl 8) or (input.readByte().toInt() and 0xFF)
        }
        return length
    }

    private fun berLengthByteCount(length: Int): Int = when {
        length < 0x80 -> 1
        length < 0x100 -> 2
        length < 0x10000 -> 3
        else -> 4
    }

    private fun writeBerLength(out: ByteArray, offset: Int, length: Int) {
        when {
            length < 0x80 -> out[offset] = length.toByte()
            length < 0x100 -> {
                out[offset] = 0x81.toByte()
                out[offset + 1] = length.toByte()
            }
            length < 0x10000 -> {
                out[offset] = 0x82.toByte()
                out[offset + 1] = (length ushr 8).toByte()
                out[offset + 2] = length.toByte()
            }
            else -> {
                out[offset] = 0x83.toByte()
                out[offset + 1] = (length ushr 16).toByte()
                out[offset + 2] = (length ushr 8).toByte()
                out[offset + 3] = length.toByte()
            }
        }
    }

    private suspend fun readFully(input: ByteReadChannel, dst: ByteArray, offset: Int, length: Int) {
        var read = 0
        while (read < length) {
            val n = input.readAvailable(dst, offset + read, length - read)
            if (n < 0) {
                throw LdapEndOfStreamException(
                    "Channel closed mid-message: expected $length bytes, got $read",
                )
            }
            if (n == 0) {
                throw LdapEndOfStreamException(
                    "Channel returned 0 bytes mid-read: expected $length total, got $read",
                )
            }
            read += n
        }
    }
}
