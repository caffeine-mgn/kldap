package pw.binom.ldap.protocol

import pw.binom.ldap.asn1.BerReader
import pw.binom.ldap.asn1.BerTag
import pw.binom.ldap.asn1.BerWriter

/**
 * An LDAP control (RFC 4511 §4.1.11):
 *
 * ```
 * Control ::= SEQUENCE {
 *      controlType    LDAPOID,           -- OCTET STRING, dotted-decimal ASCII
 *      criticality    BOOLEAN DEFAULT FALSE,
 *      controlValue   OCTET STRING OPTIONAL }
 * ```
 *
 * @param type Dotted-decimal OID identifying the control (e.g.
 *   `1.2.840.113556.1.4.319` for Simple Paged Results).
 * @param critical When `true` the server must refuse the operation if it does
 *   not support this control; `false` (the BER default) allows it to be ignored.
 * @param value Operation-specific control payload; written only when non-null.
 */
public class Control(
    public val type: String,
    public val critical: Boolean = false,
    public val value: ByteArray? = null,
) {
    override fun equals(other: Any?): Boolean =
        other is Control &&
            type == other.type &&
            critical == other.critical &&
            (value?.contentEquals(other.value) ?: (other.value == null))

    override fun hashCode(): Int =
        type.hashCode() * 31 + critical.hashCode() * 31 + (value?.contentHashCode() ?: 0)

    override fun toString(): String =
        buildString {
            append(type)
            if (critical) append(" (critical)")
            if (value != null) append(" = ${value.size}B")
        }
}

internal fun BerWriter.writeControl(control: Control) {
    writeSequence {
        // controlType LDAPOID ::= OCTET STRING (RFC 4511 §4.1.8) carrying the
        // dotted-decimal OID as ASCII — NOT a universal OBJECT IDENTIFIER (0x06).
        writeOctetString(control.type.encodeToByteArray())
        // BER canonical form: criticality defaults to FALSE and is omitted;
        // controlValue is omitted when absent.
        if (control.critical) writeBoolean(true)
        if (control.value != null) writeOctetString(control.value)
    }
}

internal fun BerReader.readControl(): Control {
    if (source.exhausted()) error("Cannot read Control from exhausted source")
    return seq {
        // controlType: OCTET STRING per RFC. A real OBJECT IDENTIFIER (0x06) is
        // tolerated too — some servers and older encoders emit that tag.
        val oid =
            when (peekTag()) {
                BerTag.OCTET_STRING -> readOctetString().decodeToString()
                BerTag.OBJECT_IDENTIFIER -> readOid()
                else ->
                    error("Expected OCTET STRING or OBJECT IDENTIFIER as controlType, got ${peekTag()}")
            }
        var critical = false
        var value: ByteArray? = null
        if (!source.exhausted()) {
            when (peekTag()) {
                BerTag.BOOLEAN -> {
                    critical = readBoolean()
                    if (!source.exhausted()) {
                        value = readOctetString()
                    }
                }
                BerTag.OCTET_STRING -> {
                    value = readOctetString()
                }
                else -> {
                    error("Expected BOOLEAN or OCTET STRING in Control after OID, got ${peekTag()}")
                }
            }
        }
        Control(oid, critical, value)
    }
}
