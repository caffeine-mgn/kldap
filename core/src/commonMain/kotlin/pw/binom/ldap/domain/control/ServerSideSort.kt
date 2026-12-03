package pw.binom.ldap.domain.control

import kotlinx.io.readByteArray
import pw.binom.ldap.asn1.BerReader
import pw.binom.ldap.asn1.BerTag
import pw.binom.ldap.asn1.BerWriter
import pw.binom.ldap.protocol.Control

/**
 * RFC 2891 — Server Side Sorting Control.
 *
 * The control value is the BER encoding of:
 * ```
 * SEQUENCE {
 *     sortKeyList SEQUENCE OF SEQUENCE {
 *         attributeType   LDAPOID,
 *         orderingRule    [0] MatchingRuleId OPTIONAL,
 *         reverseOrder    [1] BOOLEAN DEFAULT FALSE
 *     }
 * }
 * ```
 *
 * Usage:
 * ```kotlin
 * ldap.searchAll(
 *     baseDn = ...,
 *     filter = ...,
 *     controls = listOf(ServerSideSort.sort("sn")),
 * )
 * ```
 */
public object ServerSideSort {
    public const val OID: String = "1.2.840.113556.1.4.473"

    /** One sort key of a sort request. */
    public class Key(
        public val attributeType: String,
        public val orderingRule: String? = null,
        public val reverse: Boolean = false,
    ) {
        override fun equals(other: Any?): Boolean =
            other is Key &&
                attributeType == other.attributeType &&
                orderingRule == other.orderingRule &&
                reverse == other.reverse

        override fun hashCode(): Int =
            attributeType.hashCode() * 31 + (orderingRule?.hashCode() ?: 0) * 31 + reverse.hashCode()

        override fun toString(): String = "Key($attributeType${if (reverse) " desc" else ""})"
    }

    public fun sort(
        attributeType: String,
        reverse: Boolean = false,
        critical: Boolean = false,
    ): Control = requestOf(listOf(Key(attributeType, reverse = reverse)), critical)

    /** Builds the control from already-prepared [keys]. */
    public fun requestOf(
        keys: List<Key>,
        critical: Boolean = false,
    ): Control {
        val (writer, buffer) = BerWriter.create()
        writer.writeSequence {
            writeSequence {
                for (k in keys) {
                    writeSequence {
                        writeLdapString(k.attributeType)
                        k.orderingRule?.let { rule ->
                            writeTagged(BerTag.contextSpecific(0, constructed = false)) {
                                writeRawBytes(rule.encodeToByteArray())
                            }
                        }
                        if (k.reverse) {
                            writeTagged(BerTag.contextSpecific(1, constructed = false)) {
                                writeRawBytes(byteArrayOf(0xFF.toByte()))
                            }
                        }
                    }
                }
            }
        }
        return Control(OID, critical, buffer.readByteArray())
    }

    /**
     * Decodes a sort control value into its keys — the server-side counterpart of [sort].
     * Malformed or empty input yields an empty list rather than throwing: a bogus control
     * must not take the connection down.
     */
    public fun parseKeys(value: ByteArray?): List<Key> {
        if (value == null || value.isEmpty()) return emptyList()
        return runCatching {
            BerReader.of(value).seq {
                val out = ArrayList<Key>()
                if (!hasMore()) return@seq out
                seq {
                    while (hasMore()) {
                        seq {
                            val attributeType = readLdapString()
                            var orderingRule: String? = null
                            var reverse = false
                            while (hasMore()) {
                                when (peekTag()) {
                                    BerTag.contextSpecific(0, constructed = false) ->
                                        orderingRule =
                                            readTypedBytes(BerTag.contextSpecific(0, constructed = false))
                                                .decodeToString()
                                    BerTag.contextSpecific(1, constructed = false) ->
                                        reverse = readTypedBytes(BerTag.contextSpecific(1, constructed = false))
                                            .any { it.toInt() != 0 }
                                    else -> skipElement()
                                }
                            }
                            out += Key(attributeType, orderingRule, reverse)
                        }
                    }
                }
                out
            }
        }.getOrDefault(emptyList())
    }
}
