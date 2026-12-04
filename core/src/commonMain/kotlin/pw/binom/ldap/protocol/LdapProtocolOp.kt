package pw.binom.ldap.protocol

import kotlinx.io.Buffer
import kotlinx.io.readByteArray
import pw.binom.ldap.asn1.BerReader
import pw.binom.ldap.asn1.BerTag
import pw.binom.ldap.asn1.BerWriter

/**
 * LDAP change operation type (RFC 4511 §4.6 — `operation` field of ModifyRequest).
 *
 * Encoded as `ENUMERATED`.
 */
public enum class ChangeOperation(
    public val code: Int,
) {
    ADD(0),
    DELETE(1),
    REPLACE(2),
    ;

    public companion object {
        public fun fromCode(code: Int): ChangeOperation =
            entries.firstOrNull { it.code == code } ?: error("Unknown ChangeOperation code: $code")
    }
}

/**
 * A single modification in a [ModifyRequest].
 *
 * Encoded as `SEQUENCE { operation ENUMERATED, modification PartialAttribute }`.
 */
public class Modification(
    public val operation: ChangeOperation,
    public val attribute: PartialAttribute,
) {
    override fun equals(other: Any?): Boolean =
        other is Modification && operation == other.operation && attribute == other.attribute

    override fun hashCode(): Int = operation.hashCode() * 31 + attribute.hashCode()

    override fun toString(): String = "$operation ${attribute.type}"
}

/**
 * LDAP protocol operations (RFC 4511 §4.4 — `protocolOp` CHOICE).
 *
 * Each operation carries an `APPLICATION` tag (0-19) and an APPLICATION-class
 * tag is constructed for the SEQUENCE-bearing ones (BindRequest etc.) and
 * primitive for `NULL`/single-element ones (UnbindRequest, AbandonRequest).
 *
 * This sealed class is the union of all LDAP requests and responses.
 */
public sealed class LdapProtocolOp {
    /**
     * LDAP bind request (RFC 4511 §4.2 — `[APPLICATION 0] SEQUENCE`).
     *
     * @param version Protocol version (typically `3`).
     * @param name Bind DN (often empty for anonymous bind).
     * @param authentication Simple/SASL auth choice.
     */
    public class BindRequest(
        public val version: Int,
        public val name: String,
        public val authentication: Authentication,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is BindRequest &&
                version == other.version &&
                name == other.name &&
                authentication == other.authentication

        override fun hashCode(): Int = version.hashCode() * 31 + name.hashCode() * 31 + authentication.hashCode()

        override fun toString(): String = "BindRequest(version=$version, name='$name', $authentication)"
    }

    /**
     * LDAP bind response (RFC 4511 §4.2 — `[APPLICATION 1] SEQUENCE`).
     *
     * @param result Common LDAP result (resultCode, matchedDn, diagnosticMessage, referrals).
     * @param serverSaslCreds Optional server SASL credentials for in-progress binds.
     */
    public class BindResponse(
        public val result: LdapResult,
        public val serverSaslCreds: ByteArray? = null,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is BindResponse &&
                result == other.result &&
                (serverSaslCreds?.contentEquals(other.serverSaslCreds) ?: (other.serverSaslCreds == null))

        override fun hashCode(): Int = result.hashCode() * 31 + (serverSaslCreds?.contentHashCode() ?: 0)

        override fun toString(): String = "BindResponse($result${if (serverSaslCreds != null) ", saslCreds" else ""})"
    }

    /**
     * LDAP unbind request (RFC 4511 §4.2 — `[APPLICATION 2] NULL`).
     */
    public data object UnbindRequest : LdapProtocolOp() {
        override fun toString(): String = "UnbindRequest"
    }

    /**
     * LDAP search request (RFC 4511 §4.5.1 — `[APPLICATION 3] SEQUENCE`).
     */
    public class SearchRequest(
        public val baseDn: String,
        public val scope: SearchScope,
        public val derefAliases: DerefAliases,
        public val sizeLimit: Int,
        public val timeLimit: Int,
        public val typesOnly: Boolean,
        public val filter: LdapFilter,
        public val attributes: List<String>,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is SearchRequest &&
                baseDn == other.baseDn &&
                scope == other.scope &&
                derefAliases == other.derefAliases &&
                sizeLimit == other.sizeLimit &&
                timeLimit == other.timeLimit &&
                typesOnly == other.typesOnly &&
                filter == other.filter &&
                attributes == other.attributes

        override fun hashCode(): Int =
            baseDn.hashCode() * 31 + scope.hashCode() * 31 + derefAliases.hashCode() * 31 + sizeLimit.hashCode() * 31 +
                timeLimit.hashCode() * 31 +
                typesOnly.hashCode() * 31 +
                filter.hashCode() * 31 +
                attributes.hashCode()

        override fun toString(): String = "SearchRequest(baseDn='$baseDn', scope=$scope, filter=$filter)"
    }

    /**
     * LDAP search result entry — one entry matching a search (RFC 4511 §4.5.2).
     */
    public class SearchResultEntry(
        public val objectName: String,
        public val attributes: List<PartialAttribute>,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is SearchResultEntry &&
                objectName == other.objectName &&
                attributes == other.attributes

        override fun hashCode(): Int = objectName.hashCode() * 31 + attributes.hashCode()

        override fun toString(): String = "SearchResultEntry(name='$objectName', ${attributes.size} attrs)"
    }

    /**
     * LDAP search done response (RFC 4511 §4.5.3 — `[APPLICATION 5] SEQUENCE { LDAPResult }`).
     */
    public class SearchResultDone(
        public val result: LdapResult,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is SearchResultDone &&
                result == other.result

        override fun hashCode(): Int = result.hashCode()

        override fun toString(): String = "SearchResultDone($result)"
    }

    /**
     * LDAP search result reference — a referral encountered mid-search (RFC 4511 §4.5.4).
     */
    public class SearchResultReference(
        public val uris: List<String>,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is SearchResultReference &&
                uris == other.uris

        override fun hashCode(): Int = uris.hashCode()

        override fun toString(): String = "SearchResultReference($uris)"
    }

    /**
     * LDAP modify request (RFC 4511 §4.6 — `[APPLICATION 6] SEQUENCE`).
     */
    public class ModifyRequest(
        public val dn: String,
        public val changes: List<Modification>,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is ModifyRequest &&
                dn == other.dn &&
                changes == other.changes

        override fun hashCode(): Int = dn.hashCode() * 31 + changes.hashCode()

        override fun toString(): String = "ModifyRequest(dn='$dn', ${changes.size} changes)"
    }

    /** Modify response (RFC 4511 §4.6 — `[APPLICATION 7] SEQUENCE { LDAPResult }`). */
    public class ModifyResponse(
        public val result: LdapResult,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is ModifyResponse &&
                result == other.result

        override fun hashCode(): Int = result.hashCode()

        override fun toString(): String = "ModifyResponse($result)"
    }

    /**
     * LDAP add request (RFC 4511 §4.7 — `[APPLICATION 8] SEQUENCE { entry, AttributeList }`).
     */
    public class AddRequest(
        public val dn: String,
        public val attributes: List<PartialAttribute>,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is AddRequest &&
                dn == other.dn &&
                attributes == other.attributes

        override fun hashCode(): Int = dn.hashCode() * 31 + attributes.hashCode()

        override fun toString(): String = "AddRequest(dn='$dn', ${attributes.size} attrs)"
    }

    /** Add response (RFC 4511 §4.7 — `[APPLICATION 9] SEQUENCE { LDAPResult }`). */
    public class AddResponse(
        public val result: LdapResult,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is AddResponse &&
                result == other.result

        override fun hashCode(): Int = result.hashCode()

        override fun toString(): String = "AddResponse($result)"
    }

    /** Delete request (RFC 4511 §4.8 — `[APPLICATION 10] NULL`). */
    public class DelRequest(
        public val dn: String,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is DelRequest &&
                dn == other.dn

        override fun hashCode(): Int = dn.hashCode()

        override fun toString(): String = "DelRequest(dn='$dn')"
    }

    /** Delete response (RFC 4511 §4.8 — `[APPLICATION 11] SEQUENCE { LDAPResult }`). */
    public class DelResponse(
        public val result: LdapResult,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is DelResponse &&
                result == other.result

        override fun hashCode(): Int = result.hashCode()

        override fun toString(): String = "DelResponse($result)"
    }

    /**
     * LDAP modify-DN request (RFC 4511 §4.9 — `[APPLICATION 12] SEQUENCE`).
     */
    public class ModifyDNRequest(
        public val dn: String,
        public val newRdn: String,
        public val deleteOldRdn: Boolean,
        public val newSuperior: String? = null,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is ModifyDNRequest &&
                dn == other.dn &&
                newRdn == other.newRdn &&
                deleteOldRdn == other.deleteOldRdn &&
                newSuperior == other.newSuperior

        override fun hashCode(): Int =
            dn.hashCode() * 31 + newRdn.hashCode() * 31 + deleteOldRdn.hashCode() * 31 + newSuperior.hashCode()

        override fun toString(): String = "ModifyDNRequest(dn='$dn', newRdn='$newRdn')"
    }

    /** Modify-DN response (RFC 4511 §4.9 — `[APPLICATION 13] SEQUENCE { LDAPResult }`). */
    public class ModifyDNResponse(
        public val result: LdapResult,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is ModifyDNResponse &&
                result == other.result

        override fun hashCode(): Int = result.hashCode()

        override fun toString(): String = "ModifyDNResponse($result)"
    }

    /**
     * LDAP compare request (RFC 4511 §4.10 — `[APPLICATION 14] SEQUENCE`).
     */
    public class CompareRequest(
        public val dn: String,
        public val attribute: String,
        public val value: ByteArray,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is CompareRequest &&
                dn == other.dn &&
                attribute == other.attribute &&
                value.contentEquals(other.value)

        override fun hashCode(): Int = dn.hashCode() * 31 + attribute.hashCode() * 31 + value.contentHashCode()

        override fun toString(): String = "CompareRequest(dn='$dn', $attribute=${value.decodeToString()})"
    }

    /** Compare response (RFC 4511 §4.10 — `[APPLICATION 15] SEQUENCE { LDAPResult }`). */
    public class CompareResponse(
        public val result: LdapResult,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is CompareResponse &&
                result == other.result

        override fun hashCode(): Int = result.hashCode()

        override fun toString(): String = "CompareResponse($result)"
    }

    /**
     * LDAP abandon request (RFC 4511 §4.11 — `[APPLICATION 16] MessageID`).
     *
     * @param targetMessageId The message ID of the in-flight request to abandon.
     */
    public class AbandonRequest(
        public val targetMessageId: Int,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is AbandonRequest &&
                targetMessageId == other.targetMessageId

        override fun hashCode(): Int = targetMessageId.hashCode()

        override fun toString(): String = "AbandonRequest(targetMessageId=$targetMessageId)"
    }

    /**
     * LDAP extended request (RFC 4511 §4.14 — `[APPLICATION 23] SEQUENCE`).
     *
     * @param requestName LDAPOID of the operation, e.g. StartTLS
     *   `1.3.6.1.4.1.1466.20037`.
     * @param requestValue Optional operation-specific value.
     */
    public class ExtendedRequest(
        public val requestName: String,
        public val requestValue: ByteArray? = null,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is ExtendedRequest &&
                requestName == other.requestName &&
                (requestValue?.contentEquals(other.requestValue) ?: (other.requestValue == null))

        override fun hashCode(): Int = requestName.hashCode() * 31 + (requestValue?.contentHashCode() ?: 0)

        override fun toString(): String = "ExtendedRequest($requestName)"
    }

    /**
     * LDAP extended response (RFC 4511 §4.14 — `[APPLICATION 24] SEQUENCE`).
     *
     * Also carries unsolicited notifications (RFC 4511 §4.4) such as the
     * server's Notice of Disconnection, which arrive with `messageID = 0`.
     */
    public class ExtendedResponse(
        public val result: LdapResult,
        public val responseName: String? = null,
        public val responseValue: ByteArray? = null,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is ExtendedResponse &&
                result == other.result &&
                responseName == other.responseName &&
                (responseValue?.contentEquals(other.responseValue) ?: (other.responseValue == null))

        override fun hashCode(): Int =
            result.hashCode() * 31 + responseName.hashCode() * 31 + (responseValue?.contentHashCode() ?: 0)

        override fun toString(): String {
            val name = if (responseName != null) ", $responseName" else ""
            return "ExtendedResponse($result$name)"
        }
    }

    /**
     * LDAP intermediate response (RFC 4511 §4.15 — `[APPLICATION 25] SEQUENCE`).
     * Sent by servers while an extended operation is in progress.
     */
    public class IntermediateResponse(
        public val responseName: String? = null,
        public val responseValue: ByteArray? = null,
    ) : LdapProtocolOp() {
        override fun equals(other: Any?): Boolean =
            other is IntermediateResponse &&
                responseName == other.responseName &&
                (responseValue?.contentEquals(other.responseValue) ?: (other.responseValue == null))

        override fun hashCode(): Int = responseName.hashCode() * 31 + (responseValue?.contentHashCode() ?: 0)

        override fun toString(): String = "IntermediateResponse(${responseName ?: "unnamed"})"
    }
}

internal fun BerWriter.writeProtocolOp(op: LdapProtocolOp) {
    when (op) {
        is LdapProtocolOp.BindRequest ->
            // BindRequest ::= [APPLICATION 0] SEQUENCE — with IMPLICIT TAGS (RFC 4511 §4.1.1)
            // the application tag REPLACES the universal SEQUENCE tag: no inner 0x30.
            writeTagged(BerTag.application(0)) {
                writeInteger(op.version.toLong())
                writeLdapString(op.name)
                writeAuthentication(op.authentication)
            }
        is LdapProtocolOp.BindResponse ->
            writeTagged(BerTag.application(1)) {
                writeLdapResult(op.result)
                if (op.serverSaslCreds != null) {
                    writeTagged(BerTag.contextSpecific(7, constructed = false)) {
                        writeRawBytes(op.serverSaslCreds)
                    }
                }
            }
        is LdapProtocolOp.UnbindRequest ->
            writeTagged(BerTag.application(2, constructed = false)) {
                // UnbindRequest ::= [APPLICATION 2] NULL — implicit NULL, empty content.
            }
        is LdapProtocolOp.SearchRequest ->
            writeTagged(BerTag.application(3)) {
                writeLdapString(op.baseDn)
                writeEnumerated(op.scope.code.toLong())
                writeEnumerated(op.derefAliases.code.toLong())
                writeInteger(op.sizeLimit.toLong())
                writeInteger(op.timeLimit.toLong())
                writeBoolean(op.typesOnly)
                writeFilter(op.filter)
                // AttributeSelection ::= SEQUENCE OF selector LDAPDN — a named SEQUENCE
                // field, so its universal SEQUENCE tag stays.
                writeSequence {
                    for (a in op.attributes) writeLdapString(a)
                }
            }
        is LdapProtocolOp.SearchResultEntry ->
            writeTagged(BerTag.application(4)) {
                writeLdapString(op.objectName)
                writeSequence {
                    for (pa in op.attributes) writePartialAttribute(pa)
                }
            }
        is LdapProtocolOp.SearchResultDone ->
            writeTagged(BerTag.application(5)) {
                writeLdapResult(op.result)
            }
        is LdapProtocolOp.SearchResultReference ->
            // [APPLICATION 19] IMPLICIT SEQUENCE OF LDAPURL — application tag replaces SEQUENCE.
            writeTagged(BerTag.application(19)) {
                for (u in op.uris) writeLdapString(u)
            }
        is LdapProtocolOp.ModifyRequest ->
            writeTagged(BerTag.application(6)) {
                writeLdapString(op.dn)
                writeSequence {
                    for (m in op.changes) {
                        writeSequence {
                            writeEnumerated(m.operation.code.toLong())
                            writePartialAttribute(m.attribute)
                        }
                    }
                }
            }
        is LdapProtocolOp.ModifyResponse ->
            writeTagged(BerTag.application(7)) {
                writeLdapResult(op.result)
            }
        is LdapProtocolOp.AddRequest ->
            writeTagged(BerTag.application(8)) {
                writeLdapString(op.dn)
                writeSequence {
                    for (pa in op.attributes) writePartialAttribute(pa)
                }
            }
        is LdapProtocolOp.AddResponse ->
            writeTagged(BerTag.application(9)) {
                writeLdapResult(op.result)
            }
        is LdapProtocolOp.DelRequest ->
            // DelRequest ::= [APPLICATION 10] LDAPDN — implicit OCTET STRING: the
            // application tag replaces it, so the body is the raw DN bytes.
            writeTagged(BerTag.application(10, constructed = false)) {
                writeRawBytes(op.dn.encodeToByteArray())
            }
        is LdapProtocolOp.DelResponse ->
            writeTagged(BerTag.application(11)) {
                writeLdapResult(op.result)
            }
        is LdapProtocolOp.ModifyDNRequest ->
            writeTagged(BerTag.application(12)) {
                writeLdapString(op.dn)
                writeLdapString(op.newRdn)
                writeBoolean(op.deleteOldRdn)
                if (op.newSuperior != null) {
                    // newSuperior [0] LDAPDN OPTIONAL — implicit OCTET STRING: primitive.
                    writeTagged(BerTag.contextSpecific(0, constructed = false)) {
                        writeRawBytes(op.newSuperior.encodeToByteArray())
                    }
                }
            }
        is LdapProtocolOp.ModifyDNResponse ->
            writeTagged(BerTag.application(13)) {
                writeLdapResult(op.result)
            }
        is LdapProtocolOp.CompareRequest ->
            writeTagged(BerTag.application(14)) {
                writeLdapString(op.dn)
                // ava: AttributeValueAssertion ::= SEQUENCE { ... } — a NAMED field, so its
                // universal SEQUENCE tag stays (unlike the CHOICE alternatives in Filter).
                writeSequence {
                    writeLdapString(op.attribute)
                    writeOctetString(op.value)
                }
            }
        is LdapProtocolOp.CompareResponse ->
            writeTagged(BerTag.application(15)) {
                writeLdapResult(op.result)
            }
        is LdapProtocolOp.AbandonRequest ->
            // AbandonRequest ::= [APPLICATION 16] MessageID — implicit INTEGER: primitive tag,
            // body is the two's-complement content only (no inner INTEGER TLV).
            writeTagged(BerTag.application(16, constructed = false)) {
                writeRawBytes(BerWriter.integerContentBytes(op.targetMessageId.toLong()))
            }
        is LdapProtocolOp.ExtendedRequest ->
            writeTagged(BerTag.application(23)) {
                // requestName [0] LDAPOID — implicit OCTET STRING: primitive.
                writeTagged(BerTag.contextSpecific(0, constructed = false)) {
                    writeRawBytes(op.requestName.encodeToByteArray())
                }
                if (op.requestValue != null) {
                    // requestValue [1] OCTET STRING OPTIONAL — implicit: primitive.
                    writeTagged(BerTag.contextSpecific(1, constructed = false)) {
                        writeRawBytes(op.requestValue)
                    }
                }
            }
        is LdapProtocolOp.ExtendedResponse ->
            // [APPLICATION 24] SEQUENCE { COMPONENTS OF LDAPResult,
            //                             responseName [10] LDAPOID OPTIONAL,
            //                             responseValue [11] OCTET STRING OPTIONAL }
            writeTagged(BerTag.application(24)) {
                writeLdapResult(op.result)
                if (op.responseName != null) {
                    writeTagged(BerTag.contextSpecific(10, constructed = false)) {
                        writeRawBytes(op.responseName.encodeToByteArray())
                    }
                }
                if (op.responseValue != null) {
                    writeTagged(BerTag.contextSpecific(11, constructed = false)) {
                        writeRawBytes(op.responseValue)
                    }
                }
            }
        is LdapProtocolOp.IntermediateResponse ->
            // [APPLICATION 25] SEQUENCE { responseName [0] OPTIONAL, responseValue [1] OPTIONAL }
            writeTagged(BerTag.application(25)) {
                if (op.responseName != null) {
                    writeTagged(BerTag.contextSpecific(0, constructed = false)) {
                        writeRawBytes(op.responseName.encodeToByteArray())
                    }
                }
                if (op.responseValue != null) {
                    writeTagged(BerTag.contextSpecific(1, constructed = false)) {
                        writeRawBytes(op.responseValue)
                    }
                }
            }
    }
}

internal fun BerReader.readProtocolOp(): LdapProtocolOp {
    val tag = readTag()
    val length = readLength()
    // Contents of the element: for constructed ops these are the SEQUENCE fields
    // directly (the application tag replaced the SEQUENCE tag), for primitive ops
    // (DelRequest, AbandonRequest) they are the implicit string/integer body.
    val bodyBytes = source.readByteArray(length)
    val r = BerReader(Buffer().apply { write(bodyBytes) })
    return when (tag.number) {
        0 ->
            LdapProtocolOp.BindRequest(
                version = r.readInteger().toInt(),
                name = r.readLdapString(),
                authentication = r.readAuthentication(),
            )
        1 ->
            LdapProtocolOp.BindResponse(
                result = r.readLdapResult(),
                serverSaslCreds =
                    if (r.hasMore()) {
                        r.readTypedBytes(BerTag.contextSpecific(7, constructed = false))
                    } else {
                        null
                    },
            )
        2 -> LdapProtocolOp.UnbindRequest
        3 ->
            LdapProtocolOp.SearchRequest(
                baseDn = r.readLdapString(),
                scope = SearchScope.fromCode(r.readEnumerated().toInt()),
                derefAliases = DerefAliases.fromCode(r.readEnumerated().toInt()),
                sizeLimit = r.readInteger().toInt(),
                timeLimit = r.readInteger().toInt(),
                typesOnly = r.readBoolean(),
                filter = r.readFilter(),
                attributes =
                    r.seq {
                        val list = mutableListOf<String>()
                        while (!source.exhausted()) list.add(readLdapString())
                        list
                    },
            )
        4 ->
            LdapProtocolOp.SearchResultEntry(
                objectName = r.readLdapString(),
                attributes =
                    r.seq {
                        val list = mutableListOf<PartialAttribute>()
                        while (!source.exhausted()) list.add(readPartialAttribute())
                        list
                    },
            )
        5 -> LdapProtocolOp.SearchResultDone(r.readLdapResult())
        19 -> {
            val uris = mutableListOf<String>()
            while (r.hasMore()) uris.add(r.readLdapString())
            LdapProtocolOp.SearchResultReference(uris)
        }
        6 ->
            LdapProtocolOp.ModifyRequest(
                dn = r.readLdapString(),
                changes =
                    r.seq {
                        val list = mutableListOf<Modification>()
                        while (!source.exhausted()) {
                            list.add(
                                seq {
                                    Modification(
                                        operation = ChangeOperation.fromCode(readEnumerated().toInt()),
                                        attribute = readPartialAttribute(),
                                    )
                                },
                            )
                        }
                        list
                    },
            )
        7 -> LdapProtocolOp.ModifyResponse(r.readLdapResult())
        8 ->
            LdapProtocolOp.AddRequest(
                dn = r.readLdapString(),
                attributes =
                    r.seq {
                        val list = mutableListOf<PartialAttribute>()
                        while (!source.exhausted()) list.add(readPartialAttribute())
                        list
                    },
            )
        9 -> LdapProtocolOp.AddResponse(r.readLdapResult())
        10 ->
            // DelRequest ::= [APPLICATION 10] LDAPDN — body is the raw DN bytes.
            LdapProtocolOp.DelRequest(bodyBytes.decodeToString())
        11 -> LdapProtocolOp.DelResponse(r.readLdapResult())
        12 ->
            LdapProtocolOp.ModifyDNRequest(
                dn = r.readLdapString(),
                newRdn = r.readLdapString(),
                deleteOldRdn = r.readBoolean(),
                // newSuperior [0] IMPLICIT LDAPDN — primitive; contents are raw DN bytes.
                newSuperior =
                    if (r.hasMore()) {
                        r.readTypedBytes(BerTag.contextSpecific(0, constructed = false)).decodeToString()
                    } else {
                        null
                    },
            )
        13 -> LdapProtocolOp.ModifyDNResponse(r.readLdapResult())
        14 -> {
            val dn = r.readLdapString()
            // ava: AttributeValueAssertion ::= SEQUENCE { attributeDescription, assertionValue }
            // — a named SEQUENCE field, so its universal SEQUENCE tag stays.
            val ava =
                r.seq {
                    readLdapString() to readOctetString()
                }
            LdapProtocolOp.CompareRequest(dn, ava.first, ava.second)
        }
        15 -> LdapProtocolOp.CompareResponse(r.readLdapResult())
        16 -> {
            // AbandonRequest ::= [APPLICATION 16] MessageID — body is raw integer content.
            var v = 0L
            for (b in bodyBytes) v = (v shl 8) or (b.toLong() and 0xFF)
            if (bodyBytes.isNotEmpty() && (bodyBytes[0].toInt() and 0x80) != 0) {
                v = v or (-1L shl (bodyBytes.size * 8))
            }
            LdapProtocolOp.AbandonRequest(v.toInt())
        }
        23 -> {
            var requestName: String? = null
            var requestValue: ByteArray? = null
            while (r.hasMore()) {
                when (r.peekTag()) {
                    BerTag.contextSpecific(0, constructed = false) ->
                        requestName =
                            r.readTypedBytes(BerTag.contextSpecific(0, constructed = false)).decodeToString()
                    BerTag.contextSpecific(1, constructed = false) ->
                        requestValue = r.readTypedBytes(BerTag.contextSpecific(1, constructed = false))
                    else -> r.skipElement()
                }
            }
            LdapProtocolOp.ExtendedRequest(requestName ?: error("ExtendedRequest without requestName"), requestValue)
        }
        24 -> {
            val result = r.readLdapResult()
            var responseName: String? = null
            var responseValue: ByteArray? = null
            while (r.hasMore()) {
                when (r.peekTag()) {
                    BerTag.contextSpecific(10, constructed = false) ->
                        responseName =
                            r.readTypedBytes(BerTag.contextSpecific(10, constructed = false)).decodeToString()
                    BerTag.contextSpecific(11, constructed = false) ->
                        responseValue = r.readTypedBytes(BerTag.contextSpecific(11, constructed = false))
                    else -> r.skipElement()
                }
            }
            LdapProtocolOp.ExtendedResponse(result, responseName, responseValue)
        }
        25 -> {
            var responseName: String? = null
            var responseValue: ByteArray? = null
            while (r.hasMore()) {
                when (r.peekTag()) {
                    BerTag.contextSpecific(0, constructed = false) ->
                        responseName =
                            r.readTypedBytes(BerTag.contextSpecific(0, constructed = false)).decodeToString()
                    BerTag.contextSpecific(1, constructed = false) ->
                        responseValue = r.readTypedBytes(BerTag.contextSpecific(1, constructed = false))
                    else -> r.skipElement()
                }
            }
            LdapProtocolOp.IntermediateResponse(responseName, responseValue)
        }
        else -> error("Unsupported LDAP protocol op tag: $tag")
    }
}
