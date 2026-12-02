package pw.binom.ldap.protocol

import pw.binom.ldap.asn1.BerReader
import pw.binom.ldap.asn1.BerTag
import pw.binom.ldap.asn1.BerWriter

/**
 * Common LDAP result (RFC 4511 §4.1.9/§4.1.10): the payload of every `*Response`
 * and of `searchResDone`.
 *
 * On the wire:
 * ```
 * resultCode      ENUMERATED,          -- tag 0x0A
 * matchedDN       LDAPDN               -- LDAPString ::= OCTET STRING (tag 0x04)
 * diagnosticMessage LDAPString         -- tag 0x04
 * referral        [3] IMPLICIT SEQUENCE OF URI OPTIONAL   -- constructed 0xA3
 * ```
 *
 * Confirmed against OpenLDAP 2.6.10 traffic: `61 07 0a 01 00 04 00 04 00`
 * (BindResponse: success, empty matched DN, empty diagnostic message).
 *
 * Referrals are exposed via [LdapResult.referrals] and included in the encoding
 * only when non-empty.
 */
public data class LdapResult(
    val resultCode: ResultCode,
    val matchedDn: String = "",
    val diagnosticMessage: String = "",
    val referrals: List<String> = emptyList(),
)

/**
 * Writes the LDAPResult CONTENTS (no SEQUENCE wrapper of its own). Every
 * `*Response ::= [APPLICATION n] LDAPResult` has the application tag REPLACE the
 * universal SEQUENCE tag, so callers use [writeTagged] with the application tag
 * and invoke this inside it.
 */
internal fun BerWriter.writeLdapResult(result: LdapResult) {
    writeEnumerated(result.resultCode.code.toLong())
    writeLdapString(result.matchedDn)
    writeLdapString(result.diagnosticMessage)
    if (result.referrals.isNotEmpty()) {
        // [3] IMPLICIT SEQUENCE OF URI — the context tag replaces the SEQUENCE tag.
        writeTagged(BerTag.contextSpecific(3, constructed = true)) {
            for (r in result.referrals) writeLdapString(r)
        }
    }
}

/**
 * Reads LDAPResult CONTENTS — the counterpart of [writeLdapResult]. The caller
 * has already consumed the replacing APPLICATION tag and positioned us on the
 * contents (or has handed us a sub-reader over them).
 */
internal fun BerReader.readLdapResult(): LdapResult =
    LdapResult(
        resultCode = ResultCode.fromCode(readEnumerated().toInt()),
        matchedDn = readLdapString(),
        diagnosticMessage = readLdapString(),
        // referral [3] is optional — and BindResponse may carry serverSaslCreds [7]
        // right after these fields. Consume referrals only when the tag actually
        // matches, otherwise the caller must still be able to read what follows.
        referrals =
            if (hasMore() && peekTag() == BerTag.contextSpecific(3, constructed = true)) {
                seq(BerTag.contextSpecific(3, constructed = true)) {
                    val list = mutableListOf<String>()
                    while (!source.exhausted()) list.add(readLdapString())
                    list
                }
            } else {
                emptyList()
            },
        )
