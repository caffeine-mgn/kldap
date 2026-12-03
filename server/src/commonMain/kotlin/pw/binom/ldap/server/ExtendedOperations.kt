package pw.binom.ldap.server

import kotlinx.io.readByteArray
import pw.binom.ldap.asn1.BerReader
import pw.binom.ldap.asn1.BerTag
import pw.binom.ldap.asn1.BerWriter
import pw.binom.ldap.domain.control.ContentSync
import pw.binom.ldap.domain.control.ManageDSAIT
import pw.binom.ldap.domain.control.PagedResults
import pw.binom.ldap.domain.control.ServerSideSort
import pw.binom.ldap.protocol.Control
import pw.binom.ldap.protocol.PartialAttribute

/**
 * Extended operations, the Root DSE and the control OIDs the embedded server understands.
 *
 * Protocol plumbing only — no storage here: the actual password change is delegated to
 * [LdapDirectory.changePassword].
 */
internal object ExtendedOperations {
    /** RFC 4511 Appendix A.1 — StartTLS. */
    const val START_TLS_OID: String = "1.3.6.1.4.1.1466.20037"

    /** RFC 4532 §2 — "Who am I?". */
    const val WHO_AM_I_OID: String = "1.3.6.1.4.1.4203.1.11.3"

    /** RFC 3062 §4 — Password Modify. */
    const val PASSWORD_MODIFY_OID: String = "1.3.6.1.4.1.4203.1.11.1"

    /** RFC 4511 §4.4 — Notice of Disconnection (unsolicited, messageId 0). */
    const val NOTICE_OF_DISCONNECTION_OID: String = "1.3.6.1.4.1.1466.20036"

    const val VENDOR_NAME: String = "pw.binom"

    /** Control OIDs every server accepts (critical ones included). */
    val SUPPORTED_CONTROLS: List<String> =
        listOf(PagedResults.OID, ServerSideSort.OID, ManageDSAIT.OID)

    /**
     * Controls to advertise for [directory]. RFC 4533 §2.2 tells a server to publish the
     * Sync Request Control only when it can actually serve it, so an [LdapDirectory]
     * without a journal does not advertise it and clients do not ask.
     */
    fun supportedControls(
        directory: LdapDirectory,
    ): List<String> =
        if (directory.syncEngine() == null) SUPPORTED_CONTROLS else SUPPORTED_CONTROLS + ContentSync.OIDS

    /** Extension OIDs advertised in the Root DSE for a connection in state [secured]. */
    fun supportedExtensions(secured: Boolean): List<String> = buildList {
        add(WHO_AM_I_OID)
        add(PASSWORD_MODIFY_OID)
        if (!secured) add(START_TLS_OID)
    }

    /**
     * Sort keys of a request control, or an empty list when it carries nothing usable.
     * The BER work belongs to [ServerSideSort.parseKeys].
     */
    fun sortKeys(control: Control): List<ServerSideSort.Key> = ServerSideSort.parseKeys(control.value)

    /**
     * The Root DSE (RFC 4511 §5.1) — the entry served for a base-scope search with an empty
     * base DN. Values-only attributes; a client reads it before binding.
     */
    fun rootDse(
        directory: LdapDirectory,
        secured: Boolean,
        version: String,
    ): LdapEntry {
        val attrs = mutableListOf<PartialAttribute>()
        attrs += strings("objectClass", listOf("top", "extensibleObject"))
        attrs += strings("supportedLDAPVersion", listOf("3"))
        attrs += strings("supportedControl", supportedControls(directory))
        attrs += strings("supportedExtension", supportedExtensions(secured))
        attrs += strings("vendorName", listOf(VENDOR_NAME))
        attrs += strings("vendorVersion", listOf(version))
        attrs += strings("namingContexts", directory.namingContexts())
        return LdapEntry(dn = "", attributes = attrs.filter { it.values.isNotEmpty() })
    }

    private fun strings(
        type: String,
        values: List<String>,
    ): PartialAttribute = PartialAttribute(type, values.map { it.encodeToByteArray() })

    /** RFC 4532 §4: the response value is `authzid:<id>`. Anonymous binds report an empty id. */
    fun whoAmIValue(authzDn: String?): ByteArray =
        ("authzid:" + if (authzDn.isNullOrEmpty()) "" else "dn:$authzDn").encodeToByteArray()

    /** A decoded RFC 3062 `PasswdModifyRequestValue`. Every field is optional. */
    class PasswordModifyRequest(
        val userIdentity: String?,
        val oldPassword: String?,
        val newPassword: String?,
    )

    fun parsePasswordModify(value: ByteArray?): PasswordModifyRequest {
        if (value == null || value.isEmpty()) return PasswordModifyRequest(null, null, null)
        return BerReader.of(value).seq {
            var user: String? = null
            var old: String? = null
            var next: String? = null
            while (hasMore()) {
                when (peekTag()) {
                    BerTag.contextSpecific(0, constructed = false) ->
                        user = readTypedBytes(BerTag.contextSpecific(0, constructed = false)).decodeToString()

                    BerTag.contextSpecific(1, constructed = false) ->
                        old = readTypedBytes(BerTag.contextSpecific(1, constructed = false)).decodeToString()

                    BerTag.contextSpecific(2, constructed = false) ->
                        next = readTypedBytes(BerTag.contextSpecific(2, constructed = false)).decodeToString()

                    else -> skipElement()
                }
            }
            PasswordModifyRequest(user, old, next)
        }
    }

    /** `PasswdModifyResponseValue ::= SEQUENCE { genPasswd [0] OctetString OPTIONAL }`. */
    fun passwordModifyResponseValue(generatedPassword: String?): ByteArray {
        val (writer, buffer) = BerWriter.create()
        writer.writeSequence {
            generatedPassword?.let { secret ->
                writeTagged(BerTag.contextSpecific(0, constructed = false)) {
                    writeRawBytes(secret.encodeToByteArray())
                }
            }
        }
        return buffer.readByteArray()
    }

    /**
     * Authorization identity → DN (RFC 4513 §5.1: `dn:<dn>` / `<default authzid>`).
     * Returns null for an anonymous or empty identity.
     */
    fun authzIdToDn(authzId: String?): String? {
        val id = authzId?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val dn = when {
            id.startsWith("dn:", ignoreCase = true) -> id.substring(3)
            id.startsWith("u:", ignoreCase = true) -> return id.substring(2)
            else -> id
        }
        return dn.trim().takeIf { it.isNotEmpty() }
    }

    /** Case-insensitive DN equality on the normalized form (used to guard password proxying). */
    fun sameDn(
        a: String?,
        b: String?,
    ): Boolean {
        if (a == null || b == null) return false
        return a.trim().lowercase() == b.trim().lowercase()
    }
}
