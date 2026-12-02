package pw.binom.ldap.server

import pw.binom.ldap.protocol.ChangeOperation
import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.Modification
import pw.binom.ldap.protocol.PartialAttribute
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope

/**
 * A directory entry as stored by an [LdapDirectory].
 *
 * Attribute types are compared case-insensitively (RFC 4511 §4.1.5); values are opaque
 * byte strings — text attributes are conventionally UTF-8.
 */
public class LdapEntry(
    public val dn: String,
    public val attributes: List<PartialAttribute>,
) {
    /** Values of [name], case-insensitive on the type; empty when absent. */
    public fun values(name: String): List<ByteArray> {
        val n = name.lowercase()
        return attributes.filter { it.type.lowercase() == n }.flatMap { it.values }
    }

    /** First value of [name] decoded as UTF-8, or null when the attribute is absent. */
    public fun firstString(name: String): String? = values(name).firstOrNull()?.decodeToString()

    /** The attribute [name] itself (case-insensitive), or null. */
    public fun attribute(name: String): PartialAttribute? {
        val n = name.lowercase()
        return attributes.firstOrNull { it.type.lowercase() == n }
    }

    /** Copy with [attributes] replaced wholesale. */
    public fun withAttributes(attributes: List<PartialAttribute>): LdapEntry = LdapEntry(dn, attributes)

    override fun toString(): String = "LdapEntry($dn, ${attributes.size} attrs)"
}

/**
 * Outcome of a directory operation: a protocol [code], an optional [diagnostic] message
 * and, for searches, the matched [entries].
 */
public class DirectoryResult(
    public val code: ResultCode,
    public val diagnostic: String = "",
    public val entries: List<LdapEntry> = emptyList(),
) {
    public companion object {
        public fun ok(entries: List<LdapEntry> = emptyList()): DirectoryResult =
            DirectoryResult(ResultCode.SUCCESS, "", entries)

        public fun error(code: ResultCode, diagnostic: String = ""): DirectoryResult =
            DirectoryResult(code, diagnostic)
    }

    override fun toString(): String = "DirectoryResult($code${if (diagnostic.isEmpty()) "" else ", $diagnostic"})"
}

/**
 * The result of applying a single [Modification] to an attribute list: either a failure
 * [result], or the new attribute list in [attributes].
 */
public class ChangeOutcome(
    public val result: DirectoryResult,
    public val attributes: List<PartialAttribute>?,
) {
    public val changed: Boolean get() = attributes != null
}

/**
 * The storage contract an embedder implements in order to serve LDAP.
 *
 * A server built on `kldap-server` is a translation layer from RFC 4511 wire operations
 * to these calls, so a directory backed by SQL, files or a remote service plugs in by
 * implementing a handful of suspend functions. [InMemoryDirectory] ships as a working
 * reference (and is what the tests use).
 *
 * Contract rules that the protocol engine relies on:
 *  - do **not** throw for ordinary protocol outcomes (unknown entry, bad credentials):
 *    return the matching [ResultCode]; a thrown exception reaches the client as
 *    [ResultCode.OPERATIONS_ERROR];
 *  - DN comparisons are byte-exact on the normalized form; use [normalizeDn];
 *  - every directory must contain a root entry (usually the empty DN `""` or
 *    `dc=example,dc=org`) that [search] with [SearchScope.BASE_OBJECT] can return.
 */
public interface LdapDirectory {
    /**
     * Authenticates a bind. [dn] is empty for an anonymous bind; [password] is empty for
     * an anonymous-style simple bind. Defaults to accepting anonymous only.
     */
    public suspend fun bind(dn: String, password: String): DirectoryResult =
        if (dn.isEmpty()) DirectoryResult.ok() else DirectoryResult.error(ResultCode.INVALID_CREDENTIALS)

    /**
     * Finds entries under [baseDn] matching [filter].
     *
     * Unknown [baseDn] → [ResultCode.NO_SUCH_OBJECT]. [sizeLimit] (0 = unlimited) caps the
     * number of returned entries. Empty [attributes] means "all user attributes"; otherwise
     * only the listed types are returned.
     */
    public suspend fun search(
        baseDn: String,
        scope: SearchScope,
        filter: LdapFilter,
        attributes: List<String>,
        sizeLimit: Int,
    ): DirectoryResult

    /** Creates [dn] with [attributes]. Already present → [ResultCode.ENTRY_ALREADY_EXISTS]. */
    public suspend fun add(dn: String, attributes: List<PartialAttribute>): DirectoryResult

    /** Applies [changes] to [dn], in order, atomically. */
    public suspend fun modify(dn: String, changes: List<Modification>): DirectoryResult

    /** Deletes [dn]. Entry with children → [ResultCode.NOT_ALLOWED_ON_NON_LEAF]. */
    public suspend fun delete(dn: String): DirectoryResult

    /**
     * Renames or moves an entry. The new DN is [newRdn] under [newSuperior], or under the
     * current parent when [newSuperior] is null. [deleteOldRdn] says whether the old RDN
     * value is removed.
     */
    public suspend fun modifyDn(
        dn: String,
        newRdn: String,
        deleteOldRdn: Boolean,
        newSuperior: String?,
    ): DirectoryResult

    /**
     * Compares one attribute value against the entry. Return [ResultCode.COMPARE_TRUE] or
     * [ResultCode.COMPARE_FALSE]; unknown entry → [ResultCode.NO_SUCH_OBJECT].
     */
    public suspend fun compare(dn: String, attribute: String, value: ByteArray): DirectoryResult

    public companion object {
        /**
         * Applies one [change] to [current] per RFC 4511 §4.6 semantics: ADD appends and
         * rejects duplicates, DELETE with values removes exactly those (and the whole
         * attribute when nothing is left), DELETE without values removes the attribute,
         * REPLACE overwrites. Shared by implementations so all directories behave alike.
         */
        public fun applyChange(current: List<PartialAttribute>, change: Modification): ChangeOutcome {
            val type = change.attribute.type
            val typeLower = type.lowercase()
            val idx = current.indexOfFirst { it.type.lowercase() == typeLower }

            fun replaced(newValues: List<ByteArray>): ChangeOutcome {
                val list = current.toMutableList()
                list[idx] = PartialAttribute(list[idx].type, newValues)
                return ChangeOutcome(DirectoryResult.ok(), list)
            }

            fun removed(): ChangeOutcome = ChangeOutcome(DirectoryResult.ok(), current - current[idx])

            return when (change.operation) {
                ChangeOperation.ADD -> when {
                    idx < 0 -> ChangeOutcome(DirectoryResult.ok(), current + change.attribute)
                    change.attribute.values.isEmpty() ->
                        ChangeOutcome(DirectoryResult.error(ResultCode.CONSTRAINT_VIOLATION, type), null)
                    change.attribute.values.any { v -> current[idx].values.any { it.contentEquals(v) } } ->
                        ChangeOutcome(
                            DirectoryResult.error(
                                ResultCode.ATTRIBUTE_OR_VALUE_EXISTS,
                                "attribute '$type' already holds one of the added values",
                            ),
                            null,
                        )
                    else -> replaced(current[idx].values + change.attribute.values)
                }

                ChangeOperation.DELETE -> when {
                    idx < 0 -> ChangeOutcome(
                        DirectoryResult.error(ResultCode.NO_SUCH_ATTRIBUTE, type),
                        null,
                    )
                    change.attribute.values.isEmpty() -> removed()
                    else -> {
                        val doomed = change.attribute.values
                        val kept = current[idx].values.filterNot { v -> doomed.any { d -> d.contentEquals(v) } }
                        when {
                            kept.size == current[idx].values.size -> ChangeOutcome(
                                DirectoryResult.error(
                                    ResultCode.NO_SUCH_ATTRIBUTE,
                                    "no value of '$type' matched the values to delete",
                                ),
                                null,
                            )
                            kept.isEmpty() -> removed()
                            else -> replaced(kept)
                        }
                    }
                }

                ChangeOperation.REPLACE ->
                    if (idx < 0) {
                        if (change.attribute.values.isEmpty()) {
                            ChangeOutcome(DirectoryResult.ok(), current)
                        } else {
                            ChangeOutcome(DirectoryResult.ok(), current + change.attribute)
                        }
                    } else {
                        replaced(change.attribute.values)
                    }
            }
        }
    }
}

/**
 * Normalizes a DN for comparison: trims spaces around RDN separators and lowercases the
 * attribute types. Values keep their case (they may be binary-ish) but are compared
 * case-insensitively here, which matches how most directory software behaves for DNs.
 */
public fun normalizeDn(dn: String): String =
    dn.split(',').joinToString(",") { it.trim().lowercase() }
