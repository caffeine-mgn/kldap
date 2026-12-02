package pw.binom.ldap.server

import pw.binom.ldap.protocol.ChangeOperation
import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.Modification
import pw.binom.ldap.protocol.PartialAttribute
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope

/**
 * In-memory [LdapDirectory] — the reference implementation and the test double of
 * `kldap-server`. Storage is a DN-keyed map; DN matching is case-insensitive on the
 * whole string, as directory software conventionally does for DNs.
 *
 * Credentials: entries may carry an LDAP `userPassword` attribute, which [bind] checks;
 * [passwords] overrides/adds a password for a DN directly. An empty DN always binds
 * anonymously, as in any directory.
 *
 * Not a product: no locking beyond a monitor, no access control, no schema. It exists so
 * an embedded server can be stood up in one line and so implementers of [LdapDirectory]
 * have a semantic reference (result codes included).
 */
public class InMemoryDirectory : LdapDirectory {
    private val entries = LinkedHashMap<String, LdapEntry>()
    private val passwords = HashMap<String, String>()

    /** DNs are matched case-insensitively; this is the storage key. */
    private fun key(dn: String): String = dn.trim().lowercase()

    /** Inserts or replaces an entry wholesale. Returns this for chaining. */
    public fun put(dn: String, vararg attributes: Pair<String, List<String>>): InMemoryDirectory {
        val attrs = attributes.map { (type, values) ->
            PartialAttribute(type, values.map { it.encodeToByteArray() })
        }
        entries[key(dn)] = LdapEntry(dn.trim(), attrs)
        return this
    }

    /** Inserts or replaces an entry with raw byte-valued attributes. */
    public fun putRaw(dn: String, attributes: List<PartialAttribute>): InMemoryDirectory {
        entries[key(dn)] = LdapEntry(dn.trim(), attributes)
        return this
    }

    /** Sets the password for [dn] (takes precedence over a `userPassword` attribute). */
    public fun setPassword(dn: String, password: String): InMemoryDirectory {
        passwords[key(dn)] = password
        return this
    }

    /** Snapshot of all entries, insertion-ordered. */
    public fun all(): List<LdapEntry> = entries.values.toList()

    public fun find(dn: String): LdapEntry? = entries[key(dn)]

    /** Number of stored entries. */
    public val size: Int get() = entries.size

    // ---- LdapDirectory ----------------------------------------------------------

    override suspend fun bind(dn: String, password: String): DirectoryResult {
        if (dn.isEmpty()) return DirectoryResult.ok()
        val entry = entries[key(dn)]
            ?: return DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, "no such entry: $dn")
        val expected = passwords[key(dn)] ?: entry.firstString("userPassword")
        return if (expected != null && expected == password) {
            DirectoryResult.ok()
        } else {
            DirectoryResult.error(ResultCode.INVALID_CREDENTIALS, "bind failed for $dn")
        }
    }

    override suspend fun search(
        baseDn: String,
        scope: SearchScope,
        filter: LdapFilter,
        attributes: List<String>,
        sizeLimit: Int,
    ): DirectoryResult {
        val base = entries[key(baseDn)]
            ?: return DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, "no such base: $baseDn")
        val candidates = when (scope) {
            SearchScope.BASE_OBJECT -> listOf(base)
            SearchScope.SINGLE_LEVEL -> childrenOf(base.dn)
            SearchScope.WHOLE_SUBTREE -> listOf(base) + descendantsOf(base.dn)
        }
        val matched = candidates
            .filter { FilterMatcher.matches(it, filter) }
            .map { it.copyAttributes(project(it, attributes)) }
        val limited = if (sizeLimit > 0) matched.take(sizeLimit) else matched
        return DirectoryResult.ok(limited)
    }

    override suspend fun add(dn: String, attributes: List<PartialAttribute>): DirectoryResult {
        if (entries.containsKey(key(dn))) {
            return DirectoryResult.error(ResultCode.ENTRY_ALREADY_EXISTS, dn)
        }
        val parent = parentOf(dn)
        if (parent != null && parent.isNotEmpty() && !entries.containsKey(key(parent))) {
            return DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, "no such parent: $parent")
        }
        entries[key(dn)] = LdapEntry(dn.trim(), attributes)
        return DirectoryResult.ok()
    }

    override suspend fun modify(dn: String, changes: List<Modification>): DirectoryResult {
        val entry = entries[key(dn)]
            ?: return DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, dn)
        var current = entry.attributes
        for (change in changes) {
            val outcome = LdapDirectory.applyChange(current, change)
            if (!outcome.changed) {
                return outcome.result
            }
            current = outcome.attributes!!
        }
        entries[key(dn)] = LdapEntry(entry.dn, current)
        return DirectoryResult.ok()
    }

    override suspend fun delete(dn: String): DirectoryResult {
        if (!entries.containsKey(key(dn))) {
            return DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, dn)
        }
        if (childrenOf(dn).isNotEmpty()) {
            return DirectoryResult.error(ResultCode.NOT_ALLOWED_ON_NON_LEAF, dn)
        }
        entries.remove(key(dn))
        passwords.remove(key(dn))
        return DirectoryResult.ok()
    }

    override suspend fun modifyDn(
        dn: String,
        newRdn: String,
        deleteOldRdn: Boolean,
        newSuperior: String?,
    ): DirectoryResult {
        val entry = entries[key(dn)]
            ?: return DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, dn)
        val (rdnType, rdnValue) = parseRdn(newRdn)
            ?: return DirectoryResult.error(ResultCode.INVALID_DN_SYNTAX, newRdn)
        val superior = newSuperior ?: parentOf(dn) ?: ""
        if (superior.isNotEmpty() && !entries.containsKey(key(superior))) {
            return DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, "no such superior: $superior")
        }
        val target = if (superior.isEmpty()) newRdn else "$newRdn,$superior"
        if (entries.containsKey(key(target))) {
            return DirectoryResult.error(ResultCode.ENTRY_ALREADY_EXISTS, target)
        }

        // Keep the RDN attribute consistent with the new DN (RFC 4511 §4.5: the entry's
        // naming attribute follows its DN).
        val updated = entry.attributes.toMutableList()
        if (deleteOldRdn) {
            updated.removeAll { it.type.lowercase() == rdnType.lowercase() }
        }
        val rdnAttr = updated.firstOrNull { it.type.lowercase() == rdnType.lowercase() }
        if (rdnAttr == null) {
            updated += PartialAttribute(rdnType, listOf(rdnValue.encodeToByteArray()))
        } else {
            updated[updated.indexOf(rdnAttr)] = PartialAttribute(rdnType, listOf(rdnValue.encodeToByteArray()))
        }

        val oldKey = key(dn)
        val oldPassword = passwords.remove(oldKey)
        entries.remove(oldKey)
        entries[key(target)] = LdapEntry(target.trim(), updated)
        if (oldPassword != null) {
            passwords[key(target)] = oldPassword
        }
        return DirectoryResult.ok()
    }

    override suspend fun compare(dn: String, attribute: String, value: ByteArray): DirectoryResult {
        val entry = entries[key(dn)]
            ?: return DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, dn)
        val hit = entry.values(attribute).any { it.contentEquals(value) }
        return DirectoryResult(if (hit) ResultCode.COMPARE_TRUE else ResultCode.COMPARE_FALSE)
    }

    // ---- tree helpers -------------------------------------------------------------

    private fun childrenOf(dn: String): List<LdapEntry> {
        val k = key(dn)
        return entries.values.filter { parentOf(it.dn)?.let { p -> key(p) == k } == true }
    }

    private fun descendantsOf(dn: String): List<LdapEntry> {
        val out = mutableListOf<LdapEntry>()
        for (child in childrenOf(dn)) {
            out += child
            out += descendantsOf(child.dn)
        }
        return out
    }

    /** The DN of the parent entry (everything after the first comma), or null for a root. */
    private fun parentOf(dn: String): String? {
        val idx = indexOfTopLevelComma(dn)
        return if (idx < 0) null else dn.substring(idx + 1).trim()
    }

    /**
     * Index of the first comma not inside a quoted value (RFC 4514 §3 escaping). Quoted
     * DN values are rare but legal; unquoted commas separate RDNs.
     */
    private fun indexOfTopLevelComma(dn: String): Int {
        var quoted = false
        for (i in dn.indices) {
            val c = dn[i]
            when {
                c == '"' && (i == 0 || dn[i - 1] != '\\') -> quoted = !quoted
                c == ',' && !quoted -> return i
            }
        }
        return -1
    }

    private fun parseRdn(rdn: String): Pair<String, String>? {
        val idx = indexOfTopLevelEquals(rdn)
        if (idx <= 0) return null
        val type = rdn.substring(0, idx).trim()
        var value = rdn.substring(idx + 1).trim()
        if (value.length >= 2 && value.first() == '"' && value.last() == '"') {
            value = value.substring(1, value.length - 1)
        }
        return if (type.isEmpty()) null else type to value
    }

    private fun indexOfTopLevelEquals(rdn: String): Int {
        var quoted = false
        for (i in rdn.indices) {
            val c = rdn[i]
            when {
                c == '"' && (i == 0 || rdn[i - 1] != '\\') -> quoted = !quoted
                c == '=' && !quoted -> return i
            }
        }
        return -1
    }

    private fun project(entry: LdapEntry, attributes: List<String>): List<PartialAttribute> {
        if (attributes.isEmpty()) return entry.attributes
        val wanted = attributes.map { it.lowercase() }
        return entry.attributes.filter { attr ->
            val t = attr.type.lowercase()
            wanted.any { w -> w == "*" || w == "all" || w == t || w == t.substringBefore(';') }
        }
    }

    private fun LdapEntry.copyAttributes(attributes: List<PartialAttribute>): LdapEntry =
        LdapEntry(dn, attributes)
}
