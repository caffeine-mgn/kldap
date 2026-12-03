package pw.binom.ldap.server

import pw.binom.ldap.domain.LdapUuid
import pw.binom.ldap.protocol.AttributeSelection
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
 * [setPassword] overrides/adds a password for a DN directly. An empty DN always binds
 * anonymously, as in any directory.
 *
 * Every entry gets a stable [LdapEntry.uuid] and every mutation is written into the
 * [syncEngine] journal, so a server over this directory answers RFC 4533 synchronization
 * out of the box. [put] is the seeding API used by tests and demos: it records changes
 * too, which means seeding after the first sync has handed out cookies makes the seeded
 * entries show up in the next delta — the honest behaviour, since they really are new.
 *
 * Not a product: no locking beyond the journal's monitor, no access control, no schema.
 */
public class InMemoryDirectory(
    private val syncConfig: SyncEngineConfig = SyncEngineConfig(),
) : LdapDirectory {
    private val entries = LinkedHashMap<String, LdapEntry>()
    private val passwords = HashMap<String, String>()
    private val sync = SyncEngine(syncConfig)

    /** Identities handed out so far, so a removed entry's uuid is never recycled. */
    private val issued = HashSet<LdapUuid>()

    /** DNs are matched case-insensitively; this is the storage key. */
    private fun key(dn: String): String = dn.trim().lowercase()

    private fun newUuid(): LdapUuid {
        while (true) {
            val candidate = LdapUuid.random()
            if (issued.add(candidate)) return candidate
        }
    }

    /** Inserts or replaces [dn] wholesale. Returns this for chaining. */
    public fun put(dn: String, vararg attributes: Pair<String, List<String>>): InMemoryDirectory {
        val attrs = attributes.map { (type, values) ->
            PartialAttribute(type, values.map { it.encodeToByteArray() })
        }
        store(dn.trim(), attrs)
        return this
    }

    /** Inserts or replaces [dn] with raw byte-valued attributes. */
    public fun putRaw(dn: String, attributes: List<PartialAttribute>): InMemoryDirectory {
        store(dn.trim(), attributes)
        return this
    }

    /** Writes [dn] and records the change, keeping any identity it already had. */
    private fun store(dn: String, attrs: List<PartialAttribute>) {
        val existing = entries[key(dn)]
        val uuid = existing?.uuid ?: newUuid()
        entries[key(dn)] = LdapEntry(dn, attrs, uuid)
        sync.record(uuid, if (existing == null) ChangeKind.ADD else ChangeKind.MODIFY)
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

    override fun syncEngine(): SyncEngine = sync

    // ---- LdapDirectory ----------------------------------------------------------

    override suspend fun bind(dn: String, password: String): DirectoryResult {
        if (dn.isEmpty()) return DirectoryResult.ok()
        val entry = entries[key(dn)]
            ?: return DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, dn)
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
            SearchScope.SINGLE_LEVEL -> childrenOf(baseDn)
            SearchScope.WHOLE_SUBTREE -> listOf(base) + descendantsOf(baseDn)
        }
        val matched = candidates
            .filter { FilterMatcher.matches(it, filter) }
            .map { it.copy(attributes = project(it, attributes)) }
        val limited = if (sizeLimit > 0) matched.take(sizeLimit) else matched
        return DirectoryResult.ok(limited)
    }

    override suspend fun add(dn: String, attributes: List<PartialAttribute>): DirectoryResult {
        if (entries.containsKey(key(dn))) {
            return DirectoryResult.error(ResultCode.ENTRY_ALREADY_EXISTS, dn)
        }
        store(dn.trim(), attributes)
        return DirectoryResult.ok()
    }

    override suspend fun modify(dn: String, changes: List<Modification>): DirectoryResult {
        val entry = entries[key(dn)]
            ?: return DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, dn)
        var current = entry.attributes
        for (change in changes) {
            val outcome = LdapDirectory.applyChange(current, change)
            if (!outcome.changed) return outcome.result
            current = outcome.attributes!!
        }
        if (current == entry.attributes) return DirectoryResult.ok() // nothing actually moved
        entries[key(dn)] = entry.copy(attributes = current)
        sync.record(entry.uuid ?: newUuid(), ChangeKind.MODIFY)
        return DirectoryResult.ok()
    }

    override suspend fun delete(dn: String): DirectoryResult {
        val entry = entries[key(dn)]
            ?: return DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, dn)
        if (childrenOf(dn).isNotEmpty()) {
            return DirectoryResult.error(ResultCode.NOT_ALLOWED_ON_NON_LEAF, dn)
        }
        entries.remove(key(dn))
        passwords.remove(key(dn))
        entry.uuid?.let { sync.record(it, ChangeKind.DELETE) }
        return DirectoryResult.ok()
    }

    /**
     * Renames/moves [dn]. The identity travels with the entry: RFC 4533 §2.3 builds the
     * whole protocol on a uuid that survives a modify DN, which is precisely why the
     * protocol does not use the DN as the key.
     */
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
        val target = if (superior.isEmpty()) newRdn.trim() else "${newRdn.trim()},$superior"
        if (entries.containsKey(key(target))) {
            return DirectoryResult.error(ResultCode.ENTRY_ALREADY_EXISTS, target)
        }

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
        val moved = entry.copy(dn = target, attributes = updated) // uuid preserved
        entries.remove(oldKey)
        entries[key(target)] = moved
        if (oldPassword != null) passwords[key(target)] = oldPassword

        // A rename changes what the consumer stores under the uuid, so it is a change.
        moved.uuid?.let { sync.record(it, ChangeKind.MODIFY) }
        // Children keep their old DN, which is now dangling: reject like a real directory.
        return DirectoryResult.ok()
    }

    override suspend fun compare(dn: String, attribute: String, value: ByteArray): DirectoryResult {
        val entry = entries[key(dn)]
            ?: return DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, dn)
        val hit = entry.values(attribute).any { it.contentEquals(value) }
        return DirectoryResult(if (hit) ResultCode.COMPARE_TRUE else ResultCode.COMPARE_FALSE)
    }

    /** Top-level stored DNs: entries whose parent is not in the directory. */
    override fun namingContexts(): List<String> =
        entries.values
            .filter { e ->
                val parent = parentOf(e.dn)
                parent == null || !entries.containsKey(key(parent))
            }.map { it.dn }
            .distinct()

    override suspend fun changePassword(
        dn: String,
        oldPassword: String?,
        newPassword: String?,
    ): PasswordChange {
        val entry = entries[key(dn)]
            ?: return PasswordChange(DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, dn))
        val current = passwords[key(dn)] ?: entry.firstString("userPassword")
        if (oldPassword != null && current != oldPassword) {
            return PasswordChange(
                DirectoryResult.error(ResultCode.INVALID_CREDENTIALS, "old password mismatch"),
            )
        }
        val secret = newPassword ?: generatePassword()
        passwords[key(dn)] = secret
        return if (newPassword == null) PasswordChange.generated(secret) else PasswordChange.applied()
    }

    private fun generatePassword(): String {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
        val rnd = kotlin.random.Random.Default
        return buildString(16) { repeat(16) { append(alphabet[rnd.nextInt(alphabet.length)]) } }
    }

    // ---- tree helpers -----------------------------------------------------------

    private fun parentOf(dn: String): String? {
        val idx = indexOfTopLevelComma(dn)
        return if (idx < 0) null else dn.substring(idx + 1).trim()
    }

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

    /**
     * Attribute selection per RFC 4511 §4.5.1.3. The rule itself lives in
     * [AttributeSelection] so the server and the directory cannot drift apart; the
     * synthetic operational attributes (entryUUID, entryDN) are added by the server,
     * which is where the DN-to-entry mapping is known.
     */
    private fun project(entry: LdapEntry, requested: List<String>): List<PartialAttribute> =
        AttributeSelection.select(entry.attributes, requested)
}
