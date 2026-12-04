package pw.binom.ldap.service

import pw.binom.ldap.protocol.PartialAttribute

/**
 * One directory entry as it is kept: its DN, the [key] it is matched by, its immutable
 * identity [uuid] and its [attributes].
 *
 * The DN and the key are stored apart on purpose: the DN is what clients are told and has
 * to keep the spelling they used, while the key is what everything else compares on. Keeping
 * only one of the two either renames entries behind a client's back or makes `dc=Example`
 * and `dc=example` two different people.
 *
 * [uuid] is canonical 36-character text rather than bytes because it is a primary key: a
 * store that cannot compare it as text could not enforce the one rule that matters, that no
 * identity is ever handed out twice.
 */
internal data class StoredEntry(
    val dn: String,
    val key: String,
    val uuid: String,
    val attributes: List<PartialAttribute>,
) {
    /** First value of [name] as text, case-insensitive on the type, or null when absent. */
    fun first(name: String): String? = attributes
        .firstOrNull { it.type.equals(name, ignoreCase = true) }
        ?.values
        ?.firstOrNull()
        ?.decodeToString()

    /** True when the entry carries [name] at all, whatever its value. */
    fun has(name: String): Boolean = attributes.any { it.type.equals(name, ignoreCase = true) }

    companion object {
        /** An entry ready to store: [dn] is normalized, [key] derived from it by [Dns]. */
        fun of(dn: String, uuid: String, attributes: List<PartialAttribute>): StoredEntry {
            val normalized = Dns.normalize(dn)
            return StoredEntry(dn = normalized, key = Dns.key(normalized), uuid = uuid, attributes = attributes)
        }
    }
}

/**
 * The write side of a [DirectoryStore.transaction].
 *
 * Reads go through [find] rather than the store, because the decision a mutation makes
 * ("does this DN already exist?") has to see the writes the same transaction already
 * performed; reading past them would let one transaction create an entry twice.
 */
internal interface Transaction {
    /** Stores [entry] under a new key; a key or uuid already present is an error. */
    fun insert(entry: StoredEntry)

    /** Replaces the entry stored under `entry.key`, keeping that key. */
    fun update(entry: StoredEntry)

    /** Removes the entry stored under [key]; absent keys are ignored. */
    fun delete(key: String)

    /** The entry under [key] as this transaction sees it, including its own writes. */
    fun find(key: String): StoredEntry?
}

/**
 * Persistence of directory entries, and nothing else.
 *
 * The tree, the access policy and the synchronization journal live in [Directory]: the
 * store knows about none of them. [SqliteStore] is the production implementation, and the
 * tests drive the same contract through [InMemoryStore] so a policy bug stays
 * distinguishable from a storage bug.
 *
 * There is deliberately no journal table here. A second copy of "what changed" in the
 * database is a second thing to keep consistent with the first, and the pair diverges the
 * moment a transaction is rolled back halfway — a synchronizer then replays mutations the
 * entries never had.
 */
internal interface DirectoryStore : AutoCloseable {
    /** Every entry, in the order they were created. */
    fun all(): List<StoredEntry>

    /** The entry whose [StoredEntry.key] is [key], or null. */
    fun byKey(key: String): StoredEntry?

    /** The entry carrying this identity, or null. Used to keep uuids from being recycled. */
    fun byUuid(uuid: String): StoredEntry?

    /** Entries whose parent DN is [parentDn], in the order they were created. */
    fun childrenOf(parentDn: String): List<StoredEntry>

    /**
     * Runs [action] as one unit: either every write it performs survives or none does.
     *
     * A directory hands its contents to synchronizers, so a mutation that stopped halfway —
     * an entry renamed but its old row still there — would be copied out to every consumer
     * and be very hard to undo. Any [Throwable] must roll the writes back and be rethrown.
     */
    fun <T> transaction(action: Transaction.() -> T): T

    /** Releases the underlying resources; the store is unusable afterwards. */
    override fun close()
}
