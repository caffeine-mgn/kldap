package pw.binom.ldap.service

/**
 * [DirectoryStore] in memory: the same contract as [SqliteStore], without the file.
 *
 * Tests exercise access policy and tree behaviour through it, which keeps a policy bug
 * distinguishable from a storage bug. Writes are staged and applied only on a clean return
 * from [transaction], so a mutation that fails halfway leaves the store exactly as it was —
 * the property SQLite gets from a real transaction and that the tests rely on. The
 * identities are checked before anything is written, because an all-or-nothing store that
 * only *mostly* is would hide the failure mode it exists to model.
 */
internal class InMemoryStore(
    entries: List<StoredEntry> = emptyList(),
) : DirectoryStore {
    private val rows = LinkedHashMap<String, StoredEntry>()
    private val uuids = HashSet<String>()
    private var inTransaction = false

    init {
        for (entry in entries) {
            require(rows.put(entry.key, entry) == null) { "duplicate key ${entry.key}" }
            require(uuids.add(entry.uuid)) { "duplicate uuid ${entry.uuid}" }
        }
    }

    override fun all(): List<StoredEntry> = synchronized(rows) { rows.values.toList() }

    override fun byKey(key: String): StoredEntry? = synchronized(rows) { rows[key] }

    override fun byUuid(uuid: String): StoredEntry? =
        synchronized(rows) { rows.values.firstOrNull { it.uuid == uuid } }

    override fun childrenOf(parentDn: String): List<StoredEntry> {
        val parentKey = Dns.key(Dns.normalize(parentDn))
        return synchronized(rows) {
            rows.values.filter { entry ->
                Dns.parentOf(entry.dn)?.let { Dns.key(it) == parentKey } == true
            }
        }
    }

    override fun <T> transaction(action: Transaction.() -> T): T =
        synchronized(rows) {
            // Nesting would apply an inner commit and then apply it again in the outer one;
            // failing loudly is friendlier than a data corruption that only shows in tests.
            check(!inTransaction) { "nested transaction" }
            inTransaction = true
            try {
                val staged = StagedTransaction()
                val result = staged.action()
                staged.commit()
                result
            } finally {
                inTransaction = false
            }
        }

    private inner class StagedTransaction : Transaction {
        /** [null] means "delete": one ordered map keeps a later write from hiding an earlier one. */
        private val pending = LinkedHashMap<String, StoredEntry?>()

        override fun insert(entry: StoredEntry) {
            pending[entry.key] = entry
        }

        override fun update(entry: StoredEntry) {
            pending[entry.key] = entry
        }

        override fun delete(key: String) {
            pending[key] = null
        }

        override fun find(key: String): StoredEntry? =
            if (pending.containsKey(key)) pending[key] else rows[key]

        fun commit() {
            // Identity is validated against the state the transaction will leave behind, and
            // before a single row moves: a failed check must not leave writes on the floor.
            val owners = HashMap<String, String>() // uuid -> key
            rows.forEach { (key, entry) -> if (!pending.containsKey(key)) owners[entry.uuid] = key }
            for ((key, entry) in pending) {
                if (entry == null) continue
                val owner = owners[entry.uuid]
                require(owner == null || owner == key) { "uuid ${entry.uuid} is already used by $owner" }
                owners[entry.uuid] = key
            }
            // From here the changes are plain map writes, so they cannot fail halfway.
            pending.forEach { (key, entry) ->
                if (entry == null) {
                    rows.remove(key)?.let { uuids -= it.uuid }
                } else {
                    rows.put(key, entry)?.let { uuids -= it.uuid }
                    uuids += entry.uuid
                }
            }
        }
    }

    override fun close() {
        // Nothing to release; kept so callers can hold the store in `use { }` uniformly.
    }
}
