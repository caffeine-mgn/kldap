package pw.binom.ldap.service

import java.io.File
import java.sql.Connection
import java.sql.DriverManager
import java.sql.ResultSet

/**
 * [DirectoryStore] in one SQLite file.
 *
 * No daemon to run and no schema service to administer. The property that actually matters
 * is atomicity: an LDAP mutation must be all-or-nothing, because a synchronizer faithfully
 * copies whatever half-written state survived a crash and spreads it to every consumer.
 * `journal_mode=WAL` keeps a reader (a search, which is what this directory mostly does)
 * from blocking the writer.
 *
 * One [Connection] guarded by [lock] is enough and is the honest shape: SQLite serializes
 * writers anyway, the write rate here is that of people editing accounts, and a connection
 * pool would only add a second thing to get wrong — SQLite transactions are per connection,
 * so a pooled connection handing out a transaction it did not open is exactly the bug the
 * monitor prevents.
 *
 * The tree is not a SQL hierarchy: children are found by comparing the parent part of each
 * stored DN in memory. A directory with tens of thousands of entries scans in milliseconds,
 * a `LIKE '%,dc=example'` pattern would have to escape every wildcard in the parent DN, and
 * a closure table is more machinery than this file is worth.
 */
internal class SqliteStore private constructor(
    private val db: Connection,
) : DirectoryStore {
    private val lock = Any()
    private var inTransaction = false

    companion object {
        private const val DRIVER = "org.sqlite.JDBC"
        private const val URL_PREFIX = "jdbc:sqlite:"
        private const val QUERY = "SELECT dn, dn_key, uuid, attrs FROM entries"

        /**
         * How long a statement waits for another writer's lock before failing. Without it a
         * search that overlaps a checkpoint returns SQLITE_BUSY as an LDAP operations error,
         * which looks to the client like a broken directory rather than a busy one.
         */
        private const val BUSY_TIMEOUT_MILLIS = 5_000

        /** Opens, and creates if needed, the database at [path]. */
        fun open(path: String): SqliteStore {
            File(path).absoluteFile.parentFile?.mkdirs()
            // Naming the driver, rather than leaving it to the service loader, keeps a fat
            // jar that lost `META-INF/services` failing with an error that says SQLite.
            Class.forName(DRIVER)
            val db = DriverManager.getConnection(URL_PREFIX + path)
            db.createStatement().use { it.execute("PRAGMA journal_mode=WAL") }
            db.createStatement().use { it.execute("PRAGMA busy_timeout=$BUSY_TIMEOUT_MILLIS") }
            val store = SqliteStore(db)
            store.createSchema()
            return store
        }
    }

    private fun createSchema() {
        synchronized(lock) {
            db.createStatement().use { statement ->
                // `uuid` carries both constraints because RFC 4533 needs both: an identity must
                // always exist, and it must never be handed out twice.
                statement.executeUpdate(
                    """
                    CREATE TABLE IF NOT EXISTS entries (
                        dn     TEXT NOT NULL,
                        dn_key TEXT NOT NULL PRIMARY KEY,
                        uuid   TEXT NOT NULL UNIQUE,
                        attrs  TEXT NOT NULL
                    )
                    """.trimIndent(),
                )
                // No index on `uuid`: the UNIQUE constraint above already is one.
            }
        }
    }

    override fun all(): List<StoredEntry> =
        synchronized(lock) {
            // The result set is read inside `use`: closing a Statement closes the ResultSet it
            // produced, so reading it afterwards yields an empty table rather than an error.
            // That is invisible in a unit test — and it empties every subtree search, because
            // children are found by scanning.
            db.createStatement().use { statement ->
                statement.executeQuery("$QUERY ORDER BY rowid").readEntries()
            }
        }

    override fun byKey(key: String): StoredEntry? =
        synchronized(lock) {
            db.prepareStatement("$QUERY WHERE dn_key=?").use { statement ->
                statement.setString(1, key)
                statement.executeQuery().readEntries().firstOrNull()
            }
        }

    override fun byUuid(uuid: String): StoredEntry? =
        synchronized(lock) {
            db.prepareStatement("$QUERY WHERE uuid=?").use { statement ->
                statement.setString(1, uuid)
                statement.executeQuery().readEntries().firstOrNull()
            }
        }

    override fun childrenOf(parentDn: String): List<StoredEntry> {
        val parentKey = Dns.key(Dns.normalize(parentDn))
        return all().filter { entry -> Dns.parentOf(entry.dn)?.let { Dns.key(it) == parentKey } == true }
    }

    override fun <T> transaction(action: Transaction.() -> T): T =
        synchronized(lock) {
            // SQLite has no nested transactions on a connection: a second BEGIN would fail in
            // a way that looks like disk trouble, so say what is really wrong instead.
            check(!inTransaction) { "this store is already inside a transaction" }
            inTransaction = true
            db.autoCommit = false
            try {
                val result = action(SqliteTransaction())
                db.commit()
                result
            } catch (failure: Throwable) {
                // The rollback itself is not allowed to replace [failure]: the caller needs the
                // reason the mutation failed, and a failed commit has usually not changed
                // anything for the rollback to matter.
                runCatching { db.rollback() }
                throw failure
            } finally {
                runCatching { db.autoCommit = true }
                inTransaction = false
            }
        }

    private inner class SqliteTransaction : Transaction {
        override fun insert(entry: StoredEntry) {
            db.prepareStatement("INSERT INTO entries(dn, dn_key, uuid, attrs) VALUES(?,?,?,?)").use { statement ->
                statement.setString(1, entry.dn)
                statement.setString(2, entry.key)
                statement.setString(3, entry.uuid)
                statement.setString(4, AttributeCodec.encode(entry.attributes))
                statement.executeUpdate()
            }
        }

        override fun update(entry: StoredEntry) {
            // A rename writes a new `dn` under the same `dn_key`. `uuid` is rewritten to the
            // value it already holds, and that is deliberate: nothing in this statement may
            // move an entry to a different identity, because that would read as a deletion
            // plus a creation on the other side of the wire.
            db.prepareStatement("UPDATE entries SET dn=?, uuid=?, attrs=? WHERE dn_key=?").use { statement ->
                statement.setString(1, entry.dn)
                statement.setString(2, entry.uuid)
                statement.setString(3, AttributeCodec.encode(entry.attributes))
                statement.setString(4, entry.key)
                statement.executeUpdate()
            }
        }

        override fun delete(key: String) {
            db.prepareStatement("DELETE FROM entries WHERE dn_key=?").use { statement ->
                statement.setString(1, key)
                statement.executeUpdate()
            }
        }

        /**
         * Reads on the same connection, so it sees this transaction's own uncommitted writes —
         * which is what lets a rename check the target it has just moved into place.
         */
        override fun find(key: String): StoredEntry? = byKey(key)
    }

    override fun close() {
        synchronized(lock) {
            // Swallowed on purpose: `close` usually runs on a shutdown path, and an error
            // there must not bury the reason the service is stopping.
            runCatching { db.close() }
        }
    }

    private fun ResultSet.readEntries(): List<StoredEntry> {
        val out = ArrayList<StoredEntry>()
        while (next()) {
            out += StoredEntry(
                dn = getString(1),
                key = getString(2),
                uuid = getString(3),
                attributes = AttributeCodec.decode(getString(4)),
            )
        }
        return out
    }
}
