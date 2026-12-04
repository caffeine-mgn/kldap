package pw.binom.ldap.service

import pw.binom.ldap.protocol.PartialAttribute
import java.io.File
import java.util.UUID
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * The SQLite store on its own, without a server in front of it.
 *
 * The directory tests run against [InMemoryStore], so a defect that lives only in this
 * implementation — how a row is written, how a table is read back — reaches production
 * through nothing but the end-to-end test, where it shows up as a strangely empty search.
 * Those two symptoms are far apart, which is the whole reason this file exists.
 */
class SqliteStoreTest {

    private val home: File = File(System.getProperty("java.io.tmpdir"), "kldap-store-${System.nanoTime()}")

    @AfterTest
    fun cleanup() {
        home.deleteRecursively()
    }

    @Test
    fun readsBackWhatWasWritten() {
        val db = home.resolve("directory.db")
        open(db).use { store ->
            store.transaction { insert(entry("dc=example,dc=org", "objectClass" to "top")) }
            store.transaction { insert(entry("uid=alice,dc=example,dc=org", "uid" to "alice")) }

            assertEquals(
                listOf("dc=example,dc=org", "uid=alice,dc=example,dc=org"),
                store.all().map { it.dn },
                "all() did not return the rows in insertion order",
            )
            assertNotNull(store.byKey(Dns.key("uid=alice,dc=example,dc=org")))
            // byUuid reads by identity rather than by name, which is how a synchronizer
            // resolves a change it was told about three cookies ago.
            assertNotNull(store.byUuid(uuidOfAlice(store)), "an entry was not found by its identity")
            assertNull(store.byKey(Dns.key("uid=nobody,dc=example,dc=org")))
        }
    }

    @Test
    fun findsChildrenByParentDn() {
        open(home.resolve("directory.db")).use { store ->
            store.transaction {
                insert(entry("dc=example,dc=org", "objectClass" to "top"))
                insert(entry("dc=people,dc=example,dc=org", "objectClass" to "organizationalUnit"))
                insert(entry("uid=alice,dc=people,dc=example,dc=org", "uid" to "alice"))
                // One level deeper. A subtree search walks parent by parent, so a child found
                // at one depth and missed at the next is exactly the defect this guards.
                insert(entry("cn=Ada,uid=alice,dc=people,dc=example,dc=org", "cn" to "Ada"))
            }

            assertEquals(
                listOf("dc=people,dc=example,dc=org"),
                store.childrenOf("dc=example,dc=org").map { it.dn },
            )
            assertEquals(
                listOf("uid=alice,dc=people,dc=example,dc=org"),
                store.childrenOf("dc=people,dc=example,dc=org").map { it.dn },
                "children of a deeper container were missed",
            )
            // Ada sits one level below alice: a subtree walk has to find her too, so the
            // third level is asserted separately rather than folded into the level above.
            assertEquals(
                listOf("cn=Ada,uid=alice,dc=people,dc=example,dc=org"),
                store.childrenOf("uid=alice,dc=people,dc=example,dc=org").map { it.dn },
            )
            assertEquals(
                emptyList(),
                store.childrenOf("cn=Ada,uid=alice,dc=people,dc=example,dc=org").map { it.dn },
                "a leaf reported children",
            )
        }
    }

    @Test
    fun keepsParentLookupIndependentOfHowADnIsWritten() {
        open(home.resolve("directory.db")).use { store ->
            store.transaction {
                insert(entry("dc=example,dc=org", "objectClass" to "top"))
                insert(entry("dc=people,dc=example,dc=org", "objectClass" to "organizationalUnit"))
                // Written the way a client might spell it; the row keeps that text but must
                // still hang off the same parent as its canonical self.
                insert(
                    StoredEntry(
                        dn = "UID=ALICE, DC=People,DC=Example,DC=org",
                        key = Dns.key("uid=alice,dc=people,dc=example,dc=org"),
                        uuid = UUID.randomUUID().toString(),
                        attributes = listOf(attribute("uid", "alice")),
                    ),
                )
            }

            assertEquals(
                listOf("UID=ALICE, DC=People,DC=Example,DC=org"),
                store.childrenOf("dc=people,dc=example,dc=org").map { it.dn },
                "a differently spaced or cased DN hung off a different parent",
            )
        }
    }

    @Test
    fun rollsATransactionBackAsAWhole() {
        open(home.resolve("directory.db")).use { store ->
            store.transaction { insert(entry("dc=example,dc=org", "objectClass" to "top")) }
            val failure = runCatching {
                store.transaction {
                    insert(entry("uid=bob,dc=example,dc=org", "uid" to "bob"))
                    error("the synchronizer's write was interrupted")
                }
            }.exceptionOrNull()
            assertNotNull(failure, "a failing transaction did not propagate")

            assertNull(store.byKey(Dns.key("uid=bob,dc=example,dc=org")), "a rolled-back entry survived")
            assertEquals(
                listOf("dc=example,dc=org"),
                store.all().map { it.dn },
                "the rollback took the committed entry with it",
            )
        }
    }

    @Test
    fun keepsTheDirectoryOnDiskAcrossReopen() {
        val db = home.resolve("directory.db")
        open(db).use { store ->
            store.transaction {
                insert(entry("dc=example,dc=org", "objectClass" to "top"))
                insert(entry("uid=carol,dc=example,dc=org", "uid" to "carol"))
            }
        }

        open(db).use { store ->
            assertEquals(
                listOf("dc=example,dc=org", "uid=carol,dc=example,dc=org"),
                store.all().map { it.dn },
                "a second opening did not see what the first wrote",
            )
            store.transaction { insert(entry("uid=dave,dc=example,dc=org", "uid" to "dave")) }
        }

        open(db).use { store ->
            assertEquals(3, store.all().size, "the second opening's write did not reach the file")
        }
    }

    @Test
    fun replacesAnEntryUnderTheSameKey() {
        open(home.resolve("directory.db")).use { store ->
            store.transaction {
                insert(entry("dc=example,dc=org", "objectClass" to "top"))
                insert(entry("uid=alice,dc=example,dc=org", "uid" to "alice", "sn" to "Arden"))
            }

            val key = Dns.key("uid=alice,dc=example,dc=org")
            store.transaction {
                val existing = assertNotNull(find(key))
                update(existing.copy(attributes = listOf(attribute("uid", "alice"), attribute("sn", "Bolt"))))
            }

            val alice = assertNotNull(store.byKey(key))
            assertEquals(
                setOf("uid", "sn"),
                alice.attributes.map { it.type.lowercase() }.toSet(),
                "a replace kept an attribute the new value did not carry",
            )
            assertEquals("Bolt", alice.first("sn"))
        }
    }

    @Test
    fun reportsAVisibleErrorWhenTheDatabaseFileIsNotADatabase() {
        val notADatabase = home.resolve("directory.db").apply {
            parentFile.mkdirs()
            writeText("this is a text file pretending to be SQLite")
        }

        val failure = runCatching { SqliteStore.open(notADatabase.path) }.exceptionOrNull()
        assertNotNull(failure, "opening a file that is not a database was reported as success")
    }

    private fun open(path: File): DirectoryStore {
        home.mkdirs()
        return SqliteStore.open(path.path)
    }

    private fun uuidOfAlice(store: DirectoryStore): String =
        assertNotNull(store.byKey(Dns.key("uid=alice,dc=example,dc=org"))).uuid

    private fun attribute(
        name: String,
        value: String,
    ): PartialAttribute = PartialAttribute(type = name, values = listOf(value.encodeToByteArray()))

    private fun entry(
        dn: String,
        vararg attributes: Pair<String, String>,
    ): StoredEntry =
        StoredEntry(
            dn = dn,
            key = Dns.key(dn),
            uuid = UUID.randomUUID().toString(),
            attributes = attributes.map { (name, value) -> attribute(name, value) },
        )
}
