package pw.binom.ldap.service

import kotlinx.coroutines.runBlocking
import pw.binom.ldap.domain.LdapUuid
import pw.binom.ldap.protocol.AttributeSelection
import pw.binom.ldap.protocol.ChangeOperation
import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.Modification
import pw.binom.ldap.protocol.PartialAttribute
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope
import pw.binom.ldap.server.DirectoryResult
import pw.binom.ldap.server.LdapEntry
import pw.binom.ldap.server.RequestContext
import pw.binom.ldap.server.SyncEngine
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// The directory `Main` starts, and the DNs its policy is written around: rows in an
// `InMemoryStore`, the naming context and `cn=sync` from the configuration, and two ordinary
// people created through the administrative `add`. Every test builds its own, because the
// interesting assertions are about what a caller gets *next* — a shared directory would make
// those depend on the order the tests happened to run in.
private const val SUFFIX = "dc=example,dc=org"
private const val SYNC_DN = "cn=sync,dc=example,dc=org"
private const val SYNC_PASSWORD = "sync-secret"
private const val ALICE_DN = "uid=alice,dc=example,dc=org"
private const val BOB_DN = "uid=bob,dc=example,dc=org"
private const val CAROL_DN = "uid=carol,dc=example,dc=org"
private const val PEOPLE_DN = "ou=people,dc=example,dc=org"
private const val ALICE_PASSWORD = "alice-secret"
private const val BOB_PASSWORD = "bob-secret"
private const val HASH_PREFIX = "{PBKDF2-SHA256}"

private fun adminContext(secured: Boolean = true): RequestContext = RequestContext(SYNC_DN, secured)

private fun aliceContext(secured: Boolean = true): RequestContext = RequestContext(ALICE_DN, secured)

private fun person(uid: String, password: String): List<PartialAttribute> =
    listOf(
        attribute("objectClass", "top", "person", "organizationalPerson"),
        attribute("uid", uid),
        attribute("cn", uid),
        attribute("userPassword", password),
    )

private fun organizationalUnit(name: String): List<PartialAttribute> =
    listOf(attribute("objectClass", "top", "organizationalUnit"), attribute("ou", name))

private fun attribute(
    type: String,
    vararg values: String,
): PartialAttribute = PartialAttribute(type, values.map { it.encodeToByteArray() })

private val SYNC_ADMIN = AdminConfig(dn = SYNC_DN, password = SYNC_PASSWORD)

private fun config(access: AccessConfig = AccessConfig()): ServiceConfig =
    ServiceConfig(directory = DirectoryConfig(suffix = SUFFIX, admins = listOf(SYNC_ADMIN)), access = access)

/** A directory over a given store, as empty as the store. */
private fun storeDir(store: InMemoryStore): Directory = Directory(store, config())

/** A bootstrapped directory with Alice and Bob under the suffix. */
private fun directory(access: AccessConfig = AccessConfig()): Directory {
    val dir = Directory(InMemoryStore(), config(access))
    dir.bootstrap()
    runBlocking {
        requireSuccess(dir.add(adminContext(), ALICE_DN, person("alice", ALICE_PASSWORD)))
        requireSuccess(dir.add(adminContext(), BOB_DN, person("bob", BOB_PASSWORD)))
    }
    return dir
}

private fun requireSuccess(result: DirectoryResult) {
    assertEquals(ResultCode.SUCCESS, result.code, result.diagnostic)
}

/** The caller's own entry, as it may be read back. */
private suspend fun Directory.ownEntry(request: RequestContext): DirectoryResult =
    search(request, request.boundDn.orEmpty(), SearchScope.BASE_OBJECT, LdapFilter.present("uid"), emptyList(), 0)

/** The protocol answer of a search, with the gate attached: [request] is who is asking. */
private suspend fun Directory.read(
    request: RequestContext,
    baseDn: String,
    scope: SearchScope = SearchScope.BASE_OBJECT,
): DirectoryResult = search(request, baseDn, scope, LdapFilter.present("objectClass"), emptyList(), 0)

private suspend fun Directory.entry(dn: String): LdapEntry? = read(adminContext(), dn).entries.firstOrNull()

private suspend fun Directory.values(
    dn: String,
    type: String,
): List<String> = entry(dn)?.values(type)?.map { it.decodeToString() }.orEmpty()

private suspend fun Directory.dnsUnder(baseDn: String): List<String> =
    read(adminContext(), baseDn, SearchScope.WHOLE_SUBTREE).entries.map { it.dn }

/**
 * The policy in front of the rows: who may read what, whose password change is a self-service
 * act and whose is an administrative one, and which protocol answer a caller gets when the
 * directory refuses.
 */
class DirectoryTest {
    @Test
    fun bootstrapCreatesTheSuffixAndTheAdmin() {
        val store = InMemoryStore()
        val dir = storeDir(store)
        // Nothing is readable until the naming context itself exists, and the sync account is
        // the one identity a deployment cannot work without.
        assertEquals(listOf(SUFFIX, SYNC_DN), dir.bootstrap())
        assertNotNull(store.byKey(Dns.key(SUFFIX)))
        assertNotNull(store.byKey(Dns.key(SYNC_DN)))
        assertEquals(2, store.all().size)
        assertEquals(listOf(SUFFIX), dir.namingContexts())
    }

    @Test
    fun secondBootstrapCreatesNothingAndKeepsTheRotatedPassword() = runBlocking<Unit> {
        val store = InMemoryStore()
        val dir = storeDir(store)
        dir.bootstrap()
        requireSuccess(dir.changePassword(adminContext(), SYNC_DN, SYNC_PASSWORD, "rotated").result)
        val engine = dir.syncEngine()
        val cookie = engine.currentCookie()
        val size = engine.logSize()

        // A restart that wrote the configuration file's secret back would undo the rotation and
        // hand whoever can read that file the administrator account.
        assertEquals(emptyList<String>(), dir.bootstrap())
        assertEquals(2, store.all().size)
        assertEquals(size, engine.logSize())
        assertTrue(cookie.contentEquals(engine.currentCookie()))
        assertEquals(ResultCode.INVALID_CREDENTIALS, dir.bind(SYNC_DN, SYNC_PASSWORD).code)
        assertEquals(ResultCode.SUCCESS, dir.bind(SYNC_DN, "rotated").code)
    }

    @Test
    fun bindAcceptsTheRightPassword() = runBlocking<Unit> {
        val dir = directory()
        requireSuccess(dir.bind(SYNC_DN, SYNC_PASSWORD))
        requireSuccess(dir.bind(ALICE_DN, ALICE_PASSWORD))
    }

    @Test
    fun bindRejectsAWrongPassword() = runBlocking<Unit> {
        val dir = directory()
        val result = dir.bind(ALICE_DN, "not-alices")
        assertEquals(ResultCode.INVALID_CREDENTIALS, result.code)
        assertEquals("invalid credentials", result.diagnostic)
    }

    @Test
    fun bindOfAnUnknownDnSaysExactlyWhatAWrongPasswordSays() = runBlocking<Unit> {
        val dir = directory()
        val wrong = dir.bind(ALICE_DN, "not-alices")
        val unknown = dir.bind("uid=nobody,dc=example,dc=org", ALICE_PASSWORD)
        // Telling the two apart is a free list of every account in the directory.
        assertEquals(ResultCode.INVALID_CREDENTIALS, unknown.code)
        assertEquals(wrong.code, unknown.code)
        assertEquals(wrong.diagnostic, unknown.diagnostic)
    }

    @Test
    fun anonymousBindIsRefusedByDefault() = runBlocking<Unit> {
        val dir = directory()
        assertEquals(ResultCode.INVALID_CREDENTIALS, dir.bind("", "").code)
    }

    @Test
    fun anonymousBindIsAcceptedWhenAnonymousReadIsAllowed() = runBlocking<Unit> {
        val dir = directory(access = AccessConfig(allowAnonymousRead = true))
        requireSuccess(dir.bind("", ""))
        // An open door for reading is not a door onto the hashes.
        val entries = dir.read(RequestContext.ANONYMOUS, SUFFIX, SearchScope.WHOLE_SUBTREE).entries
        assertEquals(4, entries.size)
        assertTrue(entries.none { it.attribute("userPassword") != null })
    }

    @Test
    fun aUserSearchingAnotherEntryIsRefused() = runBlocking<Unit> {
        val dir = directory()
        val result = dir.read(aliceContext(), BOB_DN)
        assertEquals(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, result.code)
        assertTrue(result.entries.isEmpty())
    }

    @Test
    fun aUserReadingTheirOwnEntrySucceeds() = runBlocking<Unit> {
        val dir = directory()
        val own = dir.ownEntry(aliceContext())
        requireSuccess(own)
        assertEquals(listOf(ALICE_DN), own.entries.map { it.dn })
    }

    @Test
    fun anAdminReadsTheWholeSubtree() = runBlocking<Unit> {
        val dir = directory()
        assertEquals(
            listOf(ALICE_DN, BOB_DN, SUFFIX, SYNC_DN).sorted(),
            dir.dnsUnder(SUFFIX).sorted(),
        )
    }

    @Test
    fun aSearchReturnsNoPasswordEvenToAnAdmin() = runBlocking<Unit> {
        val store = InMemoryStore()
        val dir = storeDir(store)
        dir.bootstrap()
        // The hash is in the row; only the projection keeps it out of the answer, and the
        // administrator who owns the entry does not get it either.
        val stored = assertNotNull(store.byKey(Dns.key(SYNC_DN))?.first("userPassword"))
        assertTrue(stored.startsWith(HASH_PREFIX), "the administrator's password was not hashed: $stored")
        val entries = dir.read(adminContext(), SUFFIX, SearchScope.WHOLE_SUBTREE).entries
        assertEquals(2, entries.size)
        assertTrue(entries.any { it.dn == SYNC_DN })
        assertTrue(entries.none { it.attribute("userPassword") != null })
    }

    @Test
    fun aFilterCannotProbeThePassword() = runBlocking<Unit> {
        val dir = directory()
        val result = dir.search(
            adminContext(),
            SUFFIX,
            SearchScope.WHOLE_SUBTREE,
            LdapFilter.eq("userPassword", SYNC_PASSWORD),
            emptyList(),
            0,
        )
        // Matching runs on what the caller may see, so a search cannot be turned into a
        // hash-guessing machine that answers one guess per request.
        requireSuccess(result)
        assertTrue(result.entries.isEmpty())
    }

    @Test
    fun aSearchReturnsOnlyTheTypesItWasAskedFor() = runBlocking<Unit> {
        val dir = directory()
        val uid = dir.search(
            adminContext(),
            ALICE_DN,
            SearchScope.BASE_OBJECT,
            LdapFilter.present("uid"),
            listOf("uid"),
            0,
        )
        val selected = assertNotNull(uid.entries.singleOrNull())
        assertEquals(listOf("uid"), selected.attributes.map { it.type })
        val nothing = dir.search(
            adminContext(),
            ALICE_DN,
            SearchScope.BASE_OBJECT,
            LdapFilter.present("uid"),
            listOf("1.1"),
            0,
        )
        val bare = assertNotNull(nothing.entries.singleOrNull())
        assertTrue(bare.attributes.isEmpty())
    }

    @Test
    fun typesOnlyLeavesEveryTypeWithoutAValue() = runBlocking<Unit> {
        val dir = directory()
        // The flag itself belongs to the search request, which the server applies on top of
        // what the directory returns; the projection only works if the directory hands back
        // named types with the password still stripped.
        val alice = assertNotNull(dir.entry(ALICE_DN))
        val typesOnly = AttributeSelection.select(alice.attributes, emptyList(), typesOnly = true)
        assertEquals(alice.attributes.map { it.type }, typesOnly.map { it.type })
        assertTrue(typesOnly.isNotEmpty())
        assertTrue(typesOnly.all { it.values.isEmpty() })
    }

    @Test
    fun compareOnThePasswordIsRefusedRatherThanAnswered() = runBlocking<Unit> {
        val dir = directory()
        for (type in listOf("userPassword", "userPassword;binary", "USERPASSWORD")) {
            val result = dir.compare(adminContext(), SYNC_DN, type, SYNC_PASSWORD.encodeToByteArray())
            // A compare hands back one bit per request and never shows up in a search: answering
            // it about `userPassword` is a credential oracle, so the answer is a refusal.
            assertTrue(
                result.code != ResultCode.COMPARE_TRUE && result.code != ResultCode.COMPARE_FALSE,
                "$type was answered with ${result.code}",
            )
            assertEquals(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, result.code)
        }
    }

    @Test
    fun compareAnswersAnOrdinaryAttribute() = runBlocking<Unit> {
        val dir = directory()
        val truth = dir.compare(adminContext(), ALICE_DN, "uid", "alice".encodeToByteArray())
        val lie = dir.compare(adminContext(), ALICE_DN, "uid", "bob".encodeToByteArray())
        assertEquals(ResultCode.COMPARE_TRUE, truth.code)
        assertEquals(ResultCode.COMPARE_FALSE, lie.code)
    }

    @Test
    fun aSingleLevelSearchReturnsOnlyDirectChildren() = runBlocking<Unit> {
        val dir = directory()
        val carol = Dns.childOf("uid=carol", PEOPLE_DN)
        requireSuccess(dir.add(adminContext(), PEOPLE_DN, organizationalUnit("people")))
        requireSuccess(dir.add(adminContext(), carol, person("carol", "carol-secret")))
        val result = dir.read(adminContext(), SUFFIX, SearchScope.SINGLE_LEVEL)
        // Carol is a grandchild here; a scope that ignored depth would hand her to a caller
        // asking only for what sits directly under the suffix.
        assertEquals(listOf(ALICE_DN, BOB_DN, PEOPLE_DN, SYNC_DN).sorted(), result.entries.map { it.dn }.sorted())
        assertFalse(result.entries.map { it.dn }.contains(carol), "a grandchild came back from a one-level search")
    }

    @Test
    fun aBaseObjectSearchReturnsTheBaseAlone() = runBlocking<Unit> {
        val dir = directory()
        val result = dir.read(aliceContext(), ALICE_DN, SearchScope.BASE_OBJECT)
        assertEquals(1, result.entries.size)
        assertEquals(ALICE_DN, result.entries.single().dn)
    }

    @Test
    fun aSearchOfAnUnknownBaseGivesNoSuchObject() = runBlocking<Unit> {
        val dir = directory()
        val result = dir.read(adminContext(), "uid=nobody,dc=example,dc=org", SearchScope.BASE_OBJECT)
        assertEquals(ResultCode.NO_SUCH_OBJECT, result.code)
    }

    @Test
    fun aSizeLimitTruncatesWhatIsReturned() = runBlocking<Unit> {
        val dir = directory()
        val all = dir.dnsUnder(SUFFIX)
        assertEquals(4, all.size)
        val limited = dir.search(
            adminContext(),
            SUFFIX,
            SearchScope.WHOLE_SUBTREE,
            LdapFilter.present("objectClass"),
            emptyList(),
            2,
        )
        assertEquals(all.take(2), limited.entries.map { it.dn })
    }

    @Test
    fun aSelfServiceChangeVerifiesTheOldPassword() = runBlocking<Unit> {
        val dir = directory()
        requireSuccess(dir.changePassword(aliceContext(), ALICE_DN, ALICE_PASSWORD, "alice-new").result)
        requireSuccess(dir.bind(ALICE_DN, "alice-new"))
        assertEquals(ResultCode.INVALID_CREDENTIALS, dir.bind(ALICE_DN, ALICE_PASSWORD).code)
    }

    @Test
    fun aSelfServiceChangeRejectsAWrongOldPassword() = runBlocking<Unit> {
        val dir = directory()
        val change = dir.changePassword(aliceContext(), ALICE_DN, "not-alices", "alice-new")
        assertEquals(ResultCode.INVALID_CREDENTIALS, change.result.code)
        // A refused change must leave the account exactly as it was.
        requireSuccess(dir.bind(ALICE_DN, ALICE_PASSWORD))
        assertEquals(ResultCode.INVALID_CREDENTIALS, dir.bind(ALICE_DN, "alice-new").code)
    }

    @Test
    fun aNonAdminCannotResetSomebodyElsesPassword() = runBlocking<Unit> {
        val dir = directory()
        val change = dir.changePassword(aliceContext(), BOB_DN, null, "taken-by-alice")
        assertEquals(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, change.result.code)
        requireSuccess(dir.bind(BOB_DN, BOB_PASSWORD))
    }

    @Test
    fun anAdminResetNeedsNoOldPasswordOverASecuredConnection() = runBlocking<Unit> {
        val dir = directory()
        requireSuccess(dir.changePassword(adminContext(), BOB_DN, null, "bob-new").result)
        requireSuccess(dir.bind(BOB_DN, "bob-new"))
        assertEquals(ResultCode.INVALID_CREDENTIALS, dir.bind(BOB_DN, BOB_PASSWORD).code)
    }

    @Test
    fun anAdminResetOverCleartextIsRefused() = runBlocking<Unit> {
        val dir = directory()
        val change = dir.changePassword(adminContext(secured = false), BOB_DN, null, "overheard")
        // Resetting a secret the target never chose, in plaintext, belongs to whoever is
        // listening; nothing tells the operator it happened.
        assertEquals(ResultCode.STRONGER_AUTH_REQUIRED, change.result.code)
        requireSuccess(dir.bind(BOB_DN, BOB_PASSWORD))
    }

    @Test
    fun aGeneratedPasswordIsHandedBackAndBinds() = runBlocking<Unit> {
        val store = InMemoryStore()
        val dir = storeDir(store)
        dir.bootstrap()
        requireSuccess(dir.add(adminContext(), ALICE_DN, person("alice", ALICE_PASSWORD)))
        val change = dir.changePassword(adminContext(), ALICE_DN, null, null)
        requireSuccess(change.result)
        val generated = assertNotNull(change.generatedPassword)
        assertTrue(generated.isNotEmpty())
        requireSuccess(dir.bind(ALICE_DN, generated))
        assertEquals(ResultCode.INVALID_CREDENTIALS, dir.bind(ALICE_DN, ALICE_PASSWORD).code)
        val stored = assertNotNull(store.byKey(Dns.key(ALICE_DN))?.first("userPassword"))
        assertTrue(stored.startsWith(HASH_PREFIX), "stored password was not hashed: $stored")
        assertTrue(generated != stored, "the generated secret was written down as it stands")
    }

    @Test
    fun addingTwiceGivesEntryAlreadyExists() = runBlocking<Unit> {
        val dir = directory()
        requireSuccess(dir.add(adminContext(), CAROL_DN, person("carol", "carol-secret")))
        val again = dir.add(adminContext(), CAROL_DN, person("carol", "someone-else"))
        // A second add that quietly updated instead would let a caller with add rights but no
        // modify rights replace an account wholesale.
        assertEquals(ResultCode.ENTRY_ALREADY_EXISTS, again.code)
        requireSuccess(dir.bind(CAROL_DN, "carol-secret"))
    }

    @Test
    fun addingUnderAMissingParentGivesNoSuchObject() = runBlocking<Unit> {
        val dir = directory()
        val dn = Dns.childOf("uid=carol", PEOPLE_DN)
        val result = dir.add(adminContext(), dn, person("carol", "carol-secret"))
        assertEquals(ResultCode.NO_SUCH_OBJECT, result.code)
        assertNull(dir.entry(dn))
    }

    @Test
    fun addingOutsideTheNamingContextIsRefused() = runBlocking<Unit> {
        val dir = directory()
        val result = dir.add(adminContext(), "uid=carol,dc=elsewhere,dc=example", person("carol", "carol-secret"))
        assertEquals(ResultCode.UNWILLING_TO_PERFORM, result.code)
    }

    @Test
    fun anAddedPasswordIsStoredAsAHash() = runBlocking<Unit> {
        val store = InMemoryStore()
        val dir = storeDir(store)
        dir.bootstrap()
        requireSuccess(dir.add(adminContext(), CAROL_DN, person("carol", "carol-secret")))
        val stored = assertNotNull(store.byKey(Dns.key(CAROL_DN))?.first("userPassword"))
        assertTrue(stored.startsWith(HASH_PREFIX), "the plaintext went to the store: $stored")
        assertTrue("carol-secret" != stored)
        requireSuccess(dir.bind(CAROL_DN, "carol-secret"))
    }

    @Test
    fun modifyReplacesAddsAndDeletesValues() = runBlocking<Unit> {
        val dir = directory()
        requireSuccess(
            dir.modify(
                adminContext(),
                ALICE_DN,
                listOf(
                    Modification(ChangeOperation.REPLACE, attribute("cn", "Alice Anderson")),
                    Modification(ChangeOperation.ADD, attribute("description", "first", "second")),
                ),
            ),
        )
        assertEquals(listOf("Alice Anderson"), dir.values(ALICE_DN, "cn"))
        assertEquals(listOf("first", "second"), dir.values(ALICE_DN, "description"))
        assertEquals(listOf("alice"), dir.values(ALICE_DN, "uid"))
        requireSuccess(
            dir.modify(
                adminContext(),
                ALICE_DN,
                listOf(Modification(ChangeOperation.DELETE, attribute("description", "first"))),
            ),
        )
        assertEquals(listOf("second"), dir.values(ALICE_DN, "description"))
    }

    @Test
    fun aModifiedPasswordIsStoredAsAHashAndReplacesTheOldOne() = runBlocking<Unit> {
        val store = InMemoryStore()
        val dir = storeDir(store)
        dir.bootstrap()
        requireSuccess(dir.add(adminContext(), ALICE_DN, person("alice", ALICE_PASSWORD)))
        requireSuccess(
            dir.modify(
                adminContext(),
                ALICE_DN,
                listOf(Modification(ChangeOperation.REPLACE, attribute("userPassword", "alice-new"))),
            ),
        )
        // A modify that wrote the literal it was given would put every password in the database
        // in the form somebody typed it.
        val stored = assertNotNull(store.byKey(Dns.key(ALICE_DN))?.first("userPassword"))
        assertTrue(stored.startsWith(HASH_PREFIX), "the plaintext went to the store: $stored")
        requireSuccess(dir.bind(ALICE_DN, "alice-new"))
        assertEquals(ResultCode.INVALID_CREDENTIALS, dir.bind(ALICE_DN, ALICE_PASSWORD).code)
    }

    @Test
    fun deleteRemovesALeaf() = runBlocking<Unit> {
        val dir = directory()
        requireSuccess(dir.add(adminContext(), CAROL_DN, person("carol", "carol-secret")))
        requireSuccess(dir.delete(adminContext(), CAROL_DN))
        assertNull(dir.entry(CAROL_DN))
        // A deleted account cannot authenticate: bind answers exactly as it does for a wrong
        // password, which is also why it cannot be used to ask whether the entry is gone.
        assertEquals(ResultCode.INVALID_CREDENTIALS, dir.bind(CAROL_DN, "carol-secret").code)
    }

    @Test
    fun deleteOfAnEntryWithChildrenGivesNotAllowedOnNonLeaf() = runBlocking<Unit> {
        val dir = directory()
        val carol = Dns.childOf("uid=carol", PEOPLE_DN)
        requireSuccess(dir.add(adminContext(), PEOPLE_DN, organizationalUnit("people")))
        requireSuccess(dir.add(adminContext(), carol, person("carol", "carol-secret")))
        val result = dir.delete(adminContext(), PEOPLE_DN)
        // There is no recycle bin, and a cascading delete would be copied out to every consumer
        // as the truth before anyone noticed the mistyped DN.
        assertEquals(ResultCode.NOT_ALLOWED_ON_NON_LEAF, result.code)
        assertTrue(dir.entry(PEOPLE_DN) != null, "the parent disappeared alongside the refusal")
        assertTrue(dir.entry(carol) != null, "the child disappeared alongside the refusal")
    }

    @Test
    fun deleteOfTheSuffixItselfIsRefused() = runBlocking<Unit> {
        val dir = directory()
        val result = dir.delete(adminContext(), SUFFIX)
        // Cascading a delete of the root would take the whole directory with it and tell the
        // synchronizer that was the truth.
        assertEquals(ResultCode.UNWILLING_TO_PERFORM, result.code)
        assertTrue(dir.entry(SUFFIX) != null, "the naming context is gone after a refused delete")
    }

    @Test
    fun modifyDnKeepsTheIdentityItRenamed() = runBlocking<Unit> {
        val dir = directory()
        val alice2 = Dns.childOf("uid=alice2", SUFFIX)
        val before = assertNotNull(dir.entry(ALICE_DN))
        requireSuccess(dir.modifyDn(adminContext(), ALICE_DN, "uid=alice2", true, null))
        val after = assertNotNull(dir.entry(alice2))
        // RFC 4533 makes the uuid what a consumer follows an entry by, so a rename that minted a
        // new one is copied out as "delete that account and create a different person".
        assertEquals(before.uuid, after.uuid)
        assertEquals(listOf("alice2"), after.values("uid").map { it.decodeToString() })
        assertNull(dir.entry(ALICE_DN))
    }

    @Test
    fun modifyDnKeepsTheOldRdnValueWhenToldTo() = runBlocking<Unit> {
        val dir = directory()
        val alice2 = Dns.childOf("uid=alice2", SUFFIX)
        requireSuccess(dir.modifyDn(adminContext(), ALICE_DN, "uid=alice2", false, null))
        assertEquals(listOf("alice", "alice2"), dir.values(alice2, "uid"))
    }

    @Test
    fun modifyDnRefusesATargetThatAlreadyExists() = runBlocking<Unit> {
        val dir = directory()
        val result = dir.modifyDn(adminContext(), ALICE_DN, "uid=bob", true, null)
        assertEquals(ResultCode.ENTRY_ALREADY_EXISTS, result.code)
        // The refused rename left both entries where they were.
        assertNotNull(dir.entry(ALICE_DN))
        assertNotNull(dir.entry(BOB_DN))
        requireSuccess(dir.bind(ALICE_DN, ALICE_PASSWORD))
    }

    @Test
    fun everyChangeIsJournaledAndTheCookieMoves() = runBlocking<Unit> {
        val dir = directory()
        val engine = dir.syncEngine()
        val cookie = engine.currentCookie()
        val cn = listOf(Modification(ChangeOperation.REPLACE, attribute("cn", "Alice Anderson")))
        record(engine, "add") { dir.add(adminContext(), CAROL_DN, person("carol", "carol-secret")) }
        record(engine, "modify") { dir.modify(adminContext(), ALICE_DN, cn) }
        record(engine, "password change") { dir.changePassword(adminContext(), ALICE_DN, null, "alice-new").result }
        record(engine, "rename") { dir.modifyDn(adminContext(), ALICE_DN, "uid=alice2", true, null) }
        record(engine, "delete") { dir.delete(adminContext(), CAROL_DN) }
        assertFalse(cookie.contentEquals(engine.currentCookie()), "no cookie for a consumer to replay")
        val quiet = engine.logSize()
        dir.add(adminContext(), "uid=x,dc=elsewhere,dc=example", organizationalUnit("x"))
        assertEquals(quiet, engine.logSize(), "a refused add was journalled as though it had happened")
    }

    private fun record(
        engine: SyncEngine,
        what: String,
        change: suspend () -> DirectoryResult,
    ) {
        val size = engine.logSize()
        val cookie = engine.currentCookie()
        requireSuccess(runBlocking { change() })
        assertEquals(size + 1, engine.logSize(), "$what did not reach the sync journal")
        assertFalse(cookie.contentEquals(engine.currentCookie()), "$what left the cookie where it was")
    }

    /**
     * The store's own promise, checked through the same [DirectoryStore] contract `Main` hands
     * the directory: a transaction that stops halfway leaves neither of its writes behind, so
     * no consumer is ever told about an entry that was only half applied.
     */
    @Test
    fun aRolledBackTransactionLeavesNoHalfAppliedEntry() = runBlocking<Unit> {
        val store = InMemoryStore()
        val dir = Directory(store, config())
        dir.bootstrap()
        requireSuccess(dir.add(adminContext(), ALICE_DN, person("alice", ALICE_PASSWORD)))
        val before = store.all()
        val aliceKey = Dns.key(ALICE_DN)
        assertFailsWith<IllegalStateException> {
            store.transaction {
                val alice = assertNotNull(find(aliceKey))
                update(alice.copy(attributes = listOf(attribute("cn", "half applied"))))
                insert(StoredEntry.of(BOB_DN, LdapUuid.random().toString(), person("bob", BOB_PASSWORD)))
                delete(aliceKey)
                throw IllegalStateException("the connection dropped halfway through")
            }
        }
        assertEquals(before, store.all())
        assertNotNull(store.byKey(aliceKey))
        assertNull(store.byKey(Dns.key(BOB_DN)))
        assertEquals(ResultCode.SUCCESS, dir.bind(ALICE_DN, ALICE_PASSWORD).code)
        assertNull(dir.entry(BOB_DN))
        assertEquals(ResultCode.NO_SUCH_OBJECT, dir.read(adminContext(), BOB_DN).code)
    }
}
