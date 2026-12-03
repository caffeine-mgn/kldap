package pw.binom.ldap.server

import pw.binom.ldap.domain.LdapUuid
import pw.binom.ldap.domain.control.SyncRequest
import pw.binom.ldap.domain.control.SyncRequestMode
import pw.binom.ldap.domain.control.SyncStateType
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Synchronization engine semantics, independent of the protocol layer: the cookie
 * window, entry folding, phrasing dialects and the two honest refusals
 * (`e-syncRefreshRequired` and the filtered-out case).
 */
class SyncEngineTest {
    private val alice = LdapUuid.parse("00000000-0000-4000-8000-00000000000a")
    private val bob = LdapUuid.parse("00000000-0000-4000-8000-00000000000b")
    private val carol = LdapUuid.parse("00000000-0000-4000-8000-00000000000c")

    private fun request(
        cookie: ByteArray? = null,
        reloadHint: Boolean = false,
    ) = SyncRequest(SyncRequestMode.REFRESH_ONLY, cookie, reloadHint)

    /** A directory consisting of exactly [live]. */
    private fun live(
        vararg entries: Pair<LdapUuid, String>,
    ) = entries.toList()

    @Test
    fun firstSyncWithoutCookieReturnsFullContent() {
        val engine = SyncEngine()
        engine.record(alice, ChangeKind.ADD)
        engine.record(bob, ChangeKind.ADD)

        val plan = engine.plan(request(), live(alice to "cn=a", bob to "cn=b"))
        assertEquals(2, plan.entries.size)
        assertTrue(plan.entries.all { it.state == SyncStateType.ADD })
        assertTrue(!plan.refreshRequired)
        assertNotNull(plan.cookie)
    }

    @Test
    fun deltaContainsOnlyChangesSinceTheCookie() {
        val engine = SyncEngine()
        engine.record(alice, ChangeKind.ADD)
        val cookie = engine.currentCookie()

        engine.record(bob, ChangeKind.ADD)
        val plan = engine.plan(request(cookie), live(alice to "cn=a", bob to "cn=b"))

        assertEquals(1, plan.entries.size, "only bob changed after the cookie: ${plan.entries}")
        assertEquals(bob, plan.entries.single().uuid)
        assertEquals(SyncStateType.ADD, plan.entries.single().state)
        assertTrue(plan.deletedUuids.isEmpty())
    }

    @Test
    fun emptyDeltaWhenNothingChanged() {
        val engine = SyncEngine()
        engine.record(alice, ChangeKind.ADD)
        val cookie = engine.currentCookie()

        val plan = engine.plan(request(cookie), live(alice to "cn=a"))
        assertTrue(plan.entries.isEmpty())
        assertTrue(plan.deletedUuids.isEmpty())
        assertTrue(!plan.refreshRequired)
    }

    @Test
    fun deletionIsReportedAndStrictModeAlsoSpellsItOut() {
        val engine = SyncEngine()
        engine.record(alice, ChangeKind.ADD)
        engine.record(bob, ChangeKind.ADD)
        val cookie = engine.currentCookie()
        engine.record(bob, ChangeKind.DELETE)

        val plan = engine.plan(request(cookie), live(alice to "cn=a"))
        assertEquals(listOf(bob), plan.deletedUuids)
        assertTrue(plan.entries.isEmpty())
        assertTrue(!plan.coalesceDeletions, "STRICT phrasing reports deletes as entries")
    }

    @Test
    fun modificationsAsAddDialectsCoalescesDeletions() {
        val engine = SyncEngine(SyncEngineConfig(phrasing = SyncPhrasing.MODIFICATIONS_AS_ADD))
        engine.record(alice, ChangeKind.ADD)
        val cookie = engine.currentCookie()
        engine.record(alice, ChangeKind.MODIFY)
        engine.record(bob, ChangeKind.DELETE)

        val plan = engine.plan(request(cookie), live(alice to "cn=a"))
        // ldap3/kanidm panics on anything but `add`, so a modified entry must be `add`.
        assertEquals(SyncStateType.ADD, plan.entries.single().state)
        assertEquals(listOf(bob), plan.deletedUuids)
        assertTrue(plan.coalesceDeletions, "deletes must travel as syncIdSet for this consumer")
    }

    @Test
    fun modifyOfAKnownEntryIsModifyInStrictMode() {
        val engine = SyncEngine()
        engine.record(alice, ChangeKind.ADD)
        val first = engine.currentCookie()
        engine.plan(request(null), live(alice to "cn=a")) // the consumer saw the full content
        engine.record(alice, ChangeKind.MODIFY)

        val plan = engine.plan(request(first), live(alice to "cn=a"))
        assertEquals(SyncStateType.MODIFY, plan.entries.single().state)
    }

    @Test
    fun createdAndDeletedInsideWindowIsInvisible() {
        val engine = SyncEngine()
        engine.record(alice, ChangeKind.ADD)
        val cookie = engine.currentCookie()
        engine.record(bob, ChangeKind.ADD)
        engine.record(bob, ChangeKind.DELETE)

        val plan = engine.plan(request(cookie), live(alice to "cn=a"))
        assertTrue(plan.entries.isEmpty(), "bob never existed for this consumer")
        assertTrue(plan.deletedUuids.isEmpty(), "and must not be reported as deleted")
    }

    @Test
    fun createdThenModifiedInsideWindowIsAdd() {
        val engine = SyncEngine()
        engine.record(alice, ChangeKind.ADD)
        val cookie = engine.currentCookie()
        engine.record(bob, ChangeKind.ADD)
        engine.record(bob, ChangeKind.MODIFY)

        val plan = engine.plan(request(cookie), live(alice to "cn=a", bob to "cn=b"))
        assertEquals(SyncStateType.ADD, plan.entries.single().state)
    }

    @Test
    fun expiredCookieAsksForRefreshUnlessHinted() {
        val engine = SyncEngine(SyncEngineConfig(maxChanges = 2))
        engine.record(alice, ChangeKind.ADD)
        val cookie = engine.currentCookie()
        // Push the cookie out of the 2-record window.
        engine.record(bob, ChangeKind.ADD)
        engine.record(carol, ChangeKind.ADD)
        engine.record(alice, ChangeKind.MODIFY)

        val refused = engine.plan(request(cookie), live(alice to "cn=a", bob to "cn=b", carol to "cn=c"))
        assertTrue(refused.refreshRequired, "cookie fell out of the window")

        val reloaded =
            engine.plan(request(cookie, reloadHint = true), live(alice to "cn=a", bob to "cn=b", carol to "cn=c"))
        assertTrue(!reloaded.refreshRequired, "a client that accepts a reload gets the content")
        assertEquals(3, reloaded.entries.size)
    }

    @Test
    fun foreignCookieIsRefusedNotGuessed() {
        val engine = SyncEngine()
        engine.record(alice, ChangeKind.ADD)
        val plan = engine.plan(request("not-a-kldap-cookie".encodeToByteArray()), live(alice to "cn=a"))
        assertTrue(plan.refreshRequired)
        assertNull(plan.cookie)
    }

    @Test
    fun resetInvalidatesOutstandingCookies() {
        val engine = SyncEngine()
        engine.record(alice, ChangeKind.ADD)
        val cookie = engine.currentCookie()
        engine.reset()

        val plan = engine.plan(request(cookie), live(alice to "cn=a"))
        assertTrue(plan.refreshRequired, "a new generation must not honor old cookies")
    }

    @Test
    fun entryThatLeftTheFilterIsNotADeletion() {
        val engine = SyncEngine()
        engine.record(alice, ChangeKind.ADD)
        engine.record(bob, ChangeKind.ADD)
        val cookie = engine.currentCookie()
        engine.record(bob, ChangeKind.MODIFY) // e.g. its mail attribute changed

        // bob no longer matches the filter, but is still inside base+scope.
        val plan = engine.plan(request(cookie), live(alice to "cn=a"), inScope = setOf(alice, bob))
        assertTrue(plan.deletedUuids.isEmpty(), "filter change must not delete the consumer's copy")
        assertTrue(plan.entries.isEmpty())
    }

    @Test
    fun entryRemovedFromScopeIsADeletion() {
        val engine = SyncEngine()
        engine.record(alice, ChangeKind.ADD)
        engine.record(bob, ChangeKind.ADD)
        val cookie = engine.currentCookie()
        engine.record(bob, ChangeKind.MODIFY)

        // bob is gone from base+scope entirely, so the consumer's copy must go too.
        val plan = engine.plan(request(cookie), live(alice to "cn=a"), inScope = setOf(alice))
        assertEquals(listOf(bob), plan.deletedUuids)
    }

    @Test
    fun windowTrimmingKeepsTheLogBounded() {
        val engine = SyncEngine(SyncEngineConfig(maxChanges = 3))
        repeat(10) { engine.record(alice, ChangeKind.MODIFY) }
        assertEquals(3, engine.logSize())
    }

    @Test
    fun cookieIsPrintableAndStable() {
        val engine = SyncEngine()
        engine.record(alice, ChangeKind.ADD)
        val a = engine.currentCookie()
        val b = engine.currentCookie()
        assertContentEquals(a, b, "the same state must yield the same cookie")
        assertTrue(a.decodeToString().startsWith("kldap1:"), a.decodeToString())
        // A cookie names the csn it stands for, and the engine can say which.
        assertEquals(engine.csnOf(a), engine.csnOf(b))
    }
}
