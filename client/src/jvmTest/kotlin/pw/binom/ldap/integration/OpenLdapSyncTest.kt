package pw.binom.ldap.integration

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledIfSystemProperty
import pw.binom.ldap.client.LdapClient
import pw.binom.ldap.client.SyncEvent
import pw.binom.ldap.client.firstString
import pw.binom.ldap.domain.LdapUuid
import pw.binom.ldap.domain.control.SyncRequestMode
import pw.binom.ldap.domain.control.SyncStateType
import pw.binom.ldap.protocol.Authentication
import pw.binom.ldap.protocol.ChangeOperation
import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.Modification
import pw.binom.ldap.protocol.PartialAttribute
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope
import pw.binom.ldap.transport.LdapConnectionConfig
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Our RFC 4533 consumer against a third-party provider: real slapd with the `syncprov` overlay.
 *
 * The embedded-server suite can only prove that our two halves agree with each other. This one
 * proves they agree with an independent implementation, which is where a self-consistent-but-wrong
 * codec gets caught. Expectations were read off slapd's actual answers rather than off the RFC as
 * we would prefer it read: hence assertions on identity and payload, and none on which state code
 * slapd happens to choose for a modify.
 *
 * Skipped unless `-Pkldap.integration.enabled=true` — see [OpenLdapContainer].
 */
@EnabledIfSystemProperty(named = "kldap.integration.enabled", matches = "true")
class OpenLdapSyncTest {

    private val probeSn = "SyncProbe"

    private fun probeFilter(): LdapFilter = LdapFilter.EqualityMatch("sn", probeSn.encodeToByteArray())

    private fun OpenLdapContainer.connection() =
        LdapConnectionConfig().apply {
            host = containerHost
            port = ldapPort
        }

    /** slapd with syncprov attached to the backend, plus a bound admin client. */
    private fun withSyncProvider(
        body: suspend (OpenLdapContainer, LdapClient) -> Unit,
    ) {
        val container = OpenLdapContainer.started().apply { enableSyncProv() }
        try {
            runBlocking(Dispatchers.Default) {
                val client = LdapClient.connect(container.connection())
                try {
                    val bind = client.bind(container.adminDn, Authentication.Simple(container.adminPassword))
                    assertEquals(ResultCode.SUCCESS, bind.resultCode(), "bind as ${container.adminDn}")
                    body(container, client)
                } finally {
                    client.close()
                }
            }
        } finally {
            container.stop()
        }
    }

    /** Adds an inetOrgPerson under the users OU; returns its dn. */
    private suspend fun LdapClient.addProbe(
        container: OpenLdapContainer,
        uid: String,
    ): String {
        val dn = container.userDnOf(uid)
        val response =
            add(
                dn = dn,
                attributes =
                    listOf(
                        PartialAttribute(
                            "objectClass",
                            listOf(
                                "inetOrgPerson".encodeToByteArray(),
                                "organizationalPerson".encodeToByteArray(),
                                "person".encodeToByteArray(),
                                "top".encodeToByteArray(),
                            ),
                        ),
                        PartialAttribute("cn", listOf(uid.encodeToByteArray())),
                        PartialAttribute("sn", listOf(probeSn.encodeToByteArray())),
                        PartialAttribute("uid", listOf(uid.encodeToByteArray())),
                        PartialAttribute("userPassword", listOf("secret".encodeToByteArray())),
                    ),
            )
        assertEquals(ResultCode.SUCCESS, response.resultCode(), "add $dn")
        return dn
    }

    /** The identity slapd itself recorded for [uid]; sync must transport exactly this. */
    private suspend fun LdapClient.storedUuid(
        container: OpenLdapContainer,
        uid: String,
    ): LdapUuid {
        val dn = container.userDnOf(uid)
        val entry =
            assertNotNull(
                searchOne(dn, SearchScope.BASE_OBJECT, probeFilter(), attributes = listOf("entryUUID")),
                "slapd must return $dn",
            )
        return LdapUuid.parse(checkNotNull(entry.op.firstString("entryUUID")) { "no entryUUID on $dn" })
    }

    private suspend fun LdapClient.round(
        container: OpenLdapContainer,
        cookie: ByteArray? = null,
    ): List<SyncEvent> =
        withTimeout(ROUND_TIMEOUT_MS) {
            syncSearchAll(baseDn = container.usersBaseDn, cookie = cookie, filter = probeFilter())
        }

    private fun List<SyncEvent>.end(): SyncEvent.End = last() as SyncEvent.End

    private fun List<SyncEvent>.changes(): List<SyncEvent.Changed> = filterIsInstance<SyncEvent.Changed>()

    private fun List<SyncEvent>.cookieOrFail(): ByteArray =
        assertNotNull(end().cookie, "slapd must hand back a cookie: ${map { it::class.simpleName }}")

    /**
     * A round with nothing to report must still end in `success` with a cookie and no announcements.
     * A provider that answered with an empty result-set instead of a cookie would starve a consumer;
     * a consumer that read "no entries" as "everything was deleted" would wipe its copy.
     */
    @Test
    fun idleRoundSucceedsAnnouncingNothing() =
        withSyncProvider { container, client ->
            client.addProbe(container, "idle1")
            val first = client.round(container)
            assertEquals(ResultCode.SUCCESS, first.end().code, first.end().diagnostic)
            assertEquals(1, first.changes().size, "exactly the probe exists: $first")

            val idle = client.round(container, first.cookieOrFail())
            assertEquals(ResultCode.SUCCESS, idle.end().code, idle.end().diagnostic)
            assertTrue(idle.changes().isEmpty(), "nothing changed, so nothing may be announced: $idle")
        }

    /** The uuid we announce is the uuid the directory stores — the join key of any real consumer. */
    @Test
    fun refreshCarriesTheDirectorysOwnEntryUuid() =
        withSyncProvider { container, client ->
            val dn = client.addProbe(container, "uuid1")
            val stored = client.storedUuid(container, "uuid1")

            val announced = client.round(container).changes().single { it.objectName == dn }
            assertEquals(SyncStateType.ADD, announced.state, "a refresh announces existing entries as add")
            assertEquals(stored, announced.entryUuid, "sync must transport slapd's own entryUUID")
        }

    /**
     * Modify and rename must not mint a second identity. slapd re-announces the entry with its own
     * state choice (observed: always `add`), so the load-bearing facts asserted here are the uuid
     * staying put and the dn following the rename.
     */
    @Test
    fun modifyAndRenameKeepOneIdentityAcrossRounds() =
        withSyncProvider { container, client ->
            val dn = client.addProbe(container, "mr1")
            val uuid = client.storedUuid(container, "mr1")
            var cookie = client.round(container).cookieOrFail()

            val modify =
                client.modify(
                    dn,
                    listOf(
                        Modification(
                            ChangeOperation.REPLACE,
                            PartialAttribute("telephoneNumber", listOf("555".encodeToByteArray())),
                        ),
                    ),
                )
            assertEquals(ResultCode.SUCCESS, modify.resultCode(), "modify $dn")

            val afterModify = client.round(container, cookie)
            assertEquals(ResultCode.SUCCESS, afterModify.end().code, afterModify.end().diagnostic)
            assertNotNull(
                afterModify.changes().singleOrNull { it.entryUuid == uuid },
                "the modified entry must be announced under the same uuid: $afterModify",
            )
            cookie = afterModify.cookieOrFail()

            val renamedUid = "mr1moved"
            val renamedDn = container.userDnOf(renamedUid)
            val rename = client.modifyDn(dn, newRdn = "uid=$renamedUid", deleteOldRdn = true)
            assertEquals(ResultCode.SUCCESS, rename.resultCode(), "rename $dn")

            val afterRename = client.round(container, cookie)
            val moved =
                assertNotNull(
                    afterRename.changes().singleOrNull { it.entryUuid == uuid },
                    "a rename moves one identity, it is not a delete plus an add: $afterRename",
                )
            assertEquals(renamedDn, moved.objectName, "the announced dn must follow the rename")
            assertNull(client.searchOne(dn, SearchScope.BASE_OBJECT, probeFilter()), "the old dn must be gone")
        }

    /**
     * A cookie from an epoch this provider never served. slapd answers `success` with a full refresh;
     * our own server answers `syncRefreshRequired(4096)`. RFC 4533 §2.3.1 permits both, so this test
     * pins the divergence: a consumer must key off what arrived, never assume its server's refusal.
     */
    @Test
    fun foreignCookieYieldsAFullRefreshNotAnError() =
        withSyncProvider { container, client ->
            val dn = client.addProbe(container, "stale1")

            val round = client.round(container, FOREIGN_COOKIE.toByteArray())
            assertEquals(ResultCode.SUCCESS, round.end().code, round.end().diagnostic)
            assertTrue(
                round.changes().any { it.objectName == dn },
                "an unusable cookie must degrade into a full refresh, not into silence: $round",
            )
        }

    /**
     * refreshAndPersist: one connection watches while another mutates. The present phase must be
     * followed by entries produced after it, on the same still-open search — the case where a
     * framing or intermediate-response bug shows up as a hang rather than a wrong value.
     */
    @Test
    fun persistModeStreamsChangesMadeByAnotherConnection() =
        withSyncProvider { container, watcher ->
            watcher.addProbe(container, "pre1")
            val lateUid = "post1"
            val lateDn = container.userDnOf(lateUid)

            val mutator = LdapClient.connect(container.connection())
            try {
                assertEquals(
                    ResultCode.SUCCESS,
                    mutator.bind(container.adminDn, Authentication.Simple(container.adminPassword)).resultCode(),
                    "second bind",
                )

                val events =
                    withTimeout(ROUND_TIMEOUT_MS) {
                        val producer =
                            async(Dispatchers.Default) {
                                delay(SETTLE_MS)
                                mutator.addProbe(container, lateUid)
                            }
                        val collector =
                            async(Dispatchers.Default) {
                                val flow =
                                    watcher.syncSearch(
                                        baseDn = container.usersBaseDn,
                                        mode = SyncRequestMode.REFRESH_AND_PERSIST,
                                        filter = probeFilter(),
                                    )
                                flow.collectUntil { event ->
                                    event is SyncEvent.Changed && event.objectName == lateDn
                                }
                            }
                        val collected = collector.await()
                        producer.await()
                        collected
                    }

                val changes = events.filterIsInstance<SyncEvent.Changed>()
                assertTrue(
                    changes.any { it.objectName == container.userDnOf("pre1") },
                    "the present phase must carry the entry that already existed: $changes",
                )
                val late =
                    assertNotNull(
                        changes.singleOrNull { it.objectName == lateDn },
                        "an entry created after the present phase must arrive on the open search: $changes",
                    )
                assertEquals(SyncStateType.ADD, late.state, "a created entry arrives as add")
            } finally {
                mutator.close()
            }
        }

    private companion object {
        /** Covers a cold container start and image pull, not just the round itself. */
        const val ROUND_TIMEOUT_MS = 120_000L

        /** Lets the persist-phase search subscribe before the mutation lands. */
        const val SETTLE_MS = 1_000L

        /** Shaped like a syncprov cookie, from an epoch no provider could have served. */
        const val FOREIGN_COOKIE = "rid=000,csn=19700101000000.000000Z#000000#000#000000"
    }
}

/** Ends a collect from inside the collector, carrying identity so a foreign throw still propagates. */
private class CollectBreaker : RuntimeException(null, null, false, false)

/**
 * Collects until [stop] returns true, then stops the flow without an error. A persist-mode search
 * never ends on its own, so "collect until you have seen X" is the only way to assert on it.
 */
private suspend fun kotlinx.coroutines.flow.Flow<SyncEvent>.collectUntil(
    stop: (SyncEvent) -> Boolean,
): List<SyncEvent> {
    val collected = mutableListOf<SyncEvent>()
    val breaker = CollectBreaker()
    try {
        collect { event ->
            collected += event
            if (stop(event)) throw breaker
        }
    } catch (cause: CollectBreaker) {
        if (cause !== breaker) throw cause
    }
    return collected
}
