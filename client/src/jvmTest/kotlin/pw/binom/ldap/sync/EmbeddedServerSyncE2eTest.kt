package pw.binom.ldap.sync

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import pw.binom.ldap.client.LdapClient
import pw.binom.ldap.client.SyncEvent
import pw.binom.ldap.domain.LdapUuid
import pw.binom.ldap.domain.control.SyncStateType
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.server.InMemoryDirectory
import pw.binom.ldap.server.LdapServer
import pw.binom.ldap.server.LdapServerConfig
import pw.binom.ldap.transport.LdapConnectionConfig
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * The two halves of RFC 4533 run against each other: the real [LdapClient] consumer
 * driving the embedded [LdapServer] over a socket. This catches drift between what the
 * server sends and what the client expects — a class of bug the producer and consumer
 * unit tests cannot see, because each only reads its own side of the contract.
 *
 * A self-consistent pair proves less than a foreign one, so the cross-validation against
 * OpenLDAP's syncprov lives in [OpenLdapSyncTest]; this test is the fast regression net.
 */
class EmbeddedServerSyncE2eTest {
    private val baseDn = "dc=example,dc=org"

    private fun directory(): InMemoryDirectory =
        InMemoryDirectory().apply {
            put(baseDn, "objectClass" to listOf("domain"), "dc" to listOf("example"))
        }

    private fun clientConfig(port: Int) =
        LdapConnectionConfig().apply {
            host = "127.0.0.1"
            this.port = port
            coroutineContext = Dispatchers.Default
        }

    private suspend fun withServerAndClient(
        directory: InMemoryDirectory,
        block: suspend (LdapClient, InMemoryDirectory) -> Unit,
    ) {
        val server = LdapServer.start(directory, LdapServerConfig())
        try {
            val client = withTimeout(TIMEOUT_MS) { LdapClient.connect(clientConfig(server.port)) }
            try {
                block(client, directory)
            } finally {
                client.close()
            }
        } finally {
            server.close()
        }
    }

    private suspend fun LdapClient.collect(cookie: ByteArray? = null): List<SyncEvent> =
        withTimeout(TIMEOUT_MS) { syncSearch(baseDn, cookie).toList() }

    private fun List<SyncEvent>.changes(): List<SyncEvent.Changed> = filterIsInstance<SyncEvent.Changed>()

    private fun List<SyncEvent>.end(): SyncEvent.End = last() as SyncEvent.End

    @Test
    fun refreshThenDeltaThenDeleteThenRename() = runBlocking(Dispatchers.Default) {
        withServerAndClient(directory()) { client, dir ->
            // --- round 1: full refresh announces what exists -----------------------
            val refresh = client.collect()
            assertEquals(ResultCode.SUCCESS, refresh.end().code)
            val cookie0 = assertNotNull(refresh.end().cookie, "a completed refresh must hand back a cookie")
            assertEquals(listOf(baseDn), refresh.changes().map { it.objectName })

            // --- round 2: a new entry arrives as ADD --------------------------------
            dir.put(
                "uid=alice,$baseDn",
                "objectClass" to listOf("inetOrgPerson"),
                "uid" to listOf("alice"),
                "sn" to listOf("Smith"),
            )
            val aliceRound = client.collect(cookie0)
            val alice = aliceRound.changes().singleOrNull()
            assertNotNull(alice, "exactly one entry changed: $aliceRound")
            assertEquals(SyncStateType.ADD, alice.state)
            assertEquals("uid=alice,$baseDn", alice.objectName)
            val aliceUuid = alice.entryUuid
            val cookie1 = assertNotNull(aliceRound.end().cookie)

            // --- round 3: idle directory stays silent -------------------------------
            val idle = client.collect(cookie1)
            assertTrue(idle.changes().isEmpty(), "an idle round must send no content: $idle")
            assertEquals(ResultCode.SUCCESS, idle.end().code)
            val cookie2 = assertNotNull(idle.end().cookie)

            // --- round 4: a deletion names the identity it removed ------------------
            dir.deleteOrThrow("uid=alice,$baseDn")
            val deletionRound = client.collect(cookie2)
            assertEquals(
                listOf(aliceUuid),
                deletionRound.filterIsInstance<SyncEvent.Deleted>().map { it.entryUuid },
                "the deletion must carry the uuid the ADD carried, not a DN",
            )
            assertTrue(deletionRound.changes().isEmpty(), "a deletion is not a change: $deletionRound")
            val cookie3 = assertNotNull(deletionRound.end().cookie)

            // --- round 5: a rename keeps the identity, moves the DN -----------------
            dir.put("uid=bob,$baseDn", "objectClass" to listOf("inetOrgPerson"), "uid" to listOf("bob"))
            val bobRound = client.collect(cookie3)
            val bobUuid = bobRound.changes().single().entryUuid
            val cookie4 = assertNotNull(bobRound.end().cookie)

            dir.renameOrThrow("uid=bob,$baseDn", "uid=robert,$baseDn")
            val renameRound = client.collect(cookie4)
            val renamed = renameRound.changes().singleOrNull()
            assertNotNull(renamed, "a rename is one change to one identity: $renameRound")
            assertEquals(bobUuid, renamed.entryUuid, "a rename must not mint a new identity")
            assertEquals("uid=robert,$baseDn", renamed.objectName, "the new DN must travel with the old uuid")
            assertEquals(SyncStateType.MODIFY, renamed.state)
        }
    }

    @Test
    fun staleCookieComesBackAsRefreshRequired() = runBlocking(Dispatchers.Default) {
        withServerAndClient(directory()) { client, _ ->
            val events = client.collect(cookie = "never-issued-by-this-server".encodeToByteArray())
            assertEquals(
                ResultCode.ESYNC_REFRESH_REQUIRED,
                events.end().code,
                "an unknown cookie must force a reload, never a silent empty delta",
            )
            assertTrue(events.changes().isEmpty(), "a refused round must carry no content")
            assertEquals(null, events.end().cookie)
        }
    }

    @Test
    fun syncSpeaksTheDirectorysOwnIdentity() = runBlocking(Dispatchers.Default) {
        withServerAndClient(directory()) { client, dir ->
            dir.put("uid=carol,$baseDn", "objectClass" to listOf("inetOrgPerson"), "uid" to listOf("carol"))
            val stored: LdapUuid = assertNotNull(dir.find("uid=carol,$baseDn"), "entry must be stored").uuid!!
            val announced = client
                .collect()
                .changes()
                .first { it.objectName == "uid=carol,$baseDn" }
                .entryUuid
            assertEquals(stored, announced, "sync must report the stored entry's identity, not a copy")
        }
    }

    private companion object {
        const val TIMEOUT_MS = 5_000L
    }
}

/** Deletes through the directory's own path, failing loudly if the precondition breaks. */
internal suspend fun InMemoryDirectory.deleteOrThrow(dn: String) {
    val outcome = delete(dn)
    check(outcome.code == ResultCode.SUCCESS) { "delete($dn) failed: $outcome" }
}

/** Renames in place, exercising the modify-DN path that must preserve the uuid. */
internal suspend fun InMemoryDirectory.renameOrThrow(dn: String, newDn: String) {
    val outcome = modifyDn(dn, newDn.substringBefore(','), deleteOldRdn = true, newSuperior = null)
    check(outcome.code == ResultCode.SUCCESS) { "rename($dn -> $newDn) failed: $outcome" }
}
