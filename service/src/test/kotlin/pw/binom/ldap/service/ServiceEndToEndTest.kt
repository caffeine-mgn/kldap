package pw.binom.ldap.service

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import pw.binom.ldap.client.LdapClient
import pw.binom.ldap.client.attribute
import pw.binom.ldap.client.firstString
import pw.binom.ldap.protocol.Authentication
import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope
import pw.binom.ldap.transport.LdapConnectionConfig
import java.io.File
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The entry point, end to end: [startService] brings the service up on real sockets over a
 * real SQLite file, and the requests come through the real client stack.
 *
 * The directory tests drive [Directory] directly, so they cannot see what the process is
 * actually for: that a configuration becomes a listener, that a listener answers a bind,
 * that the store left behind is the one the next start reads. Those are the things checked
 * here, and only here.
 *
 * Password material comes from [Passwords] instead of a literal hash, so the assertions track
 * the hasher rather than a snapshot of one run of it.
 */
class ServiceEndToEndTest {

    private val home: File = File(System.getProperty("java.io.tmpdir"), "kldap-e2e-${System.nanoTime()}")

    @AfterTest
    fun cleanup() {
        home.deleteRecursively()
    }

    @Test
    fun servesTheDirectoryDeclaredByTheConfiguration() {
        withService(config(port = 0)) { handle ->
            client(handle.port).use { ldap ->
                assertEquals(
                    ResultCode.SUCCESS,
                    ldap.bind(SYNC_DN, Authentication.Simple(ADMIN_PASSWORD)).resultCode(),
                    "the configured administrator could not bind",
                )

                val added = ldap.add(
                    ALICE_DN,
                    listOf(
                        attribute("objectClass", "inetOrgPerson", "person"),
                        attribute("uid", "alice"),
                        attribute("cn", "Alice"),
                        attribute("sn", "Arden"),
                    ),
                )
                assertEquals(ResultCode.SUCCESS, added.resultCode(), "an administrator could not add an entry")

                val found = ldap.searchOne(
                    baseDn = SUFFIX,
                    scope = SearchScope.WHOLE_SUBTREE,
                    filter = LdapFilter.EqualityMatch("uid", "alice".encodeToByteArray()),
                )
                assertNotNull(found, "the entry added over LDAP was not found by a search")
                assertEquals("Alice", found.op.firstString("cn"))
                // The synchronizer must never leave with a password hash in hand, whatever
                // it asks for: that is the whole reason hiddenAttributes exists.
                assertNull(found.op.firstString("userPassword"), "a search returned userPassword")
            }
        }
    }

    @Test
    fun refusesWrongSecretsAndAnonymousBinds() {
        withService(config(port = 0)) { handle ->
            client(handle.port).use { ldap ->
                assertEquals(
                    ResultCode.INVALID_CREDENTIALS,
                    ldap.bind(SYNC_DN, Authentication.Simple("not-the-secret")).resultCode(),
                    "a wrong secret was accepted",
                )
                assertEquals(
                    ResultCode.INVALID_CREDENTIALS,
                    ldap.bind("", Authentication.Simple("")).resultCode(),
                    "an anonymous bind was accepted although access.allowAnonymousRead is false",
                )
            }
        }
    }

    @Test
    fun keepsChangesInTheDatabaseFileAcrossASecondStart() {
        val config = config(port = 0)

        withService(config) { handle ->
            client(handle.port).use { ldap ->
                assertEquals(
                    ResultCode.SUCCESS,
                    ldap.bind(SYNC_DN, Authentication.Simple(ADMIN_PASSWORD)).resultCode(),
                )
                ldap.add(
                    BOB_DN,
                    listOf(
                        attribute("objectClass", "inetOrgPerson", "person"),
                        attribute("uid", "bob"),
                        attribute("cn", "Bob"),
                        attribute("sn", "Bright"),
                        attribute("userPassword", "bob-secret"),
                    ),
                )
            }
        }

        assertTrue(home.resolve("directory.db").isFile, "the SQLite file was not left where the config said")

        // A second start on the same file: what the first one wrote has to be there, and the
        // secret must no longer be the plaintext the client sent.
        withService(config) { handle ->
            client(handle.port).use { ldap ->
                assertEquals(
                    ResultCode.SUCCESS,
                    ldap.bind(BOB_DN, Authentication.Simple("bob-secret")).resultCode(),
                    "a user created by the previous start could not bind",
                )

                val bob = ldap.searchOne(
                    baseDn = BOB_DN,
                    scope = SearchScope.BASE_OBJECT,
                    filter = LdapFilter.Present("objectClass"),
                    attributes = listOf("*"),
                )
                assertNotNull(bob, "the entry written by the previous start disappeared")
                assertEquals("Bob", bob.op.firstString("cn"))
                assertNull(bob.op.firstString("userPassword"), "a hidden attribute came back from the second start")
            }
        }

        // What the client sent as plaintext has to be a hash on disk: an operator copying this
        // file must not be copying everybody's password.
        val stored = openStore().use { store -> store.transaction { find(Dns.key(BOB_DN)) } }
        assertNotNull(stored, "bob is missing from the store")
        val secret = assertNotNull(stored.first("userPassword"), "no userPassword was stored for bob")
        assertTrue(
            Passwords().verify("bob-secret", secret),
            "the stored secret is not a verifiable hash of what the client sent: ${secret.take(20)}",
        )
    }

    @Test
    fun offersStartTlsAndLdapsWhenCertificateMaterialIsConfigured() {
        // LDAPS is asked for by number: the config reserves 0 for "no second listener", so an
        // ephemeral port cannot be requested and a free one is picked instead.
        val ldapsPort = freePort()
        withService(config(port = 0, ldapsPort = ldapsPort, tls = true)) { handle ->
            // A plaintext connection upgrades on request and the session still works.
            client(handle.port, startTls = true).use { ldap ->
                assertEquals(
                    ResultCode.SUCCESS,
                    ldap.bind(SYNC_DN, Authentication.Simple(ADMIN_PASSWORD)).resultCode(),
                    "simple bind over StartTLS failed",
                )
            }
            // The listener that is TLS from the first byte answers as well.
            assertEquals(ldapsPort, handle.ldapsPort, "no LDAPS listener was started on the requested port")
            client(ldapsPort, ssl = true).use { ldap ->
                assertEquals(
                    ResultCode.SUCCESS,
                    ldap.bind(SYNC_DN, Authentication.Simple(ADMIN_PASSWORD)).resultCode(),
                    "simple bind over LDAPS failed",
                )
            }
        }
    }

    @Test
    fun namesThePortItRefusesToShare() {
        withService(config(port = 0)) { handle ->
            val taken = handle.port
            val clash = config(port = taken).copy(database = home.resolve("other.db").path)
            val failure = runCatching { startService(clash) }.exceptionOrNull()
            assertNotNull(failure, "the service started twice on the same port")
            assertTrue(
                failure.message.orEmpty().contains(taken.toString()),
                "the refusal does not name the port: ${failure.message}",
            )
        }
    }

    /**
     * Runs [body] against a service brought up from [config], then shuts it down and closes
     * the store, so the SQLite file can be reopened or inspected immediately afterwards.
     */
    private fun withService(
        config: ServiceConfig,
        body: suspend (ServiceHandle) -> Unit,
    ) {
        val handle = startService(config)
        try {
            runBlocking(Dispatchers.IO) { body(handle) }
        } finally {
            handle.shutdown()
        }
    }

    private fun openStore(): DirectoryStore = SqliteStore.open(home.resolve("directory.db").path)

    /** A configuration pointing at this test's own directory, with an admin whose secret we know. */
    private fun config(
        port: Int,
        ldapsPort: Int = 0,
        tls: Boolean = false,
    ): ServiceConfig {
        home.mkdirs()
        return ServiceConfig(
            host = "127.0.0.1",
            port = port,
            ldapsPort = ldapsPort,
            database = home.resolve("directory.db").path,
            tls = if (tls) TlsConfig(resource("cert.der"), resource("key.der")) else null,
            directory = DirectoryConfig(
                suffix = SUFFIX,
                admins = listOf(AdminConfig(SYNC_DN, Passwords().hash(ADMIN_PASSWORD))),
            ),
        )
    }

    /** Copies a packaged certificate into this test's directory, since the config names paths. */
    private fun resource(name: String): String {
        val target = home.resolve(name)
        val input = assertNotNull(
            javaClass.getResourceAsStream("/tls/$name"),
            "missing test resource /tls/$name",
        )
        input.use { it.copyTo(target.outputStream()) }
        return target.path
    }

    /** A port nobody holds, for the listener that cannot be asked for an ephemeral one. */
    private fun freePort(): Int =
        java.net.ServerSocket(0).use { it.localPort }

    private fun client(
        port: Int,
        ssl: Boolean = false,
        startTls: Boolean = false,
    ): LdapClient {
        val config = LdapConnectionConfig().apply {
            host = "127.0.0.1"
            this.port = port
            this.ssl = ssl
            this.startTls = startTls
            serverName = "test"
            trustAll = true
            coroutineContext = Dispatchers.IO
        }
        return runBlocking(Dispatchers.IO) { withTimeout(TIMEOUT_MS) { LdapClient.connect(config) } }
    }

    private companion object {
        const val TIMEOUT_MS = 30_000L

        const val SUFFIX = "dc=example,dc=org"
        const val SYNC_DN = "cn=sync,$SUFFIX"
        const val ADMIN_PASSWORD = "sync-secret"
        const val ALICE_DN = "uid=alice,$SUFFIX"
        const val BOB_DN = "uid=bob,$SUFFIX"
    }
}
