package pw.binom.ldap.service

import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import pw.binom.ldap.server.LdapServer
import pw.binom.ldap.server.LdapServerConfig
import pw.binom.ldap.server.LdapServerTls
import java.io.File
import kotlin.system.exitProcess

/**
 * The container entry point: read a JSON configuration, open the SQLite directory, and
 * serve the listeners it asks for until the process is stopped.
 *
 * Every failure before the first listener is fatal and loud. A service that comes up with
 * half of its configuration applied still answers on the port the operator checks, and that
 * is worse than one that refuses to start: the operator watches a healthy-looking process
 * while clients talk to the wrong directory or nothing at all.
 */
public fun main(args: Array<String>) {
    val configPath = option(args, "--config") ?: DEFAULT_CONFIG
    if (args.contains("--check-config")) {
        print(loadConfig(configPath).describe())
        return
    }
    option(args, "--generate-config")?.let { path ->
        generateConfig(path)
        return
    }
    option(args, "--hash-password")?.let { secret ->
        println(Passwords().hash(secret))
        return
    }
    runService(loadConfig(configPath))
}

private const val DEFAULT_CONFIG = "etc/config.json"

/** Writes a complete default configuration so a deployment has something to diff against. */
private fun generateConfig(path: String) {
    val file = File(path)
    file.absoluteFile.parentFile?.mkdirs()
    file.writeText(ServiceConfig.render(ServiceConfig()))
    println("wrote default configuration to ${file.path}")
}

/** Reads and parses [path], exiting non-zero with the reason when either step fails. */
private fun loadConfig(path: String): ServiceConfig {
    val text = try {
        File(path).readText()
    } catch (t: Exception) {
        fail("cannot read configuration '$path': ${t.message}")
    }
    return try {
        ServiceConfig.parse(text)
    } catch (t: Exception) {
        fail("cannot parse configuration '$path': ${t.message}")
    }
}

private fun option(args: Array<String>, flag: String): String? {
    val index = args.indexOf(flag)
    if (index < 0) return null
    return args.getOrNull(index + 1) ?: fail("$flag requires a value")
}

private fun fail(message: String): Nothing {
    System.err.println(message)
    exitProcess(1)
}

/**
 * A running service: the listeners it bound and the resources to release.
 *
 * Split out of [main] so an end-to-end test can bring the whole thing up on real sockets
 * against a real SQLite file, on port 0, without a subprocess in the way.
 */
internal class ServiceHandle(
    private val servers: List<LdapServer>,
    private val store: DirectoryStore,
) {
    /** The plaintext listener's actual port. */
    val port: Int
        get() = servers.first().port

    /** The LDAPS listener's actual port, or `null` when no second listener was started. */
    val ldapsPort: Int?
        get() = servers.getOrNull(1)?.port

    fun shutdown() {
        servers.forEach { runCatching { it.close() } }
        // Closing SQLite is more than tidiness. In WAL mode the last connection performs
        // the checkpoint, folding the -wal frames into the database; exiting without it
        // leaves a side file whose contents are replayed on the next start. Closing here
        // makes the directory file the complete truth an operator can back up or copy.
        runCatching { store.close() }
    }
}

/**
 * Reads the TLS material, opens the store, bootstraps the directory and binds the listeners.
 *
 * Throws with a readable message when any step fails, and releases everything it allocated
 * before doing so. The caller decides whether a failure ends the process or merely a test.
 */
internal fun startService(config: ServiceConfig): ServiceHandle {
    // TLS is checked before anything is written: a config naming a certificate that is not
    // there should fail while the database is still untouched, not after the naming context
    // and its administrators have been created.
    val tls = config.tls?.let { loadTls(it) }
    val store = SqliteStore.open(config.database)
    val servers = ArrayList<LdapServer>()
    try {
        val directory = Directory(store, config)
        directory.bootstrap().forEach { println("created $it") }
        runBlocking {
            val plaintext = startListener(directory, config, config.port, tls, ldaps = false)
            servers += plaintext
            logListener(config, plaintext, tls = tls != null, ldaps = false)

            if (config.ldapsPort != 0 && tls != null) {
                val ldaps = startListener(directory, config, config.ldapsPort, tls, ldaps = true)
                servers += ldaps
                logListener(config, ldaps, tls = true, ldaps = true)
            } else if (config.ldapsPort != 0) {
                println("ldapsPort ${config.ldapsPort} ignored: tls is not configured")
            }
        }
        return ServiceHandle(servers.toList(), store)
    } catch (t: Throwable) {
        servers.forEach { runCatching { it.close() } }
        store.close()
        throw t
    }
}

/**
 * Binds one listener, naming the address in any failure.
 *
 * A bare "Address already in use" says nothing about which of the two ports in the file is
 * the problem, and the process is about to die without ever logging what it tried to open.
 */
private suspend fun startListener(
    directory: Directory,
    config: ServiceConfig,
    port: Int,
    tls: LdapServerTls?,
    ldaps: Boolean,
): LdapServer =
    try {
        LdapServer.start(
            directory,
            LdapServerConfig(
                host = config.host,
                port = port,
                tls = tls,
                enableStartTls = tls != null && !ldaps,
                ldaps = ldaps,
            ),
        )
    } catch (t: Throwable) {
        val scheme = if (ldaps) "ldaps" else "ldap"
        throw IllegalStateException("cannot bind ${config.host}:$port ($scheme): ${t.message}", t)
    }

private fun runService(config: ServiceConfig) {
    val handle =
        try {
            startService(config)
        } catch (t: Throwable) {
            fail("cannot start LDAP service: ${t.message ?: t}")
        }
    // Installed only once everything is up, so the hook can never observe a half-started
    // service: before this line a failure is reported by [startService] itself.
    Runtime.getRuntime().addShutdownHook(Thread { handle.shutdown() })
    runBlocking {
        try {
            awaitCancellation()
        } catch (t: Throwable) {
            handle.shutdown()
            fail("cannot start LDAP service: ${t.message ?: t}")
        }
    }
}

private fun logListener(
    config: ServiceConfig,
    server: LdapServer,
    tls: Boolean,
    ldaps: Boolean,
) {
    val mode = if (ldaps) "ldaps" else "ldap"
    val tlsState = when {
        ldaps -> "on"
        tls -> "starttls"
        else -> "off"
    }
    println(
        "listening on ${config.host}:${server.port} mode=$mode tls=$tlsState " +
            "suffix=${config.directory.suffix} admins=${config.directory.admins.size}",
    )
}

/** Reads the certificate chain and PKCS#8 key named by [config], refusing to guess on failure. */
private fun loadTls(config: TlsConfig): LdapServerTls {
    val certificate = readDer(config.certificate)
    val privateKey = readDer(config.privateKey)
    return try {
        LdapServerTls(listOf(certificate), privateKey)
    } catch (t: Exception) {
        fail("cannot load TLS material: ${t.message}")
    }
}

private fun readDer(path: String): ByteArray {
    val file = File(path)
    if (!file.isFile || !file.canRead()) {
        fail("TLS material '$path' does not exist or is not readable")
    }
    return try {
        file.readBytes()
    } catch (t: Exception) {
        fail("cannot read TLS material '$path': ${t.message}")
    }
}
