package pw.binom.ldap.integration

import org.testcontainers.containers.Container
import org.testcontainers.containers.GenericContainer
import org.testcontainers.containers.wait.strategy.Wait
import org.testcontainers.junit.jupiter.Testcontainers
import java.util.UUID

/**
 * Bitnami OpenLDAP test container. Disabled by default — only runs
 * when an actual Docker/Podman daemon is available AND the integration gate
 * system property `kldap.integration.enabled=true` is set (see the test class).
 *
 * Image: `bitnamilegacy/openldap:2.6.10-debian-12-r4`.
 *
 * NB: the old `bitnami/openldap` repository is empty on Docker Hub since the 2025
 * Bitnami catalog restructuring, and `bitnamilegacy/openldap` has no `latest` tag —
 * pin an explicit version.
 *
 * NB: this is a plain [GenericContainer]. Testcontainers only auto-starts fields
 * annotated with `@Container`; when you instantiate it directly you must call
 * `start()` (or use [started]) before touching mapped ports.
 *
 * Default credentials:
 *   admin: admin
 *   password: adminpassword
 *   domain: example.org
 *   base DN: dc=example,dc=org
 */
@Testcontainers
class OpenLdapContainer : GenericContainer<OpenLdapContainer>(
    IMAGE,
) {
    init {
        withEnv("LDAP_ADMIN_USERNAME", "admin")
        withEnv("LDAP_ADMIN_PASSWORD", "adminpassword")
        withEnv("LDAP_ROOT", "dc=example,dc=org")
        withEnv("LDAP_USERS", "users")
        withEnv("LDAP_PASSWORDS", "userpassword")
        withEnv("LDAP_USER_UID", "1000")
        withEnv("LDAP_USER_GID", "1000")
        withEnv("LDAP_USER_HOME", "/home/users")
        withEnv("LDAP_USER_SHELL", "/bin/bash")
        waitingFor(Wait.forLogMessage(".*slapd starting.*", 1))
        withExposedPorts(1389)
    }

    val ldapPort: Int get() = getMappedPort(1389)
    val containerHost: String get() = this.host
    val baseDn: String get() = "dc=example,dc=org"
    val adminDn: String get() = "cn=admin,$baseDn"
    val adminPassword: String get() = "adminpassword"
    val userDn: String get() = "cn=users,$baseDn"
    val usersBaseDn: String get() = "ou=users,$baseDn"
    val uniqueSuffix: String = UUID.randomUUID().toString().take(8)
    val testUserDn: String get() = "uid=$uniqueSuffix,$usersBaseDn"
    val testUserPassword: String get() = "secret"

    /** DN of a user entry by uid, under the users OU. */
    fun userDnOf(uid: String): String = "uid=$uid,$usersBaseDn"

    /**
     * Turns this provider into an RFC 4533 source: loads `syncprov` and attaches it to the
     * mdb backend through cn=config. Call after [start].
     *
     * Two quirks of this image, both established by running them rather than by reading docs:
     *  - `olcModulePath` points at `libexec/openldap`, which holds no modules; the real ones
     *    sit in `lib/openldap`. A bare name fails in `lt_dlopenext`, so [SYNC_PROV_MODULE] is
     *    absolute.
     *  - cn=config is writable over `ldapi:///` by the container's own uid (1001): the
     *    peercred external bind is granted, so no privileged exec and no symlinks are needed.
     */
    fun enableSyncProv(): OpenLdapContainer = apply {
        val backendDn = findBackendDn()
        applyLdif(
            """
            dn: cn=module{0},cn=config
            changetype: modify
            add: olcModuleLoad
            olcModuleLoad: $SYNC_PROV_MODULE

            dn: olcOverlay=syncprov,$backendDn
            changetype: add
            objectClass: olcOverlayConfig
            objectClass: olcSyncProvConfig
            olcOverlay: syncprov
            """.trimIndent(),
            description = "enable syncprov on $backendDn",
        )
    }

    /** The dn of the backend that holds the suffix — `{2}mdb` in this image, index not assumed. */
    private fun findBackendDn(): String {
        val result =
            execLdap("ldapsearch -Y EXTERNAL -H ldapi:/// -b cn=config -s one '(olcSuffix=*)' dn")
        check(result.exitCode == 0) { "cannot read the backend list: ${result.stderr}" }
        return result.stdout
            .lineSequence()
            .map { it.trim() }
            .firstOrNull { it.startsWith("dn: olcDatabase=") }
            ?.removePrefix("dn: ")
            ?.also { check(it.isNotBlank()) { "empty backend dn" } }
            ?: error("cn/config lists no backend with a suffix:\n${result.stdout}")
    }

    /** Runs [script] with the image's LDAP tools on PATH. */
    private fun execLdap(
        script: String,
    ): Container.ExecResult = execInContainer("sh", "-c", "PATH=$LDAP_BIN:\$PATH; $script")

    /** Feeds [ldif] to `ldapmodify` over ldapi, refusing to ignore a rejection. */
    private fun applyLdif(
        ldif: String,
        description: String,
    ) {
        // /tmp is world-writable in this image (drwxrwxrwt) and the exec runs as uid 1001,
        // so the LDIF can be staged there instead of being quoted onto a command line.
        val result =
            execLdap(
                "cat > $LDIF_FILE <<'TC_LDIF'\n$ldif\nTC_LDIF\n" +
                    "ldapmodify -Y EXTERNAL -H ldapi:/// -f $LDIF_FILE",
            )
        check(result.exitCode == 0) {
            "$description failed (exit ${result.exitCode}):\n${result.stdout}\n${result.stderr}"
        }
    }

    companion object {
        /** Pinned on purpose — see class KDoc. */
        const val IMAGE = "bitnamilegacy/openldap:2.6.10-debian-12-r4"

        /** The CLI tools are not on the default PATH in this image. */
        private const val LDAP_BIN = "/opt/bitnami/openldap/bin"

        /** Absolute because the image's olcModulePath is empty — see [enableSyncProv]. */
        private const val SYNC_PROV_MODULE = "/opt/bitnami/openldap/lib/openldap/syncprov.so"

        /** Staging path for LDIF pushed into the container; see [applyLdif]. */
        private const val LDIF_FILE = "/tmp/tc-overlay.ldif"

        /**
         * Starts a container and returns it ready for use (mapped ports available).
         * Combine with `use` so the container is always stopped:
         * `OpenLdapContainer.started().use { ... }`.
         */
        fun started(): OpenLdapContainer = OpenLdapContainer().apply { start() }
    }
}
