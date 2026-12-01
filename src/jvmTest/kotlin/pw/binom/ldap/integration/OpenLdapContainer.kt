package pw.binom.ldap.integration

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

    companion object {
        /** Pinned on purpose — see class KDoc. */
        const val IMAGE = "bitnamilegacy/openldap:2.6.10-debian-12-r4"

        /**
         * Starts a container and returns it ready for use (mapped ports available).
         * Combine with `use` so the container is always stopped:
         * `OpenLdapContainer.started().use { ... }`.
         */
        fun started(): OpenLdapContainer = OpenLdapContainer().apply { start() }
    }
}
