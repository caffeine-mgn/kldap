package pw.binom.ldap.integration

import org.testcontainers.containers.Container
import org.testcontainers.containers.GenericContainer
import org.testcontainers.containers.wait.strategy.Wait
import org.testcontainers.junit.jupiter.Testcontainers
import java.util.Base64
import java.util.UUID

/**
 * Bitnami OpenLDAP test container. Reached only from suites tagged
 * [INTEGRATION_TAG], i.e. from `./gradlew integrationTest`, which also requires an
 * actual Docker/Podman daemon.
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
    val ldapsPort: Int get() = getMappedPort(LDAPS_PORT)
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

    /**
     * Turns this provider into a TLS-capable server: LDAPS on [ldapsPort] and StartTLS on
     * [ldapPort], both served by a certificate the suite's own CA signed. Call **before**
     * [start], then read [caCertificateDer] afterwards.
     *
     * ## Why the certificate is generated inside the container
     *
     * The obvious route — generate a key pair on the host and `withCopyFileToContainer` it in —
     * does not work with this image, and both halves of that sentence were established by
     * running them:
     *  - `podman cp` refuses a destination whose parent directory does not already exist, and
     *    Testcontainers copies exactly that way;
     *  - the image's `/opt/bitnami/openldap` is read-only at runtime, so there is no directory
     *    the daemon could create for us after the fact.
     *
     * `/tmp` *is* writable and the image ships an `openssl`, so the bootstrap script below
     * mints the PKI there, hands the paths to the image's own TLS configuration, and then
     * starts slapd exactly as the image normally would. Nothing is mounted, nothing is copied,
     * and the certificate is real in the only sense that matters: slapd accepts it and a real
     * client verifies it.
     *
     * ## Why `subjectAltName` is not optional
     *
     * slapd refuses to serve a CN-only certificate and the JDK refuses to accept one, so the
     * extension is part of the generation command, not an afterthought. `127.0.0.1` is in the
     * list because that is the address the client connects to — `localhost` resolves to `::1`
     * inside the container network while slapd listens on IPv4.
     */
    fun withTls(): OpenLdapContainer = apply {
        withEnv("LDAP_ENABLE_TLS", "yes")
        // addExposedPorts, not withExposedPorts: the latter REPLACES the list, and dropping 1389
        // would leave StartTLS without a mapped port while LDAPS alone kept working.
        addExposedPort(LDAPS_PORT)
        withCommand("sh", "-c", TLS_BOOTSTRAP)
    }

    /**
     * The CA certificate (DER) that signed the server certificate, for the client to trust.
     * Reading it out of the container is what keeps the test honest: the client is pinned to
     * the very authority slapd's certificate chains to, not to a lookalike built on the host.
     */
    val caCertificateDer: ByteArray
        get() = pemToDer(readFileFromContainer("$TLS_DIR/ca.pem"))

    /** A CA the server's certificate does *not* chain to — the negative case. */
    val unknownCaCertificateDer: ByteArray
        get() = pemToDer(readFileFromContainer("$TLS_DIR/other-ca.pem"))

    /**
     * Reads a file out of the running container. `execInContainer` rather than
     * `copyFileFromContainer`: the latter wants a host path, and a PEM is small enough that
     * `cat` is the cheaper contract to depend on.
     */
    private fun readFileFromContainer(path: String): String {
        val result = execInContainer("cat", path)
        check(result.exitCode == 0) { "cannot read $path from the container: ${result.stderr}" }
        return result.stdout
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

        /** Where [withTls] puts the PKI. `/tmp` is the only writable path in this image. */
        private const val TLS_DIR = "/tmp/kldap-tls"

        /** The image's LDAPS port; mapped by [ldapsPort] once [withTls] exposed it. */
        private const val LDAPS_PORT = 1636

        /**
         * Bootstrap passed to the container by [withTls]: mint a PKI, point the image's own TLS
         * configuration at it, then run the image's normal setup and start slapd.
         *
         * The image only performs its setup when the entrypoint is given its stock command, so
         * replacing that command means calling `setup.sh` here — otherwise slapd starts against
         * an unconfigured directory.
         *
         * Written without shell variables on purpose: in a Kotlin raw literal every `$` would
         * have to be escaped, and the paths are fixed anyway.
         */
        val TLS_BOOTSTRAP: String =
            """
            set -e
            mkdir -p /tmp/kldap-tls
            cd /tmp/kldap-tls
            openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes -keyout ca.key -out ca.pem -subj "/O=kldap tests/CN=kldap test CA" 2>/dev/null
            openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes -keyout other-ca.key -out other-ca.pem -subj "/O=kldap tests/CN=kldap other test CA" 2>/dev/null
            openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/O=kldap tests/CN=localhost" 2>/dev/null
            printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' > san.cnf
            openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 3650 -sha256 -extfile san.cnf -out server.pem 2>/dev/null
            openssl pkcs8 -topk8 -nocrypt -in server.key -out server-key.pem
            chmod 644 ca.pem other-ca.pem server.pem server-key.pem
            export LDAP_TLS_CA_FILE=/tmp/kldap-tls/ca.pem
            export LDAP_TLS_CERT_FILE=/tmp/kldap-tls/server.pem
            export LDAP_TLS_KEY_FILE=/tmp/kldap-tls/server-key.pem
            /opt/bitnami/scripts/openldap/setup.sh
            exec /opt/bitnami/scripts/openldap/run.sh
            """.trimIndent()

        /** PEM to DER: the client's trust anchors are DER, the image's files are PEM. */
        private fun pemToDer(pem: String): ByteArray {
            val base64 =
                pem
                    .lineSequence()
                    .filterNot { it.startsWith("-----") }
                    .joinToString("")
            return Base64.getMimeDecoder().decode(base64)
        }

        /**
         * Starts a container and returns it ready for use (mapped ports available).
         * Combine with `use` so the container is always stopped:
         * `OpenLdapContainer.started().use { ... }`.
         */
        fun started(): OpenLdapContainer = OpenLdapContainer().apply { start() }
    }
}
