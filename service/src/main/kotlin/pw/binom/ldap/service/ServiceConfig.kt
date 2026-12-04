package pw.binom.ldap.service

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * The service's configuration file (JSON, since the deployments this is written for
 * already manage JSON — it needs no YAML parser).
 *
 * ```json
 * {
 *   "host": "0.0.0.0",
 *   "port": 389,
 *   "database": "/var/lib/kldap/directory.db",
 *   "tls": { "certificate": ".../cert.der", "privateKey": ".../key.der" },
 *   "directory": {
 *     "suffix": "dc=example,dc=org",
 *     "admins": [{ "dn": "cn=admin,dc=example,dc=org", "password": "change-me" }]
 *   }
 * }
 * ```
 *
 * Relative paths are resolved against the working directory, not the config file's
 * directory — a service started from its unit file has a predictable cwd, and the
 * binary is usually given absolute paths anyway.
 */
@Serializable
public data class ServiceConfig(
    /** Bind address. `0.0.0.0` is what a container or a real deployment needs. */
    val host: String = "0.0.0.0",
    /** Port for plaintext LDAP. 389 needs privileges below 1024; 3890 is friendlier. */
    val port: Int = 3890,
    /** Port for LDAPS (TLS from the first byte); 0 disables it. */
    @SerialName("ldapsPort")
    val ldapsPort: Int = 0,
    /** SQLite file holding the directory. Parent directories are created. */
    val database: String = "kldap.db",
    /** TLS material; absent means plaintext only. */
    val tls: TlsConfig? = null,
    /** The directory's content and identities. */
    val directory: DirectoryConfig = DirectoryConfig(),
    /** Access-control policy. */
    val access: AccessConfig = AccessConfig(),
) {
    public companion object {
        private val json = Json {
            prettyPrint = true
            ignoreUnknownKeys = true
            encodeDefaults = true
        }

        public fun parse(text: String): ServiceConfig = json.decodeFromString(text)

        public fun render(config: ServiceConfig): String = json.encodeToString(config)
    }
}

/** PEM/​DER paths of the server certificate chain and its PKCS#8 private key. */
@Serializable
public data class TlsConfig(
    /** Leaf-first certificate chain, DER. `openssl x509 -in cert.pem -outform der -out cert.der`. */
    val certificate: String,
    /** PKCS#8 private key, DER. `openssl pkcs8 -topk8 -nocrypt -in key.pem -outform der -out key.der`. */
    val privateKey: String,
)

/** Content of the directory. */
@Serializable
public data class DirectoryConfig(
    /** Naming context, e.g. `dc=example,dc=org`. The root entry is created on first start. */
    val suffix: String = "dc=example,dc=org",
    /**
     * Accounts allowed to read and synchronize. `kanidm`'s ldap-sync binds as one of these,
     * so its password is the token pasted into Kanidm's `ldap-sync` configuration.
     */
    val admins: List<AdminConfig> = emptyList(),
)

/** A directory administrator / synchronization identity. */
@Serializable
public data class AdminConfig(
    /** Its DN, e.g. `cn=sync,dc=example,dc=org`. Created on first start if absent. */
    val dn: String,
    /** Plaintext password as written in the config; hashed before it touches the database. */
    val password: String,
)

/**
 * Who may do what. The service stores user passwords and speaks on behalf of a whole
 * directory, so the policy is deny-by-default: a synchronizer account reads everything,
 * users may authenticate and read themselves, and nothing else is allowed.
 */
@Serializable
public data class AccessConfig(
    /**
     * Let anonymous connections search. Off by default: an LDAP server that hands out its
     * contents to anyone who connects is how directory dumps end up on the internet.
     */
    val allowAnonymousRead: Boolean = false,
    /**
     * Attributes never returned to a synchronizer's search, whatever it asks for. The
     * password hash lives in `userPassword`; Kanidm does not need it and does not get it.
     */
    val hiddenAttributes: List<String> = listOf("userPassword"),
)

/**
 * What `--check-config` prints: the configuration as understood, with secrets elided.
 * Not a second config format — the same object, rendered by hand so no password escapes.
 */
internal fun ServiceConfig.describe(): String =
    buildString {
        appendLine("host: $host")
        appendLine("port: $port")
        appendLine("ldapsPort: ${if (ldapsPort == 0) "disabled" else ldapsPort.toString()}")
        appendLine("database: $database")
        appendLine("tls: ${tls?.let { "certificate=${it.certificate}, privateKey=${it.privateKey}" } ?: "disabled"}")
        appendLine("directory.suffix: ${directory.suffix}")
        appendLine("directory.admins: ${directory.admins.map { it.dn }.joinToString(", ")}")
        appendLine("access.allowAnonymousRead: ${access.allowAnonymousRead}")
        appendLine("access.hiddenAttributes: ${access.hiddenAttributes.joinToString(", ")}")
    }
