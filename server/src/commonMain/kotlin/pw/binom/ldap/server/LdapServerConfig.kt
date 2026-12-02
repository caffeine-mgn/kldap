package pw.binom.ldap.server

/**
 * TLS material for an embedded LDAP server: certificate chain and private key in DER,
 * the same representation `pw.binom.tls` consumes.
 *
 * A quick self-signed pair for testing:
 * ```
 * openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 3650 -nodes -subj "/CN=localhost"
 * openssl pkcs8 -topk8 -nocrypt -in key.pem  -outform der -out key.der
 * openssl x509     -in cert.pem -outform der -out cert.der
 * ```
 */
public class LdapServerTls(
    public val certificateChainDer: List<ByteArray>,
    public val privateKeyDer: ByteArray,
)

/**
 * Server knobs. Defaults stand up a plaintext server on an ephemeral loopback port —
 * exactly what tests want; production sets [port], [tls] and tightens security.
 */
public class LdapServerConfig(
    /** Address to bind: "127.0.0.1" (default, local-only) or "0.0.0.0" for all interfaces. */
    public val host: String = "127.0.0.1",
    /** TCP port; 0 = OS-picked ephemeral port (read it back from [LdapServer.port]). */
    public val port: Int = 0,
    /**
     * TLS material. With it set the server answers StartTLS on plaintext connections and,
     * if [ldaps] is true, speaks TLS from the first byte (classic LDAPS, conventionally 636).
     */
    public val tls: LdapServerTls? = null,
    /** Implicit TLS on connect (LDAPS semantics) instead of the StartTLS upgrade. */
    public val ldaps: Boolean = false,
    /** Accept StartTLS upgrades on plaintext connections (requires [tls]). */
    public val enableStartTls: Boolean = true,
    /** Reject credentialed simple binds over plaintext (starttls-only policy). */
    public val requireTlsForSimpleBind: Boolean = false,
    /** How many paged-results cookies one connection may hold before the oldest is dropped. */
    public val maxPagedCookies: Int = 8,
    /** Cap on simultaneously open client connections. */
    public val maxConnections: Int = 1024,
    /** Notified about unexpected failures (directory throws, malformed paging, socket errors). */
    public val onError: ((Throwable) -> Unit)? = null,
)
