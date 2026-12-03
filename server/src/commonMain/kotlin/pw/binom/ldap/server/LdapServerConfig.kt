package pw.binom.ldap.server

import pw.binom.tls.socket.SSLContext
import pw.binom.tls.socket.ServerTlsConfig

/**
 * TLS material for an embedded LDAP server, held as a ready `SSLContext`.
 *
 * The simple form takes the certificate chain and private key as DER (PKCS#8); for
 * mTLS, ALPN or a minimum TLS version pass a [ServerTlsConfig] or an already built
 * [SSLContext] instead:
 *
 * ```kotlin
 * // plaintext LDAP + StartTLS, one line:
 * LdapServerConfig(tls = LdapServerTls(certChainDer, privateKeyDer))
 * // requiring client certificates (mTLS):
 * LdapServerConfig(
 *     tls = LdapServerTls(
 *         ServerTlsConfig(
 *             certChainDer = certChainDer,
 *             privateKeyDer = privateKeyDer,
 *             requireClientCertificate = true,
 *             trustedClientIssuers = listOf(caDer),
 *         ),
 *     ),
 * )
 * ```
 *
 * A self-signed test pair:
 * ```
 * openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 3650 -nodes -subj "/CN=localhost"
 * openssl pkcs8 -topk8 -nocrypt -in key.pem  -outform der -out key.der
 * openssl x509     -in cert.pem -outform der -out cert.der
 * ```
 */
public class LdapServerTls private constructor(
    /** Context producing the per-connection TLS sessions. */
    public val context: SSLContext,
) {
    /** Certificate chain (leaf first) + PKCS#8 private key, default TLS settings. */
    public constructor(
        certificateChainDer: List<ByteArray>,
        privateKeyDer: ByteArray,
    ) : this(SSLContext.server(certificateChainDer, privateKeyDer))

    /** Full server configuration (mTLS, ALPN, minimum TLS version). */
    public constructor(
        config: ServerTlsConfig,
    ) : this(SSLContext.server(config))
}

/**
 * Server knobs. Defaults stand up a plaintext server on an ephemeral loopback port —
 * exactly what tests need; production sets [host]/[port] and [tls].
 */
public data class LdapServerConfig(
    /** Bind address. "127.0.0.1" keeps the server local-only. */
    public val host: String = "127.0.0.1",
    /** Bind port; 0 lets the OS pick a free one (read it back from [LdapServer.port]). */
    public val port: Int = 0,
    /** TLS material; null disables StartTLS and LDAPS on this server. */
    public val tls: LdapServerTls? = null,
    /**
     * StartTLS extended op (RFC 4511 §4.14) on plaintext connections. Requires [tls].
     * The upgrade is per-connection and happens only when the client asks for it.
     */
    public val enableStartTls: Boolean = true,
    /**
     * LDAPS: the connection is TLS-wrapped from the first byte (immediate handshake,
     * the historical `ldaps://` port 636 mode). Requires [tls]; StartTLS is then not
     * offered — the channel is already secured.
     */
    public val ldaps: Boolean = false,
    /**
     * Reject non-anonymous simple binds over plaintext (RFC 4513 §6.4.1). Only
     * meaningful with [enableStartTls] or [ldaps] available to clients.
     */
    public val requireTlsForSimpleBind: Boolean = false,
    /** Maximum simultaneously open connections; excess connections are refused. */
    public val maxConnections: Int = 1000,
    /** Maximum live paged-results cookies per connection (RFC 2696 state). */
    public val maxPagedCookies: Int = 5,
    /** Notified about unexpected failures (socket errors, refusals, directory throws). */
    public val onError: ((Throwable) -> Unit)? = null,
)
