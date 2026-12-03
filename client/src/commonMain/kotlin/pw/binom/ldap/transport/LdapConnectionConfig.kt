package pw.binom.ldap.transport

import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext

/**
 * Connection parameters for [ldapConnect]. Mutable for builder-style use; read once at connect time.
 */
public class LdapConnectionConfig {
    /** Server hostname or IP. */
    public var host: String = "localhost"

    /** Server port. Defaults are applied by the [ssl] field — see [ldapConnect]. */
    public var port: Int = 0

    /**
     * LDAPS: TLS from the first byte (port 636 by default).
     * Takes precedence over [startTls] when both are set.
     */
    public var ssl: Boolean = false

    /**
     * StartTLS (RFC 4511 §4.14): connect in plaintext on the standard LDAP port, then
     * negotiate TLS via the extended request. Ignored when [ssl] is set.
     */
    public var startTls: Boolean = false

    /**
     * Server name for the TLS SNI extension and hostname verification.
     * Defaults to [host] when TLS is used.
     */
    public var serverName: String? = null

    /**
     * When `true`, TLS peer certificates are accepted without verification
     * (hostname check included). **Never use in production** — intended for
     * tests against self-signed servers.
     */
    public var trustAll: Boolean = false

    /**
     * Private CA certificates (DER) to trust for the server certificate — for servers
     * behind a corporate/private CA. Hostname verification stays on, so pair it with a
     * correct [serverName]. Meaningless with [trustAll].
     */
    public var trustedCaCertificates: List<ByteArray> = emptyList()

    /**
     * Coroutine context used for the underlying socket's selector and (for TLS) the
     * TLS coroutine. Defaults to [EmptyCoroutineContext] — the caller is expected to
     * dispatch on `Dispatchers.IO` themselves. The LdapClient wraps this into a
     * `CoroutineScope(context + Job)` so a single close() cancels everything.
     */
    public var coroutineContext: CoroutineContext = EmptyCoroutineContext
}
