package pw.binom.ldap.transport

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.awaitClosed
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import pw.binom.ldap.tls.LdapTlsTunnel

/**
 * A connected LDAP connection over a plain TCP or TLS socket, exposed as ktor-io channels.
 *
 * Produced by [ldapConnect]. Owns the socket, its [SelectorManager] and, for TLS, the
 * [LdapTlsTunnel]; [close] releases all of them. Message-level framing lives in
 * `pw.binom.ldap.io.LdapFraming`.
 */
public class LdapTransport internal constructor(
    public val input: ByteReadChannel,
    public val output: ByteWriteChannel,
    private val socket: Socket,
    private val selector: SelectorManager?,
    private val tls: LdapTlsTunnel? = null,
) : AutoCloseable {
    /** Whether the underlying socket is closed. */
    public val closed: Boolean get() = socket.socketContext.isCompleted

    /** Closes the underlying socket. Safe to call multiple times. */
    override fun close() {
        tls?.close()
        socket.close()
        selector?.close()
    }

    /** Suspends until the underlying socket is fully closed. */
    public suspend fun awaitClosed() {
        socket.awaitClosed()
    }
}
