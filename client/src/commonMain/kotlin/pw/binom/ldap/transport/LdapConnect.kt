package pw.binom.ldap.transport

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import kotlinx.coroutines.Dispatchers
import pw.binom.ldap.io.LdapFraming
import pw.binom.ldap.protocol.LdapMessage
import pw.binom.ldap.protocol.LdapProtocolOp
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.tls.LdapTlsException
import pw.binom.ldap.tls.LdapTlsTunnel
import pw.binom.tls.socket.ClientTlsConfig
import pw.binom.tls.socket.SSLContext

/**
 * Connects to an LDAP/LDAPS server and returns a ready-to-use [LdapTransport].
 *
 * - [LdapConnectionConfig.ssl] = `true` → LDAPS: TLS from the first byte (default port 636);
 * - [LdapConnectionConfig.startTls] = `true` → plaintext connect (default port 389), then
 *   the RFC 4511 §4.14 StartTLS exchange: the ExtendedRequest/Response travel in plaintext,
 *   the TLS handshake begins after the success response;
 * - neither → plaintext.
 *
 * TLS itself is `pw.binom.tls` (JSSE on JVM, OpenSSL on native) behind a [LdapTlsTunnel];
 * the tunnel exposes the plaintext ktor channels this module frames LDAP messages on,
 * so framing is identical in all three modes.
 *
 * The returned transport owns its [SelectorManager] and, for TLS, the tunnel — close it
 * to release the socket, the selector and the TLS session.
 */
public suspend fun ldapConnect(config: LdapConnectionConfig): LdapTransport {
    val effectivePort = when {
        config.port != 0 -> config.port
        config.ssl -> 636
        else -> 389
    }
    // The selector must NOT inherit a Job from the caller's context: ktor parents the
    // selector's own coroutine to the Job found in this context, and on Darwin
    // SelectorManager.close() does not reliably complete that coroutine. A caller that
    // runs ldapConnect inside its own coroutineScope/runBlocking would then never be
    // able to leave the scope — the scope keeps waiting for the leaked selector. The
    // transport owns the selector's lifetime explicitly (see LdapTransport.close), so it
    // is deliberately detached from the caller's job tree.
    val selector = SelectorManager(Dispatchers.Default)
    val rawSocket = try {
        aSocket(selector)
            .tcp()
            .connect(InetSocketAddress(config.host, effectivePort))
    } catch (t: Throwable) {
        selector.close()
        throw t
    }
    val rawIn = rawSocket.openReadChannel()
    val rawOut = rawSocket.openWriteChannel(autoFlush = true)
    try {
        var tunnel: LdapTlsTunnel? = null
        if (config.ssl || config.startTls) {
            val sslContext = SSLContext.client(
                ClientTlsConfig(
                    trustAll = config.trustAll,
                    verifyHostname = !config.trustAll,
                    trustedCertificates = config.trustedCaCertificates,
                ),
            )
            if (config.startTls && !config.ssl) {
                // RFC 4511 §4.14.1: the StartTLS exchange is plaintext; only after the
                // success response may the handshake begin.
                LdapFraming.write(rawOut, LdapMessage(1, LdapProtocolOp.ExtendedRequest(START_TLS_OID)))
                val response = LdapFraming.read(rawIn)
                val code = (response.op as? LdapProtocolOp.ExtendedResponse)?.result?.resultCode
                if (code != ResultCode.SUCCESS) {
                    throw LdapTlsException("server refused StartTLS: ${code ?: "malformed response"}")
                }
            }
            tunnel = LdapTlsTunnel.client(
                rawInput = rawIn,
                rawOutput = rawOut,
                context = config.coroutineContext,
                sslContext = sslContext,
                serverName = config.serverName ?: config.host,
                port = effectivePort,
            )
        }
        return LdapTransport(
            input = tunnel?.input ?: rawIn,
            output = tunnel?.output ?: rawOut,
            socket = rawSocket,
            selector = selector,
            tls = tunnel,
        )
    } catch (t: Throwable) {
        runCatching { rawSocket.close() }
        selector.close()
        throw t
    }
}

/** RFC 4511 Appendix A.5 — StartTLS extended request name. */
internal const val START_TLS_OID: String = "1.3.6.1.4.1.1466.20037"
