package pw.binom.ldap.tls

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import pw.binom.tls.socket.SSLContext
import pw.binom.tls.socket.SSLSession

/**
 * Bridges a [SSLSession] to ktor-io [ByteReadChannel] / [ByteWriteChannel], so the
 * LDAP connection layer keeps its streaming coroutine model while TLS is provided by
 * `pw.binom.tls`.
 *
 * Why not `pw.binom.tls.socket.TlsConnection`: its `read`/`write` are blocking and
 * **single-flight** (read and write may not overlap; OpenSSL `SSL*` is not
 * thread-safe). kldap runs a continuous background reader while requests are being
 * written, so a blocking `TlsConnection` would deadlock the first write. This tunnel
 * instead drives the raw [SSLSession] state machine (`readNet`/`writeNet`/`readApp`/
 * `writeApp`) from a pair of coroutines that never block while holding the session:
 * all session calls are short, non-blocking and serialized through [sessionLock].
 */
public class LdapTlsTunnel private constructor(
    private val session: SSLSession,
    private val rawInput: ByteReadChannel,
    private val rawOutput: ByteWriteChannel,
    context: kotlin.coroutines.CoroutineContext,
) : AutoCloseable {

    private val scope = CoroutineScope(context + SupervisorJob())

    private val sessionLock = Mutex()
    private val progress = Channel<Unit>(Channel.CONFLATED)

    private val appIn = ByteChannel(autoFlush = true)
    private val appOut = ByteChannel(autoFlush = true)

    /** Decrypted application bytes coming from the peer. */
    val input: ByteReadChannel get() = appIn

    /** Application bytes to encrypt and send to the peer. */
    val output: ByteWriteChannel get() = appOut

    private val netIn = ByteArray(NET_BUF_SIZE)
    private val netOut = ByteArray(NET_BUF_SIZE)
    private val appBuf = ByteArray(NET_BUF_SIZE)

    init {
        scope.launch { pumpRead() }
        scope.launch { pumpWrite() }
    }

    override fun close() {
        scope.cancel("TlsTunnel closed")
        runCatching { session.shutdown() }
        runCatching { session.close() }
        runCatching { appIn.close() }
        runCatching { appOut.close() }
    }

    /**
     * Reads TLS records from the socket, feeds them to the session, and pushes the
     * decrypted output (and any session-generated records) onward.
     */
    private suspend fun pumpRead() {
        try {
            while (true) {
                val n = rawInput.readAvailable(netIn, 0, netIn.size)
                if (n < 0) break
                if (n == 0) continue
                var net: ByteArray? = null
                var app: ByteArray? = null
                sessionLock.withLock {
                    session.writeNet(netIn, 0, n)
                    net = drainNetLocked()
                    app = drainAppLocked()
                }
                net?.let { emit(rawOutput, it) }
                app?.let { emit(appIn, it) }
                progress.trySend(Unit)
            }
        } catch (_: Throwable) {
            fail()
        } finally {
            runCatching { appIn.close() }
        }
    }

    /**
     * Reads plaintext from the application and encrypts it into the socket.
     *
     * Mirrors the order proven by `TlsConnection.write`: ship whatever the session already
     * owes the peer *before* handing it new plaintext. The outbound record buffer is not
     * armed until a [SSLSession.readNet] has been made, so a first `writeApp` on a fresh
     * session overflows and consumes nothing.
     */
    private suspend fun pumpWrite() {
        val plain = ByteArray(NET_BUF_SIZE)
        try {
            while (true) {
                val n = appOut.readAvailable(plain, 0, plain.size)
                if (n < 0) break
                if (n == 0) continue
                var offset = 0
                while (offset < n) {
                    var net: ByteArray? = null
                    var app: ByteArray? = null
                    var wantRead = false
                    sessionLock.withLock {
                        net = drainNetLocked()
                        val status = session.writeApp(plain, offset, n - offset)
                        offset += status.bytes
                        net = appendAll(net, drainNetLocked())
                        app = drainAppLocked()
                        when (status.state) {
                            SSLSession.State.OK, SSLSession.State.WANT_WRITE -> Unit
                            SSLSession.State.WANT_READ -> wantRead = true
                            SSLSession.State.CLOSED ->
                                throw LdapTlsException("TLS session closed during write")
                            SSLSession.State.ERROR ->
                                throw LdapTlsException("TLS write failed")
                            else -> Unit
                        }
                    }
                    net?.let { emit(rawOutput, it) }
                    app?.let { emit(appIn, it) }
                    if (wantRead && offset < n) progress.receive()
                }
            }
        } catch (_: Throwable) {
            fail()
        }
    }

    private fun drainNetLocked(): ByteArray? = accumulate {
        session.readNet(netOut, 0, netOut.size)
    }

    private fun appendAll(acc: ByteArray?, more: ByteArray?): ByteArray? {
        if (more == null) return acc
        if (acc == null) return more
        return append(acc, more, more.size)
    }

    private fun drainAppLocked(): ByteArray? {
        var out: ByteArray? = null
        while (true) {
            val status = session.readApp(appBuf, 0, appBuf.size)
            if (status.state != SSLSession.State.OK || status.bytes <= 0) break
            out = append(out, appBuf, status.bytes)
        }
        return out
    }

    private inline fun accumulate(read: () -> Int): ByteArray? {
        var out: ByteArray? = null
        while (true) {
            val n = read()
            if (n <= 0) break
            out = append(out, netOut, n)
        }
        return out
    }

    private fun append(acc: ByteArray?, src: ByteArray, length: Int): ByteArray {
        if (acc == null) return src.copyOf(length)
        val merged = ByteArray(acc.size + length)
        acc.copyInto(merged)
        src.copyInto(merged, acc.size, 0, length)
        return merged
    }

    private suspend fun emit(channel: ByteWriteChannel, data: ByteArray) {
        if (data.isEmpty()) return
        channel.writeFully(data, 0, data.size)
        channel.flush()
    }

    private fun fail() {
        runCatching { appIn.close() }
        runCatching { appOut.close() }
    }

    public companion object {
        /** Wraps a socket pair as a TLS client tunnel. */
        public fun client(
            rawInput: ByteReadChannel,
            rawOutput: ByteWriteChannel,
            context: kotlin.coroutines.CoroutineContext,
            sslContext: SSLContext,
            serverName: String,
            port: Int = -1,
        ): LdapTlsTunnel = LdapTlsTunnel(
            session = sslContext.clientSession(serverName, port),
            rawInput = rawInput,
            rawOutput = rawOutput,
            context = context,
        )

        /** Wraps a socket pair as a TLS server tunnel. */
        public fun server(
            rawInput: ByteReadChannel,
            rawOutput: ByteWriteChannel,
            context: kotlin.coroutines.CoroutineContext,
            sslContext: SSLContext,
        ): LdapTlsTunnel = LdapTlsTunnel(
            session = sslContext.serverSession(),
            rawInput = rawInput,
            rawOutput = rawOutput,
            context = context,
        )

        private const val NET_BUF_SIZE = 16 * 1024
    }
}

/** Raised when the TLS layer fails to write/negotiate. */
public class LdapTlsException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)
