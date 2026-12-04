package pw.binom.ldap.tls

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.close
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
 * A TLS tunnel between two ktor channels: the LDAP layer writes plaintext into
 * [output] and reads plaintext from [input]; raw TLS records travel over the socket
 * channels handed to the factories.
 *
 * Design notes (learned the expensive way, against pw.binom/tls 0.1.0):
 *  - the handshake is driven *lazily* by the pumps — [SSLSession.handshake] is a
 *    blocking loop over a synchronous transport and does not fit two independent
 *    coroutines; `writeApp`/`readApp` on a not-yet-handshaked engine return
 *    WANT_READ/WANT_WRITE and the pumps feed the exchange between them, exactly as
 *    a plain data round takes the opposite direction;
 *  - every feed round drains app data first, then net records, under one session
 *    lock, and emits outside the lock so a slow socket never deadlocks the session;
 *  - the zero-length `writeNet` probe passes [netProbe], never an empty array: on the
 *    JVM such a call still re-drives `tryUnwrap` over the bytes the engine already
 *    holds (SSLEngine stops at BUFFER_UNDERFLOW and sometimes needs one more look),
 *    while on native it reaches `BIO_write(readBio, src.refTo(0), 0)` and `refTo` on a
 *    zero-size array throws before OpenSSL is consulted. One scratch byte keeps the
 *    probe legal on both targets and a no-op for OpenSSL, which advances on real data;
 *  - every session call happens under [sessionLock] and behind [requireOpenLocked]; the
 *    session is freed by the pumps as they unwind after [LdapTlsTunnel.close], never by
 *    `close` itself, so a native `SSL_free` can never race an `SSL_read` — see [close];
 *  - when the engine reports WANT_READ mid-write, the writer waits on [progress],
 *    which the reader signals after every parse round — without it the two pumps
 *    spin against each other; when it reports "consumed 0, no want-read" the writer
 *    retries a bounded number of times and then fails loudly instead of hanging.
 */
public class LdapTlsTunnel private constructor(
    private val session: SSLSession,
    private val rawInput: ByteReadChannel,
    private val rawOutput: ByteWriteChannel,
    context: kotlin.coroutines.CoroutineContext,
) : AutoCloseable {
    private val scope = CoroutineScope(context + SupervisorJob())
    private val sessionLock = Mutex()

    /** Both pumps forward to [rawOutput]/[appIn]; serialize emits so records never interleave. */
    private val emitLock = Mutex()

    /** Signalled whenever a pump fed/parsed something, so the writer may retry. */
    private val progress = Channel<Unit>(Channel.CONFLATED)

    private val appIn = ByteChannel(autoFlush = true)
    private val appOut = ByteChannel(autoFlush = true)

    /** Decrypted application bytes from the peer. */
    public val input: ByteReadChannel get() = appIn

    /** Plaintext bytes to encrypt and send to the peer. */
    public val output: ByteWriteChannel get() = appOut

    private val netIn = ByteArray(NET_BUF_SIZE)
    private val netOut = ByteArray(NET_BUF_SIZE)
    private val appBuf = ByteArray(NET_BUF_SIZE)

    /** Bytes accepted from the socket but not yet consumed by the session (full netIn). */
    private var carry: ByteArray? = null

    /**
     * Scratch buffer for the zero-length [SSLSession.writeNet] probe. Deliberately
     * non-empty: the native actual does `src.refTo(offset)`, and `refTo(0)` on a
     * zero-size array throws before OpenSSL is ever reached.
     */
    private val netProbe = ByteArray(1)

    /** Read and written only under [sessionLock]. See [releaseSessionOnce]. */
    private var sessionReleased = false

    init {
        scope.launch { pumpRead() }
        scope.launch { pumpWrite() }
    }

    /**
     * Stops the pumps; the session itself is released by them, not here.
     *
     * ⚠️ [session] is deliberately NOT closed in this method. On Kotlin/Native it owns a
     * real `SSL*` that the pumps dereference inside `SSL_read`/`SSL_write`, and
     * `scope.cancel()` is only a request: a pump may be mid-call exactly when `close`
     * returns, so closing here frees memory another thread is using (and a second
     * `close` would free it twice). Waiting for the pumps is not an option either —
     * `close` is not a suspend function, and `runBlocking` on [sessionLock] deadlocks
     * when the caller's dispatcher has a single thread.
     *
     * So each pump calls [releaseSessionOnce] as it unwinds, and that is where the
     * session actually goes. Both pumps do unwind on cancellation: every suspension
     * point they use (ktor channel reads and writes, `Mutex`, `progress.receive`) is
     * cancellable. Between `close` and that moment the session is alive — a delay, not
     * a leak.
     */
    override fun close() {
        scope.cancel()
        runCatching { appIn.close() }
        runCatching { appOut.close() }
        progress.close()
    }

    /**
     * Frees [session], whichever pump reaches it first after cancellation.
     *
     * Every session call in this class is made under [sessionLock], so taking that lock
     * here is what makes this safe: whoever gets it, no pump is inside
     * `SSL_read`/`SSL_write`. The flag — checked by [requireOpenLocked] in the same
     * critical section — makes it the only execution, and on native `session.close()`
     * is `SSL_free`, so neither half is optional.
     *
     * If the lock is held, the holder is another pump inside a session call; that pump
     * is unwinding too (both are cancelled) and releases the session in its own
     * `finally`, so this one simply steps aside.
     *
     * ⚠️ Deliberately not a suspend function and not `withLock`: in the `finally` of a
     * cancelled coroutine a suspending acquisition throws `CancellationException` before
     * the lock is granted, so the release would be skipped by *both* pumps and the
     * native `SSL*` would leak. `tryLock` cannot be cancelled.
     */
    private fun releaseSessionOnce() {
        if (!sessionLock.tryLock()) return
        try {
            if (sessionReleased) return
            sessionReleased = true
            runCatching { session.close() }
        } finally {
            sessionLock.unlock()
        }
    }

    /**
     * Guards every session call made under [sessionLock].
     *
     * Throws instead of dereferencing a session the other pump has already freed; the
     * pumps swallow it and unwind, which is exactly the shutdown path.
     */
    private fun requireOpenLocked() {
        if (sessionReleased) throw LdapTlsException("TLS tunnel is closed")
    }

    /**
     * Reads TLS records from the socket, feeds them to the session and forwards the
     * decrypted bytes plus whatever the session owes the peer.
     */
    private suspend fun pumpRead() {
        try {
            while (true) {
                // 1. Probe: re-drive the engine over bytes it already holds (partial
                //    records, deferred handshake tasks) without waiting on the socket.
                var net: ByteArray? = null
                var app: ByteArray? = null
                sessionLock.withLock {
                    requireOpenLocked()
                    session.writeNet(netProbe, 0, 0)
                    net = drainNetLocked()
                    app = drainAppLocked()
                }
                emitAll(net, app)
                progress.trySend(Unit)

                // 2. Retry bytes that did not fit into the session last round.
                val pending = carry
                if (pending != null) {
                    val leftover = feed(pending, pending.size)
                    carry = leftover
                    if (leftover != null) continue
                }

                // 3. Wait for the next socket chunk.
                val n = rawInput.readAvailable(netIn, 0, netIn.size)
                if (n < 0) break
                if (n == 0) continue
                carry = feed(netIn, n)
            }
        } catch (_: Throwable) {
            // fall through to fail()
        } finally {
            fail()
            releaseSessionOnce()
        }
    }

    /**
     * Feeds [length] bytes of [src] into the session, draining and forwarding
     * everything produced in between. Returns the unconsumed tail (netIn was full)
     * or null when everything went in.
     */
    private suspend fun feed(
        src: ByteArray,
        length: Int,
    ): ByteArray? {
        var offset = 0
        var net: ByteArray? = null
        var app: ByteArray? = null
        sessionLock.withLock {
            requireOpenLocked()
            while (offset < length) {
                val consumed = session.writeNet(src, offset, length - offset)
                if (consumed <= 0) break
                offset += consumed
                app = appendAll(app, drainAppLocked())
                net = appendAll(net, drainNetLocked())
            }
        }
        emitAll(net, app)
        progress.trySend(Unit)
        return if (offset >= length) null else src.copyOfRange(offset, length)
    }

    /** Encrypts application bytes toward the socket, keeping the session's debts first. */
    private suspend fun pumpWrite() {
        val plain = ByteArray(NET_BUF_SIZE)
        try {
            while (true) {
                val n = appOut.readAvailable(plain, 0, plain.size)
                if (n < 0) break
                if (n == 0) continue
                var offset = 0
                var stalls = 0
                while (offset < n) {
                    var net: ByteArray? = null
                    var app: ByteArray? = null
                    var wantRead = false
                    var consumed: Int
                    sessionLock.withLock {
                        requireOpenLocked()
                        // Deliver anything the session already owes the peer first.
                        net = drainNetLocked()
                        val status = session.writeApp(plain, offset, n - offset)
                        consumed = status.bytes
                        offset += consumed
                        app = appendAll(app, drainAppLocked())
                        net = appendAll(net, drainNetLocked())
                        when (status.state) {
                            SSLSession.State.OK, SSLSession.State.WANT_WRITE -> Unit
                            SSLSession.State.WANT_READ -> wantRead = true
                            SSLSession.State.CLOSED ->
                                throw LdapTlsException("TLS session closed during write")
                            SSLSession.State.ERROR ->
                                throw LdapTlsException("TLS write failed")
                            // An `expect enum` is never provably exhaustive in common code:
                            // every target lists its own constants, so the compiler demands
                            // this branch. All named states above are covered; anything else
                            // is treated as "nothing to do this round", which the stall
                            // guard below already bounds.
                            else -> Unit
                        }
                    }
                    emitAll(net, app)
                    if (consumed == 0 && !wantRead) {
                        // The engine took nothing and asks for no peer data: retrying
                        // without new input cannot change that. Fail after a few rounds.
                        if (++stalls > MAX_STALL_ROUNDS) {
                            throw LdapTlsException("TLS write made no progress ($offset of $n bytes)")
                        }
                    } else {
                        stalls = 0
                    }
                    if (wantRead && offset < n) {
                        // Wait until the reader has fed the peer's bytes to the engine.
                        progress.receive()
                    }
                }
            }
        } catch (_: Throwable) {
            // fall through to fail()
        } finally {
            fail()
            releaseSessionOnce()
        }
    }

    private suspend fun emitAll(
        net: ByteArray?,
        app: ByteArray?,
    ) {
        if (net == null && app == null) return
        emitLock.withLock {
            net?.let { emit(rawOutput, it) }
            app?.let { emit(appIn, it) }
        }
    }

    private fun drainNetLocked(): ByteArray? = accumulate {
        session.readNet(netOut, 0, netOut.size)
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

    private fun appendAll(
        acc: ByteArray?,
        more: ByteArray?,
    ): ByteArray? {
        if (more == null) return acc
        if (acc == null) return more
        return append(acc, more, more.size)
    }

    private fun append(
        acc: ByteArray?,
        src: ByteArray,
        length: Int,
    ): ByteArray {
        if (acc == null) return src.copyOf(length)
        val merged = ByteArray(acc.size + length)
        acc.copyInto(merged)
        src.copyInto(merged, acc.size, 0, length)
        return merged
    }

    private suspend fun emit(
        channel: ByteWriteChannel,
        data: ByteArray,
    ) {
        if (data.isEmpty()) return
        channel.writeFully(data, 0, data.size)
        channel.flush()
    }

    private fun fail() {
        runCatching { appIn.close() }
        runCatching { appOut.close() }
        progress.close()
    }

    public companion object {
        private const val NET_BUF_SIZE = 16 * 1024
        private const val MAX_STALL_ROUNDS = 64

        /** Client tunnel: verifies the peer certificate against [serverName] (SNI included). */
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

        /** Server tunnel: presents the context's certificate chain to the connecting peer. */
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
    }
}

/** Raised when the TLS layer fails to negotiate or write. */
public class LdapTlsException(
    message: String,
    cause: Throwable? = null,
) : RuntimeException(message, cause)
