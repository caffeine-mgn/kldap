package pw.binom.ldap.tls

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.close
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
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
 *  - every feed round drains app data first, then net records, under one [sessionLock],
 *    and hands the batch to [egress] inside that same critical section; the socket write
 *    itself happens later in [egressLoop], so a slow peer never holds the session and
 *    never reorders records — see the ordering note below;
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
 *    retries a bounded number of times and then fails loudly instead of hanging;
 *  - **egress is strictly ordered.** Two pumps (read and write) both make the session
 *    produce TLS records, and records carry consecutive sequence numbers assigned at
 *    production time. If pump A produced record N and pump M produced record N+1, they
 *    must reach the wire as N, N+1 — a reordered pair is undecryptable and the peer
 *    answers `bad_record_mac`. So production and enqueuing happen in one [sessionLock]
 *    critical section, and a single [egressLoop] coroutine is the only writer of
 *    [rawOutput] and [appIn]. Emitting straight from each pump under a separate emit
 *    lock allowed exactly that inversion, and an emit under `sessionLock` would hold
 *    the session across a blocking socket write.
 */
public class LdapTlsTunnel private constructor(
    private val session: SSLSession,
    private val rawInput: ByteReadChannel,
    private val rawOutput: ByteWriteChannel,
    context: kotlin.coroutines.CoroutineContext,
) : AutoCloseable {
    private val scope = CoroutineScope(context + SupervisorJob())
    private val sessionLock = Mutex()

    /** Signalled whenever a pump fed/parsed something, so the writer may retry. */
    private val progress = Channel<Unit>(Channel.CONFLATED)

    private val appIn = ByteChannel(autoFlush = true)
    private val appOut = ByteChannel(autoFlush = true)

    /**
     * First failure any pump ran into, or null while all of them are healthy.
     *
     * A [CompletableDeferred] is used on purpose: it is filled from whichever pump dies
     * first and read from the reader coroutine, without a lock and without a second
     * writer overwriting the reason.
     */
    private val pumpFailure = CompletableDeferred<Throwable>()

    private fun recordPumpFailure(t: Throwable) {
        pumpFailure.complete(t)
    }

    private fun pumpFailureOrNull(): Throwable? =
        pumpFailure.takeIf { it.isCompleted }?.getCompleted()

    /**
     * Public read surface of the tunnel: [appIn] plus the captured [pumpFailure].
     *
     * The pumps close [appIn] *cleanly*. That is not an oversight: `close(cause)` makes
     * ktor discard bytes the session had already unwrapped, so a reply that arrived a
     * moment before the failure would vanish. An anonymous EOF is the other half of the
     * same bug — `EOFException: Not enough data available` is what a rejected certificate
     * looked like to the caller. Hence the split:
     *  - [appIn] keeps clean-close semantics and delivers whatever it holds;
     *  - this facade reports the real reason wherever a plain read would have said EOF.
     *
     * It works because ktor's extension reads (`readAvailable`, `readByte`, …) consult
     * [isClosedForRead] first and only then wait in [awaitContent]: keeping the channel
     * "open" while a failure is pending routes those reads through [awaitContent], which
     * raises [LdapTlsException] with the original cause.
     */
    private inner class TunnelInput : ByteReadChannel by appIn {
        override val isClosedForRead: Boolean
            get() = !pumpFailure.isCompleted && appIn.isClosedForRead

        override suspend fun awaitContent(min: Int): Boolean {
            pumpFailureOrNull()?.let { throw tlsFailure(it) }
            val ready = try {
                appIn.awaitContent(min)
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                // A bare EOF from the delegate means the pumps tore the tunnel down.
                // The captured cause — an SSLHandshakeException, say — must win.
                throw pumpFailureOrNull()?.let { tlsFailure(it) } ?: t
            }
            if (!ready) pumpFailureOrNull()?.let { throw tlsFailure(it) }
            return ready
        }

        override val closedCause: Throwable?
            get() = pumpFailureOrNull() ?: appIn.closedCause
    }

    private fun tlsFailure(cause: Throwable): Throwable =
        if (cause is LdapTlsException) cause else LdapTlsException("TLS tunnel failed: ${cause.message}", cause)

    /** Decrypted application bytes from the peer; a TLS failure surfaces from here. */
    public val input: ByteReadChannel = TunnelInput()

    /** Plaintext bytes to encrypt and send to the peer. */
    public val output: ByteWriteChannel get() = appOut

    /**
     * Outbound TLS records and decrypted bytes, in the order the session produced them.
     * Only [egressLoop] consumes it, so the wire order equals the production order.
     */
    private val egress = Channel<Egress>(Channel.UNLIMITED)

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
        scope.launch { egressLoop() }
    }

    /**
     * Sole writer to [rawOutput] and [appIn]: takes egress items in production order,
     * so TLS record sequence numbers never reach the peer permuted.
     */
    private suspend fun egressLoop() {
        try {
            for (item in egress) {
                item.net?.let { emit(rawOutput, it) }
                item.app?.let { emit(appIn, it) }
            }
        } catch (t: Throwable) {
            if (t is kotlinx.coroutines.CancellationException) throw t
            // The socket died mid-emit: no further byte can reach the peer.
            recordPumpFailure(t)
        } finally {
            // The only place appIn is closed on the failure path. `for (item in egress)`
            // first drains what the session had already produced — closing a channel does
            // not discard its buffered items — so a pump that fails while records are
            // still in flight cannot swallow the peer's decrypted data. Closing appIn
            // straight from `fail` was exactly that: the reader saw EOF
            // (`readUTF8Line()` returned null) although the plaintext was already unwrapped.
            runCatching { appIn.close() }
            fail()
            releaseSessionOnce()
        }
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
        egress.close()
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
                sessionLock.withLock {
                    requireOpenLocked()
                    session.writeNet(netProbe, 0, 0)
                    emitAll(drainNetLocked(), drainAppLocked())
                }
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
        } catch (t: Throwable) {
            if (t is kotlinx.coroutines.CancellationException) throw t
            recordPumpFailure(t)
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
        sessionLock.withLock {
            requireOpenLocked()
            while (offset < length) {
                val consumed = session.writeNet(src, offset, length - offset)
                if (consumed <= 0) break
                offset += consumed
                emitAll(drainNetLocked(), drainAppLocked())
            }
        }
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
                    var wantRead = false
                    var consumed: Int
                    sessionLock.withLock {
                        requireOpenLocked()
                        // Deliver anything the session already owes the peer first.
                        var net = drainNetLocked()
                        val status = session.writeApp(plain, offset, n - offset)
                        consumed = status.bytes
                        offset += consumed
                        val app = drainAppLocked()
                        net = appendAll(net, drainNetLocked())
                        emitAll(net, app)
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
        } catch (t: Throwable) {
            if (t is kotlinx.coroutines.CancellationException) throw t
            // The catch is broad on purpose: an engine failure here (bad record, closed
            // engine, freed session) must not die silently in this coroutine — it is
            // reported through pumpFailure, and the read side turns it into
            // LdapTlsException for the caller.
            recordPumpFailure(t)
        } finally {
            fail()
            releaseSessionOnce()
        }
    }

    /**
     * Hands a production batch to [egress]. Called inside [sessionLock] so the enqueue
     * order is the session's production order; [Channel.UNLIMITED] makes [trySend]
     * non-blocking, so the session is never held across a socket write.
     */
    private fun emitAll(
        net: ByteArray?,
        app: ByteArray?,
    ) {
        if (net == null && app == null) return
        // A closed egress means another pump already tore the tunnel down; [egressLoop]
        // owns appIn and will close it after draining what it has. Nothing is lost here,
        // so the pump simply stops instead of faking EOF.
        if (!egress.trySend(Egress(net, app)).isSuccess) {
            throw LdapTlsException("TLS tunnel is closed")
        }
    }

    private class Egress(
        val net: ByteArray?,
        val app: ByteArray?,
    )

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

    /**
     * Stops production: no pump will hand anything else to [egress].
     *
     * Deliberately does NOT close [appIn]. That channel belongs to [egressLoop] alone,
     * and closing it here would report EOF to the reader while decrypted bytes still sit
     * in the egress queue — a lost "reply" that looks like a flaky tunnel. `fail` ends
     * the producer's side; [egressLoop] drains and then closes [appIn].
     */
    private fun fail() {
        egress.close()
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
