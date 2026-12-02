package pw.binom.ldap.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import pw.binom.ldap.asn1.BerReader
import pw.binom.ldap.domain.control.PagedResults
import pw.binom.ldap.io.LdapEndOfStreamException
import pw.binom.ldap.io.LdapFraming
import pw.binom.ldap.protocol.Authentication
import pw.binom.ldap.protocol.Control
import pw.binom.ldap.protocol.LdapMessage
import pw.binom.ldap.protocol.LdapProtocolOp
import pw.binom.ldap.protocol.LdapResult
import pw.binom.ldap.protocol.PartialAttribute
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.tls.LdapTlsTunnel
import pw.binom.tls.socket.SSLContext

/** StartTLS extended-request OID (RFC 4511 Appendix A.5). */
public const val START_TLS_OID: String = "1.3.6.1.4.1.1466.20037"

/**
 * An embedded LDAP server speaking RFC 4511 against an [LdapDirectory] you provide.
 *
 * ```kotlin
 * val dir = InMemoryDirectory()
 *   .put("dc=example,dc=org", "objectClass" to listOf("top", "domain"))
 *   .put("uid=alice,dc=example,dc=org", "uid" to listOf("alice"), "userPassword" to listOf("secret"))
 *
 * val server = LdapServer.start(dir)            // ephemeral port on loopback
 * // any LDAP client can bind/search/add/delete at 127.0.0.1:${server.port}
 * server.close()
 * ```
 *
 * The server owns transport (plain TCP, StartTLS upgrade, implicit LDAPS), framing,
 * message dispatch and RFC 2696 paging; storage and access policy live in the directory.
 * One coroutine serves one connection and answers its requests in arrival order — per
 * connection serialization is standard LDAP practice (clients scale by opening more
 * connections, and every operation here completes before the next is read).
 */
public class LdapServer private constructor(
    private val directory: LdapDirectory,
    private val config: LdapServerConfig,
    private val serverSocket: ServerSocket,
    private val selector: SelectorManager,
    private val sslContext: SSLContext?,
) : AutoCloseable {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val sessions = mutableSetOf<LdapSession>()
    private val sessionsLock = Any()

    /** The bound TCP port; meaningful when the config asked for an ephemeral one (0). */
    public val port: Int get() = (serverSocket.localAddress as InetSocketAddress).port

    init {
        scope.launch { acceptLoop() }
    }

    /** Binds [LdapServerConfig.host]:[LdapServerConfig.port] and starts serving [directory]. */
    public companion object {
        public suspend fun start(
            directory: LdapDirectory,
            config: LdapServerConfig = LdapServerConfig(),
        ): LdapServer {
            // Same lesson as the client transport: a SelectorManager must NOT inherit the
            // caller's Job — on some platforms its coroutine then outlives close() and the
            // caller's scope never completes. The server owns it and closes it in close().
            val selector = SelectorManager(Dispatchers.Default)
            try {
                val socket = aSocket(selector)
                    .tcp()
                    .bind(InetSocketAddress(config.host, config.port))
                val ssl = config.tls?.let { SSLContext.server(it.certificateChainDer, it.privateKeyDer) }
                return LdapServer(directory, config, socket, selector, ssl)
            } catch (t: Throwable) {
                selector.close()
                throw t
            }
        }
    }

    private suspend fun acceptLoop() {
        while (true) {
            val socket = try {
                serverSocket.accept()
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                break // listener closed → stop accepting
            }
            val session = LdapSession(socket)
            val accepted = synchronized(sessionsLock) {
                if (sessions.size >= config.maxConnections) false else sessions.add(session)
            }
            if (!accepted) {
                config.onError?.invoke(IllegalStateException("maxConnections (${config.maxConnections}) reached"))
                runCatching { socket.close() }
                continue
            }
            scope.launch {
                try {
                    session.run()
                } catch (ce: CancellationException) {
                    throw ce
                } catch (t: Throwable) {
                    config.onError?.invoke(t)
                } finally {
                    synchronized(sessionsLock) { sessions.remove(session) }
                    session.shutdown()
                }
            }
        }
    }

    /** Stops accepting, drops all sessions and releases the port. */
    override fun close() {
        runCatching { serverSocket.close() }
        scope.cancel("LdapServer closed")
        val snapshot = synchronized(sessionsLock) { sessions.toList().also { sessions.clear() } }
        snapshot.forEach { runCatching { it.shutdown() } }
        runCatching { selector.close() }
    }

    /** One connection: transport channels (possibly TLS-wrapped) plus request dispatch. */
    private inner class LdapSession(private val socket: io.ktor.network.sockets.Socket) {
        private val writeMutex = Mutex()
        private val rawIn: ByteReadChannel = socket.openReadChannel()
        private val rawOut: ByteWriteChannel = socket.openWriteChannel(autoFlush = true)
        private var input: ByteReadChannel = rawIn
        private var output: ByteWriteChannel = rawOut
        private var tunnel: LdapTlsTunnel? = null
        private var secured: Boolean = false

        // RFC 2696 paging state: entries left to send per issued cookie.
        private val pages = mutableMapOf<Int, ArrayDeque<LdapEntry>>()
        private var cookieCounter = 0

        suspend fun run() {
            val ssl = sslContext
            if (ssl != null && config.ldaps) {
                upgradeToTls(ssl)
            }
            try {
                while (true) {
                    val message = try {
                        LdapFraming.read(input)
                    } catch (_: LdapEndOfStreamException) {
                        break
                    }
                    if (!dispatch(message)) break
                }
            } finally {
                shutdown()
            }
        }

        fun shutdown() {
            tunnel?.close()
            runCatching { socket.close() }
        }

        /** Handles one message; returns false when the connection should close. */
        private suspend fun dispatch(message: LdapMessage): Boolean {
            val rejected = message.controls.firstOrNull {
                it.critical && it.type != PagedResults.OID
            }
            if (rejected != null) {
                respond(
                    message,
                    ResultCode.UNAVAILABLE_CRITICAL_EXTENSION,
                    "critical control ${rejected.type} is not supported",
                )
                return true
            }
            return when (val op = message.op) {
                is LdapProtocolOp.BindRequest -> {
                    handleBind(message, op)
                    true
                }
                is LdapProtocolOp.UnbindRequest -> false
                is LdapProtocolOp.SearchRequest -> {
                    handleSearch(message, op)
                    true
                }
                is LdapProtocolOp.AddRequest -> {
                    replyOp(message, "add") { directory.add(op.dn, op.attributes) }
                    true
                }
                is LdapProtocolOp.ModifyRequest -> {
                    replyOp(message, "modify") { directory.modify(op.dn, op.changes) }
                    true
                }
                is LdapProtocolOp.DelRequest -> {
                    replyOp(message, "delete") { directory.delete(op.dn) }
                    true
                }
                is LdapProtocolOp.ModifyDNRequest -> {
                    replyOp(message, "modifyDn") {
                        directory.modifyDn(op.dn, op.newRdn, op.deleteOldRdn, op.newSuperior)
                    }
                    true
                }
                is LdapProtocolOp.CompareRequest -> {
                    replyOp(message, "compare") { directory.compare(op.dn, op.attribute, op.value) }
                    true
                }
                is LdapProtocolOp.ExtendedRequest -> {
                    handleExtended(message, op)
                    true
                }
                is LdapProtocolOp.AbandonRequest -> true // serialized session: nothing in flight
                else -> {
                    respond(message, ResultCode.OTHER, "unsupported operation")
                    true
                }
            }
        }

        // ---- handlers -----------------------------------------------------------

        private suspend fun handleBind(message: LdapMessage, op: LdapProtocolOp.BindRequest) {
            val simple = op.authentication as? Authentication.Simple
            val outcome = when {
                op.version != 3 ->
                    DirectoryResult.error(ResultCode.PROTOCOL_ERROR, "only LDAPv3 is supported")
                simple == null ->
                    DirectoryResult.error(ResultCode.AUTH_METHOD_NOT_SUPPORTED, "only simple bind is supported")
                config.requireTlsForSimpleBind && !secured && !simple.isAnonymous ->
                    DirectoryResult.error(ResultCode.STRONGER_AUTH_REQUIRED, "simple bind requires TLS")
                else -> try {
                    directory.bind(op.name, simple.password)
                } catch (t: Throwable) {
                    operationsError("bind", t)
                }
            }
            reply(message, LdapProtocolOp.BindResponse(outcome.wire()))
        }

        private suspend fun handleSearch(message: LdapMessage, op: LdapProtocolOp.SearchRequest) {
            val paging = parsePaging(message)

            if (paging?.cookie != null) {
                val queue = pages[paging.cookie]
                if (queue == null) {
                    reply(
                        message,
                        LdapProtocolOp.SearchResultDone(
                            DirectoryResult
                                .error(ResultCode.UNWILLING_TO_PERFORM, "unknown paged-results cookie")
                                .wire(),
                        ),
                    )
                    return
                }
                val take = minOf(if (paging.size > 0) paging.size else queue.size, queue.size)
                val batch = ArrayList<LdapEntry>(take)
                repeat(take) { batch += queue.removeFirst() }
                if (queue.isEmpty()) pages.remove(paging.cookie)
                streamEntries(message, op, batch)
                reply(
                    message,
                    LdapProtocolOp.SearchResultDone(LdapResult(ResultCode.SUCCESS)),
                    controls = listOf(
                        PagedResults.request(
                            pageSize = paging.size.coerceAtLeast(1),
                            cookie = if (queue.isEmpty()) ByteArray(0) else intToBytes(paging.cookie),
                        ),
                    ),
                )
                return
            }

            val outcome = try {
                directory.search(op.baseDn, op.scope, op.filter, op.attributes, op.sizeLimit)
            } catch (t: Throwable) {
                operationsError("search", t)
            }
            if (outcome.code != ResultCode.SUCCESS) {
                reply(message, LdapProtocolOp.SearchResultDone(outcome.wire()))
                return
            }

            var entries = outcome.entries
            var pagingControl: Control? = null
            if (paging != null) {
                val size = if (paging.size > 0) paging.size else entries.size
                entries = entries.take(size)
                val rest = outcome.entries.drop(size)
                val cookie = if (rest.isEmpty()) {
                    ByteArray(0)
                } else {
                    while (pages.size >= config.maxPagedCookies) {
                        val oldest = pages.keys.minOrNull() ?: break
                        pages.remove(oldest)
                    }
                    val id = ++cookieCounter
                    pages[id] = ArrayDeque(rest)
                    intToBytes(id)
                }
                pagingControl = PagedResults.request(size.coerceAtLeast(1), cookie)
            }

            streamEntries(message, op, entries)
            reply(
                message,
                LdapProtocolOp.SearchResultDone(LdapResult(ResultCode.SUCCESS)),
                controls = listOfNotNull(pagingControl),
            )
        }

        private suspend fun streamEntries(
            message: LdapMessage,
            op: LdapProtocolOp.SearchRequest,
            entries: List<LdapEntry>,
        ) {
            for (entry in entries) {
                send(
                    LdapMessage(
                        message.messageId,
                        LdapProtocolOp.SearchResultEntry(
                            entry.dn,
                            selectAttributes(entry, op.attributes, op.typesOnly),
                        ),
                    ),
                )
            }
        }

        private suspend fun handleExtended(message: LdapMessage, op: LdapProtocolOp.ExtendedRequest) {
            if (op.requestName == START_TLS_OID) {
                handleStartTls(message)
                return
            }
            respond(message, ResultCode.OTHER, "unsupported extended request '${op.requestName}'")
        }

        private suspend fun handleStartTls(message: LdapMessage) {
            val ssl = sslContext
            val refusal = when {
                ssl == null || !config.enableStartTls -> "server cannot offer StartTLS (no TLS material)"
                secured -> "connection is already TLS-secured"
                else -> null
            }
            if (refusal != null) {
                reply(
                    message,
                    LdapProtocolOp.ExtendedResponse(LdapResult(ResultCode.OTHER, "", refusal)),
                )
                return
            }
            // RFC 4511 §4.14.1: the success ExtendedResponse travels in PLAINTEXT; the TLS
            // handshake begins only after it. Everything after this line runs in the tunnel.
            send(LdapMessage(message.messageId, LdapProtocolOp.ExtendedResponse(LdapResult(ResultCode.SUCCESS))))
            upgradeToTls(ssl!!)
        }

        private fun upgradeToTls(ssl: SSLContext) {
            val t = LdapTlsTunnel.server(
                rawInput = rawIn,
                rawOutput = rawOut,
                context = Dispatchers.Default,
                sslContext = ssl,
            )
            tunnel = t
            input = t.input
            output = t.output
            secured = true
        }

        // ---- plumbing ------------------------------------------------------------

        private suspend fun replyOp(
            message: LdapMessage,
            name: String,
            block: suspend () -> DirectoryResult,
        ) {
            val outcome = try {
                block()
            } catch (t: Throwable) {
                operationsError(name, t)
            }
            reply(message, message.op.responseFor(outcome.wire()))
        }

        private suspend fun respond(message: LdapMessage, code: ResultCode, diagnostic: String) {
            reply(message, message.op.responseFor(LdapResult(code, "", diagnostic)))
        }

        private suspend fun reply(
            message: LdapMessage,
            op: LdapProtocolOp,
            controls: List<Control> = emptyList(),
        ) {
            send(LdapMessage(message.messageId, op, controls))
        }

        private suspend fun send(message: LdapMessage) {
            writeMutex.withLock { LdapFraming.write(output, message) }
        }

        private fun operationsError(opName: String, cause: Throwable): DirectoryResult {
            config.onError?.invoke(RuntimeException("directory.$opName failed", cause))
            return DirectoryResult.error(ResultCode.OPERATIONS_ERROR)
        }
    }

    private fun DirectoryResult.wire(): LdapResult = LdapResult(code, "", diagnostic)

    private fun LdapProtocolOp.responseFor(result: LdapResult): LdapProtocolOp = when (this) {
        is LdapProtocolOp.BindRequest -> LdapProtocolOp.BindResponse(result)
        is LdapProtocolOp.SearchRequest -> LdapProtocolOp.SearchResultDone(result)
        is LdapProtocolOp.AddRequest -> LdapProtocolOp.AddResponse(result)
        is LdapProtocolOp.ModifyRequest -> LdapProtocolOp.ModifyResponse(result)
        is LdapProtocolOp.DelRequest -> LdapProtocolOp.DelResponse(result)
        is LdapProtocolOp.ModifyDNRequest -> LdapProtocolOp.ModifyDNResponse(result)
        is LdapProtocolOp.CompareRequest -> LdapProtocolOp.CompareResponse(result)
        is LdapProtocolOp.ExtendedRequest -> LdapProtocolOp.ExtendedResponse(result)
        else -> LdapProtocolOp.ExtendedResponse(result)
    }

    private class ParsedPaging(val size: Int, val cookie: Int?)

    private fun parsePaging(message: LdapMessage): ParsedPaging? {
        val control = message.controls.firstOrNull { it.type == PagedResults.OID } ?: return null
        val value = control.value ?: return ParsedPaging(0, null)
        return try {
            val (size, cookie) = BerReader.of(value).seq {
                val n = readInteger().toInt()
                val c = if (hasMore()) readOctetString() else ByteArray(0)
                n to c
            }
            ParsedPaging(size, if (cookie.isEmpty()) null else bytesToInt(cookie))
        } catch (t: Throwable) {
            ParsedPaging(0, null)
        }
    }

    private fun intToBytes(v: Int): ByteArray = byteArrayOf(
        ((v ushr 24) and 0xFF).toByte(),
        ((v ushr 16) and 0xFF).toByte(),
        ((v ushr 8) and 0xFF).toByte(),
        (v and 0xFF).toByte(),
    )

    private fun bytesToInt(b: ByteArray): Int {
        var v = 0
        for (byte in b) v = (v shl 8) or (byte.toInt() and 0xFF)
        return v
    }

    /**
     * RFC 4511 §4.5.1.3 attribute selection: empty request or `*`/`all` → everything;
     * `1.1` → nothing; `@objectclass` excludes objectClass; types match ignoring case and
     * `;option` suffixes.
     */
    private fun selectAttributes(
        entry: LdapEntry,
        requested: List<String>,
        typesOnly: Boolean,
    ): List<PartialAttribute> {
        val wanted = requested.map { it.lowercase() }
        if (wanted.contains("1.1")) return emptyList()
        val types = wanted.filter { it != "@objectclass" }
        val all = types.isEmpty() || types.any { it == "*" || it == "all" }
        val excludeObjectClass = wanted.contains("@objectclass")

        val selected = entry.attributes.filter { attr ->
            val t = attr.type.lowercase()
            when {
                t == "objectclass" && excludeObjectClass -> false
                all -> true
                else -> types.any { w -> w == t || w == t.substringBefore(';') }
            }
        }
        return if (typesOnly) selected.map { PartialAttribute(it.type, emptyList()) } else selected
    }
}
