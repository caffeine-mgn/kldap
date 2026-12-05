package pw.binom.ldap.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import kotlinx.atomicfu.atomic
import kotlinx.atomicfu.update
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import pw.binom.ldap.LIBRARY_VERSION
import pw.binom.ldap.asn1.BerReader
import pw.binom.ldap.domain.LdapUuid
import pw.binom.ldap.domain.control.ContentSync
import pw.binom.ldap.domain.control.ManageDSAIT
import pw.binom.ldap.domain.control.PagedResults
import pw.binom.ldap.domain.control.ServerSideSort
import pw.binom.ldap.domain.control.SyncDone
import pw.binom.ldap.domain.control.SyncInfo
import pw.binom.ldap.domain.control.SyncRequest
import pw.binom.ldap.domain.control.SyncRequestMode
import pw.binom.ldap.domain.control.SyncState
import pw.binom.ldap.domain.control.SyncStateType
import pw.binom.ldap.io.LdapEndOfStreamException
import pw.binom.ldap.io.LdapFraming
import pw.binom.ldap.protocol.AttributeSelection
import pw.binom.ldap.protocol.Authentication
import pw.binom.ldap.protocol.Control
import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.LdapMessage
import pw.binom.ldap.protocol.LdapProtocolOp
import pw.binom.ldap.protocol.LdapResult
import pw.binom.ldap.protocol.PartialAttribute
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope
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

    /**
     * Live connections, as an immutable set behind an atomic reference.
     *
     * `close()` is not a suspend function, so it cannot take a suspendable lock — and
     * iterating [sessions] while `acceptLoop` adds to it is a concurrent modification:
     * it surfaces as `NoSuchElementException` from the map iterator backing the set.
     * Copy-on-write fixes that without a lock: writers CAS a new set in, readers see a
     * snapshot that can no longer change under them.
     */
    private val sessions = atomic<Set<LdapSession>>(emptySet())

    /** Set once [close] begins, so a late-accepted connection cleans itself up. */
    private val stopping = atomic(false)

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
                // SO_REUSEADDR on the listener: a connection the server accepted and then
                // closed itself leaves a TIME_WAIT whose local port is this listener's port,
                // and an immediate rebind of that port then fails. The JDK sets the option on
                // its own sockets by default, so the native targets are the ones that need it
                // stated (see LdapServerTest.serverCloseReleasesPortAfterServingAConnection).
                val socket = aSocket(selector)
                    .tcp()
                    .bind(InetSocketAddress(config.host, config.port)) {
                        reuseAddress = true
                    }
                val ssl = config.tls?.context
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
            if (!register(session)) {
                if (!stopping.value) {
                    config.onError?.invoke(IllegalStateException("maxConnections (${config.maxConnections}) reached"))
                }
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
                    sessions.update { current -> current - session }
                    session.shutdown()
                }
            }
        }
    }

    /**
     * Adds [session] to the live set. Returns false if the server is full or stopping,
     * in which case the caller must close the socket itself.
     *
     * `stopping` is re-checked *after* publishing: if [close] took its snapshot in between,
     * our session is already in it and gets shut down twice, which [LdapSession.shutdown]
     * tolerates; if the snapshot predates our insert, we retract and close it here. Either
     * way no connection survives `close()` unattended.
     */
    private fun register(session: LdapSession): Boolean {
        while (true) {
            val current = sessions.value
            if (current.size >= config.maxConnections) return false
            if (sessions.compareAndSet(current, current + session)) break
        }
        if (stopping.value) {
            sessions.update { it - session }
            return false
        }
        return true
    }

    /** Stops accepting, drops all sessions and releases the port. */
    override fun close() {
        stopping.value = true
        runCatching { serverSocket.close() }
        // An immutable snapshot: writers only ever swap in a new set, so this reference
        // cannot be modified underneath the iteration.
        sessions.value.forEach { runCatching { it.shutdown() } }
        scope.cancel("LdapServer closed")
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

        /** DN of the last successful bind on this connection (RFC 4513 §5.1 identity). */
        private var boundDn: String? = null

        /** Who the directory is being asked by: this connection's identity and its TLS state. */
        private fun requestContext(): RequestContext = RequestContext(boundDn = boundDn, secured = secured)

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
                it.critical &&
                    it.type != PagedResults.OID &&
                    it.type != ServerSideSort.OID &&
                    it.type != ManageDSAIT.OID &&
                    it.type != ContentSync.SYNC_REQUEST_OID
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
                    replyOp(message, "add") { directory.add(requestContext(), op.dn, op.attributes) }
                    true
                }
                is LdapProtocolOp.ModifyRequest -> {
                    replyOp(message, "modify") { directory.modify(requestContext(), op.dn, op.changes) }
                    true
                }
                is LdapProtocolOp.DelRequest -> {
                    replyOp(message, "delete") { directory.delete(requestContext(), op.dn) }
                    true
                }
                is LdapProtocolOp.ModifyDNRequest -> {
                    replyOp(message, "modifyDn") {
                        directory.modifyDn(requestContext(), op.dn, op.newRdn, op.deleteOldRdn, op.newSuperior)
                    }
                    true
                }
                is LdapProtocolOp.CompareRequest -> {
                    replyOp(message, "compare") {
                        directory.compare(requestContext(), op.dn, op.attribute, op.value)
                    }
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
            // RFC 4513 §5.1: a successful bind replaces the connection identity; a failed one
            // leaves the previous identity in force, so only overwrite on success.
            if (outcome.code == ResultCode.SUCCESS) {
                boundDn = op.name.trim().takeIf { it.isNotEmpty() }
            }
            reply(message, LdapProtocolOp.BindResponse(outcome.wire()))
        }

        private suspend fun handleSearch(message: LdapMessage, op: LdapProtocolOp.SearchRequest) {
            // RFC 4511 §5.1: the Root DSE is a base-object search on an empty base DN.
            if (op.baseDn.isBlank() && op.scope == SearchScope.BASE_OBJECT) {
                streamEntries(
                    message,
                    op,
                    listOf(ExtendedOperations.rootDse(directory, secured, LIBRARY_VERSION)),
                )
                reply(message, LdapProtocolOp.SearchResultDone(LdapResult(ResultCode.SUCCESS)))
                return
            }

            val sync = SyncRequest.fromControls(message.controls)
            if (sync != null) {
                handleSync(message, op, sync)
                return
            }

            val paging = parsePaging(message)
            val sort = resolveSort(message)
            if (sort.rejection != null) {
                reply(message, LdapProtocolOp.SearchResultDone(sort.rejection.wire()))
                return
            }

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
                directory.search(
                    requestContext(),
                    op.baseDn,
                    op.scope,
                    op.filter,
                    op.attributes,
                    op.sizeLimit,
                )
            } catch (t: Throwable) {
                operationsError("search", t)
            }
            if (outcome.code != ResultCode.SUCCESS) {
                reply(message, LdapProtocolOp.SearchResultDone(outcome.wire()))
                return
            }

            val sorted = sortEntries(outcome.entries, sort.keys)
            var entries = sorted
            var pagingControl: Control? = null
            if (paging != null) {
                val size = if (paging.size > 0) paging.size else entries.size
                entries = entries.take(size)
                val rest = sorted.drop(size)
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

        /**
         * RFC 4533 content synchronization.
         *
         * The answer is a `refreshOnly` phase: the delta or the initial content, then the
         * phases, then a SearchResultDone carrying the Sync Done Control. Persist mode is
         * refused rather than faked — a client told "refreshAndPersist" would sit waiting
         * for updates that never come, which is worse than an honest refusal.
         */
        private suspend fun handleSync(
            message: LdapMessage,
            op: LdapProtocolOp.SearchRequest,
            request: SyncRequest,
        ) {
            val engine = directory.syncEngine()
                ?: return respond(
                    message,
                    ResultCode.UNAVAILABLE_CRITICAL_EXTENSION,
                    "content synchronization is not supported by this directory",
                )

            if (request.mode == SyncRequestMode.REFRESH_AND_PERSIST) {
                return respond(
                    message,
                    ResultCode.UNWILLING_TO_PERFORM,
                    "refreshAndPersist is not supported; use refreshOnly",
                )
            }

            // RFC 4533 §3.5: sizing a synchronized search is refused outright, because a
            // truncated delta is indistinguishable from a truthful one.
            if (op.sizeLimit > 0) {
                return respond(
                    message,
                    ResultCode.UNWILLING_TO_PERFORM,
                    "sizeLimit is not allowed on a synchronized search (RFC 4533 §3.5)",
                )
            }

            val content = try {
                collectSyncContent(op)
            } catch (t: Throwable) {
                operationsError("sync", t)
                return respond(message, ResultCode.OPERATIONS_ERROR, "directory failure during sync")
            }
            content.failure?.let { return respond(message, it.code, it.diagnostic) }

            val plan = engine.plan(request, content.entries.map { (uuid, e) -> uuid to e.dn }, content.inScope)
            val doneCookie = plan.cookie ?: engine.currentCookie()

            if (plan.refreshRequired) {
                // §3.1/§3.2: an empty content plus e-syncRefreshRequired is the honest
                // answer when the cookie is not honored and the client did not ask to reload.
                reply(
                    message,
                    LdapProtocolOp.SearchResultDone(
                        LdapResult(
                            ResultCode.ESYNC_REFRESH_REQUIRED,
                            "",
                            "synchronization cookie is not recognized; retry without a cookie",
                        ),
                    ),
                )
                return
            }

            val requestedCookie = request.cookie
            val isDelta = requestedCookie != null && requestedCookie.isNotEmpty()

            // A refresh opens with the present-phase marker (RFC 4533 §3.4); a delta has
            // no present phase, and its unchanged entries are simply absent.
            if (!isDelta) {
                // refreshDone=false says "a delete phase follows" (§3.4).
                intermediate(message, SyncInfo.RefreshPresent(refreshDone = plan.deletedUuids.isEmpty()))
            }

            // Entries, each marked with the state the consumer must apply.
            for (planned in plan.entries) {
                val entry = content.entries[planned.uuid] ?: continue
                send(
                    LdapMessage(
                        message.messageId,
                        LdapProtocolOp.SearchResultEntry(
                            planned.dn,
                            selectAttributes(entry, op.attributes, op.typesOnly),
                        ),
                        listOf(SyncState(planned.state, planned.uuid).toControl()),
                    ),
                )
            }

            // Removals: coalesced into a syncIdSet or spelled out as empty delete entries.
            if (plan.deletedUuids.isNotEmpty()) {
                if (plan.coalesceDeletions) {
                    intermediate(message, SyncInfo.SyncIdSet(refreshDeletes = true, uuids = plan.deletedUuids))
                } else {
                    for (uuid in plan.deletedUuids) {
                        send(
                            LdapMessage(
                                message.messageId,
                                LdapProtocolOp.SearchResultEntry("", emptyList()),
                                listOf(SyncState(SyncStateType.DELETE, uuid).toControl()),
                            ),
                        )
                    }
                }
            }

            // The new cookie also travels as a syncInfoValue, so a consumer that reads
            // intermediate messages but not response controls still advances.
            intermediate(message, SyncInfo.NewCookie(doneCookie))

            reply(
                message,
                LdapProtocolOp.SearchResultDone(LdapResult(ResultCode.SUCCESS)),
                controls =
                    listOf(
                        SyncDone(doneCookie, refreshDeletes = plan.deletedUuids.isNotEmpty()).toControl(),
                    ),
            )
        }

        /**
         * The content a synchronized search covers: `(matched, inScope)`, where `matched`
         * maps the identity of every entry passing base+scope+filter to the entry itself,
         * and `inScope` holds the identities inside base+scope that fail the filter.
         */
        private suspend fun collectSyncContent(
            op: LdapProtocolOp.SearchRequest,
        ): SyncContent {
            val matched = directory.search(
                requestContext(),
                op.baseDn,
                op.scope,
                op.filter,
                op.attributes,
                0,
            )
            if (matched.code != ResultCode.SUCCESS) {
                return SyncContent.failure(matched)
            }
            val byUuid = LinkedHashMap<LdapUuid, LdapEntry>()
            for (e in matched.entries) e.uuid?.let { byUuid[it] = e }

            val inScope = HashSet<LdapUuid>()
            if (!matchesEverything(op.filter)) {
                val wider = directory.search(
                    requestContext(),
                    op.baseDn,
                    op.scope,
                    LdapFilter.Present("objectClass"),
                    emptyList(),
                    0,
                )
                if (wider.code == ResultCode.SUCCESS) {
                    wider.entries.forEach { e -> e.uuid?.let { inScope += it } }
                }
            }
            return SyncContent(byUuid, inScope, null)
        }

        /** True when the filter admits every entry, so the "in scope" pass can be skipped. */
        private fun matchesEverything(
            filter: LdapFilter,
        ): Boolean = filter is LdapFilter.Present && filter.attribute == "objectClass"

        private suspend fun intermediate(message: LdapMessage, info: SyncInfo) {
            send(
                LdapMessage(
                    message.messageId,
                    LdapProtocolOp.IntermediateResponse(
                        responseName = SyncInfo.OID,
                        responseValue = info.encode(),
                    ),
                ),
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
            when (op.requestName) {
                ExtendedOperations.START_TLS_OID -> handleStartTls(message)
                ExtendedOperations.WHO_AM_I_OID -> whoAmI(message)
                ExtendedOperations.PASSWORD_MODIFY_OID -> passwordModify(message, op)
                else -> respond(message, ResultCode.OTHER, "unsupported extended request '${op.requestName}'")
            }
        }

        /** RFC 4532 — answer with the identity this connection is bound as. */
        private suspend fun whoAmI(message: LdapMessage) {
            reply(
                message,
                LdapProtocolOp.ExtendedResponse(
                    LdapResult(ResultCode.SUCCESS),
                    responseValue = ExtendedOperations.whoAmIValue(boundDn),
                ),
            )
        }

        /**
         * RFC 3062 — Password Modify. A client may name another entry only over TLS
         * (that is what makes it a password *reset* rather than a plain change); otherwise
         * the request applies to the identity it is bound as.
         */
        private suspend fun passwordModify(
            message: LdapMessage,
            op: LdapProtocolOp.ExtendedRequest,
        ) {
            val request = try {
                ExtendedOperations.parsePasswordModify(op.requestValue)
            } catch (t: Throwable) {
                respond(message, ResultCode.PROTOCOL_ERROR, "malformed passwdModifyExtendedRequest")
                return
            }
            val target = request.userIdentity?.let { ExtendedOperations.authzIdToDn(it) }
            val effective = when {
                target == null -> boundDn
                target == boundDn -> target
                !secured -> null // proxying a password change must not travel over plaintext
                else -> target
            }
            if (effective.isNullOrEmpty()) {
                respond(
                    message,
                    ResultCode.UNWILLING_TO_PERFORM,
                    "cannot change the password of an anonymous connection",
                )
                return
            }
            val outcome = try {
                directory.changePassword(requestContext(), effective, request.oldPassword, request.newPassword)
            } catch (t: Throwable) {
                operationsError("changePassword", t)
                PasswordChange(DirectoryResult.error(ResultCode.OPERATIONS_ERROR))
            }
            if (outcome.result.code != ResultCode.SUCCESS) {
                reply(message, LdapProtocolOp.ExtendedResponse(outcome.result.wire()))
                return
            }
            reply(
                message,
                LdapProtocolOp.ExtendedResponse(
                    LdapResult(ResultCode.SUCCESS),
                    responseValue = ExtendedOperations.passwordModifyResponseValue(outcome.generatedPassword),
                ),
            )
        }

        /**
         * RFC 2891 sort plan for this search: usable keys, or a rejection to answer with.
         * An unusable control that is *not* critical is ignored (RFC 4511 §4.1.11).
         */
        private fun resolveSort(message: LdapMessage): SortPlan {
            val control = message.controls.firstOrNull { it.type == ServerSideSort.OID }
                ?: return SortPlan(emptyList(), null)
            val keys = ExtendedOperations.sortKeys(control)
            val rejection = when {
                keys.isEmpty() ->
                    DirectoryResult.error(
                        ResultCode.UNWILLING_TO_PERFORM,
                        "unsupported server-side sort control value",
                    )
                keys.any { it.orderingRule != null } ->
                    DirectoryResult.error(ResultCode.UNWILLING_TO_PERFORM, "ordering rules are not supported")
                else -> null
            }
            return when {
                rejection == null -> SortPlan(keys, null)
                control.critical -> SortPlan(emptyList(), rejection)
                else -> SortPlan(emptyList(), null)
            }
        }

        /** Multi-key sort: least significant key first, so the stable `sortedBy` keeps it. */
        private fun sortEntries(
            entries: List<LdapEntry>,
            keys: List<ServerSideSort.Key>,
        ): List<LdapEntry> {
            if (keys.isEmpty()) return entries
            var sorted = entries
            for (key in keys.asReversed()) {
                val selector: (LdapEntry) -> String = { e -> sortKeyOf(e, key.attributeType) }
                sorted = if (key.reverse) sorted.sortedByDescending(selector) else sorted.sortedBy(selector)
            }
            return sorted
        }

        /** Comparison key for server-side sorting: first value of the attribute, lowercased. */
        private fun sortKeyOf(
            entry: LdapEntry,
            attribute: String,
        ): String =
            entry
                .values(attribute)
                .firstOrNull()
                ?.decodeToString()
                ?.lowercase()
                .orEmpty()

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

    /** RFC 2891 sort state for one search: keys to sort by, or a rejection to answer with. */
    private class SortPlan(
        val keys: List<ServerSideSort.Key>,
        val rejection: DirectoryResult?,
    )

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
    /**
     * Applies the client's attribute selection. Directories usually honor the request
     * list themselves; re-applying the shared [AttributeSelection] rule here keeps the
     * answer correct for directories that return everything.
     */
    private fun selectAttributes(
        entry: LdapEntry,
        requested: List<String>,
        typesOnly: Boolean,
    ): List<PartialAttribute> = AttributeSelection.select(withOperational(entry), requested, typesOnly)

    /** The entry's own attributes plus the operational ones RFC 4533/4512 define for it. */
    private fun withOperational(entry: LdapEntry): List<PartialAttribute> {
        val ids = entry.uuid ?: return entry.attributes
        val names = entry.attributes.map { it.type.lowercase() }
        val extra = mutableListOf<PartialAttribute>()
        if (!names.contains("entryuuid")) {
            extra += PartialAttribute(ENTRY_UUID_ATTRIBUTE, listOf(ids.toString().encodeToByteArray()))
        }
        if (!names.contains("entrydn")) {
            extra += PartialAttribute(ENTRY_DN_ATTRIBUTE, listOf(entry.dn.encodeToByteArray()))
        }
        return entry.attributes + extra
    }
}

internal const val ENTRY_UUID_ATTRIBUTE: String = "entryUUID"

internal const val ENTRY_DN_ATTRIBUTE: String = "entryDN"

/**
 * What a synchronized search found: matched entries by identity, the identities that are
 * in scope but filtered out, and - when the directory refused the search - the protocol
 * result to answer with instead of any sync payload.
 */
private class SyncContent(
    val entries: Map<LdapUuid, LdapEntry>,
    val inScope: Set<LdapUuid>,
    val failure: DirectoryResult?,
) {
    companion object {
        fun failure(result: DirectoryResult): SyncContent = SyncContent(emptyMap(), emptySet(), result)
    }
}
