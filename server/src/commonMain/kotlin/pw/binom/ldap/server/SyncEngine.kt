package pw.binom.ldap.server

import kotlinx.atomicfu.locks.SynchronizedObject
import kotlinx.atomicfu.locks.synchronized
import pw.binom.ldap.domain.LdapUuid
import pw.binom.ldap.domain.control.SyncRequest
import pw.binom.ldap.domain.control.SyncStateType

/**
 * How the server phrases an RFC 4533 answer.
 *
 * The wire format is identical in both dialects; what differs is which `state` values
 * appear and how removals travel — and consumers are not unanimous about reading the
 * strict form:
 *
 * - [STRICT] — RFC 4533 §3.4/§3.5 as written: created entries carry `add`, changed ones
 *   `modify`, and removals are empty entries with state `delete` (or a coalesced
 *   `syncIdSet` when there are many).
 * - [MODIFICATIONS_AS_ADD] — every surviving entry is announced as `add`, and removals
 *   travel **only** as `syncIdSet` with `refreshDeletes = true` (RFC 4533 §3.5 expressly
 *   permits coalescing them). This is the shape the Rust `ldap3` stack — and therefore
 *   `kanidm-ldap-sync` — reads: it `unimplemented!()`-panics on any entry whose state is
 *   not `add`, and it refuses a response that carries both a present set and a delete set.
 */
public enum class SyncPhrasing {
    STRICT,
    MODIFICATIONS_AS_ADD,
}

/**
 * What one mutation did to an entry, as recorded in the [SyncEngine] change window.
 *
 * A directory implementing [LdapDirectory.syncEngine] reports these; the engine folds
 * them into what a consumer must apply.
 */
public enum class ChangeKind {
    ADD,
    MODIFY,
    DELETE,

    /** Created and removed inside the same window: invisible to the consumer. */
    DROP,
    ;

    /**
     * Folds a later [other] observation into this one, keeping the net effect a client
     * that last saw the entry *before* the window must apply.
     *
     * The order matters: an entry created and then modified inside the window is still
     * brand new to the client (`ADD`), and one created and then removed inside it never
     * existed for the client at all ([DROP]).
     */
    fun fold(
        other: ChangeKind,
    ): ChangeKind =
        when (this) {
            ADD ->
                when (other) {
                    ADD, MODIFY -> ADD
                    DELETE -> DROP
                    DROP -> DROP
                }
            MODIFY ->
                when (other) {
                    // uuid reappeared after a delete: to the client it is new again
                    ADD, MODIFY -> other
                    DELETE -> DELETE
                    DROP -> DELETE
                }
            DELETE ->
                when (other) {
                    ADD, MODIFY -> ADD
                    DELETE, DROP -> DELETE
                }
            DROP ->
                when (other) {
                    ADD, MODIFY -> ADD
                    DELETE, DROP -> DROP
                }
        }
}

/**
 * What a consumer asked for and what the engine decided to answer.
 *
 * @property entries entries to send, each with the state to attach.
 * @property deletedUuids identities to report as removed.
 * @property presentUuids unchanged entries of a present phase. This engine never
 *   populates it: it answers either with a delta or with the whole content as `add`,
 *   and a present set invites the consumer to discard everything absent from it
 *   (RFC 4533 §3.5) — a conclusion this engine has not earned.
 * @property cookie the state to hand back for the next round, or null when there is
 *   nothing to report.
 * @property refreshRequired `e-syncRefreshRequired`: the client's cookie cannot be
 *   honored, so a full refresh is the only honest answer.
 * @property coalesceDeletions whether [deletedUuids] should go out as a `syncIdSet`
 *   rather than as individual state-delete entries.
 */
public class SyncPlan(
    public val entries: List<SyncPlannedEntry> = emptyList(),
    public val deletedUuids: List<LdapUuid> = emptyList(),
    public val presentUuids: List<LdapUuid> = emptyList(),
    public val cookie: ByteArray? = null,
    public val refreshRequired: Boolean = false,
    public val coalesceDeletions: Boolean = false,
)

/** One entry of a [SyncPlan] with the RFC 4533 state to attach to it. */
public class SyncPlannedEntry(
    public val dn: String,
    public val uuid: LdapUuid,
    public val state: SyncStateType,
)

/**
 * Synchronization state for a [LdapDirectory]: a bounded window of mutations plus the
 * cookies issued from it.
 *
 * ## Model
 *
 * Each mutation of a synchronized entry appends `csn, uuid, kind` to an in-memory
 * window. A cookie names the sequence number a consumer was brought up to; a delta is
 * "everything after that number, folded per entry". Once the window no longer reaches a
 * consumer's cookie — because it was trimmed — the engine says so with
 * [SyncPlan.refreshRequired] (`e-syncRefreshRequired`, RFC 4533 §2.6), which is one of
 * the two answers §3.1 allows for a cookie the server does not honor.
 *
 * ## Why in memory and not in the database
 *
 * This is a synchronization hint, not a replication journal: it is bounded and lossy by
 * design, and a directory that must survive restarts can persist its own log and supply
 * it through [SyncEngine.record]. The protocol layer does not care where the window
 * comes from.
 *
 * Every field sits behind one mutex, so any number of connections may synchronize
 * against the same engine concurrently.
 */
public class SyncEngine(
    private val config: SyncEngineConfig = SyncEngineConfig(),
) {
    private companion object {
        const val COOKIE_PREFIX = "kldap1:"
    }

    private val lock = SynchronizedObject()
    private val log: ArrayDeque<Change> = ArrayDeque()

    /** csn of the oldest record in [log]. */
    private var firstCsn: Long = 1

    /** csn the next record will take. */
    private var nextCsn: Long = 1

    /** Bumped on [reset] so every outstanding cookie becomes unknown. */
    private var generation: Long = 1

    private class Change(
        val csn: Long,
        val uuid: LdapUuid,
        val kind: ChangeKind,
    )

    /** The cookie a client must replay to receive only changes made from now on. */
    public fun currentCookie(): ByteArray = synchronized(lock) { encodeCookie(nextCsn - 1) }

    /** Mutations inside the window (diagnostics and tests). */
    public fun logSize(): Int = synchronized(lock) { log.size }

    /** The sequence number a cookie names, or null when the engine does not know it. */
    public fun csnOf(cookie: ByteArray?): Long? {
        if (cookie == null) return null
        return synchronized(lock) { decodeCookie(cookie) }
    }

    /** Records one mutation of [uuid]; [kind] is what the operation did. */
    public fun record(
        uuid: LdapUuid,
        kind: ChangeKind,
    ) {
        synchronized(lock) {
            log.addLast(Change(nextCsn++, uuid, kind))
            while (log.size > config.maxChanges) {
                log.removeFirst()
                firstCsn++
            }
        }
    }

    /** Convenience overload taking the protocol state. */
    public fun record(
        uuid: LdapUuid,
        state: SyncStateType,
    ) {
        val kind =
            when (state) {
                SyncStateType.ADD -> ChangeKind.ADD
                SyncStateType.DELETE -> ChangeKind.DELETE
                else -> ChangeKind.MODIFY
            }
        record(uuid, kind)
    }

    /**
     * The answer to a synchronization request.
     *
     * @param request the parsed `syncRequestValue` (absent cookie = full refresh).
     * @param live the entries this request actually sees — base, scope and filter
     *   applied. This IS the synchronized content in RFC 4533 terms (\u00a73.2).
     * @param inScope uuids inside base+scope that fail the filter. An entry leaving the
     *   *filter* was never part of this content, so its disappearance is not a deletion
     *   the consumer must apply. Pass null only when the caller cannot tell, and the
     *   engine then treats every absence as a deletion.
     */
    public fun plan(
        request: SyncRequest,
        live: List<Pair<LdapUuid, String>>,
        inScope: Set<LdapUuid>? = null,
    ): SyncPlan {
        val cookie = request.cookie?.takeIf { it.isNotEmpty() }
        val liveByUuid = LinkedHashMap<LdapUuid, String>()
        for ((uuid, dn) in live) liveByUuid[uuid] = dn

        return synchronized(lock) {
            val honored = cookie?.let { decodeCookie(it) }

            // A cookie we cannot place: RFC 4533 §3.1 allows either the initial content
            // or an empty e-syncRefreshRequired, the choice "MAY be based on reloadHint".
            if (cookie != null && honored == null) {
                return@synchronized if (request.reloadHint) {
                    fullRefresh(liveByUuid)
                } else {
                    SyncPlan(refreshRequired = true)
                }
            }

            val since = honored
            if (since == null) return@synchronized fullRefresh(liveByUuid)

            // Outside the window (trimmed) or from the future (bogus/recycled cookie).
            if (since < firstCsn - 1 || since >= nextCsn) {
                return@synchronized if (request.reloadHint) {
                    fullRefresh(liveByUuid)
                } else {
                    SyncPlan(refreshRequired = true)
                }
            }

            // --- delta: fold every record after `since`, keeping the net effect ------
            val folded = LinkedHashMap<LdapUuid, ChangeKind>()
            for (c in log) {
                if (c.csn <= since) continue
                val previous = folded[c.uuid]
                folded[c.uuid] = if (previous == null) c.kind else previous.fold(c.kind)
            }

            val entries = ArrayList<SyncPlannedEntry>()
            val deleted = ArrayList<LdapUuid>()
            for ((uuid, net) in folded) {
                if (net == ChangeKind.DROP) continue // never existed for this client
                val dn = liveByUuid[uuid]
                if (net == ChangeKind.DELETE) {
                    if (dn != null) continue // resurrected after the delete: send it below
                    if (inScope != null && uuid in inScope) continue // filter-only change
                    deleted += uuid
                    continue
                }
                if (dn == null) {
                    // Changed but no longer visible. If it is still inside base+scope, only
                    // the filter changed — the consumer keeps its copy. Otherwise it left
                    // the content and must be dropped.
                    if (inScope == null || uuid !in inScope) deleted += uuid
                    continue
                }
                val state =
                    if (config.phrasing == SyncPhrasing.MODIFICATIONS_AS_ADD || net == ChangeKind.ADD) {
                        SyncStateType.ADD
                    } else {
                        SyncStateType.MODIFY
                    }
                entries += SyncPlannedEntry(dn, uuid, state)
            }

            SyncPlan(
                entries = entries,
                deletedUuids = deleted,
                presentUuids = emptyList(),
                cookie = encodeCookie(nextCsn - 1),
                coalesceDeletions = config.phrasing == SyncPhrasing.MODIFICATIONS_AS_ADD,
            )
        }
    }

    /** Initial content, sent when the client has no (valid) cookie. */
    private fun fullRefresh(
        liveByUuid: Map<LdapUuid, String>,
    ): SyncPlan {
        // The window restarts here: everything a client learns next is relative to this
        // moment, and older records would describe entries it has never seen.
        firstCsn = nextCsn
        return SyncPlan(
            entries = liveByUuid.map { (uuid, dn) -> SyncPlannedEntry(dn, uuid, SyncStateType.ADD) },
            cookie = encodeCookie(nextCsn - 1),
            coalesceDeletions = config.phrasing == SyncPhrasing.MODIFICATIONS_AS_ADD,
        )
    }

    /** Drops the window and invalidates every outstanding cookie. */
    public fun reset() {
        synchronized(lock) {
            generation++
            log.clear()
            firstCsn = nextCsn
        }
    }

    // ---- cookie codec ---------------------------------------------------------

    /**
     * `kldap1:<generation>:<csn>`. Printable on purpose: third-party sync tools log their
     * cookies, and an operator reading `kldap1:3:19` can tell what the server meant.
     * Opaque to clients, which only replay it.
     */
    private fun encodeCookie(
        csn: Long,
    ): ByteArray = "$COOKIE_PREFIX$generation:$csn".encodeToByteArray()

    private fun decodeCookie(
        bytes: ByteArray,
    ): Long? {
        val text = bytes.decodeToString()
        if (!text.startsWith(COOKIE_PREFIX)) return null
        val parts = text.substring(COOKIE_PREFIX.length).split(':')
        if (parts.size != 2) return null
        if (parts[0].toLongOrNull() != generation) return null
        return parts[1].toLongOrNull()
    }
}

/** Knobs of a [SyncEngine]. */
public class SyncEngineConfig(
    /**
     * How many mutations to remember. A cookie older than the window forces a full
     * refresh, so a larger window lets clients stay away longer; a record is a UUID plus
     * a byte, so 100 000 of them cost about 2 MB.
     */
    public val maxChanges: Int = 100_000,
    /** Which consumer dialect to speak; see [SyncPhrasing]. */
    public val phrasing: SyncPhrasing = SyncPhrasing.STRICT,
)
