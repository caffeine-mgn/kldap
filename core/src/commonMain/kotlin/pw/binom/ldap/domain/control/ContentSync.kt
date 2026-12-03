package pw.binom.ldap.domain.control

import pw.binom.ldap.asn1.BerReader
import pw.binom.ldap.asn1.BerTag
import pw.binom.ldap.asn1.BerWriter
import pw.binom.ldap.asn1.TagClass
import pw.binom.ldap.domain.LdapUuid
import pw.binom.ldap.protocol.Control

/**
 * Constants of RFC 4533 (LDAP Content Synchronization Operation).
 *
 * The entry identity on this protocol is the **syncUUID: an OCTET STRING holding
 * exactly 16 raw octets** (RFC 4533 §2.1.1) — never the 36-character dashed text.
 * Consumers key every sync decision on it: a new UUID for an unchanged entry
 * reads as "old entry deleted, new entry created".
 */
public object ContentSync {
    /** OID root of the content synchronization protocol (RFC 4533 §2.2). */
    public const val OID_PREFIX: String = "1.3.6.1.4.1.4203.1.9.1"

    /** RFC 4533 §2.2 — Sync Request Control, on a SearchRequest. */
    public const val SYNC_REQUEST_OID: String = "$OID_PREFIX.1"

    /** RFC 4533 §2.3 — Sync State Control, on every SearchResultEntry. */
    public const val SYNC_STATE_OID: String = "$OID_PREFIX.2"

    /** RFC 4533 §2.4 — Sync Done Control, on the SearchResultDone. */
    public const val SYNC_DONE_OID: String = "$OID_PREFIX.3"

    /** RFC 4533 §2.5 — Sync Info Message, the IntermediateResponse name. */
    public const val SYNC_INFO_OID: String = "$OID_PREFIX.4"

    /** RFC 4533 §2.2.1 — the `entryUUID` operational attribute type. */
    public const val ENTRY_UUID_OID: String = "$OID_PREFIX.2.1"

    /** The four sync controls, in protocol order; advertised in the Root DSE. */
    public val OIDS: List<String> = listOf(SYNC_REQUEST_OID, SYNC_STATE_OID, SYNC_DONE_OID, SYNC_INFO_OID)
}

/** RFC 4533 §2.2 — `mode` of the Sync Request Control. */
public enum class SyncRequestMode(
    public val code: Int,
) {
    /** Synchronize once: send the delta (or a full refresh) and finish. */
    REFRESH_ONLY(1),

    /** Refresh once, then keep the search open and stream subsequent changes. */
    REFRESH_AND_PERSIST(3),
    ;

    public companion object {
        public fun fromCode(
            code: Int,
        ): SyncRequestMode? = entries.firstOrNull { it.code == code }
    }
}

/** RFC 4533 §2.3 — `state` of the Sync State Control. */
public enum class SyncStateType(
    public val code: Int,
) {
    /** Entry exists and did not change; sent with no attributes. */
    PRESENT(0),

    /** Entry was created since the last synchronization. */
    ADD(1),

    /** Entry was modified since the last synchronization. */
    MODIFY(2),

    /** Entry no longer exists. */
    DELETE(3),
    ;

    public companion object {
        public fun fromCode(
            code: Int,
        ): SyncStateType? = entries.firstOrNull { it.code == code }
    }
}

/**
 * RFC 4533 §2.2:
 * ```
 * syncRequestValue ::= SEQUENCE {
 *     mode        ENUMERATED { refreshOnly (1), refreshAndPersist (3) },
 *     cookie      syncCookie OPTIONAL,
 *     reloadHint  BOOLEAN DEFAULT FALSE
 * }
 * ```
 *
 * Applies only to a SearchRequest. Send it **critical**: a server that cannot
 * honor it must then answer `unavailableCriticalExtension` instead of returning
 * an ordinary, unsynchronized search result the client would misread as truth.
 */
public class SyncRequest(
    public val mode: SyncRequestMode,
    /** State from the previous [SyncDone]; null requests a fresh synchronization. */
    public val cookie: ByteArray? = null,
    /** Hint that a full reload is acceptable to this client. */
    public val reloadHint: Boolean = false,
) {
    public fun toControl(
        critical: Boolean = true,
    ): Control = Control(OID, critical, encode())

    public fun encode(): ByteArray =
        BerWriter.encode {
            writeSequence {
                writeEnumerated(mode.code.toLong())
                if (cookie != null) writeOctetString(cookie)
                if (reloadHint) writeBoolean(true)
            }
        }

    override fun equals(other: Any?): Boolean =
        other is SyncRequest &&
            mode == other.mode &&
            (cookie?.contentEquals(other.cookie) ?: (other.cookie == null)) &&
            reloadHint == other.reloadHint

    override fun hashCode(): Int = mode.hashCode() * 31 + (cookie?.contentHashCode() ?: 0) + reloadHint.hashCode()

    override fun toString(): String = "SyncRequest($mode, cookie=${cookie?.size ?: 0}B, reloadHint=$reloadHint)"

    public companion object {
        public const val OID: String = ContentSync.SYNC_REQUEST_OID

        public fun parse(value: ByteArray): SyncRequest {
            require(value.isNotEmpty()) { "empty syncRequestValue" }
            return BerReader.of(value).seq {
                var mode: SyncRequestMode? = null
                var cookie: ByteArray? = null
                var reloadHint = false
                while (!exhausted()) {
                    when (val t = readTag()) {
                        BerTag.ENUMERATED, BerTag.INTEGER ->
                            mode = SyncRequestMode.fromCode(readIntContent())
                                ?: throw IllegalArgumentException("unknown sync mode")
                        BerTag.OCTET_STRING -> cookie = readRawValue()
                        BerTag.BOOLEAN -> reloadHint = readRawBoolean()
                        else -> throw IllegalArgumentException("unexpected element $t in syncRequestValue")
                    }
                }
                SyncRequest(requireNotNull(mode) { "syncRequestValue without mode" }, cookie, reloadHint)
            }
        }

        /** The sync request control of a search, or null when the search is not synchronized. */
        public fun fromControls(
            controls: List<Control>,
        ): SyncRequest? =
            controls.firstOrNull { it.type == OID }?.let { c ->
                if (c.value == null || c.value.isEmpty()) {
                    SyncRequest(SyncRequestMode.REFRESH_ONLY)
                } else {
                    parse(c.value)
                }
            }
    }
}

/**
 * RFC 4533 §2.3:
 * ```
 * syncStateValue ::= SEQUENCE {
 *     state      ENUMERATED { present (0), add (1), modify (2), delete (3) },
 *     entryUUID  syncUUID,          -- 16 raw octets
 *     cookie     syncCookie OPTIONAL
 * }
 * ```
 *
 * Criticality is FALSE. Required on every SearchResultEntry of a synchronized
 * search — without it a consumer cannot tell what the entry refers to.
 */
public class SyncState(
    public val state: SyncStateType,
    public val entryUuid: LdapUuid,
    public val cookie: ByteArray? = null,
) {
    public fun toControl(): Control = Control(OID, false, encode())

    public fun encode(): ByteArray =
        BerWriter.encode {
            writeSequence {
                writeEnumerated(state.code.toLong())
                writeOctetString(entryUuid.bytes)
                if (cookie != null) writeOctetString(cookie)
            }
        }

    override fun equals(other: Any?): Boolean =
        other is SyncState &&
            state == other.state &&
            entryUuid == other.entryUuid &&
            (cookie?.contentEquals(other.cookie) ?: (other.cookie == null))

    override fun hashCode(): Int = state.hashCode() * 31 + entryUuid.hashCode() + (cookie?.contentHashCode() ?: 0)

    override fun toString(): String = "SyncState($state, $entryUuid${if (cookie != null) ", cookie" else ""})"

    public companion object {
        public const val OID: String = ContentSync.SYNC_STATE_OID

        public fun parse(value: ByteArray): SyncState {
            require(value.isNotEmpty()) { "empty syncStateValue" }
            return BerReader.of(value).seq {
                var state: SyncStateType? = null
                var uuid: LdapUuid? = null
                var cookie: ByteArray? = null
                while (!exhausted()) {
                    when (val t = readTag()) {
                        BerTag.ENUMERATED, BerTag.INTEGER ->
                            state = SyncStateType.fromCode(readIntContent())
                                ?: throw IllegalArgumentException("unknown sync state")
                        BerTag.OCTET_STRING -> {
                            val bytes = readRawValue()
                            // Field order is state, entryUUID, cookie: the first
                            // OCTET STRING is the UUID, a later one the cookie.
                            if (uuid == null) uuid = LdapUuid.fromBytes(bytes) else cookie = bytes
                        }
                        else -> throw IllegalArgumentException("unexpected element $t in syncStateValue")
                    }
                }
                SyncState(
                    requireNotNull(state) { "syncStateValue without state" },
                    requireNotNull(uuid) { "syncStateValue without entryUUID" },
                    cookie,
                )
            }
        }

        public fun fromControls(
            controls: List<Control>,
        ): SyncState? = controls.firstOrNull { it.type == OID }?.value?.let { parse(it) }
    }
}

/**
 * RFC 4533 §2.4:
 * ```
 * syncDoneValue ::= SEQUENCE {
 *     cookie          syncCookie OPTIONAL,
 *     refreshDeletes  BOOLEAN DEFAULT FALSE
 * }
 * ```
 *
 * On the SearchResultDone of a synchronized search. [cookie] is the state the
 * consumer persists and replays in the next [SyncRequest]; `refreshDeletes`
 * says whether deleted entries were reported inside this result.
 */
public class SyncDone(
    public val cookie: ByteArray? = null,
    public val refreshDeletes: Boolean = false,
) {
    public fun toControl(): Control = Control(OID, false, encode())

    public fun encode(): ByteArray =
        BerWriter.encode {
            writeSequence {
                if (cookie != null) writeOctetString(cookie)
                if (refreshDeletes) writeBoolean(true)
            }
        }

    override fun equals(other: Any?): Boolean =
        other is SyncDone &&
            (cookie?.contentEquals(other.cookie) ?: (other.cookie == null)) &&
            refreshDeletes == other.refreshDeletes

    override fun hashCode(): Int = (cookie?.contentHashCode() ?: 0) * 31 + refreshDeletes.hashCode()

    override fun toString(): String = "SyncDone(cookie=${cookie?.size ?: 0}B, refreshDeletes=$refreshDeletes)"

    public companion object {
        public const val OID: String = ContentSync.SYNC_DONE_OID

        public fun parse(value: ByteArray): SyncDone {
            if (value.isEmpty()) return SyncDone()
            return BerReader.of(value).seq {
                var cookie: ByteArray? = null
                var refreshDeletes = false
                while (!exhausted()) {
                    when (val t = readTag()) {
                        BerTag.OCTET_STRING -> cookie = readRawValue()
                        BerTag.BOOLEAN -> refreshDeletes = readRawBoolean()
                        else -> throw IllegalArgumentException("unexpected element $t in syncDoneValue")
                    }
                }
                SyncDone(cookie, refreshDeletes)
            }
        }

        public fun fromControls(
            controls: List<Control>,
        ): SyncDone? {
            val control = controls.firstOrNull { it.type == OID } ?: return null
            val value = control.value ?: return SyncDone()
            return parse(value)
        }
    }
}

/**
 * RFC 4533 §2.5 — the Sync Info Message payload, carried by an
 * IntermediateResponse named `1.3.6.1.4.1.4203.1.9.1.4`:
 * ```
 * syncInfoValue ::= CHOICE {
 *     newcookie      [0] syncCookie,
 *     refreshDelete  [1] SEQUENCE { cookie OPTIONAL, refreshDone BOOLEAN DEFAULT TRUE },
 *     refreshPresent [2] SEQUENCE { cookie OPTIONAL, refreshDone BOOLEAN DEFAULT TRUE },
 *     syncIdSet      [3] SEQUENCE { cookie OPTIONAL, refreshDeletes BOOLEAN DEFAULT FALSE,
 *                                   syncUUIDs SET OF syncUUID }
 * }
 * ```
 *
 * `refreshPresent` with `refreshDone = false` delimits a present phase that a
 * delete phase follows (§3.5). A syncIdSet with `refreshDeletes = true` lists
 * deleted entries; with false — unchanged present ones.
 */
public sealed class SyncInfo {
    internal abstract val choiceTag: Int

    /** Writes this alternative's CONTENT (tag and, for [constructed] ones, length are handled by [encode]). */
    internal abstract fun BerWriter.writeBody()

    /** `newcookie [0]` is a bare OCTET STRING, so its context tag is primitive. */
    protected open val constructed: Boolean get() = true

    /** The cookie this alternative reports, when it has one. Used by toString only. */
    protected open val reportedCookie: ByteArray? get() = null

    /** `, cookie=<n>B` when present — kept out of the toString literals for line length. */
    protected val cookieSuffix: String
        get() {
            val bytes = reportedCookie ?: return ""
            return ", cookie=" + bytes.size + "B"
        }

    public fun encode(): ByteArray =
        BerWriter.encode {
            val tag = BerTag(TagClass.ContextSpecific, constructed, choiceTag)
            if (constructed) {
                writeTagged(tag) { writeBody() }
            } else {
                writeTag(tag)
                writeBody()
            }
        }

    /** RFC 4533 §2.5 — `newcookie [0]`: an updated cookie and nothing else. */
    public class NewCookie(
        public val cookie: ByteArray,
    ) : SyncInfo() {
        override val constructed: Boolean get() = false

        internal override val choiceTag: Int get() = 0

        internal override fun BerWriter.writeBody() {
            writeLength(cookie.size)
            writeRawBytes(cookie)
        }

        override fun toString(): String = "SyncInfo.NewCookie(${cookie.size}B)"
    }

    /** RFC 4533 §2.5 — `refreshDelete [1]`: the delete phase begins/ends here. */
    public class RefreshDelete(
        public val cookie: ByteArray? = null,
        public val refreshDone: Boolean = true,
    ) : SyncInfo() {
        override val reportedCookie: ByteArray? get() = cookie

        internal override val choiceTag: Int get() = 1

        internal override fun BerWriter.writeBody() {
            if (cookie != null) writeOctetString(cookie)
            if (!refreshDone) writeBoolean(false)
        }

        override fun toString(): String = "SyncInfo.RefreshDelete(done=$refreshDone$cookieSuffix)"
    }

    /** RFC 4533 §2.5 — `refreshPresent [2]`: the present phase marker. */
    public class RefreshPresent(
        public val cookie: ByteArray? = null,
        public val refreshDone: Boolean = true,
    ) : SyncInfo() {
        override val reportedCookie: ByteArray? get() = cookie

        internal override val choiceTag: Int get() = 2

        internal override fun BerWriter.writeBody() {
            if (cookie != null) writeOctetString(cookie)
            if (!refreshDone) writeBoolean(false)
        }

        override fun toString(): String = "SyncInfo.RefreshPresent(done=$refreshDone$cookieSuffix)"
    }

    /**
     * RFC 4533 §2.5 — `syncIdSet [3]`: a bulk set of unchanged or deleted UUIDs,
     * coalescing many state-present/state-delete entries into one message.
     */
    public class SyncIdSet(
        public val cookie: ByteArray? = null,
        public val refreshDeletes: Boolean = false,
        public val uuids: List<LdapUuid>,
    ) : SyncInfo() {
        override val reportedCookie: ByteArray? get() = cookie

        internal override val choiceTag: Int get() = 3

        internal override fun BerWriter.writeBody() {
            if (cookie != null) writeOctetString(cookie)
            if (refreshDeletes) writeBoolean(true)
            writeSequence(BerTag.SET) {
                for (u in uuids) writeOctetString(u.bytes)
            }
        }

        override fun toString(): String = "SyncIdSet(deletes=$refreshDeletes, ${uuids.size} uuids)"
    }

    public companion object {
        public const val OID: String = ContentSync.SYNC_INFO_OID

        public fun parse(value: ByteArray): SyncInfo {
            require(value.isNotEmpty()) { "empty syncInfoValue" }
            val reader = BerReader.of(value)
            val tag = reader.readTag()
            require(tag.clazz == TagClass.ContextSpecific) { "syncInfoValue must be context-tagged, got $tag" }
            return when (tag.number) {
                0 -> {
                    val body = reader.readRawValue()
                    // RFC 4533 IMPLICIT tagging makes newcookie a PRIMITIVE [0] holding the
                    // cookie octets. Some stacks emit it CONSTRUCTED wrapping an OCTET STRING
                    // (an EXPLICIT-ish reading of the same choice); accept both, emit the
                    // RFC form.
                    if (tag.constructed) {
                        val inner = BerReader.of(body)
                        val it2 = inner.readTag()
                        require(it2 == BerTag.OCTET_STRING) { "newcookie wrapper must hold an OCTET STRING, got $it2" }
                        NewCookie(inner.readRawValue())
                    } else {
                        NewCookie(body)
                    }
                }
                1 -> parsePhase(reader.readRawValue()) { c, d -> RefreshDelete(c, d) }
                2 -> parsePhase(reader.readRawValue()) { c, d -> RefreshPresent(c, d) }
                3 -> parseIdSet(reader.readRawValue())
                else -> throw IllegalArgumentException("unknown syncInfoValue choice ${tag.number}")
            }
        }

        private fun parsePhase(
            body: ByteArray,
            build: (ByteArray?, Boolean) -> SyncInfo,
        ): SyncInfo {
            val r = BerReader.of(body)
            var cookie: ByteArray? = null
            var refreshDone = true // DEFAULT TRUE
            while (!r.exhausted()) {
                when (val t = r.readTag()) {
                    BerTag.OCTET_STRING -> cookie = r.readRawValue()
                    BerTag.BOOLEAN -> refreshDone = r.readRawBoolean()
                    else -> throw IllegalArgumentException("unexpected element $t in syncInfoValue phase")
                }
            }
            return build(cookie, refreshDone)
        }

        private fun parseIdSet(body: ByteArray): SyncIdSet {
            val r = BerReader.of(body)
            var cookie: ByteArray? = null
            var refreshDeletes = false // DEFAULT FALSE
            val uuids = mutableListOf<LdapUuid>()
            while (!r.exhausted()) {
                when (val t = r.readTag()) {
                    BerTag.OCTET_STRING -> {
                        val bytes = r.readRawValue()
                        // cookie precedes the SET OF syncUUIDs in field order.
                        if (cookie == null) cookie = bytes else uuids += LdapUuid.fromBytes(bytes)
                    }
                    BerTag.BOOLEAN -> refreshDeletes = r.readRawBoolean()
                    else -> {
                        val isSet = t.clazz == TagClass.Universal && t.number == 0x11 && t.constructed
                        require(isSet) { "unexpected element $t in syncIdSet" }
                        val setBody = r.readRawValue()
                        val s = BerReader.of(setBody)
                        while (!s.exhausted()) {
                            val et = s.readTag()
                            require(et == BerTag.OCTET_STRING) { "syncUUID must be OCTET STRING, got $et" }
                            uuids += LdapUuid.fromBytes(s.readRawValue())
                        }
                    }
                }
            }
            return SyncIdSet(cookie, refreshDeletes, uuids)
        }

        public fun fromIntermediate(
            responseName: String?,
            responseValue: ByteArray?,
        ): SyncInfo? = if (responseName == OID && responseValue != null) parse(responseValue) else null
    }
}

private fun BerReader.readIntContent(): Int = readIntegerContent().toInt()

private fun BerReader.readRawBoolean(): Boolean {
    val bytes = readRawValue()
    require(bytes.size == 1) { "BOOLEAN must be 1 byte, got ${bytes.size}" }
    return bytes[0].toInt() != 0
}
