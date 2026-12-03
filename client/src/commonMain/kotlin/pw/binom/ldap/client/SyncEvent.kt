package pw.binom.ldap.client

import pw.binom.ldap.domain.LdapUuid
import pw.binom.ldap.domain.control.SyncDone
import pw.binom.ldap.domain.control.SyncInfo
import pw.binom.ldap.domain.control.SyncState
import pw.binom.ldap.domain.control.SyncStateType
import pw.binom.ldap.protocol.LdapMessage
import pw.binom.ldap.protocol.LdapProtocolOp
import pw.binom.ldap.protocol.PartialAttribute
import pw.binom.ldap.protocol.ResultCode

/**
 * One step of an RFC 4533 content synchronization, decoded from the wire.
 *
 * The server expresses a synchronization as an ordinary search whose entries carry the
 * Sync State Control, interleaved with `syncInfoValue` intermediates and closed by a
 * SearchResultDone carrying the Sync Done Control. Every such message maps onto exactly
 * one [SyncEvent], so a consumer never has to parse controls itself.
 *
 * [cookie] is the synchronization state the server reported with this event, if any;
 * the value to persist for the next round is the one on [End], falling back to the most
 * recent non-null cookie seen (RFC 4533 §2.2.3/§2.3).
 */
public sealed class SyncEvent {
    /**
     * An entry the server announced with a Sync State Control. [state] tells what
     * happened to it; [entryUuid] is the identity to key local storage by, since DNs
     * travel and get renamed. A `delete` state arrives as [Deleted], not as this event.
     */
    public class Changed(
        public val objectName: String,
        public val entryUuid: LdapUuid,
        public val state: SyncStateType,
        public val attributes: List<PartialAttribute>,
        public val cookie: ByteArray?,
    ) : SyncEvent() {
        override fun toString(): String = "SyncEvent.Changed($objectName,$entryUuid,$state)"
    }

    /**
     * An entry that no longer exists. A single deletion travels as a nameless entry
     * whose only payload is the Sync State Control (RFC 4533 §2.3).
     */
    public class Deleted(
        public val entryUuid: LdapUuid,
        public val cookie: ByteArray?,
    ) : SyncEvent() {
        override fun toString(): String = "SyncEvent.Deleted($entryUuid)"
    }

    /**
     * A bulk set of identities (RFC 4533 §2.4). With [refreshDeletes] true the set is
     * exhaustive: everything the consumer holds that is not listed must be dropped.
     */
    public class IdSet(
        public val entryUuids: List<LdapUuid>,
        public val refreshDeletes: Boolean,
        public val cookie: ByteArray?,
    ) : SyncEvent() {
        override fun toString(): String = "SyncEvent.IdSet(${entryUuids.size},refreshDeletes=$refreshDeletes)"
    }

    /** A newer synchronization state, offered mid-stream so it is not lost if the stream breaks. */
    public class NewCookie(
        override val cookie: ByteArray,
    ) : SyncEvent(),
        WithCookie {
        override fun toString(): String = "SyncEvent.NewCookie(${cookie.size} bytes)"
    }

    /**
     * The refresh phase marker (RFC 4533 §2.5): what follows is the `present` phase
     * ([phase] = [SyncInfo.RefreshPresent]) or the `delete` phase. Not a content change.
     */
    public class RefreshPhase(
        public val phase: SyncInfo,
        override val cookie: ByteArray?,
        public val refreshDone: Boolean,
    ) : SyncEvent(),
        WithCookie {
        override fun toString(): String = "SyncEvent.RefreshPhase(${phase::class.simpleName},done=$refreshDone)"
    }

    /**
     * Terminal: the search is over. [code] is `success` for a normal end;
     * [ResultCode.ESYNC_REFRESH_REQUIRED] means the server could not honor the request's
     * cookie and the consumer must resynchronize from scratch.
     */
    public class End(
        public val code: ResultCode,
        public val diagnostic: String,
        override val cookie: ByteArray?,
        public val refreshDeletes: Boolean,
    ) : SyncEvent(),
        WithCookie {
        override fun toString(): String = "SyncEvent.End($code,cookie=${cookie?.let { "${it.size} bytes" }})"
    }
}

/** An event that may carry a synchronization cookie. */
public interface WithCookie {
    public val cookie: ByteArray?
}

/**
 * Decodes one response message of a synchronized search into a [SyncEvent].
 *
 * Returns null for messages that carry no synchronization meaning (an unsolicited
 * notification, a search reference), so a consumer can map a whole stream with
 * `mapNotNull { SyncEvents.decode(it) }`.
 */
public object SyncEvents {
    public fun decode(
        message: LdapMessage,
    ): SyncEvent? =
        when (val op = message.op) {
            is LdapProtocolOp.SearchResultEntry -> entry(op, message)
            is LdapProtocolOp.IntermediateResponse -> intermediate(op)
            is LdapProtocolOp.SearchResultDone -> done(op, message)
            else -> null
        }

    private fun entry(
        op: LdapProtocolOp.SearchResultEntry,
        message: LdapMessage,
    ): SyncEvent? {
        val state = SyncState.fromControls(message.controls) ?: return null
        return if (state.state == SyncStateType.DELETE) {
            SyncEvent.Deleted(state.entryUuid, state.cookie)
        } else {
            SyncEvent.Changed(op.objectName, state.entryUuid, state.state, op.attributes, state.cookie)
        }
    }

    private fun intermediate(
        op: LdapProtocolOp.IntermediateResponse,
    ): SyncEvent? {
        if (op.responseName != null && op.responseName != SyncInfo.OID) return null
        val value = op.responseValue ?: return null
        return when (val info = SyncInfo.parse(value)) {
            is SyncInfo.SyncIdSet -> SyncEvent.IdSet(info.uuids, info.refreshDeletes, info.cookie)
            is SyncInfo.NewCookie -> SyncEvent.NewCookie(info.cookie)
            is SyncInfo.RefreshDelete -> SyncEvent.RefreshPhase(info, info.cookie, info.refreshDone)
            is SyncInfo.RefreshPresent -> SyncEvent.RefreshPhase(info, info.cookie, info.refreshDone)
        }
    }

    private fun done(
        op: LdapProtocolOp.SearchResultDone,
        message: LdapMessage,
    ): SyncEvent {
        val syncDone: SyncDone? = SyncDone.fromControls(message.controls)
        return SyncEvent.End(
            code = op.result.resultCode,
            diagnostic = op.result.diagnosticMessage,
            cookie = syncDone?.cookie,
            refreshDeletes = syncDone?.refreshDeletes ?: false,
        )
    }
}
