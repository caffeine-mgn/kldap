package pw.binom.ldap.service

import pw.binom.ldap.domain.LdapUuid
import pw.binom.ldap.protocol.AttributeSelection
import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.Modification
import pw.binom.ldap.protocol.PartialAttribute
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope
import pw.binom.ldap.server.ChangeKind
import pw.binom.ldap.server.DirectoryResult
import pw.binom.ldap.server.FilterMatcher
import pw.binom.ldap.server.LdapDirectory
import pw.binom.ldap.server.LdapEntry
import pw.binom.ldap.server.PasswordChange
import pw.binom.ldap.server.RequestContext
import pw.binom.ldap.server.SyncEngine
import pw.binom.ldap.server.SyncEngineConfig
import pw.binom.ldap.server.SyncPhrasing

/**
 * The service's directory: the store's flat rows, read as a tree and gated by a policy.
 *
 * Nothing is stored here. That split is the point: [DirectoryStore] knows only about rows,
 * so "who may see this" and "is this a leaf" exist in exactly one place. A policy repeated
 * in SQL is a policy that gets forgotten in whichever copy nobody reads, and this file is
 * the copy that has to be right — it is the only thing between an LDAP socket and every
 * password in the database.
 *
 * Each operation therefore comes in two versions. The one taking a [RequestContext] is the
 * policy and is what the server calls; the plain one is the mechanism, and is deliberately
 * reachable on its own so [bootstrap] and the tests can drive it without inventing an
 * identity to satisfy.
 */
internal class Directory(
    private val store: DirectoryStore,
    private val config: ServiceConfig,
) : LdapDirectory {
    private val passwords = Passwords()

    /**
     * One journal for the life of the process, and for the process only: it records what
     * changed since the last thing a consumer was told, and after a restart nothing has
     * "just changed" — the entries are all still there, and re-announcing them as a delta
     * would be a lie a synchronizer has no way to check.
     */
    private val sync = SyncEngine(SyncEngineConfig(phrasing = SyncPhrasing.MODIFICATIONS_AS_ADD))

    /** Attribute types nobody is ever handed, normalized once so every path agrees. */
    private val hidden: Set<String> =
        (listOf(USER_PASSWORD) + config.access.hiddenAttributes)
            .map { it.substringBefore(';').lowercase() }
            .toSet()

    /**
     * Creates the naming context and every configured administrator, and returns the DNs
     * actually created this time.
     *
     * It runs on every start, so it must never overwrite: a rotated admin password would be
     * silently put back to the one in the config file by the next restart, and the config
     * file is normally readable by more people than the database is.
     *
     * One transaction, because the admin accounts sit beneath the naming context: creating
     * the root and failing at an account would leave a directory that refuses to finish
     * bootstrapping on the next start, since the rows it wants to add now have a parent.
     */
    fun bootstrap(): List<String> {
        val created = ArrayList<String>()
        val minted = ArrayList<LdapUuid>()
        val suffix = Dns.normalize(config.directory.suffix)
        store.transaction {
            if (find(Dns.key(suffix)) == null) {
                val identity = LdapUuid.random()
                insert(StoredEntry.of(suffix, identity.toString(), namingContextAttributes(suffix)))
                created += suffix
                minted += identity
            }
            for (admin in config.directory.admins) {
                val dn = Dns.normalize(admin.dn)
                if (find(Dns.key(dn)) != null) continue
                val identity = LdapUuid.random()
                insert(StoredEntry.of(dn, identity.toString(), adminAttributes(dn, admin.password)))
                created += dn
                minted += identity
            }
        }
        // Recorded after the commit, not inside it: the journal lives here rather than in a
        // table precisely so there is one truth, and a rolled-back bootstrap must not leave
        // a consumer told to expect entries that were never written.
        minted.forEach { sync.record(it, ChangeKind.ADD) }
        return created
    }

    /** The one naming context this service answers for, in the spelling clients are given. */
    override fun namingContexts(): List<String> = listOf(Dns.normalize(config.directory.suffix))

    /**
     * Modifications travel as `add` for entries that still exist, with removals coalesced
     * into a `syncIdSet`. That is the dialect the only consumer this service is written for
     * — Kanidm's `ldap-sync`, on the Rust `ldap3` stack — actually reads; RFC 4533 §3.5
     * allows it, and the strict phrasing makes that client fail instead of syncing.
     */
    override fun syncEngine(): SyncEngine = sync

    /**
     * Verifies a simple bind against the stored hash.
     *
     * A missing identity and a wrong password get the same code and the same wording: the
     * difference is a free list of who has an account, handed out to anyone with a socket.
     * An anonymous bind is accepted only when the operator asked for a publicly readable
     * directory — one that accepts them by default is how a directory dump ends up on the
     * internet.
     */
    override suspend fun bind(dn: String, password: String): DirectoryResult {
        if (dn.isEmpty()) {
            return if (config.access.allowAnonymousRead) DirectoryResult.ok() else invalidCredentials()
        }
        val stored = store.byKey(Dns.key(dn))?.first(USER_PASSWORD) ?: return invalidCredentials()
        return if (passwords.verify(password, stored)) DirectoryResult.ok() else invalidCredentials()
    }

    /**
     * The gate in front of [search].
     *
     * Reading somebody else's account is an administrative act: the entries in this
     * directory are people's identities, and the reason a help desk cannot look them up is
     * the reason a stranger on the network should not either. An anonymous connection reads
     * only when [AccessConfig.allowAnonymousRead] says so, and even then what it gets is
     * what [readable] permits — being allowed to search has never meant being allowed to see
     * `userPassword`.
     */
    override suspend fun search(
        request: RequestContext,
        baseDn: String,
        scope: SearchScope,
        filter: LdapFilter,
        attributes: List<String>,
        sizeLimit: Int,
    ): DirectoryResult {
        if (!canRead(request, baseDn, scope)) {
            return DirectoryResult.error(
                ResultCode.INSUFFICIENT_ACCESS_RIGHTS,
                "a search of '$baseDn' requires an administrator",
            )
        }
        return search(baseDn, scope, filter, attributes, sizeLimit)
    }

    /**
     * Base, scope, filter, then projection — in that order, so `sizeLimit` counts entries
     * the client is actually told about rather than entries that matched and were hidden.
     *
     * Matching happens on [readable]'s output, which means a filter cannot test a hidden
     * attribute either: `(userPassword=...)` simply never matches, instead of answering
     * one guess per search the way [compare] would have to.
     */
    override suspend fun search(
        baseDn: String,
        scope: SearchScope,
        filter: LdapFilter,
        attributes: List<String>,
        sizeLimit: Int,
    ): DirectoryResult {
        val base = store.byKey(Dns.key(baseDn))
            ?: return DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, "no such entry: ${Dns.normalize(baseDn)}")
        val matched = candidatesOf(base, scope)
            .map { readable(it) }
            .filter { FilterMatcher.matches(it, filter) }
            .map { it.copy(attributes = AttributeSelection.select(it.attributes, attributes)) }
        return DirectoryResult.ok(if (sizeLimit > 0) matched.take(sizeLimit) else matched)
    }

    /** The rows one scope covers, as [StoredEntry] so [readable] is the only conversion. */
    private fun candidatesOf(base: StoredEntry, scope: SearchScope): List<StoredEntry> =
        when (scope) {
            SearchScope.BASE_OBJECT -> listOf(base)
            SearchScope.SINGLE_LEVEL -> store.childrenOf(base.dn)
            SearchScope.WHOLE_SUBTREE -> listOf(base) + descendantsOf(base.dn)
        }

    /**
     * Children, then their children. Walking by [DirectoryStore.childrenOf] rather than
     * testing every row against a DN suffix keeps a subtree search proportional to what it
     * returns, and is the same parent comparison the store already uses — two ways of
     * deciding who is whose child is how an entry ends up visible at one depth and missing
     * at another.
     */
    private fun descendantsOf(dn: String): List<StoredEntry> {
        val out = ArrayList<StoredEntry>()
        for (child in store.childrenOf(dn)) {
            out += child
            out += descendantsOf(child.dn)
        }
        return out
    }

    /**
     * A row as it may be shown: the DN the client was given, the attributes that are not
     * hidden, and the identity.
     *
     * The uuid travels as [LdapEntry.uuid] and not as an `entryUUID` attribute because that
     * is what the synchronization path reads (`collectSyncContent` keys everything on it);
     * a rename then cannot change what a consumer thinks an entry is, because the projection
     * copies the entry rather than rebuilding it.
     */
    private fun readable(stored: StoredEntry): LdapEntry =
        LdapEntry(
            dn = stored.dn,
            attributes = stored.attributes.filterNot { isHidden(it.type) },
            uuid = uuidOf(stored.uuid),
        )

    override suspend fun add(
        request: RequestContext,
        dn: String,
        attributes: List<PartialAttribute>,
    ): DirectoryResult {
        if (!isAdmin(request)) return forbidden("add", dn)
        return add(dn, attributes)
    }

    /**
     * Creates an entry, hashing any password it carries before it reaches the store.
     *
     * Each refusal is the one a client can act on: outside the naming context is
     * `unwillingToPerform`, because no content makes that DN ours to serve; a missing parent
     * is `noSuchObject` naming the parent, because that is the entry to create first; and an
     * existing DN is `entryAlreadyExists` rather than a quiet update, since an add that
     * silently rewrote an entry would let a client with add-but-not-modify rights replace
     * somebody's account wholesale.
     */
    override suspend fun add(dn: String, attributes: List<PartialAttribute>): DirectoryResult {
        val normalized = Dns.normalize(dn)
        if (!Dns.isWithin(normalized, config.directory.suffix)) {
            return DirectoryResult.error(
                ResultCode.UNWILLING_TO_PERFORM,
                "'$normalized' is outside the naming context '${config.directory.suffix}'",
            )
        }
        val identity = LdapUuid.random()
        val parent = Dns.parentOf(normalized)
        val result = store.transaction {
            when {
                find(Dns.key(normalized)) != null ->
                    DirectoryResult.error(ResultCode.ENTRY_ALREADY_EXISTS, normalized)
                parent != null && find(Dns.key(parent)) == null ->
                    DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, "no such parent: $parent")
                else -> {
                    insert(StoredEntry.of(normalized, identity.toString(), storedAttributes(attributes)))
                    DirectoryResult.ok()
                }
            }
        }
        if (result.code == ResultCode.SUCCESS) sync.record(identity, ChangeKind.ADD)
        return result
    }

    override suspend fun modify(
        request: RequestContext,
        dn: String,
        changes: List<Modification>,
    ): DirectoryResult {
        if (!isAdmin(request)) return forbidden("modify", dn)
        return modify(dn, changes)
    }

    /**
     * Applies the changes in order and writes the result once.
     *
     * [LdapDirectory.applyChange] does the per-change work so the RFC 4511 semantics —
     * `add` rejects a duplicate, `delete` may name values, `replace` overwrites — stay the
     * same here as in every other directory in this library. The loop deliberately does not
     * write between changes: a client that sends three changes and has the third fail must
     * find the entry exactly as it was, because the synchronizer on the other end copies out
     * whatever half-applied state survived.
     */
    override suspend fun modify(dn: String, changes: List<Modification>): DirectoryResult {
        val key = Dns.key(dn)
        var identity: LdapUuid? = null
        val result = store.transaction {
            val entry = find(key) ?: return@transaction DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, dn)
            var current = entry.attributes
            for (change in changes) {
                val applied = LdapDirectory.applyChange(current, change.stored())
                if (!applied.changed) return@transaction applied.result
                current = applied.attributes!!
            }
            if (current == entry.attributes) return@transaction DirectoryResult.ok()
            identity = uuidOf(entry.uuid)
            update(entry.copy(attributes = current))
            DirectoryResult.ok()
        }
        identity?.let { sync.record(it, ChangeKind.MODIFY) }
        return result
    }

    override suspend fun delete(
        request: RequestContext,
        dn: String,
    ): DirectoryResult {
        if (!isAdmin(request)) return forbidden("delete", dn)
        return delete(dn)
    }

    /**
     * Removes one entry.
     *
     * Children are refused rather than cascaded. A directory has no recycle bin, and this
     * one is wired to a consumer that applies deletions everywhere: one mistyped DN would
     * delete a subtree and propagate it as the truth before anyone looked. [modifyDn] makes
     * the same promise, which is why both say so instead of quietly doing the convenient
     * thing.
     */
    override suspend fun delete(dn: String): DirectoryResult {
        val key = Dns.key(dn)
        val normalized = Dns.normalize(dn)
        if (key == Dns.key(config.directory.suffix)) {
            return DirectoryResult.error(ResultCode.UNWILLING_TO_PERFORM, "the naming context itself cannot be deleted")
        }
        var identity: LdapUuid? = null
        val result = store.transaction {
            val entry = find(key) ?: return@transaction DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, normalized)
            if (store.childrenOf(entry.dn).isNotEmpty()) {
                return@transaction DirectoryResult.error(ResultCode.NOT_ALLOWED_ON_NON_LEAF, normalized)
            }
            identity = uuidOf(entry.uuid)
            delete(entry.key)
            DirectoryResult.ok()
        }
        // Without a readable uuid there is nothing a consumer could be told to forget, so
        // the journal simply skips the entry rather than recording an identity it lacks.
        identity?.let { sync.record(it, ChangeKind.DELETE) }
        return result
    }

    override suspend fun modifyDn(
        request: RequestContext,
        dn: String,
        newRdn: String,
        deleteOldRdn: Boolean,
        newSuperior: String?,
    ): DirectoryResult {
        if (!isAdmin(request)) return forbidden("rename", dn)
        return modifyDn(dn, newRdn, deleteOldRdn, newSuperior)
    }

    /**
     * Renames or moves an entry, keeping its uuid.
     *
     * RFC 4533 §2.3 makes that uuid what a consumer tracks an entry by, so a rename that
     * minted a new one is copied out as "delete that account, create a different one" — and
     * every group and mapping the other side built on the old identity goes with it. A
     * rename is a modify to the journal for exactly that reason.
     */
    override suspend fun modifyDn(
        dn: String,
        newRdn: String,
        deleteOldRdn: Boolean,
        newSuperior: String?,
    ): DirectoryResult {
        val key = Dns.key(dn)
        if (Dns.rdnType(newRdn) == null) {
            // An entry must carry the attribute its RDN names: accepting a malformed one
            // would store a row whose DN promises something its content does not hold, and
            // the entry would then be found by name but never matched by a search for it.
            return DirectoryResult.error(ResultCode.INVALID_DN_SYNTAX, "not an RDN: $newRdn")
        }
        val source = store.byKey(key)
            ?: return DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, Dns.normalize(dn))
        val superior = newSuperior?.takeIf { it.isNotBlank() } ?: Dns.parentOf(source.dn).orEmpty()
        val target = Dns.normalize(Dns.childOf(newRdn, superior))
        val targetKey = Dns.key(target)
        if (!Dns.isWithin(target, config.directory.suffix)) {
            return DirectoryResult.error(
                ResultCode.UNWILLING_TO_PERFORM,
                "'$target' is outside the naming context '${config.directory.suffix}'",
            )
        }
        // Only a move is dangerous: a rename in place leaves the parent, so the DNs computed
        // from it still resolve. A move would leave the children pointing above at a parent
        // that no longer exists — invisible to a subtree search, still bindable by name, and
        // therefore the worst kind of lost entry.
        val moving = Dns.key(superior) != Dns.key(Dns.parentOf(source.dn).orEmpty())
        var identity: LdapUuid? = null
        val result = store.transaction {
            val entry = find(key)
                ?: return@transaction DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, Dns.normalize(dn))
            if (targetKey != key && find(targetKey) != null) {
                return@transaction DirectoryResult.error(ResultCode.ENTRY_ALREADY_EXISTS, target)
            }
            if (superior.isNotEmpty() && find(Dns.key(superior)) == null) {
                return@transaction DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, "no such superior: $superior")
            }
            if (moving && store.childrenOf(entry.dn).isNotEmpty()) {
                return@transaction DirectoryResult.error(ResultCode.UNWILLING_TO_PERFORM, "'$dn' has children")
            }
            identity = uuidOf(entry.uuid)
            delete(entry.key)
            insert(
                entry.copy(
                    dn = target,
                    key = targetKey,
                    attributes = applyRdn(entry.attributes, newRdn, deleteOldRdn),
                ),
            )
            DirectoryResult.ok()
        }
        identity?.let { sync.record(it, ChangeKind.MODIFY) }
        return result
    }

    /**
     * The gate in front of [compare].
     *
     * A hidden attribute is refused, not answered false. Compare hands back a one-bit answer
     * per call, needs no bind, and never appears in a search's results — so one permitted
     * comparison against `userPassword` turns the directory into a password oracle at a
     * guess per round trip, with the hash itself as the thing being guessed. Refusing is the
     * only answer that cannot be used that way.
     */
    override suspend fun compare(
        request: RequestContext,
        dn: String,
        attribute: String,
        value: ByteArray,
    ): DirectoryResult {
        if (isHidden(attribute)) {
            return DirectoryResult.error(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, "'$attribute' cannot be compared")
        }
        if (!canRead(request, dn, SearchScope.BASE_OBJECT)) return forbidden("compare", dn)
        return compare(dn, attribute, value)
    }

    override suspend fun compare(dn: String, attribute: String, value: ByteArray): DirectoryResult {
        val entry = store.byKey(Dns.key(dn))?.let { readable(it) }
            ?: return DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, Dns.normalize(dn))
        val matched = entry.values(attribute).any { it.contentEquals(value) }
        return DirectoryResult(if (matched) ResultCode.COMPARE_TRUE else ResultCode.COMPARE_FALSE)
    }

    /**
     * The gate in front of [changePassword], and the only place the two very different acts
     * it covers can be told apart: a person changing their own secret, and an administrator
     * setting somebody else's.
     *
     * An administrative reset also requires TLS, because it is the one operation whose
     * outcome can be a secret the target never chose — sent in clear text it belongs to
     * whoever is listening, and nothing tells the operator it happened. Self-service is not
     * held to the same bar: the caller proves the old password first, and refusing every
     * plaintext change only pushes operators into sharing one account instead.
     */
    override suspend fun changePassword(
        request: RequestContext,
        dn: String,
        oldPassword: String?,
        newPassword: String?,
    ): PasswordChange {
        val own = isOwnEntry(request, dn)
        if (!own && !isAdmin(request)) return PasswordChange(forbidden("password reset", dn))
        if (!own && !request.secured) {
            return PasswordChange(
                DirectoryResult.error(
                    ResultCode.STRONGER_AUTH_REQUIRED,
                    "an administrative password reset requires a TLS connection",
                ),
            )
        }
        return changePassword(dn, oldPassword, newPassword)
    }

    /**
     * Writes a password, generating one when the request asks for it (RFC 3062).
     *
     * `oldPassword`, when the client sends one, has to match: it is the only proof a
     * self-service change has that the connection really is the account it names. An
     * administrative reset sends none, and the overload above has already decided who may.
     *
     * An empty password is refused rather than stored, because an account with no secret is
     * an open door in a directory whose hashes are the last thing between a stolen database
     * file and everyone's login.
     */
    override suspend fun changePassword(dn: String, oldPassword: String?, newPassword: String?): PasswordChange {
        if (newPassword != null && newPassword.isEmpty()) {
            return PasswordChange(
                DirectoryResult.error(ResultCode.UNWILLING_TO_PERFORM, "an empty password is not accepted"),
            )
        }
        val key = Dns.key(dn)
        val secret = newPassword ?: passwords.generate()
        var identity: LdapUuid? = null
        val result = store.transaction {
            val entry = find(key)
                ?: return@transaction DirectoryResult.error(ResultCode.NO_SUCH_OBJECT, Dns.normalize(dn))
            if (oldPassword != null && !passwords.verify(oldPassword, entry.first(USER_PASSWORD).orEmpty())) {
                return@transaction DirectoryResult.error(ResultCode.INVALID_CREDENTIALS, INVALID_CREDENTIALS_TEXT)
            }
            identity = uuidOf(entry.uuid)
            update(entry.copy(attributes = replaced(entry.attributes, USER_PASSWORD, passwords.hash(secret))))
            DirectoryResult.ok()
        }
        if (result.code != ResultCode.SUCCESS) return PasswordChange(result)
        identity?.let { sync.record(it, ChangeKind.MODIFY) }
        return if (newPassword == null) PasswordChange.generated(secret) else PasswordChange.applied()
    }

    // ------------------------------------------------------------------ policy

    /**
     * Whether this connection may do the administrative things.
     *
     * Two explicit ways in: the bound DN is one of the accounts named in the configuration,
     * or its entry carries `kldapAdmin`. An empty `admins` list is not open access — nothing
     * matches an empty list, so a service started without one has no administrator at all
     * and refuses every write. That is what a misconfigured deployment should do; "unset
     * means everyone" is the assumption this class exists to avoid.
     *
     * The attribute is the second way because a privilege that lives only in a config file
     * cannot be granted to an account the file does not know about, and cannot be audited
     * without reading a file that also holds passwords.
     */
    private fun isAdmin(request: RequestContext): Boolean {
        val bound = request.boundDn?.takeIf { it.isNotEmpty() } ?: return false
        val key = Dns.key(bound)
        if (config.directory.admins.any { Dns.key(it.dn) == key }) return true
        return store.byKey(key)?.has(ADMIN_ATTRIBUTE) == true
    }

    /** Whether [request] may read [baseDn] at [scope]: admin, own entry, or configured anon. */
    private fun canRead(request: RequestContext, baseDn: String, scope: SearchScope): Boolean =
        isAdmin(request) ||
            (scope == SearchScope.BASE_OBJECT && isOwnEntry(request, baseDn)) ||
            (config.access.allowAnonymousRead && request.anonymous)

    /** True when [dn] names the very identity this connection is bound as. */
    private fun isOwnEntry(request: RequestContext, dn: String): Boolean {
        val bound = request.boundDn?.takeIf { it.isNotEmpty() } ?: return false
        return Dns.key(bound) == Dns.key(dn)
    }

    /**
     * The answer of a connection that asked for more than it has.
     *
     * A refusal, not a not-found: telling an operator "no such entry" when the entry exists
     * and they simply lack the right sends them to look for a typo instead of reaching for
     * the configuration that grants it.
     */
    private fun forbidden(what: String, dn: String): DirectoryResult =
        DirectoryResult.error(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, "$what of '$dn' requires an administrator")

    private fun invalidCredentials(): DirectoryResult =
        DirectoryResult.error(ResultCode.INVALID_CREDENTIALS, INVALID_CREDENTIALS_TEXT)

    // -------------------------------------------------------------- attributes

    /** A type nobody is handed, whether it is spelled `userPassword` or `userPassword;binary`. */
    private fun isHidden(type: String): Boolean = type.substringBefore(';').lowercase() in hidden

    private fun isPassword(type: String): Boolean = type.substringBefore(';').equals(USER_PASSWORD, ignoreCase = true)

    /**
     * A change with its password values hashed, so [LdapDirectory.applyChange] operates on
     * what will really be stored.
     *
     * The consequence is worth spelling out: deleting `userPassword` by naming the old
     * plaintext cannot match the digest on file and is refused. That is the right answer —
     * removing a password means removing the attribute, not presenting the secret again.
     */
    private fun Modification.stored(): Modification = Modification(operation, storedAttribute(attribute))

    private fun storedAttributes(attributes: List<PartialAttribute>): List<PartialAttribute> =
        attributes.map { storedAttribute(it) }

    /**
     * Values as written down: a derived hash for `userPassword`, exactly what arrived for
     * everything else.
     *
     * A value that is already a hash of this scheme is kept as it is — hashing a hash is how
     * an imported account ends up with a password nobody can reproduce.
     */
    private fun storedAttribute(attribute: PartialAttribute): PartialAttribute {
        if (!isPassword(attribute.type)) return attribute
        return PartialAttribute(attribute.type, attribute.values.map { hashed(it) })
    }

    private fun hashed(value: ByteArray): ByteArray {
        val text = value.decodeToString()
        return if (Passwords.isHashed(text)) value else passwords.hash(text).encodeToByteArray()
    }

    /** [attributes] left holding exactly [value] under [type]; an absent type is added. */
    private fun replaced(attributes: List<PartialAttribute>, type: String, value: String): List<PartialAttribute> =
        attributes.filterNot { it.type.equals(type, ignoreCase = true) } +
            PartialAttribute(type, listOf(value.encodeToByteArray()))

    /**
     * The RDN attribute after a rename.
     *
     * With `deleteOldRdn` the old values of that type go and the new one takes their place;
     * without it the new value is added beside them, because RFC 4511 §4.6 says a kept RDN
     * leaves the entry named by both. The type is the new RDN's, as in the library's
     * reference directory: a rename that also swaps `cn` for `uid` is rare enough that
     * tracking two spellings of the rule only guarantees they eventually disagree.
     */
    private fun applyRdn(
        attributes: List<PartialAttribute>,
        newRdn: String,
        deleteOldRdn: Boolean,
    ): List<PartialAttribute> {
        val type = Dns.rdnType(newRdn) ?: return attributes
        val value = Dns.rdnValue(newRdn) ?: return attributes
        val lower = type.lowercase()
        val kept = if (deleteOldRdn) attributes.filterNot { it.type.lowercase() == lower } else attributes
        val renamed = PartialAttribute(type, listOf(value.encodeToByteArray()))
        val index = kept.indexOfFirst { it.type.lowercase() == lower }
        if (index < 0) return kept + renamed
        val merged = PartialAttribute(type, kept[index].values + renamed.values)
        return kept.toMutableList().also { it[index] = merged }
    }

    /**
     * The stored identity as [LdapUuid], or null when the row's text is not canonical.
     *
     * Null instead of an exception: a hand-edited row must not turn a search into an
     * `operationsError`, and an entry whose identity cannot be read is simply invisible to
     * synchronization — which is what a uuid nobody can trust should mean.
     */
    private fun uuidOf(text: String): LdapUuid? = runCatching { LdapUuid.parse(text) }.getOrNull()

    // -------------------------------------------------------------- first start

    /**
     * The naming context's own entry.
     *
     * It has to exist: [LdapDirectory] promises a base entry that a base-object search can
     * return, and without it a client cannot ask what is beneath the suffix at all. It
     * carries `objectClass` because that is the attribute the synchronization pass's second,
     * wider search matches on — an entry without it would be missing from the content a
     * consumer is told is complete.
     */
    private fun namingContextAttributes(dn: String): List<PartialAttribute> =
        buildList {
            add(objectClass("top", "domain"))
            rdnAttribute(dn)?.let { add(it) }
        }

    /**
     * A bootstrapped administrator: a person entry holding the config file's password as a
     * hash, and nothing else. Written once, when the entry is first created — never
     * re-applied — so a password rotated later survives the next restart.
     *
     * The secret goes through [storedAttributes] rather than being hashed here so that
     * "a password is stored as a digest" is decided in exactly one place, including for an
     * operator who put an already-hashed value in the config file.
     */
    private fun adminAttributes(dn: String, password: String): List<PartialAttribute> =
        storedAttributes(
            buildList {
                add(objectClass("top", "person", "organizationalPerson"))
                rdnAttribute(dn)?.let { add(it) }
                add(PartialAttribute(USER_PASSWORD, listOf(password.encodeToByteArray())))
            },
        )

    /** The RDN as an attribute (`dc=example` → `dc: example`), so a created entry names itself. */
    private fun rdnAttribute(dn: String): PartialAttribute? {
        val type = Dns.rdnType(dn) ?: return null
        val value = Dns.rdnValue(dn) ?: return null
        return PartialAttribute(type, listOf(value.encodeToByteArray()))
    }

    private fun objectClass(vararg names: String): PartialAttribute =
        PartialAttribute("objectClass", names.map { it.encodeToByteArray() })

    companion object {
        /** Where a password lives, and the one attribute this directory never gives back. */
        private const val USER_PASSWORD = "userPassword"

        /** An entry that says it is administrative, so the privilege can live inside the tree. */
        private const val ADMIN_ATTRIBUTE = "kldapAdmin"

        /** What a failed bind answers, whichever half of it failed. */
        private const val INVALID_CREDENTIALS_TEXT = "invalid credentials"
    }
}
