# Task: implement the LDAP service directory layer

Work in `/root/projects/kldap`, module `:kldap-ldap-sync-service` (directory `service/`).
Kotlin/JVM only. Ktlint and detekt must pass. Do not change files outside `service/`.

## Verified API of the library you must implement against

Read these files before writing anything — they are the ground truth, and the
descriptions below are only a map:

- `server/src/commonMain/kotlin/pw/binom/ldap/server/LdapDirectory.kt`
  - `interface LdapDirectory` with suspend members:
    `bind(dn: String, password: String): DirectoryResult`
    `search(baseDn: String, scope: SearchScope, filter: LdapFilter, attributes: List<String>, sizeLimit: Int): DirectoryResult`
    `add(dn: String, attributes: List<PartialAttribute>): DirectoryResult`
    `modify(dn: String, changes: List<Modification>): DirectoryResult`
    `delete(dn: String): DirectoryResult`
    `modifyDn(dn: String, newRdn: String, deleteOldRdn: Boolean, newSuperior: String?): DirectoryResult`
    `compare(dn: String, attribute: String, value: ByteArray): DirectoryResult`
    `changePassword(dn: String, oldPassword: String?, newPassword: String?): PasswordChange`
    and the identity-carrying overloads with a leading `request: RequestContext`
    (`search`, `add`, `modify`, `delete`, `modifyDn`, `compare`, `changePassword`) which
    default to forwarding to the plain form. Override the CONTEXT forms, not the plain
    ones, wherever policy applies.
  - `DirectoryResult(code, diagnostic, entries)`, factories `ok(entries)` / `error(code, diagnostic)`.
  - `PasswordChange(result, generatedPassword)`, factories `applied()`, `generated(password)`, `refused(diagnostic)`.
  - `ChangeOutcome(result, attributes)` with `changed` — produced by
    `LdapDirectory.applyChange(current, change)`, which implements RFC 4511 change semantics. Reuse it, do not reimplement.
  - `RequestContext(boundDn: String?, secured: Boolean)` with `anonymous` and `RequestContext.ANONYMOUS`.
  - `LdapEntry(dn, attributes, uuid: LdapUuid?)`, `find dn`, `withAttributes`.
- `SyncEngine`: `syncEngine(): SyncEngine?` on the directory; `record(uuid: LdapUuid, kind: ChangeKind)`,
  `currentCookie()`, `logSize()`. `enum ChangeKind { ADD, MODIFY, DELETE, DROP }`.
  `SyncEngineConfig(maxChanges: Int, phrasing: SyncPhrasing)`; `SyncPhrasing.STRICT | MODIFICATIONS_AS_ADD`.
- `pw.binom.ldap.domain.LdapUuid`: `LdapUuid.random()`, `LdapUuid.parse(text)`, `toString()` gives canonical text.
- `pw.binom.ldap.server.FilterMatcher.matches(entry: LdapEntry, filter: LdapFilter): Boolean` — object, public.
- `pw.binom.ldap.protocol.AttributeSelection.select(attributes, requested: List<String>, typesOnly: Boolean)`.
- `pw.binom.ldap.protocol.SearchScope`: `BASE_OBJECT(0)`, `SINGLE_LEVEL(1)`, `WHOLE_SUBTREE(2)`.
- `ResultCode` member names you will need: `NO_SUCH_OBJECT`, `INSUFFICIENT_ACCESS_RIGHTS`,
  `INVALID_CREDENTIALS`, `ENTRY_ALREADY_EXISTS`, `ENTRY_ALREADY_EXISTS`, `UNWILLING_TO_PERFORM`,
  `NOT_ALLOWED_ON_NON_LEAF`, `COMPARE_TRUE`, `COMPARE_FALSE`, `STRONG_AUTH_REQUIRED`,
  `OTHER`, `OPERATIONS_ERROR`. There is NO `NOT_ALLOWED_ON_NONLEAF` and no `INSUFF_ACCESS_RIGHTS` —
  the exact names are `NOT_ALLOWED_ON_NON_LEAF` and `INSUFFICIENT_ACCESS_RIGHTS`.
- The server calls `directory.search(request, baseDn, scope, filter, attributes, sizeLimit)` for both
  ordinary and synchronized searches (see `service` consumers in
  `server/src/commonMain/kotlin/pw/binom/ldap/server/LdapServer.kt`, `collectSyncContent`).
  The synchronized path also relies on `syncEngine()` and on entries carrying a non-null uuid,
  so `search` must return entries with their uuid set.

## What to build

Files already present in `service/src/main/kotlin/pw/binom/ldap/service/`:
`ServiceConfig.kt` (done, do not rewrite), `AttributeCodec.kt` (done),
`DirectoryStore.kt`, `Dns.kt`, `InMemoryStore.kt`, `SqliteStore.kt`, `Passwords.kt`, `Directory.kt`
(the last six are rough drafts with invented signatures — rewrite them so they compile and
match the API above; keep the documentation style: KDoc explaining *why*, not *what*).

### 1. `DirectoryStore.kt`
- `data class StoredEntry(dn, key, uuid: String, attributes: List<PartialAttribute>)` with
  `first(name)`, `has(name)`, `StoredEntry.of(dn, uuid, attributes)`.
- `interface Transaction { insert; update; delete(key); find(key) }`.
- `interface DirectoryStore : AutoCloseable { all(), byKey(key), byUuid(uuid), childrenOf(parentDn), transaction { } }`.
- No sync journal in the store. The journal lives in `Directory` — a second copy of the truth
  in SQLite is how the journal and the data drift apart.

### 2. `InMemoryStore.kt`
Test double of the same contract. `transaction` must be all-or-nothing: stage writes and apply
them only if the action returns normally.

### 3. `SqliteStore.kt`
- One table `entries(dn TEXT, dn_key TEXT PRIMARY KEY, uuid TEXT NOT NULL UNIQUE, attrs TEXT)`.
- `org.sqlite.JDBC` via `DriverManager.getConnection("jdbc:sqlite:<path>")`, `journal_mode=WAL`.
  Driver dependency already declared as `libs.sqlite.jdbc`.
- `transaction` commits on success, rolls back on any throwable, and rethrows.
- One `Connection` guarded by a monitor is fine; document why.
- Attributes are stored via `AttributeCodec`.

### 4. `Dns.kt`
DN arithmetic, case-insensitive comparison, quote/escape aware separator splitting:
`key`, `normalize`, `rdnOf`, `parentOf`, `childOf`, `isWithin`, plus `rdnType(dn)`.

### 5. `Passwords.kt`
PBKDF2-HMAC-SHA256, per-password salt, self-describing encoding
`{PBKDF2-SHA256}iterations$saltB64$hashB64`. `hash(plain)`, `verify(plain, stored)` using
`MessageDigest.isEqual`, `generate()` producing a URL-safe secret from an alphabet without
ambiguous glyphs (no 0/O, 1/l/I). A stored value that does not parse never verifies.

### 6. `Directory.kt`
`internal class Directory(private val store: DirectoryStore, private val config: ServiceConfig) : LdapDirectory`.

- `bootstrap(): List<String>` — creates the naming-context entry and every configured admin
  account inside one transaction, idempotently (never overwrites an existing entry, so a
  rotated password survives a restart). Returns the DNs it created.
- `syncEngine()` returns a `SyncEngine` configured with `SyncPhrasing.MODIFICATIONS_AS_ADD`;
  record every mutation with the entry's uuid.
- `bind`: looks the entry up, verifies the stored hash; anonymous bind accepted only when
  `config.access.allowAnonymousRead` is true. Unknown identity and wrong password must both
  answer `INVALID_CREDENTIALS` with the same diagnostic wording — do not leak which one it was.
- `namingContexts()` returns the configured suffix.
- Search: resolve base, collect candidates by scope (`childrenOf` for `SINGLE_LEVEL`, walk for
  `WHOLE_SUBTREE`), filter with `FilterMatcher`, project with `AttributeSelection`, hide the
  attributes named in `config.access.hiddenAttributes` from everybody, apply `sizeLimit`.
  Unknown base → `NO_SUCH_OBJECT`.
- Policy (this is the reason the file exists — be exact and test it):
  - a search of anything other than one's own entry requires an administrator;
  - `userPassword` and everything in `config.access.hiddenAttributes` is never returned to anyone;
  - `compare` on a hidden attribute is refused rather than answered, otherwise it becomes a
    credential oracle (one guess per call, no bind needed);
  - add / modify / delete / modifyDN / administrative password reset require an administrator;
  - an entry may modify itself and change its own password;
  - a non-administrator may not bind-and-reset somebody else's password;
  - an administrative password reset over a non-TLS connection is refused (`secured == false`) —
    sending a fresh secret in clear text is worse than refusing;
  - `isAdmin` is: bound, present in `config.directory.admins`, OR the bound entry carries the
    boolean-style attribute `kldapAdmin`. Keep the exact KDoc note that the empty `admins`
    list is NOT treated as open access: no identity is admin unless it matches one of them.
- `add`: reject if present (`ENTRY_ALREADY_EXISTS`), reject a missing parent
  (`NO_SUCH_OBJECT`), reject a DN outside the naming context (`UNWILLING_TO_PERFORM`),
  hash any `userPassword` before storing.
- `modify`: apply each change through `LdapDirectory.applyChange`, re-hash a changed
  `userPassword`, record MODIFY.
- `delete`: refuse on non-leaf with `NOT_ALLOWED_ON_NON_LEAF`, refuse deleting the naming
  context itself, record DELETE.
- `modifyDn`: reject an existing target (`ENTRY_ALREADY_EXISTS`), refuse when the entry has
  children (`UNWILLING_TO_PERFORM`, document that a move would orphan them), honour
  `deleteOldRdn`, and keep the uuid unchanged — RFC 4533 identity survives a rename.
- `changePassword`: target must exist; self-service verifies `oldPassword`, an administrative
  reset does not require it; empty new password refused; when `newPassword == null` generate
  one and return `PasswordChange.generated(it)`.
- `store.transaction { }` must wrap every multi-write mutation so a failure cannot persist a
  half-applied entry.

## Style

Kotlin official style, 4 spaces, ktlint-clean (`./gradlew :kldap-ldap-sync-service:ktlintCheck`).
Every public/internal declaration gets KDoc that says *why* a choice was made and what breaks
without it. Prefer short functions; no nested string interpolation inside prose comments.
Do not add new dependencies. Do not create files outside `service/src/main/kotlin/pw/binom/ldap/service/`.

## Output size — read this, it is the reason previous attempts failed

Your per-response output budget is small. A single `Write` call carrying a whole large file
gets truncated mid-arguments and the file is lost. Therefore:

- Never write more than about sixty lines in one tool call.
- Build a large file as: `Write` the first sixty lines, then append the rest with repeated
  `Edit` calls, each adding the next sixty lines by matching the tail of what is already there.
- One file per logical step. Do not try to be clever and emit several files in one response.

## Definition of done

1. `./gradlew :kldap-ldap-sync-service:compileKotlin` succeeds with no warnings about
   unused or unresolved references.
2. `./gradlew :kldap-ldap-sync-service:ktlintCheck` passes.
3. Nothing outside `service/` was modified.

Report at the end: the list of files you wrote, the exact commands you ran and their result.
