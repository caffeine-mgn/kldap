# Task: write one file — `service/.../Directory.kt`

Repo `/root/projects/kldap`, module `:kldap-ldap-sync-service` (directory `service/`).

Five files already exist, compile cleanly and must NOT be rewritten:
`DirectoryStore.kt`, `InMemoryStore.kt`, `SqliteStore.kt`, `Dns.kt`, `Passwords.kt`
(plus `ServiceConfig.kt`, `AttributeCodec.kt` from an earlier step).
Read them — they define the contract you build on. Read `service/SPEC-directory-layer.md`
section 6 for the requirements of the file you are writing.

Write exactly one file:
`service/src/main/kotlin/pw/binom/ldap/service/Directory.kt`

## Output size — this is why previous attempts failed

Your per-response output budget is small: a single `Write` with a whole large file gets
truncated mid-arguments and the work is lost. So:

- At most about sixty lines per tool call.
- `Write` the first sixty lines, then append the rest via repeated `Edit` calls that match
  the current tail and add the next sixty lines.
- Only this one file. Do not touch any other file, do not reformat anything else.

## The API you implement (verified — the library source is the authority, check it)

`pw.binom.ldap.server.LdapDirectory` (in `server/src/commonMain/kotlin/pw/binom/ldap/server/LdapDirectory.kt`):
suspend `bind`, `search`, `add`, `modify`, `delete`, `modifyDn`, `compare`, `changePassword`,
each also in a `request: RequestContext` overload that defaults to forwarding to the plain form.
Override the CONTEXT overloads to apply policy, and put the mechanism in the plain ones.

Also in `pw.binom.ldap.server`: `DirectoryResult`, `PasswordChange`, `ChangeOutcome`,
`RequestContext`, `LdapEntry`, `LdapDirectory.applyChange`, `SyncEngine`, `SyncEngineConfig`,
`SyncPhrasing`, `ChangeKind`, and `FilterMatcher` (note: package `server`, not `protocol`).
`AttributeSelection` is in `pw.binom.ldap.protocol`, as are `LdapFilter`, `Modification`,
`PartialAttribute`, `ResultCode`, `SearchScope`. `LdapUuid` is in `pw.binom.ldap.domain`.

## Requirements (section 6 of the spec, restated in short)

- `internal class Directory(store: DirectoryStore, config: ServiceConfig) : LdapDirectory`
- `bootstrap(): List<String>` — creates naming context + admin accounts in one transaction,
  idempotent, never overwrites, returns created DNs.
- `syncEngine()` — one engine for the object's life, `SyncPhrasing.MODIFICATIONS_AS_ADD`;
  record every mutation by the entry's uuid.
- `bind` — verify stored hash; anonymous only when `access.allowAnonymousRead`; identical
  diagnostic for unknown identity and wrong password.
- `namingContexts()` — the configured suffix.
- search — scope via `store.childrenOf`, `FilterMatcher`, `AttributeSelection`, drop hidden
  attributes, honour `sizeLimit`; unknown base → `NO_SUCH_OBJECT`; returned entries keep uuid.
- policy — read others only as admin; `userPassword` and `access.hiddenAttributes` never
  returned; `compare` on a hidden attribute refused (it is a credential oracle); write ops and
  administrative reset need admin; self-modify and self-password-change allowed; administrative
  reset over a non-TLS connection refused; admin = bound AND (listed in `directory.admins` OR
  entry carries `kldapAdmin`) — an empty admins list is NOT open access, say so in KDoc.
- `add` — `ENTRY_ALREADY_EXISTS`, missing parent `NO_SUCH_OBJECT`, outside suffix
  `UNWILLING_TO_PERFORM`, hash `userPassword`.
- `modify` — via `LdapDirectory.applyChange`, re-hash changed `userPassword`, record MODIFY.
- `delete` — non-leaf `NOT_ALLOWED_ON_NON_LEAF`, refuse deleting the suffix, record DELETE.
- `modifyDn` — target taken `ENTRY_ALREADY_EXISTS`, has children `UNWILLING_TO_PERFORM`,
  honour `deleteOldRdn`, uuid unchanged.
- `changePassword` — target exists; self-service verifies old password, admin reset need not;
  empty refused; null new password → `PasswordChange.generated(Passwords().generate())`.
- wrap every multi-write mutation in `store.transaction { }`.

## Style

Ktlint-clean, 4 spaces, KDoc that explains *why*. Short functions. No new dependencies.

## Definition of done

1. `./gradlew :kldap-ldap-sync-service:compileKotlin` succeeds.
2. `./gradlew :kldap-ldap-sync-service:ktlintCheck` passes.
3. Only `Directory.kt` was created; nothing else changed.

Report the commands you ran and their outcome.
