# kldap

**Kotlin Multiplatform LDAP client** — a small LDAPv3 (RFC 4511) client library
that works on any Kotlin Multiplatform target: JVM, Linux, Windows, macOS, and iOS.

Built on top of [Ktor Network](https://github.com/ktorio/ktor)-`ktor-network`
for TCP and its own ASN.1 BER codec. No reactive runtime, no JVM-only
dependencies in the wire core — everything is `commonMain`.

## Features

- **LDAP** (plaintext, port 389), **LDAPS** (TLS, port 636) and **StartTLS**
  (RFC 4511 §4.14) transports, on `pw.binom:tls` — the same TLS stack on JVM
  (JSSE) and native (OpenSSL), so a native client is not secretly plaintext-only.
- **Content synchronization** (RFC 4533) on both sides: the client is a consumer
  (`syncSearch`), the server is a source. Verified against OpenLDAP `syncprov`.
- **Bind** — anonymous, simple (DN + password). SASL GSSAPI/EXTERNAL is
  encodable but not orchestrated in phase 1.
- **Search** — base/single-level/subtree, custom filters, paging via controls.
- **Complete RFC 4511 operation set** — add, modify, delete, modify-DN, compare,
  abandon, unbind.
- **Multi-target** — `jvm`, `linuxX64`, `mingwX64`, `macosArm64`, `iosArm64`,
  `iosSimulatorArm64`, `iosX64`.
- No slf4j/log4j/logging at all — silence by design.

## Usage

```kotlin
import pw.binom.ldap.client.LdapClient
import pw.binom.ldap.domain.*
import pw.binom.ldap.protocol.Authentication

// Check credentials against a corporate LDAP/AD server:
LdapClient.connect(
    host = "ldap.corp.example.com",
    port = 636,
    ssl = true,
).use { ldap ->
    val bind = ldap.bind("cn=admin,dc=corp,dc=local", Authentication.Simple("secret"))
    if (!bind.isSuccess) {
        // 49 = invalid credentials, 53 = locked, etc.
        throw InvalidCredentialsException(message = bind.message)
    }

    // Login-by-username flow: find the user by login, then bind as them.
    val user = ldap.searchOne(
        baseDn = Dn.of("dc=corp,dc=local"),
        scope = SearchScope.Subtree,
        filter = Filter { eq("sAMAccountName", username) },
    )
    ldap.bind(Dn.of(user.dn.raw), Authentication.Simple(password))
}
```

Works exactly the same on iOS/Android/Windows — only the wiring changes.

### Search stream

`search(...)` returns a suspend-flow of events. Collect it with
`searchAll(...)`/`searchOne(...)`, or iterate per entry:

```kotlin
val events = ldap.searchAll(
    baseDn = Dn.of("ou=people,dc=corp,dc=local"),
    scope = SearchScope.Subtree,
    filter = Filter {
        and {
            eq("objectClass", "person")
            present("mail")
        }
    },
    attributes = listOf("cn", "mail", "telephoneNumber"),
)
for (event in events) {
    when (event) {
        is LdapResponse.Entry ->
            println("found: ${event.op.responseName} cn=${entry.firstString("cn")}")
        is LdapResponse.Done -> {} // search finished
    }
}
```

### Filter DSL

```kotlin
Filter { eq("uid", "alice") }
Filter { and { eq("uid", "alice"); eq("ou", "users") } }
Filter { or { eq("cn", "Alice"); eq("cn", "Alicia") } }
Filter { not { eq("uid", "bob") } }
Filter { present("objectClass") }
Filter { substring("cn", initial = "A", any = listOf("li"), final = "ce") }
Filter { ge("age", "18") }
Filter { le("age", "65") }
```

### Controls

```kotlin
import pw.binom.ldap.domain.control.*

ldap.searchAll(
    baseDn = ...,
    scope = ...,
    filter = ...,
    controls = listOf(PagedResults.request(pageSize = 100)),
)
```

Ready-made controls: `PagedResults`, `ServerSideSort`, `ManageDsaIT`.
The `Control` type is open — any OID + value passes through.

### Content synchronization (RFC 4533)

`kldap-client` is a content-sync consumer: `syncSearch` speaks the Sync Request
control and hands back typed events instead of raw controls.

```kotlin
import pw.binom.ldap.client.SyncEvent
import pw.binom.ldap.domain.control.SyncRequestMode

var cookie: ByteArray? = null      // null => full load, otherwise a delta

val round = ldap.syncSearchAll(
    baseDn = "dc=corp,dc=local",
    cookie = cookie,
    filter = Filter { present("objectClass") },
)
for (event in round) {
    when (event) {
        // entryUUID is the key: a renamed entry keeps its identity, its DN moves
        is SyncEvent.Changed -> store.upsert(event.entryUuid, event.objectName, event.attributes)
        is SyncEvent.Deleted -> store.drop(event.entryUuid)
        // an exhaustive set: anything local but absent here is gone
        is SyncEvent.IdSet -> if (event.refreshDeletes) store.retainOnly(event.entryUuids)
        is SyncEvent.NewCookie -> cookie = event.cookie
        is SyncEvent.RefreshPhase -> store.beginReload(event)
        is SyncEvent.End -> cookie = event.cookie ?: cookie
    }
}
// 4096 = ESYNC_REFRESH_REQUIRED: the cookie no longer describes the server — start over
```

`mode = SyncRequestMode.REFRESH_AND_PERSIST` keeps one search open and streams later
changes over it; the flow then ends only when the connection does, so collect it with a
predicate rather than `syncSearchAll`.

Key by `entryUuid`, never by DN. DNs travel — a rename announces the same identity under a
new name, and a consumer keyed on DN would duplicate the entry.

`kldap-server` is the matching provider: `InMemoryDirectory` stamps every entry with a
stable `LdapEntry.uuid` and journals every mutation, so a server over it answers
synchronization without extra wiring, and its Root DSE advertises the four sync OIDs.
`SyncEngineConfig(maxChanges, phrasing)` sets how far back a cookie reaches and whether a
modification is announced as `modify` (`STRICT`) or as a re-`add` (`MODIFICATIONS_AS_ADD`).

Note that providers differ here, and both behaviors are legal (RFC 4533 §2.3.1): OpenLDAP's
`syncprov` answers a cookie it does not recognize with a full refresh and `success`, while
`kldap-server` answers `ESYNC_REFRESH_REQUIRED` (4096). A consumer must branch on what
arrived, not on which server it expects.

## Error model

Operations that can reject the request raise a subclass of `LdapException`
carrying the LDAP result code:

- `InvalidCredentialsException` (49)
- `NoSuchObjectException` (32)
- `SizeLimitExceededException` (4)
- `TimeLimitExceededException` (3)
- `BusyException` (51)
- `UnavailableException` (52)
- `UnwillingToPerformException` (53)
- `ReferralException` (10)
- `LdapProtocolException` — network/parse errors, unknown codes

Bind never raises for a rejected password — it returns `LdapBindResult`
where `isSuccess == false`, so you can distinguish "wrong password" from
"server unreachable".

## Build

```bash
./gradlew check            # jvm + linuxX64 tests, ktlint, detekt
./gradlew dokkaGenerateHtml # API docs
```

Integration tests against a real OpenLDAP (Testcontainers + Bitnami image) need a
container daemon and live in their own goal, `integrationTest`. The ordinary `check`
excludes them, so a plain build never waits on Docker:

```bash
./gradlew test             # every test except the integration suites — no Docker needed
./gradlew integrationTest  # only the integration suites — Docker/Podman required
```

With Podman instead of a Docker daemon, point Testcontainers at its socket and
turn the resource-reaper off:

```bash
DOCKER_HOST=unix:///run/podman/podman.sock \
  TESTCONTAINERS_RYUK_DISABLED=true \
  ./gradlew integrationTest
```

Suites join the integration goal through the JUnit tag `@Tag("integration")`.

## Repository layout

```
pw/binom/ldap/
├── asn1/       ← ASN.1 BER codec (tag/length/integer/octet-string/oid)
├── protocol/   ← RFC 4511 messages, ops, filter AST, controls
├── transport/  ← TCP + TLS sockets (ktor-network)
├── connection/ ← message-ID correlation, in-flight tracking, send/stream
├── client/     ← high-level LdapClient + response events
├── domain/     ← Dn, SearchEntry, SearchScope, Filter DSL, LdapBindResult
└── exception/  ← LdapException hierarchy
```

## Tasks: RFC 4533 Content Synchronization (syncrepl source)

Goal: make `kldap-server` a usable **RFC 4533 content-sync source** (so tools like
`kanidm-ldap-sync` / `slurp` can consume it) and `kldap-client` an RFC 4533 consumer.
Each item is closed only when its named test is green.

- [x] 1. `LdapUuid` in `kldap-core`: 16-byte value type, canonical parse/format, v4 generation — unit tests incl. round-trips and bad-length rejection.
- [x] 2. `ResultCode.ESYNC_REFRESH_REQUIRED(4096)` + wire round-trip test (encode/decode of a SearchResultDone carrying 4096).
- [x] 3. RFC 4533 OID constants + `SyncRequestValue` codec (mode/cookie/reload-hint, `ctx[0]` inner tags) — golden-bytes unit tests.
- [x] 4. `SyncStateValue` codec (state ENUMERATED, 16 raw-byte entryUUID, optional cookie) — golden-bytes unit tests.
- [x] 5. `SyncDoneValue` codec (cookie, refreshDeletes) — golden-bytes unit tests.
- [x] 6. `SyncInfoValue` codec for IntermediateResponse: syncIdSet/newCookie/refreshDelete/refreshPresent — golden-bytes unit tests.
- [x] 7. Server: honor `syncRequestValue` control — criticality, cookie validation, reply via `SyncDone`/4096; tests over a real socket at wire level.
- [x] 8. `LdapEntry.uuid` (stable across modify/modifyDn) + `entryUUID`/`entryDN` operational attributes in `LdapDirectory` contract and `InMemoryDirectory`; tests incl. rename-keeps-uuid.
- [x] 9. Operation log (LSN journal) in `InMemoryDirectory`: mutations recorded, purge by maxAge, cookie=LSN mapping; unit tests.
- [x] 9b. Sync modes: `FULL_REFRESH` (all entries as `add`) and `DELTA` (add/modify/delete + present phase from journal); config switch; tests for both.
- [x] 10. Root DSE advertises the four sync OIDs in `supportedControl` — test asserts presence.
- [x] 11. Consumer: parse sync controls on client side (`SyncReplDelta` events from entry/done controls + IntermediateResponse) — wire-level tests against a scripted server.
- [x] 12. Client API `syncSearch(base, filter, cookie, mode)` returning typed deltas + new cookie; tests against embedded `LdapServer`.
- [x] 13. Integration (JVM, Testcontainers, `integrationTest` goal): our consumer against **real OpenLDAP with `syncprov` overlay** — proves the wire format is genuinely RFC 4533, not self-consistent.
- [x] 14. Integration: our server as source, consumed by our client through full refresh + delta + delete + rename scenarios (incl. cookie-expiry → 4096 path).
- [x] 15. Docs: README usage snippets for sync source/consumer + CHANGELOG entry.
- [x] 16. Full green `./gradlew check` on touched modules with **no new** ktlint/detekt violations vs pre-task baseline; final report.

## License

Apache License 2.0.