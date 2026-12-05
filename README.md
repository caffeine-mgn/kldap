# kldap

**Kotlin Multiplatform LDAP client** — a small LDAPv3 (RFC 4511) client library
that works on any Kotlin Multiplatform target: JVM, Linux, Windows, macOS, and iOS.

Beyond the client this repository holds an embeddable server and a standalone
**LDAPS/StartTLS directory service** (`:kldap-ldap-sync-service`) whose stated
purpose is to sit in front of Kanidm and feed its `ldap-sync` consumer.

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

## TLS verification

The tunnel (`core/.../tls/TlsTunnel.kt`) drives `pw.binom.tls` — JSSE on the JVM,
OpenSSL on native — from two coroutines that share one `SSLSession`. Three
properties are load-bearing, and the code comments say why:

- **Ordered egress.** Both pumps can make the session produce TLS records, and record
  *N* must reach the peer before record *N+1*; a reordered pair is undecryptable and
  the peer answers `bad_record_mac`. So a pump hands its `(net, app)` batch to the
  egress queue *inside* the same `sessionLock` critical section that produced it, and a
  single pump is the only writer of the socket and of the decrypted stream.
- **The session outlives `close()`.** `close` cancels the pumps; whichever one unwinds
  first releases the `SSLSession` under the lock. Releasing it in `close` itself would
  hand a native `SSL_free` to a thread that is inside `SSL_read`.
- **Probing with a spare byte.** The zero-length `writeNet` probe is passed a
  one-element buffer, never an empty array: on the JVM the call legitimately re-drives
  `tryUnwrap` over bytes the engine already holds, while on native `refTo(0)` on a
  zero-size array throws before OpenSSL is reached.

Coverage today: wire-level LDAPS/StartTLS round-trips and full client-stack E2E against
the embedded server (`TlsTransportTest`, `TlsE2eTest`) run in `./gradlew check` on the
JVM; the tunnel is compiled for every native target. Against a **real** OpenLDAP the
TLS path is exercised only through `ldapsearch` (the RFC 4533 sync suites), not through
this client — see the open task below.

## Repository layout

```
pw/binom/ldap/            ← client stack (commonMain unless noted)
├── asn1/       ← ASN.1 BER codec (tag/length/integer/octet-string/oid)
├── protocol/   ← RFC 4511 messages, ops, filter AST, controls
├── transport/  ← TCP + TLS sockets (ktor-network)
├── connection/ ← message-ID correlation, in-flight tracking, send/stream
├── client/     ← high-level LdapClient + response events
├── domain/     ← Dn, SearchEntry, SearchScope, Filter DSL, LdapBindResult
└── exception/  ← LdapException hierarchy

pw/binom/ldap/server/     ← embeddable server: LdapServer, LdapDirectory,
                            InMemoryDirectory, RFC 4533 sync engine

pw/binom/ldap/service/    ← standalone directory service (JVM only)
├── Dns / Passwords / AttributeCodec        ← naming, hashing, value codec
├── ServiceConfig                            ← JSON config + CLI flags
├── DirectoryStore / InMemoryStore / SqliteStore
├── Directory        ← the tree, the schema, the access policy, the sync journal
└── Main.kt          ← LDAPS + StartTLS listeners over one Directory
```

The service is a JVM target: SQLite and the JDK TLS provider are what it is made
of. The client and server stacks stay multiplatform.

## The directory service

A standalone service that answers LDAPS and StartTLS from one SQLite file, and
advertises RFC 4533 so Kanidm's `ldap-sync` can consume it.

```bash
./gradlew :kldap-ldap-sync-service:installDist
service/build/install/kldap-ldap-sync-service/bin/kldap-ldap-sync-service \
  --config /etc/kldap/config.json
```

`distZipCustom` adds the sample `etc/` material for a self-contained deployment; there
is no shadow jar, the install layout is what ships.

Configuration is JSON. Other flags: `--check-config` prints the configuration as
understood with secrets elided, `--generate-config <path>` writes a starting file,
`--hash-password <secret>` prints a `userPassword` hash you can paste in.

```json
{
  "host": "0.0.0.0",
  "port": 389,
  "ldapsPort": 636,
  "database": "/var/lib/kldap/directory.db",
  "tls": { "certificate": "/etc/kldap/cert.der", "privateKey": "/etc/kldap/key.der" },
  "directory": {
    "suffix": "dc=example,dc=org",
    "admins": [{ "dn": "cn=sync,dc=example,dc=org", "password": "…" }]
  },
  "access": { "allowAnonymousRead": false, "hiddenAttributes": ["userPassword"] }
}
```

`ldapsPort: 0` means no TLS-from-the-first-byte listener; StartTLS is offered on the
plaintext port whenever `tls` is present. A non-zero `ldapsPort` without `tls` is
ignored with a line in the log — the process keeps serving plaintext on `port`, so
check that line if LDAPS does not answer. Certificate and key are DER — leaf-first
chain and PKCS#8 key; the `openssl` commands that produce them are in `TlsConfig`.
Admin DNs are created on first start and are ordinary accounts afterwards, so
`ldapsearch` add/modify/delete work under them. `userPassword` is never stored in
the clear (PBKDF2-HMAC-SHA256, self-describing) and is hidden from searches by
default — Kanidm needs to authenticate against it, not to read it.

Two properties carry the Kanidm case:

- **Every entry keeps `entryUUID` across a rename**, and reports `entryDN`
  alongside it. RFC 4533 says an object carries the same UUID for its whole life,
  including across `modDN`; losing that makes the synchronizer see every rename
  as a delete plus an add. Tested through `Directory` itself.
- **A cookie older than the change window forces a full refresh.** The window is
  bounded, so a stored cookie can still be well-formed and still describe nothing
  that survives — the answer is then `ESYNC_REFRESH_REQUIRED`, never a small delta
  quietly missing deletions. This belongs to `SyncEngine` and is tested there
  (`expiredCookieAsksForRefreshUnlessHinted`); the service inherits it, contributing
  mutations and nothing else. Its size is the one service knob not yet in the
  config file — see *Open tasks* below.

The access policy is the other half of the same honesty: entries a reader may not
see are not counted into a sync ID set either, because an ID set claims to name
everything that reader is owed.

Storage is one SQLite file. An LDAP write is all-or-nothing there, because a
synchronizer faithfully copies whatever a half-committed crash left behind and
spreads it to every consumer.

### Open tasks

1. Move the change-window size into the config file. `Directory` builds its
   `SyncEngine` with the default 100 000-record window; a deployment fronting a
   busy Kanidm cannot raise it without a rebuild, and a window that is too small
   turns every slow consumer into a full refresh.
2. Item 17 of the client tasks below: this client over LDAPS/StartTLS against a
   real OpenLDAP. `ServiceEndToEndTest` meets a TLS listener of our own making,
   which proves our server and our client agree — not that a third party accepts
   either.
3. Kanidm `ldap-sync` against this service end to end, in a container, with the
   refresh → delta → delete → rename sequence observed from Kanidm's side. That is
   the product's only real acceptance test; everything above it is plumbing.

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
- [ ] 17. Integration: this **client** over **LDAPS and StartTLS against a real OpenLDAP** (Testcontainers, `@Tag("integration")`) — server cert + CA trust, hostname verification on, `trustAll` off. Today the real-server suites drive `ldapsearch`, not `ldapConnect`, so the client tunnel has never met a third-party TLS peer.

### TLS task log (2026-12-04)

The tunnel was adapted to `pw.binom.tls` 0.1.0 (`SSLContext.client/server`, `SSLSession`
with `writeApp`/`readApp`/`writeNet`/`readNet`, StartTLS per RFC 4511 §4.14), and two
concurrency defects were fixed beneath it: a session use-after-free on native (the guards
read `sessionReleased` outside the lock) and reordered/aborted egress on every platform —
see *TLS verification* above. Evidence: `TlsTransportTest` 30/30 green iterations on the
patched tree against 5/30 failures on `9a7426d`, where the peer never answers at all;
`./gradlew check` (JVM + linuxX64 + ktlint + detekt) green. Native TLS tests do execute
here — `TlsTransportTest` passes under `linuxX64Test` against the self-built OpenSSL.

**2026-12-05: migrated to `pw.binom:tls` 0.1.1.** Release 0.1.1 renamed the package
`pw.binom.tls.socket` → `pw.binom.tls` and moved the kotlinx-io layer into a separate
`pw.binom:tls-connector` artifact (package `pw.binom.tls.connector`). Imports updated in
seven files, `tls-connector` added as a `kldap-client` `commonTest` dependency (only the
mock LDAPS peer uses `tlsServer`), and the now-redundant non-exhaustive-`when` guard around
`SSLSession.State` dropped from the tunnel. Call sites are unchanged: the 0.1.1 core keeps
the same `SSLContext` / `SSLSession` signatures. Verified green on JVM (267 tests) and
linuxX64 (259 tests), ktlint + detekt clean. See CHANGELOG for the hostname-verification
note.

## License

Apache License 2.0.