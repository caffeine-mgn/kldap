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

Transport-level failures are a different family: `LdapEndOfStreamException` (a plain
`RuntimeException`, not an `LdapException`) means the connection died or was closed while a
request was outstanding. In particular a request that races `LdapConnection.close()` raises
it rather than waiting for a response the closed connection can never deliver — `send()`
either gets its reply or fails, it cannot hang.

## Build

```bash
./gradlew check            # jvm + linuxX64 tests + ktlint
./gradlew detekt           # static analysis (not wired into `check`)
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
- **Failures reach the caller as failures, not as EOF.** A pump records its first
  failure in `pumpFailure` and the public `input` is a facade over `appIn`: while a
  failure is pending, `isClosedForRead` stays `false`, so ktor's reads route into
  `awaitContent` and raise `LdapTlsException` whose `cause` is the original engine error
  (`SSLHandshakeException`, `TLSHandshakeException`, …). `appIn` itself is closed
  *cleanly*, because `close(cause)` makes ktor discard plaintext that was already
  unwrapped. A rejected certificate or a wrong `serverName` therefore names its reason
  instead of looking like a dropped connection.

Coverage today: wire-level LDAPS/StartTLS round-trips and full client-stack E2E against
the embedded server (`TlsTransportTest`, `TlsE2eTest`) run in `./gradlew check` on the
JVM **and on linuxX64** (`TlsTransportTest` is a `commonTest` suite, so the native
OpenSSL path executes too); the tunnel is compiled for every native target. Against a
**real** OpenLDAP the TLS path is exercised only through `ldapsearch` (the RFC 4533 sync
suites). A manual run of this client against real slapd 2.6.10 over LDAPS and StartTLS
succeeded (bind + search, CA trust and hostname verification on), but it is not a
committed test — see the open tasks below.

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
- [x] 17. Integration: this **client** over **LDAPS and StartTLS against a real OpenLDAP** (Testcontainers, `@Tag("integration")`) — server cert + CA trust, hostname verification on, `trustAll` off. Previously the real-server suites drove `ldapsearch`, not `ldapConnect`, so the client tunnel had never met a third-party TLS peer; `OpenLdapTlsIntegrationTest` is that peer — six cases, LDAPS and StartTLS × {trusted CA, untrusted CA, wrong `serverName`}, each doing bind + add + two searches so real request/response traffic crosses the tunnel rather than the handshake alone. The negative cases assert `LdapTlsException` with a non-null `cause`, i.e. they hold the point of item 18 against a server we do not control. The trust anchors are read **out of the running container** (`cat` over `execInContainer`, PEM→DER), so the client is pinned to the authority slapd actually chains to instead of a lookalike built on the host; `withTls` provisions a throwaway two-CA PKI in `/tmp`, which is the only writable path in the image. Container notes that cost time: `LDAP_ENABLE_TLS=yes` plus `LDAP_TLS_*` makes the image add `ldaps://:1636/`, so 1636 must be exposed alongside 1389; slapd runs as uid 1001, so a `600 root:root` key it cannot read kills the container with exit 80 at "Configuring TLS"; the certificate needs a `subjectAltName` (`CN` alone is rejected by slapd and by the JDK); connect to `127.0.0.1`, not `localhost`, which resolves to `::1` inside the container while slapd listens on IPv4.
- [x] 18. TLS failures no longer surface as a bare `java.io.EOFException`. `LdapTlsTunnel.pumpRead` used to swallow every non-cancellation `Throwable` (the `catch` around the read loop) and `fail()` closed `appOut`, so the LDAP reader hit EOF and ktor's `ByteChannel` raised `EOFException: Not enough data available` — the real cause, including a rejected certificate, never reached the caller. Now each pump records its first failure in `pumpFailure`, and the tunnel's public `input` is a facade over `appIn`: while a failure is pending it keeps `isClosedForRead == false`, so ktor's reads (`readAvailable`, `readByte`, …) route into `awaitContent`, which raises `LdapTlsException` with the original cause as a `cause`. `appIn` is still closed *cleanly* on purpose — `close(cause)` makes ktor discard plaintext already unwrapped, and a reply that arrived just before the failure would vanish. Evidence: `TlsE2eTest` now covers both refusals (untrusted chain, wrong `serverName`) and asserts `LdapTlsException` with a non-null `cause`; the pre-fix tree fails exactly at that assert with `EOFException`, the patched one passes, and 10 forced repetitions of the suite are needed because the defect is a race between the failing pump and a reader already suspended in `appIn.awaitContent` (the reason must be recorded before `fail()` starts closing the channel).

### TLS task log (2026-12-04)

The tunnel was adapted to `pw.binom.tls` 0.1.0 (`SSLContext.client/server`, `SSLSession`
with `writeApp`/`readApp`/`writeNet`/`readNet`, StartTLS per RFC 4511 §4.14), and two
concurrency defects were fixed beneath it: a session use-after-free on native (the guards
read `sessionReleased` outside the lock) and reordered/aborted egress on every platform —
see *TLS verification* above. Evidence: `TlsTransportTest` 30/30 green iterations on the
patched tree against 5/30 failures on `9a7426d`, where the peer never answers at all;
`./gradlew check` (JVM + linuxX64 tests + ktlint) and `detekt` green. `TlsTransportTest` lives in
`commonTest`, so the native handshake does run here (linuxX64, OpenSSL through the `pw.binom.tls`
cinterop klib) — the claim that it did not was wrong. What is still *not* covered is a third-party
peer: every TLS test here talks to our own code on the other end.

That gap was probed by hand against `bitnamilegacy/openldap:2.6.10` with TLS on: `ldapConnect`
succeeded over LDAPS and over StartTLS with `trustedCaCertificates` set and hostname verification
active, and rejected both an unknown CA and a wrong `serverName`. The same run exposed task 18 —
both negative cases reached the caller as `EOFException`, not as a TLS error.

The listener rebind fix carries its own evidence: `serverCloseReleasesPort` only restarts a
server that never accepted a connection, so no `TIME_WAIT` ever lands on the port and it passes
without `SO_REUSEADDR` too. `serverCloseReleasesPortAfterServingAConnection` closes a connection
the server accepted and then rebinds, which fails on the pre-task tree on linuxX64
(`AddressAlreadyInUseException`) and passes with the option set.

## License

Apache License 2.0.