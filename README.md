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

With Podman instead of a Docker daemon the socket is configured **once** in
`~/.testcontainers.properties`, so no environment variable has to be remembered at
each invocation:

```properties
docker.host=unix:///run/podman/podman.sock
```

That single key is all it takes: Testcontainers 2.x resolves the host through
`EnvironmentAndSystemPropertyClientProviderStrategy`, and there is **no** `ryuk.disabled`
property any more — the resource reaper is silenced only by the `TESTCONTAINERS_RYUK_DISABLED`
environment variable. It starts and reaps over the Podman socket normally, so it stays on here
and cleans up what a crashed run would otherwise leave behind.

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

Coverage: wire-level LDAPS/StartTLS round-trips and full client-stack E2E against the
embedded server (`TlsTransportTest`, `TlsE2eTest`) run in `./gradlew check` on the
JVM **and on linuxX64** (`TlsTransportTest` is a `commonTest` suite, so the native
OpenSSL path executes too); the tunnel is compiled for every native target. Against a
**real third-party peer** — slapd 2.6 from the Bitnami image, a server this repository
does not write — LDAPS and StartTLS are covered in the `integrationTest` goal by
`OpenLdapTlsIntegrationTest`, including the negative cases (unknown CA, wrong
`serverName`) that must be refused *as TLS failures*. Still not covered: client
certificates (mTLS) and CRL/OCSP — that slapd is configured to ask for neither.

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

## Verification notes

**TLS concurrency.** The tunnel (`core/…/tls/LdapTlsTunnel.kt`) drives `pw.binom.tls`
0.1.0 (`SSLContext.client/server`, `SSLSession` with `writeApp`/`readApp`/`writeNet`/
`readNet`, StartTLS per RFC 4511 §4.14). Two defects were fixed beneath it: a session
use-after-free on native (the guards read `sessionReleased` outside the lock) and
reordered/aborted egress on every platform — see *TLS verification* above. Evidence:
`TlsTransportTest` 30/30 green iterations on the patched tree against 5/30 on the pre-task
one, where the peer never answers at all. `TlsTransportTest` lives in `commonTest`, so the
native handshake executes here on linuxX64 (OpenSSL through the `pw.binom.tls` cinterop
klib).

**Rejected certificates report their reason.** Both negative paths (`TlsE2eTest` against
our server, `OpenLdapTlsIntegrationTest` against slapd) assert `LdapTlsException` with a
non-null `cause`; the pre-fix tree fails exactly there with `EOFException`. The defect is a
race between the failing pump and a reader already suspended in `appIn.awaitContent` — the
reason must be recorded before `fail()` starts closing the channel — so the suite is run
with repetitions rather than once.

**Listener rebind.** `serverCloseReleasesPort` only restarts a server that never accepted a
connection, so no `TIME_WAIT` lands on the port and it passes without `SO_REUSEADDR` too.
`serverCloseReleasesPortAfterServingAConnection` closes an accepted connection and rebinds:
that one fails on the pre-fix tree on linuxX64 with `AddressAlreadyInUseException` and
passes with the option set. Measured on this kernel with raw sockets: without the option an
active server close puts a `TIME_WAIT` on the listener's port and the rebind fails *every* time,
whether or not the accepted socket carried the option — so the flag is necessary, and it is
inherited by accepted sockets precisely so that the `TIME_WAIT` it leaves is a bindable one.
What the flag does *not* buy is immediacy: the kernel releases the old socket asynchronously,
and a bind issued inside that window still sees `TIME_WAIT` or `FIN_WAIT2` (about 2 runs in 25 on
the JVM target). The test therefore retries the rebind within a bound and asserts the port
becomes available, which is the property a restarting server actually depends on.

**Bitnami OpenLDAP container, the quirks that cost time.** `LDAP_ENABLE_TLS=yes` plus
`LDAP_TLS_*` makes the image add `ldaps://:1636/`, so 1636 must be exposed alongside 1389 —
and with `addExposedPort`, because `withExposedPorts` *replaces* the list and silently drops
the plaintext port. slapd runs as uid 1001, so a `600 root:root` key it cannot read kills the
container with exit 80 at "Configuring TLS". The certificate needs a `subjectAltName`: a
CN-only one is rejected by slapd and by the JDK alike. Clients connect to `127.0.0.1`, not
`localhost`, which resolves to `::1` inside the container network while slapd binds IPv4. The
PKI is minted *inside* the container in `/tmp` — the only writable path in the image, since
`/opt/bitnami/openldap` is read-only at runtime and `podman cp` refuses a destination whose
parent directory does not exist.

## License

Apache License 2.0.