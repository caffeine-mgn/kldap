# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-05

First release published to Maven Central. The `0.1.0` tag exists in the repository but was
never published: its CI run died on the listener-rebind test fixed below (`79 tests completed,
1 failed` — `LdapServerTest.serverCloseReleasesPortAfterServingAConnection`).

### Added
- `asn1/` package: ASN.1 BER encoder/decoder (`BerTag`, `BerReader`,
  `BerWriter`, `TagClass`).
- `protocol/` package: full RFC 4511 protocol model (LdapMessage envelope,
  Bind/Search/Modify/Add/Delete/ModifyDN/Compare/Abandon/Unbind,
  LdapFilter sealed class, LdapResult, Authentication, Control,
  SearchScope, DerefAliases, PartialAttribute, ResultCode).
- `transport/` package: TCP + TLS (LDAP/LDAPS/StartTLS) over `ktor-network`
  with `pw.binom:tls`. `LdapConnectionConfig`, `LdapTransport`,
  `ldapConnect()`.
- `connection/` package: `LdapConnection` with message-ID correlation,
  two in-flight registries (single-shot and streaming), `send` /
  `sendNoResponse` / `sendAndStream`. `LdapMessageChannel` for
  streaming BER framing. `LdapEndOfStreamException`.
- `client/` package: high-level `LdapClient` with `bind`, `unbind`,
  `search`, `searchOne`, `searchAll`, `add`, `modify`, `delete`,
  `modifyDn`, `compare`, `abandon`. `LdapResponse` sealed class
  (Ok/Entry/Reference/Done).
- `domain/` package: `Dn` value class, `SearchEntry`, `SearchScope`,
  `FilterBuilder` DSL building `pw.binom.ldap.protocol.LdapFilter`,
  `LdapBindResult`.
- `exception/` package: `LdapException` sealed class with subtypes
  for the most common LDAP result codes (InvalidCredentials,
  NoSuchObject, SizeLimitExceeded, TimeLimitExceeded, Busy,
  Unavailable, UnwillingToPerform, Referral, LdapProtocolException).
- KMP targets: `jvm`, `linuxX64`, `mingwX64`, `macosArm64`, `iosArm64`,
  `iosSimulatorArm64`, `iosX64`.
- Maven publishing via vanniktech-maven-publish (in-memory PGP +
  gpg CLI for CI).
- Detekt + ktlint + Dokka wired up.
- Integration tests via Testcontainers + Bitnami OpenLDAP image, isolated in their
  own `integrationTest` goal (`@Tag("integration")`), so `check` runs without Docker.
- CI/CD: `.github/workflows/release.yml` triggered on tag push.
- RFC 4533 content synchronization: `SyncRequest`/`SyncState`/`SyncDone`/`SyncInfo`
  controls and `LdapUuid` in `kldap-core`; `InMemoryDirectory` as a sync source
  (stable `entryUUID` per entry plus a change journal, `SyncEngineConfig` with
  `STRICT`/`MODIFICATIONS_AS_ADD` phrasing); `syncSearch`/`syncSearchAll` returning
  typed `SyncEvent`s in `kldap-client`. Cross-validated against OpenLDAP's `syncprov`
  (`OpenLdapSyncTest`, tagged into the `integrationTest` goal like the other suites).
- TLS for both directions: StartTLS extended operation (RFC 4511 §4.14) and LDAPS
  on the client, `LdapServerTls`/`ldaps` on the server, with `requireTlsForSimpleBind`
  enforcing RFC 4513 §6.4.1.
- `OpenLdapTlsIntegrationTest`: this client's tunnel against a third-party server — real
  slapd 2.6 (Bitnami image, TLS enabled) over LDAPS and StartTLS, six cases: trusted CA,
  unknown CA, wrong `serverName`. Previously every TLS test talked to code from this
  repository, and the real-server suites drove `ldapsearch` rather than `ldapConnect`. The
  trust anchors are read out of the running container, so the client is pinned to the
  authority slapd's certificate actually chains to.

### Changed
- Integration suites are selected by the JUnit tag `@Tag("integration")` and run via
  `./gradlew integrationTest`. The previous `-Pkldap.integration.enabled=true` property is
  gone: forgetting it silently skipped the suites that guard the wire format, and a
  self-consistent-but-wrong codec is exactly what they catch. `./gradlew test` runs
  everything else and needs no container daemon.
- Testcontainers 1.21.3 → 2.0.5 (modules renamed to the `testcontainers-` prefix). On
  GitHub Actions runners Docker Engine 29 rejects API calls below version 1.44, while
  1.21.x still probes the socket at 1.32; every container then failed to start with
  "Could not find a valid Docker environment" although the daemon was healthy. A
  `slf4j-simple` runtime dependency was added to the JVM test source set of `kldap-client`
  so the detection strategies log what they actually tried.

### Fixed
- The first publish attempt died in Central's validation instead of publishing: the POMs carried
  a name, description, URL and license but no `<developers>` and no `<scm>`, and every one of the
  twelve publications was rejected for it (`Publication pkg:maven/pw.binom.ldap/kldap-core@0.1.1:
  SCM URL is not defined, Developers information is missing`). Both modules now declare them, and
  the `checkPomFile*` tasks validate the same requirement at build time rather than on the server.
- `LdapConnection.send`/`sendAndStream` could await a response that would never arrive: the
  message was published into the in-flight registry without consulting `closed`, so a
  request that registered just after `close()` was invisible to the sweep that fails pending
  sends, and the caller hung on a socket that was already gone. Registration now happens
  under the in-flight lock and refuses when `close()` has run, ordered Dekker-style against
  it (`closed` is set before `close()` takes that lock) — either the request registers and
  gets failed, or it sees `closed` and throws `LdapEndOfStreamException`.
- `LdapServer.start` binds its listener with `SO_REUSEADDR`. Without it a server that
  restarts on the same port loses to the `TIME_WAIT` left by an accepted connection it closed
  itself, and the rebind dies (`BindException` on the JVM, `AddressAlreadyInUseException` on
  native). The JDK supplies this option by default for its own sockets, so the gap was only
  visible on the native targets; `LdapServerTest.serverCloseReleasesPortAfterServingAConnection`
  covers exactly that scenario. The option makes the rebind possible, not immediate: the kernel
  finishes releasing the old socket asynchronously, so the test rebinds within a bounded grace
  period rather than the instant `close()` returns.
- A TLS failure reached the caller as `EOFException: Not enough data available`. The tunnel's
  read pump swallowed every non-cancellation `Throwable` and `fail()` then closed the plaintext
  channel, so the LDAP reader hit end-of-stream and ktor raised EOF: a rejected certificate was
  indistinguishable from a dropped connection. Each pump now records its first failure, and while
  one is pending the public `input` keeps `isClosedForRead == false`, so reads route into
  `awaitContent` and raise `LdapTlsException` with the engine error as `cause`. `appIn` is still
  closed *cleanly* on purpose — `close(cause)` would discard plaintext already unwrapped, and a
  reply that arrived just before the failure would vanish.
