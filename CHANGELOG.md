# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
- `:kldap-ldap-sync-service` (JVM): a standalone LDAPS/StartTLS directory service over
  one SQLite file, intended to front Kanidm and feed its `ldap-sync`. JSON config with
  `--check-config`/`--generate-config`/`--hash-password`, PBKDF2-HMAC-SHA256
  `userPassword`, deny-by-default access policy with hidden attributes, and RFC 4533
  sync served from the change journal (`MODIFICATIONS_AS_ADD`, the phrasing the Rust
  `ldap3` consumer reads). See *The directory service* in the README.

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
- `pw.binom:tls` 0.1.0 → 0.1.1, and the dependency split in two artifacts accordingly.
  The 0.1.1 release renamed the package `pw.binom.tls.socket` → `pw.binom.tls` (core) and
  moved the kotlinx-io layer (`tlsConnect`/`tlsServer`, `TlsConnection`) into a new
  `pw.binom:tls-connector` artifact with package `pw.binom.tls.connector`. Only
  `TlsTransportTest` reaches for the connector layer (as a mock LDAPS peer), so
  `tls-connector` is a `commonTest` dependency of `kldap-client`; production code uses the
  core `SSLSession` state machine only and changed imports but no call sites — the
  signatures (`clientSession`/`serverSession`, `writeApp`/`readApp`/`writeNet`/`readNet`)
  are unchanged. 0.1.1 also enables hostname verification by default in `SSLContext.client`;
  `LdapConnect` already passes `verifyHostname = !trustAll` explicitly, and the tunnel's
  sessions get the check from the engine itself (JSSE endpoint identification on JVM,
  `SSL_set1_host` on native), so behavior against real servers is stricter in the right way.
