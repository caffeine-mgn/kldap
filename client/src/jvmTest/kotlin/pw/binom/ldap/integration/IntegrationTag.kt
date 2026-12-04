package pw.binom.ldap.integration

/**
 * JUnit tag that marks a suite as an integration test: it talks to a container rather than to
 * an in-process peer, so it needs a Docker/Podman daemon.
 *
 * The root build script filters on this value in both directions — `jvmIntegrationTest` runs
 * tagged suites only, `jvmTest` (and therefore `check`) excludes them. Two explicit goals, no
 * properties to remember. Keep the literal in sync with `INTEGRATION_TAG` in `build.gradle.kts`.
 */
const val INTEGRATION_TAG = "integration"
