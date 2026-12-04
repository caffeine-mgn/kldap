plugins {
    alias(libs.plugins.kotlin.multiplatform) apply false
    alias(libs.plugins.dokka) apply false
    alias(libs.plugins.vanniktech.maven.publish) apply false
    alias(libs.plugins.detekt) apply false
    alias(libs.plugins.ktlint) apply false
}

allprojects {
    if (version == "unspecified") {
        version = "0.1.0-SNAPSHOT"
    }
    group = "pw.binom.ldap"

    repositories {
        mavenLocal()
        google()
        mavenCentral()
    }
}

// Two explicit goals, nothing to remember:
//
//   ./gradlew test             every test except the integration suites — no Docker needed
//   ./gradlew integrationTest  only the integration suites (Testcontainers + real OpenLDAP)
//
// A test class joins the second group by carrying the JUnit tag `@Tag("integration")`;
// the ordinary `jvmTest`/`check` exclude that tag, so a plain build never needs a daemon.
val INTEGRATION_TAG = "integration"
val INTEGRATION_TEST_TASK = "jvmIntegrationTest"

val unitTestTask =
    tasks.register("test") {
        group = "verification"
        description = "Runs every test except the tagged integration suites (no Docker required)."
    }

val integrationTestTask =
    tasks.register("integrationTest") {
        group = "verification"
        description = "Runs only the tagged integration suites (Testcontainers: needs Docker/Podman)."
    }

subprojects {
    tasks.withType<org.gradle.api.tasks.testing.Test>().configureEach {
        useJUnitPlatform {
            if (name == INTEGRATION_TEST_TASK) {
                includeTags(INTEGRATION_TAG)
            } else {
                excludeTags(INTEGRATION_TAG)
            }
        }
    }

    // Signing configuration shared by all publications. Properties reach subprojects from a
    // root-level invocation (`./gradlew publishToMavenCentral -PsigningInMemoryKey=...`).
    pluginManager.withPlugin("signing") {
        val useGpg = providers.gradleProperty("signingUseGpg").orNull?.toBoolean() ?: false
        if (useGpg) {
            logger.lifecycle("[signing] Using gpg command-line tool")
            extensions.configure(org.gradle.plugins.signing.SigningExtension::class.java) {
                useGpgCmd()
            }
        }
        val key = providers.gradleProperty("signingInMemoryKey").orNull
        val keyId = providers.gradleProperty("signingInMemoryKeyId").orNull
        val password = providers.gradleProperty("signingInMemoryKeyPassword").orNull
        val isBase64 = providers.gradleProperty("signingInMemoryKeyIsBase64").orNull?.toBoolean() ?: false

        if (key != null && keyId != null && password != null) {
            val decodedKey =
                if (isBase64) {
                    String(java.util.Base64.getDecoder().decode(key))
                } else {
                    key.replace("\\n", "\n")
                }
            logger.lifecycle("[signing] Using in-memory PGP key, length=${decodedKey.length}, isBase64=$isBase64")
            extensions.configure(org.gradle.plugins.signing.SigningExtension::class.java) {
                useInMemoryPgpKeys(decodedKey, keyId, password)
            }
        }
    }
}

// Aggregate the module tasks into the two root goals: `allTests` is the KMP aggregate over
// every runnable target, `jvmIntegrationTest` exists only where it was registered. Done after
// evaluation because discovering these tasks means realizing them, and doing that mid-configuration
// trips Dokka ("Circular evaluation detected"). A lazy `matching {}. configureEach {}` is no good
// either: nothing else depends on `allTests`, so it would never be realized and the root goals
// would quietly run nothing.
gradle.projectsEvaluated {
    subprojects.forEach { subproject ->
        subproject.tasks.findByName("allTests")?.let { allTests ->
            unitTestTask.configure { dependsOn(allTests) }
        }
        subproject.tasks.findByName(INTEGRATION_TEST_TASK)?.let { integration ->
            integrationTestTask.configure { dependsOn(integration) }
        }
    }
}
