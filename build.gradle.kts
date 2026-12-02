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

subprojects {
    // Integration tests (jvmTest/*) are JUnit 5 based and gated behind a system property so
    // a plain `check` never depends on Docker. Forward the Gradle property of the same name
    // to the test JVM: ./gradlew :kldap-client:jvmTest -Pkldap.integration.enabled=true
    tasks.withType<org.gradle.api.tasks.testing.Test>().configureEach {
        useJUnitPlatform()
        providers.gradleProperty("kldap.integration.enabled")
            .orNull
            ?.let { systemProperty("kldap.integration.enabled", it) }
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
