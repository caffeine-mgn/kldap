import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    // No version: the root project already puts the Kotlin Gradle plugin on the build
    // classpath (for `:kldap-core`), and Gradle refuses to re-resolve an artifact that is
    // already there with an unknown version.
    id("org.jetbrains.kotlin.jvm")
    alias(libs.plugins.kotlinx.serialization)
    alias(libs.plugins.ktlint)
    application
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_1_8)
    }
}

// The Kotlin JVM plugin also creates a `compileJava` task, and Gradle refuses to run when
// its target (the launching JDK, 21 here) differs from Kotlin's: an all-Kotlin module still
// has to agree with itself, so the Java end is pinned to the same release the libraries ship.
java {
    sourceCompatibility = JavaVersion.VERSION_1_8
    targetCompatibility = JavaVersion.VERSION_1_8
}

dependencies {
    implementation(project(":kldap-server"))
    implementation(libs.ktor.network)
    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.sqlite.jdbc)

    testImplementation(kotlin("test"))
    testImplementation(project(":kldap-client"))
}

application {
    mainClass.set("pw.binom.ldap.service.MainKt")
}

// `run --args="--config etc/config.json"`, or drive the packaged layout with
// `installDist` and bin/kldap-ldap-sync-service.
tasks.named<JavaExec>("run") {
    // The server binds real ports and reads a config file; a quiet console keeps the
    // LDAP access lines readable.
    standardInput = System.`in`
}

tasks.register<Zip>("distZipCustom") {
    group = "distribution"
    description = "Self-contained jar plus the sample config and TLS key material."
    archiveBaseName.set("kldap-ldap-sync-service")
    from(tasks.named("jar"))
    from("etc") { into("etc") }
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
}
