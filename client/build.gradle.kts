import org.gradle.api.tasks.testing.Test
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.konan.target.HostManager

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.dokka)
    alias(libs.plugins.vanniktech.maven.publish)
    alias(libs.plugins.detekt)
    alias(libs.plugins.ktlint)
}

kotlin {
    jvm {
        compilerOptions.jvmTarget.set(JvmTarget.JVM_1_8)
    }
    linuxX64()
    mingwX64()
    if (HostManager.hostIsMac) {
        macosArm64()
        iosArm64()
        iosSimulatorArm64()
        iosX64()
    }

    sourceSets {
        commonMain.dependencies {
            api(project(":kldap-core"))
            api(libs.ktor.network)
            implementation(libs.kotlinx.atomicfu)
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
        }
        jvmTest.dependencies {
            implementation(kotlin("test"))
            implementation(libs.testcontainers.junit)
            implementation(libs.junit.jupiter)
            // Testcontainers logs over SLF4J. Without a binding the Docker-detection strategies
            // stay silent, and a CI failure then leaves you guessing which socket was tried.
            // Runtime-only and jvmTest-only: this is diagnostics for the container suites alone.
            runtimeOnly(libs.slf4j.simple)
            // E2E TLS tests drive the embedded server as the peer.
            implementation(project(":kldap-server"))
        }
    }
}

// Second explicit goal: the integration suites only. Same classes and same classpath as
// `jvmTest`, differing solely by the JUnit tag filter (see the root build script) — so it is
// deliberately not part of `check`.
//
// The classpath is read through a bare provider rather than `jvmTestTask.map {}`: the latter
// makes Gradle infer a dependency on the `jvmTest` task itself, so `integrationTest` would have
// run every unit test first and failed on one before reaching the container suites. Compiling
// the tests is the only real prerequisite.
val jvmTestTask = tasks.named<Test>("jvmTest")
val jvmTestClassesTask = tasks.named("jvmTestClasses")

val jvmIntegrationTest by tasks.registering(Test::class) {
    description = "Runs the tagged integration suites against a real OpenLDAP (needs Docker/Podman)."
    group = "verification"
    dependsOn(jvmTestClassesTask)
    testClassesDirs = files(providers.provider { jvmTestTask.get().testClassesDirs })
    classpath = files(providers.provider { jvmTestTask.get().classpath })
    shouldRunAfter(jvmTestTask)
}

detekt {
    config.setFrom(rootProject.file("config/detekt/detekt.yml"))
}

dokka {
    moduleName.set("kldap-client")
}

mavenPublishing {
    publishToMavenCentral(automaticRelease = true)
    signAllPublications()
    coordinates(
        groupId = "pw.binom.ldap",
        artifactId = "kldap-client",
        version = project.version.toString(),
    )
    pom {
        name.set("kldap-client")
        description.set("Kotlin Multiplatform LDAP client")
        url.set("https://github.com/caffeine-mgn/kldap")
        licenses {
            license {
                name.set("The Apache License, Version 2.0")
                url.set("http://www.apache.org/licenses/LICENSE-2.0.txt")
            }
        }
        developers {
            developer {
                id.set("caffeine-mgn")
                name.set("Subochev Alexey")
                email.set("caffeine.mgn@gmail.com")
                url.set("https://github.com/caffeine-mgn")
                organization.set("Binom")
                organizationUrl.set("https://binom.pw")
            }
        }
        scm {
            connection.set("scm:git:https://github.com/caffeine-mgn/kldap.git")
            developerConnection.set("scm:git:ssh://git@github.com/caffeine-mgn/kldap.git")
            url.set("https://github.com/caffeine-mgn/kldap")
        }
    }
}
