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
            // E2E TLS tests drive the embedded server as the peer.
            implementation(project(":kldap-server"))
        }
    }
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
    }
}
