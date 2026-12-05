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
            api(libs.kotlinx.io.core)
            api(libs.kotlinx.io.bytestring)
            api(libs.ktor.io)
            api(libs.kotlinx.coroutines.core)
            api(libs.binom.tls)
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
        }
    }
}

detekt {
    config.setFrom(rootProject.file("config/detekt/detekt.yml"))
}

dokka {
    moduleName.set("kldap-core")
}

mavenPublishing {
    publishToMavenCentral(automaticRelease = true)
    signAllPublications()
    coordinates(
        groupId = "pw.binom.ldap",
        artifactId = "kldap-core",
        version = project.version.toString(),
    )
    pom {
        name.set("kldap-core")
        description.set("LDAPv3 protocol core: BER/ASN.1 codec, message framing, TLS tunnel")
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
