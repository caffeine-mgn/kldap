pluginManagement {
    repositories {
        mavenLocal()
        gradlePluginPortal()
        google()
        mavenCentral()
    }
}

rootProject.name = "kldap"

include(":kldap-core")
project(":kldap-core").projectDir = file("core")

// The runnable LDAP server: kldap as a standalone service, for kanidm's ldap-sync
// and for anyone who wants a directory without writing Kotlin. JVM only — it is an
// application, not a library, so no reason to pay for seven targets.
include(":kldap-ldap-sync-service")
project(":kldap-ldap-sync-service").projectDir = file("service")

include(":kldap-client")
project(":kldap-client").projectDir = file("client")

include(":kldap-server")
project(":kldap-server").projectDir = file("server")
