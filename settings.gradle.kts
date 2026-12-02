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

include(":kldap-client")
project(":kldap-client").projectDir = file("client")

include(":kldap-server")
project(":kldap-server").projectDir = file("server")
