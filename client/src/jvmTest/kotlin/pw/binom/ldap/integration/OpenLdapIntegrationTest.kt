package pw.binom.ldap.integration

import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import pw.binom.ldap.client.LdapClient
import pw.binom.ldap.client.firstString
import pw.binom.ldap.protocol.Authentication
import pw.binom.ldap.protocol.PartialAttribute
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope
import pw.binom.ldap.transport.LdapConnectionConfig
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * End-to-end tests against a real OpenLDAP server (bitnamilegacy image).
 *
 * Tagged `integration`: runs under `./gradlew integrationTest`, skipped by a plain `check`.
 * Docker or Podman must be running; the first run pulls
 * `bitnamilegacy/openldap:2.6.10-debian-12-r4` (~100 MB).
 */
@Tag(INTEGRATION_TAG)
class OpenLdapIntegrationTest {

    @Test
    fun bindAsAdmin() = runBlocking {
        OpenLdapContainer.started().use { ldap ->
            val client = LdapClient.connect(
                LdapConnectionConfig().apply {
                    host = ldap.containerHost
                    port = ldap.ldapPort
                },
            )
            try {
                val result = client.bind(ldap.adminDn, Authentication.Simple(ldap.adminPassword))
                assertTrue(result.resultCode() == ResultCode.SUCCESS)
            } finally {
                client.close()
            }
        }
    }

    @Test
    fun bindInvalidCredentials() = runBlocking {
        OpenLdapContainer.started().use { ldap ->
            val client = LdapClient.connect(
                LdapConnectionConfig().apply {
                    host = ldap.containerHost
                    port = ldap.ldapPort
                },
            )
            try {
                val result = client.bind(ldap.adminDn, Authentication.Simple("wrong"))
                assertEquals(ResultCode.INVALID_CREDENTIALS, result.resultCode())
            } finally {
                client.close()
            }
        }
    }

    @Test
    fun addAndSearchUser() = runBlocking {
        OpenLdapContainer.started().use { ldap ->
            val client = LdapClient.connect(
                LdapConnectionConfig().apply {
                    host = ldap.containerHost
                    port = ldap.ldapPort
                },
            )
            try {
                client.bind(ldap.adminDn, Authentication.Simple(ldap.adminPassword))

                val addResult = client.add(
                    dn = ldap.testUserDn,
                    attributes = listOf(
                        PartialAttribute("objectClass", listOf(
                            "inetOrgPerson".encodeToByteArray(),
                            "organizationalPerson".encodeToByteArray(),
                            "person".encodeToByteArray(),
                            "top".encodeToByteArray(),
                        )),
                        PartialAttribute("cn", listOf("Test User".encodeToByteArray())),
                        PartialAttribute("sn", listOf("User".encodeToByteArray())),
                        PartialAttribute("uid", listOf(ldap.uniqueSuffix.encodeToByteArray())),
                    ),
                )
                assertEquals(ResultCode.SUCCESS, addResult.resultCode())

                val found = client.searchOne(
                    baseDn = ldap.usersBaseDn,
                    scope = SearchScope.WHOLE_SUBTREE,
                    filter = pw.binom.ldap.protocol.LdapFilter.EqualityMatch(
                        "uid",
                        ldap.uniqueSuffix.encodeToByteArray(),
                    ),
                )
                assertNotNull(found)
                assertEquals(ldap.testUserDn, found.op.objectName)
                assertEquals("Test User", found.op.firstString("cn"))
            } finally {
                client.close()
            }
        }
    }
}
