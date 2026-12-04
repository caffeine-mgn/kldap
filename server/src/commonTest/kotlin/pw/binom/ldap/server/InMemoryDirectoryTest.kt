package pw.binom.ldap.server

import pw.binom.ldap.protocol.ChangeOperation
import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.Modification
import pw.binom.ldap.protocol.PartialAttribute
import pw.binom.ldap.protocol.ResultCode
import pw.binom.ldap.protocol.SearchScope
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Unit tests for [InMemoryDirectory]: the reference semantics every [LdapDirectory]
 * implementation is expected to follow.
 */
class InMemoryDirectoryTest {

    private fun dir(): InMemoryDirectory = InMemoryDirectory()
        .put(
            "dc=example,dc=org",
            "objectClass" to listOf("top", "domain"),
            "dc" to listOf("example"),
        ).put(
            "uid=alice,dc=example,dc=org",
            "objectClass" to listOf("top", "person", "inetOrgPerson"),
            "uid" to listOf("alice"),
            "sn" to listOf("Anderson"),
            "cn" to listOf("Alice Anderson"),
            "userPassword" to listOf("secret"),
        ).put(
            "uid=bob,dc=example,dc=org",
            "objectClass" to listOf("top", "person"),
            "uid" to listOf("bob"),
            "sn" to listOf("Miller"),
        ).put(
            "ou=people,dc=example,dc=org",
            "objectClass" to listOf("top", "organizationalUnit"),
            "ou" to listOf("people"),
        )

    @Test
    fun bindAnonymousAccepted() {
        assertEquals(ResultCode.SUCCESS, dir().bindSync("").code)
    }

    @Test
    fun bindChecksUserPassword() {
        val d = dir()
        assertEquals(ResultCode.SUCCESS, d.bindSync("uid=alice,dc=example,dc=org", "secret").code)
        assertEquals(ResultCode.INVALID_CREDENTIALS, d.bindSync("uid=alice,dc=example,dc=org", "wrong").code)
    }

    @Test
    fun setPasswordOverridesAttribute() {
        val d = dir().setPassword("uid=alice,dc=example,dc=org", "hunter2")
        assertEquals(ResultCode.SUCCESS, d.bindSync("uid=alice,dc=example,dc=org", "hunter2").code)
        assertEquals(ResultCode.INVALID_CREDENTIALS, d.bindSync("uid=alice,dc=example,dc=org", "secret").code)
    }

    @Test
    fun bindUnknownDnFails() {
        assertEquals(ResultCode.NO_SUCH_OBJECT, dir()
            .bindSync("uid= nobody ,dc=example,dc=org".replace(" ", ""), "x")
            .code)
    }

    @Test
    fun searchBaseScopeReturnsOnlyBase() {
        val r = dir().searchSync("dc=example,dc=org", SearchScope.BASE_OBJECT, LdapFilter.present("dc"))
        assertEquals(1, r.entries.size)
        assertEquals("dc=example,dc=org", r.entries.single().dn)
    }

    @Test
    fun searchSubtreeFindsEverythingMatching() {
        val r = dir().searchSync("dc=example,dc=org", SearchScope.WHOLE_SUBTREE, LdapFilter.present("objectClass"))
        assertEquals(4, r.entries.size)
    }

    @Test
    fun searchOneLevelExcludesDeeper() {
        val r = dir().searchSync("dc=example,dc=org", SearchScope.SINGLE_LEVEL, LdapFilter.present("objectClass"))
        assertEquals(3, r.entries.size) // base's direct children only: alice, bob, ou
    }

    @Test
    fun searchEqualityIsCaseInsensitive() {
        val r = dir().searchSync("dc=example,dc=org", SearchScope.WHOLE_SUBTREE, LdapFilter.eq("UID", "ALICE"))
        assertEquals(1, r.entries.size)
        assertEquals("uid=alice,dc=example,dc=org", r.entries.single().dn)
    }

    @Test
    fun searchSubstringInitialAnyFinal() {
        val d = dir()
        val f = LdapFilter.Substring("cn", initial = "ali", any = listOf("and"), final = "son")
        assertEquals(1, d.searchSync("dc=example,dc=org", SearchScope.WHOLE_SUBTREE, f).entries.size)
    }

    @Test
    fun searchUnknownBaseIsNoSuchObject() {
        assertEquals(
            ResultCode.NO_SUCH_OBJECT,
            dir().searchSync("dc=nope,dc=org", SearchScope.WHOLE_SUBTREE, LdapFilter.present("objectClass")).code,
        )
    }

    @Test
    fun searchSizeLimitTruncates() {
        val r = dir()
            .searchSync(
                "dc=example,dc=org",
                SearchScope.WHOLE_SUBTREE,
                LdapFilter.present("objectClass"),
                sizeLimit = 2,
            )
        assertEquals(2, r.entries.size)
    }

    @Test
    fun attributeProjectionKeepsOnlyRequested() {
        val r = dir().searchSync(
            "dc=example,dc=org",
            SearchScope.WHOLE_SUBTREE,
            LdapFilter.eq("uid", "alice"),
            attributes = listOf("sn"),
        )
        val attrs = r.entries
            .single()
            .attributes
            .map { it.type.lowercase() }
        assertEquals(listOf("sn"), attrs)
    }

    @Test
    fun addThenFind() {
        val d = dir()
        val res = d.addSync(
            "uid=carol,dc=example,dc=org",
            listOf(
                PartialAttribute("objectClass", listOf("top", "person").map { it.encodeToByteArray() }),
                PartialAttribute("uid", listOf("carol".encodeToByteArray())),
            ),
        )
        assertEquals(ResultCode.SUCCESS, res.code)
        assertEquals(1, d
            .searchSync("dc=example,dc=org", SearchScope.WHOLE_SUBTREE, LdapFilter.eq("uid", "carol"))
            .entries.size)
    }

    @Test
    fun addExistingFails() {
        val res = dir().addSync("uid=alice,dc=example,dc=org", emptyList())
        assertEquals(ResultCode.ENTRY_ALREADY_EXISTS, res.code)
    }

    @Test
    fun modifyReplaceAndAddValue() {
        val d = dir()
        val ok = d.modifySync(
            "uid=alice,dc=example,dc=org",
            listOf(
                Modification(ChangeOperation.REPLACE, PartialAttribute("sn", listOf("Andersson".encodeToByteArray()))),
                Modification(ChangeOperation.ADD, PartialAttribute("mail", listOf("a@x".encodeToByteArray()))),
            ),
        )
        assertEquals(ResultCode.SUCCESS, ok.code)
        val e = d.findSync("uid=alice,dc=example,dc=org")!!
        assertEquals("Andersson", e.firstString("sn"))
        assertEquals("a@x", e.firstString("mail"))
    }

    @Test
    fun modifyAddDuplicateFails() {
        val res = dir().modifySync(
            "uid=alice,dc=example,dc=org",
            listOf(Modification(ChangeOperation.ADD, PartialAttribute("uid", listOf("alice".encodeToByteArray())))),
        )
        assertEquals(ResultCode.ATTRIBUTE_OR_VALUE_EXISTS, res.code)
    }

    @Test
    fun modifyDeleteValuesAndWholeAttribute() {
        val d = dir()
        // no value matches -> NO_SUCH_ATTRIBUTE
        assertEquals(
            ResultCode.NO_SUCH_ATTRIBUTE,
            d
                .modifySync(
                    "uid=alice,dc=example,dc=org",
                    listOf(
                        Modification(
                            ChangeOperation.DELETE,
                            PartialAttribute("sn", listOf("nope".encodeToByteArray())),
                        ),
                    ),
                ).code,
        )
        // delete the whole attribute
        val ok = d.modifySync(
            "uid=alice,dc=example,dc=org",
            listOf(Modification(ChangeOperation.DELETE, PartialAttribute("sn", emptyList()))),
        )
        assertEquals(ResultCode.SUCCESS, ok.code)
        assertNull(d.findSync("uid=alice,dc=example,dc=org")!!.attributeOrNull("sn"))
    }

    @Test
    fun deleteLeafThenNonLeafRules() {
        val d = dir()
        assertEquals(
            ResultCode.NOT_ALLOWED_ON_NON_LEAF,
            d.deleteSync("dc=example,dc=org").code,
        ) // it has children
        assertEquals(ResultCode.SUCCESS, d.deleteSync("uid=bob,dc=example,dc=org").code)
        assertNull(d.findSync("uid=bob,dc=example,dc=org"))
    }

    @Test
    fun modifyDnRenamesAndCarriesRdnAttribute() {
        val d = dir()
        val res = d.modifyDnSync("uid=bob,dc=example,dc=org", "uid=bobby", deleteOldRdn = true, newSuperior = null)
        assertEquals(ResultCode.SUCCESS, res.code)
        assertNull(d.findSync("uid=bob,dc=example,dc=org"))
        val moved = d.findSync("uid=bobby,dc=example,dc=org")
        assertNotNull(moved)
        assertEquals("bobby", moved.firstString("uid"))
        assertEquals("Miller", moved.firstString("sn")) // other attributes survive
    }

    @Test
    fun modifyDnToNewSuperior() {
        val d = dir()
        assertEquals(
            ResultCode.SUCCESS,
            d.modifyDnSync("uid=alice,dc=example,dc=org", "uid=alice", true, "ou=people,dc=example,dc=org").code,
        )
        assertNotNull(d.findSync("uid=alice,ou=people,dc=example,dc=org"))
    }

    @Test
    fun compareTrueFalseAndMissing() {
        val d = dir()
        assertEquals(ResultCode.COMPARE_TRUE, d
            .compareSync("uid=alice,dc=example,dc=org", "sn", "Anderson".encodeToByteArray())
            .code)
        assertEquals(ResultCode.COMPARE_FALSE, d
            .compareSync("uid=alice,dc=example,dc=org", "sn", "Nope".encodeToByteArray())
            .code)
        assertEquals(ResultCode.NO_SUCH_OBJECT, d.compareSync("uid=ghost,dc=example,dc=org", "sn", ByteArray(0)).code)
    }

    @Test
    fun dnMatchingIsCaseInsensitiveForOperations() {
        val d = dir()
        assertNotNull(d.findSync("UID=Alice,DC=Example,DC=ORG"))
    }

    @Test
    fun applyChangeReplaceOnMissingAttributeAddsIt() {
        val outcome = LdapDirectory.applyChange(
            emptyList(),
            Modification(ChangeOperation.REPLACE, PartialAttribute("x", listOf("1".encodeToByteArray()))),
        )
        assertTrue(outcome.changed)
        assertEquals(1, outcome.attributes!!.size)
    }

    @Test
    fun applyChangeDeleteMissingAttributeFails() {
        val outcome = LdapDirectory.applyChange(
            listOf(PartialAttribute("a", emptyList())),
            Modification(ChangeOperation.DELETE, PartialAttribute("b", emptyList())),
        )
        assertEquals(ResultCode.NO_SUCH_ATTRIBUTE, outcome.result.code)
    }
}

// ---- test helpers: the directory API is suspend; unit tests block on it ----

private fun InMemoryDirectory.bindSync(dn: String, password: String = ""): DirectoryResult =
    kotlinx.coroutines.runBlocking { bind(dn, password) }

private fun InMemoryDirectory.searchSync(
    baseDn: String,
    scope: SearchScope,
    filter: LdapFilter,
    attributes: List<String> = emptyList(),
    sizeLimit: Int = 0,
): DirectoryResult = kotlinx.coroutines.runBlocking { search(baseDn, scope, filter, attributes, sizeLimit) }

private fun InMemoryDirectory.addSync(dn: String, attributes: List<PartialAttribute>): DirectoryResult =
    kotlinx.coroutines.runBlocking { add(dn, attributes) }

private fun InMemoryDirectory.modifySync(dn: String, changes: List<Modification>): DirectoryResult =
    kotlinx.coroutines.runBlocking { modify(dn, changes) }

private fun InMemoryDirectory.deleteSync(dn: String): DirectoryResult =
    kotlinx.coroutines.runBlocking { delete(dn) }

private fun InMemoryDirectory.modifyDnSync(
    dn: String,
    newRdn: String,
    deleteOldRdn: Boolean,
    newSuperior: String?,
): DirectoryResult = kotlinx.coroutines.runBlocking { modifyDn(dn, newRdn, deleteOldRdn, newSuperior) }

private fun InMemoryDirectory.compareSync(dn: String, attribute: String, value: ByteArray): DirectoryResult =
    kotlinx.coroutines.runBlocking { compare(dn, attribute, value) }

private fun InMemoryDirectory.findSync(dn: String): LdapEntry? = all().firstOrNull {
    it.dn.equals(dn, ignoreCase = true)
}

private fun LdapEntry.attributeOrNull(name: String): PartialAttribute? =
    attributes.firstOrNull { it.type.equals(name, ignoreCase = true) }
