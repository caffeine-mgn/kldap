package pw.binom.ldap.domain.control

import pw.binom.ldap.domain.LdapUuid
import pw.binom.ldap.protocol.Control
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Wire-format tests of RFC 4533 controls. Golden bytes are hand-derived from
 * the BER layout in RFC 4533 §2.2-§2.5 and cross-checked against the lber
 * structures the `ldap3` crate (kanidm-ldap-sync) emits.
 */
class ContentSyncTest {
    private fun hex(
        b: ByteArray,
    ): String = b.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }

    private fun unhex(
        s: String,
    ): ByteArray {
        val clean = s.replace(" ", "")
        return ByteArray(clean.length / 2) { clean.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }

    // ---- §2.2 Sync Request Control ------------------------------------------

    @Test
    fun syncRequestGoldenBytes() {
        // SEQUENCE { ENUMERATED 1 } => 30 06 0A 01 01 04 01 03? no: cookie absent.
        // Actual: 30 06 0A 01 01 ...  length = 1(tag)+1(len)+1(val) = 3 for the enum
        //   + 1+1+1 = 3 for the OCTET STRING? cookie is null here, so SEQUENCE len = 3.
        val bytes = SyncRequest(SyncRequestMode.REFRESH_ONLY).encode()
        assertEquals("30030a01 01".replace(" ", ""), hex(bytes))

        // With a cookie: SEQUENCE { ENUM 1, OCTET "xy" }
        val withCookie =
            SyncRequest(SyncRequestMode.REFRESH_ONLY, cookie = byteArrayOf('x'.code.toByte(), 'y'.code.toByte()))
        // 0a 01 01 | 04 02 78 79  => len = 3 + 4 = 7 => 30 07 ...
        assertEquals("30070a01010402 7879".replace(" ", ""), hex(withCookie.encode()))

        // reloadHint true adds 01 01 FF
        val hint = SyncRequest(SyncRequestMode.REFRESH_AND_PERSIST, reloadHint = true)
        // 0a 01 03 | 01 01 ff => len 6 => 30 06
        assertEquals("30060a01030101ff", hex(hint.encode()))
    }

    @Test
    fun syncRequestRoundTrips() {
        val cases = listOf(
            SyncRequest(SyncRequestMode.REFRESH_ONLY),
            SyncRequest(SyncRequestMode.REFRESH_AND_PERSIST),
            SyncRequest(SyncRequestMode.REFRESH_ONLY, cookie = byteArrayOf(1, 2, 3, 4)),
            SyncRequest(SyncRequestMode.REFRESH_AND_PERSIST, cookie = ByteArray(64) { it.toByte() }, reloadHint = true),
        )
        for (c in cases) {
            assertEquals(c, SyncRequest.parse(c.encode()), "round trip of $c")
        }
    }

    @Test
    fun syncRequestFromControls() {
        val req = SyncRequest(SyncRequestMode.REFRESH_ONLY, cookie = byteArrayOf(9))
        val controls = listOf(Control(SyncRequest.OID, true, req.encode()))
        assertEquals(req, SyncRequest.fromControls(controls))
        assertNull(SyncRequest.fromControls(listOf(Control("1.2.3", false, byteArrayOf()))))
    }

    @Test
    fun syncRequestRejectsGarbage() {
        assertFailsWith<IllegalArgumentException> { SyncRequest.parse(ByteArray(0)) }
        // No mode element at all.
        assertFailsWith<IllegalArgumentException> { SyncRequest.parse(unhex("300204 00")) }
        // Unknown mode value (2 is reserved by the RFC).
        assertFailsWith<IllegalArgumentException> { SyncRequest.parse(unhex("30030a01 02")) }
        // INTEGER instead of ENUMERATED is tolerated (identical content, lber quirks).
        assertEquals(
            SyncRequest(SyncRequestMode.REFRESH_ONLY),
            SyncRequest.parse(unhex("30030201 01")),
        )
    }

    // ---- §2.3 Sync State Control --------------------------------------------

    private val uuid = LdapUuid.parse("ac60034b-3498-11ed-a50d-919b4b1a5ec0")

    @Test
    fun syncStateGoldenBytes() {
        // SEQUENCE { ENUM 1 (add), OCTET STRING (16 raw bytes) }
        // content = 3 (enum) + 18 (octet string) = 21 = 0x15
        val bytes = SyncState(SyncStateType.ADD, uuid).encode()
        assertEquals("30150a01010410ac60034b349811eda50d919b4b1a5ec0", hex(bytes))

        // state delete (3) changes only the enumerated content byte.
        assertEquals(
            "30150a01030410ac60034b349811eda50d919b4b1a5ec0",
            hex(SyncState(SyncStateType.DELETE, uuid).encode()),
        )

        // The UUID travels as 16 raw octets, not as 36 text bytes.
        assertEquals(23, bytes.size, "tag(1) + len(1) + 21 content")
    }

    @Test
    fun syncStateRoundTrips() {
        for (s in SyncStateType.entries) {
            val state = SyncState(s, uuid)
            assertEquals(state, SyncState.parse(state.encode()), "state $s")
            val withCookie = SyncState(s, uuid, cookie = byteArrayOf(7, 7))
            assertEquals(withCookie, SyncState.parse(withCookie.encode()), "state $s with cookie")
        }
    }

    @Test
    fun syncStateFromControls() {
        val state = SyncState(SyncStateType.MODIFY, uuid)
        val entryControls = listOf(Control(SyncState.OID, false, state.encode()))
        assertEquals(state, SyncState.fromControls(entryControls))
        assertNull(SyncState.fromControls(emptyList()))
    }

    @Test
    fun syncStateRequiresUuid() {
        // SEQUENCE { ENUM 1 } with no UUID
        assertFailsWith<IllegalArgumentException> { SyncState.parse(unhex("30030a0101")) }
    }

    // ---- §2.4 Sync Done Control ---------------------------------------------

    @Test
    fun syncDoneGoldenAndRoundTrip() {
        // SEQUENCE { OCTET "abc" } => 30 05 04 03 616263
        assertEquals("300504036162 63".replace(" ", ""), hex(SyncDone(cookie = byteArrayOf(0x61, 0x62, 0x63)).encode()))
        // refreshDeletes true => 30 08 04 03 abc 01 01 ff
        val d = SyncDone(cookie = byteArrayOf(0x61, 0x62, 0x63), refreshDeletes = true)
        assertEquals("3008040361626301 01ff".replace(" ", ""), hex(d.encode()))
        assertEquals(d, SyncDone.parse(d.encode()))
        // Empty value parses to defaults (control carried with no payload).
        assertEquals(SyncDone(), SyncDone.parse(ByteArray(0)))
        val ctl = listOf(Control(SyncDone.OID, false, null))
        assertEquals(SyncDone(), SyncDone.fromControls(ctl))
    }

    // ---- §2.5 Sync Info Message ---------------------------------------------

    @Test
    fun newCookieIsPrimitiveContextZero() {
        // newcookie [0] syncCookie — primitive context tag 0x80, then length, then bytes
        val bytes = SyncInfo.NewCookie(byteArrayOf(1, 2, 3)).encode()
        assertEquals("8003010203", hex(bytes))
        val parsed = SyncInfo.parse(bytes) as SyncInfo.NewCookie
        assertEquals(3, parsed.cookie.size)
        assertEquals(1.toByte(), parsed.cookie[0])
    }

    @Test
    fun refreshPhasesAreConstructedContextTags() {
        // refreshDelete [1] { cookie } => A1 05 04 03 abc
        val del = SyncInfo.RefreshDelete(cookie = byteArrayOf(0x61, 0x62, 0x63)).encode()
        assertEquals("a1050403616263", hex(del))
        val delParsed = SyncInfo.parse(del) as SyncInfo.RefreshDelete
        assertEquals("abc", delParsed.cookie?.decodeToString())
        assertTrue(delParsed.refreshDone, "DEFAULT TRUE when the BOOLEAN is absent")

        // refreshPresent [2] { , refreshDone FALSE } => A2 03 01 01 00
        val present = SyncInfo.RefreshPresent(refreshDone = false).encode()
        assertEquals("a203010100", hex(present))
        val pp = SyncInfo.parse(present) as SyncInfo.RefreshPresent
        assertEquals(false, pp.refreshDone)
        assertNull(pp.cookie)
    }

    @Test
    fun newCookieAcceptsConstructedWrapperToo() {
        // [0] CONSTRUCTED (0xA0) around an OCTET STRING: 05 bytes of body.
        val parsed = SyncInfo.parse(unhex("a0050403010203"))
        assertTrue(parsed is SyncInfo.NewCookie, "got $parsed")
        assertContentEq(byteArrayOf(1, 2, 3), (parsed as SyncInfo.NewCookie).cookie)
    }

    @Test
    fun idSetCarriesUuidsAndSetTag() {
        // syncIdSet [3] { refreshDeletes TRUE, SET OF { uuid } }
        // body: 01 01 ff | 31 12 04 10 <16B>   => 4 + 20 = 24 => A3 81?? no, 24 < 128 => A3 18
        val set = SyncInfo.SyncIdSet(refreshDeletes = true, uuids = listOf(uuid)).encode()
        val parsed = SyncInfo.parse(set) as SyncInfo.SyncIdSet
        assertEquals(true, parsed.refreshDeletes)
        assertEquals(listOf(uuid), parsed.uuids)
        assertTrue(hex(set).startsWith("a3"), "context tag 3 constructed, got ${hex(set)}")
    }

    @Test
    fun idSetWithCookieRoundTrips() {
        val set =
            SyncInfo.SyncIdSet(
                cookie = byteArrayOf(5, 6),
                refreshDeletes = false,
                uuids = listOf(uuid, LdapUuid.parse("00000000-0000-4000-8000-000000000001")),
            )
        val parsed = SyncInfo.parse(set.encode()) as SyncInfo.SyncIdSet
        assertContentEq(byteArrayOf(5, 6), parsed.cookie!!)
        assertEquals(2, parsed.uuids.size)
        assertEquals(uuid, parsed.uuids[0])
        assertEquals(false, parsed.refreshDeletes)
    }

    private fun assertContentEq(
        expected: ByteArray,
        actual: ByteArray,
    ) {
        assertEquals(hex(expected), hex(actual))
    }

    @Test
    fun unknownChoiceTagRejected() {
        // A4 00 => syncIdSet is 3; tag 4 must fail rather than be guessed.
        assertFailsWith<IllegalArgumentException> { SyncInfo.parse(unhex("a400")) }
        // Universal tag instead of context => reject.
        assertFailsWith<IllegalArgumentException> { SyncInfo.parse(unhex("30020101")) }
    }

    @Test
    fun intermediateDecoderMatchesNameOnlyForSyncInfo() {
        val v = SyncInfo.NewCookie(byteArrayOf(9)).encode()
        assertTrue(SyncInfo.fromIntermediate(SyncInfo.OID, v) is SyncInfo.NewCookie)
        assertNull(SyncInfo.fromIntermediate("1.3.6.1.4.1.1466.20037", v))
        assertNull(SyncInfo.fromIntermediate(SyncInfo.OID, null))
    }

    // ---- OIDs ---------------------------------------------------------------

    @Test
    fun oidConstantsAreTheStandardOnes() {
        assertEquals("1.3.6.1.4.1.4203.1.9.1.1", SyncRequest.OID)
        assertEquals("1.3.6.1.4.1.4203.1.9.1.2", SyncState.OID)
        assertEquals("1.3.6.1.4.1.4203.1.9.1.3", SyncDone.OID)
        assertEquals("1.3.6.1.4.1.4203.1.9.1.4", SyncInfo.OID)
        assertEquals("1.3.6.1.4.1.4203.1.9.1.2.1", ContentSync.ENTRY_UUID_OID)
        assertEquals(4, ContentSync.OIDS.size)
    }
}
