package pw.binom.ldap.service

/**
 * DN arithmetic. The store keeps entries in a flat table, so everything that reads as a
 * tree — parents, children, "is this inside the naming context" — is computed here.
 *
 * Comparison is case-insensitive and separator-insensitive, which is what a directory of
 * simple RDNs needs: `uid=alice,dc=people` and `UID=ALICE, DC=people` name the same entry,
 * and treating them as different would let one person be added twice.
 *
 * Separators inside quoted or escaped values are respected, so `uid=john\,q,dc=example`
 * groups under the parent its bytes actually spell rather than under a fragment of the
 * escape — otherwise an entry would move around the tree depending on how a client
 * happened to write its comma.
 *
 * Escaping is understood well enough to split a DN and to read an RDN value back
 * (`\20`-style hex escapes are not decoded, so such a DN is only ever equal to itself).
 */
internal object Dns {
    private const val SEPARATOR = ','
    private const val ESCAPE = '\\'
    private const val QUOTE = '"'
    private const val ASSIGNMENT = '='

    /** The text [dn] is stored and matched by; two DNs are the same entry when keys match. */
    fun key(dn: String): String = rdns(dn).joinToString(SEPARATOR.toString()) { it.lowercase() }

    /** [dn] in canonical form: one space after each separator, no leading or trailing ones. */
    fun normalize(dn: String): String = rdns(dn).joinToString(SEPARATOR.toString())

    /** The first RDN (`uid=alice`), or the whole DN when there is only one. */
    fun rdnOf(dn: String): String = rdns(dn).firstOrNull().orEmpty()

    /** The attribute type of [dn]'s RDN, lowercased (`uid`), or null when it has none. */
    fun rdnType(dn: String): String? = rdnAssignment(dn)?.let { (type, _) -> type.lowercase() }

    /** The attribute value of [dn]'s RDN, unescaped, or null when it has none. */
    fun rdnValue(dn: String): String? = rdnAssignment(dn)?.let { (_, value) -> unescape(value.trim()) }

    /** The DN above [dn], or null when [dn] is a single RDN and therefore has no parent. */
    fun parentOf(dn: String): String? {
        val parts = rdns(dn)
        if (parts.size < 2) return null
        return parts.drop(1).joinToString(SEPARATOR.toString())
    }

    /** [rdn] placed under [parent]; an empty [parent] makes the result a top-level DN. */
    fun childOf(rdn: String, parent: String): String {
        val leaf = normalize(rdn)
        val above = normalize(parent)
        return when {
            leaf.isEmpty() -> above
            above.isEmpty() -> leaf
            else -> leaf + SEPARATOR + above
        }
    }

    /** True when [dn] is [suffix] or sits beneath it. An empty suffix contains everything. */
    fun isWithin(dn: String, suffix: String): Boolean {
        val context = key(suffix)
        if (context.isEmpty()) return true
        val candidate = key(dn)
        return candidate == context || candidate.endsWith("$SEPARATOR$context")
    }

    /**
     * The RDNs of [dn], in order, with quoted and escaped separators kept inside their
     * value. Shared by every function above so a DN is split exactly one way: two
     * different answers in one program is how a rename produces an entry nobody can find.
     */
    private fun rdns(dn: String): List<String> {
        val out = ArrayList<String>()
        var from = 0
        var index = 0
        var escaped = false
        var quoted = false
        while (index < dn.length) {
            val c = dn[index]
            when {
                escaped -> escaped = false
                c == ESCAPE -> escaped = true
                c == QUOTE -> quoted = !quoted
                c == SEPARATOR && !quoted -> {
                    addRdn(out, dn.substring(from, index))
                    from = index + 1
                }
            }
            index++
        }
        addRdn(out, dn.substring(from))
        return out
    }

    private fun addRdn(out: MutableList<String>, rdn: String) {
        val trimmed = rdn.trim()
        // Empty pieces come from trailing commas a client leaves behind; keeping them
        // would let one DN be spelled two ways that no comparison would agree on.
        if (trimmed.isNotEmpty()) out += trimmed
    }

    /** The type and value halves of [dn]'s RDN around its first unescaped `=`, or null. */
    private fun rdnAssignment(dn: String): Pair<String, String>? {
        val rdn = rdnOf(dn)
        val marker = indexOfUnescaped(rdn, ASSIGNMENT)
        if (marker <= 0) return null
        val type = rdn.substring(0, marker).trim()
        if (type.isEmpty()) return null
        return type to rdn.substring(marker + 1)
    }

    /** Index of the first [symbol] outside an escape or a quoted value, or -1. */
    private fun indexOfUnescaped(text: String, symbol: Char): Int {
        var escaped = false
        var quoted = false
        for (index in text.indices) {
            val c = text[index]
            when {
                escaped -> escaped = false
                c == ESCAPE -> escaped = true
                c == QUOTE -> quoted = !quoted
                c == symbol && !quoted -> return index
            }
        }
        return -1
    }

    /** Drops the quotes around a spelled-out value and the `\` protecting a separator. */
    private fun unescape(value: String): String {
        var text = value
        if (text.length >= 2 && text.first() == QUOTE && text.last() == QUOTE) {
            text = text.substring(1, text.length - 1)
        }
        if (!text.contains(ESCAPE)) return text
        return buildString(text.length) {
            var escaped = false
            for (c in text) {
                if (escaped) {
                    append(c)
                    escaped = false
                } else if (c == ESCAPE) {
                    escaped = true
                } else {
                    append(c)
                }
            }
        }
    }
}
