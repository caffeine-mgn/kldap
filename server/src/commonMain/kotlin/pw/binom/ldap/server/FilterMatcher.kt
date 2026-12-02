package pw.binom.ldap.server

import pw.binom.ldap.protocol.LdapFilter
import pw.binom.ldap.protocol.PartialAttribute

/**
 * Server-side evaluation of an RFC 4511 search filter against an entry's attributes.
 *
 * Matching rules follow the directory conventions rather than a full schema registry:
 *  - equality and substring comparisons are **case-insensitive** (as `caseIgnoreMatch`,
 *    the default for the vast majority of standard attribute types);
 *  - `>=` and `<=` compare byte-wise (usable for generalizedTime, which sorts
 *    lexicographically);
 *  - `~=` (approximate) is treated as equality;
 *  - a filter attribute name matches the entry's attribute type ignoring case and
 *    ignoring any options suffix (`mail;utf8` matches `mail`) — per RFC 4511 §2.3
 *    options select a matching rule, which this matcher does not model.
 */
public object FilterMatcher {
    /** True if [entry] satisfies [filter]. */
    public fun matches(entry: LdapEntry, filter: LdapFilter): Boolean = when (filter) {
        is LdapFilter.And -> filter.filters.all { matches(entry, it) }
        is LdapFilter.Or -> filter.filters.any { matches(entry, it) }
        is LdapFilter.Not -> !matches(entry, filter.filter)
        is LdapFilter.Present -> valuesOf(entry, filter.attribute).isNotEmpty()
        is LdapFilter.EqualityMatch ->
            valuesOf(entry, filter.attribute).any { equalsBytes(it, filter.value) }
        is LdapFilter.Substring -> matchesSubstring(entry, filter)
        is LdapFilter.GreaterOrEqual ->
            valuesOf(entry, filter.attribute).any { compareBytes(it, filter.value) >= 0 }
        is LdapFilter.LessOrEqual ->
            valuesOf(entry, filter.attribute).any { compareBytes(it, filter.value) <= 0 }
        is LdapFilter.ApproxMatch ->
            valuesOf(entry, filter.attribute).any { equalsBytes(it, filter.value) }
    }

    private fun matchesSubstring(entry: LdapEntry, filter: LdapFilter.Substring): Boolean {
        val values = valuesOf(entry, filter.attribute)
        if (values.isEmpty()) return false
        val initial = filter.initial
        val finals = filter.any
        val last = filter.final
        return values.any { value ->
            var haystack = value.decodeToString()
            var ok = true
            if (initial != null) {
                if (!haystack.startsWith(initial, ignoreCase = true)) {
                    ok = false
                } else {
                    haystack = haystack.substring(initial.length)
                }
            }
            if (ok) {
                for (piece in finals) {
                    val at = haystack.indexOf(piece, ignoreCase = true)
                    if (at < 0) {
                        ok = false
                        break
                    }
                    haystack = haystack.substring(at + piece.length)
                }
            }
            if (ok && last != null) {
                ok = haystack.endsWith(last, ignoreCase = true)
            }
            ok
        }
    }

    /** Values of [name]: exact type match, or the same base type ignoring `;options`. */
    private fun valuesOf(entry: LdapEntry, name: String): List<ByteArray> {
        val wanted = name.lowercase()
        val base = wanted.substringBefore(';')
        return entry.attributes
            .filter {
                val t = it.type.lowercase()
                t == wanted || (wanted.indexOf(';') < 0 && t.substringBefore(';') == base)
            }
            .flatMap(PartialAttribute::values)
    }

    private fun equalsBytes(a: ByteArray, b: ByteArray): Boolean =
        a.decodeToString().equals(b.decodeToString(), ignoreCase = true) || a.contentEquals(b)

    private fun compareBytes(a: ByteArray, b: ByteArray): Int {
        val sa = a.decodeToString()
        val sb = b.decodeToString()
        val ci = sa.compareTo(sb, ignoreCase = true)
        if (ci != 0) return ci
        return compareUnsigned(a, b)
    }

    private fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
        val n = minOf(a.size, b.size)
        for (i in 0 until n) {
            val x = a[i].toInt() and 0xFF
            val y = b[i].toInt() and 0xFF
            if (x != y) return if (x < y) -1 else 1
        }
        return a.size.compareTo(b.size)
    }
}
