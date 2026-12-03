package pw.binom.ldap.protocol

/**
 * RFC 4511 §4.5.1.3 attribute selection, shared by the client-facing server and by
 * directories so both ends read a request the same way.
 *
 * - empty request, or a `*`/`all` selector: every **user** attribute;
 * - `+`: operational attributes ([entryUUID], [entryDN] among them);
 * - `1.1`: nothing at all;
 * - `@objectclass`: exclude objectClass from whatever else was selected;
 * - otherwise: exactly the listed types.
 *
 * Types compare case-insensitively and ignore any `;option` suffix (RFC 4511 §2.7
 * options such as `;binary` are the attribute's encoding, not its name).
 */
public object AttributeSelection {
    /** Attribute types RFC 4512 §2.5 and RFC 4533 §2.2.1 classify as operational. */
    public val OPERATIONAL_TYPES: Set<String> =
        setOf(
            "entryuuid",
            "entrydn",
            "subschema_subentryid",
            "structuralobjectclass",
            "hassubordinates",
            "creatorsname",
            "createtimestamp",
            "modifiersname",
            "modifytimestamp",
            "altserverentry",
            "dynamostarttime",
            "dynamoexempt",
        )

    /** Operational attributes are named by `+` and hidden from `*` (RFC 4511 §4.5.1.3). */
    public fun isOperational(
        type: String,
    ): Boolean {
        val t = type.lowercase()
        return t.substringBefore(';') in OPERATIONAL_TYPES || t.contains(';')
    }

    /**
     * Applies the selection to [attributes]. An option-suffixed selector matches the bare
     * type and vice versa, so a client asking for `jpegPhoto` still receives `jpegPhoto;binary`
     * stored under that name.
     */
    public fun select(
        attributes: List<PartialAttribute>,
        requested: List<String>,
        typesOnly: Boolean = false,
    ): List<PartialAttribute> {
        val wanted = requested.map { it.lowercase() }
        val selected =
            if (wanted.contains("1.1")) {
                emptyList()
            } else {
                val excludeObjectClass = wanted.contains("@objectclass")
                val userAll = wanted.isEmpty() || wanted.any { it == "*" || it == "all" }
                val operationalAll = wanted.contains("+")
                val types = wanted.filter { it != "*" && it != "all" && it != "+" && it != "@objectclass" }

                attributes.filter { attr ->
                    val t = attr.type.lowercase()
                    val named = types.any { it == t || it == t.substringBefore(';') }
                    when {
                        t.substringBefore(';') == "objectclass" && excludeObjectClass -> false
                        isOperational(attr.type) -> operationalAll || named
                        userAll || named -> true
                        else -> false
                    }
                }
            }
        return if (typesOnly) selected.map { PartialAttribute(it.type, emptyList()) } else selected
    }
}
