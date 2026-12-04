package pw.binom.ldap.service

import pw.binom.ldap.protocol.PartialAttribute
import java.util.Base64

/**
 * Attribute values are arbitrary octets (photos, certificates, hashes), so the storage
 * encoding must survive them. One attribute per line: `type<TAB>value,value`, every value
 * Base64 — a comma or a newline therefore cannot appear inside a value and the format
 * stays greppable, which matters when an operator has to look at the file.
 */
internal object AttributeCodec {
    private const val ATTRIBUTE_SEPARATOR = '\n'
    private const val VALUE_SEPARATOR = ','

    fun encode(attributes: List<PartialAttribute>): String =
        attributes.joinToString(ATTRIBUTE_SEPARATOR.toString()) { attribute ->
            val values = attribute.values.joinToString(VALUE_SEPARATOR.toString()) {
                Base64
                    .getEncoder()
                    .encodeToString(it)
            }
            attribute.type + '\t' + values
        }

    fun decode(text: String): List<PartialAttribute> {
        if (text.isEmpty()) return emptyList()
        val out = ArrayList<PartialAttribute>()
        for (line in text.split(ATTRIBUTE_SEPARATOR)) {
            if (line.isEmpty()) continue
            val tab = line.indexOf('\t')
            require(tab > 0) { "malformed attribute row: '$line'" }
            val type = line.substring(0, tab)
            val rest = line.substring(tab + 1)
            val values =
                if (rest.isEmpty()) {
                    emptyList()
                } else {
                    rest.split(VALUE_SEPARATOR).map { Base64.getDecoder().decode(it) }
                }
            out += PartialAttribute(type, values)
        }
        return out
    }
}
