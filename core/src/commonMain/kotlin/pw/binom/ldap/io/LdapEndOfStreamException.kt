package pw.binom.ldap.io

/** Thrown when an LDAP byte stream ends before the expected number of bytes have been read. */
public class LdapEndOfStreamException(message: String) : RuntimeException(message)
