package pw.binom.ldap.service

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * How `userPassword` is stored. Nothing that arrives in cleartext is ever written down as
 * cleartext: this file is what stands between a readable database file and a readable list
 * of everyone's passwords.
 *
 * PBKDF2-HMAC-SHA256 with a per-password salt, in a self-describing form:
 *
 * ```text
 * {PBKDF2-SHA256}iterations$saltB64$hashB64
 * ```
 *
 * The scheme tag travels with the hash, so raising [ITERATIONS] or replacing the algorithm
 * later does not make existing entries unreadable — each row says what it is, and a hash
 * whose parameters were guessed at is a hash that silently stops matching. The salt is what
 * keeps two people with the same password from having the same row, which in turn is what
 * stops the database doubling as a list of the most common passwords.
 *
 * Verification compares digests with [MessageDigest.isEqual]: this server answers bind
 * requests over a network, and a byte-by-byte comparison that returns at the first
 * difference leaks how much of a guess was right to anyone who can time the request.
 */
internal class Passwords {
    private val random = SecureRandom()

    /** Derives a fresh salt for [plain] and returns the encoded hash to store. */
    fun hash(plain: String): String {
        val salt = ByteArray(SALT_BYTES).also { random.nextBytes(it) }
        val derived = derive(plain, salt, ITERATIONS)
        return PREFIX + ITERATIONS + SEPARATOR + encode(salt) + SEPARATOR + encode(derived)
    }

    /**
     * True when [plain] matches [stored].
     *
     * Anything that does not parse as a hash of this scheme — a plaintext value left behind
     * by hand-editing the file, a hash from a scheme this build does not implement — never
     * matches. Comparing such a value against the input would mean silently trusting a
     * secret whose protection cannot be checked, so the account stays locked until an admin
     * resets it, which is the only outcome that cannot be wrong.
     */
    fun verify(
        plain: String,
        stored: String,
    ): Boolean {
        if (!stored.startsWith(PREFIX)) return false
        val parts = stored.substring(PREFIX.length).split(SEPARATOR)
        if (parts.size != 3) return false
        val iterations = parts[0].toIntOrNull() ?: return false
        if (iterations < MIN_ITERATIONS) return false
        val salt = parts[1].decodeLenient() ?: return false
        val expected = parts[2].decodeLenient() ?: return false
        if (salt.isEmpty() || expected.size != HASH_BYTES) return false
        return MessageDigest.isEqual(derive(plain, salt, iterations), expected)
    }

    /**
     * A secret for a directory-generated password (RFC 3062). The alphabet drops the glyphs
     * people mix up when they read a password aloud or copy it by hand — no `0`/`O`, no
     * `1`/`l`/`I` — and every character is URL-safe, because these secrets end up in a
     * welcome message that an administrator forwards to somebody else.
     */
    fun generate(): String =
        buildString(GENERATED_LENGTH) {
            repeat(GENERATED_LENGTH) { append(ALPHABET[random.nextInt(ALPHABET.length)]) }
        }

    private fun derive(
        plain: String,
        salt: ByteArray,
        iterations: Int,
    ): ByteArray =
        SecretKeyFactory
            .getInstance(KEY_ALGORITHM)
            .generateSecret(PBEKeySpec(plain.toCharArray(), salt, iterations, HASH_BYTES * 8))
            .encoded

    /** Base64 without padding: the separator would otherwise be allowed to appear in a value. */
    private fun encode(bytes: ByteArray): String = Base64.getEncoder().withoutPadding().encodeToString(bytes)

    private fun String.decodeLenient(): ByteArray? = runCatching { Base64.getDecoder().decode(this) }.getOrNull()

    companion object {
        private const val KEY_ALGORITHM = "PBKDF2WithHmacSHA256"
        private const val PREFIX = "{PBKDF2-SHA256}"
        private const val SEPARATOR = '$'
        private const val ITERATIONS = 120_000

        /** A row claiming fewer rounds than this was not written by a sane version. */
        private const val MIN_ITERATIONS = 1_000
        private const val SALT_BYTES = 16
        private const val HASH_BYTES = 32
        private const val GENERATED_LENGTH = 20
        private const val ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

        /**
         * True when [value] is already a hash produced here, so it is stored as it is instead
         * of being hashed a second time. The tag lives in this one place: a directory that
         * re-implemented the check would keep hashing its own hashes the moment the scheme
         * changed.
         */
        fun isHashed(value: String): Boolean = value.startsWith(PREFIX)
    }
}
