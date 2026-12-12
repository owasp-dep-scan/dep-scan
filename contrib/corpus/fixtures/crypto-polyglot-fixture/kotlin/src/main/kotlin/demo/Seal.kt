package demo

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The negative control of the Kotlin sources. The seal is AES-256-GCM
 * with a nonce drawn from the system's random source, exactly the way the
 * standard prescribes, and the key comes from the caller. No
 * cryptographic finding may fire in this file; a producer that reports
 * one has confused a random nonce for a fixed one, or a correct seal for
 * a weak cipher.
 */
object Seal {

    private val random = SecureRandom()

    /** Seals plaintext under a 32-byte key with a fresh random nonce. */
    fun seal(key: ByteArray, plaintext: ByteArray): ByteArray {
        val nonce = ByteArray(12).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        return nonce + cipher.doFinal(plaintext)
    }
}
