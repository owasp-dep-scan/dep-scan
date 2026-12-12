package demo

import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import java.security.MessageDigest

/**
 * The fixture's Kotlin cipher and digest. The cipher runs AES in ECB
 * mode and the digest runs MD5, which are the misuses this file is
 * labelled for.
 */
object Crypto {

    /** Reach: the export job calls this for every stored row. */
    fun storeRow(key: ByteArray, row: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(row)
    }

    /** Reach: the export job calls this when it names its output file. */
    fun rowName(row: ByteArray): String {
        val digest = MessageDigest.getInstance("MD5")
        return digest.digest(row).joinToString("") { "%02x".format(it) }
    }
}
