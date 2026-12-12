package org.example;

import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * The negative control of the Java sources. The seal is AES-256-GCM with
 * a nonce drawn from the system's random source, exactly the way the
 * standard prescribes, and the key comes from the caller. No
 * cryptographic finding may fire in this file; a producer that reports
 * one has confused a random nonce for a fixed one, or a correct seal for
 * a weak cipher.
 */
public final class Sealer {

    private static final SecureRandom RANDOM = new SecureRandom();

    private Sealer() {}

    /** Seals plaintext under a 32-byte key with a fresh random nonce. */
    public static byte[] seal(byte[] key, byte[] plaintext) throws Exception {
        byte[] nonce = new byte[12];
        RANDOM.nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        byte[] sealed = cipher.doFinal(plaintext);
        byte[] out = new byte[nonce.length + sealed.length];
        System.arraycopy(nonce, 0, out, 0, nonce.length);
        System.arraycopy(sealed, 0, out, nonce.length, sealed.length);
        return out;
    }
}
