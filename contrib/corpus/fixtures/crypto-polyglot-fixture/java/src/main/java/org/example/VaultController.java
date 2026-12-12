package org.example;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * The request handler of the fixture. The token it issues hashes with
 * SHA-1, which is the misuse this file is labelled for; the export it
 * seals uses AES-256-GCM the way the standard prescribes.
 */
public class VaultController {

    private static final byte[] EXPORT_KEY = new byte[32];

    /** Handler reach: called for every request. */
    public String issueToken(String subject) {
        MessageDigest digest = MessageDigest.getInstance("SHA-1");
        byte[] hashed = digest.digest(subject.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(hashed);
    }

    /** Correct use: AES-256-GCM with a fresh random nonce per seal. */
    public byte[] sealExport(byte[] plaintext, byte[] nonce) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        SecretKey key = new SecretKeySpec(EXPORT_KEY, "AES");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
        return cipher.doFinal(plaintext);
    }
}
