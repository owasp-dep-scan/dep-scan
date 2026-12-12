package org.example;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * The request handler of the fixture. The token it issues hashes with
 * SHA-1 and the export it seals runs under a key written into the source
 * as 32 zero bytes; both are misuses this file is labelled for. The seal
 * itself is AES-256-GCM with a fresh random nonce per call.
 */
@RestController
public class VaultController {

    private static final byte[] EXPORT_KEY = new byte[32];

    private final SecureRandom random = new SecureRandom();

    @GetMapping("/token")
    public String issueToken(@RequestParam String subject) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-1");
        byte[] hashed = digest.digest(subject.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(hashed);
    }

    @GetMapping("/export")
    public byte[] export(@RequestParam String payload) throws Exception {
        new TlsClientConfig().trustAllContext();
        return sealExport(payload.getBytes(StandardCharsets.UTF_8));
    }

    /** AES-256-GCM with a fresh random nonce per seal, written before the ciphertext. */
    byte[] sealExport(byte[] plaintext) throws Exception {
        byte[] nonce = new byte[12];
        random.nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        SecretKey key = new SecretKeySpec(EXPORT_KEY, "AES");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
        byte[] sealed = cipher.doFinal(plaintext);
        byte[] out = new byte[nonce.length + sealed.length];
        System.arraycopy(nonce, 0, out, 0, nonce.length);
        System.arraycopy(sealed, 0, out, nonce.length, sealed.length);
        return out;
    }
}
