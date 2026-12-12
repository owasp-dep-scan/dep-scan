package org.example;

import java.security.MessageDigest;
import org.junit.Assert;
import org.junit.Test;

/** Test reach: the fixture's only Java test hashes its input with MD5. */
public class VaultTest {

    @Test
    public void tokenIsStableForTheSameSubject() throws Exception {
        byte[] seed = "fixture-subject".getBytes("UTF-8");
        byte[] first = MessageDigest.getInstance("MD5").digest(seed);
        byte[] second = MessageDigest.getInstance("MD5").digest(seed);
        Assert.assertArrayEquals(first, second);
    }
}
