package demo

import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertEquals

/** Test reach: the fixture's only Kotlin test hashes its input with SHA-1. */
class CryptoTest {

    @Test
    fun rowNameIsStableForTheSameRow() {
        val seed = "fixture-row".toByteArray()
        val first = MessageDigest.getInstance("SHA-1").digest(seed)
        val second = MessageDigest.getInstance("SHA-1").digest(seed)
        assertEquals(first.toList(), second.toList())
    }
}
