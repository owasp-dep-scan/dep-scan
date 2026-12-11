// The JNI and cinterop boundaries of a Kotlin project. The positive half
// declares the boundary three ways in this file: an `external fun`, a
// loadLibrary call in an ordinary function, and the same call in an object's
// init block. src/nativeInterop/cinterop/nativehash.def is the fourth. The
// negative half is what a naming heuristic would report: plain functions
// whose names look native, a commented-out loadLibrary, and stray.def outside
// the cinterop directories.
package dev.kosi.native

object NativeBridge {
    // The binding site: native code enters the process here.
    fun load() {
        System.loadLibrary("nativehash")
        // System.loadLibrary("commented-out") must never be a finding.
    }

    // The same binding in the object's initializer: the JVM runs this as the
    // class's <clinit>.
    init {
        System.loadLibrary("bridge")
    }
}

external fun externalHash(data: ByteArray, salt: String): ByteArray

fun plainFunction(data: ByteArray): ByteArray = data.copyOf()

fun alsoPlain(data: ByteArray): ByteArray = data.reversedArray()
