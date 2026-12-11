// fixture: the Kotlin/Native + JNI/cinterop seam as native-interop
// evidence. The positive half declares the seam four ways (an `external fun`
// bound by loadLibrary, the loadLibrary binding site in an ordinary
// function, the same binding site in the object's init block, and a cinterop
// .def under the conventional directory); the negative half is the near-miss
// every naming heuristic would report on — PLAIN functions whose names merely
// look native, a commented-out loadLibrary, and a .def-looking file outside
// the cinterop directories.
//
// kosi:want-not signal code=native-interop fn=~plainFunction
// kosi:want-not signal code=native-interop fn=~alsoPlain
// kosi:want-not signal code=native-interop fn=stray.def
// kosi:want signal code=native-interop fn=~externalHash mode=resolved
// kosi:want signal code=native-interop fn=~NativeBridge.load mode=resolved
// kosi:want signal code=native-interop fn=~NativeBridge.<clinit> mode=resolved
// kosi:want signal code=native-interop fn=~nativehash.def mode=resolved
// mode=resolved: the seam is read from the lowered KIR's modifiers and
// resolved calls (the syntax tier sees neither). The init-block site is the
// one the lowering used to miss: an object's init block now lowers as the
// `<clinit>` function, so the binding site is visible like any other.
package dev.kosi.native

object NativeBridge {
    // The binding site: native code enters the process here.
    fun load() {
        System.loadLibrary("nativehash")
        // System.loadLibrary("commented-out") must never be a finding.
    }

    // The same binding in the object's initializer: the JVM runs this as the
    // class's <clinit>, and the lowering carries it under that name.
    init {
        System.loadLibrary("bridge")
    }
}

external fun externalHash(data: ByteArray, salt: String): ByteArray

fun plainFunction(data: ByteArray): ByteArray = data.copyOf()

fun alsoPlain(data: ByteArray): ByteArray = data.reversedArray()
