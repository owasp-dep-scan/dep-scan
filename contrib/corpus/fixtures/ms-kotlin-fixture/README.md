# ms-kotlin-fixture

A small Gradle project in Kotlin for the unsafe-boundary inventory of the
memory-safety check. `src/main/kotlin/Native.kt`, the two `.def` files and
the layout follow the `native-interop` fixture of kosi in
cdxgen-plugins-bin (MIT licence, Team AppThreat); the Gradle files were
written for this fixture. Everything here is under the MIT licence in
`LICENSE`. The coordinates `dev.depscan.fixture:ms-kotlin-fixture` are
fictional.

What kosi reports for the tree (resolved backend), and what the inventory
makes of it:

- `Native.kt` binds native code three ways: `System.loadLibrary` in
  `NativeBridge.load` (line 13), the same call in the object's init block
  (line 20), and `external fun externalHash` (line 24). kosi reports a
  `native-interop` signal at each, and an `unsafe-interop` signal at the two
  `loadLibrary` calls, all for
  `pkg:maven/dev.depscan.fixture/ms-kotlin-fixture@0.1.0`.
- `src/nativeInterop/cinterop/nativehash.def` is a cinterop definition
  under the conventional directory. kosi reports a `native-interop` signal
  for it with no purl, because a `.def` file is not module source; the
  inventory attributes it to the project's own component.
- The negative controls: `plainFunction` and `alsoPlain` only have names
  that look native, the second `loadLibrary` is commented out, and
  `stray.def` sits outside every cinterop directory. None of them is a
  boundary.

All of it becomes one `MS-BOUNDARY-KOSI` finding on the project's component
with the kinds `native-interop` and `unsafe-interop`.

The test data under `test/data/memory-safety/` was cut from a cdxgen 13.10.0
run with kosi 4.5.0 on this tree (`cdxgen -t kotlin`, then `evinse -l
kotlin --profile research`, and `kosi analyze --backend resolved` for the
raw report).
