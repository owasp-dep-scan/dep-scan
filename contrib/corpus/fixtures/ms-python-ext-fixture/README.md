# ms-python-ext-fixture

The native-code-inside-dependencies fixture (D2): a tree whose
`site-packages/nativepkg` carries the extension module's C source beside
its Python module, the way an installed sdist does, and a BOM whose
component names the source file in its `evidence.occurrences`.

Labels:

- `tree/site-packages/nativepkg/_accel.c`: MS-ALLOC-002 at high,
  attributed to the installed package's purl
  `pkg:pypi/nativepkg@0.1`.

The package is built from source in the fixture, not downloaded at test
time: the C source is what the tests scan, and `build.sh` compiles it
into an extension module for a manual run. The tests never run the build
and never download anything.

`ms-go-fixture`, `ms-rust-fixture` and `ms-kotlin-fixture` carry the
unsafe-boundary sources for the same check's inventory, cut from the
cdxgen-plugins-bin test projects (cgo-benign, memsafe-panic and
native-interop), whose MIT licence allows the reuse.
