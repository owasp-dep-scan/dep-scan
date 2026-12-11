# ms-python-ext-fixture

The native-code-inside-dependencies fixture of the memory-safety check: a
tree holding one installed Python package, `nativepkg` 0.1, laid out the way
pip installs it into a virtual environment
(`tree/lib/python3.12/site-packages/`). The package directory carries the
extension module's C source beside its Python module, and
`nativepkg-0.1.dist-info` carries the metadata cdxgen reads, so `cdxgen -t
python` on `tree/` finds the package and names the `METADATA` file in the
component's `internal:SrcFile` property. The package name is fictional, the
sources were written for this fixture, and everything here is under the MIT
licence in `LICENSE`.

Labels:

- `tree/lib/python3.12/site-packages/nativepkg/_accel.c`: MS-ALLOC-002 at
  high (the buffer is freed on line 12 and read on line 13), attributed to
  the installed package's purl `pkg:pypi/nativepkg@0.1`.

`bom.json` names the C source in the component's `evidence.occurrences`, the
place the dependency-package discovery reads.

Nothing is downloaded or built at test time: the C source is what atom
reads. `build.sh` compiles it into an extension module for a manual run
against a tree whose package carries a compiled module beside its sources.
