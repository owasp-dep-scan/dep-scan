# ms-vendored-fixture

The vendored-library attribution fixture: a copy of a library under
`vendor/sqlite-amalg` with one labelled finding, an application source with
one labelled finding of its own, and a BOM that names the vendored
directory with `cdx:vendored:path`.

Labels (atom 4.0.7, verified by hand):

- `src/app.c`: MS-ALLOC-002 at high, no component.
- `vendor/sqlite-amalg/vendored.c`: MS-BOUND-002 at medium, with the
  component purl `pkg:generic/sqlite-amalgamation@3.0.0` (atom's own when
  the BOM reached atom, dep-scan's vendored-path attribution otherwise).
- `src/ok.c`: no finding (negative control).

The BOM is the one the test passes to the scan; its serial number is made
up for the fixture and carries no machine detail.
