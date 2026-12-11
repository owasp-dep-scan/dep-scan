# ms-rust-fixture

A small Cargo workspace for the unsafe-boundary inventory of the
memory-safety check. The sources were written for this fixture and are under
the MIT licence in `LICENSE`. `Cargo.lock` is committed and names no
registry crate, so nothing is downloaded.

The root crate `ms-rust-fixture` depends on the path crate `ffi-shim`, a
member of the same workspace.

What rusi reports for the tree, and what the inventory makes of it:

- `src/lib.rs` reads a slice element with `get_unchecked` inside an
  `unsafe` block (line 10). rusi reports an `unsafe-code` signal for
  `pkg:cargo/ms-rust-fixture@0.1.0`, which becomes one `MS-BOUNDARY-RUSI`
  finding with the kind `unsafe-code`.
- `ffi-shim/src/lib.rs` declares C's `strlen` in an `extern "C"` block
  (line 6) and calls it inside an `unsafe` block (line 14). rusi's stable
  backend reports an `unsafe-code` signal for `pkg:cargo/ffi-shim@0.1.0`,
  which becomes one `MS-BOUNDARY-RUSI` finding. The `native-interop`
  signal for the `extern` block comes only from rusi's compiler backend,
  which dep-scan does not run by default.
- `doubled` in `src/lib.rs` is safe code and is no boundary.

The test data under `test/data/memory-safety/` was cut from a cdxgen 13.10.0
run with rusi 4.5.0 on this tree (`cdxgen -t rust`, then `evinse -l rust
--profile research`).
