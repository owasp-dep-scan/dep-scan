# ms-go-fixture

A small Go module for the unsafe-boundary inventory of the memory-safety
check. The sources were written for this fixture and are under the MIT
licence in `LICENSE`.

The module `example.com/ms-go-fixture` depends on
`example.com/ms-go-fixture/nativedep`, which `go.mod` replaces with the
local `nativedep` directory, so the dependency is part of the fixture and
nothing is downloaded. Both module paths are fictional.

What golem reports for the tree, and what the inventory makes of it:

- `main.go` converts a slice element through `unsafe.Pointer` (line 17)
  and imports `unsafe` (line 6). golem reports both as `unsafe` signals of
  the root module, `pkg:golang/example.com/ms-go-fixture`, which becomes
  one `MS-BOUNDARY-GOLEM` finding with the kind `unsafe`.
- `main.go` also calls `http.Get` (line 23). golem reports an
  `http-client` signal there; it is not an unsafe boundary, and the
  inventory leaves it out.
- `nativedep/shim.go` imports `C` (line 11) and calls `C.CString`,
  `C.free`, `C.strlen` and `C.consume`. golem reports a `native-interop`
  signal for the package and one `cgo.callSites[]` record per call, which
  becomes one `MS-BOUNDARY-GOLEM` finding on
  `pkg:golang/example.com/ms-go-fixture/nativedep` with the kind
  `native-interop` and the four call sites.
- With cgo off (the default), the `cgo-unpinned-reachable` category is not
  assessed on the `nativedep` finding. With cgo on, golem also reports
  `cgo-pointer-check-untyped` for the `C.consume` argument, a Go pointer to
  a struct that holds a Go pointer.

The test data under `test/data/memory-safety/` was cut from a cdxgen 13.10.0
run with golem 4.5.0 on this tree (`cdxgen -t go`, then `evinse -l go
--profile research`, and once more with `--golem-cgo` for the cgo-on
report).
