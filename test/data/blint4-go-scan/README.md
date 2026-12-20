# blint4-go-scan: a Go binary scanned with blint 4 (the #584 acceptance run)

One scan directory `depscan scan -t binary --checks binary -o <dir>
godemo-tree` wrote, with blint main `f97a726234` writing the SBOM and
dep-scan from this branch. The scanned tree `godemo-tree` held one file,
the Go binary `godemo`: a small Go program that seals a message with
chacha20poly1305 from `golang.org/x/crypto`, whose build info pins
`golang.org/x/crypto v0.58.0`.

The program is kept in `godemo-src/` (`main.go`, `go.mod`, `go.sum`), so
the recording can be repeated:

```bash
mkdir godemo-tree
(cd godemo-src && go build -o ../godemo-tree/godemo .)
depscan scan -t binary --checks binary -o scan-out godemo-tree
```

The binary is not kept. A rebuild with another Go toolchain or on another
platform differs from the recorded one (the recording is a darwin/arm64
build with go1.27.5, which the SBOM's `internal:go_version`,
`internal:goos` and `internal:goarch` properties state), but it reads the
same module versions from `go.sum`, so the advisory match is the same.

blint's sbom mode read the Go build info out of the binary: the SBOM
(`sbom-binary.cdx.json`) carries the module purls beside the crypto
primitives, and dep-scan's matching turns `pkg:golang/golang.org/x/crypto@v0.58.0`
into the GO-2026-5932 finding (`depscan.findings.json`, one finding).
This is the acceptance run issue #584 asks for: a Go binary whose SBOM
and findings come from blint 4's own analysis.

Kept as written: `depscan.findings.json`, `sbom-binary.cdx.json`. Cut to
what the readers use: the analysis reports, the slices, SARIF, HTML and
text reports are not kept, so the manifest's analyzer `targets` name
files that are not present, and the evidence store is vacuumed.
Edited after the run: the scanned tree is named `godemo-tree` instead of
the recording machine's directory, and the tool list (`tools` in
`depscan.manifest.json` and the `scan.tools` row of `evidence.db`) was
rewritten to one list in both places: the commands depscan found, with the
recording machine's checkout paths (the virtual environment's `python` and
`atom-tools`) replaced by the bare command names and every other path kept
in its `~` spelling. The manifest's file digests are computed over the files as
kept, `evidence.db` included.
