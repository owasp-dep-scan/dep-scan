# blint4-go-scan: a Go binary scanned with blint 4 (the #584 acceptance run)

One scan directory `depscan scan -t binary --checks binary -o <dir>
godemo` wrote, with blint main `f97a726234` writing the SBOM and dep-scan
from this branch. The scanned tree is `../godemo-tree`: a small Go
program (`main.go`, not kept) that seals a message with
chacha20poly1305 from `golang.org/x/crypto`, built with `go build` on the
recording machine, whose build info pins `golang.org/x/crypto v0.58.0`.

blint's sbom mode read the Go build info out of the binary: the SBOM
(`sbom-binary.cdx.json`) carries the module purls beside the crypto
primitives, and dep-scan's matching turns `pkg:golang/golang.org/x/crypto@v0.58.0`
into the GO-2026-5932 finding (`depscan.findings.json`, one finding).
This is the acceptance run issue #584 asks for: a Go binary whose SBOM
and findings come from blint 4's own analysis.

Kept as written: `depscan.manifest.json`, `depscan.findings.json`,
`sbom-binary.cdx.json` and `evidence.db` (vacuumed). Cut to what the
readers use: the analysis reports, the slices, SARIF, HTML and text
reports are not kept. The recording machine's paths are replaced: the
scanned tree is named `godemo-tree`, and the manifest's tool commands
use the `~/.local/bin` spellings. The manifest's file digests are
computed over the files as kept.
