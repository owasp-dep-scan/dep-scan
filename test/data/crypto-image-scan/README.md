# crypto-image-scan: a container scan whose plan is one base-image step

One scan directory that `depscan scan <image.tar> --profile research
--checks crypto --offline --no-banner -o <dir>` wrote, with cdxgen master
(13.11.0), the other tools at the heads the harness keeps, and dep-scan from
this branch. The scanned image is the OCI archive that
`../crypto-image-fixture/build-image.py` builds from its `rootfs/`
directory: a Debian-style root file system whose dpkg state holds the single
package `libssl3` 3.4.4, tagged `openssl-fixture:3.4`. The recording ran that
script in a scratch directory and scanned the tar it wrote; the tar is not
kept (it is one command to rebuild).

The scan is the fixture for the question "which base images still negotiate
classical TLS and what fixes them": the view places the image's TLS use
under the TLS action with the readiness fact cdxgen states
(`cdx:crypto:tls:hybridPqFrom=3.5.0`), and the plan carries one
`upgrade-runtime` step, "Move the base image openssl-fixture:3.4 to a release
that ships openssl 3.5.0 or later", whose fact is
`cdx:crypto:tls:hybridPqFrom=3.5.0`.

The manifest is what dep-scan wrote, so it validates against the manifest
schema and every MCP tool reads it. dep-scan records the scanned archive as
an input of type `dir` (it does not tell an archive from a directory there),
which the schema allows; the path is spelled relative to the recording
(`openssl-3.4.tar`) instead of the scratch directory.

Cut to what the readers use: `depscan.manifest.json`,
`depscan.findings.json`, `evidence.db` (vacuumed) and `sbom-docker.cdx.json`
are kept. The analysis reports, the VDR, SARIF, HTML and text reports, the
focus document and the introspection files are not, and the manifest's file
list and stage outputs name only files that are present. The scan wrote no
`depscan.cbom.json`; the image's crypto inventory is read from the evidence
store and the BOM document, which is what the view and the plan read.
Nothing inside the kept documents was edited: only machine paths were
replaced (the recording machine's home directory by `~`, the virtual
environment's `bin` directory by the bare command name, and the scratch
directory by the archive name), and the manifest digests and sizes were
recomputed over the files as kept.

The image carries one package so that the scan stays small. The findings
document holds the two crypto findings and the six vulnerability rows the
local vulnerability database matched for it; the earlier four-package image
of `../crypto-pq-readiness/openssl-image` matched 143 rows and made the
findings document 414 KB. The vulnerability rows are not read by the
evals or the guide.
