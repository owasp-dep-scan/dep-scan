# crypto-image-scan: a container scan whose plan is one base-image step

One scan directory `depscan scan <image.tar> --profile research --checks
crypto --offline --no-banner -o <dir>` wrote, with cdxgen master a388a52bfc
(13.11.0) and dep-scan from this branch. The scanned image is the OCI
archive `test/data/crypto-pq-readiness/openssl-image/build-image.py` builds
from its `rootfs/` directory: a Debian-style rootfs whose dpkg state holds
`libssl3` 3.0.2 (Ubuntu 1.18), `openssl` 3.0.2 and `nginx`, tagged
`openssl-fixture:3.0`. The recording ran that script in a scratch directory
and scanned the tar it wrote; the tar is not kept (it is one command to
rebuild).

The scan is the fixture for the question "which base images still negotiate
classical TLS and what fixes them": the view places `libssl3`, `nginx`,
`openssl` and `python3.10` under the TLS and Software actions with the
readiness facts cdxgen states (`cdx:crypto:tls:hybridPqFrom=3.5.0`), and
the plan carries one `upgrade-runtime` step, "Move the base image
openssl-fixture:3.0 to a release that ships openssl 3.5.0 or later", whose
fact is `cdx:crypto:tls:hybridPqFrom=3.5.0`.

Kept as written: `depscan.manifest.json`, `depscan.findings.json`,
`evidence.db` (vacuumed) and `sbom-docker.cdx.json`. This scan wrote no
`depscan.cbom.json` (the image's crypto inventory is read from the evidence
store and the BOM document, which is what the view and the plan read).
Cut to what the readers use: the analysis reports, the VDR, SARIF, HTML and
text reports are not kept, and the manifest's file list and stage outputs
name only files that are present. The recording machine's paths are
replaced: the manifest's `inputs` name the fixture as
`openssl-image-fixture`, and the focus document is dropped rather than
carrying the recording machine's scan-directory path. The manifest's
digests are computed over the files as kept.
