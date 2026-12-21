# Release notes template for dep-scan 7.0.0

Fill this in when cutting a release. The order below is the order the
notes should present things in: what breaks first, then what is new, then
how to check the artifacts. Replace everything in angle brackets.

---

## dep-scan <VERSION>

<One paragraph: what this release is. For 7.0.0: the new command line
(verb first), the scan directory with the manifest, findings and evidence
store, graded findings, profiles and gates, crypto and memory-safety
checks, the MCP server and the agent plugin. Link the migration guide.>

### Breaking changes

<List every breaking change, taken from the migration guide's sections in
order: Python 3.11 minimum, the verb-first command line and exit codes 2,
3 and 4, vdb 7 and the new database images, the removed flags and their
replacements, the new file names and layouts (depscan.findings.json,
depscan.manifest.json, evidence.db, depscan-universal.vdr.json,
depscan.html), stdout and stderr split, the report document schemas. Keep
each entry to one sentence with a link into the migration guide.>

### Intel macOS

There is no `depscan-darwin-amd64` binary in this release: cdxgen stopped
publishing an Intel macOS binary, and the standalone binaries bundle
cdxgen's. On an Intel Mac, install with `pip install owasp-depscan` or use
the container image (which is multi-arch for Linux only). The Homebrew
formula covers Apple silicon and Linux.

### Verifying the release artifacts

Every artifact this release publishes carries a build attestation:

```bash
# A standalone binary downloaded from the release
gh attestation verify depscan-linux-amd64 --repo owasp-dep-scan/dep-scan

# The container image, by digest
gh attestation verify oci://ghcr.io/owasp-dep-scan/dep-scan@sha256:<digest> --repo owasp-dep-scan/dep-scan

# A wheel installed from PyPI (after downloading it)
gh attestation verify owasp_depscan-<VERSION>-py3-none-any.whl --repo owasp-dep-scan/dep-scan
```

The release also carries `depscan-self-vex.cdx.json`, the VEX document
`depscan vex` wrote of dep-scan's own scan, and an SBOM beside every
standalone binary and for the source and the image.

### Support for 6.3.x

<The support statement from the migration guide, with the end date the
maintainers set: security and data-correctness fixes on release/6.3.x
until that date; new features and checks are 7.x only.>

### Updating the pinned image

The GitHub Action, the CI templates under `contrib/ci/` and the CI page
pin the release image by digest. After publishing, run:

```bash
python3 contrib/release/update_image_digest.py --tag v<VERSION> --commit <full commit sha>
```

and commit the result, so the next scan a user copies from the docs runs
the released image.
