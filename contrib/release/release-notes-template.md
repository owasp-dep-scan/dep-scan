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

Build provenance attestations cover the wheels and source distributions
published to PyPI, both container images (the multi-architecture index and
the image of each architecture, under the names `dep-scan` or `depscan` and
`depscan-al9` or `dep-scan-al9`) and the standalone binaries. The wheels,
the image of each architecture and each standalone binary also carry a
CycloneDX SBOM attestation. Nothing else on the release page is attested:
`bom.json`, `depscan-self-vex.cdx.json`, the `.sha256` files and the SBOM
files themselves have no attestation of their own.

`gh attestation verify` checks build provenance unless `--predicate-type`
names another kind, and `--source-ref` limits the result to what was built
from the release tag:

```bash
VERSION=<VERSION>

# A standalone binary downloaded from the release, and its SBOM attestation
gh attestation verify depscan-linux-amd64 --repo owasp-dep-scan/dep-scan \
    --source-ref "refs/tags/v$VERSION"
gh attestation verify depscan-linux-amd64 --repo owasp-dep-scan/dep-scan \
    --source-ref "refs/tags/v$VERSION" --predicate-type https://cyclonedx.org/bom

# A wheel and the source distribution, downloaded from PyPI
gh attestation verify "owasp_depscan-$VERSION-py3-none-any.whl" \
    --repo owasp-dep-scan/dep-scan --source-ref "refs/tags/v$VERSION"
gh attestation verify "owasp_depscan-$VERSION-py3-none-any.whl" \
    --repo owasp-dep-scan/dep-scan --source-ref "refs/tags/v$VERSION" \
    --predicate-type https://cyclonedx.org/bom
gh attestation verify "owasp_depscan-$VERSION.tar.gz" \
    --repo owasp-dep-scan/dep-scan --source-ref "refs/tags/v$VERSION"

# The default and AlmaLinux 9 images: the index, then one architecture
# (use arm64 in place of amd64 for the other)
for image in dep-scan dep-scan-al9; do
    ref="ghcr.io/owasp-dep-scan/$image"
    gh attestation verify "oci://$ref:v$VERSION" \
        --repo owasp-dep-scan/dep-scan --source-ref "refs/tags/v$VERSION"
    digest=$(docker buildx imagetools inspect "$ref:v$VERSION" \
        --format '{{range .Manifest.Manifests}}{{if eq .Platform.Architecture "amd64"}}{{.Digest}}{{end}}{{end}}')
    gh attestation verify "oci://$ref@$digest" \
        --repo owasp-dep-scan/dep-scan --source-ref "refs/tags/v$VERSION"
    gh attestation verify "oci://$ref@$digest" \
        --repo owasp-dep-scan/dep-scan --source-ref "refs/tags/v$VERSION" \
        --predicate-type https://cyclonedx.org/bom
done
```

The release also carries `depscan-self-vex.cdx.json`, the VEX document
`depscan vex` wrote of dep-scan's own scan, a CycloneDX SBOM beside every
standalone binary (`<binary>.cdx.json`), and SBOMs for the source and the
image.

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
