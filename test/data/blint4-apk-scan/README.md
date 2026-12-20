# blint4-apk-scan: an Android APK scanned with blint 4 (the #584 acceptance run)

One scan directory `depscan scan -t apk --checks binary -o <dir>
a11-jni-rt.apk` wrote, with blint main `f97a726234` writing the SBOM and
dep-scan from this branch. The APK is blint's own JNI fixture
(`blint/tests/data/android/a11-jni-rt.apk`, not kept here), copied into
the scanned tree named `../apk-fixture`.

blint's sbom mode opened the APK and listed the dex and the native
libraries it ships (`sbom-apk.cdx.json`), and its review reported twelve
`binary-hardening` findings (`depscan.findings.json`): the JNI patterns
the fixture labels. This is the acceptance run issue #584 asks for: an
Android APK whose SBOM and findings come from blint 4's own analysis.

Kept as written: `depscan.manifest.json`, `depscan.findings.json`,
`sbom-apk.cdx.json` and `evidence.db` (vacuumed). Cut to what the
readers use: the analysis reports, the dex call graph export, SARIF, HTML
and text reports are not kept. The recording machine's paths are
replaced: the APK is named under `apk-fixture`, and the manifest's tool
commands use the `~/.local/bin` spellings. The manifest's file digests
are computed over the files as kept.
