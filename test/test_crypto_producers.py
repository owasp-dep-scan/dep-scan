"""The crypto producers' current releases against the committed fixtures.

Every test runs the real producer the way the scan drives it, over a copy
of a corpus fixture, and asserts what the crypto adapter keeps from its
report. Each is skipped, with the reason, when its producer is not on
this machine: the argument builders and the adapters are covered against
hand-built reports by the analysis-lib tests, so the skip takes only
these live checks out. Nothing is ever written into the committed tree.
"""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from analysis_lib.evidence.adapters import crypto as crypto_adapter
from analysis_lib.findings.crypto_convert import findings_from_crypto_records

FIXTURES = Path(__file__).parent.parent / "contrib" / "corpus" / "fixtures"
POLYGLOT = FIXTURES / "crypto-polyglot-fixture"

#: The plugins' home beside cdxgen, the layout the npm release ships:
#: <node_modules>/@cdxgen/cdxgen-plugins-bin-<platform>/plugins.
_PLUGIN_FILES = {
    "golem": "golem",
    "rusi": "rusi",
    "kosi": "kosi-all.jar",
}


def _plugin(name: str):
    """One producer's command, from the environment, the PATH, or the
    plugins that ship beside cdxgen; None when the machine has none."""
    env = os.environ.get(f"{name.upper()}_CMD")
    if env and os.path.exists(env):
        return env
    which = shutil.which(name)
    if which:
        return which
    cdxgen = shutil.which("cdxgen")
    if cdxgen:
        resolved = Path(cdxgen).resolve()
        for base in resolved.parents:
            if base.name == "node_modules":
                for cand in sorted((base / "@cdxgen").glob("cdxgen-plugins-bin-*/plugins")):
                    candidate = cand / _PLUGIN_FILES[name]
                    if candidate.exists():
                        return str(candidate)
    return None


def _copy(tree: str, tmp_path: Path) -> Path:
    """A private copy of a fixture subtree, so a run's outputs and caches
    never land in the committed tree."""
    target = tmp_path / tree
    shutil.copytree(POLYGLOT / tree, target)
    return target


def _records(result):
    return result.records


# ---------------------------------------------------------------------------
# golem


@pytest.fixture
def golem_cmd():
    command = _plugin("golem")
    if command is None:
        pytest.skip("golem is not installed on this machine; the live check needs it")
    return command


def test_golem_on_the_go_module(tmp_path, golem_cmd):
    # The scan drives golem at the module root, where go.mod sits, so the
    # copy keeps the whole fixture and golem reads the Go module out of it.
    shutil.copytree(POLYGLOT, tmp_path / "module")
    tree = tmp_path / "module"
    run = subprocess.run(
        [golem_cmd, "analyze", "-dir", ".", "-format", "json"],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
        cwd=str(tree),
    )
    report = json.loads(run.stdout)
    result = crypto_adapter.extract_golem(
        report,
        source="analysis/golem/go/golem-report.json",
        producer_version=str(report.get("tool", {}).get("version") or ""),
        source_root=str(tree),
    )
    records = _records(result)
    assert result.status == "completed"
    weaknesses = [r for r in records if r.kind == "weakness" and r.polarity == "negative"]
    rules = {}
    for record in weaknesses:
        file = record.locations[0].file if record.locations else ""
        rules.setdefault(record.attributes.get("ruleId"), set()).add(file)
    assert rules.get("GOLEM-CRYPTO-WEAK-SHA1") == {"internal/gitid/gitid.go"}
    assert rules.get("GOLEM-CRYPTO-TLS-INSECURE-SKIP-VERIFY") == {"internal/tlsconfig/tls.go"}
    # The negative control stays quiet: the GCM seal with a random nonce is
    # correct use, and the current release reports nothing in it.
    assert not any(
        record.locations
        and record.locations[0].file == "internal/gcm/seal.go"
        and record.kind == "weakness"
        for record in records
    )
    # The inventory names the assets the file uses.
    identities = {
        asset.identity
        for record in records
        if record.kind == "occurrence"
        for asset in record.subject.assets or []
    }
    assert "oid=1.3.14.3.2.26;kind=algorithm" in identities or any(
        identity.startswith("oid=1.3.14.3.2.26") for identity in identities
    )
    findings = findings_from_crypto_records(records)
    sha1 = [f for f in findings if f.rule == "GOLEM-CRYPTO-WEAK-SHA1"]
    assert len(sha1) == 1
    assert sha1[0].properties and any(
        p.name == "crypto.kind" and p.value == "misuse" for p in sha1[0].properties
    )


# ---------------------------------------------------------------------------
# rusi


@pytest.fixture
def rusi_cmd():
    command = _plugin("rusi")
    if command is None:
        pytest.skip("rusi is not installed on this machine; the live check needs it")
    return command


def test_rusi_on_the_rust_subtree(tmp_path, rusi_cmd):
    tree = tmp_path / "rust"
    tree.mkdir()
    shutil.copy(POLYGLOT / "Cargo.toml", tree / "Cargo.toml")
    shutil.copy(POLYGLOT / "Cargo.lock", tree / "Cargo.lock")
    shutil.copytree(POLYGLOT / "src", tree / "src")
    run = subprocess.run(
        [rusi_cmd, "cryptos", "--dir", str(tree)],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    report = json.loads(run.stdout)
    result = crypto_adapter.extract_rusi(
        report,
        source="analysis/rusi/rust/rusi-crypto.json",
        producer_version=str(report.get("tool", {}).get("version") or ""),
        source_root=str(tree),
    )
    records = _records(result)
    assert result.status == "completed"
    # The current release inventories the crates the sources call and
    # reports no weak-crypto finding on the hasher forms this fixture
    # uses: the corpus's rusi rows record that as misses, not as silence.
    library_files = {
        record.locations[0].file
        for record in records
        if record.kind == "occurrence" and record.attributes.get("crate")
    }
    assert "src/job.rs" in library_files, "the md-5 and sha1 uses of job.rs belong in the inventory"
    assert "src/gcm.rs" in library_files, "the aes-gcm use of gcm.rs belongs in the inventory"
    assert "src/lib.rs" in library_files
    assert not [r for r in records if r.kind == "weakness"]
    # A key material's bytes stay out of the records: the nonce material
    # names its file and nothing else.
    for record in records:
        blob = json.dumps(record.attributes or {})
        assert "-----BEGIN" not in blob
        assert "MIIEvQ" not in blob


# ---------------------------------------------------------------------------
# kosi


@pytest.fixture
def kosi_report(tmp_path):
    jar = _plugin("kosi")
    gradle = shutil.which("gradle")
    if jar is None:
        pytest.skip("kosi is not installed on this machine; the live check needs it")
    if gradle is None:
        pytest.skip("gradle is not installed on this machine; the resolved backend needs it")
    tree = tmp_path / "kotlin-tree"
    tree.mkdir()
    shutil.copy(POLYGLOT / "build.gradle.kts", tree / "build.gradle.kts")
    shutil.copy(POLYGLOT / "settings.gradle.kts", tree / "settings.gradle.kts")
    shutil.copytree(POLYGLOT / "kotlin", tree / "kotlin")
    report_path = tmp_path / "kosi-crypto.json"
    run = subprocess.run(
        ["java", "-jar", jar, "analyze", "--dir", str(tree), "--backend", "resolved",
         "--out", str(report_path)],
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )
    if not report_path.is_file():
        pytest.skip(f"kosi wrote no report; gradle resolution failed: {run.stderr[-200:]}")
    return json.loads(report_path.read_text(encoding="utf-8"))


def test_kosi_on_the_kotlin_subtree(tmp_path, kosi_report):
    crypto = kosi_report.get("crypto") or {}
    result = crypto_adapter.extract_kosi(
        kosi_report,
        source="analysis/kosi/kotlin/kosi-report.json",
        producer_version=str(kosi_report.get("tool", {}).get("version") or ""),
        source_root=str(tmp_path / "kotlin-tree"),
    )
    records = _records(result)
    engine_findings = crypto.get("findings") or []
    if not engine_findings:
        # A resolution that produced no crypto findings reads as a reason,
        # never as silence.
        assert result.status != "completed" or not [
            r for r in records if r.kind == "weakness"
        ]
        return
    rules = {}
    for record in records:
        if record.kind == "weakness":
            file = record.locations[0].file if record.locations else ""
            rules.setdefault(record.attributes.get("ruleId"), set()).add(file)
    assert "ecb-mode" in rules
    assert all(
        file == "kotlin/src/main/kotlin/demo/Crypto.kt" for file in rules["ecb-mode"]
    )
    assert "weak-digest" in rules
    findings = findings_from_crypto_records(records)
    ecb = [f for f in findings if f.rule == "ecb-mode"]
    assert ecb and ecb[0].properties and any(
        p.name == "crypto.kind" and p.value == "misuse" for p in ecb[0].properties
    )


# ---------------------------------------------------------------------------
# dosai


def test_dosai_on_the_dotnet_subtree(tmp_path):
    from xbom_lib.dosai import run_dosai_crypto

    if shutil.which("dosai") is None and not os.environ.get("DOSAI_CMD"):
        pytest.skip("dosai is not installed on this machine; the live check needs it")
    tree = tmp_path / "dotnet-tree"
    tree.mkdir()
    for name in ("CryptoFixture.csproj", "Gcm.cs", "Hashing.cs", "UploadHandler.cs", "TlsClient.cs"):
        shutil.copy(POLYGLOT / name, tree / name)
    out = tmp_path / "out"
    out.mkdir()
    result = run_dosai_crypto(str(tree), str(out))
    if result.skipped:
        pytest.skip(result.command_output or "dosai was not available")
    assert result.success, result.command_output
    crypto_path = result.crypto_path
    assert crypto_path, "a successful dosai crypto run names its report"
    report = json.loads(Path(crypto_path).read_text(encoding="utf-8"))
    adapter_result = crypto_adapter.extract_dosai(
        report,
        source=crypto_path,
        producer_version=result.version or "",
        source_root=str(tree),
    )
    records = _records(adapter_result)
    rules = {}
    for record in records:
        if record.kind == "weakness":
            file = record.locations[0].file if record.locations else ""
            rules.setdefault(record.attributes.get("ruleId"), set()).add(file)
    assert rules.get("DOSAI-CRYPTO-WEAK-HASH-SHA1") == {"Hashing.cs"}
    assert "TlsClient.cs" in rules.get("DOSAI-CRYPTO-TLS-CERT-VALIDATION-DISABLED", set())
    # The negative control stays quiet: the AES-GCM seal with a random
    # nonce reports no finding.
    assert not any(
        record.locations
        and record.locations[0].file == "Gcm.cs"
        and record.kind == "weakness"
        for record in records
    )
    findings = findings_from_crypto_records(records)
    sha1 = [f for f in findings if f.rule == "DOSAI-CRYPTO-WEAK-HASH-SHA1"]
    assert len(sha1) == 1
    assert sha1[0].properties and any(
        p.name == "crypto.kind" and p.value == "misuse" for p in sha1[0].properties
    )


# ---------------------------------------------------------------------------
# cdxgen


def _cdxgen_version():
    """The installed cdxgen's version, or None when it cannot be read."""
    cdxgen = shutil.which("cdxgen")
    if cdxgen is None:
        return None
    try:
        out = subprocess.run(
            [cdxgen, "--version"], capture_output=True, text=True, check=False, timeout=120
        )
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", out.stdout or "")
    return tuple(int(part) for part in match.groups()) if match else None


def test_cdxgen_crypto_on_the_js_fixture(tmp_path):
    cdxgen = shutil.which("cdxgen")
    if cdxgen is None:
        pytest.skip("cdxgen is not installed on this machine; the live check needs it")
    version = _cdxgen_version()
    if version is not None and version < (13, 0, 0):
        pytest.skip(
            f"cdxgen {'.'.join(str(p) for p in version)} predates the crypto collection "
            "this check drives; the live assertion needs a 13.x cdxgen"
        )
    tree = tmp_path / "js-tree"
    shutil.copytree(FIXTURES / "crypto-js-fixture", tree)
    out = tmp_path / "bom.json"
    run = subprocess.run(
        [cdxgen, "-t", "js", "--include-crypto", "-o", str(out), str(tree)],
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )
    if not out.is_file():
        pytest.skip(f"cdxgen wrote no BOM: {run.stderr[-200:]}")
    document = json.loads(out.read_text(encoding="utf-8"))
    result = crypto_adapter.extract_bom(
        document,
        source="sbom-js.cdx.json",
        language="js",
        dependencies=document.get("dependencies") or [],
        source_root=str(tree),
    )
    records = _records(result)
    assert result.status == "completed"
    identities = {
        asset.identity
        for record in records
        for asset in record.subject.assets or []
    }
    assert any(identity.startswith("oid=1.2.840.113549.2.5") for identity in identities), (
        "the MD5 of src/cache.js belongs in the inventory"
    )
    assert any(identity.startswith("oid=1.3.14.3.2.26") for identity in identities), (
        "the SHA-1 of ts/src/token.ts belongs in the inventory"
    )
    assert any(identity.startswith("oid=2.16.840.1.101.3.4.1") for identity in identities), (
        "the AES-256-GCM of src/seal.js belongs in the inventory"
    )
    # The certificate-free tree inventories no certificate.
    assert not any(";kind=certificate" in identity for identity in identities)
