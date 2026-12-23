"""The SBOM and smoke test scripts of the standalone binaries."""

import hashlib
import importlib.util
import io
import json
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from email.message import Message
from importlib import metadata
from pathlib import Path

import jsonschema
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load(name: str):
    spec = importlib.util.spec_from_file_location(
        name, REPO_ROOT / "build/sea-hooks" / f"{name}.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


binary_sbom = _load("binary_sbom")
smoke_test = _load("smoke_test")


@pytest.fixture(autouse=True)
def quiet():
    """Keep what the scripts print out of the CI log.

    pytest runs with ``-s``, and GitHub turns an ``::error::`` or
    ``::warning::`` line that a test provokes into an annotation on the run.
    ``capsys`` would not do: it passes on what a test leaves unread.
    """
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        yield


def _write(path: Path, text: str = "") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _installed(site: Path, name: str, files=(), editable: Path | None = None):
    """A distribution on disk, as an installer records it."""
    info = site / f"{name.replace('-', '_')}-1.0.dist-info"
    _write(info / "METADATA", f"Metadata-Version: 2.4\nName: {name}\nVersion: 1.0\n")
    _write(info / "RECORD", "".join(f"{file},,\n" for file in files))
    if editable:
        direct = {"url": editable.as_uri(), "dir_info": {"editable": True}}
        _write(info / "direct_url.json", json.dumps(direct))
    return metadata.PathDistribution(info)


def test_bundled_files_are_traced_to_their_distributions(tmp_path):
    project = tmp_path / "project"
    venv = project / ".venv"
    site = venv / "site-packages"
    recorded = _write(site / "blint" / "cli.py")
    main_source = _write(project / "depscan" / "cli.py")
    member_source = _write(project / "packages" / "lib" / "src" / "lib.py")
    stray = _write(site / "generated.py")
    distributions = [
        _installed(site, "blint", ["blint/cli.py"]),
        _installed(site, "owasp-depscan", editable=project),
        _installed(site, "ds-lib", editable=project / "packages" / "lib"),
        _installed(site, "unused", ["unused.py"]),
    ]
    work = tmp_path / "work"
    toc = (
        [str(main_source)],
        [("blint.cli", str(recorded), "PYMODULE")],
        [("lib", str(member_source), "PYMODULE"), ("generated", str(stray), "PYMODULE")],
        [("cli", str(main_source), "PYSOURCE")],
    )
    _write(work / "Analysis-00.toc", repr(toc))

    entries = binary_sbom.toc_entries(work)
    found, unowned = binary_sbom.attribute(
        {source for _, source, _ in entries}, distributions, prefix=str(venv)
    )

    assert [d.metadata["Name"] for d in found] == ["blint", "ds-lib", "owasp-depscan"]
    assert unowned == {str(stray)}


def test_unowned_libraries_are_listed_and_the_rest_is_counted(tmp_path):
    stdlib = tmp_path / "python" / "lib"
    library = _write(tmp_path / "brew" / "libssl.so", "ssl")
    extension = _write(stdlib / "lib-dynload" / "_ssl.so", "ext")
    module = _write(stdlib / "json.py")
    data = _write(tmp_path / "brew" / "cert.pem")
    owned = _write(tmp_path / "site" / "owned.so")
    entries = [
        ("libssl.so", str(library), "BINARY"),
        ("lib-dynload\\_ssl.so".replace("\\", "/"), str(extension), "EXTENSION"),
        ("json", str(module), "PYMODULE"),
        ("cert.pem", str(data), "DATA"),
        ("owned.so", str(owned), "BINARY"),
    ]
    unowned = {str(path) for path in (library, extension, module, data)}

    files, properties = binary_sbom.unowned_parts(entries, unowned, stdlib=str(stdlib))

    assert [f["name"] for f in files] == ["lib-dynload/_ssl.so", "libssl.so"]
    assert files[1]["hashes"][0]["content"] == hashlib.sha256(b"ssl").hexdigest()
    assert {p["name"].rsplit(":", 1)[1]: p["value"] for p in properties} == {
        "stdlib-modules": "1",
        "files": "1",
        "file-names": "cert.pem",
        "static-libraries": binary_sbom.STATIC_NOTE,
    }
    document = _sbom(tmp_path, None, files=files, properties=properties)
    text = json.dumps(document)
    assert str(tmp_path) not in text and tmp_path.as_posix() not in text
    assert {f["bom-ref"] for f in files} <= set(document["dependencies"][0]["dependsOn"])


def test_a_table_of_contents_names_are_written_with_forward_slashes(tmp_path):
    source = str(_write(tmp_path / "x.pyd"))
    toc = [("lib\\x.pyd", source, "EXTENSION")]
    _write(tmp_path / "work" / "Analysis-00.toc", repr(toc))
    assert binary_sbom.toc_entries(tmp_path / "work") == [("lib/x.pyd", source, "EXTENSION")]


def test_a_work_directory_without_a_table_of_contents_is_an_error(tmp_path):
    with pytest.raises(SystemExit):
        binary_sbom.toc_entries(tmp_path)


def _published(version="13.11.0"):
    return {
        "specVersion": "1.6",
        "metadata": {
            "component": {
                "type": "application",
                "name": "@cdxgen/cdxgen",
                "version": version,
                "bom-ref": "pkg:generic/@cdxgen/cdxgen@13.11.0",
            }
        },
        "components": [
            {"type": "library", "name": "got", "version": "1", "bom-ref": "pkg:npm/got@1"}
        ],
        "dependencies": [
            {
                "ref": "pkg:generic/@cdxgen/cdxgen@13.11.0",
                "dependsOn": ["pkg:npm/got@1", "pkg:npm/gone@1"],
            }
        ],
    }


def _sbom(tmp_path, published, names=("owasp-depscan", "blint"), **extra):
    binary = _write(tmp_path / "depscan-linux-amd64", "binary")
    distributions = [_installed(tmp_path / "site", name) for name in names]
    return binary_sbom.build_sbom(binary, distributions, "v13.11.0", "a" * 64, published, **extra)


@pytest.mark.parametrize("published", [_published(), None], ids=["published", "no-sbom"])
def test_the_sbom_is_valid_and_describes_the_binary(tmp_path, published):
    document = _sbom(tmp_path, published)
    output = tmp_path / "out.cdx.json"
    binary_sbom.write_sbom(document, output)

    schema = json.loads((REPO_ROOT / "contrib" / "bom-1.6.schema.json").read_text("utf-8"))
    validator = jsonschema.Draft7Validator(
        {k: v for k, v in schema.items() if k != "$schema"},
    )
    # License and signature definitions live in separate schema files.
    errors = [e for e in validator.iter_errors(document) if "licenses" not in e.path]
    assert errors == []
    root = document["metadata"]["component"]
    assert root["name"] == "depscan-linux-amd64"
    assert root["hashes"][0]["content"] == (
        "9a3a45d01531a20e89ac6ae10b0b0beb0492acd7216a368aa062d1a5fecaf9cd"
    )
    assert document["serialNumber"].startswith("urn:uuid:")
    components = {c["name"]: c for c in document["components"]}
    assert {"owasp-depscan", "blint", "cdxgen", "cpython"} <= set(components)
    cdxgen = components["cdxgen"]
    assert cdxgen["version"] == "13.11.0"
    assert cdxgen["hashes"] == [{"alg": "SHA-256", "content": "a" * 64}]
    assert ("got" in components) == bool(published)
    refs = {c["bom-ref"] for c in document["components"]} | {root["bom-ref"]}
    for entry in document["dependencies"]:
        assert entry["ref"] in refs and set(entry["dependsOn"]) <= refs
    assert cdxgen["bom-ref"] in document["dependencies"][0]["dependsOn"]


def test_an_sbom_of_another_cdxgen_is_refused(tmp_path):
    with pytest.raises(SystemExit):
        _sbom(tmp_path, _published("13.10.1"))


def test_an_sbom_without_blint_or_over_the_limit_is_not_written(tmp_path, monkeypatch):
    output = tmp_path / "out.cdx.json"
    with pytest.raises(SystemExit, match="blint"):
        binary_sbom.write_sbom(_sbom(tmp_path, None, names=("owasp-depscan",)), output)
    monkeypatch.setattr(binary_sbom, "MAX_SBOM_BYTES", 100)
    with pytest.raises(SystemExit, match="limit"):
        binary_sbom.write_sbom(_sbom(tmp_path, None), output)
    assert not output.exists()


@pytest.mark.parametrize("status", [404, 503])
def test_only_a_missing_cdxgen_sbom_is_tolerated(monkeypatch, status):
    def urlopen(url, timeout):
        raise urllib.error.HTTPError(url, status, "no", Message(), None)

    monkeypatch.setattr(binary_sbom.urllib.request, "urlopen", urlopen)
    if status == 404:
        assert binary_sbom.fetch_cdxgen_sbom("https://example.invalid/x") is None
    else:
        with pytest.raises(urllib.error.HTTPError):
            binary_sbom.fetch_cdxgen_sbom("https://example.invalid/x")


def _doctor(source="bundled-sea", version="13.11.0", disassembler=None):
    nyxstone = disassembler or {"path": "/tmp/_MEI/nyxstone", "reason": None}
    return {
        "tools": [
            {"name": "cdxgen", "source": source, "version": version},
            {"name": "nyxstone", **nyxstone},
        ]
    }


def test_the_doctor_check_wants_the_bundled_cdxgen_at_its_version():
    smoke_test.check_doctor(_doctor(), "v13.11.0")
    for document in (_doctor(source="env"), _doctor(version=None), _doctor(version="13.10.1")):
        with pytest.raises(smoke_test.SmokeFailure):
            smoke_test.check_doctor(document, "v13.11.0")


def test_the_doctor_check_wants_a_disassembler_that_loads():
    missing = _doctor(disassembler={"path": None, "reason": "cannot be imported"})
    with pytest.raises(smoke_test.SmokeFailure, match="disassembler"):
        smoke_test.check_doctor(missing, "v13.11.0")


def _manifest(status="completed"):
    return {
        "inputs": [{"type": "purl", "path": smoke_test.PURL}],
        "stages": [{"name": "matching", "status": status}],
    }


def test_the_purl_check_wants_a_finding_and_a_completed_match():
    findings = {"findings": [{"components": [smoke_test.PURL]}]}
    smoke_test.check_purl_scan(_manifest(), findings)
    for manifest, document in (
        (_manifest(), {"findings": []}),
        (_manifest("not-assessed"), findings),
        ({"inputs": _manifest()["inputs"], "stages": []}, findings),
        (_manifest(), {"findings": [{"components": ["pkg:pypi/other@1"]}]}),
    ):
        with pytest.raises(smoke_test.SmokeFailure):
            smoke_test.check_purl_scan(manifest, document)


def test_the_bom_check_wants_the_scanned_requirement():
    smoke_test.check_bom({"components": [{"purl": smoke_test.PURL}]})
    for bom in ({"components": []}, {}, {"components": [{"purl": "pkg:pypi/requests@2.31.0"}]}):
        with pytest.raises(smoke_test.SmokeFailure):
            smoke_test.check_bom(bom)


def test_the_smoke_test_refuses_a_cdxgen_on_path(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(smoke_test.shutil, "which", lambda name: "/usr/bin/cdxgen")
    arguments = ["--binary", "depscan", "--cdxgen-version", "v13.11.0"]
    assert smoke_test.main([*arguments, "--work-dir", str(tmp_path)]) == 1
    assert "cdxgen is on PATH" in capsys.readouterr().out
