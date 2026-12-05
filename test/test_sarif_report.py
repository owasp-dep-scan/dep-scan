"""``depscan report --format sarif -o``: where the SARIF goes, and that the
re-evaluated gate result never shares the destination.

Before, ``-o`` was both the SARIF destination and the file the gate result
was written to, so a directory raised IsADirectoryError, a new name that
was not ``.sarif`` raised FileExistsError once the gate result had taken
it, and ``name.sarif`` was silently overwritten by the SARIF.
"""

import json

import pytest

from test.test_decisions_cli import FAIL_HIGH, _scan_argv, _write, _write_bom, run_main
from test.test_decisions_cli import scan_stubs  # noqa: F401 - the fixture below uses it

pytestmark = pytest.mark.usefixtures("scan_stubs")


def _gated_scan(tmp_path, monkeypatch):
    bom = _write_bom(tmp_path / "app.cdx.json")
    reports = tmp_path / "reports"
    decisions = _write(tmp_path / "decisions.toml", FAIL_HIGH)
    assert run_main(monkeypatch, _scan_argv(bom, reports, "--decisions", decisions)) == 3
    return reports, decisions


def _report(monkeypatch, reports, decisions, out):
    return run_main(
        monkeypatch,
        [
            "report",
            str(reports),
            "--format",
            "sarif",
            "--decisions",
            decisions,
            "-o",
            str(out),
        ],
    )


def _is_sarif(path) -> bool:
    document = json.loads(path.read_text())
    return document.get("version") == "2.1.0" and bool(document.get("runs"))


def test_an_existing_directory_takes_the_scan_names_and_loses_stale_files(tmp_path, monkeypatch):
    reports, decisions = _gated_scan(tmp_path, monkeypatch)
    out = tmp_path / "sarif-out"
    out.mkdir()
    (out / "depscan-2.sarif").write_text("{}")
    (out / "keep.txt").write_text("not ours")
    assert _report(monkeypatch, reports, decisions, out) == 3
    assert sorted(path.name for path in out.iterdir()) == ["depscan.sarif", "keep.txt"]
    assert _is_sarif(out / "depscan.sarif")


def test_a_new_name_without_a_sarif_suffix_is_a_directory(tmp_path, monkeypatch):
    reports, decisions = _gated_scan(tmp_path, monkeypatch)
    out = tmp_path / "new-dir"
    assert _report(monkeypatch, reports, decisions, out) == 3
    assert out.is_dir()
    assert _is_sarif(out / "depscan.sarif")


def test_a_sarif_file_name_holds_the_sarif_not_the_gate_result(tmp_path, monkeypatch):
    reports, decisions = _gated_scan(tmp_path, monkeypatch)
    for name in ("results.sarif", "results.sarif.json"):
        out = tmp_path / name
        assert _report(monkeypatch, reports, decisions, out) == 3
        assert out.is_file()
        assert _is_sarif(out), name
        assert "summary" not in json.loads(out.read_text())
    assert not (tmp_path / "results.sarif.json.sarif").exists()
