#!/usr/bin/env python3
"""Smoke test a standalone dep-scan binary.

Runs the binary the way a user would: ``version`` and ``--help``, the doctor
gate, a scan of a package URL and a scan of a directory that needs the
bundled cdxgen. Every command has to exit 0, and the reports are read to see
that the scan assessed something. Only the standard library is used, so the
same script runs on Linux, inside an Alpine container, on macOS and on
Windows.

Usage:
    python3 build/sea-hooks/smoke_test.py --binary dist/depscan-linux-amd64 \\
        --cdxgen-version v13.12.0 --work-dir /tmp/sea-smoke

The scans use the vulnerability database the environment selects
(``VDB_DATABASE_URL``, ``VDB_HOME``). ``--scan-arg=--offline`` scans with
the database already on the machine.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

#: The capabilities a standalone binary must have on every platform. The
#: binaries carry cdxgen and blint, and neither cdx-audit nor atom, so
#: supply-chain and memory-safety are not available in them.
DOCTOR_CAPABILITIES = "reachability,license,mcp,services,ai,binary,crypto"

PURL = "pkg:pypi/requests@2.32.0"


class SmokeFailure(Exception):
    """A smoke test did not get what it asked of the binary."""


def require(condition: object, message: str) -> None:
    if not condition:
        raise SmokeFailure(message)


def read_json(path: Path) -> dict:
    require(path.is_file(), f"the scan wrote no {path.name}")
    return json.loads(path.read_text(encoding="utf-8"))


def check_doctor(document: dict, cdxgen_version: str) -> None:
    """The doctor must report the bundled cdxgen, at the version that was bundled,
    and must have loaded the disassembler blint uses."""
    tools = {tool["name"]: tool for tool in document.get("tools", [])}
    cdxgen = tools.get("cdxgen") or {}
    expected = cdxgen_version.removeprefix("v")
    require(
        cdxgen.get("source") == "bundled-sea",
        f"doctor did not use the bundled cdxgen: source {cdxgen.get('source')!r}",
    )
    require(
        cdxgen.get("version") == expected,
        f"the bundled cdxgen reports version {cdxgen.get('version')!r}, expected {expected!r}",
    )
    nyxstone = tools.get("nyxstone") or {}
    require(
        nyxstone.get("path") and not nyxstone.get("reason"),
        f"the binary cannot load the disassembler: {nyxstone.get('reason')!r}",
    )


def check_purl_scan(manifest: dict, findings: dict) -> None:
    """The package URL was recorded, matched against the database and found vulnerable."""
    require(
        any(
            entry.get("type") == "purl" and entry.get("path") == PURL
            for entry in manifest.get("inputs") or []
        ),
        f"the manifest does not record the purl target: {manifest.get('inputs')}",
    )
    matching = [s for s in manifest.get("stages") or [] if s.get("name") == "matching"]
    require(
        matching and all(s.get("status") == "completed" for s in matching),
        f"the vulnerability stage did not complete: {matching}",
    )
    found = findings.get("findings") or []
    require(found, f"no finding for {PURL}, which has published advisories")
    for finding in found:
        require(
            finding.get("components") == [PURL],
            f"unexpected components {finding.get('components')}",
        )


def check_bom(bom: dict) -> None:
    """cdxgen ran and saw the requirement."""
    purls = [component.get("purl") or "" for component in bom.get("components") or []]
    require(
        any(purl.split("?")[0] == PURL for purl in purls),
        f"the BOM does not list {PURL}: {purls[:20]}",
    )


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess:
    print(f"$ {' '.join(command)}", flush=True)
    result = subprocess.run(command, check=False, **kwargs)
    require(result.returncode == 0, f"{command[1:3]} exited with code {result.returncode}")
    return result


def smoke(binary: str, work: Path, cdxgen_version: str, scan_args: list[str]) -> None:
    on_path = shutil.which("cdxgen")
    require(on_path is None, f"cdxgen is on PATH at {on_path}; the bundled one would not be used")
    require(
        "CDXGEN_CMD" not in os.environ, "CDXGEN_CMD is set; the bundled cdxgen would not be used"
    )

    run([binary, "version"])
    run([binary, "--help"], stdout=subprocess.DEVNULL)

    run([binary, "doctor", "--require", DOCTOR_CAPABILITIES])
    report = run([binary, "doctor", "--format", "json"], stdout=subprocess.PIPE, encoding="utf-8")
    check_doctor(json.loads(report.stdout), cdxgen_version)

    # Reports of an earlier run would satisfy the checks, so start empty.
    for name in ("purl-reports", "fixture", "reports"):
        shutil.rmtree(work / name, ignore_errors=True)
    purl_reports = work / "purl-reports"
    run([binary, "scan", PURL, "-o", str(purl_reports), "--no-banner", *scan_args])
    check_purl_scan(
        read_json(purl_reports / "depscan.manifest.json"),
        read_json(purl_reports / "depscan.findings.json"),
    )

    fixture = work / "fixture"
    fixture.mkdir(parents=True)
    (fixture / "requirements.txt").write_text("requests==2.32.0\n", encoding="utf-8")
    reports = work / "reports"
    # --csaf loads the bundled VEX schemas and the HTML report the bundled templates.
    run([binary, "scan", str(fixture), "-o", str(reports), "--csaf", "--no-banner", *scan_args])
    boms = sorted(reports.glob("sbom-*.cdx.json"))
    require(boms, "the scan wrote no BOM; the bundled cdxgen did not run")
    check_bom(read_json(boms[0]))
    require(list(reports.glob("*.csaf.json")), "no CSAF VEX document was written")
    html = reports / "depscan.html"
    require(
        html.is_file() and 'id="policy"' in html.read_text(encoding="utf-8"),
        "no rendered HTML report was written; the report templates are not bundled",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--binary", required=True)
    parser.add_argument("--cdxgen-version", required=True)
    parser.add_argument("--work-dir", required=True, type=Path)
    parser.add_argument("--scan-arg", action="append", default=[], help="Extra scan argument")
    args = parser.parse_args(argv)
    try:
        smoke(
            str(Path(args.binary).resolve()),
            args.work_dir.resolve(),
            args.cdxgen_version,
            args.scan_arg,
        )
    except SmokeFailure as failure:
        print(f"::error::{failure}")
        return 1
    print("Smoke test passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
