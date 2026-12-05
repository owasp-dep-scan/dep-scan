"""Check the repository's composite GitHub Actions against GitHub's own
action metadata schema, and every embedded ``run`` script with shellcheck.

actionlint (as of 1.7) lints workflow files but reads a composite action's
metadata only as a workflow, which does not apply; this checker covers what
it cannot: the metadata schema, and the shell of each step's ``run``, with
the ``shell: bash`` every composite step declares.

Run from the repository root:

    python3 contrib/ci/check_action.py [PATH ...]

Each PATH is an ``action.yml``/``action.yaml`` file; the default is the
repository's ``action.yml``. The schema is fetched from the JSON Schema
store once and cached under the system temp directory, so an air-gapped run
can drop a copy at ``contrib/ci/github-action.schema.json`` and the checker
prefers it.
"""

import json
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

import jsonschema
import yaml

SCHEMA_URL = "https://json.schemastore.org/github-action.json"
SCHEMA_CACHE = Path(tempfile.gettempdir()) / "github-action.schema.json"
VENDORED_SCHEMA = Path(__file__).parent / "github-action.schema.json"


def load_schema() -> dict:
    """The action metadata schema, vendored copy first, cache second."""
    if VENDORED_SCHEMA.is_file():
        return json.loads(VENDORED_SCHEMA.read_text(encoding="utf-8"))
    if not SCHEMA_CACHE.is_file():
        with urllib.request.urlopen(SCHEMA_URL, timeout=60) as fp:
            document = fp.read()
        SCHEMA_CACHE.write_bytes(document)
    return json.loads(SCHEMA_CACHE.read_text(encoding="utf-8"))


def check_run_script(name: str, script: str) -> list:
    """Shellcheck one step's ``run`` body; the findings, or an empty list."""
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, encoding="utf-8") as fp:
        fp.write("# shellcheck shell=bash\n")
        fp.write(script)
        path = fp.name
    proc = subprocess.run(
        ["shellcheck", "-S", "warning", path], capture_output=True, text=True, check=False
    )
    if proc.returncode:
        return [f"step {name!r}:\n{proc.stdout}"]
    return []


def check_action(path: Path) -> list:
    """One action metadata file: schema findings and shell findings."""
    findings = []
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    try:
        jsonschema.validate(document, load_schema())
    except jsonschema.ValidationError as exc:
        findings.append(f"{path}: schema: {exc.message} at {'/'.join(str(p) for p in exc.absolute_path)}")
    runs = document.get("runs") or {}
    if runs.get("using") == "composite":
        for step in runs.get("steps") or []:
            script = step.get("run")
            if not script:
                continue
            declared = step.get("shell")
            if declared != "bash":
                findings.append(
                    f"{path}: composite step {step.get('name', step.get('id', '?'))!r} "
                    f"declares shell {declared!r}, not bash"
                )
            findings.extend(check_run_script(step.get("name", step.get("id", "?")), script))
    return findings


def main(argv: list) -> int:
    paths = [Path(arg) for arg in argv[1:]] or [Path("action.yml")]
    findings = []
    for path in paths:
        findings.extend(check_action(path))
    for finding in findings:
        print(finding, file=sys.stderr)
    if findings:
        print(f"{len(findings)} finding(s) in the composite actions.", file=sys.stderr)
        return 1
    print(f"Checked {len(paths)} composite action(s): schema and shell scripts clean.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
