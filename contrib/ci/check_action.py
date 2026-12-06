"""Check the repository's composite GitHub Actions: the metadata schema,
the shell of every ``run`` script, expressions inside scripts and action
pinning.

actionlint (as of 1.7) lints workflow files but reads a composite action's
metadata only as a workflow, which does not apply; this checker covers what
it cannot, for each action file:

- the metadata validates against GitHub's action metadata schema, vendored
  as ``github-action.schema.json`` beside this file (from
  https://json.schemastore.org/github-action.json, SchemaStore, Apache
  License 2.0, fetched 2026-12-06), so the check makes no network call;
- every composite step with a ``run`` declares ``shell: bash`` and its
  script passes shellcheck at warning level;
- no ``run`` script, heredocs included, contains a ``${{`` expression: an
  input or context value substituted into the script text is a script
  injection, so values reach a script through ``env:`` only;
- every ``uses:`` names a full 40-character commit SHA, or a local
  ``./`` path.

Run from the repository root:

    python3 contrib/ci/check_action.py [PATH ...]

Each PATH is an ``action.yml``/``action.yaml`` file; the default is the
repository's ``action.yml``. The exit code is 1 when anything is found.
"""

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import jsonschema
import yaml

SCHEMA = Path(__file__).parent / "github-action.schema.json"
PINNED_USES = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")


def load_schema() -> dict:
    """The vendored action metadata schema."""
    return json.loads(SCHEMA.read_text(encoding="utf-8"))


def check_run_script(name: str, script: str) -> list:
    """Shellcheck one step's ``run`` body; the findings, or an empty list."""
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, encoding="utf-8") as fp:
        fp.write("# shellcheck shell=bash\n")
        fp.write(script)
        path = Path(fp.name)
    try:
        proc = subprocess.run(
            ["shellcheck", "-S", "warning", str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        path.unlink()
    if proc.returncode:
        return [f"step {name!r}: shellcheck:\n{proc.stdout}"]
    return []


def check_expressions(name: str, script: str) -> list:
    """Every ``${{`` in a ``run`` body, heredocs included, by line."""
    return [
        f"step {name!r}: line {number} of run puts an expression in the script text "
        f"(pass it through env: instead): {line.strip()}"
        for number, line in enumerate(script.splitlines(), start=1)
        if "${{" in line
    ]


def check_uses(name: str, uses: str) -> list:
    """A ``uses:`` must be a local path or pinned to a full commit SHA."""
    if uses.startswith("./") or PINNED_USES.match(uses.split("#", 1)[0].strip()):
        return []
    return [f"step {name!r}: uses {uses!r} is not pinned to a full 40-character commit SHA"]


def check_action(path: Path) -> list:
    """One action metadata file: every finding, prefixed with the path."""
    findings = []
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    validator = jsonschema.Draft7Validator(load_schema())
    for error in sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path)):
        where = "/".join(str(p) for p in error.absolute_path) or "(top)"
        findings.append(f"schema: {error.message} at {where}")
    runs = document.get("runs") or {}
    if runs.get("using") == "composite":
        for index, step in enumerate(runs.get("steps") or []):
            name = step.get("name", step.get("id", f"#{index + 1}"))
            if "uses" in step:
                findings.extend(check_uses(name, str(step["uses"])))
            script = step.get("run")
            if not script:
                continue
            declared = step.get("shell")
            if declared != "bash":
                findings.append(f"step {name!r} declares shell {declared!r}, not bash")
            findings.extend(check_expressions(name, script))
            findings.extend(check_run_script(name, script))
    return [f"{path}: {finding}" for finding in findings]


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
    print(
        f"Checked {len(paths)} composite action(s): schema, shell scripts, "
        "expressions and pins clean."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
