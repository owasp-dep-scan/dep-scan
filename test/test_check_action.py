"""contrib/ci/check_action.py passes the repository's action.yml and fails
a copy with one mistake in it, for each check it makes."""

import importlib.util
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

pytestmark = pytest.mark.skipif(
    shutil.which("shellcheck") is None, reason="the checker runs shellcheck"
)


def load_checker():
    spec = importlib.util.spec_from_file_location(
        "check_action", ROOT / "contrib" / "ci" / "check_action.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def checker():
    return load_checker()


def mutated(tmp_path: Path, old: str, new: str) -> Path:
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert text.count(old) == 1, old
    path = tmp_path / "action.yml"
    path.write_text(text.replace(old, new), encoding="utf-8")
    return path


def test_the_repository_action_is_clean(checker):
    assert checker.check_action(ROOT / "action.yml") == []


def test_the_schema_is_vendored(checker):
    assert checker.SCHEMA.is_file()
    assert "urllib" not in (ROOT / "contrib" / "ci" / "check_action.py").read_text()


def test_a_schema_error_is_found(checker, tmp_path):
    path = mutated(tmp_path, "  using: composite\n", "  using: composite\n  colour: red\n")
    findings = checker.check_action(path)
    assert any("schema:" in f for f in findings), findings


def test_a_shellcheck_warning_is_found(checker, tmp_path):
    path = mutated(
        tmp_path,
        '        set -uo pipefail\n        name="${DEPSCAN_ARTIFACT_NAME',
        '        set -uo pipefail\n        echo "$never_assigned"\n'
        '        name="${DEPSCAN_ARTIFACT_NAME',
    )
    findings = checker.check_action(path)
    assert any("shellcheck" in f and "SC2154" in f for f in findings), findings


def test_a_step_without_bash_is_found(checker, tmp_path):
    path = mutated(
        tmp_path,
        "      name: Find the base branch baseline\n      shell: bash\n",
        "      name: Find the base branch baseline\n      shell: sh\n",
    )
    findings = checker.check_action(path)
    assert any("declares shell 'sh'" in f for f in findings), findings


def test_an_expression_in_a_run_script_is_found(checker, tmp_path):
    path = mutated(
        tmp_path,
        '        name="${DEPSCAN_ARTIFACT_NAME:-dep-scan-$GITHUB_JOB}"\n',
        '        name="${{ inputs.artifact-name }}"\n',
    )
    findings = checker.check_action(path)
    assert any("expression in the script text" in f for f in findings), findings


def test_an_expression_in_a_heredoc_is_found(checker, tmp_path):
    path = mutated(
        tmp_path,
        '        cmd=(depscan scan "$DEPSCAN_SCAN_PATH"',
        '        cmd=(depscan scan "${{ inputs.path }}"',
    )
    findings = checker.check_action(path)
    assert any("expression in the script text" in f for f in findings), findings


def test_an_unpinned_uses_is_found(checker, tmp_path):
    path = mutated(
        tmp_path,
        "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
        "actions/upload-artifact@v7",
    )
    findings = checker.check_action(path)
    assert any("not pinned to a full 40-character commit SHA" in f for f in findings), findings


def test_a_short_sha_is_found(checker, tmp_path):
    path = mutated(
        tmp_path,
        "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
        "actions/upload-artifact@cf430e0",
    )
    assert checker.check_action(path)


def test_main_exits_one_on_a_finding(checker, tmp_path, capsys):
    path = mutated(
        tmp_path,
        "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
        "actions/upload-artifact@main",
    )
    assert checker.main(["check_action.py", str(path)]) == 1
    assert checker.main(["check_action.py", str(ROOT / "action.yml")]) == 0
