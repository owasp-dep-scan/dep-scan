"""The cdxgen calling contract, exercised through a fake cdxgen.

The fake is a Python script started through ``sys.executable``, so it runs on
Windows too and needs no execute bit. It answers ``--version`` from an
environment variable, writes a minimal BOM to the ``-o`` path, an empty
document to every ``--*-slices-file`` and ``--introspect-json`` path, and
appends every invocation to a JSON record file. A test that expects cdxgen to
run asserts on that record, which is also the positive control that the fake
was called.

What is asserted here is the full argument list for each profile and
lifecycle, that the version cdxgen reports never stops a scan, the
exit-status mapping and secure mode.
"""

import argparse
import json
import os
import sys

import pytest

from analysis_lib.config import SUPPORTED_BOM_PROFILES
from depscan.lib import bom as bom_mod
from xbom_lib import cdxgen as cdxgen_mod

FAKE_CDXGEN_SOURCE = r"""
import json
import os
import sys

argv = sys.argv[1:]
record = os.environ.get("FAKE_CDXGEN_RECORD")
version = os.environ.get("FAKE_CDXGEN_VERSION", "13.8.0")
exit_code = int(os.environ.get("FAKE_CDXGEN_EXIT", "0"))
stderr_text = os.environ.get("FAKE_CDXGEN_STDERR", "")


def append(probe):
    if not record:
        return
    entries = []
    if os.path.exists(record):
        with open(record, encoding="utf-8") as fp:
            try:
                entries = json.load(fp)
            except ValueError:
                entries = []
    entries.append(
        {
            "argv": argv,
            "cwd": os.getcwd(),
            "probe": probe,
            "env": {
                k: v
                for k, v in os.environ.items()
                if k.startswith(("CDXGEN_", "ATOM_"))
            },
        }
    )
    with open(record, "w", encoding="utf-8") as fp:
        json.dump(entries, fp)


if "--version" in argv:
    # cdxgen 13.8.0 prints the name in bold.
    print(f"\x1b[1mCycloneDX Generator {version}\x1b[0m")
    print("Runtime: Node.js, Version: 24.0.0")
    append(probe=True)
    sys.exit(0)

if exit_code in (0, 4, 5):
    for i, arg in enumerate(argv):
        if i + 1 >= len(argv):
            break
        if arg == "-o":
            with open(argv[i + 1], "w", encoding="utf-8") as fp:
                json.dump(
                    {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.6",
                        "components": [
                            {
                                "type": "library",
                                "name": "fakedep",
                                "purl": "pkg:pypi/fakedep@1.0",
                            }
                        ],
                    },
                    fp,
                )
        if arg.endswith("-slices-file"):
            with open(argv[i + 1], "w", encoding="utf-8") as fp:
                json.dump({"columns": [], "callsites": []}, fp)
        if arg == "--introspect-json":
            with open(argv[i + 1], "w", encoding="utf-8") as fp:
                json.dump(
                    {"overall": {"score": 72, "tier": "lockfile", "confidence": "high"}},
                    fp,
                )
if exit_code == 5:
    print(
        "fail-on-error: the methods slice could not be read "
        "(tool: atom-py, exit 3)."
    )
    print(
        "fail-on-error: 1 extractor failure(s) were deferred so the BOM and "
        "the introspection report could be written; exiting 5."
    )
if stderr_text:
    sys.stderr.write(stderr_text)
append(probe=False)
sys.exit(exit_code)
"""


@pytest.fixture
def fake_cdxgen(tmp_path_factory, monkeypatch):
    """Install the fake cdxgen and point every resolver at it.

    Returns the record file path; tests read the recorded invocations from
    it.
    """
    base = tmp_path_factory.mktemp("fake-cdxgen")
    script = base / "fake_cdxgen.py"
    script.write_text(FAKE_CDXGEN_SOURCE, encoding="utf-8")
    record = base / "record.json"
    command = [sys.executable, str(script)]
    monkeypatch.setenv("FAKE_CDXGEN_RECORD", str(record))
    monkeypatch.delenv("FAKE_CDXGEN_VERSION", raising=False)
    monkeypatch.delenv("FAKE_CDXGEN_EXIT", raising=False)
    monkeypatch.delenv("FAKE_CDXGEN_STDERR", raising=False)
    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: command)
    monkeypatch.setattr(bom_mod, "find_cdxgen_cmd", lambda *a, **k: command)
    yield record


def _invocations(record):
    if not os.path.exists(record):
        return []
    with open(record, encoding="utf-8") as fp:
        return json.load(fp)


def _scans(record):
    return [entry for entry in _invocations(record) if not entry["probe"]]


def _make_project(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "requirements.txt").write_text("defusedxml==0.7.1\n", encoding="utf-8")
    reports = tmp_path / "reports"
    reports.mkdir()
    return src, reports


def _options(profile, types, lifecycles, bom_file):
    reports = bom_file.parent
    slices_dir = reports / "slices" / types[0] / "root" if len(types) == 1 else reports
    return {
        "bom_engine": "CdxgenGenerator",
        "project_type": list(types),
        "profile": profile,
        "lifecycles": list(lifecycles),
        "deep": False,
        "reachability_analyzer": "off",
        "slices_dir": str(slices_dir),
        "project_token": None,
    }


def _expected_argv(src, reports, profile, types, lifecycles, bom_name):
    """The argument list depscan hands cdxgen, after the command itself."""
    bom_file = str(reports / bom_name)
    args = []
    args += [f"--type={t}" for t in types]
    args += ["-o", bom_file]
    if profile:
        args.append(f"--profile={profile}")
        if len(types) == 1:
            # The slices files live in the type's slices directory, under the
            # token root, named after their kind alone.
            slices_dir = str(reports / "slices" / types[0] / "root")
            for s in (
                "deps",
                "usages",
                "callsites",
                "data-flow",
                "reachables",
                "semantics",
            ):
                args += [f"--{s}-slices-file", os.path.join(slices_dir, f"{s}.slices.json")]
    # A scan reads the tree it scans without changing it: installs are off
    # unless the caller asked for them.
    args.append("--no-install-deps")
    args += ["--introspect", "--introspect-json", f"{bom_file}.introspection.json"]
    if len(lifecycles) == 1:
        args.append(f"--lifecycle={lifecycles[0]}")
    args.append(str(src))
    return args


@pytest.mark.parametrize("profile", SUPPORTED_BOM_PROFILES)
@pytest.mark.parametrize("lifecycles", [[], ["pre-build"], ["build"]])
def test_argument_list_for_each_profile_and_lifecycle(fake_cdxgen, tmp_path, profile, lifecycles):
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = _options(profile, ["python"], lifecycles, bom_file)
    result = bom_mod.create_bom(str(bom_file), str(src), options)
    assert result.success, result
    expected = _expected_argv(
        src, reports, profile, ["python"], lifecycles, "sbom-python.cdx.json"
    )
    scans = _scans(fake_cdxgen)
    # Positive control: the fake cdxgen ran once for this scan.
    assert len(scans) == 1
    assert scans[0]["argv"] == expected


def test_argument_list_for_two_project_types(fake_cdxgen, tmp_path):
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = _options("research", ["python", "java"], [], bom_file)
    result = bom_mod.create_bom(str(bom_file), str(src), options)
    assert result.success
    expected = _expected_argv(
        src, reports, "research", ["python", "java"], [], "sbom-python.cdx.json"
    )
    scans = _scans(fake_cdxgen)
    assert len(scans) == 1
    assert scans[0]["argv"] == expected
    # Two types share one BOM, so no slices file is pointed anywhere.
    assert not [a for a in scans[0]["argv"] if a.endswith("-slices-file")]


def test_the_supply_chain_check_asks_cdxgen_for_the_formulation(fake_cdxgen, tmp_path):
    """The audit's workflow rules read the run steps cdxgen records in the
    formulation section, so a scan with the supply-chain check passes
    --include-formulation and a scan without it passes nothing."""
    from depscan.commands import checks

    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    resolved = checks.resolve(
        argparse.Namespace(checks="supply-chain", profile=None), expand=False
    )
    assert resolved.options["include_formulation"] is True
    plain = checks.resolve(
        argparse.Namespace(checks="vulnerabilities", profile=None), expand=False
    )
    assert "include_formulation" not in plain.options
    for options, wanted in (
        ({**_options("generic", ["python"], [], bom_file), **resolved.options}, True),
        (_options("generic", ["python"], [], bom_file), False),
    ):
        assert bom_mod.create_bom(str(bom_file), str(src), options).success
        argv = _scans(fake_cdxgen)[-1]["argv"]
        assert ("--include-formulation" in argv) is wanted


def test_slices_files_stay_outside_the_scanned_tree(fake_cdxgen, tmp_path):
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = _options("research", ["python"], [], bom_file)
    assert bom_mod.create_bom(str(bom_file), str(src), options).success
    argv = _scans(fake_cdxgen)[0]["argv"]
    slice_values = [argv[i + 1] for i, a in enumerate(argv) if a.endswith("-slices-file")]
    assert slice_values
    for value in slice_values:
        assert os.path.dirname(value) == str(reports / "slices" / "python" / "root")
        assert not value.startswith(str(src) + os.sep)


@pytest.mark.parametrize("version", ["13.3.0", "11.2.7", "99.4.0", "unknown-dev-build"])
def test_cdxgen_of_any_version_runs_without_a_version_probe(
    fake_cdxgen, tmp_path, monkeypatch, version
):
    """A cdxgen that reports an old, a future or an unreadable version runs
    the scan: its version is never probed or compared."""
    monkeypatch.setenv("FAKE_CDXGEN_VERSION", version)
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = _options("research", ["python"], [], bom_file)
    assert bom_mod.create_bom(str(bom_file), str(src), options).success
    assert [e for e in _invocations(fake_cdxgen) if e["probe"]] == []
    assert len(_scans(fake_cdxgen)) == 1


def test_required_cdxgen_version_runs_the_scan(fake_cdxgen, tmp_path):
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = _options("research", ["python"], [], bom_file)
    assert bom_mod.create_bom(str(bom_file), str(src), options).success
    assert len(_scans(fake_cdxgen)) == 1


# cdxgen 13.8.0's report when ATOM_TIMEOUT stopped atom, printed to stderr
# once per atom run (executeAtom in lib/inventory/atomUtils.js).
ATOM_TIMEOUT_WARNING = (
    "WARN: atom did not finish within 15 seconds and was stopped, so its "
    "results are missing or incomplete. Allow more time with ATOM_TIMEOUT "
    "(milliseconds, atom only) or CDXGEN_TIMEOUT_MS (every external command).\n"
)


def test_atom_timeout_is_kept_as_not_assessed(fake_cdxgen, tmp_path, monkeypatch, caplog):
    """cdxgen exits 0 with a BOM after atom timed out; the warning on its
    stderr is the only sign, so the BOM result must carry it."""
    monkeypatch.setenv("FAKE_CDXGEN_STDERR", ATOM_TIMEOUT_WARNING * 2)
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = _options("research", ["python"], [], bom_file)
    with caplog.at_level("WARNING"):
        result = bom_mod.create_bom(str(bom_file), str(src), options)
    assert len(_scans(fake_cdxgen)) == 1
    assert result.success
    assert result.not_assessed == [bom_mod.ATOM_TIMEOUT_REASON]
    assert "Not assessed (project BOM): atom did not finish" in caplog.text


def test_clean_cdxgen_run_has_nothing_not_assessed(fake_cdxgen, tmp_path):
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = _options("research", ["python"], [], bom_file)
    result = bom_mod.create_bom(str(bom_file), str(src), options)
    assert len(_scans(fake_cdxgen)) == 1
    assert result.success
    assert result.not_assessed == []


def test_path_default_cdxgen_runs_without_a_version_probe(tmp_path, monkeypatch):
    """``cdxgen`` found on PATH is the command that runs, whatever version
    it would report; the generator starts it without asking."""
    monkeypatch.setattr(bom_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: "cdxgen")
    started = []

    def fake_exec(args, *rest, **kwargs):
        started.append(list(args))
        return cdxgen_mod.BOMResult(success=False, command_output="stopped by the test")

    monkeypatch.setattr(cdxgen_mod, "exec_tool", fake_exec)
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = _options("research", ["python"], [], bom_file)
    bom_mod.create_bom(str(bom_file), str(src), options)
    assert started
    assert started[0][0] == "cdxgen"
    assert "--version" not in started[0]


def test_unresolvable_cdxgen_is_refused_with_the_install_command(tmp_path, monkeypatch, caplog):
    monkeypatch.delenv("CDXGEN_CMD", raising=False)
    monkeypatch.setattr(bom_mod, "find_cdxgen_cmd", lambda *a, **k: False)
    monkeypatch.setattr(cdxgen_mod, "find_cdxgen_cmd", lambda *a, **k: False)
    monkeypatch.setattr(bom_mod, "_has_bundled_cdxgen", lambda: False)
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = _options("research", ["python"], [], bom_file)
    with caplog.at_level("ERROR"):
        result = bom_mod.create_bom(str(bom_file), str(src), options)
    assert not result.success
    message = " ".join(r.message for r in caplog.records)
    assert "No cdxgen command was found" in message
    assert "npm install -g @cdxgen/cdxgen" in message


def test_version_is_never_probed_for_a_lifecycle_scan(fake_cdxgen, tmp_path, monkeypatch):
    src, reports = _make_project(tmp_path)
    options = _options("research", ["python"], [], reports / "sbom-build.cdx.json")
    options.update(
        {
            "lifecycle_analysis_mode": True,
            "prebuild_bom_file": str(reports / "sbom-prebuild.cdx.json"),
            "build_bom_file": str(reports / "sbom-build.cdx.json"),
            "postbuild_bom_file": str(reports / "sbom-postbuild.cdx.json"),
            "container_bom_file": str(reports / "sbom-container.cdx.json"),
        }
    )
    # The post-build blint stage is not under test here.
    monkeypatch.setattr(bom_mod, "create_blint_bom", lambda *a, **k: False)
    result = bom_mod.create_bom(options["build_bom_file"], str(src), options)
    assert result.success
    probes = [e for e in _invocations(fake_cdxgen) if e["probe"]]
    # No stage asks cdxgen for its version.
    assert probes == []
    assert len(_scans(fake_cdxgen)) >= 2


@pytest.mark.parametrize(
    "exit_code,expect_success",
    [(0, True), (1, False), (2, False), (4, True), (5, False)],
)
def test_exit_status_mapping(fake_cdxgen, tmp_path, monkeypatch, exit_code, expect_success):
    monkeypatch.setenv("FAKE_CDXGEN_EXIT", str(exit_code))
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = _options("research", ["python"], [], bom_file)
    result = bom_mod.create_bom(str(bom_file), str(src), options)
    assert result.success is expect_success
    if expect_success:
        assert result.bom_files == [str(bom_file)]


def test_exit_four_logs_the_introspection_tier(fake_cdxgen, tmp_path, monkeypatch, caplog):
    """Exit status 4 keeps the BOM and names it as below the introspection
    gate; the inventory stage then logs the fidelity tier and score from
    the introspection record cdxgen's adapter built, not from its own read
    of the report."""
    from types import SimpleNamespace

    from depscan.lib import pipeline

    monkeypatch.setenv("FAKE_CDXGEN_EXIT", "4")
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = _options("research", ["python"], [], bom_file)
    with caplog.at_level("DEBUG"):
        result = bom_mod.create_bom(str(bom_file), str(src), options)
    assert result.success
    assert result.introspection_gate_missed == [str(bom_file)]
    exit_lines = [r for r in caplog.records if "exited 4" in r.message]
    # The exit status is a debug line: the tier line below is the one
    # console line for this BOM.
    assert [r.levelname for r in exit_lines] == ["DEBUG"]
    message = " ".join(r.message for r in caplog.records)
    assert "lockfile" not in message, "the tier is logged from the adapter record, below"

    scan = pipeline.TypeScan(project_type="python")
    scan.bom_files = list(result.bom_files)
    scan.introspection_gate_missed = list(result.introspection_gate_missed)
    ctx = SimpleNamespace(reports_dir=str(reports), source_root=str(src))
    caplog.clear()
    with caplog.at_level("WARNING"):
        read = pipeline._cdxgen_adapter_result(ctx, scan)
    assert read is not None and read.status == "completed", read and read.reason
    tier = [r.message for r in caplog.records if r.message.startswith("cdxgen fidelity")]
    assert tier == [
        "cdxgen fidelity for sbom-python.cdx.json: tier lockfile, score 72/100, below the "
        f"gate (see {bom_file}.introspection.json)."
    ]


def test_exit_zero_logs_no_introspection_tier(fake_cdxgen, tmp_path, caplog):
    """A BOM above the introspection gate logs no tier line."""
    from types import SimpleNamespace

    from depscan.lib import pipeline

    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    result = bom_mod.create_bom(
        str(bom_file), str(src), _options("research", ["python"], [], bom_file)
    )
    assert result.success and result.introspection_gate_missed == []
    scan = pipeline.TypeScan(project_type="python")
    scan.bom_files = list(result.bom_files)
    with caplog.at_level("WARNING"):
        pipeline._cdxgen_adapter_result(
            SimpleNamespace(reports_dir=str(reports), source_root=str(src)), scan
        )
    assert not [r for r in caplog.records if "cdxgen fidelity" in r.message]


def test_exit_five_stops_and_names_each_extractor_failure(
    fake_cdxgen, tmp_path, monkeypatch, caplog
):
    # cdxgen 13.8.0 exits 5 only under --fail-on-error, so the scan stops.
    monkeypatch.setenv("FAKE_CDXGEN_EXIT", "5")
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = {**_options("research", ["python"], [], bom_file), "fail_on_error": True}
    with caplog.at_level("ERROR"):
        result = bom_mod.create_bom(str(bom_file), str(src), options)
    assert not result.success
    failures = [r.message for r in caplog.records if "exited 5" in r.message]
    # One record for the one extractor; the closing summary line is not a failure.
    assert len(failures) == 1
    assert "atom-py" in failures[0]


def test_extractor_failures_skip_the_summary_line():
    output = (
        "fail-on-error: the methods slice could not be read (tool: atom-py, exit 3).\n"
        "fail-on-error: pip install failed (tool: pip).\n"
        "fail-on-error: 2 extractor failure(s) were deferred so the BOM and the "
        "introspection report could be written; exiting 5.\n"
    )
    assert bom_mod._extractor_failures(output) == [
        "fail-on-error: the methods slice could not be read (tool: atom-py, exit 3).",
        "fail-on-error: pip install failed (tool: pip).",
    ]


@pytest.mark.parametrize(
    "version", ["13.8.0", "13.10.0", "14.0.0", "13.7.9", "13.8.0-beta.1", "13.8.1-rc.1"]
)
def test_the_cdxgen_version_line_is_read(fake_cdxgen, version):
    """The version line ``depscan doctor`` reports is read from cdxgen's
    ANSI-wrapped output, pre-releases included; nothing compares it."""
    import subprocess

    monkeypatch_env = dict(os.environ, FAKE_CDXGEN_VERSION=version)
    output = subprocess.run(
        [*cdxgen_mod.as_command_list(cdxgen_mod.find_cdxgen_cmd()), "--version"],
        capture_output=True,
        text=True,
        env=monkeypatch_env,
        check=False,
    ).stdout
    found = cdxgen_mod._VERSION_RE.search(output)
    # Positive control: the ANSI-wrapped version line was read.
    assert found is not None
    assert found.group(1) == version


def test_other_exit_status_is_named_in_the_message(fake_cdxgen, tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("FAKE_CDXGEN_EXIT", "3")
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = _options("research", ["python"], [], bom_file)
    with caplog.at_level("ERROR"):
        result = bom_mod.create_bom(str(bom_file), str(src), options)
    assert not result.success
    reason = result.failure_reason or ""
    assert "status 3" in reason
    assert "Rerun with --debug" in reason
    # The inventory stage logs the reason as the scan's one error line, so
    # the generator does not log it as well.
    assert not any("status 3" in r.message for r in caplog.records)


def test_remote_repository_runs_cdxgen_in_secure_mode(fake_cdxgen, tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    bom_file = reports / "sbom-java.cdx.json"
    options = _options("research", ["java"], [], bom_file)
    result = bom_mod.create_bom(str(bom_file), "https://github.com/example/untrusted", options)
    assert result.success
    scans = _scans(fake_cdxgen)
    assert len(scans) == 1
    assert scans[0]["env"].get("CDXGEN_SECURE_MODE") == "true"
    # A remote source is passed through untouched.
    assert scans[0]["argv"][-1] == "https://github.com/example/untrusted"


def test_server_initiated_scan_runs_cdxgen_in_secure_mode(fake_cdxgen, tmp_path):
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = _options("generic", ["python"], [], bom_file)
    # The depscan server sends these options; the CLI never does.
    options["multiProject"] = True
    options["path"] = str(src)
    assert bom_mod.create_bom(str(bom_file), str(src), options).success
    scans = _scans(fake_cdxgen)
    assert len(scans) == 1
    assert scans[0]["env"].get("CDXGEN_SECURE_MODE") == "true"


def test_local_directory_scan_does_not_force_secure_mode(fake_cdxgen, tmp_path):
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = _options("research", ["python"], [], bom_file)
    assert bom_mod.create_bom(str(bom_file), str(src), options).success
    scans = _scans(fake_cdxgen)
    assert scans[0]["env"].get("CDXGEN_SECURE_MODE") is None


def test_introspection_report_is_written_next_to_the_bom(fake_cdxgen, tmp_path):
    src, reports = _make_project(tmp_path)
    bom_file = reports / "sbom-python.cdx.json"
    options = _options("research", ["python"], [], bom_file)
    assert bom_mod.create_bom(str(bom_file), str(src), options).success
    intro = str(bom_file) + ".introspection.json"
    assert os.path.exists(intro)
    with open(intro, encoding="utf-8") as fp:
        assert json.load(fp)["overall"]["tier"] == "lockfile"


@pytest.mark.parametrize("install_deps, expected", [(None, False), (True, True)])
def test_the_cdxgen_server_request_names_install_deps_in_its_own_spelling(
    tmp_path, monkeypatch, install_deps, expected
):
    """The server reads installDeps; a scan sends false unless the caller
    asked for installs, and never the snake-case option it would ignore."""
    posted = {}

    class FakeResponse:
        status_code = 200

        def json(self):
            return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def post(self, url, json=None, headers=None):
            posted.update(json or {})
            return FakeResponse()

    monkeypatch.setattr(cdxgen_mod.httpx, "Client", FakeClient)
    options = {"cdxgen_server": "http://127.0.0.1:9090", "project_type": ["js"]}
    if install_deps is not None:
        options["install_deps"] = install_deps
    result = cdxgen_mod.CdxgenServerGenerator(
        str(tmp_path), str(tmp_path / "bom.json"), options=options
    ).generate()
    assert result.success
    assert posted["installDeps"] is expected
    assert "install_deps" not in posted
