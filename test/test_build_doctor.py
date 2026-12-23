"""``depscan doctor --project`` and the scan warnings that lead to it."""

import json
from types import SimpleNamespace

import pytest

from analysis_lib.evidence import Evidence, EvidenceProducer, EvidenceSubject
from analysis_lib.evidence.adapters import AdapterResult
from depscan import commands
from depscan.cli_options import build_parser
from depscan.lib import build_doctor, pipeline
from xbom_lib import cdxgen as cdxgen_mod

FAILED = {
    "overall": {"tier": "manifest", "score": 45, "confidence": "high"},
    "remediation": [
        {
            "remediationId": "jvm.maven.manifest-fallback",
            "summary": "Maven build failed",
            "evidence": {
                "failedCommand": "mvn dependency:tree",
                "cause": "The tree did not succeed",
                "outputExcerpt": "\x1b[31mJAVA_HOME is wrong\x1b[0m\n\nsecond line",
            },
            "actions": [
                {"kind": "install", "command": "sdk install java {{version}}"},
                {"kind": "rerun"},
            ],
        }
    ],
    "observations": [{"kind": "command.failed", "detail": "gradle was not started"}],
}
CLEAN = {"overall": {"tier": "resolved", "score": 100}, "remediation": [], "observations": []}


@pytest.fixture
def cdxgen_report(monkeypatch):
    """Stand in for cdxgen: writes ``state.report`` where it was asked to."""
    state = SimpleNamespace(report=FAILED, options=None, output="")

    def generate(self):
        state.options = self.options
        if state.report is not None:
            with open(f"{self.bom_file}.introspection.json", "w", encoding="utf-8") as fp:
                json.dump(state.report, fp)
        return SimpleNamespace(success=True, command_output=state.output)

    monkeypatch.setattr(cdxgen_mod.CdxgenGenerator, "generate", generate)
    monkeypatch.setattr(
        build_doctor,
        "active_java",
        lambda: {"version": "27", "source": "PATH", "reason": None},
    )
    return state


def _java_project(tmp_path, pom="<project><java.version>1.8</java.version></project>"):
    project = tmp_path / "shop"
    project.mkdir()
    (project / "pom.xml").write_text(pom, encoding="utf-8")
    (project / "App.java").write_text("class App {}\n", encoding="utf-8")
    return project


def _doctor(*argv):
    args = commands.build_parser().parse_args(["doctor", *map(str, argv)])
    return commands.doctor.run(args)


def test_the_text_names_cause_output_fix_and_declared_jdk(tmp_path, cdxgen_report, capsys):
    assert _doctor("--project", _java_project(tmp_path), "-t", "java") == 0
    out = capsys.readouterr().out
    for text in (
        "manifest, 45/100",
        "Java in use: 27 (from PATH)",
        "Java the project declares: 8 (pom.xml)",
        "Set JAVA_HOME to a JDK 8",
        "Command: mvn dependency:tree",
        "Cause: The tree did not succeed",
        "       JAVA_HOME is wrong\n       second line",
        "gradle was not started",
        "Add --install-deps",
    ):
        assert text in out
    assert "sdk install java <version>" in out
    assert "\x1b" not in out


def test_a_clean_build_gets_no_jdk_advice(tmp_path, cdxgen_report, capsys):
    cdxgen_report.report = CLEAN
    assert _doctor("--project", _java_project(tmp_path), "-t", "java", "--install-deps") == 0
    out = capsys.readouterr().out
    assert "nothing to fix" in out
    assert "Set JAVA_HOME" not in out and "Add --install-deps" not in out


@pytest.mark.parametrize("flag, expected", [((), False), (("--install-deps",), True)])
def test_installs_run_only_when_asked(tmp_path, cdxgen_report, capsys, flag, expected):
    _doctor("--project", _java_project(tmp_path), "-t", "java", "--format", "json", *flag)
    document = json.loads(capsys.readouterr().out)
    assert document["installDeps"] is expected
    assert bool(cdxgen_report.options["install_deps"]) is expected
    assert document["introspection"] == FAILED
    assert document["java"]["declared"] == {"version": "8", "file": "pom.xml"}


def test_the_config_file_and_internal_patterns_apply(tmp_path, cdxgen_report, monkeypatch):
    monkeypatch.setenv("CDXGEN_INTERNAL_PACKAGE_PREFIXES", "@acme/")
    _doctor("--project", _java_project(tmp_path), "-t", "java")
    assert cdxgen_report.options["internal_packages"] is not None
    assert cdxgen_report.options["project_type"] == ["java"]


def test_no_report_exits_four_with_the_last_line_cdxgen_wrote(tmp_path, cdxgen_report, capsys):
    cdxgen_report.report = None
    cdxgen_report.output = "starting\nout of memory\n\n"
    assert _doctor("--project", _java_project(tmp_path), "-t", "java") == 4
    assert "no introspection report: out of memory" in capsys.readouterr().out


@pytest.mark.parametrize(
    "argv",
    [
        ("--project", "missing-directory"),
        ("--project", ".", "--require", "vulnerabilities"),
        ("-t", "java"),
        ("--install-deps",),
    ],
)
def test_usage_errors_exit_two_and_never_run_cdxgen(argv, cdxgen_report, capsys):
    assert _doctor(*argv) == 2
    assert cdxgen_report.options is None
    assert "depscan doctor:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "name, text, expected",
    [
        ("pom.xml", "<maven.compiler.release>21</maven.compiler.release>", "21"),
        ("pom.xml", "<source>1.8</source>", "8"),
        ("pom.xml", "<!-- <java.version>11</java.version> -->", None),
        ("pom.xml", "<java.version>${jdk}</java.version>", None),
        ("build.gradle", "languageVersion = JavaLanguageVersion.of(17)", "17"),
        ("build.gradle", "sourceCompatibility = JavaVersion.VERSION_1_8", "8"),
        ("build.gradle.kts", "kotlin { jvmToolchain(21) }", "21"),
        (".sdkmanrc", "java=17.0.9-tem\n", "17"),
        (".java-version", "temurin-21.0.2\n", "21"),
        (".tool-versions", "nodejs 24\njava temurin-17.0.1\n", "17"),
    ],
)
def test_declared_java(tmp_path, name, text, expected):
    (tmp_path / name).write_text(text, encoding="utf-8")
    found = build_doctor.declared_java(str(tmp_path))
    assert (found and found["version"]) == expected


def test_a_java_home_without_a_jdk_is_named(tmp_path, monkeypatch):
    monkeypatch.setenv("JAVA_HOME", str(tmp_path / "gone"))
    active = build_doctor.active_java()
    assert active["version"] is None
    assert active["reason"] == "JAVA_HOME does not point at a JDK"


# ---------------------------------------------------------------------------
# the scan's warnings


def _record(kind, purls=(), attributes=None):
    return Evidence(
        id=f"ev-{kind}",
        producer=EvidenceProducer(name="cdxgen", version="13", report_schema_version="1.7"),
        kind=kind,
        subject=EvidenceSubject(purls=list(purls)),
        source="sbom-java.cdx.json",
        attributes=attributes,
        schema_version="1",
        polarity="positive",
        locations=[],
        caveats=[],
    )


def _scan(tmp_path, *argv, purl="pkg:maven/g/a@1"):
    src = _java_project(tmp_path)
    args = build_parser().parse_args(
        ["--src", str(src), "--reports-dir", str(tmp_path / "reports"), "-t", "java", *argv]
    )
    ctx = pipeline.build_context(args)
    pipeline.stage_setup(ctx)
    scan = pipeline.TypeScan(project_type="java")
    scan.bom_files = ["bom.json"]
    scan.bom_documents["bom.json"] = {"components": [{"purl": purl}]}
    return ctx, scan


@pytest.mark.parametrize(
    "argv, says",
    [
        (("--profile", "research"), "scan with --install-deps"),
        (("--profile", "research", "--install-deps"), "needs another JDK"),
    ],
)
def test_unlinked_java_is_a_coverage_gap(tmp_path, caplog, argv, says):
    ctx, scan = _scan(tmp_path, *argv)
    result = AdapterResult(status="completed", records=[_record("annotation")], caveats=[])
    with caplog.at_level("WARNING"):
        pipeline._add_unlinked_java_caveat(ctx, scan, result)
    assert [c.kind for c in result.caveats] == ["coverage-gap"]
    assert says in result.caveats[0].detail and says in caplog.text


@pytest.mark.parametrize(
    "argv, purl, records",
    [
        (("--profile", "research"), "pkg:maven/g/a@1", [("occurrence", ["pkg:maven/g/a@1"])]),
        ((), "pkg:maven/g/a@1", []),
        (("--profile", "research"), "pkg:npm/a@1", []),
    ],
    ids=["linked", "slices-not-asked-for", "no-maven-package"],
)
def test_no_java_gap_when_it_does_not_apply(tmp_path, argv, purl, records):
    ctx, scan = _scan(tmp_path, *argv, purl=purl)
    result = AdapterResult(status="completed", records=[_record(*r) for r in records], caveats=[])
    pipeline._add_unlinked_java_caveat(ctx, scan, result)
    assert result.caveats == []


def test_a_proposed_fix_is_one_coverage_gap_with_the_command(tmp_path, caplog):
    ctx, scan = _scan(tmp_path)
    records = [_record("introspection", attributes=FAILED) for _ in range(2)]
    result = AdapterResult("completed", records=records, caveats=[])
    with caplog.at_level("WARNING"):
        pipeline._add_build_fix_caveat(ctx, scan, result)
    assert [c.kind for c in result.caveats] == ["coverage-gap"]
    detail = result.caveats[0].detail
    assert "Maven build failed; depscan doctor --project" in detail and "-t java" in detail
    assert detail in caplog.text
    clean = [_record("introspection", attributes=CLEAN)]
    result = AdapterResult("completed", records=clean, caveats=[])
    pipeline._add_build_fix_caveat(ctx, scan, result)
    assert result.caveats == []
