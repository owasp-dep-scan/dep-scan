"""Integration tests for golem-powered Go reachability.

These tests exercise the full adapter pipeline (binary discovery -> golem run ->
report -> evidence adapter -> evidence store -> FrameworkReachability) against
real, tiny Go repositories checked in under ``test/data/golem/repos/``:

  - ``reachable-app``: calls ``vulnlib.ProcessQuery`` on a user-controlled
    HTTP path. The reconciled ``pkg:golang/github.com/example/vuln-lib@<v>``
    MUST appear in ``reached_purls``.
  - ``unreachable-app``: the go.mod lists ``vuln-lib`` as a dependency but
    the source never calls it. ``pkg:golang/github.com/example/vuln-lib@<v>``
    MUST NOT appear in ``reached_purls``.

These tests require the golem binary AND a Go toolchain. They are skipped when
either is not available so CI without them does not fail.
"""

import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from analysis_lib import Counts, ReachabilityAnalysisKV
from analysis_lib.evidence import store as evidence_store
from analysis_lib.evidence.adapters import STATUS_COMPLETED
from analysis_lib.evidence.adapters.golem import _slice_reachability
from analysis_lib.reachability import FrameworkReachability
from analysis_lib.prioritize import process_vuln_occ
from depscan.lib.bom import run_golem_reachability
from xbom_lib import golem as golem_mod

REPO_ROOT = Path(__file__).resolve().parent.parent
GOLEM_REPOS = REPO_ROOT / "test" / "data" / "golem" / "repos"


def _resolve_golem_binary():
    """Return the golem binary path to use for this test run, or None.

    Resolution order: ``DEPSCAN_GOLEM_BINARY`` env -> ``GOLEM_CMD`` env ->
    ``shutil.which("golem")``.
    """
    for env_name in (golem_mod.GOLEM_BINARY_ENV, golem_mod.GOLEM_CMD_ENV):
        val = os.environ.get(env_name, "").strip()
        if val and os.path.isfile(val):
            return val
    which = shutil.which("golem")
    if which:
        return which
    return None


def _go_available():
    """Return True if a Go toolchain is available."""
    return shutil.which("go") is not None


GOLEM_BIN = _resolve_golem_binary()
pytestmark = pytest.mark.skipif(
    GOLEM_BIN is None or not _go_available(),
    reason="golem binary or Go toolchain not found "
    "(set DEPSCAN_GOLEM_BINARY or install cdxgen-plugins-bin; ensure 'go' is on PATH)",
)


@pytest.fixture
def golem_env(monkeypatch):
    """Force ``find_golem_binary`` to the resolved binary for this run."""
    monkeypatch.setenv(golem_mod.GOLEM_BINARY_ENV, GOLEM_BIN)
    yield


def _write_go_bom(bom_file: Path, app_name: str, app_version: str = "v0.1.0"):
    """Write a minimal Go BOM mirroring cdxgen output.

    The integration repos use a local replace directive (no network), so the
    BOM is synthetic but realistic: an application root + the external
    dependency, each with a versioned purl that the converter must reconcile
    onto.
    """
    components = [
        {
            "type": "application",
            "name": f"github.com/example/{app_name}",
            "version": app_version,
            "purl": f"pkg:golang/github.com/example/{app_name}@{app_version}",
        },
        {
            "type": "library",
            "name": "github.com/example/vuln-lib",
            "version": "v0.0.0",
            "purl": "pkg:golang/github.com/example/vuln-lib@v0.0.0",
        },
    ]
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": components[0]},
        "components": components,
    }
    bom_file.write_text(json.dumps(bom), encoding="utf-8")
    return str(bom_file)


def _merge_records(bom_dir: Path, adapter_result):
    """Merge one adapter result's records into the store, as the enrichment
    stage merges every result of a project type."""
    path = str(Path(bom_dir) / evidence_store.EVIDENCE_DB_FILE)
    base = evidence_store.read(path) if os.path.isfile(path) else []
    evidence_store.build(path, evidence_store.merge(base, adapter_result.records))


def _reached_purls(bom_dir: Path) -> set:
    opts = ReachabilityAnalysisKV(project_types=["go"], src_dir=str(bom_dir), bom_dir=str(bom_dir))
    res = FrameworkReachability(opts).process()
    return set((res.reached_purls or {}).keys())


# ---------------------------------------------------------------------------
# (a) reachable-app
# ---------------------------------------------------------------------------


def test_reachable_app_marks_vuln_lib_reached(tmp_path, golem_env):
    """A user-controlled HTTP path -> vulnlib.ProcessQuery must reconcile
    vuln-lib onto the BOM and mark it as reached."""
    bom_file = tmp_path / "sbom-go.cdx.json"
    _write_go_bom(bom_file, "reachable-app")
    src = GOLEM_REPOS / "reachable-app"

    result = run_golem_reachability(
        str(bom_file),
        str(src),
        options={
            "project_type": ["go"],
            "reachability_analyzer": "FrameworkReachability",
        },
    )
    if result is None or result.status != STATUS_COMPLETED:
        pytest.skip(
            "golem could not run on reachable-app (binary missing, Go toolchain "
            "issue, or module resolution failure)"
        )
    assert result.records, "at least one record expected for a reachable call"

    _merge_records(tmp_path, result)
    reached = _reached_purls(tmp_path)
    assert "pkg:golang/github.com/example/vuln-lib@v0.0.0" in reached, (
        "vuln-lib MUST be reached when the app calls vulnlib.ProcessQuery"
    )
    assert "pkg:golang/github.com/example/reachable-app@v0.1.0" in reached


# ---------------------------------------------------------------------------
# (b) unreachable-app
# ---------------------------------------------------------------------------


def test_unreachable_app_does_not_mark_vuln_lib_reached(tmp_path, golem_env):
    """Depending on vuln-lib in go.mod but never calling it MUST NOT mark it."""
    bom_file = tmp_path / "sbom-go.cdx.json"
    _write_go_bom(bom_file, "unreachable-app")
    src = GOLEM_REPOS / "unreachable-app"

    result = run_golem_reachability(
        str(bom_file),
        str(src),
        options={
            "project_type": ["go"],
            "reachability_analyzer": "FrameworkReachability",
        },
    )
    if result is None or result.status != STATUS_COMPLETED:
        pytest.skip("golem could not run on unreachable-app")

    _merge_records(tmp_path, result)
    reached = _reached_purls(tmp_path)
    assert "pkg:golang/github.com/example/vuln-lib@v0.0.0" not in reached, (
        "vuln-lib MUST NOT be reached when the app only depends on it without calling"
    )


# ---------------------------------------------------------------------------
# determinism
# ---------------------------------------------------------------------------


def test_golem_records_are_deterministic(tmp_path, golem_env):
    """Two independent golem runs on the same repo produce stores with the
    same bytes."""
    src = GOLEM_REPOS / "reachable-app"

    def _run_once(work_dir: Path) -> bytes:
        bom_file = work_dir / "sbom-go.cdx.json"
        _write_go_bom(bom_file, "reachable-app")
        result = run_golem_reachability(
            str(bom_file),
            str(src),
            options={
                "project_type": ["go"],
                "reachability_analyzer": "FrameworkReachability",
            },
        )
        assert result is not None and result.status == STATUS_COMPLETED
        store_path = str(work_dir / evidence_store.EVIDENCE_DB_FILE)
        evidence_store.build(store_path, result.records)
        from analysis_lib.evidence import store as evidence_store_mod

        return evidence_store_mod.dump(store_path).encode("utf-8")

    d1 = tmp_path / "d1"
    d2 = tmp_path / "d2"
    d1.mkdir()
    d2.mkdir()
    s1 = _run_once(d1)
    s2 = _run_once(d2)
    assert s1 == s2, "golem record output must be deterministic across runs"


# ---------------------------------------------------------------------------
# graceful degradation
# ---------------------------------------------------------------------------


def test_golem_reachability_not_assessed_when_binary_missing(tmp_path, monkeypatch):
    """When the golem binary cannot be found, run_golem_reachability returns a
    not-assessed result with a reason (never a clean empty one) and leaves no
    converted slice behind."""
    monkeypatch.setattr(golem_mod, "find_golem_binary", lambda logger=None: None)
    bom_file = tmp_path / "sbom-go.cdx.json"
    _write_go_bom(bom_file, "reachable-app")
    src = GOLEM_REPOS / "reachable-app"

    result = run_golem_reachability(
        str(bom_file),
        str(src),
        options={
            "project_type": ["go"],
            "reachability_analyzer": "FrameworkReachability",
        },
    )
    assert result is not None and result.status != STATUS_COMPLETED
    assert result.reason
    assert not (tmp_path / "go-reachables.slices.json").exists()


def test_golem_reachability_noop_for_non_go(tmp_path, golem_env):
    """Non-go project types are a no-op even when the binary IS present."""
    bom_file = tmp_path / "sbom-js.cdx.json"
    bom_file.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {"type": "library", "name": "express", "purl": "pkg:npm/express@4.22.2"}
                ],
            }
        ),
        encoding="utf-8",
    )
    result = run_golem_reachability(
        str(bom_file),
        str(tmp_path),
        options={"project_type": ["js"], "reachability_analyzer": "FrameworkReachability"},
    )
    assert result is None
    assert not (tmp_path / "go-reachables.slices.json").exists()


def test_golem_reachability_noop_when_reachability_off(tmp_path, golem_env):
    """Reachability off -> no golem run even for go."""
    bom_file = tmp_path / "sbom-go.cdx.json"
    _write_go_bom(bom_file, "reachable-app")
    src = GOLEM_REPOS / "reachable-app"
    result = run_golem_reachability(
        str(bom_file),
        str(src),
        options={"project_type": ["go"], "reachability_analyzer": "off"},
    )
    assert result is None


def test_golem_reachability_accepts_golang_alias(tmp_path, golem_env):
    """The ``golang`` project-type alias must trigger golem just like ``go``."""
    bom_file = tmp_path / "sbom-go.cdx.json"
    _write_go_bom(bom_file, "reachable-app")
    src = GOLEM_REPOS / "reachable-app"
    result = run_golem_reachability(
        str(bom_file),
        str(src),
        options={
            "project_type": ["golang"],
            "reachability_analyzer": "FrameworkReachability",
        },
    )
    assert result is not None and result.status == STATUS_COMPLETED, (
        "golem reachability should run for the 'golang' project-type alias"
    )


# ---------------------------------------------------------------------------
# primary path: consume the report cdxgen persists, WITHOUT spawning golem
# ---------------------------------------------------------------------------


def test_consumes_cdxgen_semantics_report_without_spawning(tmp_path, golem_env, monkeypatch):
    """depscan's primary path reads the raw golem report cdxgen persists to
    ``<bomdir>/<type>-semantics.slices.json`` and converts it -- with NO direct
    golem invocation. Proves depscan need not run golem itself when cdxgen +
    plugins are available.

    We first generate a real golem report (as cdxgen would) into the semantics
    path, then force the golem binary UNRESOLVABLE so any attempt to spawn would
    fail; reachability must still light up from the persisted report alone.
    """
    from xbom_lib import golem as _golem_mod

    bom_dir = tmp_path
    bom_file = bom_dir / "sbom-go.cdx.json"
    _write_go_bom(bom_file, "reachable-app")
    src = GOLEM_REPOS / "reachable-app"

    # Emulate cdxgen: persist the full raw golem report to the semantics path.
    semantics_path = bom_dir / "go-semantics.slices.json"
    res = _golem_mod.run_golem(str(src), str(semantics_path), logger=None)
    if not res.success or not semantics_path.exists():
        pytest.skip("golem could not produce a report for the semantics-path test")

    # Now make the binary unresolvable so the fallback CANNOT run golem.
    monkeypatch.setattr(_golem_mod, "find_golem_binary", lambda logger=None: None)

    result = run_golem_reachability(
        str(bom_file),
        str(src),
        options={
            "project_type": ["go"],
            "reachability_analyzer": "FrameworkReachability",
        },
    )
    assert result is not None and result.status == STATUS_COMPLETED, (
        "must consume the cdxgen-produced semantics report without spawning golem"
    )

    _merge_records(bom_dir, result)
    reached = _reached_purls(bom_dir)
    assert "pkg:golang/github.com/example/vuln-lib@v0.0.0" in reached
    assert "pkg:golang/github.com/example/reachable-app@v0.1.0" in reached


# ---------------------------------------------------------------------------
# (d) real published CVE module (not a synthetic local-replace stub)
# ---------------------------------------------------------------------------

# The app under test/data/golem/repos/real-cve-app is a tiny Go module that:
#   - imports and CALLS github.com/satori/go.uuid@v1.2.0 NewV4() -- a real,
#     published module with a known advisory (GHSA-vc85-9fcg-rc3m). The call
#     path reaches the vulnerable package so it MUST be Reachable.
#   - blank-imports github.com/gorilla/mux@v1.8.1 but never calls it -- a real
#     dependency that is listed in go.mod yet MUST NOT be Reachable.
#
# Dependencies are vendored (vendor/) so the test is hermetic: no Go module
# proxy or network access is required once golem + a Go toolchain are present.
REAL_CVE_REPO = GOLEM_REPOS / "real-cve-app"
SATORI_PURL = "pkg:golang/github.com/satori/go.uuid@v1.2.0"
MUX_PURL = "pkg:golang/github.com/gorilla/mux@v1.8.1"


def _write_real_cve_bom(bom_file: Path) -> str:
    """Write a Go BOM with the real versioned purls cdxgen would emit."""
    components = [
        {
            "type": "application",
            "name": "github.com/example/real-cve-app",
            "version": "v0.1.0",
            "purl": "pkg:golang/github.com/example/real-cve-app@v0.1.0",
        },
        {
            "type": "library",
            "name": "github.com/satori/go.uuid",
            "version": "v1.2.0",
            "purl": SATORI_PURL,
        },
        {
            "type": "library",
            "name": "github.com/gorilla/mux",
            "version": "v1.8.1",
            "purl": MUX_PURL,
        },
    ]
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": components[0]},
        "components": components,
    }
    bom_file.write_text(json.dumps(bom), encoding="utf-8")
    return str(bom_file)


def _golem_reached_on_real_cve(tmp_path: Path) -> dict:
    """Run golem reachability on real-cve-app; return the reached_purls dict."""
    bom_file = tmp_path / "sbom-go.cdx.json"
    _write_real_cve_bom(bom_file)
    result = run_golem_reachability(
        str(bom_file),
        str(REAL_CVE_REPO),
        options={
            "project_type": ["go"],
            "reachability_analyzer": "FrameworkReachability",
        },
    )
    if result is None or result.status != STATUS_COMPLETED:
        pytest.skip("golem could not run on real-cve-app (binary/Go/module issue)")
    _merge_records(tmp_path, result)
    opts = ReachabilityAnalysisKV(
        project_types=["go"], src_dir=str(tmp_path), bom_dir=str(tmp_path)
    )
    res = FrameworkReachability(opts).process()
    return res.reached_purls or {}


def _skip_unless_slice_reachability(tmp_path: Path):
    """Skip the unused-dependency check when golem gave no slice verdicts.

    golem releases up to 4.1.0 do not emit ``dataFlow.sliceReachability``, so
    every slice of the blank-imported gorilla/mux looks application-driven and
    nothing in the report lets depscan tell it apart from a called module.
    Decided from the report itself rather than the version string, so
    development builds and future releases are handled the same way.
    """
    report_path = tmp_path / "analysis" / "golem" / "golem.json"
    report = json.loads(report_path.read_text()) if report_path.exists() else {}
    if _slice_reachability(report.get("dataFlow") or {}) is None:
        # pytestmark skips the whole module when the golem binary is missing.
        assert GOLEM_BIN is not None
        version = golem_mod.get_golem_version(GOLEM_BIN) or "unknown"
        pytest.skip(
            f"golem {version} reports no usable dataFlow.sliceReachability; "
            "unused-dependency precision needs a golem built after "
            "cdxgen-plugins-bin 4.1.0"
        )


def test_real_cve_reached_vs_unused_dep(tmp_path, golem_env):
    """On a real published module, golem must reconcile the versioned purl and
    mark the CALLED dependency (satori/go.uuid) as reached while leaving the
    unused dependency (gorilla/mux) unreached."""
    reached = _golem_reached_on_real_cve(tmp_path)
    assert SATORI_PURL in reached, "satori/go.uuid MUST be reached -- the app calls uuid.NewV4()"
    _skip_unless_slice_reachability(tmp_path)
    assert MUX_PURL not in reached, (
        "gorilla/mux MUST NOT be reached -- it is imported but never called"
    )


@pytest.mark.parametrize("callgraph_mode", ["none", "static", "cha", "rta", "vta"])
def test_real_cve_verdict_independent_of_callgraph_mode(
    tmp_path, golem_env, monkeypatch, callgraph_mode
):
    """golem computes slice and package reachability on RTA whatever
    ``--callgraph`` builds, so the reached/unreached split must not move with
    the mode -- CHA alone used to put gorilla/mux back in the reached set."""
    import depscan.lib.bom as bom_mod

    monkeypatch.setattr(bom_mod, "GOLEM_DEFAULT_CALLGRAPH_MODE", callgraph_mode)
    reached = _golem_reached_on_real_cve(tmp_path)
    assert SATORI_PURL in reached, (
        f"satori/go.uuid must be reached under --callgraph {callgraph_mode}"
    )
    _skip_unless_slice_reachability(tmp_path)
    assert MUX_PURL not in reached, (
        f"gorilla/mux must stay unreached under --callgraph {callgraph_mode}"
    )


def _make_advisory_occurrence(vid, vendor, pkg, version):
    """Build a VulnerabilityOccurrence representing a real advisory for a Go
    module. Used to drive the VDR reachability mapping without the full vdb
    download (the reachability signal itself comes from a real golem run)."""
    from vdb.lib import VulnerabilityOccurrence

    return VulnerabilityOccurrence(
        oid=vid,
        problem_type="CWE-338",
        otype="library",
        severity="HIGH",
        cvss_score=7.5,
        cvss_v3={"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
        package_issue={
            "affected_location": {
                "vendor": vendor,
                "package": pkg,
                "version": version,
            },
            "fixed_location": "",
        },
        short_description="Predictable UUID generation",
        long_description="The package generates predictable UUIDs.",
        related_urls=[],
        effective_severity="HIGH",
        source_update_time="2021-01-01T00:00:00",
        source_orig_time="2017-01-01T00:00:00",
        matched_by=f"pkg:golang/{vendor}/{pkg}@{version}|{version}",
    )


def test_real_cve_advisory_marked_reachable_in_vdr(tmp_path, golem_env):
    """A real advisory for a REACHED module must carry the 'Reachable' insight
    in the VDR, while the same advisory shape for an UNREACHED module must not.

    The reachability signal is a real golem run on the vendored real-cve-app;
    the advisory occurrences represent the published GHSA and are fed through
    the exact VDR builder (process_vuln_occ) that VDRAnalyzer uses.
    """
    reached = _golem_reached_on_real_cve(tmp_path)
    assert SATORI_PURL in reached, "precondition: satori must be reached"

    # purl_aliases mirror what find_vulns produces: mapping the VDB's internal
    # vendor:package:version key onto the BOM's versioned purl.
    from types import SimpleNamespace

    purl_aliases = {
        "github.com/satori:go.uuid:v1.2.0": SATORI_PURL,
        "github.com/gorilla:mux:v1.8.1": MUX_PURL,
    }
    opts = SimpleNamespace(project_type="go", pkg_aliases={}, purl_aliases=purl_aliases)

    satori_occ = _make_advisory_occurrence(
        "GHSA-vc85-9fcg-rc3m", "github.com/satori", "go.uuid", "v1.2.0"
    )
    mux_occ = _make_advisory_occurrence("GHSA-xxxx-mux0001", "github.com/gorilla", "mux", "v1.8.1")

    _, _, satori_vdr = process_vuln_occ(
        {}, {}, "", [], opts, reached, [], satori_occ.to_dict(), Counts()
    )
    _, _, mux_vdr = process_vuln_occ(
        {}, {}, "", [], opts, reached, [], mux_occ.to_dict(), Counts()
    )

    satori_insights = {p["name"]: p["value"] for p in satori_vdr.get("properties", [])}
    mux_insights = {p["name"]: p["value"] for p in mux_vdr.get("properties", [])}

    assert "Reachable" in satori_insights.get("depscan:insights", ""), (
        "the reached module's advisory MUST be marked Reachable in the VDR"
    )
    _skip_unless_slice_reachability(tmp_path)
    assert "Reachable" not in mux_insights.get("depscan:insights", ""), (
        "the unused module's advisory MUST NOT be marked Reachable in the VDR"
    )


# ---------------------------------------------------------------------------
# cgo probe: a CC wrapper proves whether package loading runs the C compiler
# ---------------------------------------------------------------------------

# A one-file cgo module. The #cgo directive is what a malicious or careless
# dependency would use to push flags onto the C compiler of the machine that
# loads the package, so the probe compiles exactly this shape.
CGO_PROBE_MAIN = """\
package main

// #cgo CFLAGS: -DPROBE_MARKER=1
// #include <stdlib.h>
import "C"

import "fmt"

func main() {
	fmt.Println(int(C.rand()))
}
"""

CGO_PROBE_GO_MOD = """\
module probeapp

go 1.21
"""


def _write_cgo_probe(tmp_path: Path):
    """Write the one-file cgo module and return its directory."""
    module_dir = tmp_path / "cgo-probe"
    module_dir.mkdir()
    (module_dir / "go.mod").write_text(CGO_PROBE_GO_MOD, encoding="utf-8")
    (module_dir / "main.go").write_text(CGO_PROBE_MAIN, encoding="utf-8")
    return module_dir


def _write_cc_wrapper(tmp_path: Path):
    """Write a CC stand-in that logs its arguments, and return both paths.

    The script logs the arguments it was called with and then runs the real C
    compiler, so the cgo build proceeds far enough to apply the package's
    #cgo CFLAGS; the probe only needs to know whether golem's package loader
    invoked the C compiler and with which flags.
    """
    import shlex

    real_cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not real_cc:
        pytest.skip("no C compiler on PATH; the cgo opt-in probe expects a C toolchain")
    wrapper = tmp_path / "cc-wrapper.sh"
    log = tmp_path / "cc-invocations.log"
    wrapper.write_text(
        f"#!/bin/sh\nprintf '%s\\n' \"$@\" >> {shlex.quote(str(log))}\n"
        f"exec {shlex.quote(real_cc)} \"$@\"\n",
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return str(wrapper), log


@pytest.mark.skipif(sys.platform == "win32", reason="the CC wrapper is a POSIX shell script")
def test_golem_runs_no_c_compiler_by_default_and_cc_with_opt_in(
    tmp_path, golem_env, monkeypatch
):
    """golem's package loader must not run the C compiler unless the operator
    opted in with allow_cgo.

    The probe writes a one-file cgo module whose #cgo directive asks for a
    CFLAGS flag, points CC at a wrapper that logs its arguments, and runs
    golem twice. Without the opt-in the log stays empty: cgo is off, packages
    that need cgo are not loaded, and no flag from the scanned code reaches a
    compiler. With the opt-in the loader compiles the cgo package and the log
    fills up."""
    import logging

    if shutil.which("go") is None:
        pytest.skip("Go toolchain not found; the cgo probe needs one to load packages")

    module_dir = _write_cgo_probe(tmp_path)
    wrapper, log = _write_cc_wrapper(tmp_path)
    monkeypatch.setenv("CC", wrapper)
    # A fresh build cache: with the shared one, a cgo compile of the same
    # probe from an earlier run is reused and the compiler never runs.
    monkeypatch.setenv("GOCACHE", str(tmp_path / "gocache"))
    monkeypatch.delenv("CGO_ENABLED", raising=False)
    for var in (
        "CGO_CFLAGS_ALLOW",
        "CGO_CPPFLAGS_ALLOW",
        "CGO_CXXFLAGS_ALLOW",
        "CGO_FFLAGS_ALLOW",
        "CGO_LDFLAGS_ALLOW",
    ):
        monkeypatch.delenv(var, raising=False)
    out_path = str(tmp_path / "probe-golem.json")

    # Default: cgo off. The log must stay empty whether or not golem can load
    # the cgo package (without cgo it cannot), so the run result is not
    # asserted here.
    golem_mod.run_golem(str(module_dir), out_path, logger=logging.getLogger("golem-probe"))
    if log.exists():
        assert log.read_text(encoding="utf-8").strip() == "", (
            "the C compiler ran although cgo is off by default"
        )

    # Opt-in: the C compiler runs with flags from the scanned code.
    result = golem_mod.run_golem(
        str(module_dir), out_path, allow_cgo=True, logger=logging.getLogger("golem-probe")
    )
    assert log.exists() and log.read_text(encoding="utf-8").strip() != "", (
        "the opt-in run never invoked the C compiler; "
        f"golem output was: {result.command_output[:2000]}"
    )
    assert "PROBE_MARKER" in log.read_text(encoding="utf-8"), (
        "the #cgo CFLAGS flag from the scanned code never reached the C compiler"
    )
