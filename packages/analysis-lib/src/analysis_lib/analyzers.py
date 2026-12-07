"""The analyzer registry: every analyzer dep-scan can run, described once.

Each analyzer is one frozen :class:`AnalyzerSpec`. The check list and the
profile defaults (``depscan/commands/checks.py``), the doctor capability
rows, the not-assessed capability list and the decisions schema's
``require.capability`` enum, the pipeline's producer loops, the manifest's
analyzer entries, the ``store rebuild`` dispatch, the findings converters'
arguments and the scorer's stage map all read the registry instead of
keeping their own copy, so adding an analyzer is one entry and editing a
copy is a test failure.

Only built-in analyzers are registered; there is no third-party plugin
loading. A spec holds no rules and no data, which stay with their producer.
Nothing in this module imports dep-scan: the functions that run an analyzer
live in dep-scan, and a spec names them; the spec resolves its adapter and
its findings converter lazily from packages beside this one.

The registry never runs anything: it describes. Analysis code asks it which
analyzers exist, which check they serve, which capability gates them and
which targets they apply to, and decides what to do from its own state.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

#: The dep-scan target kinds an analyzer can run for, as
#: ``depscan.commands.targets`` names them. The registry keeps the tuple so
#: a spec can name the kinds it applies to without importing dep-scan.
TARGET_KINDS = (
    "purl",
    "git",
    "container",
    "bom",
    "bom-dir",
    "binary",
    "android",
    "ios",
    "source",
)


@dataclass(frozen=True)
class RunSpec:
    """How the analyzer runs, and what its check adds to a scan.

    ``function`` names the dep-scan function that runs the analyzer or
    collects its output for a scan; callers resolve the name against their
    own tables, so this module never imports dep-scan. The remaining fields
    are the check-level behaviors the check table derives: ``always_on``
    marks the one check no capability gate may turn off (a skipped match
    would read as a clean scan, and the database stage owns the database's
    failure path instead); ``project_type`` and ``technique`` are appended
    to the scan's internal lists when the check runs; ``audit`` turns the
    supply-chain audit on; ``audit_packs`` are the cdx-audit pack names per
    target kind, with the packs every BOM gets first and the container-only
    packs beside them.
    """

    function: Optional[str] = None
    always_on: bool = False
    project_type: Optional[str] = None
    technique: Optional[str] = None
    audit: bool = False
    audit_packs: Mapping[str, Tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class ReportSpec:
    """The raw reports the analyzer reads, as the manifest files list them.

    ``role`` is the manifest file role the reports carry, None for an
    analyzer whose output the scan never reads back (the reachability
    analyzers' reports are read once, at the scan that produced them).
    ``rebuild`` names whether the store rebuild reads the reports through
    the spec's adapter.
    """

    role: Optional[str] = None
    rebuild: bool = False


@dataclass(frozen=True)
class Docs:
    """What the surfaces say about the analyzer.

    ``doctor`` is the doctor capability row's description. ``caveat`` is a
    fact about the analyzer the doctor must state beside its row, such as a
    finding category the analyzer emits while its capability is still not
    implemented.
    """

    doctor: str = ""
    caveat: Optional[str] = None


@dataclass(frozen=True)
class CorpusSpec:
    """How the labelled corpus scores the analyzer.

    ``stage`` is the manifest stage whose completion gates the analyzer's
    categories in the scorer's stage map; None for an analyzer the corpus
    does not gate on a stage.
    """

    stage: Optional[str] = None


@dataclass(frozen=True)
class ProfileConfig:
    """The analyzer's configuration under one scan profile.

    ``analyzer`` names the reachability engine the profile selects.
    ``max_targets`` and ``minutes`` bound a queue-driven analyzer run.
    """

    analyzer: Optional[str] = None
    max_targets: Optional[int] = None
    minutes: Optional[int] = None


@dataclass(frozen=True)
class TargetInfo:
    """What :func:`AnalyzerSpec.applies` sees of one scan's target.

    ``kind`` is the detected or forced target kind, ``project_types`` the
    scan's project-type tokens, and the two flags say whether the scan read
    BOM documents or holds raw reports of the analyzers' producers.
    """

    kind: str = "source"
    project_types: Tuple[str, ...] = ()
    has_boms: bool = False
    has_reports: bool = False


@dataclass(frozen=True)
class AnalyzerSpec:
    """One analyzer, described once.

    ``check`` is the ``--checks`` name the analyzer serves, or None for an
    analyzer no check names (the evidence collectors). ``capability`` is
    the doctor capability row the analyzer satisfies and its check's gate
    consults, or None when the analyzer has no capability row. ``issue`` is
    the dep-scan issue that designs or tracks the analyzer's capability.
    ``target_kinds`` are the kinds the analyzer runs for; ``applies`` is
    the extra predicate for when it does not apply to one target, None
    when the target kinds alone decide. ``requirements`` are the doctor
    requirement names (``tool:<name>``, ``data:vdb``, ``python:<module>``)
    and ``optional`` the tools used when present, both in the doctor's
    vocabulary. ``budget`` is the analyzer's budget per profile, None
    until an analyzer measures one. ``categories`` are the finding
    categories the analyzer emits; ``axes`` the exploitability axes it can
    fill, from which evidence kinds, and ``selectors`` the selector keys it
    adds, both typed and empty until the grading and selector deliverables
    declare them.
    """

    name: str
    check: Optional[str]
    capability: Optional[str]
    issue: Optional[int]
    implemented: bool
    target_kinds: Tuple[str, ...] = ()
    applies: Optional[Callable[[TargetInfo], bool]] = None
    requirements: Tuple[str, ...] = ()
    optional: Tuple[str, ...] = ()
    budget: Optional[Any] = None
    profiles: Mapping[str, ProfileConfig] = field(default_factory=dict)
    run: RunSpec = RunSpec()
    reports: ReportSpec = ReportSpec()
    adapter: Optional[str] = None
    findings: Optional[str] = None
    categories: Tuple[str, ...] = ()
    axes: Mapping[str, str] = field(default_factory=dict)
    selectors: Tuple[str, ...] = ()
    docs: Docs = Docs()
    corpus: CorpusSpec = CorpusSpec()


class Registry:
    """The analyzer specs, keyed by name, check and capability.

    A registry is built once and never changed. Two specs with the same
    name or the same capability are refused at construction: every surface
    that reads one of those keys must find exactly the analyzer it names.
    A check may be served by several analyzers (reachability has one per
    language tool), so a check key reads a group; two specs that share both
    the check and the capability would be indistinguishable and are
    refused.
    """

    def __init__(self, specs: Tuple[AnalyzerSpec, ...]):
        by_name: Dict[str, AnalyzerSpec] = {}
        by_check: Dict[str, Tuple[AnalyzerSpec, ...]] = {}
        by_capability: Dict[str, AnalyzerSpec] = {}
        for spec in specs:
            if spec.name in by_name:
                raise ValueError(f"two analyzers are named {spec.name}")
            if spec.capability is not None:
                if spec.capability in by_capability:
                    raise ValueError(
                        f"{by_capability[spec.capability].name} and {spec.name} both "
                        f"carry the capability {spec.capability}"
                    )
                twin = next(
                    (
                        other
                        for other in by_check.get(spec.check or "", ())
                        if other.capability == spec.capability
                    ),
                    None,
                )
                if twin is not None:
                    raise ValueError(
                        f"{twin.name} and {spec.name} both serve the check "
                        f"{spec.check} with the capability {spec.capability}"
                    )
            by_name[spec.name] = spec
            if spec.check is not None:
                by_check[spec.check] = by_check.get(spec.check, ()) + (spec,)
            if spec.capability is not None:
                by_capability[spec.capability] = spec
        self._specs = tuple(specs)
        self._by_name = by_name
        self._by_check = by_check
        self._by_capability = by_capability

    @property
    def specs(self) -> Tuple[AnalyzerSpec, ...]:
        """Every spec, in registration order."""
        return self._specs

    @property
    def names(self) -> Tuple[str, ...]:
        """Every analyzer name, in registration order."""
        return tuple(spec.name for spec in self._specs)

    def by_name(self, name: str) -> Optional[AnalyzerSpec]:
        """The spec of ``name``, or None."""
        return self._by_name.get(name)

    def by_check(self, check: str) -> Optional[AnalyzerSpec]:
        """The one spec serving ``check``, or None.

        Raises ValueError when several analyzers serve the check, because a
        caller that wants one analyzer by its check would otherwise pick an
        arbitrary one.
        """
        specs = self._by_check.get(check, ())
        if len(specs) > 1:
            raise ValueError(
                f"{', '.join(spec.name for spec in specs)} all serve the check {check}"
            )
        return specs[0] if specs else None

    def check_specs(self, check: str) -> Tuple[AnalyzerSpec, ...]:
        """Every spec serving ``check``, in registration order."""
        return self._by_check.get(check, ())

    def by_capability(self, capability: str) -> Optional[AnalyzerSpec]:
        """The spec carrying ``capability``, or None."""
        return self._by_capability.get(capability)

    def checks(self) -> Tuple[str, ...]:
        """Every check name, in first-registration order."""
        return tuple(self._by_check)

    def with_capability(self) -> Tuple[AnalyzerSpec, ...]:
        """The specs that carry a doctor capability, in registration order."""
        return tuple(spec for spec in self._specs if spec.capability is not None)

    def reachability_analyzers(self) -> Tuple[AnalyzerSpec, ...]:
        """The specs that serve the reachability check, in registration order."""
        return self.check_specs("reachability")

    def reachability_names(self) -> Tuple[str, ...]:
        """The names of the reachability analyzers, in registration order."""
        return tuple(spec.name for spec in self.reachability_analyzers())

    def evidence_analyzers(self) -> Tuple[AnalyzerSpec, ...]:
        """The specs whose records only join the evidence store.

        An analyzer with an adapter whose check is not reachability
        collects evidence: its records reach the store and the
        exploitability inputs, and never grade reachability.
        """
        return tuple(
            spec
            for spec in self._specs
            if spec.adapter is not None and spec.check != "reachability"
        )

    def evidence_names(self) -> Tuple[str, ...]:
        """The names of the evidence-only analyzers, in registration order."""
        return tuple(spec.name for spec in self.evidence_analyzers())

    def implemented_checks(self) -> Tuple[str, ...]:
        """Every check name whose analyzers are all implemented, in check order."""
        return tuple(
            check
            for check in self.checks()
            if all(spec.implemented for spec in self.check_specs(check))
        )

    def unassessed_checks(self) -> Tuple[str, ...]:
        """Every check name whose analyzers are all not implemented."""
        return tuple(
            check
            for check in self.checks()
            if not any(spec.implemented for spec in self.check_specs(check))
        )

    def applies_to(self, spec: AnalyzerSpec, target: TargetInfo) -> bool:
        """Whether ``spec`` applies to ``target``: its target kinds name the
        kind, and its predicate holds."""
        if target.kind not in spec.target_kinds:
            return False
        if spec.applies is not None and not spec.applies(target):
            return False
        return True


#: The predicate parts the shipped specs reuse.
_SOURCE_LIKE = frozenset({"source", "git", "bom", "bom-dir", "android", "ios"})


def _slices_apply(target: TargetInfo) -> bool:
    """Whether the scan's target can carry reachability slices at all: any
    target kind but purl, container and binary, whose scans read no source
    analysis. A BOM or BOM directory scan reads whatever the directory or
    the BOM's directory holds, so it always applies."""
    return target.kind in _SOURCE_LIKE


_VDB_SPEC = AnalyzerSpec(
    name="vdb",
    check="vulnerabilities",
    capability="vulnerabilities",
    issue=592,
    implemented=True,
    target_kinds=TARGET_KINDS,
    requirements=("data:vdb",),
    run=RunSpec(function="match_vulnerabilities", always_on=True),
    findings="build_vuln_findings",
    categories=("vulnerability", "malware"),
    docs=Docs(doctor="Match components against the vulnerability database."),
    corpus=CorpusSpec(stage="matching"),
)

_ATOM_SPEC = AnalyzerSpec(
    name="atom",
    check="reachability",
    capability="reachability",
    issue=592,
    implemented=True,
    target_kinds=TARGET_KINDS,
    applies=_slices_apply,
    requirements=("tool:cdxgen",),
    profiles={"research": ProfileConfig(analyzer="SemanticReachability")},
    run=RunSpec(function="run_reachability"),
    reports=ReportSpec(role="slices"),
    adapter="atom",
    docs=Docs(doctor="Reachability from the slices cdxgen and atom produce."),
)

_RUSI_SPEC = AnalyzerSpec(
    name="rusi",
    check="reachability",
    capability="reachability:rust",
    issue=603,
    implemented=True,
    target_kinds=TARGET_KINDS,
    applies=_slices_apply,
    requirements=("tool:cdxgen", "tool:rusi"),
    run=RunSpec(function="run_reachability"),
    reports=ReportSpec(role="raw-report", rebuild=True),
    adapter="rusi",
    docs=Docs(doctor="Rust reachability through the rusi plugin."),
)

_GOLEM_SPEC = AnalyzerSpec(
    name="golem",
    check="reachability",
    capability="reachability:go",
    issue=603,
    implemented=True,
    target_kinds=TARGET_KINDS,
    applies=_slices_apply,
    requirements=("tool:cdxgen", "tool:golem", "tool:go"),
    run=RunSpec(function="run_reachability"),
    reports=ReportSpec(role="raw-report", rebuild=True),
    adapter="golem",
    docs=Docs(doctor="Go reachability through the golem plugin and the Go toolchain."),
)

_KOSI_SPEC = AnalyzerSpec(
    name="kosi",
    check="reachability",
    capability="reachability:kotlin",
    issue=602,
    implemented=True,
    target_kinds=TARGET_KINDS,
    applies=_slices_apply,
    requirements=("tool:kosi",),
    run=RunSpec(function="run_reachability"),
    reports=ReportSpec(role="raw-report", rebuild=True),
    adapter="kosi",
    docs=Docs(doctor="Kotlin and JVM reachability through the kosi plugin (syntax backend, no build)."),
)

_DOSAI_SPEC = AnalyzerSpec(
    name="dosai",
    check="reachability",
    capability="reachability:dotnet",
    issue=601,
    implemented=True,
    target_kinds=TARGET_KINDS,
    applies=_slices_apply,
    requirements=("tool:cdxgen", "tool:dosai", "tool:dotnet"),
    run=RunSpec(function="run_reachability"),
    reports=ReportSpec(role="raw-report", rebuild=True),
    adapter="dosai",
    docs=Docs(doctor=".NET reachability through the dosai plugin and the .NET runtime."),
)

_LICENSE_SPEC = AnalyzerSpec(
    name="license",
    check="license",
    capability="license",
    issue=592,
    implemented=True,
    target_kinds=TARGET_KINDS,
    run=RunSpec(function="analyze_licenses", project_type="license"),
    categories=("license",),
    docs=Docs(doctor="License risk from the licence data vendored with dep-scan."),
    corpus=CorpusSpec(stage="licenses"),
)

_CDXGEN_SPEC = AnalyzerSpec(
    name="cdxgen",
    check=None,
    capability=None,
    issue=None,
    implemented=True,
    target_kinds=TARGET_KINDS,
    run=RunSpec(function="collect_cdxgen_evidence"),
    reports=ReportSpec(role="bom"),
    adapter="cdxgen",
    docs=Docs(doctor=""),
)

_TRACEBOM_SPEC = AnalyzerSpec(
    name="tracebom",
    check=None,
    capability=None,
    issue=None,
    implemented=True,
    target_kinds=("bom-dir",),
    run=RunSpec(function="collect_tracebom_evidence"),
    reports=ReportSpec(role="raw-report", rebuild=True),
    adapter="tracebom",
    docs=Docs(doctor=""),
)

_CDX_AUDIT_SPEC = AnalyzerSpec(
    name="cdx-audit",
    check="supply-chain",
    capability="supply-chain",
    issue=606,
    implemented=True,
    target_kinds=TARGET_KINDS,
    requirements=("tool:cdx-audit",),
    run=RunSpec(
        function="run_supply_chain_audit",
        audit=True,
        audit_packs={
            "direct": ("package-integrity", "dependency-source"),
            "container": ("container-risk", "rootfs-hardening", "cbom-security"),
            "cargo": ("cargo-security",),
        },
    ),
    reports=ReportSpec(role="raw-report", rebuild=True),
    adapter="cdx_audit",
    findings="findings_from_cdx_audit_records",
    categories=("supply-chain",),
    docs=Docs(
        doctor="Supply-chain audit through cdxgen's cdx-audit, and malware advisory reporting.",
        caveat=(
            "container scans emit crypto findings from the cbom-security pack while the "
            "crypto capability is not implemented in this version"
        ),
    ),
    corpus=CorpusSpec(stage="risk"),
)

_BLINT_SPEC = AnalyzerSpec(
    name="blint",
    check="binary",
    capability="binary",
    issue=620,
    implemented=True,
    target_kinds=("binary", "bom-dir", "source", "android", "ios"),
    requirements=("tool:blint",),
    run=RunSpec(function="run_binary_review", technique="binary-analysis"),
    reports=ReportSpec(role="raw-report", rebuild=True),
    adapter="blint",
    findings="findings_from_blint_records",
    categories=("binary-hardening",),
    docs=Docs(doctor="Binary analysis with blint."),
    corpus=CorpusSpec(stage="binary-review"),
)

_MEMORY_SAFETY_SPEC = AnalyzerSpec(
    name="memory-safety",
    check="memory-safety",
    capability="memory-safety",
    issue=613,
    implemented=False,
    categories=("memory-safety",),
    docs=Docs(doctor="Memory-safety findings for C and C++ sources."),
)

_MOBILE_SPEC = AnalyzerSpec(
    name="mobile",
    check="mobile",
    capability="mobile",
    issue=625,
    implemented=False,
    categories=("mobile",),
    docs=Docs(doctor="Android and iOS app analysis."),
)

_CODE_SPEC = AnalyzerSpec(
    name="code",
    check="code",
    capability="code",
    issue=605,
    implemented=False,
    categories=("code",),
    docs=Docs(doctor="Findings from the analyzers' own code rules."),
)

_CRYPTO_SPEC = AnalyzerSpec(
    name="crypto",
    check="crypto",
    capability="crypto",
    issue=606,
    implemented=False,
    categories=("crypto",),
    docs=Docs(doctor="Crypto findings from the cbom-security audit pack."),
)


#: The shipped registry: every analyzer dep-scan runs or will run, in the
#: order the doctor's capability rows, the check table and the producer
#: loops list them.
REGISTRY = Registry(
    (
        _VDB_SPEC,
        _ATOM_SPEC,
        _RUSI_SPEC,
        _GOLEM_SPEC,
        _KOSI_SPEC,
        _DOSAI_SPEC,
        _LICENSE_SPEC,
        _CDXGEN_SPEC,
        _TRACEBOM_SPEC,
        _CDX_AUDIT_SPEC,
        _BLINT_SPEC,
        _MEMORY_SAFETY_SPEC,
        _MOBILE_SPEC,
        _CODE_SPEC,
        _CRYPTO_SPEC,
    )
)


@dataclass(frozen=True)
class CapabilityDeclaration:
    """A doctor capability row no analyzer carries.

    The doctor's table holds rows for a tool the CLI itself provides (the
    MCP server) and for sub-capabilities of a not-implemented analyzer.
    They are declarations beside the specs, listed where the doctor's order
    puts them.
    """

    capability: str
    after: str
    description: str
    issue: int
    requirements: Tuple[str, ...] = ()
    implemented: bool = False


#: The doctor's non-analyzer capability rows, each named after the row it
#: follows in the doctor's order.
CAPABILITY_DECLARATIONS: Tuple[CapabilityDeclaration, ...] = (
    CapabilityDeclaration(
        capability="mcp",
        after="license",
        description="The MCP server over stdio (`depscan mcp`) for agents.",
        issue=631,
        requirements=("python:mcp",),
        implemented=True,
    ),
    CapabilityDeclaration(
        capability="memory-safety:c",
        after="memory-safety",
        description="Memory-safety analysis of C sources with atom memory-safety.",
        issue=613,
    ),
    CapabilityDeclaration(
        capability="mobile:android",
        after="mobile",
        description="Android app analysis with blint, atom and kosi.",
        issue=625,
    ),
)


def default() -> Registry:
    """The shipped registry."""
    return REGISTRY


#: The enum of the decisions schema's ``require.capability`` property and
#: the sentence that explains the values it leaves out, generated here so
#: the schema file and the registry cannot drift apart.
_REQUIRE_CAPABILITIES_INTRO = (
    "A check that must have been assessed by the scan the gate reads: a --checks name "
    "that a scan stage records in the manifest when it assessed it."
)

_ENUM_LINE_PATTERN = re.compile(
    r'("capability": \{\n(?:.*\n)*?\s*"enum": )\[[^\]]*\](,\n\s*"description": ")[^"]*(")'
)


def decisions_schema_text(schema_text: str, registry: Optional[Registry] = None) -> str:
    """The decisions schema text with the generated capability enum.

    The enum lists the implemented checks and the description names the
    checks no stage assesses yet; the test suite compares the checked-in
    schema file with this function's output over it, so a hand-edited enum
    fails there.
    """
    registry = registry if registry is not None else default()
    implemented = registry.implemented_checks()
    unassessed = registry.unassessed_checks()
    enum_values = ", ".join(json.dumps(check) for check in implemented)
    description = _REQUIRE_CAPABILITIES_INTRO
    if unassessed:
        names = ", ".join(unassessed[:-1]) + " and " + unassessed[-1] if len(unassessed) > 1 else unassessed[0]
        description += f" {names} are not assessed by dep-scan yet and are refused."
    replacement = rf"\g<1>[{enum_values}]\g<2>{description}\g<3>"
    updated, count = _ENUM_LINE_PATTERN.subn(replacement, schema_text)
    if count != 1:
        raise ValueError(
            "the decisions schema's require.capability property did not match the "
            "generated form; the schema text must carry exactly one capability enum"
        )
    return updated


def capability_rows(
    registry: Optional[Registry] = None,
) -> Tuple[Tuple[str, Any, bool], ...]:
    """The doctor's capability rows, as ``(name, source, implemented)`` in
    the doctor's order.

    An analyzer with a capability contributes one row; the declarations are
    inserted after the row they name. The doctor builds its
    :class:`CapabilitySpec` objects from this order, so a new analyzer
    lands in the doctor's table without doctor.py changing.
    """
    registry = registry if registry is not None else default()
    rows: Tuple[Tuple[str, Any, bool], ...] = ()
    for spec in registry.with_capability():
        rows = rows + ((spec.capability, spec, spec.implemented),)
        for declaration in CAPABILITY_DECLARATIONS:
            if declaration.after == spec.capability:
                rows = rows + (
                    (
                        declaration.capability,
                        declaration,
                        declaration.implemented,
                    ),
                )
    return rows


#: The modules of the findings converters the shipped analyzers name, by
#: function name. A converter turns the analyzer's evidence records into
#: findings; the modules are imported when a caller asks for one, so
#: importing the registry stays cheap.
_FINDINGS_CONVERTER_MODULES = {
    "findings_from_blint_records": "analysis_lib.findings.blint_convert",
    "findings_from_cdx_audit_records": "analysis_lib.findings.cdx_audit_convert",
    "build_vuln_findings": "analysis_lib.findings.build",
}


def import_findings_converter(spec: AnalyzerSpec):
    """The findings converter ``spec`` names, or None.

    The name resolves against :data:`_FINDINGS_CONVERTER_MODULES`; a name
    outside it raises, because silently skipping a converter would drop
    the analyzer's findings from the findings file.
    """
    if not spec.findings:
        return None
    module_name = _FINDINGS_CONVERTER_MODULES.get(spec.findings)
    if module_name is None:
        raise ValueError(f"no findings converter module is registered for {spec.findings}")
    import importlib

    module = importlib.import_module(module_name)
    return getattr(module, spec.findings)
