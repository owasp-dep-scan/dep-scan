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
live in dep-scan, in tables keyed by the analyzer's name, and the spec
resolves its findings converter lazily from packages beside this one.

A spec is frozen all the way down: its mappings are read-only views, so a
caller cannot change the shared registry by writing into a spec it read.

The registry never runs anything: it describes. Analysis code asks it which
analyzers exist, which check they serve, which capability gates them and
which targets they apply to, and decides what to do from its own state.
"""

import json
import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

#: The empty read-only mapping the specs' mapping fields default to.
_EMPTY: Mapping[str, Any] = MappingProxyType({})


def _empty() -> Mapping[str, Any]:
    """The shared read-only empty mapping, as a dataclass default factory:
    Python 3.11 refuses an unhashable mapping as a plain field default."""
    return _EMPTY


def _read_only(mapping: Mapping[str, Any]) -> Mapping[str, Any]:
    """A read-only copy of ``mapping``, so a frozen spec stays frozen."""
    return MappingProxyType(dict(mapping))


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
    """What the analyzer's check adds to a scan.

    The code that runs an analyzer is built into dep-scan and looked up by
    the analyzer's name, so this module never imports dep-scan. These are
    the check-level behaviors the check table derives: ``always_on`` marks
    the one check no capability gate may turn off (a skipped match would
    read as a clean scan, and the database stage owns the database's
    failure path instead); ``project_type`` and ``technique`` are appended
    to the scan's internal lists when the check runs; ``audit`` turns the
    supply-chain audit on; ``audit_packs`` are the cdx-audit pack names per
    target kind, with the packs every BOM gets first and the container-only
    packs beside them.
    """

    always_on: bool = False
    project_type: Optional[str] = None
    technique: Optional[str] = None
    audit: bool = False
    audit_packs: Mapping[str, Tuple[str, ...]] = field(default_factory=_empty)

    def __post_init__(self):
        object.__setattr__(self, "audit_packs", _read_only(self.audit_packs))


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
class CategoryDocs:
    """What the surfaces say about one finding category.

    The enum itself is published once, as the finding schema's
    ``$defs/category``; this table carries the rest of what a category needs:
    where its documentation lives, the SARIF rule-help link and the next
    step a SARIF result names when the finding carries no fix of its own.
    The order of the shipped tuple is the display order of the surfaces that
    list categories, which is not the schema's enum order.
    """

    name: str
    docs_anchor: str
    help_uri: str
    action: str


#: The finding categories with their display order and their per-surface
#: text, the one description of what each category means on a report. An
#: ``isolation`` entry exists although nothing in this release produces an
#: isolation finding: the category is reserved for the isolation analyzers,
#: and a report listing the categories names it.
CATEGORY_DOCS: Tuple[CategoryDocs, ...] = (
    CategoryDocs(
        name="vulnerability",
        docs_anchor="vulnerability",
        help_uri="https://depscan.readthedocs.io/results/finding-categories/#vulnerability",
        action="Upgrade the package to a version the advisory names as unaffected.",
    ),
    CategoryDocs(
        name="malware",
        docs_anchor="malware",
        help_uri="https://depscan.readthedocs.io/results/finding-categories/#malware",
        action="Remove the package and review everything it had access to.",
    ),
    CategoryDocs(
        name="memory-safety",
        docs_anchor="memory-safety",
        help_uri="https://depscan.readthedocs.io/targets/memory-safety/",
        action="Review the unsafe code the finding names.",
    ),
    CategoryDocs(
        name="supply-chain",
        docs_anchor="supply-chain",
        help_uri="https://depscan.readthedocs.io/targets/supply-chain/",
        action="Review the finding on the package and pin, update or replace it.",
    ),
    CategoryDocs(
        name="binary-hardening",
        docs_anchor="binary-hardening",
        help_uri="https://depscan.readthedocs.io/targets/binaries/",
        action="Rebuild the binary with the hardening option the check names.",
    ),
    CategoryDocs(
        name="mobile",
        docs_anchor="mobile",
        help_uri="https://depscan.readthedocs.io/targets/mobile-apps/",
        action="Fix or declare the mobile check the finding names before the next release.",
    ),
    CategoryDocs(
        name="code",
        docs_anchor="code",
        help_uri="https://depscan.readthedocs.io/results/finding-categories/#code",
        action="Change the code the finding names the way its rule describes.",
    ),
    CategoryDocs(
        name="crypto",
        docs_anchor="crypto",
        help_uri="https://depscan.readthedocs.io/results/finding-categories/#crypto",
        action="Move the cryptographic use to the algorithm or key length the finding names.",
    ),
    CategoryDocs(
        name="license",
        docs_anchor="license",
        help_uri="https://depscan.readthedocs.io/results/finding-categories/#license",
        action="Check the licence against the project's policy and replace or approve the package.",
    ),
    CategoryDocs(
        name="health",
        docs_anchor="health",
        help_uri="https://depscan.readthedocs.io/results/finding-categories/#health",
        action="Plan the upgrade the finding asks for; the finding is maintenance, not an exploit.",
    ),
    CategoryDocs(
        name="isolation",
        docs_anchor="isolation",
        help_uri="https://depscan.readthedocs.io/results/finding-categories/#isolation",
        action=(
            "Close the boundary the finding names: tighten the isolation setting, "
            "move the workload, or accept the risk in writing."
        ),
    ),
)


def category_docs() -> Tuple[CategoryDocs, ...]:
    """The categories with their display data, in display order."""
    return CATEGORY_DOCS


def category_order() -> Tuple[str, ...]:
    """The category names in display order, the order the HTML report and
    the other surfaces list categories in."""
    return tuple(entry.name for entry in CATEGORY_DOCS)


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
    """

    analyzer: Optional[str] = None


@dataclass(frozen=True)
class Budget:
    """What one analyzer run may spend under one scan profile.

    ``max_targets`` and ``minutes`` bound a queue-driven analyzer run; None
    leaves the bound open.
    """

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
    vocabulary. ``budget`` is the analyzer's :class:`Budget` per profile
    name, empty until an analyzer measures one. ``profiles`` is the
    analyzer's other configuration per profile name. ``adapter`` names the
    evidence adapter that reads the analyzer's reports; an analyzer with an
    adapter whose check is not reachability is an evidence collector.
    ``categories`` are the finding categories the analyzer emits; ``axes``
    the exploitability axes it can fill, from which evidence kinds, and
    ``selectors`` the selector keys it adds, both typed and empty until the
    grading and selector deliverables declare them.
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
    budget: Mapping[str, Budget] = field(default_factory=_empty)
    profiles: Mapping[str, ProfileConfig] = field(default_factory=_empty)
    run: RunSpec = RunSpec()
    reports: ReportSpec = ReportSpec()
    adapter: Optional[str] = None
    findings: Optional[str] = None
    categories: Tuple[str, ...] = ()
    axes: Mapping[str, str] = field(default_factory=_empty)
    selectors: Tuple[str, ...] = ()
    docs: Docs = Docs()
    corpus: CorpusSpec = CorpusSpec()

    def __post_init__(self):
        for name in ("budget", "profiles", "axes"):
            object.__setattr__(self, name, _read_only(getattr(self, name)))


class Registry:
    """The analyzer specs, keyed by name and check.

    A registry is built once and never changed. Two specs with the same
    name or the same capability are refused at construction: every surface
    that reads one of those keys must find exactly the analyzer it names.
    A check may be served by several analyzers (reachability has one per
    language tool), so a check key reads a group.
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
                by_capability[spec.capability] = spec
            by_name[spec.name] = spec
            if spec.check is not None:
                by_check[spec.check] = by_check.get(spec.check, ()) + (spec,)
        self._specs = tuple(specs)
        self._by_name = by_name
        self._by_check = by_check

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

    def check_specs(self, check: str) -> Tuple[AnalyzerSpec, ...]:
        """Every spec serving ``check``, in registration order."""
        return self._by_check.get(check, ())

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
        """Every check name with at least one implemented analyzer, in
        check order: a stage can assess the check through that analyzer."""
        return tuple(
            check
            for check in self.checks()
            if any(spec.implemented for spec in self.check_specs(check))
        )

    def unassessed_checks(self) -> Tuple[str, ...]:
        """Every check name none of whose analyzers is implemented, in check
        order; with :meth:`implemented_checks` it lists every check once."""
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
    run=RunSpec(always_on=True),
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
    reports=ReportSpec(role="raw-report", rebuild=True),
    adapter="kosi",
    docs=Docs(
        doctor="Kotlin and JVM reachability through the kosi plugin (syntax backend, no build)."
    ),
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
    run=RunSpec(project_type="license"),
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
    run=RunSpec(technique="binary-analysis"),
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
        names = (
            ", ".join(unassessed[:-1]) + " and " + unassessed[-1]
            if len(unassessed) > 1
            else unassessed[0]
        )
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
    declarations: Optional[Tuple[CapabilityDeclaration, ...]] = None,
) -> Tuple[Tuple[str, Any, bool], ...]:
    """The doctor's capability rows, as ``(name, source, implemented)`` in
    the doctor's order.

    An analyzer with a capability contributes one row; the declarations
    (:data:`CAPABILITY_DECLARATIONS` unless given) are inserted after the
    analyzer row they name, in declaration order. The doctor builds its
    :class:`CapabilitySpec` objects from this order, so a new analyzer
    lands in the doctor's table without doctor.py changing.

    :raises ValueError: When a declaration repeats a capability an analyzer
        or another declaration already carries, or names in ``after`` a
        capability no analyzer carries: either would give the doctor a
        duplicate row or silently drop one.
    """
    registry = registry if registry is not None else default()
    declarations = declarations if declarations is not None else CAPABILITY_DECLARATIONS
    specs = registry.with_capability()
    spec_capabilities = {spec.capability for spec in specs}
    declared: Dict[str, CapabilityDeclaration] = {}
    for declaration in declarations:
        if declaration.capability in spec_capabilities:
            raise ValueError(
                f"the capability {declaration.capability} is declared beside the analyzers "
                "and carried by an analyzer as well"
            )
        if declaration.capability in declared:
            raise ValueError(f"the capability {declaration.capability} is declared twice")
        if declaration.after not in spec_capabilities:
            raise ValueError(
                f"the capability {declaration.capability} is declared after "
                f"{declaration.after}, which no analyzer carries"
            )
        declared[declaration.capability] = declaration
    rows: List[Tuple[str, Any, bool]] = []
    for spec in specs:
        rows.append((str(spec.capability), spec, spec.implemented))
        for declaration in declarations:
            if declaration.after == spec.capability:
                rows.append((declaration.capability, declaration, declaration.implemented))
    return tuple(rows)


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
