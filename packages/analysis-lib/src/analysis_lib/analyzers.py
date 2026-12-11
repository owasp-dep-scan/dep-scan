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
    scan's project-type tokens, the two flags say whether the scan read
    BOM documents or holds raw reports of the analyzers' producers, and
    ``has_native_sources`` says whether the scan's tree holds C or C++
    source files, which the memory-safety analyzer decides on.
    """

    kind: str = "source"
    project_types: Tuple[str, ...] = ()
    has_boms: bool = False
    has_reports: bool = False
    has_native_sources: bool = False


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
    maps each exploitability axis the analyzer can fill to the evidence kind
    that fills it, and ``selectors`` names the selector keys it adds, from
    the registry's selector table; both are empty until an analyzer fills
    them.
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


def _memory_safety_applies(target: TargetInfo) -> bool:
    """Whether the scan's target has C or C++ sources for the memory-safety
    analyzer to read: any source-like target kind whose tree holds at least
    one C or C++ source file. A target without one is not applicable, which
    the manifest states instead of an assessed-clean run nobody ran."""
    return target.kind in _SOURCE_LIKE and target.has_native_sources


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
    axes={"presence": "annotation"},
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
    axes={"presence": "presence"},
    docs=Docs(doctor="Binary analysis with blint."),
    corpus=CorpusSpec(stage="binary-review"),
)

_MEMORY_SAFETY_SPEC = AnalyzerSpec(
    name="memory-safety",
    check="memory-safety",
    capability="memory-safety",
    issue=613,
    implemented=True,
    target_kinds=tuple(sorted(_SOURCE_LIKE)),
    applies=_memory_safety_applies,
    requirements=("tool:atom",),
    optional=("tool:edga",),
    reports=ReportSpec(role="raw-report", rebuild=True),
    adapter="memory_safety",
    findings="findings_from_memory_safety_records",
    categories=("memory-safety",),
    selectors=("unsafe-boundary-inventory",),
    docs=Docs(
        doctor=(
            "Memory-safety findings for C and C++ sources through atom memory-safety, "
            "with the EDG front end when edga is present."
        )
    ),
    corpus=CorpusSpec(stage="memory-safety"),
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
        capability="mobile:android",
        after="mobile",
        description="Android app analysis with blint, atom and kosi.",
        issue=625,
    ),
)


@dataclass(frozen=True)
class SelectorKey:
    """One selector key of the gate and query grammar, described once.

    ``type`` is the JSON shape the schemas publish: ``string``, ``boolean``,
    ``integer`` or ``array`` (of strings or of integers, as ``item_type``
    says). ``values`` are the allowed values of a constrained key, and
    ``ref`` names the finding-schema definition a schema may point at
    instead of copying the list. ``reads`` says which finding property or
    fact the key matches on. ``surfaces`` names where the key is published:
    ``gate`` puts it in the decisions file's ``[[expect]]`` entries and the
    focus rules' ``match`` (and the ``--fail-on`` grammar), ``query`` in the
    query document's selectors block. ``list_separator`` is the character a
    grammar expression joins several values with, for the array keys a
    caller may spell inline.
    """

    name: str
    type: str
    reads: str
    values: Tuple[str, ...] = ()
    ref: str = ""
    surfaces: Tuple[str, ...] = ("gate", "query")
    description: str = ""
    item_type: str = ""
    list_separator: str = ""


#: The selector keys, in the order the schemas and the grammar publish
#: them. The gate keys are the grammar of an ``[[expect]]`` entry, a focus
#: rule's ``match`` and ``--fail-on``; the query-only keys are the query
#: verb's own filters, refused wherever a gate reads selectors. Nothing in
#: the vulnerability database carries a KEV flag or an EPSS score, so there
#: are no keys for them: a selector nothing can satisfy would only ever read
#: as a silent clean result.
SELECTOR_KEYS: Tuple[SelectorKey, ...] = (
    SelectorKey(
        name="category",
        type="string",
        ref="depscan-finding.schema.json#/$defs/category",
        reads="the finding's category",
        description="Matches findings of this category, by the finding schema's category definition.",
    ),
    SelectorKey(
        name="severity",
        type="string",
        values=("critical", "high", "medium", "low", "info", "unknown"),
        reads="the finding's severity",
        description="A floor: matches findings at this severity or more severe.",
    ),
    SelectorKey(
        name="max_severity",
        type="string",
        values=("critical", "high", "medium", "low", "info"),
        reads="the finding's severity",
        description="A ceiling: matches findings at this severity or less severe (unknown never matches).",
    ),
    SelectorKey(
        name="grade",
        type="string",
        values=("critical", "high", "moderate", "low", "shielded", "unassessed"),
        reads="the finding's exploitability grade",
        description="A floor on the exploitability grade: matches findings graded at this grade or more severe.",
    ),
    SelectorKey(
        name="reach",
        type="string",
        values=("reached", "not_reached", "not_assessed"),
        reads="the finding's reach axis",
        description=(
            "Matches findings by the reachability axis: reached means proven or likely, "
            "not_reached means unlikely or refuted, not_assessed means the axis was not "
            "assessed. A reach assessed as unknown matches none of the three."
        ),
    ),
    SelectorKey(
        name="barrier",
        type="string",
        values=("proven", "likely", "none", "not_assessed"),
        reads="the finding's barrier axis",
        description=(
            "Matches findings by the barrier axis: proven matches proven, likely matches "
            "proven or likely, none matches unlikely or refuted, not_assessed matches "
            "not_assessed or absent."
        ),
    ),
    SelectorKey(
        name="presence",
        type="string",
        values=("proven", "likely", "unknown", "unlikely", "refuted", "not_assessed"),
        reads="the finding's presence axis",
        description=(
            "Matches findings by the presence axis, the axis value itself: proven means "
            "the defect is proven in what ships, not_assessed means the axis was not "
            "assessed, and a finding without the axis matches not_assessed."
        ),
    ),
    SelectorKey(
        name="exposure",
        type="string",
        values=("proven", "likely", "unknown", "unlikely", "refuted", "not_assessed"),
        reads="the finding's exposure axis",
        description=(
            "Matches findings by the exposure axis, the axis value itself: proven or "
            "likely means untrusted input reaches the code, not_assessed means the axis "
            "was not assessed, and a finding without the axis matches not_assessed."
        ),
    ),
    SelectorKey(
        name="producer",
        type="string",
        reads="the finding's producer name",
        description=(
            "Matches findings whose producer block names this analyzer, as depscan doctor "
            "names it, for example blint or cdx-audit."
        ),
    ),
    SelectorKey(
        name="cwe",
        type="array",
        item_type="integer",
        list_separator="|",
        reads="the finding's cwes",
        description="Matches findings whose CWE numbers include one of these.",
    ),
    SelectorKey(
        name="malware",
        type="boolean",
        reads="whether the finding's category is malware",
        description="true matches findings of the malware category.",
    ),
    SelectorKey(
        name="known_exploits",
        type="boolean",
        reads="the finding's exploit intelligence",
        description="true matches findings with known-exploit intelligence (known exploits or CISA KEV).",
    ),
    SelectorKey(
        name="poc",
        type="boolean",
        reads="the finding's advisory links",
        description="true matches findings with a published proof of concept or bug-bounty advisory link.",
    ),
    SelectorKey(
        name="endpoint_reached",
        type="boolean",
        reads="the Endpoint-Reachable insight of the finding's component",
        description=(
            "Matches by whether the finding's component is reached from an exposed "
            "endpoint, as the Endpoint-Reachable insights record it. An Endpoint-Reachable "
            "insight is written for an advisory that links a vendor, a proof of concept or "
            "a known exploit. A finding whose scan found no endpoint-reached package has "
            "no answer and matches neither true nor false; the query and the gate report "
            "it as not assessed."
        ),
    ),
    SelectorKey(
        name="direct",
        type="boolean",
        reads="the usage slices' direct-use fact of the finding's component",
        description=(
            "Matches by whether the finding's component is used directly in the scanned "
            "code (the usage slices name it). A finding whose scan collected no usage data "
            "has no answer and matches neither true nor false; the query and the gate "
            "report it as not assessed."
        ),
    ),
    SelectorKey(
        name="deployed",
        type="boolean",
        reads="the post-build BOM's deployment fact of the finding's component",
        description=(
            "Matches by whether the finding's component appears in a post-build BOM. A "
            "finding whose scan had no post-build BOM has no answer and matches neither "
            "true nor false; the query and the gate report it as not assessed."
        ),
    ),
    SelectorKey(
        name="usage_data",
        type="boolean",
        reads="whether the scan collected usage or reachability data for the finding",
        description=(
            "Matches by whether the scan's usage or reachability analysis produced reached "
            "or directly used packages for the finding's project type (for a finding of no "
            "project type, for any type of the scan)."
        ),
    ),
    SelectorKey(
        name="audit_mode",
        type="string",
        values=("direct", "predictive"),
        reads="the cdx-audit mode property of the finding",
        description=(
            "Matches supply-chain findings by the cdx-audit mode that produced them: "
            "direct for findings about the scanned project itself, predictive for findings "
            "about a dependency's own upstream repository. Findings of other producers "
            "never match."
        ),
    ),
    SelectorKey(
        name="fixable",
        type="boolean",
        reads="the finding's fix block",
        description="Matches by whether the finding records at least one fixed version.",
    ),
    SelectorKey(
        name="rule",
        type="array",
        item_type="string",
        list_separator="|",
        reads="the finding's rule id and its advisory aliases",
        description="Matches findings whose rule id, advisory id or an advisory alias is named here.",
    ),
    SelectorKey(
        name="purl",
        type="string",
        reads="the finding's components, compared as package URLs",
        description=(
            "Matches findings whose affected component is this package, compared with "
            "comparable_purl. A version in the purl pins the component version."
        ),
    ),
    SelectorKey(
        name="version_range",
        type="string",
        surfaces=("gate", "query"),
        reads="the finding's component versions, against a vers range",
        description=(
            "Narrows the purl selection to versions inside this range, in vers syntax "
            "with the scheme of the purl type. Requires purl."
        ),
    ),
    SelectorKey(
        name="asset_type",
        type="string",
        ref="depscan-finding.schema.json#/$defs/asset/properties/type",
        reads="the types of the assets the finding is about",
        description=(
            "Matches findings that name an asset of this type, the finding schema's asset "
            "type definition. A finding about packages only never matches."
        ),
    ),
    SelectorKey(
        name="asset",
        type="string",
        reads="the refs and identities of the assets the finding is about",
        description=(
            "Matches findings that name this asset, by its ref or by its canonical "
            "identity, exactly as a finding or a depscan why answer spells it."
        ),
    ),
    SelectorKey(
        name="boundary",
        type="string",
        ref="depscan-finding.schema.json#/$defs/isolation/properties/boundary",
        reads="the isolation boundary of the finding",
        description=(
            "Matches findings by the isolation boundary they describe, the finding "
            "schema's isolation boundary definition. A finding of another category never "
            "matches."
        ),
    ),
    SelectorKey(
        name="confidence",
        type="string",
        values=("high", "medium", "low"),
        reads="the finding's producer confidence",
        description="A floor on the producer confidence. A finding without confidence matches no floor.",
    ),
    SelectorKey(
        name="unit",
        type="string",
        reads="the workspace unit the finding lives in",
        description=(
            "Matches findings that live in this unit, the repository of a workspace scan "
            "whose BOMs declare the finding's component. A finding with no component is "
            "placed by the unit its first location is in, and a finding that cannot be "
            "placed matches no unit."
        ),
    ),
    SelectorKey(
        name="project",
        type="string",
        reads="the workspace project the finding lives in",
        description=(
            "Matches findings that live in this project: the project's token, its type and "
            "token joined by a slash, or its unit, type and token joined by slashes. "
            "Together with unit, both name one project."
        ),
    ),
    SelectorKey(
        name="new",
        type="boolean",
        reads="the finding's baseline state",
        description=(
            "true selects only findings the baseline does not contain; false selects only "
            "findings it does. The run needs a baseline, or the expectation is reported as "
            "not evaluated."
        ),
    ),
    SelectorKey(
        name="grades",
        type="array",
        item_type="string",
        values=("critical", "high", "moderate", "low", "shielded", "unassessed"),
        surfaces=("query",),
        reads="the finding's exploitability grade",
        description="A set of exploitability grades, not a floor.",
    ),
    SelectorKey(
        name="triage",
        type="array",
        item_type="string",
        values=(
            "resolved",
            "resolved_with_pedigree",
            "exploitable",
            "in_triage",
            "false_positive",
            "not_affected",
            "none",
        ),
        surfaces=("query",),
        reads="the finding's triage state",
        description="Triage states; none selects findings no decision selects.",
    ),
    SelectorKey(
        name="component",
        type="string",
        surfaces=("query",),
        reads="the finding's components, by handle",
        description="A component handle (cmp-) the finding names.",
    ),
    SelectorKey(
        name="scan",
        type="string",
        surfaces=("query",),
        reads="the scan the finding belongs to, by handle",
        description="A scan handle (sc-) the finding belongs to.",
    ),
    SelectorKey(
        name="focus",
        type="string",
        values=("in", "candidate", "excluded"),
        surfaces=("query",),
        reads="the finding's focus-set membership",
        description="Focus set membership (query-only; not valid in a gate).",
    ),
)


#: The selector keys a gate reads, in publication order; the grammar of an
#: [[expect]] entry, a focus rule and ``--fail-on``.
GATE_SELECTOR_KEYS: Tuple[str, ...] = tuple(
    key.name for key in SELECTOR_KEYS if "gate" in key.surfaces
)

#: The selector keys the query document's selectors block may carry, in
#: publication order.
QUERY_SELECTOR_KEYS: Tuple[str, ...] = tuple(
    key.name for key in SELECTOR_KEYS if "query" in key.surfaces
)


def selector_key(name: str) -> Optional[SelectorKey]:
    """The declaration of ``name``, or None."""
    for key in SELECTOR_KEYS:
        if key.name == name:
            return key
    return None


def _json_string(text: str) -> str:
    """One JSON string literal, escaped the way ``json.dumps`` escapes it."""
    return json.dumps(text, ensure_ascii=False)


def _property_fragment(key: SelectorKey, style: str, indent: str) -> str:
    """The JSON text of one selector key's property definition.

    ``style`` is ``full`` (the decisions schema's entries, with their type
    and description) or ``terse`` (the query document's, the same shape
    with its description) or ``ref`` (a reference to the decisions schema's
    definition, which is how the focus rules' ``match`` reuses the grammar).
    """
    if style == "ref":
        body = f'"$ref": "depscan-decisions.schema.json#/properties/expect/items/properties/{key.name}"'
        return f'{{\n{indent}{body}\n{indent[:-2]}}}'
    lines = []
    if key.ref:
        lines.append(f'"$ref": {json.dumps(key.ref, ensure_ascii=False)}')
    else:
        lines.append(f'"type": "{key.type}"')
        if key.type == "array":
            item = f'{{"type": "{key.item_type}"'
            if key.item_type == "string":
                item += ', "minLength": 1'
            item += "}"
            lines.append(f'"items": {item}')
            lines.append('"minItems": 1')
        elif key.values:
            lines.append(f'"enum": [{", ".join(_json_string(v) for v in key.values)}]')
        if style == "full" and key.description:
            lines.append(f'"description": {_json_string(key.description)}')
    body = (f",\n{indent}").join(lines)
    return f'{{\n{indent}{body}\n{indent[:-2]}}}'


#: The three entry fields of an ``[[expect]]`` entry that are not selector
#: keys: the decisions-expect region generates them ahead of the selector
#: keys, in the text below, so the whole properties object is generated.
_EXPECT_ENTRY_FIELDS = """          "id": {
            "type": "string",
            "pattern": "^[A-Za-z0-9][A-Za-z0-9_.-]*$",
            "description": "The expectation's id, named by the gate result: letters, digits, dot, underscore and hyphen. Ids are unique across the expect and require entries; --fail-on entries take ids of the form fail-on:<n>, which this pattern cannot produce."
          },
          "description": {
            "type": "string",
            "description": "What the expectation asks for, in one sentence."
          },
          "action": {
            "type": "string",
            "enum": ["fail", "warn"],
            "description": "fail exits 3 when the expectation matches a finding; warn reports the match and keeps the exit code."
          },"""


def _properties_block(keys: Tuple[SelectorKey, ...], style: str, base_indent: str) -> str:
    """The JSON text of a ``properties`` object carrying ``keys``."""
    inner = base_indent + "  "
    entries = []
    for key in keys:
        fragment = _property_fragment(key, style, inner + "  ")
        entries.append(f'{inner}{_json_string(key.name)}: {fragment}')
    return "{\n" + ",\n".join(entries) + f"\n{base_indent}}}"


def _any_of_block(keys: Tuple[SelectorKey, ...], base_indent: str) -> str:
    """The JSON text of the decisions schema's ``anyOf`` required list: one
    alternative per selector key that may stand alone. ``version_range``
    narrows ``purl`` and stands for nothing on its own, so it is not here;
    ``dependentRequired`` states that below the list."""
    inner = base_indent + "  "
    entries = [f'{inner}{{"required": [{_json_string(key.name)}]}}' for key in keys]
    return "[\n" + ",\n".join(entries) + f"\n{base_indent}]"


def _replace_block(text: str, anchor_key: str, property_key: str, replacement: str) -> str:
    """Replace the object value of ``property_key`` inside the object value
    of ``anchor_key``, found by brace matching from the anchor, with
    ``replacement``."""
    anchor = text.find(f'"{anchor_key}": {{')
    if anchor < 0:
        raise ValueError(f"no {anchor_key!r} object to generate into")
    depth = 0
    end = anchor
    for index in range(text.find("{", anchor), len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                end = index + 1
                break
    block = text[anchor:end]
    start = block.find(f'"{property_key}": ')
    if start < 0:
        raise ValueError(f"no {property_key!r} inside {anchor_key!r} to generate into")
    open_char = min(
        (pos for pos in (block.find("{", start), block.find("[", start)) if pos >= 0),
        default=-1,
    )
    depth = 0
    close = open_char
    for index in range(open_char, len(block)):
        char = block[index]
        if char in "{[":
            depth += 1
        elif char in "}]":
            depth -= 1
            if depth == 0:
                close = index + 1
                break
    return text[: anchor + start] + f'"{property_key}": {replacement}' + text[anchor + close :]


def _standalone(keys: Tuple[SelectorKey, ...]) -> Tuple[SelectorKey, ...]:
    """The keys that may stand alone in a selector object: every gate key
    but ``version_range``, which narrows ``purl``."""
    return tuple(key for key in keys if key.name != "version_range")


def selectors_schema_text(schema_text: str, region: str) -> str:
    """The schema text with the selector grammar of ``region`` generated
    from :data:`SELECTOR_KEYS`.

    ``region`` is one of ``decisions-expect`` (the decisions file's
    ``[[expect]]`` selector properties and their ``anyOf`` required list),
    ``focus-rules-match`` (the focus rules' ``match``, which reuses the
    decisions grammar by reference) or ``query-selectors`` (the query
    document's selectors block, gate keys plus the query-only ones). The
    test suite compares the checked-in files with this function's output,
    so a key added to a file by hand, or added to the table and not
    regenerated, fails there.

    :raises ValueError: when the text carries no region this function
        generates into.
    """
    if region == "decisions-expect":
        gate = tuple(key for key in SELECTOR_KEYS if "gate" in key.surfaces)
        block = _properties_block(gate, "full", "        ")
        # The entry envelope rides inside the generated object, after its
        # opening brace.
        block = block.replace("{\n", "{\n" + _EXPECT_ENTRY_FIELDS + "\n", 1)
        text = _replace_block(schema_text, "expect", "properties", block)
        return _replace_block(text, "expect", "anyOf", _any_of_block(_standalone(gate), "        "))
    if region == "focus-rules-match":
        gate = tuple(key for key in SELECTOR_KEYS if "gate" in key.surfaces)
        return _replace_block(
            schema_text, "match", "properties", _properties_block(gate, "ref", "          ")
        )
    if region == "query-selectors":
        query = tuple(key for key in SELECTOR_KEYS if "query" in key.surfaces)
        return _replace_block(
            schema_text, "selectors", "properties", _properties_block(query, "full", "      ")
        )
    raise ValueError(f"unknown selector schema region {region!r}")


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
    "findings_from_memory_safety_records": "analysis_lib.findings.memory_safety_convert",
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
