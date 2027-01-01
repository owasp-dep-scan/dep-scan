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

import fnmatch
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

#: The axis values every exploitability axis takes, in the finding schema's
#: order.
AXIS_VALUES = ("proven", "likely", "unknown", "unlikely", "refuted", "not_assessed")

#: The exploitability axes, in the finding schema's order.
AXES = ("presence", "reach", "exposure", "barrier")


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
    target kind and per engine (``source`` for a source tree, ``container``
    for an image, ``cargo`` for Cargo crates in a BOM, ``crypto`` for the
    packs the crypto check adds, and ``source-<engine>`` for a source-tree
    security pack the named engine's language runs); ``pack_categories``
    names the finding category each pack's annotations become, as the
    converters read it, and ``rule_categories`` names the audit rules whose
    findings belong to another category than their pack's (a rule whose
    condition is an indicator of malicious intent inside a pack of ordinary
    integrity risks).
    """

    always_on: bool = False
    project_type: Optional[str] = None
    technique: Optional[str] = None
    audit: bool = False
    audit_packs: Mapping[str, Tuple[str, ...]] = field(default_factory=_empty)
    pack_categories: Mapping[str, str] = field(default_factory=_empty)
    rule_categories: Mapping[str, str] = field(default_factory=_empty)

    def __post_init__(self):
        object.__setattr__(self, "audit_packs", _read_only(self.audit_packs))
        object.__setattr__(self, "pack_categories", _read_only(self.pack_categories))
        object.__setattr__(self, "rule_categories", _read_only(self.rule_categories))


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
    the SARIF rule-help link to its documentation and the next step a SARIF
    result names when the finding carries no fix of its own. A test holds
    the table's names to the schema's enum, so neither can gain or lose a
    category alone.
    The order of the shipped tuple is the display order of the surfaces that
    list categories, which is not the schema's enum order.
    """

    name: str
    help_uri: str
    action: str


#: The next step of the ``binary-hardening`` rules that a rebuild with another
#: compiler option does not fix. The hardening of the binary is no barrier for
#: them either.
RULE_ACTIONS = {
    "CHECK_ANDROID_DEBUGGABLE": (
        "Distribute the release variant, or remove android:debuggable from the manifest."
    ),
    "CHECK_ANDROID_CLEARTEXT_TRAFFIC": (
        "Deny cleartext traffic in the base-config of the network security configuration and "
        "permit it only for the domains that need it."
    ),
    "CHECK_ANDROID_USER_CA_TRUSTED": (
        "Move the user certificates element of the network security configuration into "
        "debug-overrides."
    ),
    "CHECK_ANDROID_PIN_SET": (
        "Update the pins and the expiration date of the pin-set, and add a pin for a backup key."
    ),
    "CHECK_STUBBED_TLS_VERIFY": (
        "Do not ship or install this library. Compare it with the copy from the official build "
        "of the same version, and find out where it was changed."
    ),
    "CHECK_STUBBED_FUNCTIONS": (
        "Compare the file with the one its publisher released, and look at the functions the "
        "finding names in a disassembler."
    ),
}

#: The finding categories with their display order and their per-surface
#: text, the one description of what each category means on a report. An
#: ``isolation`` entry exists although nothing in this release produces an
#: isolation finding: the category is reserved for the isolation analyzers,
#: and a report listing the categories names it.
CATEGORY_DOCS: Tuple[CategoryDocs, ...] = (
    CategoryDocs(
        name="vulnerability",
        help_uri="https://depscan.readthedocs.io/results/finding-categories/#vulnerability",
        action="Upgrade the package to a version the advisory names as unaffected.",
    ),
    CategoryDocs(
        name="malware",
        help_uri="https://depscan.readthedocs.io/results/finding-categories/#malware",
        action="Remove the package and review everything it had access to.",
    ),
    CategoryDocs(
        name="memory-safety",
        help_uri="https://depscan.readthedocs.io/targets/memory-safety/",
        action="Review the unsafe code the finding names.",
    ),
    CategoryDocs(
        name="supply-chain",
        help_uri="https://depscan.readthedocs.io/targets/supply-chain/",
        action="Review the finding on the package and pin, update or replace it.",
    ),
    CategoryDocs(
        name="binary-hardening",
        help_uri="https://depscan.readthedocs.io/targets/binaries/",
        action="Rebuild the binary with the hardening option the check names.",
    ),
    CategoryDocs(
        name="mobile",
        help_uri="https://depscan.readthedocs.io/targets/mobile-apps/",
        action="Fix or declare the mobile check the finding names before the next release.",
    ),
    CategoryDocs(
        name="code",
        help_uri="https://depscan.readthedocs.io/results/finding-categories/#code",
        action="Change the code the finding names the way its rule describes.",
    ),
    CategoryDocs(
        name="crypto",
        help_uri="https://depscan.readthedocs.io/results/finding-categories/#crypto",
        action="Move the cryptographic use to the algorithm or key length the finding names.",
    ),
    CategoryDocs(
        name="license",
        help_uri="https://depscan.readthedocs.io/results/finding-categories/#license",
        action="Check the licence against the project's policy and replace or approve the package.",
    ),
    CategoryDocs(
        name="health",
        help_uri="https://depscan.readthedocs.io/results/finding-categories/#health",
        action="Plan the upgrade the finding asks for; the finding is maintenance, not an exploit.",
    ),
    CategoryDocs(
        name="service",
        help_uri="https://depscan.readthedocs.io/targets/services/",
        action="State the service's authentication and trust zone, or move the data it handles behind the boundary it crosses.",
    ),
    CategoryDocs(
        name="ai",
        help_uri="https://depscan.readthedocs.io/targets/ai/",
        action="Review the model, MCP server or agent configuration the finding names, and pin, authenticate or narrow it.",
    ),
    CategoryDocs(
        name="isolation",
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
    ``categories`` are the finding categories the analyzer emits. ``axes``
    maps each exploitability axis the analyzer can fill to the evidence
    record kinds that fill it: the grading reads the axis from the finding's
    own records of those kinds, never from the declaration alone, and an
    axis no declared kind answers stays ``not_assessed``. A string names one
    kind. ``informational_rules`` are the rule ids (``fnmatch`` patterns) of
    the findings that state a fact rather than a defect, such as an
    inventory; they carry no exploitability block whatever ``axes`` says.
    ``selectors`` names the selector keys the analyzer adds to the
    registry's selector table, for the keys only its findings answer.
    ``axes_match`` names the way the grading selects a finding's backing
    records when the default (the finding's own producer, rule and place)
    does not fit them: ``crypto`` selects every crypto producer's records
    of the same use, because a finding and the reach answers about it come
    from different producers. :class:`Registry` refuses an axis, an
    evidence kind, a selector key or an ``axes_match`` value it does not
    know.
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
    axes: Mapping[str, Tuple[str, ...]] = field(default_factory=_empty)
    axes_match: Optional[str] = None
    informational_rules: Tuple[str, ...] = ()
    selectors: Tuple[str, ...] = ()
    docs: Docs = Docs()
    corpus: CorpusSpec = CorpusSpec()

    def __post_init__(self):
        object.__setattr__(
            self,
            "axes",
            {
                axis: (kinds,) if isinstance(kinds, str) else tuple(kinds)
                for axis, kinds in self.axes.items()
            },
        )
        for name in ("budget", "profiles", "axes"):
            object.__setattr__(self, name, _read_only(getattr(self, name)))

    def is_informational(self, rule: str) -> bool:
        """Whether findings of ``rule`` are facts this analyzer states rather
        than defects, which no grading applies to."""
        return any(fnmatch.fnmatchcase(rule, pattern) for pattern in self.informational_rules)


class Registry:
    """The analyzer specs, keyed by name and check.

    A registry is built once and never changed. Two specs with the same
    name or the same capability are refused at construction: every surface
    that reads one of those keys must find exactly the analyzer it names.
    A check may be served by several analyzers (reachability has one per
    language tool), so a check key reads a group.
    """

    def __init__(self, specs: Tuple[AnalyzerSpec, ...]):
        from analysis_lib.evidence import KINDS as evidence_kinds

        by_name: Dict[str, AnalyzerSpec] = {}
        by_check: Dict[str, Tuple[AnalyzerSpec, ...]] = {}
        by_capability: Dict[str, AnalyzerSpec] = {}
        graders: Dict[str, AnalyzerSpec] = {}
        selector_names = {key.name for key in SELECTOR_KEYS}
        for spec in specs:
            for axis, kinds in spec.axes.items():
                if axis not in AXES:
                    raise ValueError(
                        f"{spec.name} declares the axis {axis!r}; the axes are {', '.join(AXES)}"
                    )
                if not kinds:
                    raise ValueError(f"{spec.name} declares the axis {axis} with no evidence kind")
                for kind in kinds:
                    if kind not in evidence_kinds:
                        raise ValueError(
                            f"{spec.name} fills {axis} from {kind!r}, which is not an evidence "
                            "record kind"
                        )
            for name in spec.selectors:
                if name not in selector_names:
                    raise ValueError(
                        f"{spec.name} names the selector key {name!r}, which the selector "
                        "table does not declare"
                    )
            if spec.axes_match is not None and spec.axes_match not in AXES_MATCHES:
                raise ValueError(
                    f"{spec.name} declares the axes_match {spec.axes_match!r}; the known "
                    f"ways to select a finding's records are {', '.join(AXES_MATCHES)}"
                )
            if spec.axes and spec.categories:
                for category in spec.categories:
                    if category in graders:
                        raise ValueError(
                            f"{graders[category].name} and {spec.name} both grade "
                            f"{category} findings"
                        )
                    graders[category] = spec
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
        self._graders = graders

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

    def grader_for(self, category: str) -> Optional[AnalyzerSpec]:
        """The spec whose declared axes grade the findings of ``category``:
        the analyzer with a findings converter that emits the category and
        declares axes, or None when no analyzer grades it."""
        return self._graders.get(category)

    def selector_owners(self, key: str) -> Tuple[str, ...]:
        """The names of the analyzers that add the selector key ``key``, in
        registration order; empty for a key every finding answers."""
        return tuple(spec.name for spec in self._specs if key in spec.selectors)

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


#: The evidence kinds a reachability analyzer fills the reach axis from:
#: the kinds that count as reached evidence (``REACHED_COUNTED_KINDS``).
_REACH_KINDS = ("reached-flow", "usage", "entry-point")

#: The ways a spec's grading may select a finding's backing records, beyond
#: the default of the finding's own producer, rule and place.
AXES_MATCHES = ("crypto", "memory-safety")


def _slices_apply(target: TargetInfo) -> bool:
    """Whether the scan's target can carry reachability slices at all: any
    target kind but purl, container and binary, whose scans read no source
    analysis. A BOM or BOM directory scan reads whatever the directory or
    the BOM's directory holds, so it always applies."""
    return target.kind in _SOURCE_LIKE


def _memory_safety_applies(target: TargetInfo) -> bool:
    """Whether the scan's target holds something for the memory-safety
    analyzer to read.

    A binary target always does: its memory-safety findings are blint's,
    read from the documents the review wrote. A source-like target kind
    applies when its tree holds at least one C or C++ source file for
    atom, or the boundary inventory has something to list; a target
    without one is not applicable, which the manifest states instead of
    an assessed-clean run nobody ran."""
    if target.kind == "binary":
        return True
    return target.kind in _SOURCE_LIKE and target.has_native_sources


def memory_safety_reads_sources(target: TargetInfo) -> bool:
    """Whether the memory-safety analyzer runs atom over the target's tree:
    the source-like kinds, never a binary one, whose findings come from
    the binaries blint read."""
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
    # The package findings it builds are graded by the package grader
    # (analysis_lib.findings.exploitability.annotate_exploitability), from
    # the vdb match and the BOM's usage records. It declares no converter
    # axes, so a converter finding is never graded by this spec, and the
    # converter findings of its categories grade by the converter that
    # emitted them.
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
    optional=("tool:php", "tool:php-parse", "tool:phpastgen"),
    profiles={"research": ProfileConfig(analyzer="SemanticReachability")},
    reports=ReportSpec(role="slices"),
    adapter="atom",
    axes={"reach": _REACH_KINDS},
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
    axes={"reach": _REACH_KINDS},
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
    axes={"reach": _REACH_KINDS},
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
    axes={"reach": _REACH_KINDS},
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
    axes={
        "reach": _REACH_KINDS,
        "exposure": ("reached-flow", "entry-point", "exploit-chain"),
        "barrier": ("reached-flow",),
    },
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
        # The audit packs per target kind. A source tree audits the
        # package-level packs, a container adds the image packs, a BOM with
        # Cargo crates adds the crate pack, and the crypto check adds the
        # cbom packs to every target kind whatever the supply-chain check's
        # own list. The golem, kosi and rusi security packs run on source
        # trees of the engine's language when the engines run (the
        # reachability check, or the crypto check that runs them for its
        # own reports); their rules read the evidence properties the
        # engines wrote into the BOM, so an engine that produced nothing
        # yields no findings from its pack. The source list also carries
        # the ci-permission pack, whose rules read the workflow facts
        # cdxgen writes into a source tree's BOM. The host rows (the obom,
        # host-topology and hbom packs) land with the host target; 7.0.0
        # adds none.
        audit_packs={
            "source": ("package-integrity", "dependency-source", "ci-permission"),
            "container": ("container-risk", "rootfs-hardening", "cbom-security"),
            "cargo": ("cargo-security",),
            # Dependency confusion exposure of internal names, read from the
            # BOM alone: for a scan with internal package settings or a BOM
            # that marks components as internal.
            "internal": ("internal-packages",),
            "crypto": ("cbom-security", "cbom-compliance", "cbom-pqc"),
            "source-golem": ("golem-security",),
            "source-kosi": ("kosi-security",),
            "source-rusi": ("rusi-security",),
            # The AI inventory packs run on the separate AI BOM when the
            # scan's AI pass ran; the commit-history packs run only with
            # the ai check and a git tree the caller names.
            "ai": (
                "ai-governance",
                "ai-security",
                "ai-performance",
                "ai-agent",
                "mcp-server",
            ),
            "ai-history": ("ai-oversight", "ai-provenance"),
        },
        # The finding category each pack's annotations become, as the
        # converters read it. Everything not named here is a supply-chain
        # finding.
        pack_categories={
            "package-integrity": "supply-chain",
            "dependency-source": "supply-chain",
            "container-risk": "supply-chain",
            "rootfs-hardening": "binary-hardening",
            "cbom-security": "crypto",
            "cbom-compliance": "crypto",
            "cbom-pqc": "crypto",
            "cargo-security": "supply-chain",
            "internal-packages": "supply-chain",
            "golem-security": "code",
            "kosi-security": "code",
            "rusi-security": "code",
            "ci-permission": "supply-chain",
            "ai-governance": "ai",
            "ai-security": "ai",
            "ai-performance": "ai",
            "ai-agent": "ai",
            "ai-oversight": "ai",
            "ai-provenance": "ai",
            "mcp-server": "ai",
        },
        # The rules that are findings of another category than their pack's:
        # INT-009 is an obfuscated or encoded execution inside an npm
        # lifecycle hook, which cdxgen describes as a high-confidence abuse
        # indicator, so it is malware. The other package-integrity rules
        # (INT-001, an install script of any kind, among them) are integrity
        # risks of ordinary packages and stay supply-chain findings.
        rule_categories={"INT-009": "malware"},
    ),
    reports=ReportSpec(role="raw-report", rebuild=True),
    adapter="cdx_audit",
    findings="findings_from_cdx_audit_records",
    categories=("supply-chain", "malware"),
    axes={"presence": ("annotation",)},
    selectors=("audit_mode",),
    docs=Docs(
        doctor="Supply-chain audit through cdxgen's cdx-audit, and malware advisory reporting.",
    ),
    corpus=CorpusSpec(stage="risk"),
)

#: The target kinds that can carry services or AI inventory: a tree a
#: scan walks, a git target, and the BOM kinds that hold the services and
#: components a producer wrote. A purl, container, binary or app target
#: names none of them.
_SERVICE_LIKE = ("source", "git", "bom", "bom-dir")

_SAASBOM_SPEC = AnalyzerSpec(
    name="saasbom",
    check="services",
    capability="services",
    issue=None,
    implemented=True,
    target_kinds=_SERVICE_LIKE,
    requirements=("tool:cdxgen",),
    optional=("tool:atom-tools",),
    reports=ReportSpec(role="bom"),
    findings="findings_from_service_records",
    categories=("service",),
    docs=Docs(
        doctor=(
            "CycloneDX services kept as evidence: their endpoints, stated authentication, "
            "trust zones and data flows, the join from a service to the packages it runs on, "
            "and the exposure axis graded from them. A BOM profile without evidence, such as "
            "generic, writes no OpenAPI-derived services, so those services are not assessed; "
            "the doctor cannot see the profile of a scan, so the scan's manifest names that "
            "reason. atom-tools is optional: without it the atom OpenAPI entry points are "
            "absent, and the services cdxgen read from other producers are kept."
        ),
        caveat=(
            "Authentication a producer states only by matching call text, or that arrives as "
            "the merged authenticated boolean of a service, is read as unknown; only the "
            "properties dosai and kosi write for a route, the per-operation OpenAPI security "
            "value of an OpenAPI file, and the services golem, rusi and scalasem write count "
            "as stated. Outbound services and MCP client configuration are never exposure"
        ),
    ),
    corpus=CorpusSpec(stage="services"),
)

_AIBOM_SPEC = AnalyzerSpec(
    name="aibom",
    check="ai",
    capability="ai",
    issue=None,
    implemented=True,
    target_kinds=_SERVICE_LIKE,
    requirements=("tool:cdxgen",),
    reports=ReportSpec(role="bom"),
    findings="findings_from_ai_records",
    categories=("ai",),
    docs=Docs(
        doctor=(
            "AI inventory from a separate cdxgen pass over the ai, mcp and ai-skill types: "
            "models, datasets, MCP servers and agent configuration, the AI and MCP audit "
            "packs, and the AI data flows atom reachables record. The pass runs only when "
            "the ai check is selected and the tree carries AI markers, and --exclude-type "
            "ai turns it off."
        ),
        caveat=(
            "A model or dataset with no advisory source, such as a Hugging Face model, is "
            "reported as not assessed rather than clean. The ai-performance rules AIP-001 "
            "and AIP-002 fail to evaluate in cdxgen today, and dep-scan's own rules whose "
            "fact no producer writes are listed as not assessed, never passed"
        ),
    ),
    corpus=CorpusSpec(stage="ai"),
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
    # The check findings prove their own presence; the per-binary hardening
    # facts are the barrier evidence the exploitability plan cites.
    axes={"presence": ("presence",), "barrier": ("presence",)},
    docs=Docs(
        doctor=(
            "Binary analysis with blint: the components, the security checks and reviews, "
            "the per-binary hardening facts the exploitability grader reads, and the "
            "install paths the binaries are attributed by."
        )
    ),
    corpus=CorpusSpec(stage="binary-review"),
)

_MEMORY_SAFETY_SPEC = AnalyzerSpec(
    name="memory-safety",
    check="memory-safety",
    capability="memory-safety",
    issue=613,
    implemented=True,
    target_kinds=tuple(sorted({*_SOURCE_LIKE, "binary"})),
    applies=_memory_safety_applies,
    requirements=("tool:atom",),
    # blint carries the binaries' memory-safety findings: its per-binary
    # documents are read beside atom's source findings, and its rule
    # registry, unlike atom's, can be empty on a release.
    optional=("tool:edga", "tool:blint"),
    reports=ReportSpec(role="raw-report", rebuild=True),
    adapter="memory_safety",
    findings="findings_from_memory_safety_records",
    categories=("memory-safety",),
    axes={
        # The finding's own weakness record states what atom judged; a
        # binary the blint facts attribute to the same component, whose
        # symbol table is readable whole, states the code ships. Reach is
        # read from the flow, callsite and usage records that join the
        # finding's function (the axes_match selection), and barrier from
        # the hardening facts of the binary the converter linked to it:
        # missing hardening fills nothing and never grades a finding up.
        "presence": ("weakness", "presence"),
        "reach": ("reached-flow", "callsite", "usage"),
        "barrier": ("presence",),
    },
    axes_match="memory-safety",
    # The unsafe-boundary inventory findings golem, rusi and kosi feed in
    # count the places native code is entered; they are facts, not defects.
    informational_rules=("MS-BOUNDARY-*",),
    docs=Docs(
        doctor=(
            "Memory-safety findings for C and C++ sources through atom memory-safety, with "
            "the EDG front end when edga is present, for the Go, Rust and Kotlin plugins' "
            "memory-safety passes, and for the binaries blint's memory-safety pipeline "
            "analyses."
        )
    ),
    corpus=CorpusSpec(stage="memory-safety"),
)

_CRYPTO_SPEC = AnalyzerSpec(
    name="crypto",
    check="crypto",
    capability="crypto",
    issue=718,
    implemented=True,
    target_kinds=TARGET_KINDS,
    requirements=("tool:cdxgen",),
    optional=(
        "tool:golem",
        "tool:rusi",
        "tool:kosi",
        "tool:dosai",
        "tool:trustinspector",
        "tool:tracebom",
        "tool:scalasem",
    ),
    reports=ReportSpec(role="raw-report", rebuild=True),
    adapter="crypto",
    findings="findings_from_crypto_records",
    categories=("crypto",),
    # An engine's finding proves the use was there; the cbom-security pack's
    # annotation proves it through the audit. The reach answers live on the
    # occurrence records of the same use, whatever producer wrote them, so
    # the grading selects a crypto finding's records the crypto way
    # (``axes_match``) and the reach, exposure and barrier readers read the
    # crypto reach work's answers beside the engine's own verdicts.
    axes={
        "presence": ("weakness", "annotation", "occurrence"),
        "reach": ("occurrence", "weakness"),
        "exposure": ("occurrence", "weakness"),
        "barrier": ("occurrence", "weakness", "annotation"),
    },
    axes_match="crypto",
    selectors=(
        "crypto_kind",
        "crypto_function",
        "crypto_class",
        "cnsa_status",
        "pqc_action",
        "pq_ready_from",
        "effective_kex",
        "overdue",
    ),
    docs=Docs(
        doctor=(
            "Cryptographic inventory and findings: cdxgen's CBOM components and the "
            "golem, rusi, kosi and dosai crypto reports for Go, Rust, Kotlin and .NET, "
            "cdxgen's source analysis for JavaScript, TypeScript, Scala and the atom "
            "flows for Java and Python, cdx-audit's cbom-security, cbom-compliance and cbom-pqc packs for the "
            "misuse, certificate and post-quantum findings, and the certificates and TLS configuration of "
            "every target. Reach comes from each engine's own verdict first (dosai per "
            "record), then the atom-tools crypto-reach joins (golem per package, rusi "
            "per function, kosi per function or file), then the atom flows for "
            "JavaScript and Java and Python; trustinspector, tracebom and scalasem "
            "feed the certificates, the runtime traces and the Scala uses when "
            "present. Java and Python algorithms come from text matching and are "
            "low-confidence until atom ships structured records."
        ),
    ),
    corpus=CorpusSpec(stage="crypto"),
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
    docs=Docs(
        doctor="Findings from the analyzers' own code rules.",
        caveat=(
            "cdx-audit's golem-security, kosi-security and rusi-security packs "
            "already report code-category findings on source trees, from the "
            "evidence the reachability engines wrote into the BOM; the atom "
            "code analyzer itself is still to come"
        ),
    ),
)


#: The shipped specs: every analyzer dep-scan runs or will run, in the
#: order the doctor's capability rows, the check table and the producer
#: loops list them. :data:`REGISTRY` is built from them below the selector
#: table, because it checks the selector keys the specs name against it.
_SHIPPED_SPECS: Tuple[AnalyzerSpec, ...] = (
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
    _SAASBOM_SPEC,
    _AIBOM_SPEC,
    _BLINT_SPEC,
    _CRYPTO_SPEC,
    _MEMORY_SAFETY_SPEC,
    _MOBILE_SPEC,
    _CODE_SPEC,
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


#: The evaluator kinds a selector key's :class:`SelectorMatch` can name. The
#: finding evaluator (``analysis_lib.findings.decisions``) dispatches on the
#: kind and refuses a key whose kind it does not know, so a key added to the
#: table with no evaluator fails on its first use instead of matching every
#: finding.
MATCH_KINDS = (
    "equals",
    "one-of",
    "floor",
    "ceiling",
    "class",
    "is",
    "intersects",
    "item",
    "asset",
    "fact",
    "narrows",
    "query",
)


@dataclass(frozen=True)
class SelectorMatch:
    """How one selector key matches a finding document, as data.

    ``path`` is the chain of object keys that leads from the finding
    document to the value the key reads, and ``default`` the value an
    absent one reads as (empty when an absent value matches nothing).
    ``kind`` says how the value and the selector's value compare:

    - ``equals``: the value equals the selector value.
    - ``one-of``: the value is one of the selector's list.
    - ``floor``: the value is the selector value or comes before it in the
      key's ``values`` order (more severe, more confident).
    - ``ceiling``: the value is the selector value or comes after it in the
      key's ``values`` order; a value outside the order never matches.
    - ``class``: the value is one of ``classes[selector value]``.
    - ``is``: whether the value equals ``constant`` is the selector's
      boolean.
    - ``intersects``: the list at the path shares an item with the
      selector's list.
    - ``item``: an object in the list at the path has one of ``fields``
      equal to the selector value.
    - ``asset``: an asset in the list at the path is the one the selector
      value names, by its ``<type>/<identity>`` handle, its ref or its
      identity, so a workload and a service that spell one identity stay
      apart when the handle names the type.
    - ``fact``: the evaluator's named function ``fact`` decides, for the
      facts a finding's own fields cannot answer alone (advisory aliases, the
      baseline, the usage slices, the workspace placement).
    - ``narrows``: the key narrows the key ``path[0]`` names and matches
      nothing on its own; that key's evaluator reads it.
    - ``query``: the query verb evaluates the key over the whole scan; the
      finding evaluator never sees it.
    """

    kind: str
    path: Tuple[str, ...] = ()
    default: str = ""
    classes: Mapping[str, Tuple[str, ...]] = field(default_factory=_empty)
    constant: str = ""
    fields: Tuple[str, ...] = ()
    fact: str = ""

    def __post_init__(self):
        if self.kind not in MATCH_KINDS:
            raise ValueError(f"{self.kind!r} is not a selector match kind")
        if self.kind == "fact" and not self.fact:
            raise ValueError("a fact match names the fact it reads")
        if self.kind not in ("fact", "query") and not self.path:
            raise ValueError(f"a {self.kind} match names the path it reads")
        object.__setattr__(self, "classes", _read_only(self.classes))


@dataclass(frozen=True)
class SelectorKey:
    """One selector key of the gate and query grammar, described once.

    ``type`` is the JSON shape the schemas publish: ``string``, ``boolean``,
    ``integer`` or ``array`` (of strings or of integers, as ``item_type``
    says). ``values`` are the allowed values of a constrained key, or of
    each item of an array key, and ``ref`` names the finding-schema
    definition a schema points at instead of copying the list. ``pattern``,
    ``min_length`` and ``minimum`` are the JSON Schema constraints of the
    value, or of each item of an array key, so the published grammar refuses
    a value no finding could ever match (a purl without ``pkg:``) instead of
    loading it and matching nothing. ``reads`` says in prose which finding
    property or fact the key matches on, and ``match`` is the same in the
    form the evaluator reads. ``surfaces`` names where the key is published:
    ``gate`` puts it in the decisions file's ``[[expect]]`` entries and the
    focus rules' ``match`` (and the ``--fail-on`` grammar), ``query`` in the
    query document's selectors block, ``mcp`` in the MCP ``list_findings``
    tool's arguments. ``list_separator`` is the character a grammar
    expression joins several values of an array key with.
    """

    name: str
    type: str
    reads: str
    match: SelectorMatch
    values: Tuple[str, ...] = ()
    ref: str = ""
    surfaces: Tuple[str, ...] = ("gate", "query")
    description: str = ""
    item_type: str = ""
    list_separator: str = ""
    pattern: str = ""
    min_length: int = 0
    minimum: Optional[int] = None


#: The producer name the vulnerability, malware and license findings carry:
#: dep-scan builds them itself from the vdb matches and the licence data.
DEP_SCAN_PRODUCER = "dep-scan"


def _axis_path(axis: str) -> Tuple[str, ...]:
    return ("exploitability", "axes", axis)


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
        match=SelectorMatch(kind="equals", path=("category",)),
        surfaces=("gate", "query", "mcp"),
        description="Matches findings of this category, by the finding schema's category definition.",
    ),
    SelectorKey(
        name="severity",
        type="string",
        values=("critical", "high", "medium", "low", "info", "unknown"),
        reads="the finding's severity",
        match=SelectorMatch(kind="floor", path=("severity",)),
        description="A floor: matches findings at this severity or more severe.",
    ),
    SelectorKey(
        name="max_severity",
        type="string",
        values=("critical", "high", "medium", "low", "info"),
        reads="the finding's severity",
        match=SelectorMatch(kind="ceiling", path=("severity",)),
        description="A ceiling: matches findings at this severity or less severe (unknown never matches).",
    ),
    SelectorKey(
        name="grade",
        type="string",
        values=("critical", "high", "moderate", "low", "shielded", "unassessed"),
        reads="the finding's exploitability grade",
        match=SelectorMatch(kind="floor", path=("exploitability", "grade"), default="unassessed"),
        description="A floor on the exploitability grade: matches findings graded at this grade or more severe.",
    ),
    SelectorKey(
        name="reach",
        type="string",
        values=("reached", "not_reached", "not_assessed"),
        reads="the finding's reach axis",
        match=SelectorMatch(
            kind="class",
            path=_axis_path("reach"),
            default="not_assessed",
            classes={
                "reached": ("proven", "likely"),
                "not_reached": ("unlikely", "refuted"),
                "not_assessed": ("not_assessed",),
            },
        ),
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
        match=SelectorMatch(
            kind="class",
            path=_axis_path("barrier"),
            default="not_assessed",
            classes={
                "proven": ("proven",),
                "likely": ("proven", "likely"),
                "none": ("unlikely", "refuted"),
                "not_assessed": ("not_assessed",),
            },
        ),
        description=(
            "Matches findings by the barrier axis: proven matches proven, likely matches "
            "proven or likely, none matches unlikely or refuted, not_assessed matches "
            "not_assessed or absent."
        ),
    ),
    SelectorKey(
        name="presence",
        type="string",
        values=AXIS_VALUES,
        reads="the finding's presence axis",
        match=SelectorMatch(kind="equals", path=_axis_path("presence"), default="not_assessed"),
        surfaces=("gate", "query", "mcp"),
        description=(
            "Matches findings by the presence axis, the axis value itself: proven means "
            "the defect is proven in what ships, not_assessed means the axis was not "
            "assessed, and a finding without the axis matches not_assessed."
        ),
    ),
    SelectorKey(
        name="exposure",
        type="string",
        values=AXIS_VALUES,
        reads="the finding's exposure axis",
        match=SelectorMatch(kind="equals", path=_axis_path("exposure"), default="not_assessed"),
        surfaces=("gate", "query", "mcp"),
        description=(
            "Matches findings by the exposure axis, the axis value itself: proven or "
            "likely means untrusted input reaches the code, not_assessed means the axis "
            "was not assessed, and a finding without the axis matches not_assessed."
        ),
    ),
    SelectorKey(
        name="producer",
        type="array",
        item_type="string",
        list_separator="|",
        values=(DEP_SCAN_PRODUCER, *(spec.name for spec in _SHIPPED_SPECS)),
        reads="the finding's producer name",
        match=SelectorMatch(kind="one-of", path=("producer", "name")),
        surfaces=("gate", "query", "mcp"),
        description=(
            "Matches findings whose producer block names one of these producers: dep-scan "
            "for the vulnerability, malware and license findings dep-scan builds from its "
            "own matching, otherwise the tool that reported the finding, for example blint, "
            "cdx-audit, or atom for the C and C++ memory-safety findings."
        ),
    ),
    SelectorKey(
        name="cwe",
        type="array",
        item_type="integer",
        list_separator="|",
        minimum=1,
        reads="the finding's cwes",
        match=SelectorMatch(kind="intersects", path=("cwes",)),
        surfaces=("gate", "query", "mcp"),
        description="Matches findings whose CWE numbers include one of these, for example 77 for command injection.",
    ),
    SelectorKey(
        name="malware",
        type="boolean",
        reads="whether the finding's category is malware",
        match=SelectorMatch(kind="is", path=("category",), constant="malware"),
        description="true matches findings of the malware category.",
    ),
    SelectorKey(
        name="known_exploits",
        type="boolean",
        reads="the finding's exploit intelligence",
        match=SelectorMatch(kind="fact", fact="known_exploits"),
        description="true matches findings with known-exploit intelligence (known exploits or CISA KEV).",
    ),
    SelectorKey(
        name="poc",
        type="boolean",
        reads="the finding's advisory links",
        match=SelectorMatch(kind="fact", fact="poc"),
        description="true matches findings with a published proof of concept or bug-bounty advisory link.",
    ),
    SelectorKey(
        name="endpoint_reached",
        type="boolean",
        reads="the Endpoint-Reachable insight of the finding's component",
        match=SelectorMatch(kind="fact", fact="measured"),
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
        reads="the direct-use fact of the finding's component",
        match=SelectorMatch(kind="fact", fact="measured"),
        description=(
            "Matches by whether the project's own code uses the finding's component. A "
            "finding whose scan collected no usage data, or could not assess the component, "
            "has no answer and matches neither true nor false; the query and the gate "
            "report it as not assessed."
        ),
    ),
    SelectorKey(
        name="deployed",
        type="boolean",
        reads="the post-build BOM's deployment fact of the finding's component",
        match=SelectorMatch(kind="fact", fact="measured"),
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
        match=SelectorMatch(kind="fact", fact="usage_data"),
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
        match=SelectorMatch(kind="fact", fact="audit_mode"),
        description=(
            "Matches supply-chain findings by the cdx-audit mode that produced them: "
            "direct for findings about the scanned project itself, predictive for findings "
            "about a dependency's own upstream repository. Findings of other producers "
            "never match."
        ),
    ),
    SelectorKey(
        name="crypto_kind",
        type="string",
        values=("misuse", "migration"),
        reads="the crypto.kind property of the finding",
        match=SelectorMatch(kind="fact", fact="crypto_kind"),
        description=(
            "Matches crypto findings by kind: misuse for a weakness exploitable today, "
            "migration for an algorithm that is correct today but must move for the "
            "post-quantum transition. Findings of other categories never match."
        ),
    ),
    SelectorKey(
        name="crypto_function",
        type="string",
        min_length=1,
        reads="the crypto:primitive property of the finding",
        match=SelectorMatch(kind="fact", fact="crypto_function"),
        description=(
            "Matches crypto findings by the primitive of the algorithm in the use the "
            "finding is about, as the producer states it (key-agree, kem, signature, "
            "block-cipher, ae, hash, mac, kdf, drbg, and the rest of CycloneDX's "
            "primitive list). It never matches the name of the code function the use "
            "sits in. A finding whose producer stated no primitive matches nothing here."
        ),
    ),
    SelectorKey(
        name="crypto_class",
        type="string",
        min_length=1,
        reads="the crypto:pqc-class property of the finding",
        match=SelectorMatch(kind="fact", fact="crypto_class"),
        description=(
            "Matches crypto findings by the NIST IR 8547 class cdxgen assigns the "
            "algorithm, for example quantum-vulnerable-key-establishment, "
            "quantum-vulnerable-signature or hash-sha1. The class is policy stated by "
            "cdxgen; a finding about an asset cdxgen did not classify matches nothing."
        ),
    ),
    SelectorKey(
        name="cnsa_status",
        type="string",
        min_length=1,
        reads="the crypto:cnsa-status property of the finding",
        match=SelectorMatch(kind="fact", fact="cnsa_status"),
        description=(
            "Matches crypto findings by the CNSA status cdxgen assigns the algorithm: "
            "cnsa-2.0, cnsa-1.0 or outside-cnsa. An asset with no CNSA row matches "
            "nothing, whatever its IR 8547 class."
        ),
    ),
    SelectorKey(
        name="pqc_action",
        type="string",
        values=("inventory", "tls", "ca", "resign", "update", "triage", "unassessed"),
        reads="the crypto:pqc-action property of the finding",
        match=SelectorMatch(kind="fact", fact="pqc_action"),
        description=(
            "Matches migration findings by the post-quantum migration action they sit "
            "under, the ids of the advisory's actions in cdxgen's migration view: "
            "a TLS finding under tls, a classical CA under ca, a long-lived signing key "
            "under resign, a library below its first post-quantum version under update, "
            "what cannot be upgraded under triage, and a certificate whose signature "
            "no algorithm table classifies under unassessed. The action is the one the asset "
            "sits under by cdxgen's placement rules, the same the crypto view shows "
            "before it adds the project's non_upgradable entries; a finding about an "
            "asset the rules place nowhere carries its rule's action. Misuse findings "
            "carry no action and never match."
        ),
    ),
    SelectorKey(
        name="pq_ready_from",
        type="string",
        pattern=r"^[0-9][0-9A-Za-z.+~_:-]*$",
        reads="the crypto:pq-ready-from property of the finding",
        match=SelectorMatch(kind="fact", fact="pq_ready_from"),
        description=(
            "Matches findings whose providing library first offers a post-quantum API "
            "at the named version, as cdxgen states it (for example 1.79 for Bouncy "
            "Castle, 1.24 for Go). The versions are compared with the rules of the "
            "library's ecosystem, so 1.79 matches 1.79.0. The value is a version "
            "number; anything else is refused. A finding whose scan recorded no "
            "library readiness matches nothing."
        ),
    ),
    SelectorKey(
        name="effective_kex",
        type="string",
        values=("classical", "hybrid-pq", "pre-standard-hybrid"),
        reads="the crypto:effective-kex property of the finding",
        match=SelectorMatch(kind="fact", fact="effective_kex"),
        description=(
            "Matches findings by the class of the effective key exchange cdxgen "
            "resolved for the asset, observed over configured over default: classical, "
            "hybrid-pq or pre-standard-hybrid, for TLS and for SSH alike. A finding "
            "about an asset with no resolved key exchange matches nothing."
        ),
    ),
    SelectorKey(
        name="overdue",
        type="boolean",
        reads="the due date of the finding's triage decision",
        match=SelectorMatch(kind="fact", fact="overdue"),
        description=(
            "Matches findings whose live triage decision carries a due date that has already passed: the decision stays in force (it does not suppress the finding) but the work it promised is late. true selects findings with an overdue decision, false the findings without one. A finding with no decision, or a decision with no due date, is never overdue."
        ),
    ),
    SelectorKey(
        name="fixable",
        type="boolean",
        reads="the finding's fix block",
        match=SelectorMatch(kind="fact", fact="fixable"),
        description="Matches by whether the finding records at least one fixed version, or a checked version of the new name its package continues under.",
    ),
    SelectorKey(
        name="rule",
        type="array",
        item_type="string",
        list_separator="|",
        min_length=1,
        reads="the finding's rule id and its advisory aliases",
        match=SelectorMatch(kind="fact", fact="rule"),
        description="Matches findings whose rule id, advisory id or an advisory alias is named here.",
    ),
    SelectorKey(
        name="purl",
        type="string",
        pattern="^pkg:",
        reads="the finding's components, compared as package URLs",
        match=SelectorMatch(kind="fact", fact="purl"),
        description=(
            "Matches findings whose affected component is this package, compared with "
            "comparable_purl. A version in the purl pins the component version."
        ),
    ),
    SelectorKey(
        name="version_range",
        type="string",
        min_length=1,
        reads="the finding's component versions, against a vers range",
        match=SelectorMatch(kind="narrows", path=("purl",)),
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
        match=SelectorMatch(kind="item", path=("assets",), fields=("type",)),
        surfaces=("gate", "query", "mcp"),
        description=(
            "Matches findings that name an asset of this type, the finding schema's asset "
            "type definition. A finding about packages only never matches."
        ),
    ),
    SelectorKey(
        name="asset",
        type="string",
        min_length=1,
        reads="the refs and identities of the assets the finding is about",
        match=SelectorMatch(kind="asset", path=("assets",)),
        surfaces=("gate", "query", "mcp"),
        description=(
            "Matches findings that name this asset, by its type/identity handle, its ref "
            "or its canonical identity, exactly as a finding or a depscan why answer "
            "spells it. A bare identity matches every asset type that spells it."
        ),
    ),
    SelectorKey(
        name="boundary",
        type="string",
        ref="depscan-finding.schema.json#/$defs/isolation/properties/boundary",
        reads="the isolation boundary of the finding",
        match=SelectorMatch(kind="equals", path=("isolation", "boundary")),
        surfaces=("gate", "query", "mcp"),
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
        match=SelectorMatch(kind="floor", path=("confidence",)),
        description="A floor on the producer confidence. A finding without confidence matches no floor.",
    ),
    SelectorKey(
        name="unit",
        type="string",
        min_length=1,
        reads="the workspace unit the finding lives in",
        match=SelectorMatch(kind="fact", fact="placement"),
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
        min_length=1,
        reads="the workspace project the finding lives in",
        match=SelectorMatch(kind="fact", fact="placement"),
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
        match=SelectorMatch(kind="fact", fact="new"),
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
        match=SelectorMatch(kind="query"),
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
        match=SelectorMatch(kind="query"),
        description="Triage states; none selects findings no decision selects.",
    ),
    SelectorKey(
        name="component",
        type="string",
        pattern="^cmp-[0-9a-f]{12,64}$",
        surfaces=("query",),
        reads="the finding's components, by handle",
        match=SelectorMatch(kind="query"),
        description="A component handle (cmp-) the finding names.",
    ),
    SelectorKey(
        name="scan",
        type="string",
        pattern="^sc-[0-9a-f]{12,64}$",
        surfaces=("query",),
        reads="the scan the finding belongs to, by handle",
        match=SelectorMatch(kind="query"),
        description="A scan handle (sc-) the finding belongs to.",
    ),
    SelectorKey(
        name="focus",
        type="string",
        values=("in", "candidate", "excluded"),
        surfaces=("query",),
        reads="the finding's focus-set membership",
        match=SelectorMatch(kind="query"),
        description="Focus set membership (query-only; not valid in a gate).",
    ),
)


#: The shipped registry.
REGISTRY = Registry(_SHIPPED_SPECS)


def gate_selector_keys() -> Tuple[str, ...]:
    """The selector keys a gate reads, in publication order: the grammar of
    an ``[[expect]]`` entry, a focus rule and ``--fail-on``. Read from
    :data:`SELECTOR_KEYS` on every call, so a table a caller extends is the
    table every reader sees."""
    return tuple(key.name for key in SELECTOR_KEYS if "gate" in key.surfaces)


def query_selector_keys() -> Tuple[str, ...]:
    """The selector keys the query document's selectors block may carry, in
    publication order, read from :data:`SELECTOR_KEYS` on every call."""
    return tuple(key.name for key in SELECTOR_KEYS if "query" in key.surfaces)


def mcp_selector_keys() -> Tuple[str, ...]:
    """The selector keys the MCP ``list_findings`` tool takes as arguments,
    in publication order, read from :data:`SELECTOR_KEYS` on every call."""
    return tuple(key.name for key in SELECTOR_KEYS if "mcp" in key.surfaces)


def __getattr__(name: str) -> Any:
    """``GATE_SELECTOR_KEYS`` and ``QUERY_SELECTOR_KEYS``, derived from the
    table when they are read rather than captured when this module loads."""
    if name == "GATE_SELECTOR_KEYS":
        return gate_selector_keys()
    if name == "QUERY_SELECTOR_KEYS":
        return query_selector_keys()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def selector_key(name: str) -> Optional[SelectorKey]:
    """The declaration of ``name``, or None."""
    for key in SELECTOR_KEYS:
        if key.name == name:
            return key
    return None


def _json_string(text: str) -> str:
    """One JSON string literal, escaped the way ``json.dumps`` escapes it."""
    return json.dumps(text, ensure_ascii=False)


def _constraints(key: SelectorKey) -> List[str]:
    """The JSON text of the constraints one value (or one item of an array
    key) carries: its enum, pattern, minimum length and minimum."""
    parts = []
    if key.values:
        parts.append(f'"enum": [{", ".join(_json_string(v) for v in key.values)}]')
    if key.pattern:
        parts.append(f'"pattern": {_json_string(key.pattern)}')
    if key.min_length:
        parts.append(f'"minLength": {key.min_length}')
    if key.minimum is not None:
        parts.append(f'"minimum": {key.minimum}')
    return parts


def _property_fragment(key: SelectorKey, style: str, indent: str) -> str:
    """The JSON text of one selector key's property definition.

    ``style`` is ``full`` (the decisions schema's entries and the query
    document's, with their type, constraints and description) or ``ref`` (a
    reference to the decisions schema's definition, which is how the focus
    rules' ``match`` reuses the grammar). A key with a ``ref`` points at the
    finding schema's definition and keeps its own description beside it.
    """
    if style == "ref":
        body = f'"$ref": "depscan-decisions.schema.json#/properties/expect/items/properties/{key.name}"'
        return f"{{\n{indent}{body}\n{indent[:-2]}}}"
    lines = []
    if key.ref:
        lines.append(f'"$ref": {json.dumps(key.ref, ensure_ascii=False)}')
    elif key.type == "array":
        item = ", ".join([f'"type": "{key.item_type}"', *_constraints(key)])
        lines.append('"type": "array"')
        lines.append(f'"items": {{{item}}}')
        lines.append('"minItems": 1')
    else:
        lines.append(f'"type": "{key.type}"')
        lines.extend(_constraints(key))
    if key.description:
        lines.append(f'"description": {_json_string(key.description)}')
    body = (f",\n{indent}").join(lines)
    return f"{{\n{indent}{body}\n{indent[:-2]}}}"


#: The three entry fields of an ``[[expect]]`` entry that are not selector
#: keys: the decisions-expect region generates them ahead of the selector
#: keys, in the text below, so the whole properties object is generated.
_EXPECT_ENTRY_FIELDS = """          "id": {
            "type": "string",
            "pattern": "^[A-Za-z0-9][A-Za-z0-9_.-]*$",
            "description": "The expectation's id, named by the gate result: letters, digits, dot, underscore and hyphen. Ids are unique across the expect and require entries; --fail-on entries take ids of the form fail-on:<n>, and a profile's default gate default-gate:<n>, which this pattern cannot produce."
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
        entries.append(f"{inner}{_json_string(key.name)}: {fragment}")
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
    but the ones that narrow another (``version_range`` narrows ``purl``)."""
    return tuple(key for key in keys if key.match.kind != "narrows")


def _mcp_list_findings_text(schema_text: str) -> str:
    """The MCP ``list_findings`` input schema with the selector keys whose
    surfaces name ``mcp`` generated after ``scan_dir``. The tool's own
    arguments (the page controls and the filters whose MCP meaning differs
    from the gate's, such as an exact severity or a set of grades) stay as
    the file has them, after the generated keys."""
    document = json.loads(schema_text)
    properties = document["properties"]
    generated = {
        key.name: json.loads(_property_fragment(key, "full", "  "))
        for key in SELECTOR_KEYS
        if "mcp" in key.surfaces
    }
    rebuilt: Dict[str, Any] = {}
    if "scan_dir" in properties:
        rebuilt["scan_dir"] = properties["scan_dir"]
    rebuilt.update(generated)
    for name, value in properties.items():
        if name not in rebuilt:
            rebuilt[name] = value
    document["properties"] = rebuilt
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def selectors_schema_text(schema_text: str, region: str) -> str:
    """The schema text with the selector grammar of ``region`` generated
    from :data:`SELECTOR_KEYS`.

    ``region`` is one of ``decisions-expect`` (the decisions file's
    ``[[expect]]`` selector properties and their ``anyOf`` required list),
    ``focus-rules-match`` (the focus rules' ``match``, which reuses the
    decisions grammar by reference), ``query-selectors`` (the query
    document's selectors block, gate keys plus the query-only ones) or
    ``mcp-list-findings`` (the MCP ``list_findings`` arguments). The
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
        return _replace_block(
            text, "expect", "anyOf", _any_of_block(_standalone(gate), "        ")
        )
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
    if region == "mcp-list-findings":
        return _mcp_list_findings_text(schema_text)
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
    "findings_from_crypto_records": "analysis_lib.findings.crypto_convert",
    "findings_from_service_records": "analysis_lib.findings.service_ai_convert",
    "findings_from_ai_records": "analysis_lib.findings.service_ai_convert",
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
