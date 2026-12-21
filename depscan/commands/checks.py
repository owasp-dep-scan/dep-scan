"""The check and profile tables behind ``--checks`` and ``--profile``.

:func:`check_table` maps every check name to the doctor capability it
consults and the internal options it sets; :func:`profiles` maps every
profile name to its checks and its other analyzer settings. Both derive
from the analyzer registry (:mod:`analysis_lib.analyzers`): every check is
the check an analyzer serves, its capability and its run behaviors are the
analyzer's, and a profile's analyzer settings are the analyzer's own
per-profile configuration. Each function reads the registry it is given, or
the one :func:`analysis_lib.analyzers.default` returns when the call runs;
:data:`CHECKS`, :data:`CHECK_NAMES` and :data:`PROFILES` are the same
tables for the shipped registry, kept for callers that read them.
:func:`resolve` turns a parsed scan command line into a :class:`Resolution`:
the enabled checks, the internal options they and the profile set, the
project types and techniques they append, and the not-assessed entries of
the checks ``all`` had to leave off.

The resolution rules, weakest setting first: a profile sets its checks and
its analyzer settings; an explicit ``--checks`` list defines the whole
optional set, so checks not named are off (reachability off is
``reachability_analyzer="off"``); an explicitly passed option always wins
over both, which is why the scan verb applies the explicit options after the
resolution.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from analysis_lib import analyzers as analyzers_registry
from depscan.lib import doctor as doctor_lib

#: The pseudo check that expands to every check this machine can run.
ALL_CHECKS = "all"


@dataclass(frozen=True)
class CheckSpec:
    """One check: the capability it consults and the options it sets.

    ``capability`` is the doctor capability row the gate consults; None means
    the check has no gate (vulnerabilities always runs, whatever the machine
    holds). ``project_type`` and ``technique`` are appended to the internal
    lists when the check runs, and ``risk_audit`` turns the supply-chain
    audit (cdx-audit) on.
    """

    capability: Optional[str] = None
    project_type: Optional[str] = None
    technique: Optional[str] = None
    risk_audit: bool = False


def _check_spec(registry: analyzers_registry.Registry, check: str) -> CheckSpec:
    """The check table's row for one check, from the analyzers serving it.

    The first analyzer of the check carries its run behaviors; the gate
    consults the analyzer's capability unless the analyzer runs whatever the
    machine holds (the vulnerability matcher, whose database failure path
    the database stage owns).
    """
    spec = registry.check_specs(check)[0]
    return CheckSpec(
        capability=None if spec.run.always_on else spec.capability,
        project_type=spec.run.project_type,
        technique=spec.run.technique,
        risk_audit=spec.run.audit,
    )


def check_table(registry: Optional[analyzers_registry.Registry] = None) -> Dict[str, CheckSpec]:
    """The check table for ``registry``: one row per check, in the order the
    registry registers the analyzers that serve them. Without a registry it
    reads the one :func:`analysis_lib.analyzers.default` returns now."""
    registry = registry if registry is not None else analyzers_registry.default()
    return {check: _check_spec(registry, check) for check in registry.checks()}


def check_names(registry: Optional[analyzers_registry.Registry] = None) -> Tuple[str, ...]:
    """The check names as the usage error and the help text list them:
    ``all``, then every check of ``registry`` in table order."""
    return (ALL_CHECKS, *check_table(registry))


#: Every check of the shipped registry, in the order it registers the
#: analyzers that serve them.
CHECKS: Dict[str, CheckSpec] = check_table(analyzers_registry.REGISTRY)

#: The shipped registry's check names as :func:`check_names` lists them.
CHECK_NAMES: Tuple[str, ...] = check_names(analyzers_registry.REGISTRY)


@dataclass(frozen=True)
class ProfileSpec:
    """One profile: the checks it runs and the internal options it sets.

    ``fail_on`` is the gate the profile runs by default, as ``--fail-on``
    expressions. It applies when the invocation names no ``--fail-on`` and
    no decisions file, so an explicit policy always wins over the profile's.
    """

    checks: Tuple[str, ...]
    options: Tuple[Tuple[str, Any], ...] = ()
    fail_on: Tuple[str, ...] = ()


def _reachability_analyzer(
    registry: analyzers_registry.Registry, profile: str
) -> Tuple[Tuple[str, Any], ...]:
    """The ``reachability_analyzer`` option ``profile`` sets: the engine the
    first reachability analyzer configures for the profile, or no option
    when none does."""
    for spec in registry.reachability_analyzers():
        config = spec.profiles.get(profile)
        if config is not None and config.analyzer:
            return (("reachability_analyzer", config.analyzer),)
    return ()


def profiles(registry: Optional[analyzers_registry.Registry] = None) -> Dict[str, ProfileSpec]:
    """Every profile, with the analyzer options ``registry`` configures (the
    one :func:`analysis_lib.analyzers.default` returns now when None). The
    plumbing options that name no analyzer stay literal beside the profiles
    that use them. The options land on the internal namespace only when the
    user passed no explicit option for the same dest."""
    registry = registry if registry is not None else analyzers_registry.default()
    return {
        # Vulnerabilities only; the checks set alone turns reachability off.
        "quick": ProfileSpec(checks=("vulnerabilities",)),
        # Framework reachability (the default analyzer) and no explanations, so
        # no LLM prompt file is ever written. The job-shaped scan carries the
        # one gate every CI run wants: a malware advisory stops the build,
        # whatever else the run's own policy selects. An explicit --fail-on
        # or a decisions file that holds a gate replaces it.
        "ci": ProfileSpec(
            checks=("vulnerabilities", "reachability"),
            options=(("explain", False),),
            fail_on=("category=malware",),
        ),
        # Semantic reachability and license with cdxgen's research BOM profile,
        # and the crypto check: the inventory and findings the CBOM producers
        # report. The services and ai checks ride along: the research profile
        # already produces the evidence their rules read. The supply-chain
        # check rides along too: a scan this deep is the one that can afford
        # its audit, and its predictive mode is bounded by a target cap and a
        # time budget. Name no supply-chain check explicitly to drop it, with
        # an explicit --checks that leaves it out.
        "research": ProfileSpec(
            checks=(
                "vulnerabilities",
                "reachability",
                "license",
                "crypto",
                "services",
                "ai",
                "supply-chain",
            ),
            options=(*_reachability_analyzer(registry, "research"), ("profile", "research")),
        ),
        # No database download, no remote cdxgen, no image pulls.
        "offline": ProfileSpec(
            checks=("vulnerabilities", "reachability"),
            options=(
                ("vdb_offline", True),
                ("risk_audit", False),
                ("cdxgen_server", None),
                ("bom_engine", "CdxgenGenerator"),
                ("go_analyzer_network", "offline"),
            ),
        ),
    }


#: Every profile of the shipped registry, as :func:`profiles` builds them.
PROFILES: Dict[str, ProfileSpec] = profiles(analyzers_registry.REGISTRY)

#: The profile names, in the order the help text lists them.
PROFILE_NAMES: Tuple[str, ...] = tuple(PROFILES)


@dataclass
class Resolution:
    """What ``--checks`` and ``--profile`` mean for one scan invocation.

    ``checks`` lists the enabled checks in table order (``vulnerabilities``
    is always among them). ``options`` holds the internal option settings of
    the profile and of the check set, including ``reachability_analyzer=off``
    for an explicit set that leaves reachability out. ``append_project_types``
    and ``append_techniques`` are applied onto the internal lists after the
    explicit options, so a user-passed ``-t`` keeps them. ``not_assessed``
    carries the checks ``all`` could not enable, as ``{"name", "reason"}``
    entries for ``api.scan``.
    """

    checks: Tuple[str, ...]
    options: Dict[str, Any] = field(default_factory=dict)
    append_project_types: Tuple[str, ...] = ()
    append_techniques: Tuple[str, ...] = ()
    not_assessed: List[Dict[str, str]] = field(default_factory=list)
    checks_defined: bool = False
    #: The gate expressions the profile runs when the invocation names none
    #: of its own; empty for every profile that carries no default gate.
    fail_on: Tuple[str, ...] = ()


def parse_checks(value) -> List[str]:
    """Split a raw ``--checks`` value into names; empty when none were given."""
    if not value:
        return []
    if isinstance(value, str):
        value = [value]
    return [name.strip() for item in value for name in str(item).split(",") if name.strip()]


def unknown_checks(
    names: List[str], registry: Optional[analyzers_registry.Registry] = None
) -> List[str]:
    """The names that are neither a check of ``registry`` nor the ``all``
    expansion word."""
    table = check_table(registry)
    return [name for name in names if name != ALL_CHECKS and name not in table]


def resolve(
    args,
    doctor_report=None,
    skip_requirements: Tuple[str, ...] = (),
    expand: bool = True,
    registry: Optional[analyzers_registry.Registry] = None,
) -> Resolution:
    """Resolve the checks and profile of a parsed scan command line.

    ``doctor_report`` is a report the caller already collected for the ``all``
    expansion; without one the expansion collects its own.
    ``skip_requirements`` is passed to the expansion, so it agrees with the
    capability gate on what the scan's targets cannot fail on. A caller that
    reads only the resolved options passes ``expand=False``, which leaves the
    ``all`` expansion out and so never probes the tools. Validation of the
    names is the caller's job (the usage error needs the verb's context).
    ``registry`` is the analyzer registry the check and profile tables come
    from, the one :func:`analysis_lib.analyzers.default` returns when None.
    """
    registry = registry if registry is not None else analyzers_registry.default()
    table = check_table(registry)
    names = parse_checks(getattr(args, "checks", None))
    profile_name = getattr(args, "profile", None)
    checks_defined = bool(names) or profile_name is not None
    not_assessed: List[Dict[str, str]] = []
    options: Dict[str, Any] = {}
    fail_on: Tuple[str, ...] = ()
    if ALL_CHECKS in names and expand:
        report = doctor_report if doctor_report is not None else doctor_lib.doctor()
        expanded, not_assessed = expand_all(report, skip_requirements, registry)
        named = [name for name in names if name != ALL_CHECKS]
        names = list(dict.fromkeys([*expanded, *named]))
    if profile_name is not None:
        profile = profiles(registry)[profile_name]
        options.update(dict(profile.options))
        fail_on = tuple(profile.fail_on)
        if not names:
            names = list(profile.checks)
        # The profile's name rides with its options: the scan profile and
        # the cdxgen BOM profile are different dests on the internal
        # namespace, and a stage that behaves per profile (the supply-chain
        # audit's predictive mode) reads this key.
        options["scan_profile"] = profile_name
    if not checks_defined:
        # Neither --checks nor --profile: the v6 default set, never gated.
        names = ["vulnerabilities", "reachability"]
    else:
        # A scan that named its checks or a profile runs exactly those; the
        # purl search's automatic supply-chain audit is for a bare scan.
        options["checks_requested"] = True
    enabled = set(names) | {"vulnerabilities"}
    if checks_defined and "reachability" not in enabled:
        options["reachability_analyzer"] = "off"
    if "supply-chain" in enabled:
        options["risk_audit"] = True
        # The audit's workflow rules read the run steps of a workflow (an
        # untrusted expression in a run: block, an outbound command that
        # sends a secret), which cdxgen records in the BOM's formulation
        # section only when it is asked for one.
        options["include_formulation"] = True
    if "memory-safety" in enabled:
        options["memory_safety"] = True
    if "crypto" in enabled:
        # cdxgen is asked for crypto assets, which also runs its crypto
        # evidence pass over the language producers, and the audit runs with
        # the cbom-security pack so source scans see the misuse findings.
        options["include_crypto"] = True
    if "services" in enabled:
        options["services"] = True
    if "ai" in enabled:
        # The ai check turns on the AI inventory pass (which runs when the
        # tree carries AI markers, see the pipeline), the AI findings
        # converters and the AI audit packs. A scan that does not select
        # the check never runs the pass, whatever the tree holds.
        options["ai"] = True
    append_project_types: List[str] = []
    append_techniques: List[str] = []
    for name, spec in table.items():
        if name not in enabled:
            continue
        if spec.project_type:
            append_project_types.append(spec.project_type)
        if spec.technique:
            append_techniques.append(spec.technique)
    return Resolution(
        checks=tuple(name for name in table if name in enabled),
        options=options,
        append_project_types=tuple(append_project_types),
        append_techniques=tuple(append_techniques),
        not_assessed=not_assessed,
        checks_defined=checks_defined,
        fail_on=fail_on,
    )


def expand_all(
    report,
    skip_requirements: Tuple[str, ...] = (),
    registry: Optional[analyzers_registry.Registry] = None,
) -> Tuple[List[str], List[Dict[str, str]]]:
    """Split the checks into the enabled and the not-assessed for one report.

    Every check whose doctor capability is available is enabled; each
    not-implemented or unavailable capability yields a not-assessed entry
    carrying the doctor's reason, and its check stays off.
    ``skip_requirements`` are requirements the scan's targets cannot fail on
    (see :func:`doctor_lib.capability_unavailable_reason`). ``registry``
    is the analyzer registry the checks and capabilities come from.
    """
    registry = registry if registry is not None else analyzers_registry.default()
    tools = report.tools_by_name()
    enabled: List[str] = []
    not_assessed: List[Dict[str, str]] = []
    for name, spec in check_table(registry).items():
        if spec.capability is None:
            enabled.append(name)
            continue
        reason = doctor_lib.capability_unavailable_reason(
            spec.capability, tools, report.data, skip_requirements, registry
        )
        if reason is None:
            enabled.append(name)
        else:
            not_assessed.append({"name": name, "reason": reason})
    return enabled, not_assessed
