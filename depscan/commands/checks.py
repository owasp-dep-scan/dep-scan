"""The check and profile tables behind ``--checks`` and ``--profile``.

:data:`CHECKS` maps every check name to the doctor capability it consults and
the internal options it sets; :data:`PROFILES` maps every profile name to its
checks and its other analyzer settings. Both derive from the analyzer
registry (:mod:`analysis_lib.analyzers`): every check is the check an
analyzer serves, its capability and its run behaviors are the analyzer's,
and a profile's analyzer settings are the analyzer's own per-profile
configuration. :func:`resolve` turns a parsed scan command line into a
:class:`Resolution`: the enabled checks, the internal options they and the
profile set, the project types and techniques they append, and the
not-assessed entries of the checks ``all`` had to leave off.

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


def build_checks(registry: Optional[analyzers_registry.Registry] = None) -> Dict[str, CheckSpec]:
    """The check table for ``registry``: one row per check, in the order the
    registry registers the analyzers that serve them."""
    registry = registry if registry is not None else analyzers_registry.default()
    return {check: _check_spec(registry, check) for check in registry.checks()}


#: Every check, in the order the registry registers the analyzers that
#: serve them; ``--checks`` help and the ``all`` expansion list this order.
CHECKS: Dict[str, CheckSpec] = build_checks()

#: The check names as the usage error and the help text list them.
CHECK_NAMES: Tuple[str, ...] = (ALL_CHECKS, *CHECKS)


@dataclass(frozen=True)
class ProfileSpec:
    """One profile: the checks it runs and the internal options it sets."""

    checks: Tuple[str, ...]
    options: Tuple[Tuple[str, Any], ...] = ()


def _profile_options() -> Dict[str, Tuple[Tuple[str, Any], ...]]:
    """The analyzer options of each profile, from the registry.

    The reachability analyzer a profile selects is the atom spec's own
    per-profile configuration; the plumbing options that name no analyzer
    stay literal beside the profiles that use them.
    """
    atom = analyzers_registry.default().by_name("atom")
    research = atom.profiles.get("research") if atom else None
    research_analyzer = (research.analyzer if research else None) or "SemanticReachability"
    return {
        "research": (("reachability_analyzer", research_analyzer), ("profile", "research")),
    }


_PROFILE_ANALYZER_OPTIONS = _profile_options()


#: Every profile. The options land on the internal namespace only when the
#: user passed no explicit option for the same dest.
PROFILES: Dict[str, ProfileSpec] = {
    # Vulnerabilities only; the checks set alone turns reachability off.
    "quick": ProfileSpec(checks=("vulnerabilities",)),
    # Framework reachability (the default analyzer) and no explanations, so
    # no LLM prompt file is ever written.
    "ci": ProfileSpec(
        checks=("vulnerabilities", "reachability"),
        options=(("explain", False),),
    ),
    # Semantic reachability and license with cdxgen's research BOM profile.
    # The supply-chain check is left out: its predictive audit can take up
    # to half an hour per type and is not needed for reachability work.
    # Name it in --checks to add it, with the predictive audit.
    "research": ProfileSpec(
        checks=("vulnerabilities", "reachability", "license"),
        options=_PROFILE_ANALYZER_OPTIONS["research"],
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


def parse_checks(value) -> List[str]:
    """Split a raw ``--checks`` value into names; empty when none were given."""
    if not value:
        return []
    if isinstance(value, str):
        value = [value]
    return [name.strip() for item in value for name in str(item).split(",") if name.strip()]


def unknown_checks(names: List[str]) -> List[str]:
    """The names that are neither a check nor the ``all`` expansion word."""
    return [name for name in names if name != ALL_CHECKS and name not in CHECKS]


def resolve(
    args, doctor_report=None, skip_requirements: Tuple[str, ...] = (), expand: bool = True
) -> Resolution:
    """Resolve the checks and profile of a parsed scan command line.

    ``doctor_report`` is a report the caller already collected for the ``all``
    expansion; without one the expansion collects its own.
    ``skip_requirements`` is passed to the expansion, so it agrees with the
    capability gate on what the scan's targets cannot fail on. A caller that
    reads only the resolved options passes ``expand=False``, which leaves the
    ``all`` expansion out and so never probes the tools. Validation of the
    names is the caller's job (the usage error needs the verb's context).
    """
    names = parse_checks(getattr(args, "checks", None))
    profile_name = getattr(args, "profile", None)
    checks_defined = bool(names) or profile_name is not None
    not_assessed: List[Dict[str, str]] = []
    options: Dict[str, Any] = {}
    if ALL_CHECKS in names and expand:
        report = doctor_report if doctor_report is not None else doctor_lib.doctor()
        expanded, not_assessed = expand_all(report, skip_requirements)
        named = [name for name in names if name != ALL_CHECKS]
        names = list(dict.fromkeys([*expanded, *named]))
    if profile_name is not None:
        profile = PROFILES[profile_name]
        options.update(dict(profile.options))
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
    append_project_types: List[str] = []
    append_techniques: List[str] = []
    for name in CHECKS:
        if name not in enabled:
            continue
        spec = CHECKS[name]
        if spec.project_type:
            append_project_types.append(spec.project_type)
        if spec.technique:
            append_techniques.append(spec.technique)
    return Resolution(
        checks=tuple(name for name in CHECKS if name in enabled),
        options=options,
        append_project_types=tuple(append_project_types),
        append_techniques=tuple(append_techniques),
        not_assessed=not_assessed,
        checks_defined=checks_defined,
    )


def expand_all(
    report, skip_requirements: Tuple[str, ...] = ()
) -> Tuple[List[str], List[Dict[str, str]]]:
    """Split the checks into the enabled and the not-assessed for one report.

    Every check whose doctor capability is available is enabled; each
    not-implemented or unavailable capability yields a not-assessed entry
    carrying the doctor's reason, and its check stays off.
    ``skip_requirements`` are requirements the scan's targets cannot fail on
    (see :func:`doctor_lib.capability_unavailable_reason`).
    """
    tools = report.tools_by_name()
    enabled: List[str] = []
    not_assessed: List[Dict[str, str]] = []
    for name, spec in CHECKS.items():
        if spec.capability is None:
            enabled.append(name)
            continue
        reason = doctor_lib.capability_unavailable_reason(
            spec.capability, tools, report.data, skip_requirements
        )
        if reason is None:
            enabled.append(name)
        else:
            not_assessed.append({"name": name, "reason": reason})
    return enabled, not_assessed
