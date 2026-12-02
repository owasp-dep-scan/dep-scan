"""Focus rule table loading, validation and finding partitioning.

The focus rule table chooses which findings enter the capped focus set and
records why every other finding was left out. Like the exploitability rule
table, it is YAML data validated against a published schema
(``depscan-focus-rules``) and replaceable via ``--focus-rules`` or the
``depscan.toml`` key ``focus_rules``.

Three fixed exclusion rules apply outside every table and their ids cannot
be reused by a user table:

- ``triaged``: the finding carries a suppressing triage state
  (``not_affected``, ``false_positive``, ``resolved``).
- ``not-assessed``: the finding's ``coverage.state`` is ``not_assessed``.
- ``below-cap``: the finding matched an ``include`` row (it is a candidate),
  but ranked after the focus cap.

Every finding in a scan ends up in exactly one place: in the focus set with
the id of the row that included it, or excluded with one reason and one rule
id. External intelligence (known exploits, KEV, EPSS, PoC) may include a
finding or move it up the order, without ever changing its exploitability
axes or grade.
"""

import hashlib
from dataclasses import dataclass, field
from importlib import resources
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from analysis_lib.findings.decisions import (
    GRADE_ORDER,
    SEVERITY_ORDER,
    SUPPRESSING_STATES,
    finding_epss,
    finding_has_kev,
    finding_has_known_exploits,
    finding_has_poc,
    finding_matches_selectors,
    scan_has_usage_data,
)
from analysis_lib.findings.placement import Placement
from analysis_lib.findings.schemas import validate
from analysis_lib.findings.vdr_convert import comparable_purl, finding_from_vdr

#: Published schema name for the focus rule table.
FOCUS_RULES_SCHEMA = "depscan-focus-rules"

#: Bundled rule table shipped as package data.
_BUNDLED_RULES = ("analysis_lib.data", "focus_rules.yaml")
BUNDLED_FOCUS_RULES_LOCATION = "analysis_lib/data/focus_rules.yaml"

#: Focus set cap bounds and default.
MIN_FOCUS_LIMIT = 5
MAX_FOCUS_LIMIT = 12
DEFAULT_FOCUS_LIMIT = 10

#: Reserved ids for the fixed exclusion rules that run outside every table.
TRIAGED_RULE = "triaged"
NOT_ASSESSED_RULE = "not-assessed"
BELOW_CAP_RULE = "below-cap"
NO_MATCHING_FOCUS_RULE = "no-matching-rule"
FIXED_FOCUS_RULE_IDS = (TRIAGED_RULE, NOT_ASSESSED_RULE, BELOW_CAP_RULE)

#: Every exclusion reason a focus evaluation can emit.
EXCLUSION_REASONS = (
    "triaged",
    "not-assessed",
    "below-cap",
    "unreachable",
    "shielded",
    "informational",
    "no-matching-rule",
)

#: Selector keys that represent external intelligence signals.
INTELLIGENCE_SELECTOR_KEYS = frozenset({"known_exploits", "kev", "epss", "poc"})


def validate_focus_limit(limit: Optional[int]) -> Optional[int]:
    """Validate an explicit focus limit (between 5 and 12 inclusive)."""
    if limit is None:
        return None
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError(
            f"focus limit must be an integer between {MIN_FOCUS_LIMIT} and {MAX_FOCUS_LIMIT}; "
            f"got {limit!r}"
        )
    if not (MIN_FOCUS_LIMIT <= limit <= MAX_FOCUS_LIMIT):
        raise ValueError(
            f"focus limit must be between {MIN_FOCUS_LIMIT} and {MAX_FOCUS_LIMIT}; got {limit}"
        )
    return limit


@dataclass(frozen=True)
class FocusRuleRow:
    """One row of the focus rule table."""

    id: str
    action: str
    position: int
    match: Mapping[str, Any] = field(default_factory=dict)
    reason: Optional[str] = None
    description: Optional[str] = None

    def matches(
        self,
        finding: Dict[str, Any],
        *,
        alias_map: Optional[Dict[str, Set[str]]] = None,
        has_baseline: bool = False,
        placement: Optional[Placement] = None,
        usage_data: Optional[bool] = None,
    ) -> bool:
        if not self.match:
            return True
        return finding_matches_selectors(
            finding,
            dict(self.match),
            alias_map=alias_map,
            has_baseline=has_baseline,
            placement=placement,
            usage_data=usage_data,
        )


@dataclass(frozen=True)
class FocusRules:
    """A validated focus rule table, ordered, with its provenance."""

    rows: Tuple[FocusRuleRow, ...]
    limit: int = DEFAULT_FOCUS_LIMIT
    path: Optional[str] = None
    sha256: str = ""

    @property
    def source(self) -> str:
        return "override" if self.path else "bundled"

    @property
    def location(self) -> str:
        return str(self.path) if self.path else BUNDLED_FOCUS_RULES_LOCATION

    def first_match(
        self,
        finding: Dict[str, Any],
        *,
        alias_map: Optional[Dict[str, Set[str]]] = None,
        has_baseline: bool = False,
        placement: Optional[Placement] = None,
        usage_data: Optional[bool] = None,
    ) -> Optional[FocusRuleRow]:
        for row in self.rows:
            if row.matches(
                finding,
                alias_map=alias_map,
                has_baseline=has_baseline,
                placement=placement,
                usage_data=usage_data,
            ):
                return row
        return None


def load_focus_rules(path: Optional[str] = None) -> FocusRules:
    """Load and validate the focus rule table from ``path`` or the bundled file.

    :raises ValueError: When the file cannot be read, is not valid YAML,
        fails the ``depscan-focus-rules`` schema, reuses a reserved rule id
        or declares duplicate row ids.
    """
    import yaml

    if path:
        try:
            with open(path, "rb") as fp:
                raw = fp.read()
        except OSError as exc:
            raise ValueError(
                f"the focus rules file {path} could not be read: {exc}"
            ) from exc
    else:
        raw = (
            resources.files(_BUNDLED_RULES[0])
            .joinpath(_BUNDLED_RULES[1])
            .read_bytes()
        )
    digest = hashlib.sha256(raw).hexdigest()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"the focus rules file {path or _BUNDLED_RULES[1]} is not UTF-8 text: {exc}"
        ) from exc
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(
            f"the focus rules file {path or _BUNDLED_RULES[1]} is not valid YAML: {exc}"
        ) from exc
    validate(FOCUS_RULES_SCHEMA, document)
    limit = int(document.get("limit", DEFAULT_FOCUS_LIMIT))
    validate_focus_limit(limit)
    rows: List[FocusRuleRow] = []
    seen: Dict[str, int] = {}
    for index, row in enumerate(document["rules"]):
        row_id = str(row["id"])
        if row_id in FIXED_FOCUS_RULE_IDS:
            raise ValueError(
                f"the focus rules file uses the row id {row_id!r}, which belongs to a fixed "
                "exclusion rule; a finding excluded by the row could not be told from one "
                "excluded by the fixed rule"
            )
        if row_id in seen:
            raise ValueError(
                f"the focus rules file names the row id {row_id!r} twice "
                f"(positions {seen[row_id]} and {index})"
            )
        seen[row_id] = index
        rows.append(
            FocusRuleRow(
                id=row_id,
                action=str(row["action"]),
                position=index + 1,
                match=dict(row.get("match") or {}),
                reason=str(row["reason"]) if row.get("reason") else None,
                description=str(row["description"]) if row.get("description") else None,
            )
        )
    return FocusRules(rows=tuple(rows), limit=limit, path=path, sha256=digest)


@dataclass(frozen=True)
class FocusDecision:
    """The focus outcome of a single finding."""

    index: int
    finding: Dict[str, Any]
    status: str  # "in" | "excluded"
    candidate: bool
    rule: str
    rule_position: Optional[int] = None
    reason: Optional[str] = None
    position: Optional[int] = None
    candidate_position: Optional[int] = None
    moved_by_intelligence: Optional[str] = None


@dataclass
class FocusEvaluation:
    """The complete partition of a scan's findings under a focus rule table."""

    rules: FocusRules
    limit: int
    usage_data: bool
    focus_items: List[FocusDecision]
    candidates: List[FocusDecision]
    excluded: List[FocusDecision]
    by_index: Dict[int, FocusDecision]


def _grade_index(finding: Dict[str, Any]) -> int:
    exploitability = finding.get("exploitability")
    grade = exploitability.get("grade") if isinstance(exploitability, dict) else None
    return GRADE_ORDER.index(grade) if grade in GRADE_ORDER else len(GRADE_ORDER)


def _severity_index(finding: Dict[str, Any]) -> int:
    severity = finding.get("severity")
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)


def _first_component(finding: Dict[str, Any]) -> str:
    components = finding.get("components")
    if isinstance(components, list):
        for comp in components:
            if isinstance(comp, str) and comp:
                return comparable_purl(comp)
    return ""


def _intelligence_sort_key(finding: Dict[str, Any]) -> Tuple[int, int, float, int]:
    """External intelligence ordering tie-breaker (lower sorts earlier).

    Moves KEV, known-exploit, high-EPSS and PoC findings up within the same
    rule row without altering any exploitability axis or grade.
    """
    kev = 0 if finding_has_kev(finding) else 1
    exploits = 0 if finding_has_known_exploits(finding) else 1
    epss = finding_epss(finding)
    epss_key = -epss if epss is not None else 1.0
    poc = 0 if finding_has_poc(finding) else 1
    return (kev, exploits, epss_key, poc)


def _moved_by_intelligence(finding: Dict[str, Any], row: FocusRuleRow) -> Optional[str]:
    """Which intelligence signal included or elevated this finding, if any."""
    matched_intel = [key for key in ("kev", "known_exploits", "epss", "poc") if key in row.match]
    if matched_intel:
        names = []
        for key in matched_intel:
            if key == "epss":
                score = finding_epss(finding)
                names.append(f"epss:{score:.2f}" if score is not None else "epss")
            elif key == "known_exploits":
                names.append("known-exploits")
            else:
                names.append(key)
        return ", ".join(names)
    # Even when matched by a non-intelligence row (e.g. endpoint-reached-high),
    # record any intelligence signal that elevates its rank within the row.
    elevators: List[str] = []
    if finding_has_kev(finding):
        elevators.append("kev")
    if finding_has_known_exploits(finding):
        elevators.append("known-exploits")
    epss = finding_epss(finding)
    if epss is not None:
        elevators.append(f"epss:{epss:.2f}")
    if finding_has_poc(finding):
        elevators.append("poc")
    return ", ".join(elevators) if elevators else None


def _candidate_sort_key(item: Tuple[int, Dict[str, Any], FocusRuleRow]) -> Tuple[Any, ...]:
    _index, finding, row = item
    return (
        row.position,
        _intelligence_sort_key(finding),
        _grade_index(finding),
        _severity_index(finding),
        str(finding.get("rule") or ""),
        str(finding.get("id") or ""),
        _first_component(finding),
    )


def _is_suppressed_triage(finding: Dict[str, Any]) -> bool:
    triage = finding.get("triage")
    return isinstance(triage, dict) and triage.get("state") in SUPPRESSING_STATES


def _is_coverage_not_assessed(finding: Dict[str, Any]) -> bool:
    coverage = finding.get("coverage")
    return isinstance(coverage, dict) and coverage.get("state") == "not_assessed"


def evaluate_focus(
    findings: Sequence[Dict[str, Any]],
    rules: Optional[FocusRules] = None,
    *,
    limit: Optional[int] = None,
    alias_map: Optional[Dict[str, Set[str]]] = None,
    has_baseline: bool = False,
    placement: Optional[Placement] = None,
    usage_data: Optional[bool] = None,
) -> FocusEvaluation:
    """Partition ``findings`` into the focus set and excluded findings.

    Every finding in ``findings`` lands in exactly one bucket: in
    ``focus_items`` (at most ``effective_limit`` items, ordered
    deterministically) or in ``excluded`` with one reason and one rule id.
    """
    active_rules = rules or load_focus_rules()
    effective_limit = (
        validate_focus_limit(limit) if limit is not None else active_rules.limit
    )
    assert effective_limit is not None
    dict_findings = [f for f in findings if isinstance(f, dict)]
    effective_usage = (
        scan_has_usage_data(dict_findings) if usage_data is None else bool(usage_data)
    )

    raw_candidates: List[Tuple[int, Dict[str, Any], FocusRuleRow]] = []
    excluded: List[FocusDecision] = []
    by_index: Dict[int, FocusDecision] = {}

    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        if _is_suppressed_triage(finding):
            decision = FocusDecision(
                index=index,
                finding=finding,
                status="excluded",
                candidate=False,
                rule=TRIAGED_RULE,
                reason="triaged",
            )
            excluded.append(decision)
            by_index[index] = decision
            continue
        if _is_coverage_not_assessed(finding):
            decision = FocusDecision(
                index=index,
                finding=finding,
                status="excluded",
                candidate=False,
                rule=NOT_ASSESSED_RULE,
                reason="not-assessed",
            )
            excluded.append(decision)
            by_index[index] = decision
            continue
        row = active_rules.first_match(
            finding,
            alias_map=alias_map,
            has_baseline=has_baseline,
            placement=placement,
            usage_data=effective_usage,
        )
        if row is not None and row.action == "include":
            raw_candidates.append((index, finding, row))
        elif row is not None and row.action == "exclude":
            decision = FocusDecision(
                index=index,
                finding=finding,
                status="excluded",
                candidate=False,
                rule=row.id,
                rule_position=row.position,
                reason=row.reason or NO_MATCHING_FOCUS_RULE,
            )
            excluded.append(decision)
            by_index[index] = decision
        else:
            decision = FocusDecision(
                index=index,
                finding=finding,
                status="excluded",
                candidate=False,
                rule=NO_MATCHING_FOCUS_RULE,
                reason="no-matching-rule",
            )
            excluded.append(decision)
            by_index[index] = decision

    raw_candidates.sort(key=_candidate_sort_key)

    focus_items: List[FocusDecision] = []
    candidates: List[FocusDecision] = []
    for rank, (index, finding, row) in enumerate(raw_candidates, start=1):
        moved = _moved_by_intelligence(finding, row)
        if rank <= effective_limit:
            decision = FocusDecision(
                index=index,
                finding=finding,
                status="in",
                candidate=True,
                rule=row.id,
                rule_position=row.position,
                position=rank,
                candidate_position=rank,
                moved_by_intelligence=moved,
            )
            focus_items.append(decision)
            candidates.append(decision)
            by_index[index] = decision
        else:
            decision = FocusDecision(
                index=index,
                finding=finding,
                status="excluded",
                candidate=True,
                rule=BELOW_CAP_RULE,
                rule_position=row.position,
                reason="below-cap",
                candidate_position=rank,
                moved_by_intelligence=moved,
            )
            candidates.append(decision)
            excluded.append(decision)
            by_index[index] = decision

    return FocusEvaluation(
        rules=active_rules,
        limit=effective_limit,
        usage_data=effective_usage,
        focus_items=focus_items,
        candidates=candidates,
        excluded=excluded,
        by_index=by_index,
    )


def set_prioritized_property(entry: Dict[str, Any], prioritized: bool) -> None:
    """Set ``depscan:prioritized`` on a VDR entry or finding dict in place."""
    value = "true" if prioritized else "false"
    props = entry.get("properties")
    if not isinstance(props, list):
        props = []
        entry["properties"] = props
    updated = False
    for prop in props:
        if isinstance(prop, dict) and prop.get("name") == "depscan:prioritized":
            prop["value"] = value
            updated = True
    if not updated:
        props.append({"name": "depscan:prioritized", "value": value})


def annotate_vdr_prioritized(
    vulnerabilities: Optional[Iterable[Dict[str, Any]]],
    rules: Optional[FocusRules] = None,
    *,
    exploitability: Optional[Mapping[Tuple[str, str], Any]] = None,
    usage_data: Optional[bool] = None,
) -> Set[str]:
    """Update ``depscan:prioritized`` on VDR entries from the focus rules in force.

    Returns the set of ``bom-ref`` values for entries that are candidates under
    the rules in force.
    """
    vulns = [v for v in (vulnerabilities or []) if isinstance(v, dict)]
    if not vulns:
        return set()
    active_rules = rules or load_focus_rules()
    converted: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    for vuln in vulns:
        advisory = str(vuln.get("id") or "")
        for affect in vuln.get("affects") or []:
            if not isinstance(affect, dict) or not affect.get("ref"):
                continue
            ref = str(affect["ref"])
            graded = (exploitability or {}).get((advisory, ref))
            try:
                finding = finding_from_vdr(
                    vuln,
                    ref,
                    producer_version="",
                    exploitability=graded if not isinstance(graded, dict) else None,
                ).to_dict()
            except ValueError:
                continue
            if isinstance(graded, dict):
                finding["exploitability"] = graded
            converted.append((vuln, finding))
    if not converted:
        return set()
    evaluation = evaluate_focus(
        [finding for _, finding in converted],
        active_rules,
        usage_data=usage_data,
    )
    prioritized_vulns: Set[int] = set()
    for decision in evaluation.candidates:
        vuln, _ = converted[decision.index]
        prioritized_vulns.add(id(vuln))
    candidate_bom_refs: Set[str] = set()
    for vuln in vulns:
        is_candidate = id(vuln) in prioritized_vulns
        set_prioritized_property(vuln, is_candidate)
        if is_candidate and vuln.get("bom-ref"):
            candidate_bom_refs.add(str(vuln["bom-ref"]))
    return candidate_bom_refs
