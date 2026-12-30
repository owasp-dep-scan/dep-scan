"""Focus rule table loading, validation and finding partitioning.

The focus rule table chooses which findings enter the capped focus set and
records why every other finding was left out. Like the exploitability rule
table, it is YAML data validated against a published schema
(``depscan-focus-rules``) and replaceable via ``--focus-rules`` or the
``depscan.toml`` key ``focus_rules``.

Four fixed exclusion rules apply outside every table and their ids cannot
be reused by a user table:

- ``triaged``: the finding carries a suppressing triage state
  (``not_affected``, ``false_positive``, ``resolved``).
- ``not-assessed``: the finding's ``coverage.state`` is ``not_assessed``.
- ``below-cap``: the finding matched an ``include`` row (it is a candidate),
  but ranked after the focus cap.
- ``same-upgrade``: the finding matched an ``include`` row, and an item in
  focus stands for it.

A row with ``one_place_per: upgrade`` gives all its findings that one upgrade
resolves a single place. The first of them takes it, and the others are
excluded with the reason ``same-upgrade``: they are candidates that the item
in focus stands for.

Every finding in a scan ends up in exactly one place: in the focus set with
the id of the row that included it, or excluded with one reason and one rule
id. External intelligence (known exploits, KEV, EPSS, PoC) may include a
finding or move it up the order, without ever changing its exploitability
axes or grade.
"""

import hashlib
from dataclasses import dataclass, field
from importlib import resources
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from analysis_lib.findings.decisions import (
    GRADE_ORDER,
    MEASURED_SELECTOR_KEYS,
    SEVERITY_ORDER,
    SUPPRESSING_STATES,
    FOCUS_SELECTOR_REFUSAL,
    DecisionsError,
    alias_map_from_vulns,
    check_selectors,
    finding_epss,
    finding_has_kev,
    finding_has_known_exploits,
    finding_matches_selectors,
    scan_has_usage_data,
    selector_fact,
)
from analysis_lib.findings.placement import Placement
from analysis_lib.findings.schemas import validate
from analysis_lib.purls import comparable_purl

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
SAME_UPGRADE_RULE = "same-upgrade"
NO_MATCHING_FOCUS_RULE = "no-matching-rule"
FIXED_FOCUS_RULE_IDS = (TRIAGED_RULE, NOT_ASSESSED_RULE, BELOW_CAP_RULE, SAME_UPGRADE_RULE)

#: Every exclusion reason a focus evaluation can emit.
EXCLUSION_REASONS = (
    "triaged",
    "not-assessed",
    "below-cap",
    "same-upgrade",
    "unreachable",
    "shielded",
    "informational",
    "no-matching-rule",
)

#: Selector keys that represent external intelligence signals.
INTELLIGENCE_SELECTOR_KEYS = frozenset({"known_exploits", "poc"})

#: The EPSS probability at or above which a score moves a finding up among
#: candidates of the same row, grade and severity. A lower score moves
#: nothing: most published scores are close to zero, and any score at all
#: would otherwise outrank a finding that simply has none.
EPSS_ORDER_THRESHOLD = 0.7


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
    #: ``upgrade`` when the findings that one upgrade resolves share a place.
    one_place_per: Optional[str] = None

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

    def position_of(self, row_id: str) -> int:
        for row in self.rows:
            if row.id == row_id:
                return row.position
        return len(self.rows) + 1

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
            raise ValueError(f"the focus rules file {path} could not be read: {exc}") from exc
    else:
        raw = resources.files(_BUNDLED_RULES[0]).joinpath(_BUNDLED_RULES[1]).read_bytes()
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
    for row in (document.get("rules") or []) if isinstance(document, dict) else []:
        if (
            isinstance(row, dict)
            and isinstance(row.get("match"), dict)
            and "focus" in row["match"]
        ):
            raise ValueError(
                f"the focus rules file {path or _BUNDLED_RULES[1]} selects on focus in row "
                f"{row.get('id')!r}: {FOCUS_SELECTOR_REFUSAL}"
            )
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
        if row_id == NO_MATCHING_FOCUS_RULE and (
            row.get("action") != "exclude"
            or row.get("reason") != NO_MATCHING_FOCUS_RULE
            or row.get("match")
        ):
            raise ValueError(
                f"the focus rules file uses the row id {row_id!r} at position {index} for a row "
                "that is not the catch-all exclusion; the id is reserved for a row with action "
                "exclude, reason no-matching-rule and no match, because it is also the id "
                "recorded for a finding that matched no row"
            )
        if row.get("match"):
            try:
                check_selectors(dict(row["match"]), origin=f"focus rule {row_id!r}")
            except DecisionsError as exc:
                raise ValueError(
                    f"the focus rules file {path or _BUNDLED_RULES[1]} has a row whose match "
                    f"is unusable: {exc}"
                ) from exc
        rows.append(
            FocusRuleRow(
                id=row_id,
                action=str(row["action"]),
                position=index + 1,
                match=dict(row.get("match") or {}),
                reason=str(row["reason"]) if row.get("reason") else None,
                description=str(row["description"]) if row.get("description") else None,
                one_place_per=str(row["one_place_per"]) if row.get("one_place_per") else None,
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
    #: The place in the full list of candidates. Findings that share a place
    #: have the same one.
    candidate_position: Optional[int] = None
    moved_by_intelligence: Optional[str] = None
    #: On an item in focus: the findings behind it that share its place.
    stands_for: Tuple[Dict[str, Any], ...] = ()
    #: On a finding that shares a place: the finding that took it.
    represented_by: Optional[Dict[str, Any]] = None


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
    #: The rows that could not decide some findings because the scan did
    #: not assess a fact they select on: one entry per row and selector with
    #: the number of findings that reached the row undecided.
    rows_not_assessed: List[Dict[str, Any]] = field(default_factory=list)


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


def _epss_signal(finding: Dict[str, Any]) -> Optional[float]:
    """The finding's EPSS score when it is at or above the order threshold."""
    epss = finding_epss(finding)
    return epss if epss is not None and epss >= EPSS_ORDER_THRESHOLD else None


def _intelligence_sort_key(finding: Dict[str, Any]) -> Tuple[int, int, float]:
    """External intelligence ordering tie-breaker (lower sorts earlier).

    Applied after the row, the grade and the severity, so it moves a KEV,
    known-exploit or high-EPSS finding up only among candidates that tie on
    all three, and never changes an exploitability axis or grade.
    """
    kev = 0 if finding_has_kev(finding) else 1
    exploits = 0 if finding_has_known_exploits(finding) else 1
    epss = _epss_signal(finding)
    return (kev, exploits, -epss if epss is not None else 0.0)


def _intelligence_signals_for_order(finding: Dict[str, Any]) -> List[str]:
    signals: List[str] = []
    if finding_has_kev(finding):
        signals.append("kev")
    if finding_has_known_exploits(finding):
        signals.append("known-exploits")
    epss = _epss_signal(finding)
    if epss is not None:
        signals.append(f"epss:{epss:.2f}")
    return signals


def _moved_by_intelligence(finding: Dict[str, Any], row: FocusRuleRow) -> Optional[str]:
    """Which intelligence signal included or moved this finding, if any.

    A row that selects on an intelligence key included the finding through
    it. Otherwise the signals that take part in the tie-break are named:
    KEV, known exploits, and an EPSS score at or above
    :data:`EPSS_ORDER_THRESHOLD`.
    """
    matched_intel = [key for key in ("known_exploits", "poc") if key in row.match]
    if matched_intel:
        return ", ".join(
            "known-exploits" if key == "known_exploits" else key for key in matched_intel
        )
    elevators = _intelligence_signals_for_order(finding)
    return ", ".join(elevators) if elevators else None


def _candidate_sort_key(item: Tuple[int, Dict[str, Any], FocusRuleRow]) -> Tuple[Any, ...]:
    """Row position, grade, severity, then the intelligence tie-break, then
    the query's ``rank_key`` fields (rule and id) and the component, so equal
    inputs give the same order on every platform."""
    _index, finding, row = item
    return (
        row.position,
        _grade_index(finding),
        _severity_index(finding),
        _intelligence_sort_key(finding),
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


_NOT_ASSESSED_REASONS = {
    "new": "the scan ran without a baseline, so no finding is new or existing",
    "deployed": "the scan read no post-build BOM for these findings",
    "direct": "the scan collected no usage data for these findings",
    "endpoint_reached": "the scan found no endpoint-reached package for these findings",
}


def _row_unassessed(row: FocusRuleRow, finding: Dict[str, Any], has_baseline: bool) -> List[str]:
    """The selectors of ``row`` the scan did not assess for ``finding``.

    Such a row cannot decide the finding: a match and a miss would both be
    guesses. The evaluation moves on to the next row and counts the finding
    under the row as not assessed, so a row selecting on ``new`` without a
    baseline, or on ``deployed`` without a post-build BOM, is reported
    instead of silently matching nothing."""
    keys: List[str] = []
    if "new" in row.match and row.match.get("new") is not None and not has_baseline:
        keys.append("new")
    for key in MEASURED_SELECTOR_KEYS:
        if key in row.match and row.match.get(key) is not None:
            if selector_fact(finding, key) is None:
                keys.append(key)
    return keys


def evaluate_focus(
    findings: Sequence[Dict[str, Any]],
    rules: Optional[FocusRules] = None,
    *,
    limit: Optional[int] = None,
    alias_map: Optional[Dict[str, Set[str]]] = None,
    has_baseline: bool = False,
    placement: Optional[Placement] = None,
    usage_data: Optional[bool] = None,
    upgrades: Optional[Callable[[], Mapping[int, str]]] = None,
) -> FocusEvaluation:
    """Partition ``findings`` into the focus set and excluded findings.

    Every finding in ``findings`` lands in exactly one bucket: in
    ``focus_items`` (at most ``effective_limit`` items, ordered
    deterministically) or in ``excluded`` with one reason and one rule id.

    ``upgrades`` returns, by index, a key for the upgrade that resolves a
    finding. It is asked only when a row with ``one_place_per`` matched more
    than one finding. Without it, or for a finding without a key, each finding
    has a place of its own.
    """
    active_rules = rules or load_focus_rules()
    effective_limit = validate_focus_limit(limit) if limit is not None else active_rules.limit
    assert effective_limit is not None
    dict_findings = [f for f in findings if isinstance(f, dict)]
    effective_usage = (
        scan_has_usage_data(dict_findings) if usage_data is None else bool(usage_data)
    )

    raw_candidates: List[Tuple[int, Dict[str, Any], FocusRuleRow]] = []
    not_assessed_counts: Dict[Tuple[str, str], int] = {}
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
        row = None
        for candidate_row in active_rules.rows:
            unassessed = _row_unassessed(candidate_row, finding, has_baseline)
            if unassessed:
                # Counted only when the row's other selectors accept the
                # finding: then the unassessed fact alone kept it undecided.
                rest = {k: v for k, v in candidate_row.match.items() if k not in unassessed}
                if finding_matches_selectors(
                    finding,
                    rest,
                    alias_map=alias_map,
                    has_baseline=has_baseline,
                    placement=placement,
                    usage_data=effective_usage,
                ):
                    for key in unassessed:
                        not_assessed_counts[(candidate_row.id, key)] = (
                            not_assessed_counts.get((candidate_row.id, key), 0) + 1
                        )
                continue
            if candidate_row.matches(
                finding,
                alias_map=alias_map,
                has_baseline=has_baseline,
                placement=placement,
                usage_data=effective_usage,
            ):
                row = candidate_row
                break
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

    shared_rows = [row.id for _i, _f, row in raw_candidates if row.one_place_per]
    keys = upgrades() if upgrades is not None and len(shared_rows) > 1 else {}
    # The findings of each place; the first one takes it.
    places: List[List[Tuple[int, Dict[str, Any], FocusRuleRow]]] = []
    place_of: Dict[Tuple[str, str], int] = {}
    for index, finding, row in raw_candidates:
        key = keys.get(index) if row.one_place_per else None
        at = place_of.get((row.id, key)) if key else None
        if at is not None:
            places[at].append((index, finding, row))
            continue
        if key:
            place_of[(row.id, key)] = len(places)
        places.append([(index, finding, row)])

    focus_items: List[FocusDecision] = []
    candidates: List[FocusDecision] = []
    for place, held in enumerate(places, start=1):
        listed = place <= effective_limit
        first = held[0][1]
        for member, (index, finding, row) in enumerate(held):
            leads = member == 0
            decision = FocusDecision(
                index=index,
                finding=finding,
                status="in" if listed and leads else "excluded",
                candidate=True,
                rule=(row.id if leads else SAME_UPGRADE_RULE) if listed else BELOW_CAP_RULE,
                rule_position=row.position,
                reason=(None if leads else "same-upgrade") if listed else "below-cap",
                position=place if listed and leads else None,
                candidate_position=place,
                moved_by_intelligence=_moved_by_intelligence(finding, row),
                stands_for=tuple(f for _i, f, _r in held[1:]) if listed and leads else (),
                represented_by=None if leads else first,
            )
            candidates.append(decision)
            by_index[index] = decision
            (focus_items if decision.status == "in" else excluded).append(decision)

    return FocusEvaluation(
        rules=active_rules,
        limit=effective_limit,
        usage_data=effective_usage,
        focus_items=focus_items,
        candidates=candidates,
        excluded=excluded,
        by_index=by_index,
        rows_not_assessed=[
            {
                "rule": rule_id,
                "selector": key,
                "findings": count,
                "reason": _NOT_ASSESSED_REASONS[key],
            }
            for (rule_id, key), count in sorted(
                not_assessed_counts.items(),
                key=lambda item: (active_rules.position_of(item[0][0]), item[0][1]),
            )
        ],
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
    findings: Optional[Iterable[Dict[str, Any]]] = None,
    usage_data: Optional[bool] = None,
) -> Set[str]:
    """Update ``depscan:prioritized`` on VDR entries from the focus rules in
    force, evaluating the rules on the findings the analysis built.

    ``findings`` are the documents ``build_vuln_findings`` made for these
    entries; each names its advisory as its rule and the affected component
    it was built for, which is the pair the candidate decisions map back
    onto the entry the property is written on. The rules are therefore
    evaluated on the same documents the findings file and the focus
    document read, and no entry is converted into a finding here. Returns
    the set of ``bom-ref`` values for entries that are candidates under the
    rules in force.
    """
    vulns = [v for v in (vulnerabilities or []) if isinstance(v, dict)]
    finding_docs = [f for f in (findings or []) if isinstance(f, dict)]
    if not vulns or not finding_docs:
        return set()
    active_rules = rules or load_focus_rules()
    # The same inputs the findings document's evaluation reads, and the
    # advisory aliases for the rule selector.
    evaluation = evaluate_focus(
        finding_docs,
        active_rules,
        alias_map=alias_map_from_vulns(vulns),
        usage_data=usage_data,
    )
    candidates: Set[Tuple[str, str]] = set()
    for decision in evaluation.candidates:
        finding = finding_docs[decision.index]
        for component in finding.get("components") or []:
            candidates.add((str(finding.get("rule") or ""), str(component)))
    candidate_bom_refs: Set[str] = set()
    for vuln in vulns:
        advisory = str(vuln.get("id") or "")
        is_candidate = any(
            (advisory, str(affect.get("ref") or "")) in candidates
            for affect in vuln.get("affects") or []
            if isinstance(affect, dict)
        )
        set_prioritized_property(vuln, is_candidate)
        if is_candidate and vuln.get("bom-ref"):
            candidate_bom_refs.add(str(vuln["bom-ref"]))
    return candidate_bom_refs
