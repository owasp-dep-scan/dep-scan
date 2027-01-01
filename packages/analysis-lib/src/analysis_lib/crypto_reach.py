"""Crypto reachability: the answers, attached to the crypto records.

Every inventoried crypto use and every crypto finding answers three
questions: is the weak code in what we ship, can the running program reach
it, and what stands between it and an attacker. The answers come from the
engine that reported the use first (dosai states a verdict on every record
of its crypto report), from the atom-tools ``crypto-reach`` joins for the
engines whose reports carry a call graph (golem, rusi and kosi), and from
the atom slices for the languages whose crypto comes from cdxgen's BOM
(JavaScript and TypeScript, Java and Python). This module attaches the
answers to the crypto evidence records as ``crypto:*`` attributes; the
exploitability grading reads them to fill the Presence, Reach, Exposure and
Barrier axes.

Each answer names the engine that gave it and the granularity that
engine's evidence supports: dosai per record, rusi per function (per
package for the records that carry no enclosing function), golem per
package, kosi per function or file, atom per flow. The granularities do
not sum: "the package carries flows" is a weaker sentence than "this call
is on a flow", and every attribute carries the one the evidence supports.

A use in test code, example code or dead code sets Presence ``unlikely``
with that evidence: dead from an engine verdict (dosai's
``ReachableFromEntryPoint: false``, golem's no-root-reaches verdict), test
and example from a path rule on the use's own file.

A join that did not run (the atom-tools import failed, the report carries
no call graph, the engine did not run) is ``not_assessed`` with a caveat
on the record. It is never "unreachable": nothing that looked said no.
"""

import json
import os
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from analysis_lib.evidence import Evidence, EvidenceCaveat
from analysis_lib.evidence.adapters import SourcePaths
from analysis_lib.evidence.adapters.crypto import report_paths
from analysis_lib.evidence.adapters.rusi import without_disabled
from analysis_lib.evidence.service_facts import authentication_from_words, is_outbound
from analysis_lib.go_build import missing_code
from analysis_lib.reachability import counts_as_reached
from analysis_lib.source_files import test_or_example_path

#: The axis values the crypto attributes carry; the exploitability module's
#: vocabulary.
AXIS_VALUES = ("proven", "likely", "unknown", "unlikely", "not_assessed")

#: The record attributes this module writes, read by the exploitability
#: grading and by the corpus scorer.
REACH_ATTR = "crypto:reach"
REACH_ENGINE_ATTR = "crypto:reachEngine"
REACH_GRANULARITY_ATTR = "crypto:reachGranularity"
REACH_EVIDENCE_ATTR = "crypto:reachEvidence"
REACH_REASON_ATTR = "crypto:reachReason"
PRESENCE_ATTR = "crypto:presence"
PRESENCE_EVIDENCE_ATTR = "crypto:presenceEvidence"
EXPOSURE_ATTR = "crypto:exposure"
EXPOSURE_EVIDENCE_ATTR = "crypto:exposureEvidence"
BARRIER_ATTR = "crypto:barrier"
BARRIER_EVIDENCE_ATTR = "crypto:barrierEvidence"

#: The producer names whose records the joins answer for. cdxgen's BOM
#: occurrences are the JavaScript, TypeScript, Java and Python inventory
#: the atom joins answer for.
CRYPTO_PRODUCERS = ("golem", "rusi", "kosi", "dosai", "cdxgen")

#: The property a TLS component carries when a trace saw the connection
#: negotiate a post-quantum or hybrid group, and the values that count as
#: an observed post-quantum group.
PQ_OUTCOME_ATTR = "cdx:crypto:tls:pqOutcome"
PQ_NEGOTIATED = ("negotiated", "hybrid", "post-quantum")

#: The property a producer sets on a record whose use it states is not for
#: security (the barrier the crypto plan names). No producer states one
#: today, so no record carries it yet.
NON_SECURITY_ATTR = "crypto:non-security-use"


def _fold_file(path: str) -> str:
    """The forward-slash form of a record file, as locations carry it."""
    return str(path or "").replace(os.sep, "/")


def _record_file(record: Evidence) -> str:
    for location in record.locations or []:
        if location.file:
            return _fold_file(location.file)
    return ""


def _record_line(record: Evidence) -> Optional[int]:
    for location in record.locations or []:
        if location.file:
            return location.line
    return None


def _record_assets(record: Evidence) -> Tuple[Tuple[str, str], ...]:
    assets = record.subject.assets or []
    return tuple(sorted((asset.type, asset.identity) for asset in assets if asset.identity))


def _attrs(record: Evidence) -> Dict[str, Any]:
    if not isinstance(record.attributes, dict):
        record.attributes = {}
    return record.attributes


def _set_reach(
    record: Evidence,
    *,
    value: str,
    engine: str,
    granularity: str,
    evidence: Any = None,
    reason: str = "",
) -> None:
    """Write one reach answer onto the record with its engine and
    granularity, and a caveat when the answer is ``not_assessed``."""
    attrs = _attrs(record)
    attrs[REACH_ATTR] = value
    attrs[REACH_ENGINE_ATTR] = engine
    attrs[REACH_GRANULARITY_ATTR] = granularity
    if evidence:
        attrs[REACH_EVIDENCE_ATTR] = (
            evidence if isinstance(evidence, str) else json.dumps(evidence, sort_keys=True)
        )
    if reason:
        attrs[REACH_REASON_ATTR] = reason
    if value == "not_assessed":
        _add_caveat(record, reason or "no crypto reach source answered")


def _set_presence(record: Evidence, *, value: str, evidence: str) -> None:
    attrs = _attrs(record)
    attrs[PRESENCE_ATTR] = value
    attrs[PRESENCE_EVIDENCE_ATTR] = evidence


def _set_exposure(record: Evidence, *, value: str, evidence: Any = None) -> None:
    attrs = _attrs(record)
    attrs[EXPOSURE_ATTR] = value
    if evidence:
        attrs[EXPOSURE_EVIDENCE_ATTR] = (
            evidence if isinstance(evidence, str) else json.dumps(evidence, sort_keys=True)
        )


def _set_barrier(record: Evidence, *, value: str, evidence: str) -> None:
    attrs = _attrs(record)
    attrs[BARRIER_ATTR] = value
    attrs[BARRIER_EVIDENCE_ATTR] = evidence


def _add_caveat(record: Evidence, detail: str) -> None:
    if not detail:
        return
    caveat = EvidenceCaveat(kind="coverage-gap", detail=detail)
    if not any(
        existing.kind == "coverage-gap" and existing.detail == detail
        for existing in record.caveats or []
    ):
        record.caveats = list(record.caveats or []) + [caveat]


# ---------------------------------------------------------------------------
# dosai: the engine's own verdict on every record
# ---------------------------------------------------------------------------


def dosai_entry_points(report: Any) -> Dict[str, Dict[str, Any]]:
    """The entry points of one dosai crypto report, by id: the label and
    whether the entry point requires authorization."""
    entry_points: Dict[str, Dict[str, Any]] = {}
    if not isinstance(report, Mapping):
        return entry_points
    flows = report.get("CryptoDataFlows")
    if not isinstance(flows, Mapping):
        return entry_points
    for point in flows.get("EntryPoints") or []:
        if not isinstance(point, Mapping):
            continue
        point_id = str(point.get("Id") or "")
        if not point_id:
            continue
        route = str(point.get("Route") or "")
        method = str(point.get("HttpMethod") or "")
        label = f"{method} {route}".strip() if route else str(point.get("MethodId") or point_id)
        entry_points[point_id] = {
            "label": label,
            "authorizationRequired": point.get("AuthorizationRequired"),
        }
    return entry_points


def _dosai_axes(record: Evidence, entry_points: Dict[str, Dict[str, Any]]) -> None:
    """dosai's own verdict, mapped onto the record.

    ``ReachableFromEntryPoint`` true names the entry points that reach the
    use; the exposure reads their ``AuthorizationRequired``. ``false`` is
    the dead-code evidence: nothing dosai saw reaches the use, so Presence
    falls to ``unlikely`` with it, except for a finding dosai placed in no
    method (see below). A record that carries no verdict was one
    dosai looked at without being able to tell, which is ``unknown``.
    """
    attrs = record.attributes if isinstance(record.attributes, dict) else {}
    verdict = attrs.get("ReachableFromEntryPoint")
    point_ids = [p for p in str(attrs.get("entryPointIds") or "").split(",") if p]
    labels = [entry_points[pid]["label"] for pid in point_ids if pid in entry_points]
    required = [
        entry_points[pid]["authorizationRequired"]
        for pid in point_ids
        if pid in entry_points and entry_points[pid]["authorizationRequired"] is not None
    ]
    if verdict == "True":
        _set_reach(
            record,
            value="likely",
            engine="dosai",
            granularity="record",
            evidence={"entryPoints": labels or point_ids},
        )
        if required and not any(required):
            _set_exposure(record, value="likely", evidence={"entryPoints": labels or point_ids})
        elif required and all(required):
            _set_exposure(record, value="unlikely")
        else:
            _set_exposure(record, value="unknown")
    elif verdict == "False" and record.kind == "weakness" and not attrs.get("method"):
        # dosai attaches a finding to no method when the use sits in a
        # lambda or an initializer it did not place, and then states a false
        # verdict for it even beside a true one for the finding of the same
        # line that it did place. A verdict about a use dosai could not put
        # in a method is not evidence that the use is dead.
        _set_reach(
            record,
            value="unknown",
            engine="dosai",
            granularity="record",
            reason=(
                "dosai placed this finding in no method, so its false reachability "
                "verdict does not show the use is dead"
            ),
        )
    elif verdict == "False":
        _set_reach(
            record,
            value="unlikely",
            engine="dosai",
            granularity="record",
            evidence="dosai: no entry point reaches this use",
        )
        _set_presence(record, value="unlikely", evidence="dosai: no entry point reaches this use")
        _set_exposure(record, value="unlikely")
    else:
        _set_reach(
            record,
            value="unknown",
            engine="dosai",
            granularity="record",
            reason="dosai stated no reachability verdict for this record",
        )


# ---------------------------------------------------------------------------
# atom-tools crypto-reach: the golem, rusi and kosi joins
# ---------------------------------------------------------------------------


class EngineReport(NamedTuple):
    """One golem, rusi or kosi report of a scan."""

    producer: str
    #: The absolute path of the report file.
    path: str
    report: Any
    #: The directory of the project the report is about, None for a report
    #: about the whole scanned tree.
    project_root: Optional[str] = None
    #: The ``source`` of the records made from the report.
    source: str = ""


def _crypto_reach_document(
    reports: Sequence[Tuple[str, str, Any]],
) -> Tuple[Optional[Dict[str, Any]], str]:
    """The atom-tools ``crypto-reach`` document over the golem, rusi and
    kosi reports, as ``(document, reason)``. ``reports`` are
    ``(producer, absolute report path, parsed report)`` triples.

    The reason is empty when the document was computed, and says why not
    when it was not: the atom-tools import failed, or no report carries a
    crypto section the library joins.
    """
    if not reports:
        return None, ""
    try:
        from atom_tools.lib.adapters import parse_report
        from atom_tools.lib.attack_surface import SurfaceInput
        from atom_tools.lib.crypto_reach import compute_crypto_reach
    except ImportError as exc:
        return None, (
            f"atom-tools is unavailable ({exc}), so the golem, rusi and kosi crypto joins "
            "did not run"
        )
    inputs = []
    for producer, path, report in reports:
        if producer not in ("golem", "rusi", "kosi") or not isinstance(report, dict):
            continue
        if producer == "rusi":
            # A call or flow of code that is not in the build reaches nothing.
            report = without_disabled(report)
        try:
            inputs.append(
                SurfaceInput(report=parse_report(report, source_file=path), raw=report, path=path)
            )
        except Exception as exc:  # noqa: BLE001 - one unreadable report skips its join
            continue
    if not inputs:
        return None, ""
    try:
        return compute_crypto_reach(inputs), ""
    except Exception as exc:  # noqa: BLE001 - a failed join is not_assessed, never unreachable
        return None, f"the atom-tools crypto-reach join failed: {exc}"


def _join_items(document: Mapping[str, Any]) -> List[Mapping[str, Any]]:
    """Every joined item of the atom-tools document, engine blocks flat."""
    items: List[Mapping[str, Any]] = []
    for block in document.get("engines") or []:
        if isinstance(block, Mapping):
            items.extend(item for item in block.get("items") or [] if isinstance(item, Mapping))
    return items


def _axes_from_join_item(reach: Mapping[str, Any], gap: str = "") -> Dict[str, Any]:
    """One joined item's reach answer, mapped onto the axis attributes.

    A state of ``reachable-from-endpoint`` is ``likely`` and names the
    endpoints. A grain claim (a package or file that carries flows) without
    an endpoint behind it is ``unknown`` at that granularity: the site may
    sit on a flow no entry point reaches. The engine's dead verdict (golem:
    no node of the package is reachable from the roots) is ``unlikely`` and
    sets Presence ``unlikely`` with it. ``gap`` says why golem's report lacks
    code of the project. That code may use the package, so the dead verdict
    is then ``not_assessed`` with the gap as the reason. Everything else keeps
    ``not_assessed`` with the state as the reason, so a join that could not
    anchor the record never reads as an answer.
    """
    engine = str(reach.get("Engine") or "")
    raw_answer = reach.get("Reach")
    answer: Mapping[str, Any] = raw_answer if isinstance(raw_answer, Mapping) else {}
    granularity = str(answer.get("granularity") or "")
    state = str(answer.get("state") or "")
    if state == "reachable-from-endpoint":
        return {
            "value": "likely",
            "granularity": granularity or "function",
            "evidence": {"endpoints": answer.get("endpoints") or []},
        }
    if granularity == "package":
        on_flow = bool(answer.get("packageOnFlow"))
        raw_verdict = answer.get("engineRootVerdict")
        verdict: Mapping[str, Any] = raw_verdict if isinstance(raw_verdict, Mapping) else {}
        endpoints = answer.get("flowsThroughPackageReachEndpoints") or []
        nodes = verdict.get("nodesInPackage") or 0
        reachable = verdict.get("reachableNodesInPackage")
        dead = bool(nodes) and reachable == 0
        if dead and not gap:
            return {
                "value": "unlikely",
                "granularity": granularity,
                "evidence": "golem: no node of this package is reachable from the roots",
                "presence": "unlikely",
                "presence_evidence": (
                    "golem: no node of this package is reachable from the roots"
                ),
            }
        if endpoints:
            return {
                "value": "likely",
                "granularity": granularity,
                "evidence": {"endpoints": endpoints, "package": answer.get("package")},
            }
        if dead:
            return {"value": "not_assessed", "reason": gap}
        if on_flow:
            return {
                "value": "unknown",
                "granularity": granularity,
                "evidence": {
                    "package": answer.get("package"),
                    "flowsThroughPackage": answer.get("flowsThroughPackage"),
                    "claim": answer.get("claim"),
                },
            }
        if answer:
            return {
                "value": "unknown",
                "granularity": granularity,
                "evidence": {"package": answer.get("package")},
            }
        return {}
    if granularity == "file":
        if answer.get("fileOnFlow"):
            return {
                "value": "unknown",
                "granularity": granularity,
                "evidence": {
                    "flowsThroughFile": answer.get("flowsThroughFile"),
                    "claim": answer.get("claim"),
                },
            }
        if answer:
            return {
                "value": "unknown",
                "granularity": granularity,
                "evidence": {"file": answer.get("file")},
            }
        return {}
    if state in ("in-graph-no-endpoint-reach", "function-not-in-graph", "not-computed"):
        return {
            "value": "unknown",
            "granularity": granularity or "function",
            "evidence": {
                key: answer.get(key) for key in ("callers", "note", "reason") if answer.get(key)
            },
        }
    if state == "no-location":
        return {}
    if answer:
        return {"value": "unknown", "granularity": granularity}
    return {}


#: The stage caveat when a report of the records was not joined.
NOT_JOINED = (
    "the golem, rusi and kosi reports were not read, so the crypto-reach "
    "join did not run for their records"
)


class _JoinIndex:
    """The joined items of one report, found by place.

    Items carry their file and line; records carry theirs. golem spells its
    files absolute, rusi and kosi relative to the project they ran in, and
    the records of all of them are relative to the scanned tree. ``paths``
    spells the item files the way the records of the report are spelled, so
    two projects that both have a ``src/main.rs`` stay apart. An exact
    ``file:line`` pair wins, then the file, then a rule id, because a
    finding and its join item name the same rule even when their position
    spellings drift. Nothing here sums across engines: an item answers only
    for its own engine's records.
    """

    def __init__(self, document: Optional[Mapping[str, Any]], paths: SourcePaths) -> None:
        self.by_place: Dict[Tuple[str, str, Optional[int]], List[Mapping[str, Any]]] = {}
        self.by_file: Dict[Tuple[str, str], List[Mapping[str, Any]]] = {}
        self.by_rule: Dict[Tuple[str, str], List[Tuple[Optional[str], Mapping[str, Any]]]] = {}
        self.engines: set = set()
        for item in _join_items(document or {}):
            engine = str(item.get("Engine") or "")
            self.engines.add(engine)
            file = paths.relative(item.get("File"))
            line = item.get("LineNumber")
            if file:
                self.by_place.setdefault(
                    (engine, file, line if isinstance(line, int) else None), []
                ).append(item)
                self.by_file.setdefault((engine, file), []).append(item)
            rule = str(item.get("RuleId") or "")
            if rule:
                self.by_rule.setdefault((engine, rule), []).append((file, item))

    def has_items(self, engine: str) -> bool:
        """Whether the join read any item of this engine at all."""
        return engine in self.engines

    def for_record(self, record: Evidence) -> Optional[Mapping[str, Any]]:
        """The join item for one record of this engine: its exact place,
        then its file, then its rule."""
        engine = record.producer.name
        file = _record_file(record)
        line = _record_line(record)
        for place_key in (
            (engine, file, line),
            (engine, file, None),
        ):
            found = self.by_place.get(place_key)
            if found:
                return found[0]
        # A package or file answer speaks for every line of its file; a
        # function answer speaks for that function only, so another line of
        # the file never takes it.
        for item in self.by_file.get((engine, file)) or []:
            if _item_granularity(item) in ("package", "file"):
                return item
        attrs = record.attributes if isinstance(record.attributes, dict) else {}
        rule = str(attrs.get("ruleId") or "")
        if rule:
            # The rule alone joins only where a place is missing: the same
            # rule at another place is another use with its own answer.
            for item_file, item in self.by_rule.get((engine, rule)) or []:
                if not file or not item_file:
                    return item
        return None


def _item_granularity(item: Mapping[str, Any]) -> str:
    answer = item.get("Reach")
    return str(answer.get("granularity") or "") if isinstance(answer, Mapping) else ""


def _apply_join(
    records: Iterable[Evidence], index: _JoinIndex, reason: str, gap: str = ""
) -> None:
    """Attach the join answers to the golem, rusi and kosi records.

    The join never overwrites an answer the record already carries, so
    attaching twice gives the same records as attaching once. A record the
    join has no item for states which side was missing: the whole engine
    when its report gave the join nothing to read, the record's own place
    when its engine joined but has nothing at this place. ``gap`` says why
    golem's reports lack code of the project."""
    for record in records:
        if record.producer.name not in ("golem", "rusi", "kosi"):
            continue
        if record.kind not in ("occurrence", "weakness"):
            continue
        attrs = _attrs(record)
        if attrs.get(REACH_ATTR):
            continue
        if reason:
            _set_reach(
                record,
                value="not_assessed",
                engine="atom-tools",
                granularity="",
                reason=reason,
            )
            continue
        if not index.has_items(record.producer.name):
            _set_reach(
                record,
                value="not_assessed",
                engine="atom-tools",
                granularity="",
                reason=(
                    f"the crypto-reach join has no {record.producer.name} items "
                    "(its report was not read, or carries no crypto section it joins)"
                ),
            )
            continue
        item = index.for_record(record)
        if item is None:
            _set_reach(
                record,
                value="not_assessed",
                engine="atom-tools",
                granularity="",
                reason="the crypto-reach join has no item for this record's place",
            )
            continue
        axes = _axes_from_join_item(item, gap)
        if not axes:
            _set_reach(
                record,
                value="not_assessed",
                engine="atom-tools",
                granularity="",
                reason="the join item states no reachability for this record kind",
            )
            continue
        _set_reach(
            record,
            value=str(axes.get("value")),
            engine="atom-tools",
            granularity=str(axes.get("granularity") or ""),
            evidence=axes.get("evidence"),
            reason=str(axes.get("reason") or ""),
        )
        if axes.get("presence"):
            _set_presence(record, value="unlikely", evidence=str(axes.get("presence_evidence")))
        if axes.get("value") == "likely":
            _set_exposure(record, value="unknown")


# ---------------------------------------------------------------------------
# atom slices: the JavaScript and Java/Python flows
# ---------------------------------------------------------------------------


class _FlowIndex:
    """The places the scan's atom flows run through, from the reached-flow
    records the atom adapter built for this type.

    A flow that counts as reached evidence (positive polarity, no stated
    low confidence) contributes the places of its witness path. An exact
    ``file:line`` on such a flow is a ``likely`` answer; a file the flow
    passes through without the line is ``unknown`` at file grain, because
    the flow may pass far from the use. Nothing reached counts: the flow
    index then answers nothing, rather than answering no.
    """

    def __init__(self, atom_records: Iterable[Evidence]) -> None:
        self.by_place: Dict[Tuple[str, Optional[int]], List[Mapping[str, Any]]] = {}
        self.by_file: Dict[str, List[Mapping[str, Any]]] = {}
        self.saw_flows = False
        for record in atom_records or []:
            if not isinstance(record, Evidence) or record.kind != "reached-flow":
                continue
            self.saw_flows = True
            if not counts_as_reached(record):
                continue
            flow_id = record.id
            for node in record.path or []:
                file = _fold_file(node.file or "")
                if not file:
                    continue
                evidence = {"flowId": flow_id, "file": file, "line": node.line}
                self.by_place.setdefault((file, node.line), []).append(evidence)
                self.by_file.setdefault(file, []).append(evidence)

    def axes_for(self, record: Evidence) -> Dict[str, Any]:
        """The answer for one record's place, or ``{}`` when the flows say
        nothing about it."""
        file = _record_file(record)
        if not file:
            return {}
        line = _record_line(record)
        exact = self.by_place.get((file, line)) or []
        if exact:
            return {
                "value": "likely",
                "granularity": "flow",
                "engine": "atom",
                "evidence": exact[0],
            }
        same_file = self.by_file.get(file) or []
        if same_file:
            return {
                "value": "unknown",
                "granularity": "file",
                "engine": "atom",
                "evidence": same_file[0],
            }
        return {}


def _apply_atom_flows(records: Iterable[Evidence], flows: _FlowIndex, atom_ran: bool) -> None:
    """Attach the atom flow answers to the cdxgen records (the JavaScript,
    TypeScript, Java and Python inventory) and to any record no engine
    answered for."""
    for record in records:
        if record.producer.name not in CRYPTO_PRODUCERS:
            continue
        if record.kind not in ("occurrence", "weakness"):
            continue
        attrs = record.attributes if isinstance(record.attributes, dict) else {}
        if attrs.get(REACH_ATTR):
            continue
        if record.producer.name in ("golem", "rusi", "kosi", "dosai"):
            # The engine records keep their own answers (or their reason):
            # a weaker atom answer never overwrites a stronger one.
            continue
        if not atom_ran:
            _set_reach(
                record,
                value="not_assessed",
                engine="atom",
                granularity="",
                reason="the scan read no atom slices for this type",
            )
            continue
        axes = flows.axes_for(record)
        if not axes:
            _set_reach(
                record,
                value="not_assessed",
                engine="atom",
                granularity="",
                reason="no atom flow passes through this use's file",
            )
            continue
        _set_reach(
            record,
            value=str(axes["value"]),
            engine="atom",
            granularity=str(axes["granularity"]),
            evidence=axes["evidence"],
        )
        if axes["value"] == "likely":
            _set_exposure(record, value="unknown")


# ---------------------------------------------------------------------------
# test and example code, and the barrier evidence
# ---------------------------------------------------------------------------


def _apply_test_paths(records: Iterable[Evidence]) -> None:
    """Set Presence ``unlikely`` on the uses that sit in test or example
    code, with that evidence, whatever producer wrote them. A record with
    several files is such a use only when all of them are.

    Reach keeps the engine's answer: a test the program never ships still
    reached its own assertion, and the axes stay independent. Presence is
    the axis that reads the shipping tree.
    """
    for record in records:
        if record.producer.name not in CRYPTO_PRODUCERS:
            continue
        if record.kind not in ("occurrence", "weakness"):
            continue
        attrs = record.attributes if isinstance(record.attributes, dict) else {}
        if attrs.get(PRESENCE_ATTR) == "unlikely":
            continue
        places = [
            test_or_example_path(_fold_file(location.file)) for location in record.locations or []
        ]
        place = places[0] if places and all(places) else None
        if place:
            _set_presence(record, value="unlikely", evidence=f"the use sits in a {place}")


def _apply_barriers(records: Iterable[Evidence]) -> None:
    """Attach the barrier evidence a record itself states: an observed
    post-quantum group and a stated non-security use.

    The post-quantum outcome rides on the TLS components as
    ``cdx:crypto:tls:pqOutcome`` when a trace saw the connection negotiate
    a hybrid or post-quantum group. A non-security use arrives as the
    ``crypto:non-security-use`` attribute; no producer states one today.
    """
    for record in records:
        if record.kind not in ("occurrence", "weakness", "annotation", "runtime-trace"):
            continue
        attrs = record.attributes if isinstance(record.attributes, dict) else {}
        outcome = str(attrs.get(PQ_OUTCOME_ATTR) or "")
        if outcome.lower() in PQ_NEGOTIATED:
            _set_barrier(
                record,
                value="proven",
                evidence=f"a trace observed the {outcome} key exchange on this connection",
            )
        non_security = str(attrs.get(NON_SECURITY_ATTR) or "")
        if non_security:
            _set_barrier(
                record,
                value="proven",
                evidence=f"the producer states the use is not for security: {non_security}",
            )


#: What cdxgen writes on a TLS component that names where its configuration
#: applies: ``cdx:crypto:tls:configSource`` for a server's configuration
#: file, ``cdx:crypto:tls:settingSource`` for a setting written in code.
TLS_CONFIG_SOURCE_ATTR = "cdx:crypto:tls:configSource"
TLS_SETTING_SOURCE_ATTR = "cdx:crypto:tls:settingSource"

#: The configuration files that configure a listening server, and the
#: calls that create one. A client's agent (``new https.Agent``) is not on
#: the list: it dials out and accepts nothing.
SERVER_CONFIG_SOURCES = ("nginx", "apache")
SERVER_SETTING_PREFIXES = ("tls.createserver", "https.createserver", "http2.createsecureserver")


def _crypto_service_value(attributes: Mapping[str, Any]) -> Optional[str]:
    """The exposure a service record states, for the crypto records it
    joins to: a public service or one with no stated authentication
    states ``likely``, an internal or authenticated one ``unlikely``,
    and a stdio MCP server ``unknown``, because whoever launched it
    drives it. A service that states none of these answers nothing."""
    transport = str(attributes.get("transport") or "").strip().lower()
    if transport:
        first = transport.split(",")[0].strip()
        if first not in ("streamable-http", "sse", "http", "https", "websocket", "ws", "wss"):
            return "unknown"
    if attributes.get("authenticated") is True:
        return "unlikely"
    if attributes.get("authenticated") is False:
        return "likely"
    zone = str(attributes.get("trustZone") or "").strip().lower()
    if zone in ("public", "external", "internet", "internet-facing"):
        return "likely"
    if zone in ("internal", "private", "cluster", "vpc", "member"):
        return "unlikely"
    if attributes.get("x-trust-boundary") is True:
        return "unknown"
    return None


def _tls_server_evidence(attrs: Mapping[str, Any]) -> Optional[str]:
    """What names the record as the TLS setting of a listening server (a
    server's configuration file, or the call that creates one), or
    ``None`` for any other record."""
    config = str(attrs.get(TLS_CONFIG_SOURCE_ATTR) or "").strip().lower()
    setting = str(attrs.get(TLS_SETTING_SOURCE_ATTR) or "").strip().lower()
    if config in SERVER_CONFIG_SOURCES:
        return f"a TLS setting of a {config} server"
    if setting.startswith(SERVER_SETTING_PREFIXES):
        return f"a TLS setting on a listening server ({setting})"
    return None


def _file_answer(
    entries: List[Tuple[Optional[int], str, str]], line: Optional[int], file: str
) -> Optional[Tuple[str, str]]:
    """The answer the services served from one file give a crypto record
    in it, or ``None``.

    Services that state the same answer give it. Services that disagree
    answer by line when the record and every service state one: the
    service whose line is the last at or above the record's holds the
    handler. Without lines the disagreement is unknown, said so. An
    ``unlikely`` answer (an authenticated service) needs that line
    evidence: authentication on one handler says nothing about other
    uses in the same file, so a file with no lines gives no lowering.
    """
    values = {value for _start, value, _evidence in entries}
    located = all(start is not None for start, _v, _e in entries)
    if located and line is not None:
        starts = [(start, value, evidence) for start, value, evidence in entries if start]
        held = [item for item in starts if item[0] <= line]
        if held:
            start = max(item[0] for item in held)
            chosen = [item for item in held if item[0] == start]
            best = min(chosen, key=lambda item: _EXPOSURE_RANK[item[1]])
            return best[1], best[2]
    if len(values) > 1:
        return "unknown", f"the services served from {file} state different authentication"
    best_entry = entries[0]
    if best_entry[1] == "unlikely":
        return None
    return best_entry[1], best_entry[2]


_EXPOSURE_RANK = {"likely": 0, "unknown": 1, "unlikely": 2}


def _apply_service_exposure(records: Iterable[Evidence], crypto: Iterable[Evidence]) -> None:
    """Exposure from a joined service, where a service answered.

    A CycloneDX service joined to the crypto record's package, or
    serving from the record's file, states whether the use sits behind
    a public or an authenticated boundary. A service the application
    calls (outbound) is no boundary and answers nothing. The answer of
    an authenticated service never lowers the exposure of a TLS server
    setting: the handshake happens before any application
    authentication, so the TLS-server rule below decides those records.
    ``unknown`` from a service (a stdio MCP server, a boundary crossing
    with no authentication fact) does not block that rule either.
    """
    rank = _EXPOSURE_RANK
    by_purl: Dict[str, Tuple[str, str]] = {}
    by_file: Dict[str, List[Tuple[Optional[int], str, str]]] = {}

    def offer(table: Dict[str, Tuple[str, str]], key: str, value: str, evidence: str) -> None:
        current = table.get(key)
        if current is None or rank[value] < rank[current[0]]:
            table[key] = (value, evidence)

    for record in records:
        if record.kind != "entry-point":
            continue
        attributes = record.attributes if isinstance(record.attributes, Mapping) else {}
        value: Optional[str] = None
        purls: List[str] = []
        ambiguous: List[str] = []
        if record.producer.name == "cdxgen" and "detector" in attributes:
            if is_outbound(attributes):
                continue
            value = _crypto_service_value(attributes)
            purls = [
                purl
                for purl in attributes.get("joinedPurls") or []
                if isinstance(purl, str) and purl
            ]
            ambiguous = [
                purl
                for purl in attributes.get("joinedAmbiguousPurls") or []
                if isinstance(purl, str) and purl
            ]
        elif record.producer.name in ("kosi", "golem", "rusi"):
            raw = attributes.get("authentication")
            states = authentication_from_words(
                [raw] if isinstance(raw, str) else list(raw) if isinstance(raw, list) else []
            )
            value = "unknown" if states is None else "unlikely" if states else "likely"
            purls = list(record.subject.purls)
            for field in ("handlerPurl", "modulePurl"):
                if isinstance(attributes.get(field), str):
                    purls.append(attributes[field])
        if value is None:
            continue
        name = str(attributes.get("name") or "").strip()
        evidence = (
            f"the service {name} this use joins to"
            if name
            else "a CycloneDX service this use joins to"
        )
        for purl in purls:
            offer(by_purl, purl, value, evidence)
        for purl in ambiguous:
            offer(
                by_purl,
                purl,
                "unknown",
                f"{evidence}, in a file whose services state different authentication",
            )
        for location in record.locations or []:
            if location.file:
                by_file.setdefault(_fold_file(location.file), []).append(
                    (location.line, value, evidence)
                )
    if not by_purl and not by_file:
        return
    for record in crypto:
        if record.kind not in ("occurrence", "weakness"):
            continue
        attrs = record.attributes if isinstance(record.attributes, dict) else {}
        if attrs.get(EXPOSURE_ATTR) in ("likely", "unlikely"):
            continue
        answer = None
        for purl in record.subject.purls:
            if purl in by_purl:
                candidate = by_purl[purl]
                if answer is None or rank[candidate[0]] < rank[answer[0]]:
                    answer = candidate
        if answer is None:
            file = _record_file(record)
            entries = by_file.get(file)
            if entries:
                answer = _file_answer(entries, _record_line(record), file)
        if answer is None:
            continue
        if answer[0] != "likely" and _tls_server_evidence(attrs):
            continue
        _set_exposure(record, value=answer[0], evidence=answer[1])


def _apply_tls_exposure(records: Iterable[Evidence]) -> None:
    """Exposure ``likely`` for a TLS setting that applies to a listening
    server: its configuration file (nginx, Apache) or the call that creates
    the server. A setting is not an entry point, so no authorization
    answer exists; the server accepts connections from whoever can reach its
    port, which is the exposure the plan calls the internet-facing case. A
    record that already carries a definite exposure answer (``likely`` or
    ``unlikely``) keeps it; ``unknown`` is no answer."""
    for record in records:
        if record.kind not in ("occurrence", "weakness"):
            continue
        attrs = record.attributes if isinstance(record.attributes, dict) else {}
        if attrs.get(EXPOSURE_ATTR) in ("likely", "unlikely"):
            continue
        evidence = _tls_server_evidence(attrs)
        if evidence:
            _set_exposure(record, value="likely", evidence=evidence)


# ---------------------------------------------------------------------------
# entry
# ---------------------------------------------------------------------------


def _records_by_report(
    records: Sequence[Evidence], reports: Sequence[EngineReport]
) -> Tuple[List[List[Evidence]], List[Evidence]]:
    """The records each report answers for, and those of no report.

    A record names the report it was made from in ``source``. An engine with
    a single report answers for all its records."""
    groups: List[List[Evidence]] = [[] for _ in reports]
    rest: List[Evidence] = []
    for record in records:
        own = [i for i, r in enumerate(reports) if r.producer == record.producer.name]
        if len(own) > 1:
            own = [i for i in own if reports[i].source == record.source]
        if len(own) == 1:
            groups[own[0]].append(record)
        else:
            rest.append(record)
    return groups, rest


def attach_crypto_reach(
    records: Iterable[Any],
    *,
    engine_reports: Sequence[EngineReport] = (),
    dosai_reports: Sequence[Any] = (),
    atom_records: Iterable[Any] = (),
    scan_root: Optional[str] = None,
    dosai_ran: bool = False,
    atom_ran: bool = False,
) -> List[EvidenceCaveat]:
    """Attach every reach answer to the crypto records, and return the
    stage caveats.

    ``engine_reports`` are the golem, rusi and kosi reports of this scan,
    ``dosai_reports`` the dosai crypto reports, ``atom_records`` the
    records the atom adapter read for this type, and ``scan_root`` the
    scanned tree the record files are relative to. Each engine report is
    joined on its own and answers only for the records made from it, so the
    reach of one project never lands on a use in another. The dosai answers
    are the engine's own, so they are attached whatever the joins did; the
    golem, rusi and kosi answers come from the atom-tools join; the cdxgen
    records take the atom flow answers. A record keeps the strongest
    answer it was given: the flow index never overwrites an engine's.
    """
    records = [record for record in records or [] if isinstance(record, Evidence)]
    caveats: List[EvidenceCaveat] = []
    crypto = [record for record in records if record.producer.name in CRYPTO_PRODUCERS]

    entry_points: Dict[str, Dict[str, Any]] = {}
    for report in dosai_reports:
        entry_points.update(dosai_entry_points(report))
    for record in crypto:
        if record.producer.name != "dosai" or record.kind not in ("occurrence", "weakness"):
            continue
        attrs = record.attributes if isinstance(record.attributes, dict) else {}
        if attrs.get("ReachableFromEntryPoint") is None and not dosai_ran:
            continue
        _dosai_axes(record, entry_points)

    engine_records = [
        record
        for record in crypto
        if record.producer.name in ("golem", "rusi", "kosi")
        and record.kind in ("occurrence", "weakness")
    ]
    gaps = (
        missing_code(entry.report)
        for entry in engine_reports
        if entry.producer == "golem" and isinstance(entry.report, dict)
    )
    gap = next(filter(None, gaps), "")
    groups, unjoined = _records_by_report(engine_records, engine_reports)
    details: List[str] = []
    for entry, group in zip(engine_reports, groups):
        if not group:
            continue
        document, reason = _crypto_reach_document([(entry.producer, entry.path, entry.report)])
        if document is None:
            details.append(reason or NOT_JOINED)
        report = entry.report if isinstance(entry.report, dict) else {}
        paths = report_paths(report, entry.producer, entry.project_root or scan_root, scan_root)
        _apply_join(group, _JoinIndex(document, paths), reason, gap)
    if unjoined:
        details.append(NOT_JOINED)
        _apply_join(unjoined, _JoinIndex(None, SourcePaths()), "", gap)
    caveats.extend(
        EvidenceCaveat(kind="coverage-gap", detail=detail) for detail in dict.fromkeys(details)
    )

    flows = _FlowIndex(atom_records)
    _apply_atom_flows(crypto, flows, atom_ran)
    _apply_test_paths(crypto)
    _apply_barriers(crypto)
    _apply_service_exposure(records, crypto)
    _apply_tls_exposure(crypto)
    return caveats
