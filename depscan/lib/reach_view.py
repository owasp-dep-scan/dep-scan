"""What the evidence store says about the findings of the HTML report.

:func:`evidence_facts` opens the store of a saved scan once, read-only, and
answers, for every finding, the recorded path behind its reach (or why there
is none), the records behind each exploitability axis and the rule that set
the grade. The values are plain dictionaries, lists and strings; nothing
here produces markup.

The axis records and the rule come from :mod:`depscan.lib.why`, so the page
and ``depscan why`` read the same things. A scan without a store, or with one
this version cannot read, still gives an answer: the parts that need no store
are filled and ``reason`` says why the rest is missing.

Findings and manifests are read the way :mod:`depscan.lib.html_report` reads
them: any field may be missing or hold the wrong type.

No absolute path leaves this module. A file below the scanned tree is shown
relative to it, and any other absolute path is cut to its last parts.
"""

import os
import re
import sqlite3
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

from analysis_lib.evidence import lookup
from analysis_lib.evidence.query import NewerStoreError, OutdatedStoreError
from analysis_lib.findings.exploitability import AXES
from analysis_lib.function_reach import CALLEE, function_match, match_sentence
from analysis_lib.go_build import build_label
from depscan.lib import markdown_report, scan_directory, why
from depscan.lib import resolve as resolve_lib

#: Most steps of one path the page lists: the first ones and the last ones.
FIRST_STEPS = 10
LAST_STEPS = 15
#: Most places named beside the record count of one axis.
MAX_PLACES = 3
#: Longest symbol or caveat shown.
MAX_TEXT = 200

#: The only record kind whose nodes are a traced path, in order. The nodes of
#: a usage or a call site are what one function uses.
TRACED_KIND = "reached-flow"

REACHED_VALUES = ("proven", "likely")

#: One sentence per axis and value, for a reader who has not read the
#: exploitability page. None claims more than that page does.
MEANINGS: Dict[str, Dict[str, str]] = {
    "presence": {
        "proven": "The scan saw this in use or in what ships, not only a matching version.",
        "likely": "The database matched a package listed in the bill of materials.",
        "unknown": "A producer looked and could not tell whether this ships.",
        "unlikely": "This is marked optional, excluded, test or unused code, so it probably "
        "does not ship.",
        "refuted": "Evidence shows this does not ship.",
        "not_assessed": "Nothing in this scan looked at whether this ships.",
    },
    "reach": {
        "proven": "Reach was shown for the function itself.",
        "likely": "An analyzer reached this. For a package that is package level: it does not "
        "show that the vulnerable function is called.",
        "unknown": "An analyzer looked and did not observe this being reached. That does not "
        "show it is unreachable.",
        "unlikely": "The evidence suggests this is not reached.",
        "refuted": "Evidence shows this is not reached.",
        "not_assessed": "No analyzer that covers this looked.",
    },
    "exposure": {
        "proven": "Untrusted input can reach this.",
        "likely": "Evidence puts this behind an entry point that asks for no authentication, "
        "or on a listening server.",
        "unknown": "An analyzer looked and could not tell whether untrusted input gets here.",
        "unlikely": "The entry points found for this require authentication or take input "
        "from a queue.",
        "refuted": "Evidence shows untrusted input cannot reach this.",
        "not_assessed": "Nothing in this scan looked at whether untrusted input can reach this.",
    },
    "barrier": {
        "proven": "Evidence shows something stands in the way.",
        "likely": "Something probably stands in the way, such as required authentication.",
        "unknown": "An analyzer looked and could not tell what stands in the way.",
        "unlikely": "Nothing was observed standing in the way.",
        "refuted": "Evidence shows nothing stands in the way.",
        "not_assessed": "Nothing in this scan looked for a protection in the way.",
    },
}

#: The categories the vulnerability database matches. Findings of every other
#: category come from an analyzer that read the code or the artifact.
DATABASE_CATEGORIES = ("vulnerability", "malware")

_REPORTED_BY_ANALYZER = "An analyzer reported this in what was scanned, without proving it."


#: What presence means for a Go module golem did not find in the build.
_NOT_IN_BUILD_PRESENCE = (
    "The project declares the module, and golem loaded the whole build without it, so it "
    "probably does not ship."
)


#: What ``likely`` reach means when a path ends beside the vulnerable function.
_CALLEE_REACH = (
    "The project's code reaches a function that the vulnerable one uses. That does not show "
    "that the vulnerable function is called."
)


def meaning(category: str, name: str, value: str) -> str:
    """What ``value`` on the axis ``name`` says about a finding of ``category``."""
    if (name, value) == ("presence", "likely") and category not in DATABASE_CATEGORIES:
        return _REPORTED_BY_ANALYZER
    return MEANINGS[name].get(value, "The page has no explanation for this value.")


_NO_STORE = (
    "The scan directory holds no evidence store (evidence.db), so the recorded paths and "
    "records cannot be shown. depscan store rebuild builds one from the raw reports."
)
_NEWER_STORE = (
    "The evidence store was written by a later dep-scan, so this version cannot read the "
    "recorded paths and records."
)
_OUTDATED_STORE = (
    "The evidence store was written by an earlier dep-scan and lacks what this page reads. "
    "depscan store rebuild builds it again."
)
_BROKEN_STORE = (
    "The evidence store cannot be read, so the recorded paths and records cannot be shown. "
    "depscan store rebuild builds it again."
)

_ABSOLUTE = re.compile(
    r"(?<![\w.:/\\<>-])(?:[A-Za-z]:[\\/]|/)(?:[^\s'\"`,;:()<>/\\]+[\\/])+[^\s'\"`,;:()<>/\\]*"
)


def _d(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _l(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _s(value: Any) -> str:
    return str(value).strip() if value is not None else ""


def _clip(text: str) -> str:
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 3] + "..."


def scrub(text: Any) -> str:
    """``text`` with every absolute path cut to its last part."""
    return _ABSOLUTE.sub(
        lambda match: ".../" + re.split(r"[\\/]", match.group(0).rstrip("\\/"))[-1], _s(text)
    )


class Places:
    """File names as the page writes them: relative to the scanned tree."""

    def __init__(self, reports_dir: str, manifest: Dict[str, Any]):
        roots = []
        recorded = manifest.get("sourceRoot")
        if isinstance(recorded, str) and recorded:
            roots.append(
                recorded if os.path.isabs(recorded) else os.path.join(reports_dir, recorded)
            )
            roots.append(os.path.abspath(roots[-1]))
        for entry in _l(manifest.get("inputs")):
            item = _d(entry)
            if item.get("type") == "dir" and os.path.isabs(_s(item.get("path"))):
                roots.append(_s(item.get("path")))
        cleaned = [os.path.normpath(root).replace("\\", "/").rstrip("/") for root in roots]
        # A source root of "/" would turn every path into a relative one.
        self.roots = sorted({root for root in cleaned if len(root) > 1}, key=len, reverse=True)

    def file(self, value: Any) -> str:
        name = _s(value).replace("\\", "/")
        if not name or name.startswith("unknown"):
            return ""
        for root in self.roots:
            if name.startswith(root + "/"):
                return name[len(root) + 1 :]
        if name.startswith("/") or re.match(r"[A-Za-z]:/", name):
            return ".../" + "/".join(name.rstrip("/").split("/")[-2:])
        return name

    def place(self, file: Any, line: Any) -> str:
        name = self.file(file)
        number = line if isinstance(line, int) and not isinstance(line, bool) and line > 0 else 0
        if name and number:
            return f"{name}:{number}"
        return name or (f"line {number}" if number else "")

    def text(self, value: Any) -> str:
        """A symbol, with the scanned tree taken out of it."""
        text = _s(value)
        for root in self.roots:
            text = text.replace(root + "/", "")
        return _clip(text)


# --- the path of one record -----------------------------------------------------------


def _steps(
    places: Places, frames: List[Dict[str, Any]], fallback_file: str
) -> Tuple[List[Dict[str, Any]], int, int]:
    """The steps of a path as ``(steps, without a place or name, repeating a
    place)``. A step on the same file and line as the one before it is left
    out, except that the last step of a path always stays: it is where the
    path ends."""
    steps: List[Dict[str, Any]] = []
    empty = repeated = 0
    last_place = ""
    for position, frame in enumerate(frames):
        symbol = places.text(frame.get("symbol"))
        file = frame.get("file") or (fallback_file if frame.get("line") else "")
        place = places.place(file, frame.get("line"))
        if not symbol and not place:
            empty += 1
            continue
        if place and place == last_place:
            if position < len(frames) - 1:
                repeated += 1
                continue
            if len(steps) > 1:
                steps.pop()
                repeated += 1
        steps.append({"symbol": symbol, "place": place})
        last_place = place or last_place
    return steps, empty, repeated


def _flow(places: Places, conn: sqlite3.Connection, record_id: str) -> Tuple[Any, str]:
    """The path of one witness record, or ``(None, why there is none)``."""
    row = lookup.evidence_row(conn, record_id)
    if row is None:
        return None, (
            f"The finding names the record {record_id} as its witness, and the evidence store "
            "does not hold it."
        )
    total, frames = lookup.frames_of(conn, record_id, 1_000_000)
    located = lookup.locations_of(conn, record_id)
    fallback = _s(located[0].get("file")) if located else ""
    kind = _s(row.get("kind"))
    # A usage or a call site records one function, so its nodes without a
    # file are in the file of the record. A traced path crosses files.
    steps, empty, repeated = _steps(places, frames, "" if kind == TRACED_KIND else fallback)
    if not steps:
        return None, f"The witness record {record_id} has no recorded steps."
    attributes = lookup.record_attributes(conn, record_id)
    caveats = []
    for entry in _l(attributes.get("caveats")):
        item = _d(entry)
        text = ": ".join(
            part for part in (_s(item.get("kind")), _clip(scrub(item.get("detail")))) if part
        )
        if text:
            caveats.append(text)
    shown = steps
    hidden = max(0, len(steps) - FIRST_STEPS - LAST_STEPS)
    if hidden:
        shown = steps[:FIRST_STEPS] + [{"gap": hidden}] + steps[-LAST_STEPS:]
    return (
        {
            "id": record_id,
            "producer": _s(row.get("producer")) or "an analyzer",
            "kind": kind or "record",
            "confidence": _s(attributes.get("confidence")),
            "traced": kind == TRACED_KIND,
            "steps": shown,
            "total": len(steps),
            "recorded": total,
            "empty": empty,
            "repeated": repeated,
            "start": steps[0]["place"] or steps[0]["symbol"],
            "start_place": steps[0]["place"],
            "end": steps[-1]["symbol"] or steps[-1]["place"],
            "file": places.file(fallback),
            "caveats": caveats,
        },
        "",
    )


def _function_flow(places: Places, finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The path to a function of the advisory, in the form of :func:`_flow`.
    The finding holds it, so it needs no evidence store."""
    found = function_match(finding)
    if not found or not found["path"]:
        return None
    steps: List[Dict[str, Any]] = [
        {
            "symbol": places.text(step["symbol"]),
            "place": places.place(step["file"], step["line"]) if step["file"] else "",
        }
        for step in found["path"]
    ]
    total = len(steps) + found["omitted"]
    head, tail = steps[:FIRST_STEPS], steps[-LAST_STEPS:]
    hidden = total - len(head) - len(tail)
    shown = [*head, {"gap": hidden}, *tail] if hidden > 0 else steps
    return {
        "id": "",
        "producer": "golem",
        "kind": "call graph path",
        "confidence": "",
        "traced": True,
        "steps": shown,
        "total": total,
        "recorded": total,
        "empty": 0,
        "repeated": 0,
        "start": steps[0]["place"] or steps[0]["symbol"],
        "start_place": steps[0]["place"],
        "end": steps[-1]["symbol"],
        "file": "",
        "caveats": [],
    }


def _sentence(flow: Dict[str, Any], package: str) -> str:
    """What the record holds, in one sentence."""
    count = flow["total"]
    if flow["traced"]:
        steps = f"a path of {count} step{'s' if count != 1 else ''}"
        ends = [f"from {flow['start']}"]
        if count > 1:
            ends.append(f"to {flow['end']}")
        sentence = f"{flow['producer']} traced {steps} {' '.join(ends)}"
        return sentence + (f" in {package}." if package else ".")
    uses = f"{count} use{'s' if count != 1 else ''}"
    where = f" in {flow['file']}" if flow["file"] else ""
    about = f" for {package}" if package else ""
    return (
        f"{flow['producer']} recorded {uses} in one function{where}{about}. These are what "
        "the function uses, not a traced path."
    )


def _without_flow(reach: str, reason: str, problem: str, unavailable: str) -> str:
    """Why a finding shows no path."""
    if reach in REACHED_VALUES:
        if unavailable:
            return f"Reached, but the recorded path cannot be shown. {unavailable}"
        return (
            f"Reached, but no path can be shown. {problem}"
            if problem
            else ("Reached, but no path was recorded.")
        )
    if reach == "unknown":
        return (
            "No path: an analyzer looked and did not observe this being reached. That does not "
            "show it is unreachable."
        )
    if reach in ("unlikely", "refuted"):
        return f"No path: reach was judged {reach}."
    return "No path: reach was not assessed" + (f" ({reason})." if reason else ".")


# --- axes and grade -------------------------------------------------------------------


def _axis_view(
    places: Places, name: str, document: Dict[str, Any], readable: bool, category: str
) -> Dict[str, Any]:
    value = _s(document.get("value")) or "not_assessed"
    evidence = _d(document.get("evidence"))
    items = _l(evidence.get("items"))
    named: List[str] = []
    for item in items:
        place = places.place(_d(item).get("file"), _d(item).get("line"))
        if place and place not in named and len(named) < MAX_PLACES:
            named.append(place)
    total = evidence.get("total") if isinstance(evidence.get("total"), int) else 0
    covered = sum(
        1 for item in items if places.place(_d(item).get("file"), _d(item).get("line")) in named
    )
    return {
        "name": name,
        "value": value,
        "meaning": meaning(category, name, value),
        "sources": [_s(source) for source in _l(document.get("sources")) if _s(source)],
        "count": total if readable else None,
        "places": named,
        "more": max(0, total - covered),
        "reason": _clip(scrub(document.get("notAssessed"))),
    }


def _grade_sentence(ctx: why.Context, exploitability: Dict[str, Any], memo: Dict[Any, Any]) -> str:
    """The rule that set the grade, what it accepts, and what a cap did."""
    grade = _s(exploitability.get("grade")) or "unassessed"
    rule_id = _s(exploitability.get("rule"))
    unassessed = [_s(a) for a in _l(exploitability.get("unassessed")) if _s(a) in AXES]
    if not rule_id:
        return f"Grade {grade}. The finding names no rule."
    if rule_id not in memo:
        memo[rule_id] = why.rule_document(ctx, rule_id)
    rule = _d(memo[rule_id])
    description = _s(rule.get("description"))
    if rule.get("kind") == "fixed":
        sentence = f"Grade {grade}, set by the fixed rule {rule_id}: {description}."
    elif not description:
        sentence = (
            f"Grade {grade}, set by rule {rule_id} of a rule table that is not available here."
        )
    else:
        accepts = " and ".join(
            f"{axis} {' or '.join(values)}" for axis, values in _d(rule.get("match")).items()
        )
        row = f"rule {rule_id} (row {rule.get('position')} of the rule table)"
        sentence = f"Grade {grade}, from {row}, which accepts " + (
            f"{accepts}." if accepts else "any axis values."
        )
    if unassessed and rule_id != "unassessed-cap":
        names = " and ".join(unassessed)
        sentence += (
            f" Because {names} {'was' if len(unassessed) == 1 else 'were'} not assessed, the "
            "grade cannot be higher than moderate."
        )
    return sentence


# --- the facts of a scan --------------------------------------------------------------


def _clean_manifest(manifest: Any) -> Dict[str, Any]:
    """The parts of a manifest :mod:`depscan.lib.why` reads, with every
    entry of the wrong shape left out."""
    doc = _d(manifest)
    stages = []
    for stage in _l(doc.get("stages")):
        if not isinstance(stage, dict):
            continue
        analyzers = [a for a in _l(stage.get("analyzers")) if isinstance(a, dict)]
        stages.append({**stage, "analyzers": analyzers})
    return {
        "stages": stages,
        "inputs": [item for item in _l(doc.get("inputs")) if isinstance(item, dict)],
        "sourceRoot": doc.get("sourceRoot"),
    }


def _store_problem(reports_dir: str) -> str:
    """Why the store of ``reports_dir`` cannot be read, or an empty string."""
    if not os.path.isfile(os.path.join(reports_dir, scan_directory.EVIDENCE_DB_FILE)):
        return _NO_STORE
    try:
        resolve_lib.open_store(reports_dir).close()
    except resolve_lib.StoreUnavailable as exc:
        if isinstance(exc.__cause__, NewerStoreError):
            return _NEWER_STORE
        if isinstance(exc.__cause__, OutdatedStoreError):
            return _OUTDATED_STORE
        return _BROKEN_STORE
    except (OSError, sqlite3.Error, ValueError):
        return _BROKEN_STORE
    return ""


def _collect(
    reports_dir: str, findings: List[Any], manifest: Dict[str, Any], problem: str
) -> Dict[str, Any]:
    result = SimpleNamespace(reports_dir=reports_dir, handle=None, manifest=manifest, findings=[])
    ctx = why.Context(result, limit=10)
    if problem:
        ctx.close()
    places = Places(reports_dir, manifest)
    memo: Dict[Any, Any] = {}
    rules: Dict[Any, Any] = {}
    flows: Dict[str, Tuple[Any, str]] = {}
    facts: Dict[int, Dict[str, Any]] = {}
    try:
        for index, entry in enumerate(findings):
            finding = _d(entry)
            exploitability = _d(finding.get("exploitability"))
            if not exploitability:
                continue
            components = [c for c in _l(finding.get("components")) if isinstance(c, str) and c]
            exploitability = {
                **exploitability,
                "axes": _d(exploitability.get("axes")),
                "sources": _d(exploitability.get("sources")),
                "witness": _s(exploitability.get("witness")),
            }
            category = _s(finding.get("category"))
            documents = why.axis_documents(
                ctx,
                {
                    "category": category,
                    "components": components,
                    "exploitability": exploitability,
                },
                [why.handles_comparable(c) for c in components],
                memo=memo,
            )
            # Records are looked up by package, so a finding that names none has
            # no count to state, which is not the same as a count of zero.
            readable = ctx.conn is not None and bool(components)
            axes = [_axis_view(places, axis, documents[axis], readable, category) for axis in AXES]
            absent = build_label(finding)
            if absent:
                axes[AXES.index("presence")]["meaning"] = _NOT_IN_BUILD_PRESENCE
                axes[AXES.index("reach")]["meaning"] = f"The module is {absent}."
            reach = axes[AXES.index("reach")]
            witness = _s(exploitability.get("witness"))
            flow, missing = None, ""
            if witness and reach["value"] in REACHED_VALUES and ctx.conn is not None:
                if witness not in flows:
                    flows[witness] = _flow(places, ctx.conn, witness)
                flow, missing = flows[witness]
            path = _function_flow(places, finding)
            if path:
                flow = path
                if (function_match(finding) or {}).get("match") == CALLEE:
                    axes[AXES.index("reach")]["meaning"] = _CALLEE_REACH
            package = markdown_report.package_label(components[0]) if components else ""
            facts[index] = {
                "flow": flow,
                "sentence": _clip(places.text(match_sentence(finding)))
                if path
                else _sentence(flow, package)
                if flow
                else f"No path: the module is {absent}."
                if absent
                else _without_flow(reach["value"], reach["reason"], missing, problem),
                "axes": axes,
                "grade": _grade_sentence(ctx, exploitability, rules),
            }
    finally:
        ctx.close()
    return {"available": not problem, "reason": problem, "findings": facts}


def evidence_facts(
    reports_dir: Optional[str], findings: Any, *, manifest: Any = None
) -> Dict[str, Any]:
    """What the page shows from the evidence store of one scan.

    ``findings`` is the list the page renders; the answer is keyed by the
    position of each graded finding in it. ``available`` is False, with a
    sentence in ``reason``, when the store cannot be read; the axis meanings
    and the grade sentences are filled either way.
    """
    directory = str(reports_dir or "")
    finding_list = _l(findings)
    cleaned = _clean_manifest(manifest)
    problem = _store_problem(directory) if os.path.isdir(directory) else _NO_STORE
    try:
        return _collect(directory, finding_list, cleaned, problem)
    except sqlite3.Error:
        # A store that opens and then fails a query is a broken one.
        return _collect(directory, finding_list, cleaned, _BROKEN_STORE)
