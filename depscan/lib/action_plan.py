"""The "What to do next" plan of the HTML report.

:func:`build_action_plan` turns the documents a scan saves, the findings
list, the focus document, the gate result and the manifest, into plain
values the page template renders: a status word, the ordered steps, and the
short lists shown around them. Nothing here produces markup, and every
sentence is built around a value one of the documents holds.

The documents are read the way :mod:`depscan.lib.html_report` reads them:
any field may be missing or hold the wrong type, and a malformed entry is
skipped or shown with less detail rather than raising.

The ``next`` commands of the focus document are never read, because they
carry the absolute path of the scan directory.
"""

import re
from typing import Any, Dict, List, Optional
from urllib.parse import unquote

from analysis_lib.findings.decisions import _split_purl, finding_intelligence_signals
from analysis_lib.function_reach import match_label, function_match
from analysis_lib.go_build import build_label
from analysis_lib.notices import REPLACE_ADVICE
from depscan.lib import focus as focus_lib
from depscan.lib import markdown_report
from depscan.lib.verdict_words import beyond_limit

#: Most steps added for findings that fail the gate and are not in focus.
#: Steps for findings in focus are never cut.
MAX_GATE_STEPS = 10
#: Most findings listed by name in one step.
MAX_STEP_FINDINGS = 10
#: Most upgrades listed under "when convenient".
MAX_LATER_UPGRADES = 10
#: Most other advisories named at one target.
MAX_OTHER_ADVISORIES = 5
#: Most direct parents named in one step.
MAX_PARENTS = 5

#: The target check states of a remedy cluster, in words.
CHECK_WORDS = {
    "verified": "Target verified against the database",
    "moved": "The database check moved the target to a later version",
    "still-affected": "The database still matches the target",
    "unverified": "Target not verified against the database",
    "not-checked": "Target not checked against the database",
}

NO_FIX_SENTENCE = (
    "No fixed version yet: review whether the code is affected, and record the decision"
)

#: A finding id that can stand in a shell command without quoting.
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9:._-]*\Z")


def _d(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _l(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _s(value: Any) -> str:
    return str(value).strip() if value is not None else ""


def _n(value: Any) -> int:
    """``value`` when it is a count, else 0."""
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return 0


def _strings(value: Any) -> List[str]:
    return [_s(item) for item in _l(value) if _s(item)]


def _unique(values: List[str]) -> List[str]:
    return list(dict.fromkeys(value for value in values if value))


def is_copyable(command: str) -> bool:
    """Whether the page may offer to copy ``command``. A control character,
    a newline above all, can run a pasted command before it is read."""
    return bool(command) and command.isprintable()


def why_command(finding_id: str) -> str:
    """``depscan why`` for a finding, or nothing when the id could not be
    typed into a shell as it is."""
    return f"depscan why {finding_id}" if _SAFE_ID.match(finding_id) else ""


def package_name(purl: Any) -> Dict[str, str]:
    """The name of a package as a step title writes it, its full name and
    its version. A Maven title drops the group; the full name keeps it."""
    text = _s(purl)
    if not text:
        return {"short": "", "full": "", "version": ""}
    label = markdown_report.package_label(text)
    bare = text.split("?", 1)[0].split("#", 1)[0]
    head, at, version = bare.rpartition("@")
    version = unquote(version) if at and "/" in head else ""
    full = label
    if version and full.endswith(" " + version):
        full = full[: -len(version) - 1]
    short = full
    if text.startswith("pkg:maven/") and "/" in short:
        short = short.rsplit("/", 1)[1]
    return {"short": short or full, "full": full, "version": version}


#: The single ``:`` that ends the name in an analyzer's full function name,
#: before the signature; the ``::`` of a qualified name is not one.
_SIGNATURE_START = re.compile(r"(?<!:):(?!:)")


def finding_place(finding: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """Where a finding's first location is, ``file:line`` or the binary and
    its offset, with the function, or None when it records neither. All of
    it is text from the scanned project."""
    location = next((entry for entry in _l(finding.get("locations")) if _d(entry)), {})
    where = _s(location.get("file"))
    line = location.get("line")
    if where and _n(line):
        where = f"{where}:{line}"
    if not where:
        where = _s(location.get("binary"))
        offset = location.get("offset")
        if where and isinstance(offset, int) and not isinstance(offset, bool):
            where = f"{where} offset {offset}"
    function = _SIGNATURE_START.split(_s(location.get("function")), maxsplit=1)[0]
    if not where and not function:
        return None
    return {"where": where, "function": function}


def _place_of(finding: Dict[str, Any], category: str, components: List[str]):
    """The place a step names for a finding: a defect in code, or anything
    else that no package name identifies."""
    if category == "memory-safety" or not components:
        return finding_place(finding)
    return None


def _signals(
    reach: str, intelligence: List[str], build: str = "", function: str = ""
) -> List[Dict[str, str]]:
    """The "why" chips of one finding. The words for known exploitation,
    a proof of concept and reachability are the Markdown summary's.
    ``build`` is the label of a Go module that is not in the build, and
    ``function`` that of a path to the vulnerable function."""
    item = {"reasons": {"reach": reach, "intelligence": intelligence, "function": function}}
    words = markdown_report._signals(item)
    if "known-exploits" in intelligence and "public exploit" not in words:
        words.append("public exploit")
    chips = [{"text": word, "kind": "hot"} for word in words]
    if build:
        chips.append({"text": build, "kind": "info"})
    for token in intelligence:
        if token.startswith("epss:"):
            chips.append({"text": "EPSS " + token[len("epss:") :], "kind": "info"})
    return chips


class _Index:
    """The findings of the findings file, by id, with their place on the
    page (``finding-N`` is the position in the file)."""

    def __init__(self, findings: List[Any]):
        self.by_id: Dict[str, List[int]] = {}
        self.findings = findings
        for position, finding in enumerate(findings):
            fid = _s(_d(finding).get("id"))
            if fid:
                self.by_id.setdefault(fid, []).append(position)

    def position(self, fid: str, components: List[str]) -> Optional[int]:
        places = self.by_id.get(fid, [])
        for place in places:
            if _strings(_d(self.findings[place]).get("components")) == components:
                return place
        return places[0] if places else None


def _entry_from_item(item: Dict[str, Any], index: _Index) -> Dict[str, Any]:
    """One finding of the focus set, as the plan reads it."""
    reasons = _d(item.get("reasons"))
    fix = _d(reasons.get("fix"))
    fid = _s(item.get("id"))
    components = _strings(item.get("components"))
    position = index.position(fid, components)
    finding = _d(index.findings[position]) if position is not None else {}
    category = _s(item.get("category")) or _s(finding.get("category"))
    return {
        "id": fid,
        "rule": _s(item.get("rule")) or _s(finding.get("rule")),
        "title": _s(item.get("title")) or _s(finding.get("title")),
        "severity": _s(item.get("severity")) or _s(finding.get("severity")) or "unknown",
        "category": category,
        "components": components,
        "projects": _strings(item.get("projects")),
        "cluster_id": _s(item.get("clusterId")),
        "target": markdown_report.target_label(fix),
        "recommendation": _s(fix.get("recommendation")),
        "fixed_versions": _strings(fix.get("fixedVersions")),
        "malware": category == "malware" or _s(reasons.get("focusRule")) == "malicious-package",
        "signals": _signals(
            _s(reasons.get("reach")),
            _strings(reasons.get("intelligence")),
            build_label(finding),
            match_label(finding),
        ),
        "function_match": bool(function_match(finding)),
        "dom_id": f"finding-{position}" if position is not None else "",
        "place": _place_of(finding, category, components),
        "in_focus": True,
        "stands_for": markdown_report.behind_words(item) if _d(item.get("standsFor")) else "",
    }


def _entry_from_finding(position: int, finding: Dict[str, Any], cluster_id: str) -> Dict[str, Any]:
    """One finding that fails the gate without being in focus."""
    fix = _d(finding.get("fix"))
    category = _s(finding.get("category"))
    reach = _s(_d(_d(finding.get("exploitability")).get("axes")).get("reach"))
    return {
        "id": _s(finding.get("id")),
        "rule": _s(finding.get("rule")),
        "title": _s(finding.get("title")),
        "severity": _s(finding.get("severity")) or "unknown",
        "category": category,
        "components": _strings(finding.get("components")),
        "projects": [],
        "cluster_id": cluster_id,
        "target": "",
        "recommendation": _s(fix.get("recommendation")),
        "fixed_versions": _strings(fix.get("fixed_versions")),
        "malware": category == "malware",
        "signals": _signals(
            reach,
            finding_intelligence_signals(finding),
            build_label(finding),
            match_label(finding),
        ),
        "function_match": bool(function_match(finding)),
        "dom_id": f"finding-{position}",
        "place": _place_of(finding, category, _strings(finding.get("components"))),
        "in_focus": False,
    }


def _package_base(purl: str) -> str:
    """A purl without version, qualifiers and percent-escapes, to compare a
    finding's component with a cluster's package. The ``@`` of an npm scope
    marks no version."""
    return _split_purl(purl)[0].lower()


def _cluster_of_finding(finding: Dict[str, Any], clusters: Dict[str, Dict[str, Any]]) -> str:
    """The cluster whose upgrade fixes ``finding``, or an empty string.

    A cluster names only the first few findings it resolves. Another
    finding of its package is fixed by it when the finding carries the
    cluster's own recommendation, which the scan writes into it, or names a
    target of the cluster as a fixed version or as its replacement.
    """
    fid = _s(finding.get("id"))
    bases = {_package_base(c) for c in _strings(finding.get("components"))}
    fix = _d(finding.get("fix"))
    said = {_s(fix.get("recommendation"))} - {""}
    fixed = set(_strings(fix.get("fixed_versions")))
    if _d(fix.get("replacement")):
        fixed = {markdown_report.target_label(fix)}
    for cid, cluster in clusters.items():
        if fid in _strings(cluster.get("resolves")):
            return cid
        if _package_base(_s(cluster.get("package"))) not in bases:
            continue
        targets = [_d(target) for target in _l(cluster.get("targets"))]
        if said & {_s(source.get("recommendation")) for source in (cluster, *targets)}:
            return cid
        if fixed & {markdown_report.target_label(target) for target in targets}:
            return cid
    return ""


def _unresolved_ids(cluster: Dict[str, Any]) -> Dict[str, str]:
    """The finding ids of a cluster no upgrade fixes, with the reason."""
    out = {}
    for entry in _l(cluster.get("unresolved")):
        fid = _s(_d(entry).get("id"))
        if fid:
            out[fid] = _s(_d(entry).get("reason"))
    return out


def _applicable_targets(
    cluster: Dict[str, Any], entries: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """The targets of ``cluster`` that concern ``entries``: those whose
    version the entries name and that start from a version they are on."""
    targets = [t for t in _l(cluster.get("targets")) if isinstance(t, dict)]
    wanted = {e["target"] for e in entries if e["target"]}
    in_use = {package_name(c)["version"] for e in entries for c in e["components"]} - {""}
    by_version = [t for t in targets if markdown_report.target_label(t) in wanted]
    pool = by_version or targets
    by_origin = [t for t in pool if in_use.intersection(_strings(t.get("fromVersions")))]
    return by_origin or pool


def _change(cluster: Dict[str, Any], target: Dict[str, Any]) -> Dict[str, Any]:
    """One upgrade line. A value the target does not carry is the
    cluster's, as the remedy table shows it."""
    command = _s(target.get("upgradeCommand")) or _s(cluster.get("upgradeCommand"))
    check = _s(target.get("targetCheck")) or _s(cluster.get("targetCheck"))
    note = ""
    if check and check != "verified":
        note = _s(target.get("targetCheckNote")) or _s(cluster.get("targetCheckNote"))
    warned = set(_strings(target.get("newAdvisoriesAtTarget")))
    others = [a for a in _strings(target.get("otherAdvisoriesAtTarget")) if a not in warned]
    major = target.get("crossesMajor")
    if major is None:
        major = cluster.get("crossesMajor")
    return {
        "from": ", ".join(_strings(target.get("fromVersions"))),
        "to": markdown_report.target_label(target) or _s(cluster.get("targetVersion")),
        # The target is the package's new name.
        "replaces": bool(_d(target.get("replacement"))),
        # The package is the scanned project itself.
        "project": target.get("scannedProject") is True,
        "command": command,
        "copyable": is_copyable(command),
        "note": _s(target.get("upgradeNote")),
        "major": major in (True, "yes"),
        "check": check,
        "check_words": CHECK_WORDS.get(check) or (f"Target check: {check}" if check else ""),
        "check_note": note,
        "warning": _s(target.get("targetWarning")),
        "others": others[:MAX_OTHER_ADVISORIES],
        "others_more": max(0, len(others) - MAX_OTHER_ADVISORIES),
    }


def _plain_action(entry: Dict[str, Any], name: str) -> Dict[str, Any]:
    """Title and note of one finding no upgrade of a cluster covers."""
    if entry["recommendation"]:
        verb = "Replace" if entry["recommendation"].startswith(REPLACE_ADVICE) else "Fix"
        return {
            "kind": "fix",
            "title": f"{verb} {name}" if name else f"Fix: {entry['title'] or entry['rule']}",
            "note": entry["recommendation"],
        }
    versions = entry["fixed_versions"]
    if versions:
        if len(versions) == 1:
            title = f"Upgrade {name or 'the component'} to {versions[0]}"
            return {"kind": "upgrade", "title": title, "note": ""}
        return {
            "kind": "upgrade",
            "title": f"Upgrade {name or 'the component'} to a fixed version",
            "note": "Fixed versions: " + ", ".join(versions),
        }
    if entry["category"] == "vulnerability":
        title = f"Review {name}" if name else f"Review: {entry['title'] or entry['rule']}"
        return {"kind": "review", "title": title, "note": NO_FIX_SENTENCE}
    return {
        "kind": "review",
        "title": f"Review: {entry['title'] or entry['rule'] or name or 'finding'}",
        "note": "",
    }


def _step(
    entries: List[Dict[str, Any]],
    cluster: Dict[str, Any],
    gate_ids: set,
    reached_from: Dict[str, str],
) -> Dict[str, Any]:
    """One step for the findings of one package."""
    first = entries[0]
    component = first["components"][0] if first["components"] else ""
    name = package_name(_s(cluster.get("package")) or component)
    unresolved = _unresolved_ids(cluster)
    has_targets = any(isinstance(t, dict) for t in _l(cluster.get("targets")))
    malware = any(e["malware"] for e in entries)
    # What the package bundles has no upgrade of its own, unless the scan names
    # one. The document lists only the first few unresolved findings.
    bundled = [
        e for e in entries if not e["target"] and markdown_report.shipping_package(e, cluster)
    ]
    covered = [
        e for e in entries if has_targets and e["id"] not in unresolved and e not in bundled
    ]
    changes: List[Dict[str, Any]] = []
    notes: List[str] = []

    if malware:
        kind = "remove"
        title = f"Remove {name['short'] or first['title'] or first['rule']}"
        covered = []
    elif covered:
        kind = "upgrade"
        changes = [_change(cluster, t) for t in _applicable_targets(cluster, covered)]
        shown = set()
        for change in changes:
            # One command serves every line that repeats it.
            if change["command"] in shown:
                change["command"] = ""
                change["copyable"] = False
            elif change["command"]:
                shown.add(change["command"])
        title = f"Upgrade {name['short'] or 'the component'}"
        if len(changes) == 1 and changes[0]["replaces"]:
            old = f"{name['short']} {changes[0]['from']}".strip()
            title = f"Replace {old} with {changes[0]['to']}"
            if changes[0]["project"]:
                title = f"Move the scanned project, {old}, to {changes[0]['to']}"
        elif len(changes) == 1 and changes[0]["project"]:
            old = f"{name['short']} {changes[0]['from']}".strip()
            title = f"Move the scanned project, {old}, to {changes[0]['to']}"
        elif len(changes) == 1:
            if changes[0]["from"]:
                title += f" from {changes[0]['from']}"
            if changes[0]["to"]:
                title += f" to {changes[0]['to']}"
        for entry in entries:
            if entry["id"] in unresolved and entry not in bundled:
                reason = unresolved[entry["id"]]
                notes.append(
                    f"Not fixed by this upgrade: {entry['rule'] or entry['title']}"
                    + (f" ({reason})" if reason else "")
                )
    elif bundled:
        kind = "upgrade"
        title = f"Update {name['short']}, which bundles vulnerable components"
    else:
        actions = [_plain_action(e, name["short"]) for e in entries]
        kind, title = actions[0]["kind"], actions[0]["title"]
        for action, entry in zip(actions, entries):
            note = action["note"]
            if action["title"] != title and not note:
                note = action["title"]
            elif not note and entry["id"] in unresolved:
                note = unresolved[entry["id"]]
            notes.append(note)

    transitive = None
    if covered and (
        _s(cluster.get("dependencyType")) == "transitive"
        or any(
            _s(t.get("dependencyType")) == "transitive"
            for t in _l(cluster.get("targets"))
            if isinstance(t, dict)
        )
    ):
        parents = _unique(
            [
                markdown_report.package_label(_d(p).get("purl"))
                for p in _l(cluster.get("directParents"))
                if _s(_d(p).get("purl"))
            ]
        )
        total = max(_n(cluster.get("directParentsTotal")), len(parents))
        transitive = {
            "parents": parents[:MAX_PARENTS],
            "more": max(0, total - MAX_PARENTS),
            "action": _s(cluster.get("recommendation")),
            "note": _s(cluster.get("transitiveNote")),
        }

    if transitive:
        # The action is the cluster's recommendation, which ends with the
        # warnings, so the lines below it leave them out.
        action = _s(cluster.get("recommendation"))
        for change in changes:
            if change["warning"] and change["warning"] in action:
                change["warning"] = ""
    elif _s(cluster.get("renameNote")) and not malware:
        notes.append(_s(cluster.get("renameNote")))
    if bundled and not malware:
        notes.append(_s(cluster.get("adviceNote")))

    chips: List[Dict[str, str]] = []
    if any(e["id"] in gate_ids for e in entries):
        chips.append({"text": "fails the policy gate", "kind": "gate"})
    for entry in entries:
        chips.extend(entry["signals"])
    chips = list({chip["text"]: chip for chip in chips}.values())
    if any(chip["text"] == "reachable" for chip in chips) or any(
        entry["function_match"] for entry in entries
    ):
        chips = [chip for chip in chips if chip["text"] != "likely reachable"]

    projects = _unique([p for e in entries for p in e["projects"]])
    resolves = _n(cluster.get("resolvesCount")) if covered else 0
    unresolved_count = _n(cluster.get("unresolvedCount"))
    return {
        "kind": kind,
        "title": title,
        # A full name that only repeats the title's is left out.
        "package": name["full"] if name["full"] != name["short"] else "",
        "place": first["place"],
        "projects": projects,
        "chips": chips,
        "major": any(change["major"] for change in changes),
        "changes": changes,
        "notes": _unique(notes),
        "transitive": transitive,
        "findings": entries[:MAX_STEP_FINDINGS],
        "findings_more": max(0, len(entries) - MAX_STEP_FINDINGS),
        "resolves": resolves,
        "resolves_others": resolves > len(entries),
        "unresolved_count": unresolved_count if covered else 0,
        "gate_only": not any(e["in_focus"] for e in entries),
        "reached": next(
            (
                {"place": _s(reached_from[e["dom_id"]]), "dom_id": e["dom_id"]}
                for e in entries
                if _s(reached_from.get(e["dom_id"]))
            ),
            None,
        ),
    }


def _group_key(entry: Dict[str, Any], clusters: Dict[str, Dict[str, Any]]) -> str:
    if entry["cluster_id"] in clusters and not entry["malware"]:
        return "cluster:" + entry["cluster_id"]
    if entry["components"]:
        return "component:" + entry["components"][0]
    return "finding:" + (entry["id"] or entry["dom_id"] or entry["title"])


def _gaps(verdict: Dict[str, Any], manifest: Dict[str, Any], expectations: Dict, findings: List):
    """Everything the documents say was not assessed."""
    stages = []
    for gap in _l(verdict.get("notAssessedStages")):
        entry = _d(gap)
        label = _s(entry.get("stage")) or "stage"
        if _s(entry.get("projectType")):
            label += f"/{_s(entry.get('projectType'))}"
        if _s(entry.get("analyzer")):
            label += f" ({_s(entry.get('analyzer'))})"
        stages.append({"label": label, "reason": _s(entry.get("reason"))})
    coverage = _d(_d(manifest.get("database")).get("coverage"))
    recorded = len(_l(coverage.get("notAssessedComponents"))) + sum(
        len(_l(_d(entry).get("components"))) for entry in _l(coverage.get("uncoveredTypes"))
    )
    summary = _d(expectations.get("summary"))
    counts = {
        "stages": max(_n(verdict.get("notAssessedStagesTotal")), len(stages)),
        "findings": _n(verdict.get("notAssessedFindings")),
        "components": max(_n(verdict.get("notAssessedComponents")), recorded),
        "checks": max(_n(summary.get("notEvaluated")), _n(summary.get("requireNotAssessed"))),
        "entries": sum(1 for finding in findings if not isinstance(finding, dict)),
    }
    words = (
        (
            "stages",
            "analysis step did not run or was incomplete",
            "analysis steps did not run or were incomplete",
        ),
        ("findings", "finding could not be assessed", "findings could not be assessed"),
        ("components", "component was not assessed", "components were not assessed"),
        ("checks", "policy check was not evaluated", "policy checks were not evaluated"),
        (
            "entries",
            "findings-file entry could not be read",
            "findings-file entries could not be read",
        ),
    )
    return {
        "total": sum(counts.values()),
        "lines": [
            f"{counts[k]} {one if counts[k] == 1 else many}" for k, one, many in words if counts[k]
        ],
        "stages": stages,
    }


def status_word(
    *, present: bool, exit_code: Optional[int], focus_count: int, gaps: int
) -> Dict[str, str]:
    """The one word of the verdict. The first case that applies wins, and
    nothing reads as fine when something was not assessed."""
    if not present:
        return {"key": "unavailable", "word": "Verdict not available", "icon": "\u2013"}
    if exit_code:
        return {"key": "failed", "word": "Policy gate failed", "icon": "\u2715"}
    if focus_count > 0:
        return {"key": "action", "word": "Action needed", "icon": "!"}
    if gaps:
        return {"key": "incomplete", "word": "Nothing urgent, coverage incomplete", "icon": "?"}
    return {"key": "clear", "word": "No action needed", "icon": "\u2713"}


def _gaps_without_focus(manifest: Dict[str, Any], findings: List[Any]):
    """What the manifest and the findings say was not assessed, shaped like
    the verdict's fields, or None when there is no manifest to read."""
    if not (_l(manifest.get("stages")) or _l(manifest.get("analyzers"))):
        return None
    try:
        return focus_lib.manifest_not_assessed(manifest, [f for f in findings if _d(f)])
    except (AttributeError, TypeError, ValueError):
        # A manifest of the wrong shape states nothing that can be counted.
        return None


def build_action_plan(
    *,
    findings: Any,
    focus: Any = None,
    expectations: Any = None,
    manifest: Any = None,
    gate: Any = None,
    reached_from: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """The plan as plain values.

    ``gate`` is the gate status and exit code the page shows
    (``{"status": ..., "exitCode": ...}``); without it the focus document's
    verdict is read. ``reached_from`` maps a finding's page id to the place
    its traced path starts; a step holding such a finding names it.
    """
    finding_list = _l(findings)
    doc = _d(focus)
    verdict = _d(doc.get("verdict"))
    result = _d(expectations)
    gate_doc = _d(gate) if gate is not None else _d(verdict.get("gate"))
    exit_code = gate_doc.get("exit_code", gate_doc.get("exitCode"))
    exit_code = exit_code if isinstance(exit_code, int) else None

    clusters: Dict[str, Dict[str, Any]] = {}
    cluster_dom: Dict[str, str] = {}
    for position, raw in enumerate(_l(doc.get("clusters")), start=1):
        cluster = _d(raw)
        cid = _s(cluster.get("id"))
        if not cid or cid in clusters:
            continue
        clusters[cid] = cluster
        cluster_dom[cid] = f"cluster-{position}"

    failed_entries = []
    gate_finding_ids: List[str] = []
    for raw in _l(result.get("results")):
        entry = _d(raw)
        status = _s(entry.get("status"))
        if status not in ("fail", "not-assessed"):
            continue
        failed_entries.append(
            {
                "id": _s(entry.get("id")) or "-",
                "status": status,
                "description": _s(entry.get("description")),
                "reason": _s(entry.get("reason")),
            }
        )
        if status == "fail":
            gate_finding_ids.extend(_strings(entry.get("findings")))
    gate_finding_ids = _unique(gate_finding_ids)
    gate_ids = set(gate_finding_ids)

    index = _Index(finding_list)
    items = [item for item in _l(doc.get("items")) if isinstance(item, dict)]
    items.sort(key=lambda i: _n(i.get("position")) or len(items) + 1)
    groups: Dict[str, List[Dict[str, Any]]] = {}
    covered_ids = set()
    for item in items:
        entry = _entry_from_item(item, index)
        groups.setdefault(_group_key(entry, clusters), []).append(entry)
        covered_ids.add(entry["id"])

    focus_keys = set(groups)
    gate_keys: List[str] = []
    for fid in gate_finding_ids:
        if fid in covered_ids:
            continue
        for position in index.by_id.get(fid, []):
            finding = _d(finding_list[position])
            entry = _entry_from_finding(position, finding, _cluster_of_finding(finding, clusters))
            key = _group_key(entry, clusters)
            if key not in groups:
                gate_keys.append(key)
                groups[key] = []
            groups[key].append(entry)

    kept = [key for key in groups if key in focus_keys] + gate_keys[:MAX_GATE_STEPS]
    steps = []
    used_clusters = set()
    for number, key in enumerate(kept, start=1):
        entries = groups[key]
        cid = key[len("cluster:") :] if key.startswith("cluster:") else ""
        used_clusters.add(cid)
        step = _step(entries, clusters.get(cid, {}), gate_ids, _d(reached_from))
        step["number"] = number
        step["cluster_dom_id"] = cluster_dom.get(cid, "")
        steps.append(step)

    later = []
    for cid, cluster in clusters.items():
        if cid in used_clusters or cluster.get("inFocus") is True:
            continue
        for target in _l(cluster.get("targets")):
            if not isinstance(target, dict):
                continue
            change = _change(cluster, target)
            change["package"] = package_name(cluster.get("package"))["short"]
            change["dom_id"] = cluster_dom[cid]
            later.append(change)

    triage = _d(result.get("triage"))
    focus_count = _n(verdict.get("focusCount"))
    stated = None if doc else _gaps_without_focus(_d(manifest), finding_list)
    gaps = _gaps(stated or verdict, _d(manifest), result, finding_list)
    # Without a focus document only a count the manifest states is shown: an
    # empty one would claim a coverage nothing has measured.
    gaps["known"] = bool(doc) or bool(stated and gaps["total"])
    gate_failed = bool(exit_code)
    return {
        "status": status_word(
            present=bool(doc), exit_code=exit_code, focus_count=focus_count, gaps=gaps["total"]
        ),
        "gate_failed": gate_failed,
        "failed_entries": failed_entries if gate_failed else [],
        "steps": steps,
        "gate_more": max(0, len(gate_keys) - MAX_GATE_STEPS),
        "more_candidates": beyond_limit(verdict),
        "later": later[:MAX_LATER_UPGRADES],
        "later_more": max(0, len(later) - MAX_LATER_UPGRADES),
        "expired": len(_l(triage.get("expired"))),
        "proposals": len(_l(triage.get("proposals"))),
        "gaps": gaps,
    }
