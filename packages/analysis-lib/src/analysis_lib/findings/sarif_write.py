"""The SARIF 2.1.0 document built from the findings of a scan.

Every finding category dep-scan reports becomes results and rules here, one
rule per distinct rule id across the findings - the advisory id of a
vulnerability, the cdx-audit rule of a supply-chain finding, the blint check
of a binary-hardening one - so code scanning sees supply-chain and binary
findings beside vulnerabilities, which the retired templates never showed.

The numbers that shape this writer are GitHub code scanning's documented
upload limits (SARIF support for code scanning,
https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning):
at most 20 runs per file and 25,000 results or rules per run; a file over
10 MB gzipped is rejected; a result over 1,000 thread flow locations keeps
only the most important 1,000, and more than 10,000 is rejected; at most 20
tags per rule are used. The writer caps thread flow locations, tags and
results per run below those numbers and splits into several runs and files
when a scan exceeds them, so an upload is never refused for size. A file's
size is judged by the sum of its runs' gzipped sizes, which overestimates
the gzipped size of the file they make together, so a packed file never
crosses the cap.

Locations are relative to ``%SRCROOT%``, declared through
``originalUriBaseIds``. A finding with no source location points at the
manifest or binary that declares it, or at the scan root's manifest with
the reason in the location message.
"""

import gzip
import json
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence
from urllib.parse import quote

from analysis_lib.findings.decisions import SUPPRESSING_STATES
from analysis_lib.purls import comparable_purl

#: SARIF 2.1.0, the only version GitHub code scanning reads.
SARIF_VERSION = "2.1.0"

#: The schema the document validates against; vendored under
#: ``contrib/schemas`` with its source URL and SHA-256.
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

#: The uriBaseId every artifact location is relative to.
SRCROOT = "%SRCROOT%"

#: The key under which a result's partial fingerprint carries the finding
#: id. The id is the line-free ``dsf1`` fingerprint, so the key stays
#: stable across releases by construction.
FINGERPRINT_KEY = "dsf1/findingId"

#: GitHub code scanning's documented limits; see the module docstring.
MAX_RESULTS_PER_RUN = 25_000
MAX_RULES_PER_RUN = 25_000
MAX_RUNS_PER_FILE = 20
MAX_THREAD_FLOW_LOCATIONS = 1_000
MAX_LOCATIONS_PER_RESULT = 1_000
MAX_TAGS_PER_RULE = 20

#: The upload size the docs name, for the caller's report: 10 MB gzipped.
MAX_UPLOAD_BYTES = 10 * 1024 * 1024

#: The SARIF level of each severity a finding may carry. ``none`` is a
#: level of its own in SARIF: the rule fired, and the level says nothing
#: louder than that.
_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
    "none": "none",
    "unknown": "none",
}

#: The severity a rule defaults to when its findings disagree: the most
#: severe one among them, in this order.
_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "none", "unknown")

#: The dep-scan documentation page of each rule family that has one. A
#: vulnerability rule links the advisory itself.
_RULE_HELP_URIS = {
    "supply-chain": "https://depscan.readthedocs.io/targets/supply-chain/",
    "binary-hardening": "https://depscan.readthedocs.io/targets/binaries/",
    "memory-safety": "https://depscan.readthedocs.io/targets/memory-safety/",
    "mobile": "https://depscan.readthedocs.io/targets/mobile-apps/",
}

#: The next step a rule family names when the finding carries no fix.
_CATEGORY_ACTION = {
    "vulnerability": "Upgrade the package to a version the advisory names as unaffected.",
    "malware": "Remove the package and review everything it had access to.",
    "supply-chain": "Review the finding on the package and pin, update or replace it.",
    "binary-hardening": "Rebuild the binary with the hardening option the check names.",
    "memory-safety": "Review the unsafe code the finding names.",
}


def _severity_of(finding: Mapping[str, Any]) -> str:
    severity = str(finding.get("severity") or "").strip().lower()
    return severity if severity in _SEVERITY_ORDER else "unknown"


def _level_of(severity: str) -> str:
    return _LEVELS.get(severity, "none")


def _fix_action(finding: Mapping[str, Any], advisory: Optional[Mapping[str, Any]]) -> str:
    """What to do about the finding: the advisory's recommendation, the
    finding's own fix, or the category's next step."""
    fix = finding.get("fix")
    if isinstance(fix, dict):
        recommendation = fix.get("recommendation")
        if recommendation:
            return str(recommendation)
        fixed = fix.get("fixed_versions")
        if fixed:
            return (
                "Update to "
                + ", ".join(str(version) for version in fixed)
                + " to resolve the finding."
            )
    if advisory is not None and advisory.get("recommendation"):
        return str(advisory["recommendation"])
    return _CATEGORY_ACTION.get(str(finding.get("category") or ""), "Review the finding.")


def _advisory_url(advisory: Optional[Mapping[str, Any]]) -> Optional[str]:
    """The link a vulnerability rule's help points at: the advisory's
    source page, else its first advisory link."""
    if advisory is None:
        return None
    source = advisory.get("source")
    if isinstance(source, Mapping) and source.get("url"):
        return str(source["url"])
    for reference in advisory.get("references") or []:
        if isinstance(reference, Mapping) and reference.get("url"):
            return str(reference["url"])
    for link in advisory.get("advisories") or []:
        if isinstance(link, Mapping) and link.get("url"):
            return str(link["url"])
    return None


def _rule_text(finding: Mapping[str, Any], advisory: Optional[Mapping[str, Any]]) -> str:
    """The advisory prose a rule describes itself with, or the finding's
    title when the rule is one of dep-scan's own."""
    for key in ("description", "detail"):
        if advisory is not None and advisory.get(key):
            return str(advisory[key])
    return str(finding.get("title") or finding.get("rule") or "")


def _uri(path: str) -> str:
    """A path as a URI path: forward slashes, percent-encoded."""
    text = str(path).replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return quote(text, safe="/:@&=+$,")


def _artifact(path: str) -> Dict[str, Any]:
    return {"uri": _uri(path), "uriBaseId": SRCROOT}


def _line_number(value: Any) -> Optional[int]:
    """A location's line as SARIF wants it: a positive integer, or None for
    anything else a hand-saved finding might carry, so one malformed line
    cannot take the whole write down."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def _physical_location(path: str, line: Any = None, binary: Optional[str] = None):
    location: Dict[str, Any] = {"artifactLocation": _artifact(binary or path)}
    number = _line_number(line)
    if binary is None and number:
        location["region"] = {"startLine": number}
    return {"physicalLocation": location}


def result_locations(
    finding: Mapping[str, Any],
    declaring: Mapping[str, List[str]],
) -> List[Dict[str, Any]]:
    """The physical locations of one result, capped at GitHub's per-result
    limit.

    A source or binary location the finding carries comes first. A
    vulnerability finding points at the manifest or lockfile that declares
    its component. One with nothing to point at names the scan root's
    manifest, and the location message says why, so a result never looks
    like it points at code."""
    locations: List[Dict[str, Any]] = []
    for location in finding.get("locations") or []:
        if not isinstance(location, Mapping):
            continue
        if location.get("binary"):
            locations.append(_physical_location("", binary=str(location["binary"])))
        elif location.get("file"):
            locations.append(_physical_location(str(location["file"]), line=location.get("line")))
        if len(locations) >= MAX_LOCATIONS_PER_RESULT:
            return locations[:MAX_LOCATIONS_PER_RESULT]
    if not locations:
        declared: List[str] = []
        for component in finding.get("components") or []:
            for path in declaring.get(comparable_purl(str(component)), []):
                if path not in declared:
                    declared.append(path)
        for path in declared:
            locations.append(
                {
                    "physicalLocation": {"artifactLocation": _artifact(path)},
                    "message": {"text": "The manifest that declares the affected package."},
                }
            )
            if len(locations) >= MAX_LOCATIONS_PER_RESULT:
                break
    if not locations:
        locations.append(
            {
                "physicalLocation": {"artifactLocation": _artifact("depscan.manifest.json")},
                "message": {
                    "text": "No source, manifest or binary location is recorded "
                    "for this finding; the scan manifest is the closest thing "
                    "to point at."
                },
            }
        )
    return locations[:MAX_LOCATIONS_PER_RESULT]


def _suppressions(finding: Mapping[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """The suppression of a result whose decision suppresses it, with the
    justification and the person who entered it. An expired decision
    suppresses nothing anywhere else, so it suppresses nothing here."""
    triage = finding.get("triage")
    if not isinstance(triage, Mapping) or triage.get("state") not in SUPPRESSING_STATES:
        return None
    from analysis_lib.findings.decisions import is_expired

    if is_expired(str(triage.get("expires") or "")):
        return None
    parts = [part for part in (triage.get("detail"), triage.get("justification")) if part]
    author = triage.get("author") or triage.get("approver") or triage.get("proposed_by")
    suppression: Dict[str, Any] = {
        "kind": "external",
        "status": "accepted",
        "justification": "; ".join(str(part) for part in parts)
        or f"Triage state {triage.get('state')}.",
        "properties": {"state": str(triage.get("state"))},
    }
    if author:
        suppression["properties"]["author"] = str(author)
    if triage.get("expires"):
        suppression["properties"]["expires"] = str(triage["expires"])
    return [suppression]


def _code_flows(
    finding: Mapping[str, Any],
    witness_paths: Mapping[str, Sequence[Mapping[str, Any]]],
) -> Optional[List[Dict[str, Any]]]:
    """The code flow of the witness record behind the finding's reach,
    capped at GitHub's per-result thread flow limit.

    ``witness_paths`` maps an evidence record id to the frames of its
    witness path, each a mapping with ``file``, optional ``line`` and
    optional ``name``. A witness whose frames carry no file contributes
    line-only locations, which SARIF renders without an artifact."""
    exploitability = finding.get("exploitability")
    witness = exploitability.get("witness") if isinstance(exploitability, Mapping) else None
    frames = witness_paths.get(str(witness)) if witness else None
    if not frames:
        return None
    thread_locations = []
    for frame in frames[:MAX_THREAD_FLOW_LOCATIONS]:
        location: Dict[str, Any] = {}
        text = str(frame.get("name") or "").strip()
        if frame.get("file"):
            location = _physical_location(str(frame["file"]), line=frame.get("line"))
            if text:
                location.setdefault("message", {})["text"] = text
        else:
            # A physicalLocation needs an artifact, and a module frame
            # without a file names none; the frame is a message on the
            # location, its line when the record carries one.
            label = (
                f"a module frame without a file, line {frame['line']}"
                if frame.get("line")
                else None
            )
            parts = [part for part in (label, text) if part]
            location = {"message": {"text": "; ".join(parts)}} if parts else {}
        if location:
            # A threadFlowLocation wraps the location, and carries no
            # numeric id: the schema wants a string or nothing.
            thread_locations.append({"location": location})
    if not thread_locations:
        return None
    return [
        {
            "threadFlows": [{"locations": thread_locations}],
            "message": {"text": f"The reach witness of this finding ({witness})."},
        }
    ]


def build_runs(
    findings: Iterable[Mapping[str, Any]],
    *,
    advisory_entries: Optional[Mapping[str, Mapping[str, Any]]] = None,
    witness_paths: Optional[Mapping[str, Sequence[Mapping[str, Any]]]] = None,
    declaring: Optional[Mapping[str, List[str]]] = None,
    driver_version: str = "",
) -> List[Dict[str, Any]]:
    """The runs of one SARIF log, split below GitHub's documented limits.

    ``advisory_entries`` maps an advisory id to the matched record the scan
    built its findings from; a rule that names no advisory is one of
    dep-scan's own and links its documentation page. ``witness_paths``
    maps an evidence record id to its witness path frames, and
    ``declaring`` maps a comparable purl to the manifests that declare it.
    """
    advisory_entries = advisory_entries or {}
    witness_paths = witness_paths or {}
    declaring = declaring or {}
    findings = [finding for finding in findings if isinstance(finding, Mapping)]

    rules: Dict[str, Dict[str, Any]] = {}
    rule_severities: Dict[str, List[str]] = {}
    for finding in findings:
        rule_id = str(finding.get("rule") or "")
        if not rule_id:
            continue
        rule_severities.setdefault(rule_id, []).append(_severity_of(finding))
        if rule_id in rules:
            continue
        advisory = advisory_entries.get(rule_id)
        category = str(finding.get("category") or "")
        help_uri = (
            _advisory_url(advisory)
            or _RULE_HELP_URIS.get(category)
            or "https://depscan.readthedocs.io/"
        )
        cwes = []
        for item in finding.get("cwes") or []:
            if isinstance(item, int) and item not in cwes:
                cwes.append(item)
        rule = {
            "id": rule_id,
            "name": rule_id,
            "shortDescription": {"text": _rule_text(finding, advisory)[:1024]},
            "fullDescription": {"text": _rule_text(finding, advisory)[:1024]},
            "helpUri": help_uri,
            "properties": {"tags": [category]},
        }
        if cwes:
            rule["properties"]["tags"] = rule["properties"]["tags"] + [
                f"cwe-{cwe}" for cwe in cwes[: MAX_TAGS_PER_RULE - 1]
            ]
        rules[rule_id] = rule
    # A rule defaults to the most severe level any of its findings carries.
    for rule_id, rule in rules.items():
        severities = rule_severities.get(rule_id) or []
        worst = min(severities, key=_SEVERITY_ORDER.index) if severities else "unknown"
        rule["defaultConfiguration"] = {"level": _level_of(worst)}

    results = []
    for finding in findings:
        rule_id = str(finding.get("rule") or "")
        if not rule_id:
            continue
        severity = _severity_of(finding)
        properties: Dict[str, Any] = {"category": str(finding.get("category") or "")}
        exploitability = finding.get("exploitability")
        if isinstance(exploitability, Mapping):
            if exploitability.get("grade"):
                properties["grade"] = str(exploitability["grade"])
            axes = exploitability.get("axes")
            if isinstance(axes, Mapping):
                properties["axes"] = {axis: str(value) for axis, value in axes.items()}
        result: Dict[str, Any] = {
            "ruleId": rule_id,
            "level": _level_of(severity),
            "message": {
                "text": f"{finding.get('title')}. {_fix_action(finding, advisory_entries.get(rule_id))}"
            },
            "locations": result_locations(finding, declaring),
            "partialFingerprints": {FINGERPRINT_KEY: str(finding.get("id"))},
            "properties": properties,
        }
        suppressions = _suppressions(finding)
        if suppressions:
            result["suppressions"] = suppressions
        flows = _code_flows(finding, witness_paths)
        if flows:
            result["codeFlows"] = flows
        results.append(result)

    # Split below the documented caps: at most MAX_RESULTS_PER_RUN results
    # and MAX_RULES_PER_RUN rules per run, at most MAX_RUNS_PER_FILE runs.
    # A rules cap can only bind when nearly every finding carries its own
    # rule, so the split walks results in order and starts a new run when
    # either cap would be exceeded.
    runs: List[Dict[str, Any]] = []
    current_results: List[Dict[str, Any]] = []
    current_rules: Dict[str, str] = {}

    def new_run() -> None:
        nonlocal current_results, current_rules
        if current_results:
            runs.append(
                _run(
                    results=current_results,
                    rules=[rules[rule_id] for rule_id in current_rules.values()],
                    driver_version=driver_version,
                )
            )
        current_results = []
        current_rules = {}

    for result in results:
        if len(current_results) >= MAX_RESULTS_PER_RUN or (
            result["ruleId"] not in current_rules and len(current_rules) >= MAX_RULES_PER_RUN
        ):
            new_run()
        current_results.append(result)
        current_rules.setdefault(result["ruleId"], result["ruleId"])
    new_run()
    if not runs:
        runs = [_run(results=[], rules=[], driver_version=driver_version)]
    return runs


def _run(
    *,
    results: List[Dict[str, Any]],
    rules: List[Dict[str, Any]],
    driver_version: str,
) -> Dict[str, Any]:
    """One run of the log: the driver, its rules and the results."""
    driver: Dict[str, Any] = {
        "name": "dep-scan",
        "informationUri": "https://depscan.readthedocs.io/",
        "rules": rules,
        "properties": {
            "db": "https://github.com/AppThreat/vulnerability-db",
            "scan_mode": "source",
        },
    }
    if driver_version:
        driver["semanticVersion"] = driver_version
    return {
        "tool": {"driver": driver},
        "originalUriBaseIds": {
            SRCROOT: {
                "description": {
                    "text": "The source root the scan read; artifact locations are relative to it."
                }
            }
        },
        "results": results,
    }


def _gzip_bytes(runs: List[Dict[str, Any]]) -> int:
    """The gzipped size of the log ``runs`` would make, the size an upload
    of it is judged by. ``mtime=0`` keeps the measurement deterministic;
    only the size is measured, nothing is written."""
    document = json.dumps(
        build_log(runs), indent=None, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return len(gzip.compress(document, mtime=0))


def _run_with_results(run: Mapping[str, Any], results: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The run's own shape around a subset of its results, carrying the
    rules that subset uses."""
    used = {str(result.get("ruleId")) for result in results}
    driver = {key: value for key, value in run["tool"]["driver"].items() if key != "rules"}
    driver["rules"] = [
        rule for rule in run["tool"]["driver"]["rules"] if str(rule.get("id")) in used
    ]
    return {
        "tool": {"driver": driver},
        "originalUriBaseIds": run.get("originalUriBaseIds"),
        "results": results,
    }


def _split_run(run: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """A run whose log would exceed the upload cap, as runs under it. The
    results are halved until each half's log fits; one result alone over
    the cap is kept whole, because SARIF has no smaller unit to split."""
    if len(run.get("results") or []) <= 1:
        return [dict(run)]
    results = list(run["results"])
    middle = len(results) // 2
    split: List[Dict[str, Any]] = []
    for half in (
        _run_with_results(run, results[:middle]),
        _run_with_results(run, results[middle:]),
    ):
        if _gzip_bytes([half]) <= MAX_UPLOAD_BYTES:
            split.append(half)
        else:
            split.extend(_split_run(half))
    return split


def split_files(runs: List[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
    """The runs grouped into files of at most ``MAX_RUNS_PER_FILE`` runs
    whose gzipped text stays under the upload cap.

    A file's size is judged by the sum of its runs' gzipped sizes, which
    overestimates the gzipped size of the file they make together - a
    single stream over all of them compresses at least as well - so a
    packed file never crosses the cap, at the cost of packing slightly
    fewer runs per file than it could hold."""
    files: List[List[Dict[str, Any]]] = []
    current: List[Dict[str, Any]] = []
    current_bytes = 0
    for run in runs:
        size = _gzip_bytes([run])
        if current and (
            len(current) >= MAX_RUNS_PER_FILE or current_bytes + size > MAX_UPLOAD_BYTES
        ):
            files.append(current)
            current = []
            current_bytes = 0
        current.append(run)
        current_bytes += size
    if current:
        files.append(current)
    return files


def build_log(runs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """One SARIF log document around ``runs``."""
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": runs}


def log_from_findings(
    findings: Iterable[Mapping[str, Any]],
    *,
    advisory_entries: Optional[Mapping[str, Mapping[str, Any]]] = None,
    witness_paths: Optional[Mapping[str, Sequence[Mapping[str, Any]]]] = None,
    declaring: Optional[Mapping[str, List[str]]] = None,
    driver_version: str = "",
) -> List[Dict[str, Any]]:
    """The SARIF log documents the findings produce, at most one per
    ``MAX_RUNS_PER_FILE`` runs and per ``MAX_UPLOAD_BYTES`` of gzipped
    text. A scan whose findings fit the caps produces exactly one
    document."""
    runs = build_runs(
        findings,
        advisory_entries=advisory_entries,
        witness_paths=witness_paths,
        declaring=declaring,
        driver_version=driver_version,
    )
    capped: List[Dict[str, Any]] = []
    for run in runs:
        if _gzip_bytes([run]) <= MAX_UPLOAD_BYTES:
            capped.append(run)
        else:
            # A run alone over the size cap is halved into runs under it;
            # the count caps above bound how many results it starts with.
            capped.extend(_split_run(run))
    return [build_log(group) for group in split_files(capped)]


def serialise(document: Mapping[str, Any]) -> str:
    """The canonical text of a SARIF log document, compact, with the keys
    in insertion order so the output is stable across runs."""
    return json.dumps(document, indent=None, separators=(",", ":"), ensure_ascii=False)
