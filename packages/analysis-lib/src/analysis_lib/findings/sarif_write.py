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
tags per rule are used; and at least one location is required for code
scanning to display a result. The writer caps thread flow locations, tags
and results per run below those numbers and splits into several runs and
files when a scan exceeds them, so an upload is never refused for size. A
file's size is judged by the sum of its runs' gzipped sizes, which
overestimates the gzipped size of the file they make together, so a packed
file never crosses the cap.

Every run names itself, because GitHub refuses an upload whose runs share
the tool and the category: the 2025-07-21 changelog (code scanning will
stop combining multiple SARIF runs uploaded in the same SARIF file,
https://blog.github.com/changelog/2025-07-21-code-scanning-will-stop-combining-multiple-sarif-runs-uploaded-in-the-same-sarif-file/)
says uploads whose runs share both are rejected, the upload guide
(https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)
says a second file for the same commit with the same category and tool
overwrites the first, and the SARIF support page reads
``run.automationDetails.id`` as ``category/run-id``, the category being
everything before the last forward slash. Each run therefore carries
``dep-scan/<scope>/<part>/``, whose whole prefix before the trailing slash
is a category no other run of the scan shares.

Locations are relative to ``%SRCROOT%``, declared through
``originalUriBaseIds``. A finding points at its own source locations, then
the manifest or lockfile that declares its component, then the scanned
root's own manifest, and only then carries a result-level message with no
physical location at all, which the upload accepts but code scanning
cannot display (the support page requires a location to show a result).
"""

import gzip
import json
import re
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence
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

#: The numeric severity code scanning reads a rule's GitHub-facing
#: ``security-severity`` as, per severity name, when no CVSS score backs
#: the rule. The numbers follow the band edges code scanning's accuracy
#: documentation draws (9.0 critical, 7.0 high, 4.0 medium, 0.1 low).
_SEVERITY_SCORES = {
    "critical": "9.5",
    "high": "7.5",
    "medium": "4.0",
    "low": "2.0",
    "info": "0.0",
    "none": "0.0",
    "unknown": "0.0",
}

#: The dep-scan documentation page of each rule family that has one. A
#: vulnerability rule links the advisory itself.
_RULE_HELP_URIS = {
    "supply-chain": "https://depscan.readthedocs.io/targets/supply-chain/",
    "binary-hardening": "https://depscan.readthedocs.io/targets/binaries/",
    "memory-safety": "https://depscan.readthedocs.io/targets/memory-safety/",
    "mobile": "https://depscan.readthedocs.io/targets/mobile-apps/",
    "vulnerability": "https://depscan.readthedocs.io/results/finding-categories/#vulnerability",
    "malware": "https://depscan.readthedocs.io/results/finding-categories/#malware",
    "crypto": "https://depscan.readthedocs.io/results/finding-categories/#crypto",
    "license": "https://depscan.readthedocs.io/results/finding-categories/#license",
    "code": "https://depscan.readthedocs.io/results/finding-categories/#code",
    "health": "https://depscan.readthedocs.io/results/finding-categories/#health",
}

#: The next step a rule family names when the finding carries no fix.
_CATEGORY_ACTION = {
    "vulnerability": "Upgrade the package to a version the advisory names as unaffected.",
    "malware": "Remove the package and review everything it had access to.",
    "supply-chain": "Review the finding on the package and pin, update or replace it.",
    "binary-hardening": "Rebuild the binary with the hardening option the check names.",
    "memory-safety": "Review the unsafe code the finding names.",
    "crypto": "Move the cryptographic use to the algorithm or key length the finding names.",
    "license": "Check the licence against the project's policy and replace or approve the package.",
    "code": "Change the code the finding names the way its rule describes.",
    "health": "Plan the upgrade the finding asks for; the finding is maintenance, not an exploit.",
    "mobile": "Fix or declare the mobile check the finding names before the next release.",
}

#: The manifest and lockfile names a scanned root itself may carry, the
#: last file a finding with nothing of its own points at.
_ROOT_MANIFEST_NAMES = (
    "package.json",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "requirements.txt",
    "pyproject.toml",
    "setup.py",
    "go.mod",
    "Cargo.toml",
    "composer.json",
    "Gemfile",
    "packages.lock.json",
    "project.csproj",
)

_DRIVE_PATH = re.compile(r"^[A-Za-z]:[\\/]")
_UNC_PATH = re.compile(r"^//[^/]+/")


def _severity_of(finding: Mapping[str, Any]) -> str:
    severity = str(finding.get("severity") or "").strip().lower()
    return severity if severity in _SEVERITY_ORDER else "unknown"


def _level_of(severity: str) -> str:
    return _LEVELS.get(severity, "none")


def _fix_action(finding: Mapping[str, Any], advisory: Optional[Mapping[str, Any]]) -> str:
    """What to do about the finding: the advisory's recommendation, the
    finding's own fix, or the category's next step. The sentence ends in
    one period, whatever the source text carried."""
    fix = finding.get("fix")
    if isinstance(fix, dict):
        recommendation = fix.get("recommendation")
        if recommendation:
            return str(recommendation).strip().rstrip(".") + "."
        fixed = fix.get("fixed_versions")
        if fixed:
            return (
                "Update to "
                + ", ".join(str(version) for version in fixed)
                + " to resolve the finding."
            )
    if advisory is not None and advisory.get("recommendation"):
        return str(advisory["recommendation"]).strip().rstrip(".") + "."
    return _CATEGORY_ACTION.get(
        str(finding.get("category") or ""),
        "Review the finding against its rule's documentation.",
    )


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


def _rule_title(finding: Mapping[str, Any], advisory: Optional[Mapping[str, Any]]) -> str:
    """The one line a rule names itself with: the advisory summary when
    the record carries one, else the finding's title, else the rule id."""
    if advisory is not None:
        for key in ("summary", "title", "description", "detail"):
            if advisory.get(key):
                return str(advisory[key]).strip().rstrip(".") or str(finding.get("rule") or "")
    text = str(finding.get("title") or "").strip().rstrip(".")
    return text or str(finding.get("rule") or "unnamed rule")


def sanitise_scope(name: str) -> str:
    """A scope name a run's category can carry: letters, digits, dot,
    underscore and dash, with the rest folded to dashes, so the id keeps
    the shape the category parser reads."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", str(name or "").strip()).strip("-")
    return cleaned or "scan"


def automation_id(scope: str, part: int) -> str:
    """The ``automationDetails.id`` of one run: ``dep-scan/<scope>/<part>/``.

    The trailing slash puts the whole ``dep-scan/<scope>/<part>`` in the
    category, so no two runs of a scan share a tool and category, within a
    file or across the files of one scan, and a rescan of the same shape
    replaces its own alerts instead of duplicating them."""
    return f"dep-scan/{sanitise_scope(scope)}/{max(int(part), 1)}/"


def category_of(run_id: str) -> str:
    """The category an ``automationDetails.id`` names, parsed the way the
    SARIF support page describes: everything before the last forward
    slash, the whole string when there is none."""
    text = str(run_id or "")
    if "/" not in text:
        return text
    return text[: text.rindex("/")]


def _is_absolute(path: str) -> bool:
    """Whether the path is absolute in any of the shapes dep-scan reads:
    a POSIX path, a Windows drive path or a UNC share."""
    text = path.replace("\\\\", "\\")
    return text.startswith("/") or bool(_DRIVE_PATH.match(text)) or text.startswith("\\\\")


def _as_relative(path: str, root: str) -> Optional[str]:
    """The path relative to the scanned root, as forward slashes, or None
    when no honest relative form exists: an absolute path outside the
    root, or a relative path that climbs with ``..``. The comparison is
    exact; a path that differs only in case from the root falls back, the
    safe reading on the case-insensitive filesystems."""
    text = str(path or "").replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    if not text or text == ".":
        return None
    parts = text.split("/")
    if ".." in parts:
        return None
    if not _is_absolute(text):
        return text
    base = str(root or "").replace("\\", "/").rstrip("/")
    if not base:
        return None
    if text == base:
        return ""
    if text.startswith(base + "/"):
        return text[len(base) + 1 :]
    return None


def _uri(path: str, root: str = "") -> Optional[str]:
    """A path as a URI path: relative to the scanned root when it can be,
    forward slashes, percent-encoded. None when the path has no honest
    form under ``%SRCROOT%``."""
    relative = _as_relative(path, root)
    if relative is None:
        return None
    return quote(relative, safe="/:@&=+$,")


def _artifact(path: str, root: str = "") -> Optional[Dict[str, Any]]:
    uri = _uri(path, root)
    if uri is None:
        return None
    return {"uri": uri, "uriBaseId": SRCROOT}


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


def _physical_location(
    path: str, line: Any = None, binary: Optional[str] = None, root: str = ""
) -> Optional[Dict[str, Any]]:
    artifact = _artifact(binary or path, root)
    if artifact is None:
        return None
    location: Dict[str, Any] = {"artifactLocation": artifact}
    number = _line_number(line)
    if binary is None and number:
        location["region"] = {"startLine": number}
    return {"physicalLocation": location}


def root_manifests_at(source_root: str) -> List[str]:
    """The manifest and lockfile names the scanned root itself carries,
    tree-relative, the last file a finding with nothing of its own points
    at."""
    import os

    if not source_root or not os.path.isdir(source_root):
        return []
    found = []
    for name in _ROOT_MANIFEST_NAMES:
        if os.path.isfile(os.path.join(source_root, name)):
            found.append(name)
    return found


def result_locations(
    finding: Mapping[str, Any],
    declaring: Mapping[str, List[str]],
    root: str = "",
    root_manifests: Sequence[str] = (),
) -> List[Dict[str, Any]]:
    """The physical locations of one result, capped at GitHub's per-result
    limit.

    The chain a finding walks: its own source or binary locations; the
    manifests or lockfiles that declare its component; the scanned root's
    own manifest; and only then no physical location at all, a result the
    upload accepts but code scanning cannot display, because the support
    page requires a location to show one. The scan directory's manifest is
    never a location: it lives in the reports directory, not the source
    tree."""
    locations: List[Dict[str, Any]] = []
    for location in finding.get("locations") or []:
        if not isinstance(location, Mapping):
            continue
        physical = None
        if location.get("binary"):
            physical = _physical_location(
                str(location["binary"]), binary=str(location["binary"]), root=root
            )
        elif location.get("file"):
            physical = _physical_location(
                str(location["file"]), line=location.get("line"), root=root
            )
        if physical is not None:
            locations.append(physical)
        if len(locations) >= MAX_LOCATIONS_PER_RESULT:
            return locations[:MAX_LOCATIONS_PER_RESULT]
    if not locations:
        declared: List[str] = []
        for component in finding.get("components") or []:
            for path in declaring.get(comparable_purl(str(component)), []):
                if path not in declared:
                    declared.append(path)
        for path in declared:
            physical = _physical_location(path, root=root)
            if physical is None:
                continue
            physical["message"] = {
                "text": "The manifest that declares the affected package."
            }
            locations.append(physical)
            if len(locations) >= MAX_LOCATIONS_PER_RESULT:
                break
    if not locations:
        for name in root_manifests:
            physical = _physical_location(name, root=root)
            if physical is None:
                continue
            physical["message"] = {
                "text": "No source, manifest or binary location is recorded for "
                "this finding; the scanned root's own manifest is the closest "
                "file in the tree to point at."
            }
            locations.append(physical)
            break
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
    root: str = "",
) -> Optional[List[Dict[str, Any]]]:
    """The code flow of the witness record behind the finding's reach,
    capped at GitHub's per-result thread flow limit.

    ``witness_paths`` maps an evidence record id to the frames of its
    witness path, each a mapping with ``file``, optional ``line`` and
    optional ``name``. A witness whose frames carry no file contributes
    line-only locations, which SARIF renders without an artifact; a frame
    whose file has no honest form under the scanned root contributes its
    message, not a path outside the tree."""
    exploitability = finding.get("exploitability")
    witness = exploitability.get("witness") if isinstance(exploitability, Mapping) else None
    frames = witness_paths.get(str(witness)) if witness else None
    if not frames:
        return None
    thread_locations = []
    for frame in frames[:MAX_THREAD_FLOW_LOCATIONS]:
        text = str(frame.get("name") or "").strip()
        if frame.get("file"):
            physical = _physical_location(str(frame["file"]), line=frame.get("line"), root=root)
            if physical is not None:
                if text:
                    physical.setdefault("message", {})["text"] = text
                thread_locations.append({"location": physical})
                continue
            # The file had no honest relative form under the scanned root;
            # the frame still names what it is, so the flow keeps its step
            # without a path outside the tree.
            parts = [str(frame["file"])]
        else:
            # A physicalLocation needs an artifact, which a module frame
            # without a file names none of; the frame is a message on the
            # location, its line when the record carries one.
            label = (
                f"a module frame without a file, line {frame['line']}"
                if frame.get("line")
                else None
            )
            parts = [part for part in (label, text) if part]
        if parts:
            # A threadFlowLocation wraps the location, and carries no
            # numeric id: the schema wants a string or nothing.
            thread_locations.append({"location": {"message": {"text": "; ".join(parts)}}})
    if not thread_locations:
        return None
    return [
        {
            "threadFlows": [{"locations": thread_locations}],
            "message": {"text": f"The reach witness of this finding ({witness})."},
        }
    ]


def _security_severity(
    findings: List[Mapping[str, Any]], advisory: Optional[Mapping[str, Any]]
) -> str:
    """The numeric severity code scanning reads beside the rule: the
    highest CVSS score the advisory record carries, else the band of the
    worst severity its findings carry."""
    scores = []
    if isinstance(advisory, Mapping):
        for rating in advisory.get("ratings") or []:
            if not isinstance(rating, Mapping):
                continue
            score = rating.get("score")
            if score is None:
                continue
            try:
                scores.append(float(score))
            except (TypeError, ValueError):
                continue
    if scores:
        return f"{max(scores):.1f}"
    worst = min((_severity_of(f) for f in findings), key=_SEVERITY_ORDER.index)
    return _SEVERITY_SCORES.get(worst, "0.0")


def _rule_markdown(title: str, action: str, help_uri: str) -> str:
    """The help of a rule as Markdown: what the rule found and what to
    do, with the documentation link."""
    return f"**{title}**\n\n{action}\n\n[What this rule means]({help_uri})"


def _root_scope(root: str) -> str:
    """The scope of a scan that ran no workspace units: the scanned root's
    own name, or ``scan`` when the scan names no tree (a package URL
    target)."""
    import os

    name = os.path.basename(str(root or "").rstrip("/\\"))
    return sanitise_scope(name)


def build_runs(
    findings: Iterable[Mapping[str, Any]],
    *,
    advisory_entries: Optional[Mapping[str, Mapping[str, Any]]] = None,
    witness_paths: Optional[Mapping[str, Sequence[Mapping[str, Any]]]] = None,
    declaring: Optional[Mapping[str, List[str]]] = None,
    driver_version: str = "",
    root: str = "",
    root_manifests: Sequence[str] = (),
    scope_of: Optional[Callable[[Mapping[str, Any]], str]] = None,
    skipped: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """The runs of one SARIF log, split below GitHub's documented limits.

    ``advisory_entries`` maps an advisory id to the matched record the scan
    built its findings from; a rule that names no advisory is one of
    dep-scan's own and links its documentation page. ``witness_paths``
    maps an evidence record id to its witness path frames, and
    ``declaring`` maps a comparable purl to the manifests that declare it.
    ``root`` is the scanned root the locations are made relative to, and
    ``root_manifests`` the root's own manifests, the last file the
    location chain points at. ``scope_of`` names the workspace unit a
    finding lives in; a scan with no units states everything under one
    scope named for the scanned root. A finding without a rule or an id is
    skipped and counted: the id is the identity baselines and decisions
    key on, and a result without one cannot be tracked.

    Runs never share a tool and category: the findings of one scope stay
    in that scope's runs, each named ``dep-scan/<scope>/<part>/``.
    """
    advisory_entries = advisory_entries or {}
    witness_paths = witness_paths or {}
    declaring = declaring or {}
    findings = [finding for finding in findings if isinstance(finding, Mapping)]

    rules: Dict[str, Dict[str, Any]] = {}
    rule_severities: Dict[str, List[str]] = {}
    rule_cwes: Dict[str, List[int]] = {}
    rule_findings: Dict[str, List[Mapping[str, Any]]] = {}
    results: List[Dict[str, Any]] = []
    result_scopes: List[str] = []
    for finding in findings:
        rule_id = str(finding.get("rule") or "")
        finding_id = str(finding.get("id") or "")
        if not rule_id or not finding_id:
            if skipped is not None:
                skipped.append(
                    finding_id or rule_id or "<finding without a rule or an id>"
                )
            continue
        severity = _severity_of(finding)
        rule_severities.setdefault(rule_id, []).append(severity)
        rule_findings.setdefault(rule_id, []).append(finding)
        cwes = rule_cwes.setdefault(rule_id, [])
        for item in finding.get("cwes") or []:
            if isinstance(item, int) and item not in cwes:
                cwes.append(item)
        if rule_id not in rules:
            advisory = advisory_entries.get(rule_id)
            category = str(finding.get("category") or "")
            help_uri = (
                _advisory_url(advisory)
                or _RULE_HELP_URIS.get(category)
                or "https://depscan.readthedocs.io/results/finding-categories/"
            )
            title = _rule_title(finding, advisory)
            action = _fix_action(finding, advisory)
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": title[:1024]},
                "fullDescription": {"text": _rule_text(finding, advisory)[:1024]},
                "helpUri": help_uri,
                "help": {
                    "text": f"{title}. {action}",
                    "markdown": _rule_markdown(title, action, help_uri),
                },
                "properties": {},
            }

    # Every CWE of every finding under the rule, in the tag form code
    # scanning renders as CWE links; the category tag stays first.
    for rule_id, rule in rules.items():
        group = rule_findings.get(rule_id) or []
        advisory = advisory_entries.get(rule_id)
        category = str(group[0].get("category") or "") if group else ""
        tags = [tag for tag in (category,) if tag]
        cwes = rule_cwes.get(rule_id) or []
        tags.extend(f"external/cwe/cwe-{cwe}" for cwe in cwes)
        rule["properties"] = {
            "tags": tags[:MAX_TAGS_PER_RULE],
            "security-severity": _security_severity(group, advisory),
        }
        rule["defaultConfiguration"] = {
            "level": _level_of(
                min(
                    (_severity_of(f) for f in group),
                    key=_SEVERITY_ORDER.index,
                    default="unknown",
                )
            )
        }

    for finding in findings:
        rule_id = str(finding.get("rule") or "")
        finding_id = str(finding.get("id") or "")
        if not rule_id or not finding_id:
            continue
        severity = _severity_of(finding)
        finding_properties: Dict[str, Any] = {
            "category": str(finding.get("category") or "")
        }
        exploitability = finding.get("exploitability")
        if isinstance(exploitability, Mapping):
            if exploitability.get("grade"):
                finding_properties["grade"] = str(exploitability["grade"])
            axes = exploitability.get("axes")
            if isinstance(axes, Mapping):
                finding_properties["axes"] = {
                    axis: str(value) for axis, value in axes.items()
                }
        scope = scope_of(finding) if scope_of is not None else _root_scope(root)
        result: Dict[str, Any] = {
            "ruleId": rule_id,
            "level": _level_of(severity),
            "message": {
                "text": _result_message(finding, advisory_entries.get(rule_id))
            },
            "locations": result_locations(finding, declaring, root, root_manifests),
            "partialFingerprints": {FINGERPRINT_KEY: finding_id},
            "properties": finding_properties,
        }
        suppressions = _suppressions(finding)
        if suppressions:
            result["suppressions"] = suppressions
        flows = _code_flows(finding, witness_paths, root)
        if flows:
            result["codeFlows"] = flows
        results.append(result)
        result_scopes.append(sanitise_scope(scope))

    scopes: List[str] = []
    for scope in result_scopes:
        if scope not in scopes:
            scopes.append(scope)
    runs: List[Dict[str, Any]] = []
    for scope in scopes:
        scope_results = [
            result for result, name in zip(results, result_scopes) if name == scope
        ]
        runs.extend(_scope_runs(scope, scope_results, rules, driver_version))
    if not runs:
        runs = [_run(results=[], rules=[], driver_version=driver_version, run_id=automation_id("", 1))]
    return runs


def _result_message(finding: Mapping[str, Any], advisory: Optional[Mapping[str, Any]]) -> str:
    """What was found and what to do about it, one sentence each, with no
    doubled period and no None: a finding without a title names its rule."""
    title = str(finding.get("title") or "").strip().rstrip(".")
    if not title:
        title = str(finding.get("rule") or "This finding")
    return f"{title}. {_fix_action(finding, advisory)}"


def _scope_runs(
    scope: str,
    scope_results: List[Dict[str, Any]],
    rules: Mapping[str, Dict[str, Any]],
    driver_version: str,
) -> List[Dict[str, Any]]:
    """The runs of one scope, split below the per-run caps and named
    ``dep-scan/<scope>/<part>/``, so no two runs share a tool and
    category."""
    runs: List[Dict[str, Any]] = []
    current_results: List[Dict[str, Any]] = []
    current_rules: Dict[str, str] = {}

    def flush() -> None:
        nonlocal current_results, current_rules
        if current_results:
            runs.append(
                _run(
                    results=current_results,
                    rules=[rules[rule_id] for rule_id in current_rules.values()],
                    driver_version=driver_version,
                    run_id=automation_id(scope, len(runs) + 1),
                )
            )
        current_results = []
        current_rules = {}

    for result in scope_results:
        rule_id = str(result.get("ruleId"))
        if len(current_results) >= MAX_RESULTS_PER_RUN or (
            rule_id not in current_rules and len(current_rules) >= MAX_RULES_PER_RUN
        ):
            flush()
        current_results.append(result)
        current_rules.setdefault(rule_id, rule_id)
    flush()
    return runs


def _run(
    *,
    results: List[Dict[str, Any]],
    rules: List[Dict[str, Any]],
    driver_version: str,
    run_id: str,
) -> Dict[str, Any]:
    """One run of the log: the driver, its rules, the results and the run's
    own identity, the category the upload reads."""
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
        "automationDetails": {"id": run_id},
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
        "automationDetails": run.get("automationDetails"),
        "originalUriBaseIds": run.get("originalUriBaseIds"),
        "results": results,
    }


def _split_run(run: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """A run whose log would exceed the upload cap, as runs under it. The
    results are halved until each half's log fits; one result alone over
    the cap is kept whole, because SARIF has no smaller unit to split. The
    halves keep the run's identity, so their categories stay distinct from
    the other runs'."""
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
    root: str = "",
    root_manifests: Sequence[str] = (),
    scope_of: Optional[Callable[[Mapping[str, Any]], str]] = None,
    skipped: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """The SARIF log documents the findings produce, at most one per
    ``MAX_RUNS_PER_FILE`` runs and per ``MAX_UPLOAD_BYTES`` of gzipped
    text. A scan whose findings fit the caps produces exactly one
    document. ``skipped``, when given, collects the findings the log left
    out for want of a rule or an id, for the caller to log and count."""
    runs = build_runs(
        findings,
        advisory_entries=advisory_entries,
        witness_paths=witness_paths,
        declaring=declaring,
        driver_version=driver_version,
        root=root,
        root_manifests=root_manifests,
        scope_of=scope_of,
        skipped=skipped,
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
