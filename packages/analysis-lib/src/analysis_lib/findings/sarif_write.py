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
everything before the last forward slash. The ids end in a slash, so the
whole id is the category, and they are stable across scans: a category
whose alerts a later scan does not upload again stays open forever, so a
finding must land in the same category every time. A scope (the scanned
directory, or a workspace unit, by its path from the repository root, with
``root`` for the repository root itself) is one run, ``dep-scan/<scope>/``,
however many findings it holds. Only a scope over the per-run caps is
split, into a fixed number of buckets chosen by a hash of each finding's
fingerprint, ``dep-scan/<scope>/bucket-NN/``, all of them written even when
empty so a bucket that empties closes its alerts. A bucket still over the
caps, which takes hundreds of thousands of findings, is halved into
numbered parts as a last resort.

Locations are relative to ``%SRCROOT%``, declared through
``originalUriBaseIds``, which code scanning resolves against the root of the
analysed repository. When the scanned directory lies inside a git work
tree, the locations are therefore relative to the top of that work tree,
and a path relative to the scanned directory gains the directory's own
path from the top; outside a work tree they are relative to the scanned
directory. A finding points at its own source locations, then the
manifest or lockfile that declares its component, then the scanned root's
own manifest, and only then carries a result-level message with no
physical location at all, which the upload accepts but code scanning
cannot display (the support page requires a location to show a result).
"""

import gzip
import json
import re
from dataclasses import dataclass
from hashlib import sha256
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union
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

#: How many buckets a scope over the per-run caps is split into. The
#: number is fixed, so a finding's bucket depends on its fingerprint alone,
#: never on how many other findings the scan has; sixteen runs still fit
#: one file.
SCOPE_BUCKETS = 16

#: The scope of the repository root, or of the scanned directory when it
#: is not inside a git work tree.
ROOT_SCOPE = "root"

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

_DRIVE = re.compile(r"^([A-Za-z]):")
_UNC = re.compile(r"^//([^/]+)/([^/]+)")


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


def _rule_title(finding: Mapping[str, Any], advisory: Optional[Mapping[str, Any]]) -> str:
    """The one line a rule names itself with: the advisory's summary or
    title when the record carries one, else the finding's title, else the
    rule id."""
    if advisory is not None:
        for key in ("summary", "title"):
            text = str(advisory.get(key) or "").strip().rstrip(".")
            if text:
                return text
    text = str(finding.get("title") or "").strip().rstrip(".")
    return text or str(finding.get("rule") or "unnamed rule")


def _rule_description(
    finding: Mapping[str, Any], advisory: Optional[Mapping[str, Any]], title: str
) -> str:
    """The prose a rule describes itself with: the advisory's description
    or detail, else a sentence that says what kind of rule it is, so the
    full description never repeats the short one."""
    if advisory is not None:
        for key in ("description", "detail"):
            text = str(advisory.get(key) or "").strip()
            if text and text.rstrip(".") != title:
                return text
    category = str(finding.get("category") or "").strip()
    kind = f"a {category} finding" if category else "a finding"
    return f"{title}. dep-scan reports {kind} under the rule {finding.get('rule')}."


def _rule_action(group: Sequence[Mapping[str, Any]], advisory: Optional[Mapping[str, Any]]) -> str:
    """What to do about every finding of a rule. One finding's fix stands
    for the rule only when all of them agree; when the fixed versions vary
    by package, the help says so and lists them, and each result's message
    keeps its own."""
    actions: List[str] = []
    for finding in group:
        action = _fix_action(finding, advisory)
        if action not in actions:
            actions.append(action)
    if len(actions) <= 1:
        return actions[0] if actions else _fix_action({}, advisory)
    versions: List[str] = []
    for finding in group:
        fix = finding.get("fix")
        for version in (fix.get("fixed_versions") if isinstance(fix, dict) else None) or []:
            if str(version) not in versions:
                versions.append(str(version))
    if versions:
        listed = ", ".join(versions[:10]) + (", and others" if len(versions) > 10 else "")
        return (
            "The fixed version varies by affected package; update each one to the "
            f"version its result names ({listed})."
        )
    if advisory is not None and advisory.get("recommendation"):
        return str(advisory["recommendation"]).strip().rstrip(".") + "."
    return _CATEGORY_ACTION.get(
        str(group[0].get("category") or ""),
        "Review the finding against its rule's documentation.",
    )


def sanitise_scope(name: str) -> str:
    """A scope name a run's category can carry: path segments of letters,
    digits, dot, underscore and dash joined by forward slashes, with the
    rest folded to dashes, so the id keeps the shape the category parser
    reads. An empty name, or one that is only the current directory, is
    the root scope."""
    segments = []
    for segment in str(name or "").replace("\\", "/").split("/"):
        cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", segment.strip()).strip("-")
        if cleaned and cleaned != ".":
            segments.append(cleaned)
    return "/".join(segments) or ROOT_SCOPE


def automation_id(scope: str, *parts: str) -> str:
    """The ``automationDetails.id`` of one run: ``dep-scan/<scope>/``, with
    a bucket or part segment after the scope when the scope is split.

    The trailing slash puts the whole id in the category, so no two runs
    share a tool and category, and the id depends only on where the
    findings live, so a rescan replaces its own alerts instead of leaving
    the previous scan's open under another category."""
    suffix = "".join(f"{part}/" for part in parts if part)
    return f"dep-scan/{sanitise_scope(scope)}/{suffix}"


def category_of(run_id: str) -> str:
    """The category an ``automationDetails.id`` names, parsed the way the
    SARIF support page describes: everything before the last forward
    slash, the whole string when there is none."""
    text = str(run_id or "")
    if "/" not in text:
        return text
    return text[: text.rindex("/")]


def _split_path(path: str) -> Optional[Tuple[str, List[str]]]:
    """A path as its anchor and its segments, with backslashes read as
    separators, ``.`` and empty segments dropped. The anchor is ``""`` for
    a relative path, ``/`` for a POSIX one, the lower-case drive (``c:``)
    for a Windows drive path and ``//server/share`` for a UNC share. None
    for what has no honest form: a drive-relative path (``C:foo.js``),
    which depends on a per-drive working directory nobody recorded, and a
    path that climbs with ``..``."""
    text = str(path or "").replace("\\", "/")
    anchor = ""
    drive = _DRIVE.match(text)
    if drive:
        if not text[2:].startswith("/"):
            return None
        anchor = drive.group(1).lower() + ":"
        text = text[2:]
    elif text.startswith("//"):
        text = "//" + text.lstrip("/")
        share = _UNC.match(text)
        if not share:
            return None
        anchor = f"//{share.group(1).lower()}/{share.group(2).lower()}"
        text = text[share.end() :]
    elif text.startswith("/"):
        anchor = "/"
    segments = [segment for segment in text.split("/") if segment not in ("", ".")]
    if ".." in segments:
        return None
    return anchor, segments


@dataclass(frozen=True)
class SourceTree:
    """Where the locations of a log are relative to.

    ``root`` is the scanned directory, the directory every relative path a
    finding carries is relative to; ``top`` is the top of the git work tree
    that holds it, the root code scanning resolves a location against, or
    empty when the scanned directory is in no work tree."""

    root: str = ""
    top: str = ""

    def _base(self) -> Optional[Tuple[str, List[str]]]:
        base = _split_path(self.top or self.root)
        return base if base is not None and base[0] else None

    def prefix(self) -> List[str]:
        """The scanned directory's segments below the work tree top; none
        when there is no top, or the scanned directory is not under it."""
        if not self.top:
            return []
        root = _split_path(self.root)
        base = self._base()
        if root is None or base is None or not _is_under(root, base):
            return []
        return root[1][len(base[1]) :]

    def scope(self, subdirectory: str = "") -> str:
        """The scope of a directory given relative to the scanned
        directory, by its path from the work tree top."""
        below = _split_path(subdirectory) or ("", [])
        if below[0]:
            below = ("", [])
        return sanitise_scope("/".join(self.prefix() + below[1]))

    def relative(self, path: str) -> Optional[str]:
        """The path relative to the work tree top (else the scanned
        directory), as forward slashes, or None when no honest relative
        form exists: an absolute path outside the base, a path that climbs
        with ``..``, a drive-relative path, or the base directory itself,
        which is no file. A drive letter or a UNC host and share compare
        without regard to case, and so does the rest of a Windows path,
        whose filesystem ignores it."""
        parsed = _split_path(path)
        if parsed is None or not parsed[1]:
            return None
        anchor, segments = parsed
        if not anchor:
            return "/".join(self.prefix() + segments)
        base = self._base()
        if base is None or not _is_under(parsed, base):
            return None
        return "/".join(segments[len(base[1]) :]) or None


def _is_under(path: Tuple[str, List[str]], base: Tuple[str, List[str]]) -> bool:
    """Whether the split path lies at or below the split base. A Windows
    path compares without regard to case."""
    anchor, segments = path
    if anchor != base[0] or len(segments) < len(base[1]):
        return False
    head = segments[: len(base[1])]
    if anchor != "/":
        return [part.casefold() for part in head] == [part.casefold() for part in base[1]]
    return head == base[1]


#: A location base: the scanned root alone, or the scanned root and the
#: work tree top that holds it.
_Root = Union[str, SourceTree]


def _tree(root: _Root) -> SourceTree:
    return root if isinstance(root, SourceTree) else SourceTree(root=str(root or ""))


def _uri(path: str, root: _Root = "") -> Optional[str]:
    """A path as a URI path: relative to the repository top (else the
    scanned root) when it can be, forward slashes, percent-encoded. None
    when the path has no honest form under ``%SRCROOT%``."""
    relative = _tree(root).relative(path)
    if relative is None:
        return None
    return quote(relative, safe="/:@&=+$,")


def _artifact(path: str, root: _Root = "") -> Optional[Dict[str, Any]]:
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
    path: str, line: Any = None, binary: Optional[str] = None, root: _Root = ""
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
    root: _Root = "",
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
    root: _Root = "",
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


def build_runs(
    findings: Iterable[Mapping[str, Any]],
    *,
    advisory_entries: Optional[Mapping[str, Mapping[str, Any]]] = None,
    witness_paths: Optional[Mapping[str, Sequence[Mapping[str, Any]]]] = None,
    declaring: Optional[Mapping[str, List[str]]] = None,
    driver_version: str = "",
    root: str = "",
    repository_root: str = "",
    root_manifests: Sequence[str] = (),
    scope_of: Optional[Callable[[Mapping[str, Any]], str]] = None,
    known_scopes: Sequence[str] = (),
    skipped: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """The runs of one SARIF log, split below GitHub's documented limits.

    ``advisory_entries`` maps an advisory id to the matched record the scan
    built its findings from; a rule that names no advisory is one of
    dep-scan's own and links its documentation page. ``witness_paths``
    maps an evidence record id to its witness path frames, and
    ``declaring`` maps a comparable purl to the manifests that declare it.
    ``root`` is the scanned root, the directory a finding's relative paths
    are relative to, and ``repository_root`` the top of the git work tree
    that holds it, which the locations are made relative to; without one
    they are relative to ``root``. ``root_manifests`` are the root's own
    manifests, the last file the location chain points at.

    ``scope_of`` names the scope a finding lives in, a workspace unit by
    its path from the repository root; a finding it does not place, and
    every finding of a scan with no units, states under the scanned
    directory's own scope. That scope and every one in ``known_scopes``
    get a run even when no finding lands there, so a scope whose findings
    are all gone closes its alerts. A finding without a rule or an id is
    skipped and counted in ``skipped``: the id is the identity baselines
    and decisions key on, and a result without one cannot be tracked.
    """
    advisory_entries = advisory_entries or {}
    witness_paths = witness_paths or {}
    declaring = declaring or {}
    tree = SourceTree(root=str(root or ""), top=str(repository_root or ""))

    kept: List[Mapping[str, Any]] = []
    rule_findings: Dict[str, List[Mapping[str, Any]]] = {}
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        rule_id = str(finding.get("rule") or "")
        finding_id = str(finding.get("id") or "")
        if not rule_id or not finding_id:
            if skipped is not None:
                skipped.append(finding_id or rule_id or "<finding without a rule or an id>")
            continue
        kept.append(finding)
        rule_findings.setdefault(rule_id, []).append(finding)

    # A rule's text, level, severity and tags read every finding under it
    # in the whole scan, whichever run each lands in.
    rules = {
        rule_id: _rule(rule_id, group, advisory_entries.get(rule_id))
        for rule_id, group in rule_findings.items()
    }

    default_scope = tree.scope()
    scoped: Dict[str, List[Dict[str, Any]]] = {default_scope: []}
    for scope in known_scopes:
        scoped.setdefault(sanitise_scope(scope), [])
    for finding in kept:
        rule_id = str(finding["rule"])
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
        result: Dict[str, Any] = {
            "ruleId": rule_id,
            "level": _level_of(_severity_of(finding)),
            "message": {
                "text": _result_message(finding, advisory_entries.get(rule_id))
            },
            "locations": result_locations(finding, declaring, tree, root_manifests),
            "partialFingerprints": {FINGERPRINT_KEY: str(finding["id"])},
            "properties": finding_properties,
        }
        suppressions = _suppressions(finding)
        if suppressions:
            result["suppressions"] = suppressions
        flows = _code_flows(finding, witness_paths, tree)
        if flows:
            result["codeFlows"] = flows
        placed = scope_of(finding) if scope_of is not None else ""
        scope = sanitise_scope(placed) if placed else default_scope
        scoped.setdefault(scope, []).append(result)

    runs: List[Dict[str, Any]] = []
    for scope in [default_scope] + sorted(name for name in scoped if name != default_scope):
        runs.extend(_scope_runs(scope, scoped[scope], rules, driver_version))
    return runs


def _rule(
    rule_id: str, group: Sequence[Mapping[str, Any]], advisory: Optional[Mapping[str, Any]]
) -> Dict[str, Any]:
    """One rule of the driver, from every finding under it."""
    first = group[0]
    category = str(first.get("category") or "")
    help_uri = (
        _advisory_url(advisory)
        or _RULE_HELP_URIS.get(category)
        or "https://depscan.readthedocs.io/results/finding-categories/"
    )
    title = _rule_title(first, advisory)
    action = _rule_action(group, advisory)
    # Every CWE of every finding under the rule, in the tag form code
    # scanning renders as CWE links; the category tag stays first.
    tags = [tag for tag in (category,) if tag]
    for finding in group:
        for item in finding.get("cwes") or []:
            tag = f"external/cwe/cwe-{item}"
            if isinstance(item, int) and tag not in tags:
                tags.append(tag)
    worst = min((_severity_of(f) for f in group), key=_SEVERITY_ORDER.index, default="unknown")
    return {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": title[:1024]},
        "fullDescription": {"text": _rule_description(first, advisory, title)[:1024]},
        "helpUri": help_uri,
        "help": {
            "text": f"{title}. {action}",
            "markdown": _rule_markdown(title, action, help_uri),
        },
        "properties": {
            "tags": tags[:MAX_TAGS_PER_RULE],
            "security-severity": _security_severity(list(group), advisory),
        },
        "defaultConfiguration": {"level": _level_of(worst)},
    }


def _result_message(finding: Mapping[str, Any], advisory: Optional[Mapping[str, Any]]) -> str:
    """What was found and what to do about it, one sentence each, with no
    doubled period and no None: a finding without a title names its rule."""
    title = str(finding.get("title") or "").strip().rstrip(".")
    if not title:
        title = str(finding.get("rule") or "This finding")
    return f"{title}. {_fix_action(finding, advisory)}"


def _fingerprint(result: Mapping[str, Any]) -> str:
    return str((result.get("partialFingerprints") or {}).get(FINGERPRINT_KEY) or "")


def _bucket_of(result: Mapping[str, Any]) -> int:
    """The bucket of a split scope a result lands in, from its fingerprint
    alone, so it is the same in every scan."""
    digest = sha256(_fingerprint(result).encode("utf-8")).hexdigest()
    return int(digest[:8], 16) % SCOPE_BUCKETS


def _fits(run: Mapping[str, Any]) -> bool:
    """Whether a run stays under the per-run result and rule caps and,
    alone in a file, under the gzipped upload cap."""
    return (
        len(run["results"]) <= MAX_RESULTS_PER_RUN
        and len(run["tool"]["driver"]["rules"]) <= MAX_RULES_PER_RUN
        and _gzip_bytes([run]) <= MAX_UPLOAD_BYTES
    )


def _scope_runs(
    scope: str,
    scope_results: List[Dict[str, Any]],
    rules: Mapping[str, Dict[str, Any]],
    driver_version: str,
) -> List[Dict[str, Any]]:
    """The runs of one scope: one run named ``dep-scan/<scope>/`` when it
    fits the caps, else every one of the ``SCOPE_BUCKETS`` buckets, empty
    ones included, named ``dep-scan/<scope>/bucket-NN/``."""
    run = _run_of(scope_results, rules, driver_version, automation_id(scope))
    if _fits(run):
        return [run]
    buckets: List[List[Dict[str, Any]]] = [[] for _ in range(SCOPE_BUCKETS)]
    for result in scope_results:
        buckets[_bucket_of(result)].append(result)
    runs: List[Dict[str, Any]] = []
    for index, bucket in enumerate(buckets, start=1):
        run_id = automation_id(scope, f"bucket-{index:02d}")
        runs.extend(_bounded_runs(bucket, rules, driver_version, run_id))
    return runs


def _bounded_runs(
    results: List[Dict[str, Any]],
    rules: Mapping[str, Dict[str, Any]],
    driver_version: str,
    run_id: str,
) -> List[Dict[str, Any]]:
    """The run of one bucket, or, when even the bucket is over the caps,
    its results in fingerprint order halved until each part fits, the
    parts named ``<run id>part-N/``. One result alone over the size cap is
    kept whole, because SARIF has no smaller unit to split."""
    run = _run_of(results, rules, driver_version, run_id)
    if _fits(run):
        return [run]
    # The measuring id is as long as any part id the split can write.
    measure_id = f"{run_id}part-0000/"

    def halve(part: List[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
        if len(part) <= 1 or _fits(_run_of(part, rules, driver_version, measure_id)):
            return [part]
        middle = len(part) // 2
        return halve(part[:middle]) + halve(part[middle:])

    ordered = sorted(results, key=_fingerprint)
    return [
        _run_of(part, rules, driver_version, f"{run_id}part-{index}/")
        for index, part in enumerate(halve(ordered), start=1)
    ]


def _run_of(
    results: List[Dict[str, Any]],
    rules: Mapping[str, Dict[str, Any]],
    driver_version: str,
    run_id: str,
) -> Dict[str, Any]:
    """A run around ``results`` carrying the rules they use, in the order
    the results first use them."""
    used: Dict[str, None] = {}
    for result in results:
        used.setdefault(str(result.get("ruleId")), None)
    return _run(
        results=results,
        rules=[rules[rule_id] for rule_id in used],
        driver_version=driver_version,
        run_id=run_id,
    )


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
                    "text": "The root of the repository the scan read, or the scanned "
                    "directory when it is in no git work tree; artifact locations are "
                    "relative to it."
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
    repository_root: str = "",
    root_manifests: Sequence[str] = (),
    scope_of: Optional[Callable[[Mapping[str, Any]], str]] = None,
    known_scopes: Sequence[str] = (),
    skipped: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """The SARIF log documents the findings produce, at most one per
    ``MAX_RUNS_PER_FILE`` runs and per ``MAX_UPLOAD_BYTES`` of gzipped
    text. A scan whose findings fit the caps produces exactly one
    document. ``skipped``, when given, collects the findings the log left
    out for want of a rule or an id, for the caller to log and count. The
    other arguments are :func:`build_runs`'s."""
    runs = build_runs(
        findings,
        advisory_entries=advisory_entries,
        witness_paths=witness_paths,
        declaring=declaring,
        driver_version=driver_version,
        root=root,
        repository_root=repository_root,
        root_manifests=root_manifests,
        scope_of=scope_of,
        known_scopes=known_scopes,
        skipped=skipped,
    )
    return [build_log(group) for group in split_files(runs)]


def serialise(document: Mapping[str, Any]) -> str:
    """The canonical text of a SARIF log document, compact, with the keys
    in insertion order so the output is stable across runs."""
    return json.dumps(document, indent=None, separators=(",", ":"), ensure_ascii=False)
