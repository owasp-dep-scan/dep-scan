"""Remedy clusters: group fixable vulnerability findings into per-component upgrades.

A remedy cluster represents the changes to one package that resolve one or
more vulnerability findings. Components are grouped by their versionless
comparable package URL (percent-decoded, without qualifiers or subpath, NuGet
folded to lower case), using the same identity rule as fingerprints and
grading.

A package can be in use at several versions, often on separate release lines
(``ws`` 7.4.6 in one project and 8.18.0 in another). The target is computed
per version in use, from the fixed versions that are newer than that version,
so each line moves to the smallest version on or above it that leaves none of
its findings affected. A cluster therefore carries one entry in ``targets``
per distinct target version. A fixed version at or below the version in use
is never a target: such a finding is listed as unresolved because it is
fixed only on an older release line.

Target versions are computed with :func:`analysis_lib.helpers.max_version`,
:func:`analysis_lib.helpers.version_in_range` and ``vdb.lib.vers.vers_compare``,
reusing the existing ecosystem comparators without introducing a new one.
When ``verify_with_db`` is set, each target is looked up offline through
:func:`analysis_lib.search.find_vulns`. Only database rows for the cluster's
own advisories (or their aliases) may move a target; other advisories that
still match the target are reported in ``otherAdvisoriesAtTarget``. Each
target records ``targetCheck``: ``verified`` (the database has none of the
cluster's advisories at the target), ``moved`` (the first target was still
affected and the database's fix version, which then verified, replaced it),
``still-affected`` (the database still matches the target and names no newer
fix, so those findings are listed as unresolved), ``unverified`` (the
database is missing or empty, or the lookup failed) or ``not-checked`` (the
caller did not ask for the check).

dep-scan never edits files or runs package managers: upgrade commands are
rendered as plain text from ecosystem templates, only for package names and
versions that match the ecosystem's allowed characters, and transitive
components name their direct parents from the BOM dependency graph while
stating that resolving the parent's next version requires registry data.
"""

import hashlib
import os
import re
import shlex
import sqlite3
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import unquote

from analysis_lib.findings import handles
from analysis_lib.findings.decisions import (
    GRADE_ORDER,
    SUPPRESSING_STATES,
    _split_purl,
    alias_map_key,
)
from analysis_lib.findings.placement import Placement
from analysis_lib.purls import comparable_purl, purl_type
from analysis_lib.helpers import max_version, vers_scheme_for_purl, version_in_range
from packageurl import PackageURL
from vdb.lib.config import PLACEHOLDER_FIX_VERSION
from vdb.lib.vers import vers_compare

#: Ecosystems whose version strings carry a meaningful major version component.
MAJOR_VERSION_ECOSYSTEMS = frozenset(
    {
        "npm",
        "pypi",
        "maven",
        "golang",
        "cargo",
        "nuget",
        "gem",
        "composer",
        "swift",
        "pub",
        "hex",
        "cran",
        "cocoapods",
        "conan",
        "deb",
        "rpm",
        "apk",
    }
)

#: Ecosystems whose caret ranges treat a 0.x minor (and a 0.0.x patch) bump
#: as breaking.
CARET_ZERO_ECOSYSTEMS = frozenset({"npm", "cargo"})

#: Values of ``targetCheck``.
TARGET_CHECK_STATES = ("verified", "moved", "still-affected", "unverified", "not-checked")
_CHECK_SEVERITY = {
    "still-affected": 0,
    "unverified": 1,
    "not-checked": 2,
    "moved": 3,
    "verified": 4,
}

REASON_NO_FIX = "no fixed version in the database"
REASON_OLDER_LINE = "fixed only on an older release line"
REASON_UNATTRIBUTED = (
    "the finding names several packages and its fixed versions are not attributed to this one"
)

#: How many direct parents a cluster keeps (the full count is recorded).
MAX_DIRECT_PARENTS = 10
#: How many other advisories at a target are listed.
MAX_OTHER_ADVISORIES = 10

_LEADING_MAJOR_RE = re.compile(r"^(\d+)(?:[.\-_+~]|$)")
_SEMVER_PARTS_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_EPOCH_RE = re.compile(r"^(\d+):(.+)$")
_GO_MAJOR_SUFFIX_RE = re.compile(r"^(.+)/v(\d+)$")
_INVALID_FIX_VERSIONS = frozenset({"", "*", PLACEHOLDER_FIX_VERSION})

_SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_~-]*$")
_SAFE_OS_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_~:-]*$")
_SAFE_NAME_RES: Dict[str, "re.Pattern[str]"] = {
    "npm": re.compile(r"^(?:@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*$"),
    "pypi": re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$"),
    "maven": re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*(?::[A-Za-z0-9_][A-Za-z0-9_.-]*)?$"),
    "golang": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~-]*(?:/[A-Za-z0-9._~+-]+)*$"),
    "cargo": re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$"),
    "nuget": re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$"),
    "gem": re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$"),
    "composer": re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$"),
    "os": re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]*$"),
}
_OS_ECOSYSTEMS = ("deb", "rpm", "apk")
_NPM_OVERRIDE_HINT = 'npm "overrides", yarn "resolutions", pnpm "pnpm.overrides"'


def cluster_id(base_purl: str) -> str:
    """Stable cluster handle: ``cl-`` and the first 12 hex digits of SHA-256."""
    digest = hashlib.sha256(base_purl.encode("utf-8")).hexdigest()[:12]
    return f"cl-{digest}"


def _base_and_version(purl: str) -> Tuple[str, Optional[str]]:
    return _split_purl(purl)


def _clean_versions(raw: Any) -> List[str]:
    out: List[str] = []
    if not isinstance(raw, list):
        return out
    for item in raw:
        if isinstance(item, str):
            text = item.strip()
            if text and text not in _INVALID_FIX_VERSIONS and text not in out:
                out.append(text)
    return out


def _valid_fixed_versions(finding: Mapping[str, Any]) -> List[str]:
    fix = finding.get("fix")
    if not isinstance(fix, Mapping):
        return []
    return _clean_versions(fix.get("fixed_versions"))


def _min_version(versions: Sequence[str], *, purl: str) -> str:
    """Smallest version in ``versions`` using :func:`version_in_range`."""
    best = versions[0]
    for candidate in versions[1:]:
        if candidate == best:
            continue
        # candidate <= best under the ecosystem scheme
        if version_in_range(candidate, "0", best, purl=purl) and not version_in_range(
            best, "0", candidate, purl=purl
        ):
            best = candidate
    return best


def _is_newer(candidate: str, current: Optional[str], *, purl: str) -> bool:
    """True when ``candidate`` is strictly above ``current`` (unknown current: True)."""
    if not current:
        return True
    try:
        return not version_in_range(candidate, "0", current, purl=purl)
    except Exception:  # noqa: BLE001 - an unparsable version is never an upgrade
        return False


def _extract_major(version: Optional[str], ecosystem: str) -> Optional[Tuple[int, int]]:
    """Return ``(epoch, major)`` when the ecosystem and version carry majors."""
    if not version or ecosystem not in MAJOR_VERSION_ECOSYSTEMS:
        return None
    text = version.strip()
    epoch = 0
    if ecosystem in ("deb", "rpm"):
        epoch_match = _EPOCH_RE.match(text)
        if epoch_match:
            epoch = int(epoch_match.group(1))
            text = epoch_match.group(2)
    if ecosystem == "golang" and text.startswith(("v", "V")):
        text = text[1:]
    match = _LEADING_MAJOR_RE.match(text)
    if not match:
        return None
    digits = match.group(1)
    # 8+ digit leading numbers are date stamps or hashes, not semver majors.
    if len(digits) >= 8:
        return None
    return (epoch, int(digits))


def _compat_key(version: str, ecosystem: str) -> Optional[Tuple[int, ...]]:
    """The part of a version that must stay equal for a compatible upgrade.

    npm and Cargo caret ranges treat ``0.x`` minors and ``0.0.x`` patches as
    breaking, so ``0.31.1`` and ``0.35.5`` differ, as do ``0.0.3`` and ``0.0.4``.
    """
    major = _extract_major(version, ecosystem)
    if major is None:
        return None
    if ecosystem not in CARET_ZERO_ECOSYSTEMS or major[1] != 0:
        return major
    parts = _SEMVER_PARTS_RE.match(version.strip())
    if not parts:
        return major
    minor = parts.group(2)
    patch = parts.group(3)
    if minor is None:
        return major
    if int(minor) != 0:
        return (*major, int(minor))
    if patch is None:
        return (*major, 0)
    return (*major, 0, int(patch))


def crosses_major(
    versions_in_use: Sequence[Optional[str]],
    target_version: str,
    ecosystem: str,
) -> str:
    """Whether upgrading from ``versions_in_use`` to ``target_version`` crosses
    a major version under ``ecosystem``'s scheme: ``yes``, ``no`` or ``unknown``.

    For npm and Cargo a ``0.x`` minor or ``0.0.x`` patch move counts as a
    major move, following their caret semantics."""
    target_key = _compat_key(target_version, ecosystem)
    if target_key is None:
        return "unknown"
    saw_known = False
    saw_unknown = False
    for current in versions_in_use:
        if not current:
            saw_unknown = True
            continue
        current_key = _compat_key(current, ecosystem)
        if current_key is None:
            saw_unknown = True
            continue
        saw_known = True
        if current_key != target_key:
            return "yes"
    if saw_known and not saw_unknown:
        return "no"
    return "unknown"


def _parsed_purl(base_purl: str) -> Tuple[str, str, str]:
    """Return ``(ecosystem, namespace, name)`` decoded from ``base_purl``."""
    try:
        parsed = PackageURL.from_string(base_purl)
        return (
            (parsed.type or "").lower(),
            unquote(parsed.namespace or ""),
            unquote(parsed.name or ""),
        )
    except ValueError:
        eco = purl_type(base_purl)
        rest = base_purl.split("/", 1)[1] if "/" in base_purl else base_purl
        if "/" in rest:
            ns, name = rest.rsplit("/", 1)
            return eco, unquote(ns), unquote(name)
        return eco, "", unquote(rest)


def _short_purl(purl: str) -> str:
    return purl[len("pkg:") :] if purl.startswith("pkg:") else purl


_DISPLAY_NAME = re.compile(r"[\w@./+:~^=-]+", re.ASCII)


def _display_purl(purl: str) -> str:
    """A purl without its ``pkg:`` prefix as a sentence names it, with the
    percent-escapes decoded (``npm/@scope/name``). One that would decode to
    anything but the characters of a package name stays as written, so a
    name cannot add markup to the sentence."""
    short = _short_purl(purl)
    decoded = unquote(short)
    return decoded if _DISPLAY_NAME.fullmatch(decoded) else short


def _safe_name(eco: str, name: str) -> bool:
    pattern = _SAFE_NAME_RES.get("os" if eco in _OS_ECOSYSTEMS else eco)
    if pattern is None or not pattern.match(name):
        return False
    return not any(seg in (".", "..") for seg in name.split("/"))


def _safe_version(eco: str, version: str) -> bool:
    if eco in _OS_ECOSYSTEMS:
        return bool(_SAFE_OS_VERSION_RE.match(version))
    return bool(_SAFE_VERSION_RE.match(version))


def _go_version(version: str) -> str:
    return f"v{version}" if version and version[0].isdigit() else version


def _parent_text(parents: Sequence[Mapping[str, Any]], *, limit: int = 2) -> str:
    names: List[str] = []
    multi_project = len({p for parent in parents for p in parent.get("projects") or []}) > 1
    for parent in parents[:limit]:
        text = _display_purl(str(parent["purl"]))
        projects = list(parent.get("projects") or [])
        if multi_project and projects:
            text += (
                f" (in {projects[0]}"
                + (f" and {len(projects) - 1} more" if len(projects) > 1 else "")
                + ")"
            )
        names.append(text)
    joined = " or ".join(names)
    if len(parents) > limit:
        joined += f" (and {len(parents) - limit} more)"
    return joined


def upgrade_instruction(
    base_purl: str,
    target_version: str,
    *,
    dependency_type: str = "direct",
    direct_parents: Sequence[Mapping[str, Any]] = (),
) -> Tuple[Optional[str], Optional[str]]:
    """Text-only upgrade instruction for ``base_purl`` at ``target_version``.

    Returns ``(command, note)``. ``command`` is a shell command whose
    arguments are quoted with :func:`shlex.quote`, or None when no command
    applies; ``note`` is plain text that explains what to change, or why no
    command is printed. A command is printed only when the package name and
    version match the ecosystem's allowed characters."""
    eco, namespace, name = _parsed_purl(base_purl)
    if eco in ("npm", "composer", "maven"):
        pkg = f"{namespace}/{name}" if namespace else name
        if eco == "maven":
            pkg = f"{namespace}:{name}" if namespace else name
    elif eco == "golang":
        pkg = f"{namespace}/{name}" if namespace else name
    else:
        pkg = name
    version = _go_version(target_version) if eco == "golang" else target_version
    if not _safe_name(eco, pkg) or not _safe_version(eco, version):
        return None, (
            f"No command is printed because the package name or target version contains "
            f"characters outside the {eco or 'package'} naming rules."
        )
    q = shlex.quote
    if eco == "npm":
        # The recommendation names the direct parents; the note says how to
        # override without adding a new direct dependency.
        override = f"override {pkg} to {version} ({_NPM_OVERRIDE_HINT})"
        if dependency_type == "transitive":
            return None, f"Transitive: {override} instead of installing it."
        command = f"npm install {q(f'{pkg}@{version}')}"
        if dependency_type == "both":
            return command, f"Also transitive: {override} for the nested copies."
        return command, None
    if eco == "pypi":
        return f"pip install {q(f'{pkg}>={version}')}", None
    if eco == "maven":
        return None, f"Update {pkg} to {version} in pom.xml (or build.gradle)."
    if eco == "golang":
        if "+incompatible" in version:
            return f"go get {q(f'{pkg}@{version}')}", None
        target_major = _extract_major(version, "golang")
        match = _GO_MAJOR_SUFFIX_RE.match(pkg)
        stem, path_major = (match.group(1), int(match.group(2))) if match else (pkg, 1)
        new_major = target_major[1] if target_major else None
        if new_major is not None and new_major >= 2 and new_major != path_major:
            if pkg.startswith("gopkg.in/"):
                return None, (
                    f"{version} is a new major version; change the gopkg.in import path "
                    f"of {pkg} to its .v{new_major} form."
                )
            new_module = f"{stem}/v{new_major}"
            return f"go get {q(f'{new_module}@{version}')}", (
                f"{version} is published under module path {new_module}; update the import "
                f"paths. If that release has no go.mod, use "
                f"go get {stem}@{version}+incompatible instead."
            )
        return f"go get {q(f'{pkg}@{version}')}", None
    if eco == "cargo":
        return f"cargo update -p {q(pkg)} --precise {q(version)}", None
    if eco == "nuget":
        return f"dotnet add package {q(pkg)} --version {q(version)}", None
    if eco == "gem":
        return f"bundle update {q(pkg)}", f"Make sure the Gemfile allows {pkg} {version}."
    if eco == "composer":
        return f"composer require {q(f'{pkg}:^{version}')}", None
    if eco in _OS_ECOSYSTEMS:
        return None, (
            f"Upgrade OS package {pkg} to {version} or rebuild from an updated base image."
        )
    return None, f"Upgrade {base_purl} to {version}."


def upgrade_command(base_purl: str, target_version: str) -> Optional[str]:
    """Shell command that upgrades a direct ``base_purl`` to ``target_version``,
    or None when no command applies (see :func:`upgrade_instruction`)."""
    return upgrade_instruction(base_purl, target_version)[0]


def _vuln_version_maps(
    vulns: Optional[Iterable[Dict[str, Any]]],
) -> Tuple[Dict[Tuple[str, str], List[str]], Dict[Tuple[str, str], List[str]]]:
    """Map ``(normalised_rule, comparable_purl)`` to affected vers ranges and
    to the unaffected versions the VDR entry names for that component."""
    ranges: Dict[Tuple[str, str], List[str]] = {}
    unaffected: Dict[Tuple[str, str], List[str]] = {}
    for vuln in vulns or []:
        if not isinstance(vuln, dict):
            continue
        rule = alias_map_key(str(vuln.get("id") or ""))
        if not rule:
            continue
        for affect in vuln.get("affects") or []:
            if not isinstance(affect, dict) or not affect.get("ref"):
                continue
            key = (rule, comparable_purl(str(affect["ref"])))
            for ver in affect.get("versions") or []:
                if not isinstance(ver, dict):
                    continue
                if (
                    ver.get("status") == "affected"
                    and isinstance(ver.get("range"), str)
                    and ver["range"].strip()
                ):
                    ranges.setdefault(key, []).append(ver["range"].strip())
                elif ver.get("status") == "unaffected" and isinstance(ver.get("version"), str):
                    text = ver["version"].strip()
                    bucket = unaffected.setdefault(key, [])
                    if text and text not in _INVALID_FIX_VERSIONS and text not in bucket:
                        bucket.append(text)
    return ranges, unaffected


def _affected_ranges_from_vulns(
    vulns: Optional[Iterable[Dict[str, Any]]],
) -> Dict[Tuple[str, str], List[str]]:
    """Map ``(normalised_rule, comparable_purl)`` to affected vers ranges."""
    return _vuln_version_maps(vulns)[0]


def _target_affected_by_ranges(target: str, ranges: Sequence[str], *, purl: str) -> Optional[str]:
    """Return the first affected range that still contains ``target``, else None."""
    scheme = vers_scheme_for_purl(purl)
    for rng in ranges:
        expr = rng if rng.startswith("vers:") else f"vers:{scheme}/{rng}"
        try:
            if vers_compare(target, expr):
                return rng
        except Exception:  # noqa: BLE001 - malformed range never crashes clustering
            continue
    return None


def _pkg_entry_for_purl(purl: str) -> Dict[str, Any]:
    eco, namespace, name = _parsed_purl(purl.split("@", 1)[0])
    _, version = _base_and_version(purl)
    return {
        "vendor": namespace or eco,
        "name": name,
        "version": version or "",
        "purl": purl,
    }


def database_status() -> str:
    """State of the local vulnerability database: ``ready``, ``empty`` or ``missing``.

    The index file is opened read-only through ``sqlite3`` so the check never
    creates a database or rebinds vdb's own connections."""
    try:
        from vdb.lib import config as vdb_config
    except Exception:  # noqa: BLE001
        return "missing"
    data_file = getattr(vdb_config, "VDB_BIN_FILE", None)
    index_file = getattr(vdb_config, "VDB_BIN_INDEX", None)
    shards_dir = getattr(vdb_config, "VDB_SHARDS_DIR", None)
    has_shards = False
    if shards_dir and os.path.isdir(shards_dir):
        try:
            has_shards = any(name.endswith(".vdb7") for name in os.listdir(shards_dir))
        except OSError:
            has_shards = False
    if (
        not data_file
        or not index_file
        or not (os.path.isfile(data_file) and os.path.isfile(index_file))
    ):
        return "ready" if has_shards else "missing"
    row = None
    try:
        conn = sqlite3.connect(Path(index_file).resolve().as_uri() + "?mode=ro", uri=True)
        try:
            row = conn.execute("SELECT 1 FROM cve_index LIMIT 1").fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        row = None
    return "ready" if row or has_shards else "empty"


def _db_unavailable_note(state: str) -> str:
    return "vulnerability database empty" if state == "empty" else "vulnerability database missing"


def _default_db_lookup(ecosystem: str, purl: str) -> List[Dict[str, Any]]:
    """Query the local vdb offline for ``purl`` through ``find_vulns``."""
    from analysis_lib.search import find_vulns

    results, _, _ = find_vulns(ecosystem, [_pkg_entry_for_purl(purl)], False, "purl")
    return list(results or [])


def _row_ids(row: Mapping[str, Any]) -> Set[str]:
    ids: Set[str] = set()
    for key in ("cve_id", "id"):
        val = row.get(key)
        if isinstance(val, str) and val.strip():
            ids.add(alias_map_key(val))
    return ids


def _result_ids(results: Sequence[Dict[str, Any]]) -> Set[str]:
    ids: Set[str] = set()
    for row in results:
        if isinstance(row, dict):
            ids |= _row_ids(row)
    return ids


def _row_display_id(row: Mapping[str, Any]) -> str:
    for key in ("cve_id", "id"):
        val = row.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _finding_rule_keys(
    finding: Mapping[str, Any], alias_map: Optional[Mapping[str, Set[str]]] = None
) -> Set[str]:
    rule_key = alias_map_key(str(finding.get("rule") or ""))
    keys = {rule_key} if rule_key else set()
    if alias_map and rule_key in alias_map:
        keys |= alias_map[rule_key]
    return keys


def _is_suppressed(finding: Mapping[str, Any]) -> bool:
    triage = finding.get("triage")
    return isinstance(triage, Mapping) and triage.get("state") in SUPPRESSING_STATES


def _grade_of(finding: Mapping[str, Any]) -> Optional[str]:
    exp = finding.get("exploitability")
    return exp.get("grade") if isinstance(exp, Mapping) else None


def _highest_grade(findings: Sequence[Mapping[str, Any]]) -> Optional[str]:
    grades = [g for f in findings if (g := _grade_of(f)) in GRADE_ORDER]
    if not grades:
        return None
    return min(grades, key=lambda g: GRADE_ORDER.index(g))


def _grade_sort_index(grade: Optional[str]) -> int:
    return GRADE_ORDER.index(grade) if grade in GRADE_ORDER else len(GRADE_ORDER)


def _select_finding_fix(
    finding: Mapping[str, Any],
    fixed_versions: Sequence[str],
    sample_purl: str,
    affected_ranges: Sequence[str],
) -> str:
    """Pick the smallest fixed version for one finding that its affected
    ranges no longer contain. ``fixed_versions`` holds upgrades only."""
    if len(fixed_versions) == 1:
        return fixed_versions[0]
    safe = [
        ver
        for ver in fixed_versions
        if not _target_affected_by_ranges(ver, affected_ranges, purl=sample_purl)
    ]
    return _min_version(safe or list(fixed_versions), purl=sample_purl)


def _component_fixed_versions(
    finding: Mapping[str, Any],
    comp: str,
    unaffected: Mapping[Tuple[str, str], Sequence[str]],
) -> Tuple[List[str], Optional[str]]:
    """The fixed versions that apply to ``comp``, or a reason there are none.

    A finding that names several packages does not say which package each
    fixed version belongs to, so its versions apply to ``comp`` only when the
    VDR entry lists them for that component's ``affects`` ref."""
    fixed = _valid_fixed_versions(finding)
    comps = [c for c in finding.get("components") or [] if isinstance(c, str) and c.strip()]
    bases = {_base_and_version(c)[0] for c in comps}
    if len(bases) <= 1:
        return fixed, (None if fixed else REASON_NO_FIX)
    rule_key = alias_map_key(str(finding.get("rule") or ""))
    attributed = list(unaffected.get((rule_key, comparable_purl(comp)), ()))
    if attributed:
        return attributed, None
    return [], (REASON_UNATTRIBUTED if fixed else REASON_NO_FIX)


def _declared_parents(decl: Mapping[str, Any]) -> List[Tuple[str, List[str]]]:
    """``(parent, path)`` pairs one declaration records."""
    out: List[Tuple[str, List[str]]] = []
    raw = decl.get("directParents")
    if isinstance(raw, list) and raw:
        for item in raw:
            if isinstance(item, Mapping) and isinstance(item.get("purl"), str):
                path = [p for p in item.get("path") or [] if isinstance(p, str) and p]
                out.append((str(item["purl"]), path))
        return out
    path = [p for p in (decl.get("dependencyPath") or []) if isinstance(p, str) and p]
    if len(path) >= 2:
        out.append((path[0], path))
    return out


def _dependency_summary(
    declarations: Sequence[Mapping[str, Any]],
) -> Tuple[str, List[Dict[str, Any]], int, Optional[str]]:
    """Aggregate BOM declaration facts into dependencyType, the direct parents
    (each with the projects it is a parent in, capped), their full count and
    the transitive note."""
    saw_direct = False
    saw_transitive = False
    parents_by_purl: Dict[str, Dict[str, Any]] = {}
    extra_total = 0
    for decl in declarations:
        direct = decl.get("direct")
        if direct is True:
            saw_direct = True
        elif direct is False:
            saw_transitive = True
            project = str(decl["handle"]) if decl.get("handle") else None
            for parent_purl, path in _declared_parents(decl):
                entry: Optional[Dict[str, Any]] = parents_by_purl.get(parent_purl)
                if entry is None:
                    entry = {
                        "purl": parent_purl,
                        "handle": handles.component_handle(parent_purl),
                        "path": " > ".join(_display_purl(p) for p in path),
                        "projects": set(),
                    }
                    parents_by_purl[parent_purl] = entry
                if project:
                    entry["projects"].add(project)
            listed = decl.get("directParentsTotal")
            raw = decl.get("directParents")
            if isinstance(listed, int) and isinstance(raw, list) and listed > len(raw):
                extra_total = max(extra_total, listed - len(raw))
    if saw_direct and saw_transitive:
        dep_type = "both"
    elif saw_direct:
        dep_type = "direct"
    elif saw_transitive:
        dep_type = "transitive"
    else:
        dep_type = "unknown"
    ordered = sorted(parents_by_purl.values(), key=lambda p: (-len(p["projects"]), p["purl"]))
    total = len(ordered) + extra_total
    parents = [{**p, "projects": sorted(p["projects"])} for p in ordered[:MAX_DIRECT_PARENTS]]
    note: Optional[str] = None
    if dep_type in ("transitive", "both"):
        # directParents and the recommendation name the parents.
        note = (
            "Transitive: upgrade a direct parent or add an override. dep-scan does not "
            "resolve the parent's next version (that needs registry data)."
        )
    return dep_type, parents, total, note


def _plural(count: int) -> str:
    return "finding" if count == 1 else "findings"


def _from_text(from_versions: Sequence[str]) -> str:
    known = [v for v in from_versions if v and v != "unknown"]
    return f"from {', '.join(known)} " if known else ""


def _line_clause(
    short_pkg: str,
    from_versions: Sequence[str],
    target: str,
    dep_type: str,
    parents: Sequence[Mapping[str, Any]],
) -> str:
    frm = _from_text(from_versions)
    if dep_type == "transitive":
        if parents:
            return (
                f"upgrade direct parent {_parent_text(parents)} or override {short_pkg} "
                f"{frm}to {target}"
            )
        return f"override {short_pkg} {frm}to {target} or upgrade its direct parent"
    if dep_type == "both" and parents:
        return (
            f"upgrade {short_pkg} {frm}to {target} and override the copies under direct "
            f"parent {_parent_text(parents)}"
        )
    return f"upgrade {short_pkg} {frm}to {target}"


def _sentence(clause: str, count: int) -> str:
    return f"{clause[0].upper()}{clause[1:]} to resolve {count} {_plural(count)}."


def _db_check(
    lookup_fn: Callable[[str, str], List[Dict[str, Any]]],
    eco: str,
    base_purl: str,
    target: str,
    line_fixable: Sequence[Tuple[int, Dict[str, Any], str, List[str]]],
    alias_map: Optional[Mapping[str, Set[str]]],
    sample_purl: str,
) -> Tuple[str, str, Optional[str], Set[str], List[str]]:
    """Look up ``base_purl@target`` and move it only for the line's own advisories.

    Returns ``(target, state, note, still_affected_keys, other_advisories)``."""
    cluster_keys: Set[str] = set()
    for _idx, finding, _comp, _fixed in line_fixable:
        cluster_keys |= _finding_rule_keys(finding, alias_map)
    moved = False
    for _attempt in range(4):
        try:
            db_rows = lookup_fn(eco, f"{base_purl}@{target}")
        except Exception:  # noqa: BLE001
            return target, "unverified", "database lookup failed", set(), []
        relevant: List[Mapping[str, Any]] = []
        others: Set[str] = set()
        for row in db_rows or []:
            if not isinstance(row, dict):
                continue
            if _row_ids(row) & cluster_keys:
                relevant.append(row)
            elif _row_display_id(row):
                others.add(_row_display_id(row))
        other_list = sorted(others)[:MAX_OTHER_ADVISORIES]
        if not relevant:
            return target, ("moved" if moved else "verified"), None, set(), other_list
        next_fixes: List[str] = []
        for row in relevant:
            for key in ("fixed_location", "fix_version"):
                val = row.get(key)
                if isinstance(val, str) and val.strip() not in _INVALID_FIX_VERSIONS:
                    fix = _go_version(val.strip()) if eco == "golang" else val.strip()
                    if _is_newer(fix, target, purl=sample_purl):
                        next_fixes.append(fix)
        if next_fixes:
            candidate = max_version([target, *next_fixes], purl=sample_purl)
            if candidate and candidate != target:
                target = candidate
                moved = True
                continue
        still: Set[str] = set()
        for row in relevant:
            still |= _row_ids(row)
        return (
            target,
            "still-affected",
            "the database matches the target and names no newer fix",
            still & cluster_keys,
            other_list,
        )
    return (
        target,
        "still-affected",
        "the database kept naming newer fixes; the check stopped after four lookups",
        set(cluster_keys),
        [],
    )


def _worst_check(states: Iterable[str]) -> str:
    states = list(states)
    if not states:
        return "not-checked"
    return min(states, key=lambda s: _CHECK_SEVERITY.get(s, 0))


def build_remedy_clusters(
    findings: Sequence[Dict[str, Any]],
    *,
    focus_positions: Optional[Mapping[int, int]] = None,
    placement: Optional[Placement] = None,
    declarations_by_comparable: Optional[Mapping[str, Sequence[Mapping[str, Any]]]] = None,
    vulns: Optional[Iterable[Dict[str, Any]]] = None,
    alias_map: Optional[Mapping[str, Set[str]]] = None,
    db_lookup: Optional[Callable[[str, str], List[Dict[str, Any]]]] = None,
    verify_with_db: bool = False,
    db_state: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Build ordered remedy clusters for the vulnerability findings.

    ``focus_positions`` maps a finding's index in ``findings`` to its 1-based
    position in the focus set (only for findings in the focus set).
    ``declarations_by_comparable`` maps each comparable purl to its BOM
    declaration dicts (as returned by :func:`depscan.lib.resolve.declaration_facts`,
    optionally with ``directParents`` and ``directParentsTotal``).

    When ``verify_with_db`` is True (or ``db_lookup`` is passed), every target
    ``base_purl@target`` is checked offline through ``find_vulns`` (or
    ``db_lookup``). ``db_state`` overrides :func:`database_status`; when the
    database is not ``ready`` the targets are ``unverified``.

    A component whose findings have no usable fixed version still gets a
    cluster, with no targets and every finding listed as unresolved.
    """
    focus_pos = focus_positions or {}
    vulns_list = list(vulns or [])
    affected_ranges, unaffected_map = _vuln_version_maps(vulns_list)
    lookup_fn: Optional[Callable[[str, str], List[Dict[str, Any]]]] = None
    unavailable_note: Optional[str] = None
    if db_lookup is not None or verify_with_db:
        state = db_state or ("ready" if db_lookup is not None else database_status())
        if state == "ready":
            lookup_fn = db_lookup if db_lookup is not None else _default_db_lookup
        else:
            unavailable_note = _db_unavailable_note(state)

    # Group active vulnerability findings by versionless comparable package identity.
    groups: Dict[str, List[Tuple[int, Dict[str, Any], str]]] = {}
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        if finding.get("category") != "vulnerability":
            continue
        if _is_suppressed(finding):
            continue
        components = finding.get("components")
        if not isinstance(components, list) or not components:
            continue
        for comp in components:
            if not isinstance(comp, str) or not comp.strip():
                continue
            base, _ = _base_and_version(comp)
            if not base:
                continue
            groups.setdefault(base, []).append((index, finding, comp))

    clusters: List[Dict[str, Any]] = []
    for base_purl, entries in groups.items():
        eco = purl_type(base_purl)
        short_pkg = _display_purl(base_purl)
        unresolved: List[Dict[str, Any]] = []

        def _unresolved(finding: Mapping[str, Any], comp: str, reason: str) -> None:
            unresolved.append(
                {
                    "id": str(finding.get("id") or ""),
                    "rule": str(finding.get("rule") or ""),
                    "component": comp,
                    "reason": reason,
                }
            )

        # Split the findings by the version in use; each version is its own line.
        lines: Dict[str, List[Tuple[int, Dict[str, Any], str, List[str]]]] = {}
        for idx, finding, comp in entries:
            fixed, reason = _component_fixed_versions(finding, comp, unaffected_map)
            if eco == "golang":
                fixed = list(dict.fromkeys(_go_version(v) for v in fixed))
            if not fixed:
                _unresolved(finding, comp, reason or REASON_NO_FIX)
                continue
            _, cur_ver = _base_and_version(comp)
            upgrades = [v for v in fixed if _is_newer(v, cur_ver, purl=comp)]
            if not upgrades:
                _unresolved(finding, comp, REASON_OLDER_LINE)
                continue
            lines.setdefault(cur_ver or "", []).append((idx, finding, comp, upgrades))

        # Compute one target per version in use.
        line_results: List[Dict[str, Any]] = []
        for cur_ver, line_fixable in sorted(lines.items()):
            sample_purl = line_fixable[0][2]
            picks: List[str] = []
            for _idx, finding, comp, upgrades in line_fixable:
                rkey = (alias_map_key(str(finding.get("rule") or "")), comparable_purl(comp))
                picks.append(
                    _select_finding_fix(
                        finding, upgrades, sample_purl, affected_ranges.get(rkey, ())
                    )
                )
            target = max_version(picks, purl=sample_purl)
            if not target:
                for _idx, finding, comp, _up in line_fixable:
                    _unresolved(finding, comp, "the fixed versions could not be compared")
                continue
            # Advance when an affected range still contains the target and the
            # finding's own fixed versions name a higher unaffected version.
            for _ in range(3):
                higher: List[str] = []
                for _idx, finding, comp, upgrades in line_fixable:
                    rkey = (alias_map_key(str(finding.get("rule") or "")), comparable_purl(comp))
                    ranges = affected_ranges.get(rkey, ())
                    if _target_affected_by_ranges(target, ranges, purl=sample_purl) is not None:
                        for ver in upgrades:
                            if (
                                _is_newer(ver, target, purl=sample_purl)
                                and _target_affected_by_ranges(ver, ranges, purl=sample_purl)
                                is None
                            ):
                                higher.append(ver)
                if not higher:
                    break
                next_target = max_version([target, *higher], purl=sample_purl)
                if not next_target or next_target == target:
                    break
                target = next_target

            check_state = "not-checked"
            check_note: Optional[str] = None
            still_keys: Set[str] = set()
            others: List[str] = []
            if lookup_fn is not None:
                target, check_state, check_note, still_keys, others = _db_check(
                    lookup_fn, eco, base_purl, target, line_fixable, alias_map, sample_purl
                )
            elif unavailable_note is not None:
                check_state, check_note = "unverified", unavailable_note

            resolved_entries: List[Tuple[int, Dict[str, Any], str]] = []
            for idx, finding, comp, _up in line_fixable:
                rkey = (alias_map_key(str(finding.get("rule") or "")), comparable_purl(comp))
                rule_str = str(finding.get("rule") or "")
                bad_range = _target_affected_by_ranges(
                    target, affected_ranges.get(rkey, ()), purl=sample_purl
                )
                if bad_range is not None:
                    _unresolved(
                        finding,
                        comp,
                        f"target version {target} is still within affected range {bad_range}",
                    )
                elif still_keys and (_finding_rule_keys(finding, alias_map) & still_keys):
                    _unresolved(
                        finding,
                        comp,
                        f"target version {target} is still affected by {rule_str} in the database",
                    )
                else:
                    resolved_entries.append((idx, finding, comp))
            if not resolved_entries:
                continue
            line_results.append(
                {
                    "from": cur_ver or "unknown",
                    "comparables": {comparable_purl(c) for _i, _f, c in resolved_entries},
                    "target": target,
                    "state": check_state,
                    "note": check_note,
                    "others": others,
                    "resolved": resolved_entries,
                }
            )

        # Collect versions in use per unit and project.
        versions_map: Dict[str, Dict[str, Any]] = {}
        decls_by_cmp: Dict[str, List[Mapping[str, Any]]] = {}
        for idx, finding, comp in entries:
            cmp_key = comparable_purl(comp)
            _, ver = _base_and_version(comp)
            ver_entry = versions_map.setdefault(
                cmp_key,
                {
                    "version": ver or "unknown",
                    "purl": comp,
                    "componentHandle": handles.component_handle(comp),
                    "units": set(),
                    "projects": set(),
                },
            )
            if placement is not None:
                where = placement.of(finding)
                ver_entry["units"].update(where.units)
                ver_entry["projects"].update(
                    handles.project_handle(u or None, t, k) for u, t, k in where.projects
                )
            if (
                declarations_by_comparable
                and cmp_key in declarations_by_comparable
                and cmp_key not in decls_by_cmp
            ):
                decls_by_cmp[cmp_key] = list(declarations_by_comparable[cmp_key])
                for decl in decls_by_cmp[cmp_key]:
                    if decl.get("unit"):
                        ver_entry["units"].add(str(decl["unit"]))
                    if decl.get("handle"):
                        ver_entry["projects"].add(str(decl["handle"]))

        versions_in_use = [
            {
                "version": item["version"],
                "purl": item["purl"],
                "componentHandle": item["componentHandle"],
                "units": sorted(item["units"]),
                "projects": sorted(item["projects"]),
            }
            for _, item in sorted(versions_map.items())
        ]
        component_handles = [item["componentHandle"] for item in versions_in_use]
        all_decls = [d for key in sorted(decls_by_cmp) for d in decls_by_cmp[key]]
        dep_type, direct_parents, parents_total, transitive_note = _dependency_summary(all_decls)

        # Merge lines that reach the same target into one target entry.
        merged: Dict[str, Dict[str, Any]] = {}
        for line in line_results:
            slot = merged.setdefault(
                line["target"],
                {
                    "from": [],
                    "comparables": set(),
                    "states": [],
                    "notes": [],
                    "others": set(),
                    "resolved": [],
                },
            )
            slot["from"].append(line["from"])
            slot["comparables"] |= line["comparables"]
            slot["states"].append(line["state"])
            if line["note"] and line["note"] not in slot["notes"]:
                slot["notes"].append(line["note"])
            slot["others"].update(line["others"])
            slot["resolved"].extend(line["resolved"])

        targets: List[Dict[str, Any]] = []
        for target, slot in merged.items():
            line_decls = [
                d for key in sorted(slot["comparables"]) for d in decls_by_cmp.get(key, ())
            ]
            line_type, line_parents, _total, _note = _dependency_summary(line_decls)
            resolved_findings = [f for _, f, _ in slot["resolved"]]
            count = len(slot["resolved"])
            command, command_note = upgrade_instruction(
                base_purl, target, dependency_type=line_type, direct_parents=line_parents
            )
            clause = _line_clause(short_pkg, slot["from"], target, line_type, line_parents)
            targets.append(
                {
                    "fromVersions": slot["from"],
                    "targetVersion": target,
                    "crossesMajor": crosses_major(
                        [v if v != "unknown" else None for v in slot["from"]], target, eco
                    ),
                    "dependencyType": line_type,
                    "directParents": [p["purl"] for p in line_parents],
                    "resolves": sorted(
                        {str(f.get("id") or "") for f in resolved_findings if f.get("id")}
                    ),
                    "resolvedRules": sorted(
                        {str(f.get("rule") or "") for f in resolved_findings if f.get("rule")}
                    ),
                    "resolvesCount": count,
                    "targetCheck": _worst_check(slot["states"]),
                    "targetCheckNote": "; ".join(slot["notes"]) or None,
                    "otherAdvisoriesAtTarget": sorted(slot["others"])[:MAX_OTHER_ADVISORIES],
                    "upgradeCommand": command,
                    "upgradeNote": command_note,
                    "recommendation": _sentence(clause, count),
                    "_clause": clause,
                    "_resolved": slot["resolved"],
                }
            )
        targets.sort(key=lambda t: (t["fromVersions"][0], t["targetVersion"]))

        resolved_entries_all = [e for t in targets for e in t["_resolved"]]
        resolved_findings_all = [f for _, f, _ in resolved_entries_all]
        focus_ranks = [focus_pos[idx] for idx, _, _ in resolved_entries_all if idx in focus_pos]
        best_focus = min(focus_ranks) if focus_ranks else None
        resolved_ids = sorted(
            {str(f.get("id") or "") for f in resolved_findings_all if f.get("id")}
        )
        resolved_rules = sorted(
            {str(f.get("rule") or "") for f in resolved_findings_all if f.get("rule")}
        )
        unresolved.sort(key=lambda u: (u["rule"], u["id"], u["component"]))
        total_resolved = len(resolved_entries_all)
        if len(targets) == 1:
            recommendation = targets[0]["recommendation"]
        elif targets:
            clauses = [t["_clause"] for t in targets]
            joined = (
                " and ".join(clauses)
                if len(clauses) == 2
                else "; ".join(clauses[:-1]) + "; and " + clauses[-1]
            )
            recommendation = _sentence(joined, total_resolved)
        else:
            recommendation = (
                f"No upgrade of {short_pkg} resolves its {len(unresolved)} "
                f"{_plural(len(unresolved))}; see the unresolved list for the reasons."
            )
        major_values = {t["crossesMajor"] for t in targets}
        if "yes" in major_values:
            major = "yes"
        elif major_values == {"no"}:
            major = "no"
        else:
            major = "unknown"
        for target_entry in targets:
            target_entry.pop("_clause", None)
            target_entry.pop("_resolved", None)

        cluster: Dict[str, Any] = {
            "id": cluster_id(base_purl),
            "package": base_purl,
            "ecosystem": eco or "unknown",
            "componentHandle": component_handles[0]
            if component_handles
            else handles.component_handle(base_purl),
            "componentHandles": component_handles,
            "versionsInUse": versions_in_use,
            "targetVersion": targets[0]["targetVersion"] if len(targets) == 1 else None,
            "targets": targets,
            "crossesMajor": major,
            "dependencyType": dep_type,
            "directParents": direct_parents,
            "directParentsTotal": parents_total,
            "resolves": resolved_ids,
            "resolvedRules": resolved_rules,
            "resolvesCount": total_resolved,
            "unresolved": unresolved,
            "unresolvedCount": len(unresolved),
            "highestGrade": _highest_grade(resolved_findings_all),
            "inFocus": best_focus is not None,
            "bestFocusPosition": best_focus,
            "upgradeCommand": targets[0]["upgradeCommand"] if len(targets) == 1 else None,
            "recommendation": recommendation,
            "targetCheck": _worst_check(t["targetCheck"] for t in targets),
        }
        notes = {t["targetCheckNote"] for t in targets}
        if len(notes) == 1 and None not in notes:
            cluster["targetCheckNote"] = notes.pop()
        if transitive_note:
            cluster["transitiveNote"] = transitive_note
        clusters.append(cluster)

    clusters.sort(
        key=lambda c: (
            c["bestFocusPosition"] if c["bestFocusPosition"] is not None else 10**9,
            -c["resolvesCount"],
            _grade_sort_index(c["highestGrade"]),
            c["package"],
        )
    )
    return clusters


def finding_target(cluster: Mapping[str, Any], finding_id: str) -> Optional[Mapping[str, Any]]:
    """The entry of ``cluster['targets']`` that resolves ``finding_id``, if any."""
    for target in cluster.get("targets") or []:
        if isinstance(target, Mapping) and finding_id in (target.get("resolves") or []):
            return target
    return None


def apply_cluster_recommendations(
    findings: List[Dict[str, Any]],
    clusters: Sequence[Mapping[str, Any]],
) -> None:
    """Populate ``fix.recommendation`` on findings from their remedy cluster.

    Each finding gets the recommendation of the target that resolves it, the
    same text the focus document shows. ``fix.upgrade_path`` is intentionally
    left unset for single-bump upgrades because the finding schema defines
    ``upgrade_path`` as ordered intermediate steps when a single bump is not
    possible.
    """
    by_finding: Dict[str, str] = {}
    for cluster in clusters:
        for target in cluster.get("targets") or []:
            rec = target.get("recommendation") if isinstance(target, Mapping) else None
            if not isinstance(rec, str) or not rec:
                continue
            for fid in target.get("resolves") or []:
                if isinstance(fid, str) and fid not in by_finding:
                    by_finding[fid] = rec
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        fid = str(finding.get("id") or "")
        if fid not in by_finding:
            continue
        fix = finding.get("fix")
        if isinstance(fix, dict) and not fix.get("recommendation"):
            fix["recommendation"] = by_finding[fid]


def verify_clusters_offline(
    clusters: Sequence[Mapping[str, Any]],
    *,
    alias_map: Optional[Mapping[str, Set[str]]] = None,
    db_lookup: Optional[Callable[[str, str], List[Dict[str, Any]]]] = None,
    db_state: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Offline check: look up ``package@targetVersion`` for every target in vdb
    via ``find_vulns`` and confirm none of the target's resolved advisories
    still matches it.

    When the database is missing or empty, every entry has ``state``
    ``unverified`` and ``ok`` False: an empty answer from no database is not
    a pass."""
    state = db_state or ("ready" if db_lookup is not None else database_status())
    lookup_fn = db_lookup if db_lookup is not None else _default_db_lookup
    report: List[Dict[str, Any]] = []
    for cluster in clusters:
        base_purl = str(cluster.get("package") or "")
        eco = str(cluster.get("ecosystem") or purl_type(base_purl))
        for target in cluster.get("targets") or []:
            version = str(target.get("targetVersion") or "")
            target_purl = f"{base_purl}@{version}"
            entry: Dict[str, Any] = {
                "clusterId": cluster.get("id"),
                "package": base_purl,
                "fromVersions": list(target.get("fromVersions") or []),
                "targetVersion": version,
                "targetPurl": target_purl,
            }
            if state != "ready":
                entry.update({"state": "unverified", "ok": False, "stillAffected": []})
                report.append(entry)
                continue
            hit_ids = _result_ids(lookup_fn(eco, target_purl))
            still: List[str] = []
            for rule in target.get("resolvedRules") or []:
                rkey = alias_map_key(str(rule))
                keys = {rkey} | (alias_map.get(rkey, set()) if alias_map else set())
                if keys & hit_ids:
                    still.append(str(rule))
            entry.update(
                {
                    "state": "verified" if not still else "still-affected",
                    "ok": not still,
                    "stillAffected": still,
                }
            )
            report.append(entry)
    return report
