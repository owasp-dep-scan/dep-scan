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
:func:`analysis_lib.search.find_vulns` and :func:`check_target` picks the
version to recommend. A target moves while the database still matches the
cluster's own advisories (or their aliases) and names a newer fix. Once they
are clear, it also moves past advisories the version in use does not have,
as long as their fixes stay on the target's major version. Advisories the
version in use already has never move a target. ``otherAdvisoriesAtTarget``
lists every other advisory at the final target, ``newAdvisoriesAtTarget`` the
ones the version in use does not have, and ``targetWarning`` is the text about
those that the recommendation ends with. ``alternative`` is a version beyond
the target's major version, named as a fix by the database, that adds fewer
advisories (:func:`find_alternative`); it is never the target. Each target records
``targetCheck``: ``verified`` (the database has none of the cluster's
advisories at the target), ``moved`` (the same holds, after a later version
replaced the first target; ``targetCheckNote`` says why),
``still-affected`` (the database still matches the target and names no newer
fix, so those findings are listed as unresolved), ``unverified`` (the
database is missing or empty, or the lookup failed) or ``not-checked`` (the
caller did not ask for the check).

A package can continue under a new name (:mod:`analysis_lib.renames`). When
the old name has no version that resolves every finding of a version in use,
the target is the new name at a version :func:`check_target` picks from the
database rows of that name (:func:`plan_replacement`). Such a target carries
``replacement``, and its ``targetVersion`` belongs to
``replacement["package"]``, never to the cluster's package. The cluster's own
``targetVersion`` is then None. A rename never adds a finding.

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
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import unquote

from analysis_lib.component_roles import bundled_in, is_scanned_project
from analysis_lib.findings import handles
from analysis_lib.findings.decisions import (
    GRADE_ORDER,
    SUPPRESSING_STATES,
    _split_purl,
    alias_map_key,
)
from analysis_lib.findings.placement import Placement
from analysis_lib.notices import (
    BUNDLED_ADVICE,
    REASON_UNMAINTAINED,
    is_unmaintained,
    unmaintained_advice,
)
from analysis_lib.purls import comparable_purl, purl_type
from analysis_lib.helpers import max_version, vers_scheme_for_purl, version_in_range
from analysis_lib.platform_builds import (
    main_build_note,
    other_build_note,
    split_fixes,
    usable_fix,
)
from analysis_lib.renames import RENAMES, Rename, exists_under_name, rename_of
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

#: The most findings a saved smaller step may count, and what an advisory id
#: in one looks like. Anything else in a findings document is no answer.
MAX_SAVED_COUNT = 1_000_000
_ADVISORY_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z")

#: Values of ``targetCheck``.
TARGET_CHECK_STATES = ("verified", "moved", "still-affected", "unverified", "not-checked")
_CHECK_SEVERITY = {
    "still-affected": 0,
    "unverified": 1,
    "not-checked": 2,
    "moved": 3,
    "verified": 4,
}

#: ``(ecosystem, purl)`` to the database rows that match the purl. A purl
#: without a version asks for every row of the package.
Lookup = Callable[[str, str], List[Dict[str, Any]]]

PROJECT_NOTE = (
    "This is the scanned project itself and not a dependency, so there is no command to run: "
    "use the newer release, or bring its fixes into your copy of the source."
)
REASON_NO_FIX = "no fixed version in the database"
REASON_OLDER_LINE = "fixed only on an older release line"
REASON_UNATTRIBUTED = (
    "the finding names several packages and its fixed versions are not attributed to this one"
)

#: How many direct parents a cluster keeps (the full count is recorded).
MAX_DIRECT_PARENTS = 10
#: How many other advisories at a target are listed.
MAX_OTHER_ADVISORIES = 10
#: How many advisories a sentence names before "and N more".
MAX_NAMED_ADVISORIES = 2
#: How many bundled components the text of a cluster names.
MAX_NAMED_BUNDLED = 3
#: How many lookups one search for a target may take: first until the own
#: advisories are clear, then again to get past new ones.
MAX_TARGET_LOOKUPS = 4
#: How many answers of the default database lookup are kept in memory.
MAX_REMEMBERED_LOOKUPS = 4096

_LEADING_MAJOR_RE = re.compile(r"^(\d+)(?:[.\-_+~]|$)")
_SEMVER_PARTS_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_EPOCH_RE = re.compile(r"^(\d+):(.+)$")
_GO_MAJOR_SUFFIX_RE = re.compile(r"^(.+)/v(\d+)$")
_PRERELEASE_RE = re.compile(
    r"(?:^|[\d.\-_~])(?:alpha|beta|rc|cr|pre|preview|prerelease|dev|snapshot|canary|next|"
    r"nightly|milestone)(?![a-z])",
    re.IGNORECASE,
)
_SHORT_PRERELEASE_RES: Dict[str, "re.Pattern[str]"] = {
    "pypi": re.compile(r"\d[.\-_]?[abc]\d", re.IGNORECASE),
    "maven": re.compile(r"[.\-][abm]\d", re.IGNORECASE),
}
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


def same_version(left: str, right: str) -> bool:
    """Whether two spellings name one version; Go versions may lack the ``v``."""
    return left.strip().removeprefix("v") == right.strip().removeprefix("v")


def _npm_replacement(
    old: str, new: str, version: str, dependency_type: str
) -> Tuple[Optional[str], Optional[str]]:
    """How to replace the npm package ``old`` with ``new``.

    The old package goes first: both can install the same commands, and
    removing it last would remove them again. Asking the registry for the
    version comes before that, so a version that is not published there stops
    the command with the project unchanged. An override needs npm's alias form
    (``npm:name@version``), which yarn and pnpm read too."""
    override = f'map "{old}" to "npm:{new}@{version}" ({_NPM_OVERRIDE_HINT})'
    if dependency_type == "transitive":
        return None, (
            f"Transitive: {override} instead of installing it, once npm has that version."
        )
    wanted = shlex.quote(f"{new}@{version}")
    command = (
        f"npm view {wanted} version && npm uninstall {shlex.quote(old)} && npm install {wanted}"
    )
    note = "Add --save-dev to the install for a development dependency."
    if dependency_type == "both":
        note += f" Also transitive: {override} for the nested copies."
    return command, note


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


def _registry_name(base_purl: str) -> Tuple[str, str]:
    """The ecosystem of ``base_purl`` and the name its package manager uses."""
    eco, namespace, name = _parsed_purl(base_purl)
    if not namespace or eco not in ("npm", "composer", "maven", "golang"):
        return eco, name
    return eco, f"{namespace}:{name}" if eco == "maven" else f"{namespace}/{name}"


def upgrade_instruction(
    base_purl: str,
    target_version: str,
    *,
    dependency_type: str = "direct",
    direct_parents: Sequence[Mapping[str, Any]] = (),
    replaced_by: Optional[str] = None,
    project: bool = False,
) -> Tuple[Optional[str], Optional[str]]:
    """Text-only upgrade instruction for ``base_purl`` at ``target_version``.

    With ``replaced_by``, the purl of the package's new name, the version is
    one of that package and the instruction replaces the old one. With
    ``project`` the package is the scanned project, which no command installs.

    Returns ``(command, note)``. ``command`` is a shell command whose
    arguments are quoted with :func:`shlex.quote`, or None when no command
    applies; ``note`` is plain text that explains what to change, or why no
    command is printed. A command is printed only when the package name and
    version match the ecosystem's allowed characters."""
    if project:
        return None, PROJECT_NOTE
    eco, pkg = _registry_name(base_purl)
    new_eco, new_pkg = _registry_name(replaced_by) if replaced_by else (eco, pkg)
    version = _go_version(target_version) if new_eco == "golang" else target_version
    if (
        not _safe_name(eco, pkg)
        or not _safe_name(new_eco, new_pkg)
        or not _safe_version(new_eco, version)
    ):
        return None, (
            f"No command is printed because the package name or target version contains "
            f"characters outside the {eco or 'package'} naming rules."
        )
    if replaced_by:
        if eco == "npm" and new_eco == "npm":
            return _npm_replacement(pkg, new_pkg, version, dependency_type)
        return None, f"Replace {pkg} with {new_pkg} {version}."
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
    """Query the local vdb offline for ``purl`` through ``find_vulns``, or for
    every row of the package when the purl names no version."""
    from analysis_lib.search import canonicalize_search_purl, find_vulns, search_by_purl_like

    if _base_and_version(purl)[1] is None:
        # find_vulns skips a purl without a version.
        return list(search_by_purl_like(canonicalize_search_purl(purl), with_data=True) or [])
    results, _, _ = find_vulns(ecosystem, [_pkg_entry_for_purl(purl)], False, "purl")
    return list(results or [])


_ROW_FIELDS = ("cve_id", "id", "fixed_location", "fix_version", "is_malware", "vers")
_remembered: Tuple[Any, Dict[Tuple[str, str], List[Dict[str, Any]]]] = (None, {})


def _database_signature() -> Tuple[Any, ...]:
    """What the answers of :func:`_default_db_lookup` depend on: the search
    functions, the database and shard files, and the custom data in memory."""
    from analysis_lib import search
    from vdb.lib import config as vdb_config
    from vdb.lib import search as vdb_search

    paths = [getattr(vdb_config, name, None) for name in ("VDB_BIN_FILE", "VDB_BIN_INDEX")]
    shards_dir = getattr(vdb_config, "VDB_SHARDS_DIR", None)
    if shards_dir and os.path.isdir(shards_dir):
        paths.extend(os.path.join(shards_dir, name) for name in sorted(os.listdir(shards_dir)))
    files = []
    for path in paths:
        try:
            info = os.stat(str(path))
            files.append((str(path), info.st_mtime_ns, info.st_size))
        except OSError:
            files.append((str(path), 0, 0))
    custom = getattr(vdb_search, "CUSTOM_DATA_CACHE", None)
    return (
        _default_db_lookup,
        search.find_vulns,
        tuple(files),
        id(custom),
        len(custom) if custom else 0,
    )


def remembering_lookup(db_lookup: Optional[Lookup] = None) -> Lookup:
    """``db_lookup``, or the local database's own, asked once per version.

    The answers of the local database are kept for the whole process, because
    a scan builds its clusters several times; they are dropped when the
    database changes. Those of a lookup the caller passes live only as long as
    the returned function. A lookup that raises is asked again."""
    global _remembered
    lookup = db_lookup or _default_db_lookup
    answers: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    if db_lookup is None:
        try:
            signature = _database_signature()
        except OSError:
            signature = None
        if signature is not None:
            if _remembered[0] != signature:
                _remembered = (signature, {})
            answers = _remembered[1]

    def ask(eco: str, purl: str) -> List[Dict[str, Any]]:
        key = (eco, purl)
        rows = answers.get(key)
        if rows is None:
            rows = [
                {name: row[name] for name in _ROW_FIELDS if name in row}
                for row in lookup(eco, purl) or []
                if isinstance(row, dict)
            ]
            if len(answers) >= MAX_REMEMBERED_LOOKUPS:
                answers.clear()
            answers[key] = rows
        return rows

    return ask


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


#: The ids that name one vulnerability. A distribution's errata id, such as
#: ``RHSA``, covers a whole update and is shared by unrelated vulnerabilities.
_VULNERABILITY_ID_RE = re.compile(r"(?:cve|ghsa|go|rustsec|pysec)-", re.IGNORECASE)


def _vulnerability_ids(
    finding: Mapping[str, Any], alias_map: Optional[Mapping[str, Set[str]]]
) -> Set[str]:
    return {k for k in _finding_rule_keys(finding, alias_map) if _VULNERABILITY_ID_RE.match(k)}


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
    VDR entry lists them for that component's ``affects`` ref. A version that
    was only published under the package's new name is no fix for the old, and
    neither is one for another platform (guava ``-android`` for ``-jre``)."""
    fixed, others = split_fixes(comp, _valid_fixed_versions(finding))
    no_fix = other_build_note(comp, others) if others else REASON_NO_FIX
    comps = [c for c in finding.get("components") or [] if isinstance(c, str) and c.strip()]
    bases = {_base_and_version(c)[0] for c in comps}
    if len(bases) <= 1:
        return fixed, (None if fixed else no_fix)
    rule_key = alias_map_key(str(finding.get("rule") or ""))
    attributed, _others = split_fixes(comp, unaffected.get((rule_key, comparable_purl(comp)), ()))
    if attributed:
        return attributed, None
    return [], (REASON_UNATTRIBUTED if fixed else no_fix)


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
    replaced_by: Optional[str] = None,
    project: bool = False,
) -> str:
    frm = _from_text(from_versions)
    if project:
        old = f"{short_pkg} {frm.removeprefix('from ')}".rstrip()
        new = f"{_display_purl(replaced_by)} {target}" if replaced_by else target
        return f"move the scanned project itself, {old}, to its newer release {new}"
    if replaced_by:
        old = f"{short_pkg} {frm.removeprefix('from ')}".rstrip()
        new = f"{_display_purl(replaced_by)} {target}"
        if dep_type == "transitive":
            parent = f"direct parent {_parent_text(parents)}" if parents else "its direct parent"
            return f"override {old} with {new} or upgrade {parent} to a version that uses it,"
        if dep_type == "both" and parents:
            return (
                f"replace {old} with {new} and override the copies under direct parent "
                f"{_parent_text(parents)}"
            )
        return f"replace {old} with {new}"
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


def _with_warnings(sentence: str, warnings: Sequence[Optional[str]]) -> str:
    return " ".join(dict.fromkeys(text for text in (sentence, *warnings) if text))


@dataclass(frozen=True)
class NewAdvisory:
    """An advisory that affects a target but not the version in use, with the
    fix the database names above the target, if any."""

    id: str
    fix: Optional[str] = None
    malware: bool = False
    #: The fix is a version of the package's new name, which ``fix`` names.
    renamed: bool = False


@dataclass
class TargetCheck:
    """What the database says about the version an upgrade should go to."""

    target: str
    state: str
    note: Optional[str] = None
    #: The keys of the own advisories that still match the target.
    still_affected: Set[str] = field(default_factory=set)
    #: Every other advisory at the target, by display id.
    others: List[str] = field(default_factory=list)
    #: Those the version in use does not have, malware first.
    new: List[NewAdvisory] = field(default_factory=list)
    #: The keys of every advisory at the target; None when it was not looked up.
    matched: Optional[Set[str]] = None
    #: The versions the check moved past, each with the sentence that says why.
    passed: Dict[str, str] = field(default_factory=dict)


def _is_prerelease(version: str, ecosystem: str) -> bool:
    """Whether a version is or reads as a prerelease. OS package versions carry
    distribution suffixes instead, so they never do."""
    if ecosystem in _OS_ECOSYSTEMS:
        return False
    if ecosystem in ("npm", "cargo", "golang"):
        # Semantic versioning: whatever follows a hyphen, Go's commit
        # versions included.
        return "-" in version.split("+", 1)[0]
    if _PRERELEASE_RE.search(version):
        return True
    short = _SHORT_PRERELEASE_RES.get(ecosystem)
    return bool(short and short.search(version))


def _names(ids: Sequence[str]) -> str:
    """The first few of ``ids`` as a sentence names them, with the count of
    the rest."""
    shown = list(ids[:MAX_NAMED_ADVISORIES])
    rest = len(ids) - len(shown)
    if rest > 0:
        return f"{', '.join(shown)} and {rest} more"
    return " and ".join(shown)


def _alternative_label(target: str, alternative: str, eco: str) -> str:
    """How a sentence names a version beyond the target's compatible line."""
    here, there = _extract_major(target, eco), _extract_major(alternative, eco)
    if here and there and here[0] == there[0] and there[1] > here[1]:
        return "The next major version" if there[1] == here[1] + 1 else "A later major version"
    return "A version on a later release line"


def target_warning(
    target: str,
    new: Sequence[NewAdvisory],
    alternative: Optional[TargetCheck] = None,
    eco: str = "",
) -> Optional[str]:
    """What to say about a target that has advisories of its own, and the
    version beyond its major version that has fewer, or None."""
    if not new:
        return None
    if len(new) == 1:
        text = new[0].id
        if not new[0].fix:
            text += ", and the database names no fixed version"
        elif alternative is None or not same_version(new[0].fix, alternative.target):
            text += f", which is fixed in {new[0].fix}"
    else:
        text = _names([a.id + (f" (fixed in {a.fix})" if a.fix else "") for a in new])
        if not any(a.fix for a in new):
            text += ", and the database names no fixed version for them"
    text = f"{target} is itself affected by {text}."
    if alternative is None:
        return text
    if alternative.new:
        rest = "adds fewer advisories: " + _names([a.id for a in alternative.new])
    elif alternative.matched:
        rest = "adds no advisories to those the version in use already has"
    else:
        rest = "has no known advisories"
    label = _alternative_label(target, alternative.target, eco)
    return f"{text} {label}, {alternative.target}, {rest}."


def expand_aliases(
    ids: Iterable[str], alias_map: Optional[Mapping[str, Set[str]]] = None
) -> Set[str]:
    """``ids`` as alias map keys, with the aliases the map holds for them."""
    keys = {key for rule in ids if (key := alias_map_key(str(rule or "")))}
    for key in list(keys):
        keys |= (alias_map or {}).get(key, set())
    return keys


def _newer_fixes(row: Mapping[str, Any], eco: str, target: str, sample_purl: str) -> List[str]:
    """The fixed versions a database row names above ``target``, without those
    that were never published under the name ``sample_purl`` gives or are for
    another platform than its version."""
    fixes: List[str] = []
    for key in ("fixed_location", "fix_version"):
        val = row.get(key)
        if isinstance(val, str) and val.strip() not in _INVALID_FIX_VERSIONS:
            fix = _go_version(val.strip()) if eco == "golang" else val.strip()
            if (
                fix not in fixes
                and _is_newer(fix, target, purl=sample_purl)
                and usable_fix(sample_purl, fix)
            ):
                fixes.append(fix)
    return fixes


def _is_release_enough(fix: str, target: str, eco: str) -> bool:
    """Whether ``fix`` is no step from a release to a prerelease."""
    return _is_prerelease(target, eco) or not _is_prerelease(fix, eco)


def _keys_in_use(
    lookup_fn: Lookup,
    eco: str,
    base_purl: str,
    current: Optional[str],
    alias_map: Optional[Mapping[str, Set[str]]],
) -> Set[str]:
    """The keys of the advisories the database has for the version in use.
    A failed lookup gives none; the findings still say what is known."""
    if not current:
        return set()
    try:
        rows = lookup_fn(eco, f"{base_purl}@{current}")
    except Exception:  # noqa: BLE001
        return set()
    return expand_aliases(_result_ids(rows or []), alias_map)


def _malware_count(new: Sequence[NewAdvisory]) -> int:
    return sum(a.malware for a in new)


def _go_module_lookup(lookup_fn: Lookup, base_purl: str) -> Lookup:
    """``lookup_fn`` that also asks for the ``/vN`` module a Go version from
    major version 2 on is published under."""
    match = _GO_MAJOR_SUFFIX_RE.match(base_purl)
    stem = match.group(1) if match else base_purl

    def ask(eco: str, purl: str) -> List[Dict[str, Any]]:
        rows = list(lookup_fn(eco, purl) or [])
        version = purl[len(base_purl) + 1 :]
        major = _extract_major(version, eco)
        if major and major[1] >= 2 and "+incompatible" not in version:
            module = f"{stem}/v{major[1]}"
            if module != base_purl:
                rows.extend(lookup_fn(eco, f"{module}@{version}") or [])
        return rows

    return ask


def find_alternative(
    lookup_fn: Lookup,
    eco: str,
    base_purl: str,
    target: str,
    new: Sequence[NewAdvisory],
    lines: Sequence[Tuple[Optional[str], Set[str], Set[str]]],
    *,
    alias_map: Optional[Mapping[str, Set[str]]] = None,
    sample_purl: Optional[str] = None,
    in_range: Optional[Callable[[str], Set[int]]] = None,
) -> Optional[TargetCheck]:
    """A version beyond ``target``'s compat key that adds fewer advisories
    than the ``new`` ones ``target`` has, or None.

    ``lines`` holds ``(version, own keys, known keys)`` for each version in
    use that moves to ``target``. Only versions the database names as fixes at
    the target are tried, the nearest major version first; each is looked up
    and improved on its own line with :func:`check_target`. The first that adds
    none is taken, otherwise the one that adds the fewest."""
    key = _compat_key(target, eco)
    if not new or key is None or not lines:
        return None
    sample = sample_purl or f"{base_purl}@{target}"
    try:
        rows = lookup_fn(eco, f"{base_purl}@{target}") or []
    except Exception:  # noqa: BLE001
        return None
    starts: Dict[Tuple[int, ...], str] = {}
    for row in rows:
        for fix in _newer_fixes(row, eco, target, sample):
            fix_key = _compat_key(fix, eco)
            if fix_key in (None, key) or not _is_release_enough(fix, target, eco):
                continue
            assert fix_key is not None
            held = starts.get(fix_key)
            starts[fix_key] = max_version([held, fix], purl=sample) if held else fix
    if not starts:
        return None
    own: Set[str] = set().union(*(line_own for _version, line_own, _known in lines))
    # An advisory is new when any of the versions in use does not have it.
    known = set.intersection(
        *(
            line_known | _keys_in_use(lookup_fn, eco, base_purl, version, alias_map)
            for version, _own, line_known in lines
        )
    )
    ask = _go_module_lookup(lookup_fn, base_purl) if eco == "golang" else lookup_fn
    blocked = in_range(target) if in_range is not None else set()
    best: Optional[TargetCheck] = None
    for start in [starts[k] for k in sorted(starts)][:MAX_TARGET_LOOKUPS]:
        check = check_target(
            ask,
            eco,
            base_purl,
            None,
            start,
            own=own,
            known=known,
            alias_map=alias_map,
            sample_purl=sample,
            stay_on_line=True,
        )
        if check.state not in ("verified", "moved"):
            continue
        if in_range is not None and in_range(check.target) - blocked:
            continue
        limit = best.new if best is not None else new
        if len(check.new) < len(limit) and _malware_count(check.new) <= _malware_count(new):
            best = check
        if best is not None and not best.new:
            break
    return best


def check_target(
    lookup_fn: Lookup,
    eco: str,
    base_purl: str,
    current: Optional[str],
    target: str,
    *,
    own: Set[str],
    known: Set[str],
    alias_map: Optional[Mapping[str, Set[str]]] = None,
    sample_purl: Optional[str] = None,
    in_range: Optional[Callable[[str], Set[int]]] = None,
    stay_on_line: bool = False,
) -> TargetCheck:
    """Look ``base_purl@target`` up and move to a better version if there is one.

    ``own`` holds the keys of the advisories the upgrade is meant to resolve
    and ``known`` those of every advisory recorded for the version in use,
    ``current``. The rows the database has for ``current`` are known too; they
    are looked up only when a target has other advisories.

    While an own advisory still matches, the target moves to the newest fix the
    database names for it. Once none does, a target with advisories that are
    not known moves to their newest fix on the same :func:`_compat_key`,
    never from a release to a prerelease. The result is the version with the
    fewest new advisories, malware counting first and the lowest version
    winning a tie, among those with no own advisory. ``in_range`` names the
    findings whose recorded affected ranges contain a version; a move that
    adds one is not taken. With ``stay_on_line`` the own advisories move the
    target only on its compat key too."""
    line_key = _compat_key(target, eco) if stay_on_line else None
    sample = sample_purl or f"{base_purl}@{current or target}"
    best: Optional[TargetCheck] = None
    best_rank: Tuple[int, int] = (0, 0)
    best_blocked: Set[int] = set()
    current_keys: Optional[Set[str]] = None
    passed: Dict[str, str] = {}
    lookups = 0

    def new_advisories(rows: Sequence[Mapping[str, Any]], version: str) -> List[NewAdvisory]:
        nonlocal current_keys
        found: Dict[str, NewAdvisory] = {}
        for row in rows:
            keys = expand_aliases(_row_ids(row), alias_map)
            if keys & known:
                continue
            if current_keys is None:
                current_keys = _keys_in_use(lookup_fn, eco, base_purl, current, alias_map)
            if keys & current_keys:
                continue
            name = _row_display_id(row)
            fixes = _newer_fixes(row, eco, version, sample)
            malware = bool(row.get("is_malware")) or name.upper().startswith("MAL-")
            if name not in found or (fixes and not found[name].fix):
                found[name] = NewAdvisory(name, fixes[0] if fixes else None, malware)
        return sorted(found.values(), key=lambda a: (not a.malware, a.id))

    def same_line(fix: str) -> bool:
        assert best is not None
        key = _compat_key(best.target, eco)
        return (
            key is not None
            and _compat_key(fix, eco) == key
            and _is_release_enough(fix, best.target, eco)
        )

    while lookups < MAX_TARGET_LOOKUPS:
        lookups += 1
        try:
            rows = [
                row
                for row in lookup_fn(eco, f"{base_purl}@{target}") or []
                if isinstance(row, dict) and _row_display_id(row)
            ]
        except Exception:  # noqa: BLE001
            return best or TargetCheck(target, "unverified", "database lookup failed")
        relevant = [row for row in rows if _row_ids(row) & own]
        other_rows = [row for row in rows if not _row_ids(row) & own]
        new = new_advisories(other_rows, target)
        checked = TargetCheck(
            target,
            "moved" if passed else "verified",
            "; ".join(passed.values()) or None,
            others=sorted({_row_display_id(row) for row in other_rows}),
            new=new,
            matched=_result_ids(rows),
            passed=dict(passed),
        )
        if not relevant:
            blocked = in_range(target) if in_range is not None else set()
            if best is not None and blocked - best_blocked:
                return best
            rank = (_malware_count(new), len(new))
            if best is None:
                lookups = 0
            if best is None or rank < best_rank:
                best, best_rank, best_blocked = checked, rank, blocked
            moving = [a for a in new if a.fix and same_line(a.fix)]
            fixes = [a.fix for a in moving if a.fix]
            reason = f"{target} is affected by {_names([a.id for a in moving])}"
        else:
            fixes = [fix for row in relevant for fix in _newer_fixes(row, eco, target, sample)]
            if best is not None:
                fixes = [fix for fix in fixes if same_line(fix)]
            elif stay_on_line:
                fixes = [fix for fix in fixes if _compat_key(fix, eco) == line_key]
            own_ids = sorted({_row_display_id(row) for row in relevant})
            reason = f"{target} is still affected by {_names(own_ids)}"
        candidate = max_version([target, *fixes], purl=sample) if fixes else target
        if not candidate or candidate == target:
            if best is not None:
                return best
            checked.state = "still-affected"
            checked.note = "the database matches the target and names no newer fix"
            checked.still_affected = _result_ids(relevant) & own
            return checked
        passed[target] = reason
        target = candidate
    return best or TargetCheck(
        target,
        "still-affected",
        "the database kept naming newer fixes; the check stopped after four lookups",
        still_affected=set(own),
        passed=passed,
    )


@dataclass(frozen=True)
class SmallerStep:
    """The best version under a package's old name, for a project that cannot
    move to the new name yet."""

    version: str
    #: How many of the ``total`` findings the database still matches there.
    open_count: int
    total: int
    #: The advisories there that the version in use does not have.
    new: Tuple[str, ...] = ()


@dataclass
class Replacement:
    """The new name of a package as the target of one version in use."""

    rename: Rename
    check: TargetCheck
    #: Positions of the advisories the replacement resolves.
    resolved: Set[int]
    #: Why it does not resolve each of the others, by position.
    reasons: Dict[int, str] = field(default_factory=dict)
    known: Set[str] = field(default_factory=set)
    #: The keys of the advisories the replacement is meant to resolve.
    own: Set[str] = field(default_factory=set)
    step: Optional[SmallerStep] = None

    @property
    def label(self) -> str:
        """The new name and version as a sentence names them."""
        return f"{_display_purl(self.rename.new)} {self.check.target}"


def _renamed_sentence(rename: Rename) -> str:
    return f"The package was renamed in {rename.first_version} (see {rename.source})."


def fixes_under_new_name(
    lookup_fn: Lookup,
    eco: str,
    rename: Rename,
    new: Sequence[NewAdvisory],
    alias_map: Optional[Mapping[str, Set[str]]] = None,
) -> List[NewAdvisory]:
    """``new``, the advisories at a version under the old name, with the fix
    under the new name for those the old name has none for."""
    if all(advisory.fix for advisory in new):
        return list(new)
    try:
        rows = _new_name_rows(lookup_fn, eco, rename, alias_map)
    except Exception:  # noqa: BLE001 - the warning stands without the fix
        return list(new)
    found = []
    for advisory in new:
        fix = None if advisory.fix else _new_name_fix(rows, eco, rename, {advisory.id}, alias_map)
        if fix:
            label = f"{_display_purl(rename.new)} {fix}"
            advisory = replace(advisory, fix=label, renamed=True)
        found.append(advisory)
    return found


def _new_name_rows(
    lookup_fn: Lookup, eco: str, rename: Rename, alias_map: Optional[Mapping[str, Set[str]]]
) -> List[Tuple[Set[str], Mapping[str, Any]]]:
    """The database rows of the new name, each with its advisory's keys."""
    return [
        (expand_aliases(_row_ids(row), alias_map), row)
        for row in lookup_fn(eco, rename.new) or []
        if isinstance(row, dict)
    ]


def _new_name_fix(
    rows: Sequence[Tuple[Set[str], Mapping[str, Any]]],
    eco: str,
    rename: Rename,
    ids: Iterable[str],
    alias_map: Optional[Mapping[str, Set[str]]] = None,
) -> Optional[str]:
    """The newest fix ``rows`` name under the new name for one advisory."""
    keys = expand_aliases(ids, alias_map)
    sample = f"{rename.new}@{rename.first_version}"
    named = [
        fix
        for row_keys, row in rows
        if row_keys & keys
        for fix in _newer_fixes(row, eco, "0", sample)
        if not _is_newer(rename.first_version, fix, purl=sample)
    ]
    return max_version(named, purl=sample) if named else None


#: One advisory of a version in use: its keys, and whether the old name has a
#: newer version that fixes it.
LineAdvisory = Tuple[Set[str], bool]


def plan_replacement(
    lookup_fn: Lookup,
    eco: str,
    rename: Rename,
    current: Optional[str],
    advisories: Sequence[LineAdvisory],
    *,
    known: Set[str],
    alias_map: Optional[Mapping[str, Set[str]]] = None,
) -> Optional[Replacement]:
    """The new name of a renamed package as the target for ``current``, or None
    when the database names no fix for any of ``advisories`` under that name.

    The search starts at the newest fix the new name's rows give for the
    advisories, and :func:`check_target` picks the version. An advisory counts
    as resolved when the database does not match it at that version and names
    a fix for it, under the new name or the old: that a row is missing is no
    proof of a fix. Raises whatever ``lookup_fn`` raises."""
    sample = f"{rename.new}@{rename.first_version}"
    rows = _new_name_rows(lookup_fn, eco, rename, alias_map)
    fixes: Dict[int, str] = {}
    for position, (keys, _old_fix) in enumerate(advisories):
        if fix := _new_name_fix(rows, eco, rename, keys):
            fixes[position] = fix
    if not fixes:
        return None
    own: Set[str] = set().union(*(keys for keys, _old_fix in advisories))
    known = known | _keys_in_use(lookup_fn, eco, rename.old, current, alias_map)
    check = check_target(
        lookup_fn,
        eco,
        rename.new,
        None,
        max_version(list(fixes.values()), purl=sample),
        own=own,
        known=known,
        alias_map=alias_map,
        sample_purl=sample,
    )
    if check.state == "unverified":
        raise LookupError(check.note)
    plan = Replacement(rename, check, set(), known=known, own=own)
    for position, (keys, old_fix) in enumerate(advisories):
        if keys & check.still_affected:
            plan.reasons[position] = f"the database still matches {plan.label}"
        elif position in fixes or old_fix:
            plan.resolved.add(position)
        else:
            plan.reasons[position] = f"{REASON_NO_FIX}, which lists {plan.label} as not affected"
    plan.step = _smaller_step(lookup_fn, eco, rename, current, advisories, known, alias_map)
    return plan


def choose_replacement(
    lookup_fn: Optional[Lookup],
    eco: str,
    rename: Rename,
    current: Optional[str],
    advisories: Sequence[LineAdvisory],
    resolved: int,
    *,
    known: Set[str],
    alias_map: Optional[Mapping[str, Set[str]]] = None,
    unavailable: Optional[str] = None,
    saved: Optional[Replacement] = None,
) -> Tuple[Optional[Replacement], Optional[str]]:
    """The new name as the target for ``current`` when that resolves more of
    ``advisories`` than the ``resolved`` ones the old name does.

    Returns the replacement, or None and why there is none. Both are None
    when the old name resolves everything. Without a ``lookup_fn``, for the
    reason ``unavailable`` gives, only a ``saved`` answer is used."""
    if resolved >= len(advisories):
        return None, None
    findings = f"the findings of {current}" if current else "the findings"
    problem = f"the database names no version under the new name that resolves more of {findings}"
    plan = saved
    if lookup_fn is None:
        reason = unavailable or "the scan did not look it up"
        problem = f"no version under the new name was checked: {reason}"
    else:
        try:
            plan = plan_replacement(
                lookup_fn, eco, rename, current, advisories, known=known, alias_map=alias_map
            )
        except Exception:  # noqa: BLE001 - a failed lookup costs the advice, not the scan
            plan = None
            problem = "no version under the new name was checked: the database lookup failed"
    if plan is None or len(plan.resolved) <= resolved:
        return None, problem
    return plan, None


_INCLUSIVE_BOUND_RE = re.compile(r"<=\s*([^|\s]+)")


def _smaller_step(
    lookup_fn: Lookup,
    eco: str,
    rename: Rename,
    current: Optional[str],
    advisories: Sequence[LineAdvisory],
    known: Set[str],
    alias_map: Optional[Mapping[str, Set[str]]],
) -> Optional[SmallerStep]:
    """The version under the old name with the fewest advisories, or None when
    none is better than ``current``.

    The versions the database rows of the old name mention are the only ones
    known to exist: the fixes they name and the last versions they call
    affected. The newest few are looked up."""
    if not current:
        return None
    sample = f"{rename.old}@{current}"
    try:
        candidates: Set[str] = set()
        for row in lookup_fn(eco, rename.old) or []:
            candidates.update(_newer_fixes(row, eco, current, sample))
            candidates.update(
                bound
                for bound in _INCLUSIVE_BOUND_RE.findall(str(row.get("vers") or ""))
                if bound not in _INVALID_FIX_VERSIONS
                and _is_newer(bound, current, purl=sample)
                and exists_under_name(sample, bound)
            )
        candidates = {v for v in candidates if _is_release_enough(v, current, eco)}
        best: Optional[SmallerStep] = None
        for _ in range(MAX_TARGET_LOOKUPS):
            if not candidates:
                break
            version = max_version(sorted(candidates), purl=sample)
            candidates.discard(version)
            rows = [
                (expand_aliases(_row_ids(row), alias_map), row)
                for row in lookup_fn(eco, f"{rename.old}@{version}") or []
            ]
            new = [row for keys, row in rows if not keys & known]
            if any(
                row.get("is_malware") or _row_display_id(row).upper().startswith("MAL-")
                for row in new
            ):
                continue
            matched: Set[str] = set().union(*(keys for keys, _row in rows))
            step = SmallerStep(
                version,
                sum(1 for keys, _old_fix in advisories if keys & matched),
                len(advisories),
                tuple(sorted({_row_display_id(row) for row in new})),
            )
            left = step.open_count + len(step.new)
            if left < (best.open_count + len(best.new) if best else len(advisories)) or (
                best is not None and left == best.open_count + len(best.new)
            ):
                best = step
        return best
    except Exception:  # noqa: BLE001 - the step is an extra; the target stands without it
        return None


def replacement_text(
    rename: Rename,
    major: bool,
    steps: Sequence[Tuple[str, SmallerStep, Set[str]]] = (),
    *,
    name_start: bool = False,
    renamed_said: bool = False,
    project: bool = False,
) -> str:
    """What to know before moving to a package's new name.

    ``steps`` holds the smaller step of each version in use that has one, with
    the keys of that version's own advisories; ``name_start`` says which
    version each starts from. ``renamed_said`` leaves the rename itself out,
    for a text that follows :func:`replacement_sentence`. ``project`` says
    that the package is the scanned project and not a dependency of it."""
    if renamed_said:
        what = f"{rename.first_version} is a new major version, so the" if major else "The"
    else:
        what = f"The package was renamed in {rename.first_version}"
        what += ", a new major version, so the" if major else ", so the"
    where = "for those who use it" if project else "in your project"
    sentences = [f"{what} move can need changes {where} (see {rename.source})."]
    by_version: Dict[str, List[Tuple[str, SmallerStep, Set[str]]]] = {}
    for entry in steps:
        by_version.setdefault(entry[1].version, []).append(entry)
    for version, group in by_version.items():
        open_count = sum(step.open_count for _start, step, _own in group)
        total = sum(step.total for _start, step, _own in group)
        # An advisory that is new for one version can be an open finding of
        # another, which the count above already holds.
        counted: Set[str] = set().union(*(own for _start, _step, own in group))
        new = sorted(
            {
                name
                for _start, step, _own in group
                for name in step.new
                if alias_map_key(name) not in counted
            }
        )
        origin = f" from {', '.join(start for start, _step, _own in group)}" if name_start else ""
        text = f"A smaller step{origin} under the old name is {version}, which "
        text += (
            f"leaves {open_count} of the {total} findings open"
            if open_count
            else f"the database lists under none of the {total} findings"
        )
        if new:
            text += f" and is also affected by {_names(new)}"
        sentences.append(f"{text}.")
    return " ".join(sentences)


def replacement_sentence(change: str, rule: str, rename: Rename) -> str:
    """The short advice for one finding whose package was renamed; ``change``
    says what to replace with what."""
    return (
        f"{change[0].upper()}{change[1:]} to resolve {rule}, because the package was renamed "
        f"in {rename.first_version}."
    )


def _rename_note(
    rename: Optional[Rename], problems: Sequence[str], *, renamed_said: bool = False
) -> str:
    """What to say when a renamed package keeps open findings and no version
    under the new name can be recommended; ``problems`` say why. The text is
    empty without one. ``renamed_said`` is for a text that names the rename
    already."""
    if rename is None or not problems:
        return ""
    why = ", and ".join(problems)
    if renamed_said:
        return f"{why[0].upper()}{why[1:]}."
    return (
        f"The package was renamed to {_display_purl(rename.new)} in {rename.first_version} "
        f"(see {rename.source}), but {why}."
    )


def _saved_entry(finding: Mapping[str, Any], rename: Rename) -> Optional[Mapping[str, Any]]:
    """``fix.replacement`` of a finding when it names a version of the new
    name. The findings document can come from anywhere, so a value of a wrong
    type counts as absent."""
    fix = finding.get("fix")
    saved = fix.get("replacement") if isinstance(fix, Mapping) else None
    if not isinstance(saved, Mapping) or saved.get("package") != rename.new:
        return None
    version = saved.get("version")
    if (
        not isinstance(version, str)
        or not _SAFE_VERSION_RE.match(version)
        or _is_newer(rename.first_version, version, purl=rename.new)
    ):
        return None
    return saved


def _saved_steps(saved: Mapping[str, Any], rename: Rename) -> Dict[str, SmallerStep]:
    """The smaller steps of a saved replacement, by the version they start
    from."""
    steps: Dict[str, SmallerStep] = {}
    entries = saved.get("smallerSteps")
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, Mapping):
            continue
        start, version = entry.get("fromVersion"), entry.get("version")
        open_count, total = entry.get("openCount"), entry.get("findingsCount")
        if (
            not isinstance(start, str)
            or not isinstance(version, str)
            or not _SAFE_VERSION_RE.match(version)
            or not exists_under_name(rename.old, version)
            or type(open_count) is not int
            or type(total) is not int
            or not 0 <= open_count <= total <= MAX_SAVED_COUNT
        ):
            continue
        named = entry.get("newAdvisories")
        new = tuple(
            name
            for name in (named if isinstance(named, list) else [])
            if isinstance(name, str) and _ADVISORY_ID_RE.match(name)
        )
        steps[start] = SmallerStep(version, open_count, total, new)
    return steps


def _saved_replacement(
    line: Sequence[Tuple[int, Dict[str, Any], str]],
    rename: Rename,
    current: Optional[str],
    own: Set[str],
    note: Optional[str],
) -> Optional[Replacement]:
    """The replacement the scan recorded on the findings of one version in
    use, for a report that has no database to look it up in."""
    versions: Dict[int, str] = {}
    step: Optional[SmallerStep] = None
    for position, (_idx, finding, _comp) in enumerate(line):
        saved = _saved_entry(finding, rename)
        if saved is None:
            continue
        versions[position] = str(saved["version"])
        step = _saved_steps(saved, rename).get(current or "") or step
    if not versions:
        return None
    target = max_version(list(versions.values()), purl=rename.new)
    return Replacement(
        rename,
        TargetCheck(target, "unverified" if note else "not-checked", note),
        set(versions),
        {i: REASON_NO_FIX for i in range(len(line)) if i not in versions},
        own=own,
        step=step,
    )


def _renames_in(finding: Mapping[str, Any]) -> List[Tuple[Rename, str]]:
    """The renamed packages a finding names, each with its component."""
    components = finding.get("components")
    return [
        (rename, component)
        for component in (components if isinstance(components, list) else [])
        if isinstance(component, str) and (rename := rename_of(component)) is not None
    ]


def saved_replacements(findings: Iterable[Any]) -> Dict[str, str]:
    """The new name and version the findings recommend for each renamed
    package, by the comparable purl of its old name. The console table shows
    one fix per package, so the highest version counts."""
    versions: Dict[str, List[str]] = {}
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        for rename, _component in _renames_in(finding):
            if saved := _saved_entry(finding, rename):
                versions.setdefault(rename.old, []).append(str(saved["version"]))
    found: Dict[str, str] = {}
    for rename in RENAMES:
        if named := versions.get(rename.old):
            best = max_version(named, purl=rename.new)
            found[rename.old] = f"{_display_purl(rename.new)} {best}"
    return found


def replacement_details(finding: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The recorded replacement of one finding with what to know about the
    move, or None. The smaller step is the one for the finding's version."""
    for rename, component in _renames_in(finding):
        saved = _saved_entry(finding, rename)
        if saved is None:
            continue
        current = _base_and_version(component)[1]
        step = _saved_steps(saved, rename).get(current or "")
        version = str(saved["version"])
        major = crosses_major([current], version, purl_type(rename.old)) == "yes"
        steps = [(current or "unknown", step, set())] if step else []
        return {
            "package": rename.new,
            "version": version,
            "smallerSteps": [_step_document(start, held) for start, held, _own in steps],
            "note": replacement_text(
                rename, major, steps, renamed_said=True, project=is_scanned_project(finding)
            ),
        }
    return None


def _step_document(start: str, step: SmallerStep) -> Dict[str, Any]:
    return {
        "fromVersion": start,
        "version": step.version,
        "openCount": step.open_count,
        "findingsCount": step.total,
        "newAdvisories": list(step.new[:MAX_OTHER_ADVISORIES]),
    }


def _in_affected_range(
    line: Sequence[Tuple[int, Dict[str, Any], str, List[str]]],
    affected_ranges: Mapping[Tuple[str, str], Sequence[str]],
    sample_purl: str,
    version: str,
) -> Set[int]:
    """The indexes of the findings whose recorded ranges contain ``version``."""
    found: Set[int] = set()
    for idx, finding, comp, _upgrades in line:
        key = (alias_map_key(str(finding.get("rule") or "")), comparable_purl(comp))
        if _target_affected_by_ranges(version, affected_ranges.get(key, ()), purl=sample_purl):
            found.add(idx)
    return found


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
    db_lookup: Optional[Lookup] = None,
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
    vulns_list = list(vulns or [])
    affected_ranges, unaffected_map = _vuln_version_maps(vulns_list)
    lookup_fn: Optional[Lookup] = None
    unavailable_note: Optional[str] = None
    if db_lookup is not None or verify_with_db:
        state = db_state or ("ready" if db_lookup is not None else database_status())
        if state == "ready":
            lookup_fn = remembering_lookup(db_lookup)
        else:
            unavailable_note = _db_unavailable_note(state)

    # Group active vulnerability findings by versionless comparable package identity.
    groups: Dict[str, List[Tuple[int, Dict[str, Any], str]]] = {}
    # What each npm package bundles: the finding, its component and the
    # version of the npm package. Nobody can upgrade such a component alone,
    # so its findings belong to the cluster of the package that ships it.
    bundles: Dict[str, List[Tuple[int, Dict[str, Any], str, str]]] = {}
    # Every advisory recorded for a component version, suppressed ones included.
    known_keys: Dict[str, Set[str]] = {}
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        if finding.get("category") in ("vulnerability", "malware"):
            for comp in finding.get("components") or []:
                if isinstance(comp, str) and comp.strip():
                    known_keys.setdefault(comparable_purl(comp), set()).update(
                        _finding_rule_keys(finding, alias_map)
                    )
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
            for shipping in bundled_in(finding):
                shipper, version = _base_and_version(shipping)
                bundles.setdefault(shipper, []).append((index, finding, comp, version or ""))
                groups.setdefault(shipper, [])
            if bundled_in(finding):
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

        def _unresolved(finding: Mapping[str, Any], comp: str, reason: str) -> Dict[str, Any]:
            if reason == REASON_NO_FIX and is_unmaintained(finding):
                reason = REASON_UNMAINTAINED
            entry = {
                "id": str(finding.get("id") or ""),
                "rule": str(finding.get("rule") or ""),
                "component": comp,
                "reason": reason,
            }
            unresolved.append(entry)
            return entry

        # Split the findings by the version in use; each version is its own line.
        lines: Dict[str, List[Tuple[int, Dict[str, Any], str, List[str]]]] = {}
        without_fix: List[Tuple[Dict[str, Any], Dict[str, Any], str]] = []
        for idx, finding, comp in entries:
            fixed, reason = _component_fixed_versions(finding, comp, unaffected_map)
            if eco == "golang":
                fixed = list(dict.fromkeys(_go_version(v) for v in fixed))
            if not fixed:
                entry = _unresolved(finding, comp, reason or REASON_NO_FIX)
                if entry["reason"] == REASON_NO_FIX:
                    without_fix.append((entry, finding, comp))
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

            check = TargetCheck(target, "not-checked")
            own_keys: Set[str] = set()
            known: Set[str] = set()
            if lookup_fn is not None:
                for _idx, finding, comp, _up in line_fixable:
                    own_keys |= _finding_rule_keys(finding, alias_map)
                    known |= known_keys.get(comparable_purl(comp), set())

                in_range = partial(_in_affected_range, line_fixable, affected_ranges, sample_purl)
                check = check_target(
                    lookup_fn,
                    eco,
                    base_purl,
                    cur_ver,
                    target,
                    own=own_keys,
                    known=known,
                    alias_map=alias_map,
                    sample_purl=sample_purl,
                    in_range=in_range,
                )
                target = check.target
            elif unavailable_note is not None:
                check = TargetCheck(target, "unverified", unavailable_note)
            still_keys = check.still_affected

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
                    "check": check,
                    "own": own_keys,
                    "known": known,
                    "fixable": line_fixable,
                    "resolved": resolved_entries,
                }
            )

        # A renamed package whose old name leaves findings open: its new name
        # is the target when that resolves more of them.
        rename = rename_of(base_purl)
        # Why a version with open findings keeps its old name.
        problems: Dict[str, str] = {}
        by_version: Dict[str, List[Tuple[int, Dict[str, Any], str]]] = {}
        if rename is not None:
            for entry_of_line in entries:
                version = _base_and_version(entry_of_line[2])[1] or ""
                by_version.setdefault(version, []).append(entry_of_line)
        for cur_ver, line_entries in sorted(by_version.items()):
            assert rename is not None
            still_open = [
                u for u in unresolved if (_base_and_version(u["component"])[1] or "") == cur_ver
            ]
            if not still_open:
                continue
            advisories: List[LineAdvisory] = []
            known = set()
            for _idx, finding, comp in line_entries:
                fixed, _reason = _component_fixed_versions(finding, comp, unaffected_map)
                advisories.append(
                    (
                        _finding_rule_keys(finding, alias_map),
                        any(_is_newer(v, cur_ver, purl=comp) for v in fixed),
                    )
                )
                known |= known_keys.get(comparable_purl(comp), set())
            own_keys = set().union(*(keys for keys, _old_fix in advisories))
            plan, problem = choose_replacement(
                lookup_fn,
                eco,
                rename,
                cur_ver,
                advisories,
                len(line_entries) - len(still_open),
                known=known,
                alias_map=alias_map,
                unavailable=unavailable_note,
                saved=_saved_replacement(
                    line_entries, rename, cur_ver, own_keys, unavailable_note
                ),
            )
            if plan is None:
                if problem:
                    problems[cur_ver or "unknown"] = problem
                continue
            unresolved[:] = [u for u in unresolved if u not in still_open]
            line_results = [r for r in line_results if r["from"] != (cur_ver or "unknown")]
            for position, reason in plan.reasons.items():
                _unresolved(line_entries[position][1], line_entries[position][2], reason)
            resolved_entries = [line_entries[position] for position in sorted(plan.resolved)]
            line_results.append(
                {
                    "from": cur_ver or "unknown",
                    "comparables": {comparable_purl(c) for _i, _f, c in resolved_entries},
                    "target": plan.check.target,
                    "check": plan.check,
                    "own": plan.own,
                    "known": plan.known,
                    "fixable": [],
                    "resolved": resolved_entries,
                    "replacement": plan,
                }
            )

        bundle = bundles.get(base_purl, [])
        # Two versions of the npm package can ship the same component, which is
        # one finding all the same.
        shipped_by: Dict[Tuple[int, str], Tuple[Dict[str, Any], List[str]]] = {}
        for idx, finding, comp, version in bundle:
            shipped_by.setdefault((idx, comp), (finding, []))[1].append(version)
        for (idx, comp), (finding, versions) in shipped_by.items():
            # A release that fixes the same advisory in the npm package itself
            # is the one known to ship a fixed copy.
            keys = _vulnerability_ids(finding, alias_map)
            settled = {
                line["from"]: line
                for line in line_results
                if any(
                    keys & _vulnerability_ids(own, alias_map) for _i, own, _c in line["resolved"]
                )
            }
            still_open = [v for v in versions if (v or "unknown") not in settled]
            if still_open:
                _unresolved(finding, comp, _bundled_reason(finding, comp, base_purl, still_open))
                continue
            for version in versions:
                settled[version or "unknown"]["resolved"].append((idx, finding, comp))

        # An advisory with no named fix stays unresolved even when the
        # database does not match it at the target: the end of an affected
        # range is not proof of a fix.
        checks = {
            line["from"]: line["check"] for line in line_results if not line.get("replacement")
        }
        for entry, finding, comp in without_fix:
            line_check = checks.get(_base_and_version(comp)[1] or "unknown")
            if line_check is None or line_check.matched is None:
                continue
            if _finding_rule_keys(finding, alias_map) & expand_aliases(
                line_check.matched, alias_map
            ):
                continue
            rkey = (alias_map_key(str(finding.get("rule") or "")), comparable_purl(comp))
            if _target_affected_by_ranges(
                line_check.target, affected_ranges.get(rkey, ()), purl=comp
            ):
                continue
            entry["reason"] = f"{REASON_NO_FIX}, which lists {line_check.target} as not affected"

        # Collect versions in use per unit and project.
        versions_map: Dict[str, Dict[str, Any]] = {}
        decls_by_cmp: Dict[str, List[Mapping[str, Any]]] = {}
        in_use = list(entries)
        for idx, finding, _comp, version in bundle:
            in_use.append((idx, finding, f"{base_purl}@{version}"))
        for idx, finding, comp in in_use:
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
        merged: Dict[Tuple[bool, str, bool], Dict[str, Any]] = {}
        for line in line_results:
            project = any(is_scanned_project(f) for _i, f, _c in line["resolved"])
            slot = merged.setdefault(
                (bool(line.get("replacement")), line["target"], project),
                {
                    "from": [],
                    "comparables": set(),
                    "states": [],
                    "notes": [],
                    "others": set(),
                    "new": {},
                    "lines": [],
                    "resolved": [],
                },
            )
            slot["from"].append(line["from"])
            slot["comparables"] |= line["comparables"]
            check = line["check"]
            slot["states"].append(check.state)
            if check.note and check.note not in slot["notes"]:
                slot["notes"].append(check.note)
            slot["others"].update(check.others)
            slot["lines"].append(line)
            slot["new"].update({advisory.id: advisory for advisory in check.new})
            slot["resolved"].extend(line["resolved"])

        targets: List[Dict[str, Any]] = []
        for (replaced, target, project), slot in merged.items():
            moved_to = rename if replaced else None
            # The package the target version belongs to.
            target_base = moved_to.new if moved_to else base_purl
            line_decls = [
                d for key in sorted(slot["comparables"]) for d in decls_by_cmp.get(key, ())
            ]
            line_type, line_parents, _total, _note = _dependency_summary(line_decls)
            resolved_findings = [f for _, f, _ in slot["resolved"]]
            count = len({(idx, comp) for idx, _f, comp in slot["resolved"]})
            command, command_note = upgrade_instruction(
                base_purl,
                target,
                dependency_type=line_type,
                direct_parents=line_parents,
                replaced_by=moved_to.new if moved_to else None,
                project=project,
            )
            clause = _line_clause(
                short_pkg,
                slot["from"],
                target,
                line_type,
                line_parents,
                moved_to.new if moved_to else None,
                project,
            )
            major_move = crosses_major(
                [v if v != "unknown" else None for v in slot["from"]], target, eco
            )
            new = sorted(slot["new"].values(), key=lambda a: (not a.malware, a.id))
            alternative: Optional[TargetCheck] = None
            if new and lookup_fn is not None:
                fixable = [entry for line in slot["lines"] for entry in line["fixable"]]
                sample_purl = f"{target_base}@{target}" if moved_to else fixable[0][2]
                alternative = find_alternative(
                    lookup_fn,
                    eco,
                    target_base,
                    target,
                    new,
                    [
                        (
                            line["from"] if line["from"] != "unknown" and not moved_to else None,
                            line["own"],
                            line["known"],
                        )
                        for line in slot["lines"]
                    ],
                    alias_map=alias_map,
                    sample_purl=sample_purl,
                    in_range=partial(_in_affected_range, fixable, affected_ranges, sample_purl),
                )
            if rename is not None and not moved_to and lookup_fn is not None:
                new = fixes_under_new_name(lookup_fn, eco, rename, new, alias_map)
            own_warning = target_warning(target, new, alternative, eco)
            warnings = [own_warning]
            if moved_to is None:
                in_use_here = {c for line in slot["lines"] for _i, _f, c, _u in line["fixable"]}
                warnings += [main_build_note(c, target) for c in sorted(in_use_here)]
            if rename is not None and any(advisory.renamed for advisory in new):
                warnings.append(_renamed_sentence(rename))
            replacement: Optional[Dict[str, Any]] = None
            if moved_to is not None:
                steps = [
                    (line["from"], line["replacement"].step, line["own"])
                    for line in slot["lines"]
                    if line["replacement"].step is not None
                ]
                warnings.insert(
                    0,
                    replacement_text(
                        moved_to,
                        major_move == "yes",
                        steps,
                        name_start=len(slot["lines"]) > 1,
                        project=project,
                    ),
                )
                replacement = {
                    "package": moved_to.new,
                    "firstVersion": moved_to.first_version,
                    "source": moved_to.source,
                    "smallerSteps": [_step_document(start, step) for start, step, _own in steps],
                }
            warning = _with_warnings("", warnings) or None
            targets.append(
                {
                    "fromVersions": slot["from"],
                    "targetVersion": target,
                    "replacement": replacement,
                    "scannedProject": project,
                    "crossesMajor": major_move,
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
                    "newAdvisoriesAtTarget": [a.id for a in new[:MAX_OTHER_ADVISORIES]],
                    "targetWarning": warning,
                    "alternative": {
                        "version": alternative.target,
                        "newAdvisories": [a.id for a in alternative.new[:MAX_OTHER_ADVISORIES]],
                        "hasKnownAdvisories": bool(alternative.matched),
                    }
                    if alternative is not None
                    else None,
                    "upgradeCommand": command,
                    "upgradeNote": command_note,
                    "recommendation": _with_warnings(_sentence(clause, count), [warning]),
                    # The parts of the short advice each finding gets.
                    "findingAdvice": (clause, own_warning) if moved_to else None,
                    "_clause": clause,
                    "_warnings": warnings,
                    "_resolved": slot["resolved"],
                }
            )
        targets.sort(key=lambda t: (t["fromVersions"][0], t["targetVersion"]))

        resolved_entries_all = [e for t in targets for e in t["_resolved"]]
        resolved_findings_all = [f for _, f, _ in resolved_entries_all]
        resolved_ids = sorted(
            {str(f.get("id") or "") for f in resolved_findings_all if f.get("id")}
        )
        resolved_rules = sorted(
            {str(f.get("rule") or "") for f in resolved_findings_all if f.get("rule")}
        )
        unresolved.sort(key=lambda u: (u["rule"], u["id"], u["component"]))
        total_resolved = len({(idx, comp) for idx, _f, comp in resolved_entries_all})
        if len(targets) == 1:
            recommendation = targets[0]["recommendation"]
        elif targets:
            clauses = [t["_clause"] for t in targets]
            joined = (
                " and ".join(clauses)
                if len(clauses) == 2
                else "; ".join(clauses[:-1]) + "; and " + clauses[-1]
            )
            said = [w for t in targets for w in t["_warnings"]]
            if rename is not None and any(t["replacement"] for t in targets):
                # The text about the replacement says so already.
                said = [w for w in said if w != _renamed_sentence(rename)]
            recommendation = _with_warnings(_sentence(joined, total_resolved), said)
        elif (
            entries
            and rename is None
            and all(u["reason"] == REASON_UNMAINTAINED for u in unresolved)
        ):
            # The advice below says what to do. No version is missing.
            recommendation = ""
        elif entries:
            open_count = len(entries)
            subject = f"upgrade of {short_pkg}"
            if any(is_scanned_project(f) for _i, f, _c in entries):
                subject = f"newer release of the scanned project itself, {short_pkg},"
            recommendation = (
                f"No {subject} resolves its {open_count} "
                f"{_plural(open_count)}; see the unresolved list for the reasons."
            )
        else:
            recommendation = ""
        open_ids = {(u["id"], u["component"]) for u in unresolved}
        advice_note = _with_warnings(
            _bundle_text(
                base_purl,
                [b for b in bundle if (str(b[1].get("id") or ""), b[2]) in open_ids],
                [t["targetVersion"] for t in targets if not t["replacement"]],
            ),
            _other_build_notes([(f, c) for _i, f, c in entries]),
        )
        # For a renamed package the texts about its new name are the advice.
        if rename is None and any(u["reason"] == REASON_UNMAINTAINED for u in unresolved):
            advice_note = _with_warnings(advice_note, [unmaintained_advice(base_purl)])
        recommendation = _with_warnings(recommendation, [advice_note])
        rename_note = _rename_note(
            rename,
            list(dict.fromkeys(problems[key] for key in sorted(problems))),
            renamed_said=any(t["replacement"] for t in targets),
        )
        recommendation = _with_warnings(recommendation, [rename_note])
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
            target_entry.pop("_warnings", None)

        cluster: Dict[str, Any] = {
            "id": cluster_id(base_purl),
            "package": base_purl,
            "ecosystem": eco or "unknown",
            "componentHandle": component_handles[0]
            if component_handles
            else handles.component_handle(base_purl),
            "componentHandles": component_handles,
            "versionsInUse": versions_in_use,
            # A version of another package is not one of this package.
            "targetVersion": targets[0]["targetVersion"]
            if len(targets) == 1 and not targets[0]["replacement"]
            else None,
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
            "resolvedIndexes": sorted({idx for idx, _f, _c in resolved_entries_all}),
            "inFocus": False,
            "bestFocusPosition": None,
            "upgradeCommand": targets[0]["upgradeCommand"] if len(targets) == 1 else None,
            "recommendation": recommendation,
            "targetCheck": _worst_check(t["targetCheck"] for t in targets),
        }
        notes = {t["targetCheckNote"] for t in targets}
        if len(notes) == 1 and None not in notes:
            cluster["targetCheckNote"] = notes.pop()
        if rename_note:
            cluster["renameNote"] = rename_note
        if advice_note:
            cluster["adviceNote"] = advice_note
        if bundle:
            cluster["bundles"] = _bundled_components(bundle)
            cluster["bundlesTotal"] = len(cluster["bundles"])
            cluster["bundledFindings"] = [
                (str(f["id"]), comparable_purl(c)) for _i, f, c, _v in bundle if f.get("id")
            ]
        if transitive_note:
            cluster["transitiveNote"] = transitive_note
        clusters.append(cluster)
    place_clusters(clusters, focus_positions or {})
    return clusters


def place_clusters(clusters: List[Dict[str, Any]], focus_positions: Mapping[int, int]) -> None:
    """Record which clusters resolve a finding in focus, and put the clusters
    in the order the reports show them in."""
    for cluster in clusters:
        ranks = [focus_positions[i] for i in cluster["resolvedIndexes"] if i in focus_positions]
        cluster["inFocus"] = bool(ranks)
        cluster["bestFocusPosition"] = min(ranks, default=None)
    clusters.sort(
        key=lambda c: (
            c["bestFocusPosition"] if c["bestFocusPosition"] is not None else 10**9,
            -c["resolvesCount"],
            -len(c.get("bundledFindings", ())),
            _grade_sort_index(c["highestGrade"]),
            c["package"],
        )
    )


def _bundled_name(comp: str) -> Tuple[str, str]:
    """A bundled component as a sentence names it, and its version."""
    base, version = _base_and_version(comp)
    return _display_purl(base), version or ""


def _bundled_fix(finding: Mapping[str, Any], comp: str) -> Optional[str]:
    """The lowest fixed version above the bundled one."""
    fixes = [
        v
        for v in split_fixes(comp, _valid_fixed_versions(finding))[0]
        if _is_newer(v, _base_and_version(comp)[1], purl=comp)
    ]
    if not fixes:
        return None
    fix = _min_version(fixes, purl=comp)
    # Spelled as the version in use is: a Go module has a v, stdlib has none.
    in_use = _base_and_version(comp)[1] or ""
    return _go_version(fix) if comp.startswith("pkg:golang/") and in_use[:1] == "v" else fix


def _bundled_reason(
    finding: Mapping[str, Any], comp: str, shipper: str, versions: Sequence[str]
) -> str:
    where = f"{_display_purl(shipper)} {_names([v for v in versions if v])}".rstrip()
    fix = _bundled_fix(finding, comp)
    if fix is None:
        no_fix = REASON_UNMAINTAINED if is_unmaintained(finding) else REASON_NO_FIX
        return f"bundled in {where}; {_other_build_text(finding, comp) or no_fix}"
    return f"bundled in {where}; no release of it is known to ship {fix} or later"


def bundled_sentence(finding: Mapping[str, Any]) -> str:
    """The short advice for one finding in a component that npm packages
    bundle."""
    comp = next((c for c in finding.get("components") or [] if isinstance(c, str)), "")
    rule = str(finding.get("rule") or "the finding")
    return bundled_advice(
        rule,
        comp,
        bundled_in(finding),
        _bundled_fix(finding, comp),
        _other_build_text(finding, comp) or (BUNDLED_ADVICE if is_unmaintained(finding) else None),
    )


def bundled_advice(
    rule: str,
    comp: str,
    shipping: Sequence[str],
    fix: Optional[str],
    no_fix: Optional[str] = None,
) -> str:
    """What to do about ``rule`` in a component that the npm packages
    ``shipping`` bundle. ``fix`` is the version of the component that has the
    fix, and ``no_fix`` says why there is none when more is known than that."""
    name, version = _bundled_name(comp)
    packages = [
        f"{_display_purl(base)} {held or ''}".rstrip()
        for base, held in map(_base_and_version, shipping)
    ]
    text = f"{name} {version} is bundled in {_names(packages)}, so it cannot be upgraded alone."
    if fix is None:
        return f"{text} {no_fix or f'The database names no fixed version for {rule}.'}"
    them = "that package" if len(packages) == 1 else "those packages"
    release = "a release" if len(packages) == 1 else "releases"
    return (
        f"{text} Update {them} to {release} with {name} {fix} or later to resolve {rule}. The "
        "database does not say which release that is."
    )


def _bundled_components(
    bundle: Sequence[Tuple[int, Dict[str, Any], str, str]],
) -> List[Dict[str, Any]]:
    """The bundled components with findings, the one with the most first."""
    held: Dict[str, Dict[str, Any]] = {}
    for _idx, finding, comp, _version in bundle:
        entry = held.setdefault(comparable_purl(comp), {"purl": comp, "ids": set(), "fixes": []})
        entry["ids"].add(str(finding.get("id") or ""))
        entry["fixes"].append(_bundled_fix(finding, comp))
    out = []
    for entry in held.values():
        fixes = [fix for fix in entry["fixes"] if fix]
        out.append(
            {
                "purl": entry["purl"],
                "findingsCount": len(entry["ids"]),
                # The version that resolves every finding, when each has one.
                "fixedVersion": max_version(fixes, purl=entry["purl"])
                if len(fixes) == len(entry["fixes"])
                else None,
            }
        )
    return sorted(out, key=lambda e: (-e["findingsCount"], e["purl"]))


def _bundle_text(
    shipper: str,
    bundle: Sequence[Tuple[int, Dict[str, Any], str, str]],
    targets: Sequence[str] = (),
) -> str:
    """The one action for everything an npm package bundles. ``targets`` are
    the versions the package itself should move to."""
    if not bundle:
        return ""
    versions = sorted({version for _i, _f, _c, version in bundle if version})
    components = _bundled_components(bundle)
    count = sum(entry["findingsCount"] for entry in components)
    named = []
    for entry in components[:MAX_NAMED_BUNDLED]:
        name, version = _bundled_name(entry["purl"])
        fix = entry["fixedVersion"]
        named.append(f"{name} {version} (fixed in {fix})" if fix else f"{name} {version}")
    rest = len(components) - len(named)
    listed = f"{', '.join(named)} and {rest} more" if rest > 0 else " and ".join(named)
    if len(named) > 2 and rest <= 0:
        listed = f"{', '.join(named[:-1])} and {named[-1]}"
    package = f"{_display_purl(shipper)} {', '.join(versions)}".rstrip()
    if targets:
        return (
            f"{package} also bundles components with {count} {_plural(count)}, {listed}. The "
            f"database does not say whether {' or '.join(targets)} has them fixed, so check the "
            "release notes of the package."
        )
    return (
        f"Update {package}"
        + f" to a release built with fixed components: {count} {_plural(count)} "
        f"{'is' if count == 1 else 'are'} in what it bundles, {listed}. The database does not "
        "say which release has them, so check the release notes of the package."
    )


def _other_build_text(finding: Mapping[str, Any], comp: str) -> Optional[str]:
    """What to say about a finding whose fixes are all for another platform."""
    fixed, others = split_fixes(comp, _valid_fixed_versions(finding))
    return other_build_note(comp, others) if others and not fixed else None


def _other_build_notes(entries: Sequence[Tuple[Mapping[str, Any], str]]) -> List[str]:
    """One sentence for each version in use that has fixes for another
    platform only, naming the newest of them."""
    others: Dict[str, List[str]] = {}
    in_use: Dict[str, str] = {}
    for finding, comp in entries:
        in_use.setdefault(_base_and_version(comp)[1] or "", comp)
        fixed, elsewhere = split_fixes(comp, _valid_fixed_versions(finding))
        if elsewhere and not fixed:
            others.setdefault(_base_and_version(comp)[1] or "", []).extend(elsewhere)
    notes = []
    for version, fixes in sorted(others.items()):
        comp = in_use[version]
        note = other_build_note(comp, [max_version(fixes, purl=comp) or fixes[0]])
        notes.append(f"For {version}: {note}" if len(in_use) > 1 else note)
    return notes


def finding_target(
    cluster: Mapping[str, Any], finding_id: str, components: Sequence[str] = ()
) -> Optional[Mapping[str, Any]]:
    """The entry of ``cluster['targets']`` that resolves ``finding_id``, if any.

    One advisory on two versions of a package is two findings with one id, so
    the target that starts from the version of ``components`` comes first."""
    targets = [
        target
        for target in cluster.get("targets") or []
        if isinstance(target, Mapping) and finding_id in (target.get("resolves") or [])
    ]
    versions = {_base_and_version(c)[1] or "unknown" for c in components if isinstance(c, str)}
    for target in targets:
        if versions.intersection(target.get("fromVersions") or []):
            return target
    return targets[0] if targets else None


def apply_cluster_recommendations(
    findings: List[Dict[str, Any]],
    clusters: Sequence[Mapping[str, Any]],
    *,
    replacements_only: bool = False,
) -> None:
    """Populate ``fix.recommendation`` on findings from their remedy cluster.

    Each finding gets the recommendation of the target that resolves it, the
    same text the focus document shows. ``fix.upgrade_path`` is intentionally
    left unset for single-bump upgrades because the finding schema defines
    ``upgrade_path`` as ordered intermediate steps when a single bump is not
    possible.

    A target under the package's new name gives each finding a short sentence
    of its own, since the cluster's text counts findings and explains the move.
    It is also recorded as ``fix.replacement``, so a report without a database
    can repeat it. ``replacements_only`` records that and no text, for the
    stages that run before the recommendations are final.
    """
    by_finding: Dict[str, List[Mapping[str, Any]]] = {}
    for cluster in clusters:
        for fid in cluster.get("resolves") or []:
            by_finding.setdefault(str(fid), []).append(cluster)
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        fid = str(finding.get("id") or "")
        fix = finding.get("fix")
        if isinstance(fix, dict) and fix.get("recommendation"):
            continue
        if isinstance(fix, dict) and fix.pop("replacement", None) is not None and not fix:
            del finding["fix"]
        components = [c for c in finding.get("components") or [] if isinstance(c, str)]
        texts: List[str] = []
        for cluster in by_finding.get(fid, ()):
            target = finding_target(cluster, fid, components)
            if target is None:
                continue
            replacement = target.get("replacement")
            if replacement:
                fix = finding.setdefault("fix", {})
                fix["replacement"] = {
                    "package": replacement["package"],
                    "version": target["targetVersion"],
                    "smallerSteps": replacement["smallerSteps"],
                }
                rename = rename_of(str(cluster.get("package") or ""))
                assert rename is not None
                change, warning = target["findingAdvice"]
                rule = str(finding.get("rule") or "the finding")
                texts.append(_with_warnings(replacement_sentence(change, rule, rename), [warning]))
            elif not texts and isinstance(finding.get("fix"), dict):
                texts.append(str(target.get("recommendation") or ""))
            # A finding can name the old and the new package, each with its
            # own cluster. Any other finding is done with the first text.
            if texts and not _renames_in(finding):
                break
        if not texts and bundled_in(finding) and not replacements_only:
            texts.append(bundled_sentence(finding))
            finding.setdefault("fix", {})
        elif not texts:
            texts.extend(filter(None, [_other_build_text(finding, c) for c in components]))
            if not texts and is_unmaintained(finding) and not _valid_fixed_versions(finding):
                texts.append(unmaintained_advice(components[0] if components else ""))
                if not replacements_only:
                    finding.setdefault("fix", {})
        if text := _with_warnings("", texts):
            if not replacements_only:
                finding["fix"]["recommendation"] = text


def record_replacements(
    findings: List[Dict[str, Any]],
    *,
    vulns: Optional[Iterable[Dict[str, Any]]] = None,
    alias_map: Optional[Mapping[str, Set[str]]] = None,
    db_lookup: Optional[Lookup] = None,
) -> None:
    """Record the checked replacement of every renamed package on its
    findings, before the focus rules and the gate read whether they have a
    fix. Findings of other packages are left alone."""
    renamed = [f for f in findings if isinstance(f, dict) and _renames_in(f)]
    if renamed:
        clusters = build_remedy_clusters(
            renamed, vulns=vulns, alias_map=alias_map, db_lookup=db_lookup, verify_with_db=True
        )
        apply_cluster_recommendations(renamed, clusters, replacements_only=True)


def verify_clusters_offline(
    clusters: Sequence[Mapping[str, Any]],
    *,
    alias_map: Optional[Mapping[str, Set[str]]] = None,
    db_lookup: Optional[Lookup] = None,
    db_state: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Offline check: look up every target version, under the new name for a
    renamed package, in vdb via ``find_vulns`` and confirm none of the target's resolved advisories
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
            package = str((target.get("replacement") or {}).get("package") or base_purl)
            target_purl = f"{package}@{version}"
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
