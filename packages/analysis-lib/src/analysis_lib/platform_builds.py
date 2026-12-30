"""Maven packages published once per platform under one name.

guava ends its versions in ``-jre`` or ``-android``, and mssql-jdbc in
``.jre8`` or ``.jre11``. The builds share an advisory, which often names the
fixed version of one build only. A project cannot move from one to the other
with an upgrade, so the advice stays with the build in use.

Other packages have such a build beside the main one, whose versions name no
platform: postgresql ``42.2.5.jre7``, xstream ``1.4.11-java7``. Their fixes
are usually in the main one, which is a possible upgrade when the project runs
on the Java version it needs.
"""

import re
from typing import Iterable, List, Optional, Sequence, Tuple

from analysis_lib.findings.decisions import _split_purl
from analysis_lib.purls import is_commit_hash
from analysis_lib.renames import exists_under_name

#: The parts of a Maven version that name the platform a build is for: guava
#: ``33.7.2-jre`` and ``33.7.2-android``, mssql-jdbc ``12.10.2.jre11``,
#: xstream ``1.4.11-java7``.
_BUILD_RE = re.compile(r"[-.]((?:jre|jdk|java)\d*|android)(?![a-z0-9])", re.IGNORECASE)


#: Packages whose every current version names its platform, so that a fix that
#: names none was not published as written.
_ALWAYS_NAMED = frozenset(
    {
        "pkg:maven/com.google.guava/guava",
        "pkg:maven/com.microsoft.sqlserver/mssql-jdbc",
    }
)


def platform_build(purl: str, version: Optional[str]) -> str:
    """The platform build a Maven version names, such as ``jre`` or
    ``jre11``, or an empty string."""
    if not version or not purl.startswith("pkg:maven/"):
        return ""
    match = _BUILD_RE.search(version)
    return match.group(1).lower() if match else ""


def same_build(purl: str, version: str) -> bool:
    """Whether ``version`` can stand in for the platform build ``purl``
    names. Only a version for a different platform cannot, or one that names
    none when the package always does. A version in use that names no
    platform accepts every fix."""
    base, current = _split_purl(purl)
    wanted = platform_build(purl, current)
    if not wanted:
        return True
    offered = platform_build(purl, version)
    return offered == wanted or (not offered and base.lower() not in _ALWAYS_NAMED)


def main_build_note(purl: str, version: str) -> str:
    """What to say about an upgrade from a platform build to the version
    ``version`` that names no platform, or an empty string."""
    wanted = platform_build(purl, _split_purl(purl)[1])
    if not wanted or platform_build(purl, version):
        return ""
    needs = "need Java instead of Android" if wanted == "android" else "need a newer Java"
    return f"{version} is not a {wanted} build like the version in use, so it may {needs}."


def other_build_note(purl: str, versions: Sequence[str]) -> str:
    """What to say when the database names fixes for other builds of the
    package only. ``versions`` are the newest fix of each."""
    wanted = platform_build(purl, _split_purl(purl)[1])
    return (
        f"The database names a fix only in {' and '.join(versions[:3])}, which is not the "
        f"{wanted} build in use. Look for a {wanted} build of that version or a later one."
    )


def usable_fix(purl: str, version: str) -> bool:
    """Whether ``version`` can replace the version in use that ``purl``
    names: a release published under the same name and for the same
    platform."""
    return _is_release(purl, version) and same_build(purl, version)


def _is_release(purl: str, version: str) -> bool:
    """Whether ``version`` was published under the package's name. A commit
    hash was not, and cannot be ordered against releases, so it counts only
    for a package whose version in use is a commit hash too."""
    if is_commit_hash(version) and not is_commit_hash(_split_purl(purl)[1]):
        return False
    return exists_under_name(purl, version)


def split_fixes(purl: str, versions: Iterable[str]) -> Tuple[List[str], List[str]]:
    """The releases among ``versions`` under the package's name, as those that can
    replace the version in use and those for another platform. Versions that
    name the platform in use come before one that names none, which is left
    out when there are any."""
    wanted = platform_build(purl, _split_purl(purl)[1])
    named = [v for v in versions if _is_release(purl, v)]
    usable = [v for v in named if same_build(purl, v)]
    exact = [v for v in usable if platform_build(purl, v) == wanted] if wanted else []
    return exact or usable, [v for v in named if not same_build(purl, v)]
