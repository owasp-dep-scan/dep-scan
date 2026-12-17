"""Version comparison for the post-quantum readiness facts, with the
version semantics of the package's own ecosystem.

Whether a project is on the first release of a library that offers a
post-quantum API is a question about two versions of one package, so it
is answered with the comparator of the package's ecosystem (Maven,
PEP 440, Go, Debian, RPM and so on) from the vulnerability database
package, never with string equality or a dotted-number split. A version
the ecosystem's rules cannot order gives no answer, and the caller says
so instead of guessing.
"""

from typing import Callable, Dict, Optional
from urllib.parse import unquote

from vdb.lib.vers import comparators

#: The purl types that have a comparator, mapped to the scheme name the
#: comparator table uses. A type missing here has no answer.
_SCHEMES: Dict[str, str] = {
    "maven": "maven",
    "pypi": "pypi",
    "golang": "golang",
    "npm": "npm",
    "cargo": "cargo",
    "nuget": "nuget",
    "gem": "gem",
    "composer": "composer",
    "deb": "deb",
    "rpm": "rpm",
    "apk": "apk",
    "hex": "hex",
    "swift": "swift",
    "conan": "conan",
    "generic": "generic",
}


def comparator_for(purl_type: str) -> Optional[Callable[[str, str], int]]:
    """The comparator of a purl type's ecosystem, or None when no
    comparator is known for it."""
    scheme = _SCHEMES.get((purl_type or "").strip().lower())
    return comparators.COMPARATORS.get(scheme) if scheme else None


def purl_type_of(purl: Optional[str]) -> str:
    """The lower-case type of a purl, or an empty string."""
    text = str(purl or "")
    if not text.lower().startswith("pkg:"):
        return ""
    return text[4:].split("/", 1)[0].lower()


def compare(version: str, other: str, purl_type: str) -> Optional[int]:
    """Order two versions of one package: negative, zero or positive, or
    None when the ecosystem is unknown or a version cannot be read."""
    cmp = comparator_for(purl_type)
    if cmp is None:
        return None
    try:
        left = unquote(str(version)).strip()
        right = unquote(str(other)).strip()
        if not left or not right:
            return None
        return int(cmp(left, right))
    except Exception:  # noqa: BLE001 - a version the comparator rejects has no order
        return None


def reaches(version: Optional[str], first: Optional[str], purl: Optional[str]) -> Optional[bool]:
    """Whether ``version`` of the package ``purl`` names is at or after
    ``first``, the first release with the API. A prerelease of ``first``
    orders before it in every ecosystem that has prereleases, so it does
    not reach it. None when no answer can be given."""
    if not version or not first:
        return None
    order = compare(version, first, purl_type_of(purl))
    return None if order is None else order >= 0


def same_version(left: str, right: str, purl_type: str = "") -> bool:
    """Whether two spellings name one version (``1.79`` and ``1.79.0``).
    With no ecosystem the generic comparator decides; with none that
    reads the text, exact equality does."""
    if left == right:
        return True
    order = compare(left, right, purl_type or "generic")
    return order == 0
