"""How the vulnerability database answered for a component.

The search asks the database for the purl a BOM spells, and the database
answers from every stored locator that can stand for it: the purl's own
prefix, a folded spelling of the name (npm case, PEP 503 names, a distro
release in the path, the root module and ``-jvm`` variant of a Kotlin
Multiplatform library) and the locators vdb's identity tables list for the
name: the upstreams of a Conan or vcpkg recipe, and the names advisories file
a Composer package or WordPress slug under. A component can be
answered under several of these at once, and an advisory can be stored under
more than one of them.

This module names the way each locator answered and collects, per advisory
and component, the sorted locators and ways. Both lists depend only on the
set of rows, never on the order the database returned them in.
"""

from typing import Dict, Optional, Tuple

DIRECT = "direct"
FOLDED = "folded"
IDENTITY_TABLE = "identity-table"
FUZZY = "fuzzy"
CPE = "cpe"
URL = "url"

#: Every value of ``match_via``, in the order a finding lists them.
MATCH_VIA_VALUES = (DIRECT, FOLDED, IDENTITY_TABLE, FUZZY, CPE, URL)


def version_less(purl: str) -> str:
    """The purl without its qualifiers, subpath and version."""
    for sep in ("?", "#"):
        idx = purl.find(sep)
        if idx != -1:
            purl = purl[:idx]
    last_slash = purl.rfind("/")
    at = purl.find("@", last_slash + 1)
    return purl[:at] if at != -1 else purl


def _type_and_name(prefix: str) -> Tuple[str, str]:
    """The purl type and the last path segment of a version-less prefix."""
    body = prefix[4:] if prefix.startswith("pkg:") else prefix
    ptype, _, rest = body.partition("/")
    return ptype.lower(), rest.rsplit("/", 1)[-1]


def via_of(matched_by: str, purl_prefix: str) -> str:
    """The way the stored row at ``purl_prefix`` answered a search for
    ``matched_by``.

    ``direct`` when the row is the purl's own prefix spelled the same way,
    ``identity-table`` when vdb's identity tables list the row as a locator
    of the name (a Conan or vcpkg recipe, a Composer name for code filed
    elsewhere, a WordPress slug), and ``folded`` for any other row (a case or
    PEP 503 fold of the name, a distro release folded into the path, an
    encoded name).
    """
    own = version_less(matched_by or "")
    if not purl_prefix or own == purl_prefix:
        return DIRECT
    from vdb.lib import cpp_identities

    ptype, name = _type_and_name(own)
    if ptype in cpp_identities.IDENTITY_PURL_TYPES:
        mapped = cpp_identities.locators_for(ptype, name) or []
        if purl_prefix.lower() in {str(locator).lower() for locator in mapped}:
            return IDENTITY_TABLE
    elif purl_prefix.lower() in php_locators(own):
        return IDENTITY_TABLE
    return FOLDED


def php_locators(purl: str) -> set:
    """The further locators vdb searches for a Composer or WordPress name,
    lower case."""
    from vdb.lib import php_identities
    from vdb.lib.utils import parse_purl

    parsed = parse_purl(purl) or {}
    return {
        locator.lower()
        for locator in php_identities.locators_for(
            parsed.get("type") or "",
            parsed.get("namespace"),
            (parsed.get("name") or "").lower(),
        )
    }


class MatchBasisMap:
    """The match basis of every (advisory id, component ref) pair.

    ``add`` takes one database row's contribution. ``get`` returns the
    pair's basis: ``matched_by``, the sorted de-duplicated ``purl_prefixes``
    and ``match_via`` in the fixed order of ``MATCH_VIA_VALUES``, or None
    for a pair no row contributed to.
    """

    def __init__(self) -> None:
        self._pairs: Dict[Tuple[str, str], dict] = {}

    def add(
        self,
        advisory_id: str,
        ref: str,
        matched_by: Optional[str],
        purl_prefix: Optional[str],
        via: Optional[str] = None,
    ) -> None:
        """Record one row. ``via`` is stated by a search that knows how the
        row was reached (the fuzzy, CPE and URL searches); otherwise it is derived from the
        two purls."""
        if not advisory_id or not ref or not (matched_by or purl_prefix):
            return
        pair = self._pairs.setdefault(
            (str(advisory_id), str(ref)),
            {"matched_by": str(matched_by or ref), "prefixes": set(), "via": set()},
        )
        if purl_prefix:
            pair["prefixes"].add(str(purl_prefix))
        if via:
            pair["via"].add(via)
        elif purl_prefix:
            pair["via"].add(via_of(str(matched_by or ref), str(purl_prefix)))

    def get(self, advisory_id: str, ref: str) -> Optional[Dict[str, object]]:
        pair = self._pairs.get((str(advisory_id), str(ref)))
        if pair is None:
            return None
        basis: Dict[str, object] = {"matched_by": pair["matched_by"]}
        if pair["prefixes"]:
            basis["purl_prefixes"] = sorted(pair["prefixes"])
        if pair["via"]:
            basis["match_via"] = [v for v in MATCH_VIA_VALUES if v in pair["via"]]
        return basis

    def __len__(self) -> int:
        return len(self._pairs)


#: The finding categories a database match produces; a finding of one of
#: them that carries no basis came from a scan written before the basis was
#: recorded.
DATABASE_CATEGORIES = ("vulnerability", "malware")

#: Why a database-match finding has no basis to show, worded for a reader
#: of ``depscan why`` and of the HTML report alike.
NO_BASIS_REASON = (
    "the scan records no match basis for this finding, so how the database was asked is not known"
)

_VIA_TEXT = {
    DIRECT: "the component's own locator",
    FOLDED: "a folded spelling of the name",
    IDENTITY_TABLE: "the C/C++ recipe identity table",
    FUZZY: "the fuzzy search",
    CPE: "the component's CPE",
    URL: "the component's URL",
}


def basis_of(document: dict) -> Optional[Dict[str, object]]:
    """The basis a finding document carries, or None when it carries none.

    The result has the finding's own field names: ``matched_by``,
    ``purl_prefixes`` and ``match_via``.
    """
    basis: Dict[str, object] = {}
    if document.get("matched_by"):
        basis["matched_by"] = str(document["matched_by"])
    if document.get("purl_prefixes"):
        basis["purl_prefixes"] = sorted({str(p) for p in document["purl_prefixes"]})
    if document.get("match_via"):
        basis["match_via"] = [str(v) for v in document["match_via"]]
    return basis or None


def lacks_basis(document: dict) -> bool:
    """True for a database-match finding that carries no basis."""
    return document.get("category") in DATABASE_CATEGORIES and basis_of(document) is None


def basis_sentence(basis: Dict[str, object]) -> str:
    """One sentence stating a basis, shared by ``depscan why`` and the HTML
    report."""
    sentence = "Matched as " + str(basis.get("matched_by") or "an unknown purl")
    prefixes = list(basis.get("purl_prefixes") or [])  # type: ignore[call-overload]
    if prefixes:
        sentence += ", answered by the rows at " + ", ".join(prefixes)
        texts = dict(_VIA_TEXT)
        if not str(basis.get("matched_by") or "").startswith(("pkg:conan/", "pkg:vcpkg/")):
            texts[IDENTITY_TABLE] = "vdb's identity table for the name"
        via = [texts.get(str(v), str(v)) for v in basis.get("match_via") or []]  # type: ignore[union-attr]
        if via:
            sentence += " (" + ", ".join(via) + ")"
    return sentence + "."
