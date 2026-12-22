"""Product tree builder.

The product tree is the single authority for product identity in a CSAF VEX
document. Every ``product_id`` referenced from ``product_status``, ``scores``,
``flags`` and ``remediations`` must resolve to an entry here.

A component with no purl is a product when a vulnerability names it, by its
``bom-ref`` or its derived identity; its ``product_id`` is the ``bom-ref``.

The component's purl is used directly as the ``product_id``. Purls are already
unique, stable and human-readable, so using them as the id removes the need for
a separate id-assignment scheme, makes the ``purl -> product_id`` map an
identity map (so a VDR ``affects[].ref`` resolves trivially), and satisfies the
CSAF schema, which imposes no format on ``product_id`` beyond ``minLength: 1``.

The ``product_identification_helper`` shape differs by CSAF version: 2.0 carries
a single ``purl`` string, while 2.1 carries a ``purls`` array.
"""

from typing import Any, Dict, Optional, Set, Tuple

from packageurl import PackageURL

from analysis_lib.purls import component_identity, is_purl

DEFAULT_VERSION = "2.1"


def _human_name(component: Dict[str, Any]) -> str:
    """Build a readable product name from a CycloneDX component."""
    group = component.get("group") or ""
    name = component.get("name") or "unknown"
    version = component.get("version") or ""
    parts = [f"{group}/" if group else "", name]
    label = "".join(parts)
    if version:
        label = f"{label} @ {version}"
    return label


def _sorted_components(bom: Dict[str, Any]):
    """Return a deterministically-ordered list of components + metadata root.

    Determinism matters: the product tree feeds golden tests and downstream
    diffing tools, so the same BOM must always produce the same tree.
    """
    components = []
    root = bom.get("metadata", {}).get("component") or {}
    if root:
        components.append(root)
    for c in bom.get("components", []) or []:
        components.append(c)
    # Sort by purl for stable output; components without a purl sort last by name.
    # Components with a purl come first, so a purl two components answer to
    # stays with the one that states it.
    return sorted(
        components,
        key=lambda c: (not c.get("purl"), c.get("purl") or c.get("name") or ""),
    )


def build_product_tree(
    bom: Dict[str, Any],
    version: str = DEFAULT_VERSION,
    refs: Optional[Set[str]] = None,
) -> Tuple[Dict[str, Any], Dict[str, str]]:
    """Build the CSAF ``product_tree`` and the ``purl -> product_id`` map.

    :param bom: The CycloneDX BOM (CDX or VDR) as a dict.
    :param version: Target CSAF version (``"2.0"`` or ``"2.1"``); controls the
        ``product_identification_helper`` shape.
    :param refs: The ``affects`` refs of the vulnerabilities. A component with
        no purl becomes a product only when one of them names it.
    :return: ``(product_tree, purl_to_id)`` where ``product_tree`` is ready for
        serialization and ``purl_to_id`` maps every component purl to its
        product_id, and for a component with no purl its bom-ref and its
        derived identity.
    """
    full_product_names = []
    purl_to_id: Dict[str, str] = {}
    seen_ids = set()

    for component in _sorted_components(bom):
        purl = component.get("purl")
        if not purl:
            _add_purl_less(component, version, refs, full_product_names, purl_to_id, seen_ids)
            continue
        canonical = _canonical_purl(purl)
        product_id = canonical
        if product_id in seen_ids:
            continue
        seen_ids.add(product_id)
        purl_to_id[purl] = product_id
        # Also map the canonical form so lookups by either form resolve.
        if canonical != purl:
            purl_to_id[canonical] = product_id

        helper: Dict[str, Any] = (
            {"purls": [canonical]} if version == "2.1" else {"purl": canonical}
        )
        entry = {
            "name": _human_name(component),
            "product_id": product_id,
            "product_identification_helper": helper,
        }
        if component.get("cpe"):
            helper["cpe"] = component["cpe"]
        full_product_names.append(entry)

    product_tree = {"full_product_names": full_product_names}
    return product_tree, purl_to_id


def _add_purl_less(component, version, refs, full_product_names, purl_to_id, seen_ids) -> None:
    """Add the product of a component with no purl that ``refs`` names.

    The identification helper carries the CPE, and a purl only when the
    bom-ref is one: a derived identity is how dep-scan names the component,
    not a purl the component has.
    """
    bom_ref = str(component.get("bom-ref") or "")
    keys = [key for key in (bom_ref, component_identity(component)) if key]
    if not keys or (refs is not None and not refs.intersection(keys)):
        return
    product_id = keys[0]
    if product_id not in seen_ids:
        seen_ids.add(product_id)
        helper: Dict[str, Any] = {}
        if is_purl(bom_ref):
            helper = {"purls": [bom_ref]} if version == "2.1" else {"purl": bom_ref}
        if component.get("cpe"):
            helper["cpe"] = component["cpe"]
        entry: Dict[str, Any] = {"name": _human_name(component), "product_id": product_id}
        if helper:
            entry["product_identification_helper"] = helper
        full_product_names.append(entry)
    for key in keys:
        purl_to_id.setdefault(key, product_id)


def _canonical_purl(purl: str) -> str:
    """Canonicalize a purl so ``@``-namespace encoding does not split identity."""
    try:
        return str(PackageURL.from_string(purl))
    except ValueError:
        return purl


def resolve_purl(purl_to_id: Dict[str, str], purl: str) -> str:
    """Resolve a possibly-non-canonical purl to its ``product_id``.

    Returns an empty string when the purl is unknown — the caller treats an
    empty product_id as "drop this product reference" rather than emitting an
    id that the product tree does not define.
    """
    if not purl:
        return ""
    if purl in purl_to_id:
        return purl_to_id[purl]
    return purl_to_id.get(_canonical_purl(purl), "")


def referenced_product_ids(doc: Dict[str, Any]) -> set:
    """Collect every product_id referenced anywhere in a CSAF document.

    Used by the post-build integrity check that the JSON Schema cannot express
    (cross-referencing ``product_status``/``scores``/``flags``/``remediations``
    back into ``product_tree``).
    """
    referenced = set()
    for vuln in doc.get("vulnerabilities", []) or []:
        for ids in (vuln.get("product_status") or {}).values():
            referenced.update(ids)
        # CSAF 2.0 stores scores under ``scores``; 2.1 under ``metrics``.
        for score in (vuln.get("scores") or []) + (vuln.get("metrics") or []):
            referenced.update(score.get("products", []) or [])
        for flag in vuln.get("flags", []) or []:
            referenced.update(flag.get("product_ids", []) or [])
        for rem in vuln.get("remediations", []) or []:
            referenced.update(rem.get("product_ids", []) or [])
    return referenced


def defined_product_ids(doc: Dict[str, Any]) -> set:
    """Collect every product_id defined in the ``product_tree``."""
    defined = set()
    tree = doc.get("product_tree") or {}
    for fpn in tree.get("full_product_names", []) or []:
        if fpn.get("product_id"):
            defined.add(fpn["product_id"])
    return defined
