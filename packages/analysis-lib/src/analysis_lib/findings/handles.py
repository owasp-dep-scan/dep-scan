"""Handles: the short names an agent or a script passes between calls.

Free text (a package name, an advisory id, a path) is ambiguous, and a typed
purl is easy to get wrong. A handle is a name that one scan gives to one
thing, computed from identities the scan already has, so no feature invents a
second identity rule:

- a **scan** is ``sc-`` and the first :data:`HANDLE_DIGEST_LENGTH` hex digits
  of the SHA-256 of the manifest's canonical JSON with its ``handle`` field
  left out. A manifest cannot hold the digest of its own bytes, and the
  canonical form (sorted keys, compact separators, UTF-8) does not change when
  the file is copied to Windows or re-indented;
- a **component** is ``cmp-`` and the first digits of the SHA-256 of
  :func:`~analysis_lib.findings.vdr_convert.comparable_purl`. The handle names
  the package at its version across the whole scan; the units and projects
  that declare it are facts a reader looks up, not part of the handle;
- a **finding** keeps its ``dsf1:`` fingerprint and an **evidence** record its
  ``ev-`` id;
- a **unit**, a **project** and a **file** already have names that are unique
  in a scan, so their handles are those names with a kind in front:
  ``unit:cdxgen``, ``project:cdxgen/js/cdxgen`` (the unit, the project type and
  the project's token; ``project:js/root`` when the scan has no units) and
  ``file:lib/cli/index.js``.

A digest prefix can in principle be shared by two components. Nothing here
assumes it is not: a reader that finds two components under one handle
returns both and never picks.
"""

import hashlib
import json
import re
from typing import Any, List, Mapping, Optional, Tuple

from analysis_lib.findings.vdr_convert import comparable_purl

#: How many hex digits of the digest a scan or component handle keeps. The
#: schema accepts anything from this length up to the full digest, so a later
#: change to a longer prefix keeps every earlier document valid.
HANDLE_DIGEST_LENGTH = 12

SCAN_PREFIX = "sc-"
COMPONENT_PREFIX = "cmp-"
FINDING_PREFIX = "dsf1:"
EVIDENCE_PREFIX = "ev-"
UNIT_PREFIX = "unit:"
PROJECT_PREFIX = "project:"
FILE_PREFIX = "file:"

#: The handle kinds, in the order :func:`handle_kind` and the resolver list
#: them.
KINDS = ("scan", "component", "finding", "evidence", "unit", "project", "file")

#: The manifest field that records the scan's own handle.
MANIFEST_HANDLE_FIELD = "handle"

_SCAN = re.compile(r"^sc-[0-9a-f]{%d,64}$" % HANDLE_DIGEST_LENGTH)
_COMPONENT = re.compile(r"^cmp-[0-9a-f]{%d,64}$" % HANDLE_DIGEST_LENGTH)
_FINDING = re.compile(r"^dsf1:[0-9a-f]{64}$")
#: An evidence id: ``ev-`` and the record digest's sixteen hex digits, with
#: ``-<n>`` added to the second and later records that share a digest. A
#: package called ``ev-emitter`` is no evidence id.
_EVIDENCE = re.compile(r"^ev-[0-9a-f]{16}(-[0-9]+)?$")


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:HANDLE_DIGEST_LENGTH]


def component_handle_of_comparable(comparable: str) -> str:
    """The handle of a purl already in comparable form."""
    return COMPONENT_PREFIX + _digest(comparable)


def component_handle(purl: str) -> str:
    """The component handle of a purl: ``cmp-`` and the digest prefix of its
    comparable form, so two spellings of one package share a handle and two
    versions of it do not."""
    return component_handle_of_comparable(comparable_purl(purl))


def names_component(handle: str, purl: str) -> bool:
    """Whether a component handle names the package of ``purl``.

    The handle may carry more digest digits than the twelve a document
    prints, and every digit it carries must match, so a longer handle is as
    exact as the digest allows. Text that is not a component handle names
    nothing."""
    wanted = handle.strip().lower()
    if not _COMPONENT.match(wanted):
        return False
    digest = hashlib.sha256(comparable_purl(purl).encode("utf-8")).hexdigest()
    return digest.startswith(wanted[len(COMPONENT_PREFIX) :])


def canonical_manifest_json(manifest: Mapping[str, Any]) -> str:
    """The manifest's canonical JSON without its handle field: the text the
    scan handle hashes."""
    document = {key: value for key, value in manifest.items() if key != MANIFEST_HANDLE_FIELD}
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def scan_handle(manifest: Mapping[str, Any]) -> str:
    """The scan handle a manifest computes to; see the module docstring."""
    return SCAN_PREFIX + _digest(canonical_manifest_json(manifest))


def recorded_or_computed_scan_handle(manifest: Optional[Mapping[str, Any]]) -> Optional[str]:
    """The handle a manifest records, or the one it computes to when it
    records none (a scan directory written before handles existed). None for
    a directory without a manifest. A recorded value that is not a handle is
    treated as absent: the computed one is the scan's name."""
    if not isinstance(manifest, Mapping):
        return None
    recorded = manifest.get(MANIFEST_HANDLE_FIELD)
    if isinstance(recorded, str) and _SCAN.match(recorded):
        return recorded
    return scan_handle(manifest)


def names_scan(handle: str, manifest: Optional[Mapping[str, Any]]) -> bool:
    """Whether a scan handle names the scan ``manifest`` describes: the
    handle the manifest records, or a prefix of the digest it computes to
    that carries at least the twelve digits a document prints."""
    wanted = handle.strip().lower()
    if not _SCAN.match(wanted) or not isinstance(manifest, Mapping):
        return False
    if wanted == recorded_or_computed_scan_handle(manifest):
        return True
    digest = hashlib.sha256(canonical_manifest_json(manifest).encode("utf-8")).hexdigest()
    return digest.startswith(wanted[len(SCAN_PREFIX) :])


def unit_handle(name: str) -> str:
    return UNIT_PREFIX + name


def project_handle(unit: Optional[str], project_type: str, token: str) -> str:
    """The handle of one project: its unit (when the scan has units), its
    project type and its token, joined by slashes. None of the three holds a
    slash: the layout spells every one of them as a single path segment."""
    parts = [part for part in (unit, project_type, token) if part]
    return PROJECT_PREFIX + "/".join(parts)


def parse_project_handle(text: str) -> Optional[Tuple[str, str, str]]:
    """The ``(unit, project_type, token)`` of a project handle, the unit
    empty for a scan without units, or None when ``text`` is not one."""
    if not text.startswith(PROJECT_PREFIX):
        return None
    parts = text[len(PROJECT_PREFIX) :].split("/")
    if len(parts) == 3 and all(parts):
        return parts[0], parts[1], parts[2]
    if len(parts) == 2 and all(parts):
        return "", parts[0], parts[1]
    return None


def file_handle(path: str) -> str:
    return FILE_PREFIX + path


def handle_kind(text: str) -> Optional[str]:
    """The kind a piece of text is a handle of, judged by its spelling alone,
    or None for free text. A ``dsf1:`` id, an ``ev-`` id, and a ``unit:``,
    ``project:`` or ``file:`` name count; whether the named thing exists in a
    scan is the resolver's question."""
    stripped = text.strip()
    lowered = stripped.lower()
    if _SCAN.match(lowered):
        return "scan"
    if _COMPONENT.match(lowered):
        return "component"
    if _FINDING.match(lowered):
        return "finding"
    if _EVIDENCE.match(stripped):
        return "evidence"
    if stripped.startswith(UNIT_PREFIX) and len(stripped) > len(UNIT_PREFIX):
        return "unit"
    if parse_project_handle(stripped) is not None:
        return "project"
    if stripped.startswith(FILE_PREFIX) and len(stripped) > len(FILE_PREFIX):
        return "file"
    return None


def finding_component_handles(finding: Mapping[str, Any]) -> List[str]:
    """The component handles of one finding document, one per component.

    A handle is a function of the component, so it is computed from
    ``components`` every time: a document of findings 2.1 or later also
    records the list so a reader that does not implement the comparable
    purl can read it, and an earlier document records none. Nothing is
    written back, and a hand-edited ``component_handles`` can never name a
    component the finding does not carry.
    """
    components = finding.get("components")
    return component_handles(components if isinstance(components, list) else None)


def component_handles(purls: Optional[List[str]]) -> List[str]:
    """The component handle of each purl, in order. An entry that is empty
    or not a string has no handle and is left out."""
    handles: List[str] = []
    for purl in purls or []:
        if isinstance(purl, str) and purl.strip():
            handles.append(component_handle(purl))
    return handles
