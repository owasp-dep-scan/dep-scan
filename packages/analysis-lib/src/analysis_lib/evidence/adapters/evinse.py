"""The evinse evidence index: one BOM's use-site occurrences as a purl lookup.

cdxgen's evinser attributes every slice record it consumed to a component and
writes the attribution into the BOM as ``evidence.occurrences`` entries (a
location, a line where one is known, and the component's purl) and
``evidence.callstack`` frames. Those entries are the only join between the
raw slices a language tool wrote and the packages the BOM lists that this
code allows: a record whose purl came from name matching or module guessing
is a guess, a record whose purl comes from the evidence the BOM itself
carries is not. The index is built from one BOM document, the BOM of the
project the slices describe, and answers one question: which purls does the
evidence name at this file and line?

Occurrences and callstack frames are kept apart. An occurrence is where
cdxgen saw the package used. A callstack frame is any frame of a call chain
that ends in the package, application frames included, so a frame says the
package is reached from that line, not that the line uses it. The language
tools' records join through both, the way they always have; atom's usage
records join through the occurrences alone (see
:func:`analysis_lib.reachability.attribute_atom_usages_evinse`).

Declaration occurrences are not in the index. cdxgen 13.9 gives a component
no analyzer saw in the sources the manifests that declare it as occurrences
and names them in the component's ``cdx:evidence:occurrences:declaration``
property; dep-scan's cdxgen adapter has skipped those as declarations since
they were introduced, and a declaration names no use of a package at a line,
so joining one would attribute a record to a package nobody called.

The index keys are spelled the way every adapter spells a record location:
relative to the source root with forward slashes, through the same
:class:`SourcePaths` helper. A BOM location the root cannot relativize is
kept in its outside-root form, so a join against a record whose location
carries the same form still works and never falls back to absolute paths.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from analysis_lib.evidence import EvidenceCaveat, EvidenceLocation
from analysis_lib.evidence.adapters import SourcePaths, as_dict, as_list, as_line, as_str

#: The component property cdxgen 13.9 and later writes on a component whose
#: occurrences are only the manifests that declare it.
DECLARATION_OCCURRENCES_PROPERTY = "cdx:evidence:occurrences:declaration"


def _declaration_locations(component: dict) -> Set[str]:
    """The manifest locations the component's declaration property names."""
    locations: Set[str] = set()
    for entry in as_list(component.get("properties")):
        if not isinstance(entry, dict):
            continue
        if entry.get("name") == DECLARATION_OCCURRENCES_PROPERTY:
            value = as_str(entry.get("value"))
            locations.update(item.strip() for item in value.split(",") if item.strip())
    return locations


def _is_declaration(occurrence: Any, declarations: Set[str]) -> bool:
    """Whether an occurrence entry is a declaration site: a bare location
    the declaration property names, with no line, offset or symbol."""
    return (
        isinstance(occurrence, dict)
        and as_str(occurrence.get("location")).strip() in declarations
        and all(occurrence.get(key) is None for key in ("line", "offset", "symbol"))
    )


@dataclass
class EvinseIndex:
    """The use-site evidence of one BOM, keyed by location.

    ``by_file_line`` maps a ``(file, line)`` pair to the purls whose
    occurrences sit there, and ``frames_by_file_line`` to the purls whose
    callstack frames do. ``declaration`` occurrences and entries without a
    location or a line are absent by construction: they name no use at a
    line.
    """

    by_file_line: Dict[Tuple[str, int], Tuple[str, ...]] = field(default_factory=dict)
    frames_by_file_line: Dict[Tuple[str, int], Tuple[str, ...]] = field(default_factory=dict)

    def purls_in_file(self, file: Optional[str]) -> Tuple[str, ...]:
        """The purls cdxgen recorded an occurrence of anywhere in ``file``:
        the packages its own import reading saw the file use."""
        found: List[str] = []
        for (name, _line), purls in self.by_file_line.items():
            if name != file:
                continue
            for purl in purls:
                if purl not in found:
                    found.append(purl)
        return tuple(found)

    def purls_at(
        self, locations: Iterable[EvidenceLocation], frames: bool = False
    ) -> Tuple[str, ...]:
        """The purls the evidence names at the record's locations, united
        over all of them.

        Each location joins on its exact file and line, and a location with
        no line joins nothing, so a record whose evidence sits elsewhere
        stays unattributed. A flow that crosses several files collects every
        package the evidence names at any of its locations. Only the
        occurrences answer unless ``frames`` asks for the callstack frames
        too.
        """
        tables = (self.by_file_line, self.frames_by_file_line) if frames else (self.by_file_line,)
        found: List[str] = []
        for location in locations or ():
            if not location or not location.file or location.line is None:
                continue
            for table in tables:
                for purl in table.get((location.file, location.line), ()):
                    if purl not in found:
                        found.append(purl)
        return tuple(found)

    def merge(self, other: "EvinseIndex") -> None:
        """Add another BOM's evidence to this index, each location keeping
        the purls of both."""
        for mine, theirs in (
            (self.by_file_line, other.by_file_line),
            (self.frames_by_file_line, other.frames_by_file_line),
        ):
            for key, purls in theirs.items():
                mine[key] = tuple(dict.fromkeys((*mine.get(key, ()), *purls)))


def _add(
    table: Dict[Tuple[str, int], Tuple[str, ...]],
    file: str,
    line: Optional[int],
    purls: Iterable[str],
) -> None:
    clean = tuple(sorted({purl for purl in purls if purl}))
    if not clean or line is None:
        return
    key = (file, line)
    known = table.get(key, ())
    table[key] = tuple(dict.fromkeys((*known, *clean)))


def build_evinse_index(
    bom: Any, source_root: Optional[str] = None, scan_root: Optional[str] = None
) -> Optional[EvinseIndex]:
    """The evinse evidence index of one CycloneDX BOM document, or None.

    ``bom`` is the parsed BOM (or its JSON text). ``source_root`` is the
    directory cdxgen ran in, and ``scan_root`` the scanned tree when that
    directory is one project of it; locations are spelled through the same
    relativization the adapters apply to record locations. A document that
    is not a BOM object gives None.
    """
    from custom_json_diff.lib.utils import json_load

    if isinstance(bom, (str, bytes)):
        bom = json_load(bom) if isinstance(bom, str) else None
        if bom is None:
            return None
    if not isinstance(bom, dict):
        return None
    paths = SourcePaths(
        roots=[source_root] if source_root else [], scan_root=scan_root, anchor=source_root
    )
    index = EvinseIndex()
    components: List[Any] = list(as_list(bom.get("components")))
    metadata = as_dict(bom.get("metadata"))
    root_component = as_dict(metadata.get("component"))
    components.extend(as_list(root_component.get("components")))
    for component in components:
        for child in as_list(as_dict(component).get("components")):
            components.append(child)
        if not isinstance(component, dict):
            continue
        declarations = _declaration_locations(component)
        purls = (component.get("purl"),) if isinstance(component.get("purl"), str) else ()
        if not purls:
            continue
        evidence = as_dict(component.get("evidence"))
        for occurrence in as_list(evidence.get("occurrences")):
            if not isinstance(occurrence, dict) or _is_declaration(occurrence, declarations):
                continue
            location = as_str(occurrence.get("location")).strip()
            if not location:
                continue
            file = paths.relative(location) or paths.stable(location)
            if not file:
                continue
            line = as_line(occurrence.get("line"))
            _add(index.by_file_line, file, line, purls)
        callstack = as_dict(evidence.get("callstack"))
        for frame in as_list(callstack.get("frames")):
            if not isinstance(frame, dict):
                continue
            raw_file = as_str(frame.get("fullFilename")).strip()
            if not raw_file:
                continue
            file = paths.relative(raw_file) or paths.stable(raw_file)
            if not file:
                continue
            _add(index.frames_by_file_line, file, as_line(frame.get("line")), purls)
    if not index.by_file_line and not index.frames_by_file_line:
        return None
    return index


def join_purls_for(records: list, index: Optional[EvinseIndex], kinds) -> Tuple[list, int]:
    """The records of ``kinds`` with the evidence's purls added where the
    producer named none.

    A record the producer stated purls for keeps them: a purl the report
    read from a lock file is the producer's own statement, not a join. A
    record with no purls gets the ones the evidence (occurrences and
    callstack frames) names at its location, and stays unattributed, counted in the returned number, when the
    evidence names none there.
    """
    import dataclasses

    if index is None:
        return list(records), 0
    out = []
    unmatched = 0
    for record in records:
        if record.kind not in kinds or not record.locations or record.subject.purls:
            out.append(record)
            continue
        purls = index.purls_at(record.locations, frames=True)
        if not purls:
            unmatched += 1
            out.append(record)
            continue
        subject = dataclasses.replace(record.subject, purls=purls)
        detail = (
            "dep-scan joined this record to its package through the BOM's evinse "
            "evidence at the record's location"
        )
        out.append(
            dataclasses.replace(
                record,
                subject=subject,
                caveats=[*record.caveats, EvidenceCaveat(kind="attributed", detail=detail)],
            )
        )
    return out, unmatched


__all__ = [
    "DECLARATION_OCCURRENCES_PROPERTY",
    "EvinseIndex",
    "build_evinse_index",
    "join_purls_for",
]
