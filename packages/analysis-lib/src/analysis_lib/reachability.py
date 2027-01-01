"""The reachability analyzers over the evidence store.

The engine counts what the evidence records of the scan directory say:
positive records of the counted kinds put their subject purls on an
executed path, a record's ``servicePurls`` attribute and an entry point's
handler purls feed the reached-services set, and a reached purl typed
``framework`` in the BOM and not filterable is endpoint-reachable. The
records come from the store the enrichment stage wrote; the engine reads no
producer report itself. The direct purls are counted from cdxgen's
occurrence records of the top-level components of the BOM documents the
analysis was given, one per occurrence entry, and from the uses that the
analyzers record in the project's own code at places cdxgen does not list
(:func:`_analyzer_uses`). An occurrence whose file
is an ``x-atom-usages`` usage target of the OpenAPI documents makes its
package endpoint-reachable. The
BOMs are still read for their component types and lifecycles, which the
post-build binary reachability support uses.
"""

from analysis_lib import (
    ReachabilityAnalysisKV,
    ReachabilityAnalyzer,
    ReachabilityResult,
)
from analysis_lib.component_roles import shipping_packages
from analysis_lib.config import MIN_POSTBUILD_CONFIDENCE
from analysis_lib.endpoints import (
    strip_version,
    is_endpoint_filterable,
)
from analysis_lib.evidence import (
    Evidence,
    EvidenceCaveat,
    EvidenceLocation,
    EvidencePathNode,
    EvidenceProducer,
)
from analysis_lib.evidence.adapters import SourcePaths, as_list, build_record, path_below
from analysis_lib.evidence.store import iter_records as stream_evidence
from analysis_lib.purls import bom_spelling, comparable_purl, spelling_index
from analysis_lib.source_files import (
    PHP_SOURCE_EXTENSIONS,
    in_library_directory,
    php_test_or_example_path,
)
from custom_json_diff.lib.utils import json_load
from collections import defaultdict
from typing import Any, Callable, Dict, Iterable, List, Mapping, NamedTuple, Optional, Set, Tuple
import dataclasses
import json
import os
import re

#: The record kinds whose positive records count as reached evidence. A
#: record of another kind (a callsite, a dependency note, a sanitizer, a
#: dead-code mark, a weakness candidate, a dangerous API call) is evidence
#: about the package, never reached evidence.
REACHED_COUNTED_KINDS = frozenset({"reached-flow", "usage", "entry-point"})

#: The stated confidence that never counts as reached, compared without
#: case: a producer that calls its own finding low confidence has not shown
#: the package is reached.
UNCOUNTED_CONFIDENCE = "low"


def counts_as_reached(record: Evidence) -> bool:
    """Whether one record counts as reached evidence: positive polarity, one
    of :data:`REACHED_COUNTED_KINDS`, and a stated confidence, when the
    record carries one, that is not Low. The rule is the same for every
    producer, and every reader of the reached sets applies it through this
    function."""
    return record.kind in REACHED_COUNTED_KINDS and _counted_statement(record)


def _counted_statement(record: Evidence) -> bool:
    """Whether the producer states something positive in the record and does
    not call its own confidence low."""
    if record.polarity != "positive":
        return False
    confidence = record.confidence
    return not (isinstance(confidence, str) and confidence.strip().lower() == UNCOUNTED_CONFIDENCE)


def report_source(path: str, base: str) -> str:
    """A report file's record source: its path relative to ``base`` with
    forward slashes, or its base name when it sits outside ``base``, so no
    source is ever absolute or climbs out. The adapters' callers name each
    record's source this way, and the engine finds a document's records by
    the same spelling."""
    return (path_below(path, base) or os.path.basename(path)).replace("\\", "/")


def _document_sources(bom_files: Optional[Iterable[str]], base: Optional[str]) -> Set[str]:
    """The record sources of the BOM documents the analysis was given."""
    if not bom_files:
        return set()
    return {report_source(str(path), base or ".") for path in bom_files}


def _is_direct_use(record: Evidence, sources: Set[str]) -> bool:
    """Whether the record is one direct use of its package: a cdxgen
    occurrence record of one of the documents whose record sources are
    ``sources``, of a top-level component of that BOM. Occurrences of
    nested components stay usage evidence for presence but are not direct
    uses of the project."""
    if not (
        record.producer.name == "cdxgen"
        and record.kind == "occurrence"
        and record.source in sources
    ):
        return False
    position = (record.attributes or {}).get("bomPosition", "top-level")
    return position == "top-level"


#: The producers whose records can name a use in the project's own code that
#: cdxgen did not list.
USE_PRODUCERS = frozenset({"atom", "dosai", "golem", "kosi", "rusi"})

#: The record kinds that are such a use themselves. kosi writes a use in a
#: function that nothing calls, or one that calls nothing, as a ``callstack``.
_USE_KINDS = frozenset({"usage", "callstack"})


def _analyzer_uses(record: Evidence) -> List[Tuple[str, Optional[int]]]:
    """The file and line of each use of the record's packages that an
    analyzer saw in the project's own code.

    A record of another kind, such as a call-graph edge, can start in a
    library. Its adapter knows the caller and names the uses in the
    ``directUses`` attribute."""
    if record.producer.name not in USE_PRODUCERS or not _counted_statement(record):
        return []
    if record.kind in _USE_KINDS:
        places = [(location.file, location.line) for location in record.locations[:1]]
    else:
        stated = (record.attributes or {}).get("directUses") or []
        places = [(use["file"], use.get("line")) for use in stated]
    return [place for place in places if not in_library_directory(place[0])]


class _DirectUses:
    """The direct uses of each package, from cdxgen and from the analyzers.

    Only the distinct places are kept, never the records, so a walk over a
    large store stays small."""

    def __init__(self, sources: Set[str], aliases: Dict[str, str]) -> None:
        self.sources = sources
        self.aliases = aliases
        #: The uses of each package.
        self.counts: Dict[str, int] = defaultdict(int)
        self._listed: Dict[tuple, str] = {}
        #: The lines an analyzer names, by package and file. atom's are apart
        #: because they are the lines of the methods that hold the uses.
        self._calls: Dict[Tuple[str, str], Set[Optional[int]]] = defaultdict(set)
        self._methods: Dict[Tuple[str, str], Set[Optional[int]]] = defaultdict(set)

    def add(self, record: Evidence) -> List[str]:
        """Read one record. Returns the packages of an occurrence that was
        counted."""
        counted = []
        if _is_direct_use(record, self.sources):
            for purl in (self.aliases.get(p, p) for p in record.subject.purls):
                key = _direct_key(record, purl)
                if self._listed.setdefault(key, record.source) == record.source:
                    self.counts[purl] += 1
                    counted.append(purl)
            return counted
        found = self._methods if record.producer.name == "atom" else self._calls
        for file, line in _analyzer_uses(record):
            for purl in record.subject.purls:
                found[self.aliases.get(purl, purl), file].add(line)
        return counted

    def finish(self, reached: bool) -> Dict[str, int]:
        """The counts with the uses that only an analyzer names.

        A place counts once, whoever names it. A use without a line can be
        any use of the package in its file, and so can a use atom names. They
        count when nothing else names the package in that file. When
        ``reached`` is false and cdxgen lists none, a scan can only have uses
        that show no running code, such as those in a function nothing calls.
        They do not make usage data of their own, so findings on other
        packages keep their priority."""
        if not reached and not self.counts:
            return self.counts
        known: Dict[Tuple[str, str], Set[Optional[int]]] = defaultdict(set)
        for purl, file, line in self._listed:
            known[purl, file].add(line)
        for found in (self._calls, self._methods):
            for place, lines in found.items():
                before = known[place]
                if before and (found is self._methods or None in before):
                    continue
                new = lines - before
                if before or len(new) > 1:
                    new.discard(None)
                self.counts[place[0]] += len(new)
                before |= new
        return self.counts


def _usage_target_files(usage_targets: Dict[str, bool], root: Optional[str]) -> Set[str]:
    """The ``x-atom-usages`` file keys spelled the way cdxgen's adapter
    spells an occurrence file: relative to the scan root with forward
    slashes, ``./`` dropped. Both sides then follow the one rule, whatever
    separator or prefix atom-tools and cdxgen wrote."""
    paths = SourcePaths(roots=[root] if root else [])
    files = set()
    for key in usage_targets:
        relative = paths.relative(key)
        if relative:
            files.add(relative)
    return files


def _iter_json_list(file_path: str):
    """Stream a top-level JSON array from ``file_path``, yielding one parsed
    element at a time.

    Materializing a large parsed list costs several times the file size in
    RSS, so this reader walks the array with ``JSONDecoder.raw_decode``:
    peak RSS is roughly the file text plus ONE parsed element instead of
    the full tree. The reachability engine itself counts evidence records
    and reads no report file; the reachability evaluation tooling under
    ``contrib/`` uses this reader over slice arrays, and the adapter tests
    use it to walk fixture slices.

    If the file is not a JSON list, the iterator yields nothing.
    """
    decoder = json.JSONDecoder()
    try:
        with open(file_path, encoding="utf-8") as fp:
            text = fp.read()
    except OSError:
        return
    n = len(text)
    idx = 0
    while idx < n and text[idx] in " \t\n\r":
        idx += 1
    if idx >= n or text[idx] != "[":
        return
    idx += 1
    while idx < n:
        while idx < n and text[idx] in " \t\n\r":
            idx += 1
        if idx >= n:
            return
        if text[idx] == "]":
            return
        try:
            obj, end = decoder.raw_decode(text, idx)
        except json.JSONDecodeError:
            return
        yield obj
        idx = end
        while idx < n and text[idx] in " \t\n\r":
            idx += 1
        if idx < n and text[idx] == ",":
            idx += 1


#: The purl type each atom slice file prefix (``<prefix>-reachables.slices``)
#: covers, by cdxgen project type and its aliases.
ATOM_SLICE_PURL_TYPES = {
    **dict.fromkeys(
        ("java", "jar", "war", "kotlin", "kt", "android", "scala", "gradle", "maven", "jvm"),
        "maven",
    ),
    **dict.fromkeys(("js", "javascript", "ts", "typescript", "nodejs", "npm", "yarn"), "npm"),
    **dict.fromkeys(("python", "py", "pypi"), "pypi"),
    **dict.fromkeys(("php", "composer"), "composer"),
    **dict.fromkeys(("ruby", "gem"), "gem"),
}


def _inferred_version(component: dict) -> bool:
    """Whether the component's version was only inferred from source code.

    cdxgen resolves an import it found in the source to the newest release
    of the package when the project does not say which one it uses, and
    records that as a ``version`` identity reached by ``source-code-analysis``
    alone. A component with any other identity evidence, such as a manifest
    or lockfile entry, carries a version the project itself declares.
    """
    identities = (component.get("evidence") or {}).get("identity") or []
    if isinstance(identities, dict):
        identities = [identities]
    if not identities:
        return False
    for identity in identities:
        if not isinstance(identity, dict) or identity.get("field") != "version":
            return False
        methods = identity.get("methods") or []
        if not methods or any(
            not isinstance(method, dict) or method.get("technique") != "source-code-analysis"
            for method in methods
        ):
            return False
    return True


def version_aliases(documents: Iterable[dict]) -> Dict[str, str]:
    """Map each inferred-version purl to the declared version of its package.

    When the BOMs carry a package twice, once at the version the project
    declares and once at a version cdxgen inferred from an import (see
    :func:`_inferred_version`), the evidence recorded against the inferred
    purl is about the declared component: that is the one the findings name.
    The inferred purl maps to the declared one only when the declared one is
    unambiguous, that is, the BOMs hold exactly one declared version of the
    package.
    """
    declared: Dict[str, Set[str]] = defaultdict(set)
    inferred: Dict[str, Set[str]] = defaultdict(set)
    for document in documents:
        for component in as_list(document.get("components")):
            purl = component.get("purl") if isinstance(component, dict) else None
            if not (isinstance(purl, str) and purl):
                continue
            key = strip_version(purl).lower()
            (inferred if _inferred_version(component) else declared)[key].add(purl)
    aliases = {}
    for key, purls in inferred.items():
        if len(declared.get(key, ())) != 1:
            continue
        target = next(iter(declared[key]))
        for purl in purls:
            if purl != target and purl not in declared[key]:
                aliases[purl] = target
    return aliases


def load_documents(bom_files: Optional[Iterable[str]]) -> list:
    """The BOM files that parse to a CycloneDX-shaped object.

    The BOM file list is a name glob, so a report that is not a BOM (a
    license or risk report whose name contains "bom") reaches here as a list
    or string and is skipped.
    """
    documents = []
    for bom_file in bom_files or []:
        data = json_load(bom_file)
        if isinstance(data, dict):
            documents.append(data)
    return documents


def _direct_key(record: Evidence, purl: str):
    """The identity of one direct use: the package, the file and the line.

    Every lifecycle BOM of a scan (pre-build, build) lists the same
    occurrences, so the count keys a use by where it is, not by which
    document said so. A use listed twice by one document is two uses, as the
    document lists it; only another document's copy of it is dropped.
    """
    location = record.locations[0] if record.locations else None
    return (purl, location.file if location else None, location.line if location else None)


def alias_records(records: Iterable[Evidence], aliases: Dict[str, str]) -> list:
    """The records with every purl an inferred version names replaced by the
    declared version of that package (see :func:`version_aliases`).

    A record that names no aliased purl is returned as it is; one that does
    is copied, so the store's records are never changed.
    """
    result = []
    for record in records:
        purls = record.subject.purls
        if aliases and any(purl in aliases for purl in purls):
            mapped = list(dict.fromkeys(aliases.get(purl, purl) for purl in purls))
            subject = dataclasses.replace(record.subject, purls=mapped)
            record = dataclasses.replace(record, subject=subject)
        result.append(record)
    return result


def _purl_parts(purl: str) -> Tuple[str, str, str]:
    """The ``(type, namespace, name)`` of a purl, percent-decoded, with the
    version, qualifiers and subpath dropped; empty strings for a purl that
    does not parse."""
    from urllib.parse import unquote

    text = str(purl or "")
    if not text.startswith("pkg:"):
        return "", "", ""
    text = text[len("pkg:") :].split("#", 1)[0].split("?", 1)[0]
    purl_type, _sep, rest = text.partition("/")
    # A literal ``@`` may open an npm scope; the version's ``@`` comes after.
    version_at = rest.find("@", 1)
    if version_at > 0:
        rest = rest[:version_at]
    namespace, _sep, name = rest.rpartition("/")
    return purl_type.lower(), unquote(namespace), unquote(name)


def _npm_package_name(purl: str) -> Optional[str]:
    """The name an npm purl's package is imported by, scope kept
    (``pkg:npm/%40npmcli/fs@6.0.0`` is ``@npmcli/fs``); None for another
    type."""
    purl_type, namespace, name = _purl_parts(purl)
    if purl_type != "npm" or not name:
        return None
    return f"{namespace}/{name}" if namespace else name


def _module_names(purl: str) -> Set[str]:
    """The module names a package purl is imported as, as far as its name
    says: the name itself, lower case, with ``-`` and ``.`` read as ``_``.
    An npm package keeps its scope (``@npmcli/fs`` is never ``fs``)."""
    npm_name = _npm_package_name(purl)
    if npm_name is not None:
        return {npm_name.lower()}
    name = _purl_parts(purl)[2].lower()
    if not name:
        return set()
    return {name, re.sub(r"[-.]", "_", name)}


#: The component properties cdxgen writes the module names of a package in.
#: ``internal:ImportedModules`` is comma-separated and holds what the source
#: imports (``flask.Flask`` is the module ``flask``); ``internal:Namespaces``
#: holds the top-level modules a PyPI distribution provides, one per line (the
#: alias map gives ``yaml`` for PyYAML), with ``cdx:pypi:modulesFrom`` naming
#: where they came from.
MODULE_PROPERTIES = ("internal:ImportedModules", "internal:Namespaces")


def declared_modules(
    documents: Iterable[dict], aliases: Optional[Dict[str, str]] = None
) -> Dict[str, Set[str]]:
    """The module names the BOM components declare, by purl.

    A purl an inferred version names is keyed by the declared purl of its
    package (see :func:`version_aliases`), so the names reach the purl the
    findings name. Only the first dotted segment of a name counts, in lower
    case.
    """
    aliases = aliases or {}
    result: Dict[str, Set[str]] = defaultdict(set)
    for document in documents:
        for component in as_list(document.get("components")):
            purl = component.get("purl") if isinstance(component, dict) else None
            if not (isinstance(purl, str) and purl):
                continue
            for prop in as_list(component.get("properties")):
                if not isinstance(prop, dict) or prop.get("name") not in MODULE_PROPERTIES:
                    continue
                for name in re.split(r"[,\n]", str(prop.get("value") or "")):
                    name = name.strip().split(".", 1)[0].lower()
                    if name:
                        result[aliases.get(purl, purl)].add(name)
    return result


def attribute_atom_usages(
    records: Iterable[Evidence], modules: Optional[Dict[str, Set[str]]] = None
) -> list:
    """New usage records that name the packages atom's usage records are about.

    atom's usage slices carry resolved method names such as
    ``flask.Flask.route`` and no purl. A usage record is about a package when
    cdxgen recorded an occurrence of the package in the record's file and the
    first segment of a method on the record's path is a module name of the
    package: one its purl name implies, or one the BOM component declares
    (``modules``, from :func:`declared_modules`), so PyYAML is found by
    ``yaml``. Each joined record becomes a new record of the same producer,
    with the original's locations and path, the attributed purls, a new id
    derived from the original's id and the purls, and an ``attributed`` caveat
    that says dep-scan made the join. The original is not changed. A record
    that already names purls, and one with no match, gives no new record.
    """
    records = list(records)
    by_file: Dict[str, Set[str]] = defaultdict(set)
    for record in records:
        if record.producer.name == "cdxgen" and record.kind == "occurrence" and record.locations:
            for purl in record.subject.purls:
                by_file[record.locations[0].file].add(purl)
    attributed = []
    for record in records:
        if not (
            record.producer.name == "atom"
            and record.kind == "usage"
            and record.polarity == "positive"
            and record.path
            and not record.subject.purls
            and record.locations
        ) or _php_file_scope_in_test(record):
            continue
        file_name = record.locations[0].file
        modules_used = {
            node.method.split(".", 1)[0].lower() for node in record.path if node.method
        }
        joined = {}
        for purl in sorted(by_file.get(file_name, ())):
            by_name = _module_names(purl) & modules_used
            by_bom = (modules or {}).get(purl, set()) & modules_used
            if by_name:
                joined[purl] = (sorted(by_name)[0], "the package name")
            elif by_bom:
                joined[purl] = (
                    sorted(by_bom)[0],
                    "the module names cdxgen records for the component",
                )
        if not joined:
            continue
        detail = "; ".join(
            f"dep-scan joined this atom usage to {purl}: cdxgen recorded the package in "
            f"{file_name} and the call path starts with the module {module}, which {origin} gives"
            for purl, (module, origin) in joined.items()
        )
        attributed.append(
            build_record(
                source=record.source,
                producer=EvidenceProducer(
                    name=record.producer.name,
                    version=record.producer.version,
                    report_schema_version=record.producer.report_schema_version,
                ),
                kind=record.kind,
                discriminator=f"attributed:{record.id}",
                polarity=record.polarity,
                purls=tuple(joined),
                locations=tuple(record.locations),
                path=tuple(record.path),
                confidence=record.confidence,
                attributes=record.attributes,
                caveats=(*record.caveats, EvidenceCaveat(kind="attributed", detail=detail)),
            )
        )
    return attributed


#: The kind of a PHP callsite record for a class in a type declaration, of a
#: parameter, a return value or a property.
PHP_TYPE_HINT = "decltype"


def _php_type_hints(
    records: Iterable[Evidence], aliases: Dict[str, str]
) -> Dict[Tuple[str, int], Set[str]]:
    """The packages that a line of PHP code names in type hints only, by file
    and line. A type hint runs none of the package's code, so it is no reach.

    cdxgen records an occurrence for every use of a name and does not say
    which use it was; atom's callsite records of the same name at the same
    line do. A package is only hinted at a line when each of its occurrences
    there has a callsite record of the kind :data:`PHP_TYPE_HINT` and none of
    another kind. An occurrence with no callsite record counts as a use."""
    hinted: Set[tuple] = set()
    used_names: Set[tuple] = set()
    occurrences: Dict[tuple, Set[str]] = defaultdict(set)
    for record in records:
        location = record.locations[0] if record.locations else None
        if location is None or location.line is None or not _is_php_record_file(location.file):
            continue
        attributes = record.attributes or {}
        if record.kind == "callsite" and record.producer.name == "atom":
            name = str(attributes.get("resolvedMethod") or "").lstrip("\\")
            name = name.replace("->", ".", 1).replace("::", ".", 1).removesuffix(".__construct")
            names = hinted if attributes.get("kind") == PHP_TYPE_HINT else used_names
            names.add((location.file, location.line, name.casefold()))
        elif record.kind == "occurrence" and record.producer.name == "cdxgen" and location.method:
            symbol = location.method.lstrip("\\").casefold()
            occurrences[(location.file, location.line, symbol)].update(
                aliases.get(purl, purl) for purl in record.subject.purls
            )
    only: Dict[Tuple[str, int], Set[str]] = defaultdict(set)
    used: Dict[Tuple[str, int], Set[str]] = defaultdict(set)
    for key, purls in occurrences.items():
        (only if key in hinted and key not in used_names else used)[key[:2]].update(purls)
    return {place: purls - used.get(place, set()) for place, purls in only.items()}


def attribute_atom_usages_evinse(
    records: Iterable[Evidence],
    index_for: Callable[[Evidence], Any],
    aliases: Optional[Dict[str, str]] = None,
    missed: Optional[list] = None,
) -> Tuple[list, int]:
    """New usage records that name the packages the BOM's evinse evidence
    covers at the usage's lines.

    atom's usage slices carry resolved method names and no purl. The join
    this function makes is the one the evidence itself states: an occurrence
    cdxgen recorded in the BOM at the usage's file and line, with the purls
    of the component it was attributed to. Only occurrences join: a
    callstack frame sits on every line of a call chain that reaches the
    package, application frames included, and says nothing about the
    usage at that line. atom anchors a usage record at the line of the
    method it sits in, so every record joins on its own location, and every
    usage record of a method whose line carries an occurrence of the package
    joins it. A record of a PHP file also joins on the lines of the calls
    the method makes (:func:`_call_line_locations`): atom gives each call its
    own line, and cdxgen records PHP occurrences there rather than on the
    method's line. Records of other languages join on their own location
    only. ``index_for`` gives the
    :class:`~analysis_lib.evidence.adapters.evinse.EvinseIndex` of the BOM
    that describes a record's project, or None when there is none. Each
    joined record becomes a new record of the same producer, with the
    original's locations and path, the joined purls, a new id derived from
    the original's id and the purls, and an ``attributed`` caveat that says
    the join came from the BOM's evidence and at which lines. A record that
    already names purls, one with no location, and one the evidence covers
    at none of its joined lines give no new record; the last two kinds are
    counted in the returned number, and appended to ``missed`` when one is
    given. The original is not changed. The
    file-level code of a PHP test or example file joins nothing and is not
    counted (:func:`_php_file_scope_in_test`). A package that a line of PHP
    code names in type hints only does not join there
    (:func:`_php_type_hints`), which needs the BOM's occurrence records among
    ``records``.
    """
    records = list(records)
    hints = _php_type_hints(records, aliases or {})
    attributed = []
    unmatched = 0
    for record in records:
        if not (
            record.producer.name == "atom"
            and record.kind == "usage"
            and record.polarity == "positive"
            and record.path
            and not record.subject.purls
            and record.locations
        ) or _php_file_scope_in_test(record):
            continue
        index = index_for(record)
        at_method: Tuple[str, ...] = ()
        at_calls: list = []
        call_lines: list = []
        only_hinted = False
        if index is not None:
            at_method, only_hinted = _used_at(index, record.locations, hints, aliases)
            for location in _call_line_locations(record):
                found, hinted = _used_at(index, (location,), hints, aliases)
                only_hinted = only_hinted or hinted
                if found:
                    call_lines.append(str(location.line))
                    at_calls.extend(found)
        joined = tuple(dict.fromkeys((*at_method, *at_calls)))
        if not joined and only_hinted:
            continue
        if not joined:
            unmatched += 1
            if missed is not None:
                missed.append(record)
            continue
        mapped = tuple(dict.fromkeys((aliases or {}).get(purl, purl) for purl in joined))
        places = ["the line of the method the usage sits in"] if at_method else []
        if call_lines:
            places.append(f"the lines of calls the method makes ({', '.join(call_lines)})")
        detail = (
            "dep-scan joined this atom usage to "
            + ", ".join(mapped)
            + ": cdxgen's BOM carries occurrence evidence for the package at "
            + " and at ".join(places)
        )
        attributed.append(
            build_record(
                source=record.source,
                producer=EvidenceProducer(
                    name=record.producer.name,
                    version=record.producer.version,
                    report_schema_version=record.producer.report_schema_version,
                ),
                kind=record.kind,
                discriminator=f"attributed:{record.id}",
                polarity=record.polarity,
                purls=mapped,
                locations=tuple(record.locations),
                path=tuple(record.path),
                confidence=record.confidence,
                attributes=record.attributes,
                caveats=(*record.caveats, EvidenceCaveat(kind="attributed", detail=detail)),
            )
        )
    return attributed, unmatched


def _used_at(
    index: Any,
    locations: Iterable[EvidenceLocation],
    hints: Mapping[Tuple[str, int], Set[str]],
    aliases: Optional[Dict[str, str]],
) -> Tuple[Tuple[str, ...], bool]:
    """The purls the evidence names at the locations, without those that the
    code there names in type hints only, and whether there were any of the latter."""
    found: list = []
    hinted = False
    for location in locations:
        if location.line is None:
            continue
        only = hints.get((location.file, location.line), set())
        for purl in index.purls_at((location,), frames=False):
            if (aliases or {}).get(purl, purl) in only:
                hinted = True
            else:
                found.append(purl)
    return tuple(dict.fromkeys(found)), hinted


def _is_php_record_file(file_name: Optional[str]) -> bool:
    """Whether a usage record's file can be PHP: one of the PHP extensions,
    or a name with no dot, which console scripts often have. atom wrote the
    record, so it read the file as source, and a join still needs an
    occurrence of the package in the same file at the same line."""
    lowered = (file_name or "").lower()
    name = lowered.rsplit("/", 1)[-1]
    return bool(name) and (name.endswith(PHP_SOURCE_EXTENSIONS) or "." not in name)


def _php_file_scope_in_test(record: Evidence) -> bool:
    """Whether a usage record is the file-level code of a PHP test or example
    file. atom names that code's method ``<file>:<global>``. It runs when the
    file is requested or included, which such a file is not when the
    application serves a page, so it is no reach. The functions of the same
    file join like any other."""
    anchor = record.locations[0]
    return (
        (anchor.method or "").endswith(":<global>")
        and _is_php_record_file(anchor.file)
        and php_test_or_example_path(anchor.file) is not None
    )


#: The BOM property in which cdxgen records the autoload namespaces of a
#: Composer package, comma separated.
COMPOSER_NAMESPACES_PROPERTY = "internal:Namespaces"

#: The BOM properties in which cdxgen records the classes, functions and
#: namespaces a Composer package declares where its autoload namespaces do not
#: describe it, comma separated, and where those names come from.
COMPOSER_DECLARED_NAMES_PROPERTY = "internal:DeclaredNames"
COMPOSER_NAMES_FROM_PROPERTY = "cdx:composer:namesFrom"

#: The ``namesFrom`` values of names read from an installed package's code:
#: all of them, and a list that a limit or an unreadable file cut short. Any
#: other value marks names that are guessed or unknown.
NAMES_FROM_INSTALLED_FILES = "installed-files"
NAMES_FROM_INSTALLED_FILES_PARTIAL = "installed-files-partial"
READ_NAMES_SOURCES = frozenset({NAMES_FROM_INSTALLED_FILES, NAMES_FROM_INSTALLED_FILES_PARTIAL})

#: The start of a key of :func:`composer_namespaces` that names one class, or
#: one function when it ends in ``()``, rather than a namespace.
_EXACT_NAME = "="

#: The longest PHP name or namespace the namespace join reads.
_PHP_NAME_LIMIT = 300


def component_property(component: Any, name: str) -> list:
    """The values of every property of a BOM component with this name. A
    component merged from several lock files can carry one more than once."""
    return [
        str(prop.get("value") or "")
        for prop in as_list(component.get("properties"))
        if isinstance(prop, dict) and prop.get("name") == name
    ]


def composer_namespaces(
    document: dict, aliases: Optional[Dict[str, str]] = None
) -> Dict[str, Set[str]]:
    """The names the Composer components of one BOM declare, each with the
    purls that declare it: the autoload namespaces, and the declared names
    when they were read from an installed package (:data:`READ_NAMES_SOURCES`).
    Keys are lower case, since PHP names are case-insensitive. A namespace
    keeps its trailing backslash. A declared class or function, which answers
    for that whole name only, is a key that starts with ``=``."""
    aliases = aliases or {}
    result: Dict[str, Set[str]] = defaultdict(set)
    for component in as_list(document.get("components")):
        purl = component.get("purl") if isinstance(component, dict) else None
        if not (isinstance(purl, str) and purl.startswith("pkg:composer/")):
            continue
        entries = [(COMPOSER_NAMESPACES_PROPERTY, False)]
        if READ_NAMES_SOURCES.intersection(
            component_property(component, COMPOSER_NAMES_FROM_PROPERTY)
        ):
            entries.append((COMPOSER_DECLARED_NAMES_PROPERTY, True))
        for property_name, declared in entries:
            for name in ",".join(component_property(component, property_name)).split(","):
                # A value can spell a separator with one backslash or two.
                trailing = name.strip().endswith("\\")
                name = "\\".join(part for part in name.strip().split("\\") if part) + (
                    "\\" if trailing else ""
                )
                if not name.strip("\\") or len(name) > _PHP_NAME_LIMIT:
                    continue
                if declared and not trailing:
                    name = _EXACT_NAME + name
                result[name.casefold()].add(aliases.get(purl, purl))
    return dict(result)


def _php_called_name(method: Optional[str]) -> Optional[str]:
    """The class or namespaced function a resolved PHP method names, such as
    ``Dompdf\\Dompdf`` for ``Dompdf\\Dompdf->loadHtml``. None for a call atom
    could not resolve, and for a closure."""
    if not method or len(method) > _PHP_NAME_LIMIT or any(c in method for c in "<$( "):
        return None
    return method.split("->", 1)[0].split("::", 1)[0].lstrip("\\") or None


def _covering_namespaces(name: str) -> Set[str]:
    """Every spelling of a namespace that covers ``name``, which is lower
    case: the name itself, and each prefix that ends at a separator. A PSR-0
    prefix such as ``PHPExcel`` covers ``PHPExcel_IOFactory``, and can also
    be written with its underscore."""
    found = {name}
    for position, char in enumerate(name):
        if char == "\\":
            found.update((name[:position], name[: position + 1]))
        elif char == "_":
            found.update((name[:position], name[: position + 1]))
    return found


def _covering_keys(
    name: str, namespaces: Mapping[str, Iterable[str]], function: bool = False
) -> list:
    """The ``(length, purls)`` of every key of ``namespaces`` that covers
    ``name``: the namespaces, and the declared class, or function, of that
    whole name."""
    found = []
    for namespace in _covering_namespaces(name) & namespaces.keys():
        found.append((len(namespace.rstrip("\\")), namespaces[namespace]))
    exact = f"{_EXACT_NAME}{name}{'()' if function else ''}"
    if exact in namespaces:
        found.append((len(name), namespaces[exact]))
    return found


def longest_covering_namespace(
    name: str, namespaces: Mapping[str, Iterable[str]], function: bool = False
) -> Tuple[int, Set[str]]:
    """The length of the longest namespace or declared name that covers
    ``name`` and the purls that declare it; ``(0, set())`` when none covers
    it. ``function`` says the name is called as a function."""
    best, purls = 0, set()
    for length, declaring in _covering_keys(name, namespaces, function):
        if length > best:
            best, purls = length, set(declaring)
        elif length == best and best:
            purls.update(declaring)
    return best, purls


def attribute_atom_usages_namespace(
    records: Iterable[Evidence],
    projects: Dict[Tuple[str, str, str], Tuple[str, Dict[str, Set[str]]]],
    project_of: Callable[[Evidence], Optional[Tuple[str, str, str]]],
    declared_types: Callable[[], Iterable[Tuple[str, str, str]]] = tuple,
) -> Tuple[list, list]:
    """New usage records for the PHP calls that use a package another project
    of the same scan declares.

    ``projects`` maps each project of a per-project scan, as ``(repository,
    project type, token)``, to its path and the namespaces its BOM declares
    (:func:`composer_namespaces`). ``project_of`` names a record's project; a
    project missing from ``projects`` declares nothing. A call is credited
    when the longest namespace that covers it, over the projects of the
    record's repository and type, belongs to exactly one purl. When the
    record's own project covers the call at least as specifically, the joins
    against that project answer for it. A class or function the scanned code
    defines itself is never credited. One that a test or example file defines
    stands in for the library in such files alone.

    ``declared_types`` gives the ``(repository, file, name)`` of each type atom
    lists for the scanned code. It names those without a method, such as a
    plain enum, and is called once and only when there is a call to credit.

    Returns the new records and, for the calls that several purls answer
    for, ``(file, called name, purls)`` triples.
    """
    records = [r for r in records if r.producer.name == "atom" and r.kind == "usage"]
    # What the scanned code defines, and what only its test files define.
    defined: Set[Tuple[str, str]] = set()
    defined_in_tests: Set[Tuple[str, str]] = set()
    for record in records:
        place = project_of(record)
        if place is None:
            continue
        for method in (record.attributes or {}).get("definedCalls") or []:
            name = _php_called_name(method)
            if name:
                target = defined_in_tests if in_php_test_code(record) else defined
                target.add((place[0], name.casefold()))
    # The namespaces of a repository's projects together, each purl with the
    # paths of the projects that declare it, and the answer for each name.
    united: Dict[Tuple[str, str], Dict[str, Dict[str, Set[str]]]] = {}
    for key, (label, spaces) in sorted(projects.items()):
        for namespace, purls in spaces.items():
            owners = united.setdefault(key[:2], {}).setdefault(namespace, {})
            for purl in purls:
                owners.setdefault(purl, set()).add(label)
    covering: Dict[tuple, Tuple[int, Dict[str, Set[str]]]] = {}
    types_read = False
    attributed: list = []
    ambiguous: list = []
    for record in records:
        if not (
            record.polarity == "positive"
            and record.path
            and not record.subject.purls
            and record.locations
            and _is_php_record_file(record.locations[0].file)
        ) or _php_file_scope_in_test(record):
            continue
        place = project_of(record)
        if place is None:
            continue
        own = projects.get(place, ("", {}))[1]
        caller = "in another project" if place in projects else "outside every project"
        in_test = in_php_test_code(record)
        joined: Dict[str, str] = {}
        called = set()
        for node in record.path:
            method = node.method or ""
            if name := _php_called_name(method):
                called.add((name, "->" not in method and "::" not in method))
        for name, function in sorted(called):
            folded = name.casefold()
            lookup = (*place[:2], folded, function)
            if lookup not in covering:
                spaces = united.get(place[:2], {})
                found = _covering_keys(folded, spaces, function)
                best = max((length for length, _owners in found), default=0)
                owners: Dict[str, Set[str]] = defaultdict(set)
                for length, declaring in found:
                    if length == best:
                        for purl, labels in declaring.items():
                            owners[purl] |= labels
                covering[lookup] = best, dict(owners)
            best, owners = covering[lookup]
            if not best or longest_covering_namespace(folded, own, function)[0] >= best:
                continue
            if not types_read:
                types_read = True
                for unit, file_name, type_name in declared_types():
                    in_tests = php_test_or_example_path(file_name) is not None
                    (defined_in_tests if in_tests else defined).add((unit, type_name.casefold()))
            own_class = (place[0], folded)
            if own_class in defined or (in_test and own_class in defined_in_tests):
                continue
            if len(owners) > 1:
                ambiguous.append((record.locations[0].file, name, tuple(sorted(owners))))
                continue
            purl, labels = next(iter(owners.items()))
            exact = f"{_EXACT_NAME}{folded}{'()' if function else ''}"
            how = (
                f"the package declares {name}"
                if exact in united.get(place[:2], {})
                else f"the call to {name} is in a namespace the package declares"
            )
            joined.setdefault(
                purl,
                f"dep-scan joined this atom usage to {purl}: {how}; "
                f"the project {', '.join(sorted(labels)[:3])} "
                f"declares the package and the calling code sits {caller}",
            )
        if not joined:
            continue
        attributed.append(
            build_record(
                source=record.source,
                producer=EvidenceProducer(
                    name=record.producer.name,
                    version=record.producer.version,
                    report_schema_version=record.producer.report_schema_version,
                ),
                kind=record.kind,
                discriminator=f"namespace:{record.id}",
                polarity=record.polarity,
                purls=tuple(sorted(joined)),
                locations=tuple(record.locations),
                path=tuple(record.path),
                confidence=record.confidence,
                attributes=record.attributes,
                caveats=(
                    *record.caveats,
                    EvidenceCaveat(
                        kind="attributed",
                        detail="; ".join(joined[purl] for purl in sorted(joined)),
                    ),
                ),
            )
        )
    return attributed, ambiguous


class _Framework(NamedTuple):
    """A framework that loads and runs the classes registered in certain
    files on every request."""

    name: str
    #: The files that register them, by the last parts of their path.
    files: Tuple[Tuple[str, ...], ...]
    #: What the short name of a registered class ends in.
    suffix: str
    #: The Composer package the project must ship for the files to mean that.
    package: str


#: The registrations that count as reach. Nothing outside this table does.
_PHP_FRAMEWORKS = (
    _Framework("Symfony", (("config", "bundles.php"),), "Bundle", "symfony/framework-bundle"),
    _Framework(
        "Laravel",
        (("bootstrap", "providers.php"), ("config", "app.php")),
        "Provider",
        "laravel/framework",
    ),
)


def _registering_framework(record: Evidence) -> Optional[_Framework]:
    """The framework a callsite record of atom registers a class with, or
    None: the record is ``X::class`` in the file-level code of one of the
    files of :data:`_PHP_FRAMEWORKS`, in any letter case, and the short name
    of ``X`` ends in the framework's suffix. Test and example files and
    installed libraries register nothing."""
    attributes = record.attributes or {}
    location = record.locations[0]
    if (
        attributes.get("kind") != "ref"
        or attributes.get("path")
        or not (location.method or "").endswith(":<global>")
    ):
        return None
    file_name = location.file.replace("\\", "/")
    parts = tuple(file_name.lower().split("/"))
    if "vendor" in parts[:-1] or php_test_or_example_path(file_name) is not None:
        return None
    short_name = str(attributes.get("resolvedMethod") or "").rsplit("\\", 1)[-1]
    for framework in _PHP_FRAMEWORKS:
        if short_name.endswith(framework.suffix) and parts[-2:] in framework.files:
            return framework
    return None


def _shipped_composer_packages(documents: list, aliases: Dict[str, str]) -> Dict[str, str]:
    """The comparable purl of every Composer package of the BOMs that the
    development install is not the only one to hold, with its
    ``vendor/name``."""
    dev_only = composer_dev_only_purls(documents, aliases)
    shipped = {}
    for document in documents:
        for component in as_list(document.get("components")):
            purl = component.get("purl") if isinstance(component, dict) else None
            if not (isinstance(purl, str) and purl.startswith("pkg:composer/")):
                continue
            purl = aliases.get(purl, purl)
            if comparable_purl(purl) not in dev_only:
                _type, namespace, name = _purl_parts(purl)
                shipped[comparable_purl(purl)] = f"{namespace}/{name}".lower()
    return shipped


def attribute_php_registrations(
    records: Iterable[Evidence],
    occurrences: Iterable[Evidence],
    documents_of: Callable[[Evidence], list],
    aliases: Optional[Dict[str, str]] = None,
) -> list:
    """New usage records for the PHP packages whose class the application
    registers with its framework (see :func:`_registering_framework`). No
    other declared use of a class counts as reach.

    ``records`` are atom's records after every join, ``occurrences`` the
    records of the cdxgen adapter, and ``documents_of`` gives the BOMs of a
    record's own project. Nothing reads the scanned source, so a store
    rebuild makes the same records.

    The record credits the package that cdxgen recorded at its file and line
    with the class it names, when the record's own project ships both that
    package and the framework. When the longest name or namespace that covers
    the class belongs to another package as well, none is credited. A package that other
    evidence already reaches gets no record, so its grade and the records
    that witness it stay as they are.
    """
    records = list(records)
    aliases = aliases or {}
    reached = {
        comparable_purl(purl)
        for record in records
        if counts_as_reached(record)
        for purl in record.subject.purls
    }
    registrations = []
    for record in records:
        if not (
            record.producer.name == "atom"
            and record.kind == "callsite"
            and record.polarity == "positive"
            and record.locations
            and record.locations[0].line is not None
        ):
            continue
        framework = _registering_framework(record)
        if framework is not None:
            registrations.append((record, framework))
    if not registrations:
        return []
    recorded: Dict[tuple, Set[str]] = defaultdict(set)
    for record in occurrences:
        location = record.locations[0] if record.locations else None
        if (
            record.producer.name == "cdxgen"
            and record.kind == "occurrence"
            and location is not None
            and location.method
        ):
            key = (location.file, location.line, location.method.lstrip("\\").casefold())
            recorded[key].update(aliases.get(purl, purl) for purl in record.subject.purls)
    result = []
    for record, framework in registrations:
        location = record.locations[0]
        name = str((record.attributes or {})["resolvedMethod"]).lstrip("\\")
        found = recorded.get((location.file, location.line, name.casefold()))
        if not found or len(name) > _PHP_NAME_LIMIT:
            continue
        documents = documents_of(record)
        shipped = _shipped_composer_packages(documents, aliases)
        namespaces: Dict[str, Set[str]] = defaultdict(set)
        for document in documents:
            for namespace, purls in composer_namespaces(document, aliases).items():
                namespaces[namespace] |= purls
        declaring = found | longest_covering_namespace(name.casefold(), namespaces)[1]
        keys = {comparable_purl(purl) for purl in declaring}
        if len(keys) != 1 or framework.package not in shipped.values():
            continue
        key = next(iter(keys))
        if key not in shipped or key in reached:
            continue
        purl = sorted(found)[0]
        result.append(
            build_record(
                source=record.source,
                producer=EvidenceProducer(
                    name=record.producer.name,
                    version=record.producer.version,
                    report_schema_version=record.producer.report_schema_version,
                ),
                kind="usage",
                discriminator=f"registered:{record.id}",
                polarity=record.polarity,
                purls=(purl,),
                locations=tuple(record.locations),
                path=(EvidencePathNode(file=location.file, line=location.line, symbol=name),),
                attributes=record.attributes,
                caveats=(
                    *record.caveats,
                    EvidenceCaveat(
                        kind="attributed",
                        detail=(
                            f"No call was traced: this file registers {name} with "
                            f"{framework.name}, which loads it on every request; cdxgen "
                            f"recorded {purl} at this line"
                        ),
                    ),
                ),
            )
        )
    return result


def scoped_out(components: Iterable[Any]) -> bool:
    """Whether every one of a package's BOM components is scoped out of the
    build: ``optional``, as Composer's require-dev packages are, or
    ``excluded``. False for no components at all."""
    scopes = [str(c.get("scope") or "").strip().lower() for c in components]
    return bool(scopes) and all(scope in ("optional", "excluded") for scope in scopes)


def composer_dev_only_purls(
    documents: Iterable[dict], aliases: Optional[Dict[str, str]] = None
) -> Set[str]:
    """The comparable purls of the Composer packages whose every copy in the
    BOMs is scoped out of the build (:func:`scoped_out`)."""
    aliases = aliases or {}
    copies: Dict[str, list] = defaultdict(list)
    for document in documents:
        for component in as_list(document.get("components")):
            purl = component.get("purl") if isinstance(component, dict) else None
            if isinstance(purl, str) and purl.startswith("pkg:composer/"):
                copies[comparable_purl(aliases.get(purl, purl))].append(component)
    return {purl for purl, components in copies.items() if scoped_out(components)}


def in_php_test_code(record: Evidence) -> bool:
    """Whether a record's place is a PHP test or example file."""
    if not record.locations:
        return False
    file_name = record.locations[0].file
    return _is_php_record_file(file_name) and php_test_or_example_path(file_name) is not None


def leave_out_test_use_of_dev_packages(records: Iterable[Evidence], dev_only: Set[str]) -> list:
    """The records without the reach that test code gives a dev dependency.

    A usage or flow of a PHP test or example file says nothing about the
    application reaching a package that only the development install holds
    (``dev_only``, from :func:`composer_dev_only_purls`). Such a purl is
    dropped from the record, and a record left with none is dropped. Ids are
    kept, and records with nothing to drop are returned as they are."""
    result = []
    for record in records:
        if not (
            dev_only
            and record.producer.name == "atom"
            and record.kind in REACHED_COUNTED_KINDS
            and record.subject.purls
            and in_php_test_code(record)
        ):
            result.append(record)
            continue
        kept = [p for p in record.subject.purls if comparable_purl(p) not in dev_only]
        if len(kept) == len(record.subject.purls):
            result.append(record)
        elif kept:
            subject = dataclasses.replace(record.subject, purls=kept)
            result.append(dataclasses.replace(record, subject=subject))
    return result


def _call_line_locations(record: Evidence) -> list:
    """The places of the calls a PHP usage record's method makes, one per
    line in ascending order, and nothing for another language.

    A call node is one atom resolved a method for; a parameter or local node
    carries the line of its declaration and no method. A usage node names no
    file, and atom slices one method at a time, so the call is in the
    record's file. The record's own line is left out, since the record
    already joins there."""
    anchor = record.locations[0]
    if not _is_php_record_file(anchor.file):
        return []
    lines = {node.line for node in record.path or [] if node.method and node.line is not None}
    lines.discard(anchor.line)
    return [EvidenceLocation(file=anchor.file, line=line) for line in sorted(lines)]


#: The file extensions whose atom usage records name npm module specifiers.
JS_SOURCE_EXTENSIONS = (
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",
    ".ts",
    ".mts",
    ".cts",
    ".tsx",
    ".vue",
    ".svelte",
    ".astro",
)

#: The file extensions whose atom usage records name Python modules.
PYTHON_SOURCE_EXTENSIONS = (".py", ".pyi")

#: The Node.js built-in modules, which a bare specifier such as ``fs`` names
#: before any npm package of the same name.
NODE_BUILTIN_MODULES = frozenset(
    {
        "assert",
        "async_hooks",
        "buffer",
        "child_process",
        "cluster",
        "console",
        "constants",
        "crypto",
        "dgram",
        "diagnostics_channel",
        "dns",
        "domain",
        "events",
        "fs",
        "http",
        "http2",
        "https",
        "inspector",
        "module",
        "net",
        "os",
        "path",
        "perf_hooks",
        "process",
        "punycode",
        "querystring",
        "readline",
        "repl",
        "stream",
        "string_decoder",
        "sys",
        "timers",
        "tls",
        "trace_events",
        "tty",
        "url",
        "util",
        "v8",
        "vm",
        "wasi",
        "worker_threads",
        "zlib",
    }
)


def _python_stdlib_modules() -> frozenset:
    import sys

    return frozenset(getattr(sys, "stdlib_module_names", ()))


def declared_component_names(
    documents: Iterable[dict], aliases: Optional[Dict[str, str]] = None
) -> Dict[str, Set[str]]:
    """The import specifiers one project's BOM answers for, by purl.

    Only names a source file imports a package by are keys, each prefixed
    with its ecosystem so an npm package and a PyPI module of one name stay
    apart. An npm package is keyed by its name with the scope kept
    (``npm:@npmcli/fs``); the member names cdxgen lists in
    ``internal:ImportedModules`` for npm are not import specifiers and are
    not keys. A PyPI package is keyed by the module names its name implies
    and by the top-level modules cdxgen records for it: every
    ``internal:Namespaces`` entry and the first dotted segment of every
    ``internal:ImportedModules`` entry (``pypi:yaml``). Other ecosystems
    have no keys. A purl an inferred version names is keyed by the declared
    purl of its package (see :func:`version_aliases`), so the join emits
    the purl the findings name."""
    aliases = aliases or {}
    index: Dict[str, Set[str]] = defaultdict(set)
    for document in documents:
        for component in as_list(document.get("components")):
            if not isinstance(component, dict):
                continue
            purl = component.get("purl")
            if not (isinstance(purl, str) and purl):
                continue
            target = aliases.get(purl, purl)
            npm_name = _npm_package_name(purl)
            if npm_name is not None:
                index[f"npm:{npm_name}"].add(target)
                continue
            if _purl_parts(purl)[0] != "pypi":
                continue
            for module in _module_names(purl):
                index[f"pypi:{module}"].add(target)
            for prop in as_list(component.get("properties")):
                if not isinstance(prop, dict) or prop.get("name") not in MODULE_PROPERTIES:
                    continue
                for entry in re.split(r"[,\n]", str(prop.get("value") or "")):
                    module = entry.strip().split(".", 1)[0].lower()
                    if module:
                        index[f"pypi:{module}"].add(target)
    return dict(index)


def _npm_specifier_package(method: str) -> Optional[str]:
    """The npm package a resolved method's module specifier names, or None.

    atom spells a call through an import as ``<specifier>:<member>``
    (``glob:Glob``, ``@npmcli/fs:readFile``, ``zod/v4:z``). A method in
    atom's file-scope spelling (``lib/a.js::program:f``), a ``node:``
    built-in, a Node.js built-in named bare, a relative or absolute path
    and a spelling with no colon name no package."""
    text = method.strip()
    if not text or "::" in text:
        return None
    head, sep, _member = text.partition(":")
    if not sep or not head or head == "node":
        return None
    if head.startswith((".", "/")) or any(char.isspace() for char in head):
        return None
    pieces = head.split("/")
    if head.startswith("@"):
        if len(pieces) < 2 or not pieces[1]:
            return None
        package = "/".join(pieces[:2])
    else:
        package = pieces[0]
    if package in NODE_BUILTIN_MODULES:
        return None
    return package


def _python_module_head(method: str) -> Optional[str]:
    """The top-level module a resolved Python method names, lower case, or
    None for a standard library module and a spelling that is not a dotted
    module path."""
    text = method.strip()
    head, sep, _rest = text.partition(".")
    if not sep or not head.isidentifier() or head.startswith("_"):
        return None
    if head in _python_stdlib_modules():
        return None
    return head.lower()


def _bare_call_names(record: Evidence) -> Set[str]:
    """The names of the plain function calls one JavaScript or TypeScript
    atom usage record makes, keyed like :func:`declared_component_names`.

    atom spells a direct call of an imported default export
    (``const express = require("express"); express()``) by the binding's
    name alone, with no specifier. A local function call is spelled the same
    way, so these names join only where cdxgen saw the file use the package
    (see :func:`attribute_atom_usages_unique_module`)."""
    file_name = (record.locations[0].file or "") if record.locations else ""
    if not file_name.lower().endswith(JS_SOURCE_EXTENSIONS):
        return set()
    names: Set[str] = set()
    for node in record.path or []:
        method = node.method
        if not isinstance(method, str) or not method:
            continue
        if any(mark in method for mark in (":", ".", "<", " ", "/")):
            continue
        names.add(f"npm:{method}")
    return names


def _usage_module_names(record: Evidence) -> Set[str]:
    """The import specifiers one atom usage record resolves, keyed the way
    :func:`declared_component_names` keys them.

    Only the resolved methods of the witness nodes count, and only their
    module part: the package of an npm ``<specifier>:<member>`` spelling in
    a JavaScript or TypeScript file, the top-level module of a dotted
    method in a Python file. A node's bare symbol (a local variable, a
    parameter, a member name such as ``create`` or ``test``) names no
    import, and neither does the record's own method."""
    file_name = (record.locations[0].file or "") if record.locations else ""
    lowered = file_name.lower()
    names: Set[str] = set()
    for node in record.path or []:
        if not isinstance(node.method, str):
            continue
        if lowered.endswith(JS_SOURCE_EXTENSIONS):
            package = _npm_specifier_package(node.method)
            if package:
                names.add(f"npm:{package}")
        elif lowered.endswith(PYTHON_SOURCE_EXTENSIONS):
            module = _python_module_head(node.method)
            if module:
                names.add(f"pypi:{module}")
    return names


def attribute_atom_usages_unique_module(
    records: Iterable[Evidence],
    names_for: Callable[[Evidence], Optional[Dict[str, Set[str]]]],
    aliases: Optional[Dict[str, str]] = None,
    file_purls: Optional[Callable[[Evidence], Iterable[str]]] = None,
    missed: Optional[list] = None,
) -> Tuple[list, int]:
    """New usage records for the atom usage records every other join left
    without purls, joined by the import specifier the record resolves.

    ``file_purls`` gives the purls cdxgen recorded an occurrence of in the
    record's file. With it, a plain function call whose name a component
    carries (:func:`_bare_call_names`) joins too, but only to a package
    cdxgen saw that file use, so a local function of the same name never
    credits a package the file does not import.

    ``names_for`` gives the name index of the record's own project, the
    mapping :func:`declared_component_names` builds from that project's BOM,
    or None when the project has none. A record joins when the specifiers
    its resolved methods name (:func:`_usage_module_names`) match exactly
    one component of its project: an ambiguous name is
    no join, and the record stays without purls and is counted in the
    returned number, and appended to ``missed`` when one is given. Each joined record becomes a new record of the same
    producer, with the original's locations and path, the joined purl, a
    new id derived from the original's id and the purls, and an
    ``attributed`` caveat that names the module name the join answered
    through. The original is not changed."""
    records = list(records)
    aliases = aliases or {}
    attributed = []
    unmatched = 0
    for record in records:
        if not (
            record.producer.name == "atom"
            and record.kind == "usage"
            and record.polarity == "positive"
            and record.path
            and not record.subject.purls
            and record.locations
        ) or _php_file_scope_in_test(record):
            continue
        index = names_for(record)
        if not index:
            unmatched += 1
            if missed is not None:
                missed.append(record)
            continue
        names = _usage_module_names(record)
        matched: Set[str] = set()
        for name in names:
            matched.update(index.get(name, ()))
        if file_purls is not None:
            used_here = {aliases.get(purl, purl) for purl in file_purls(record) or ()}
            for name in _bare_call_names(record) - names:
                hits = {
                    purl for purl in index.get(name, ()) if aliases.get(purl, purl) in used_here
                }
                if hits:
                    names.add(name)
                    matched.update(hits)
        if len(matched) != 1:
            unmatched += 1
            if missed is not None:
                missed.append(record)
            continue
        joined = next(iter(matched))
        purl = aliases.get(joined, joined)
        hits = sorted(
            name.split(":", 1)[1] for name in names if index.get(name) and joined in index[name]
        )
        detail = (
            f"dep-scan joined this atom usage to {purl}: the record names the module "
            f"{', '.join(hits)}, which exactly one component of the project carries"
        )
        attributed.append(
            build_record(
                source=record.source,
                producer=EvidenceProducer(
                    name=record.producer.name,
                    version=record.producer.version,
                    report_schema_version=record.producer.report_schema_version,
                ),
                kind=record.kind,
                discriminator=f"attributed:{record.id}",
                polarity=record.polarity,
                purls=(purl,),
                locations=tuple(record.locations),
                path=tuple(record.path),
                confidence=record.confidence,
                attributes=record.attributes,
                caveats=(*record.caveats, EvidenceCaveat(kind="attributed", detail=detail)),
            )
        )
    return attributed, unmatched


def get_reachability_impl(
    reachability_analyzer: str, reachability_options: Optional[ReachabilityAnalysisKV]
):
    if not reachability_options:
        return NullReachability(reachability_options)
    if reachability_analyzer == "FrameworkReachability":
        return FrameworkReachability(reachability_options)
    if reachability_analyzer == "SemanticReachability":
        return SemanticReachability(reachability_options)
    return NullReachability(reachability_options)


class NullReachability(ReachabilityAnalyzer):
    """
    Dummy Reachability Analyzer
    """

    def process(self) -> ReachabilityResult:
        return ReachabilityResult(success=True)


class FrameworkReachability(ReachabilityAnalyzer):
    """
    Framework Forward Reachability Analyzer
    """

    def process(self) -> ReachabilityResult:
        analysis_options = self.analysis_options
        if not analysis_options:
            return ReachabilityResult(success=False)
        reached_purls = defaultdict(int)
        status = True
        sources = _document_sources(analysis_options.bom_files, analysis_options.bom_dir)
        aliases = version_aliases(load_documents(analysis_options.bom_files))
        direct_uses = _DirectUses(sources, aliases)
        # Count the direct purls from the BOMs' occurrence records and the
        # analyzers' uses, and the reached purls from the reached-counted
        # records.
        if analysis_options.evidence_file and os.path.isfile(analysis_options.evidence_file):
            for record in stream_evidence(analysis_options.evidence_file):
                direct_uses.add(record)
                if not counts_as_reached(record):
                    continue
                for apurl in record.subject.purls:
                    reached_purls[aliases.get(apurl, apurl)] += 1
        direct_purls = direct_uses.finish(bool(reached_purls))
        if not direct_purls and not reached_purls:
            status = False
        return ReachabilityResult(
            success=status,
            direct_purls=direct_purls,
            reached_purls=reached_purls,
        )


class SemanticReachability(FrameworkReachability):
    """
    Semantic Reachability Analyzer
    """

    @staticmethod
    def _track_usage_targets(usage_targets, usages_object):
        # x-atom-usages values are per-file lists of line numbers: atom-tools
        # writes ``call`` and ``target`` in the same shape ("call": {file:
        # [lines]}, "target": {file: [lines]}). Anything else is ignored
        # rather than crashing the analyzer.
        if not isinstance(usages_object, dict):
            return
        for k, v in usages_object.items():
            if not isinstance(v, dict):
                continue
            for file, lines in v.items():
                usage_targets[file] = True
                if isinstance(lines, (list, tuple, set)):
                    for aline in lines:
                        usage_targets[f"{file}#{aline}"] = True

    @staticmethod
    def _track_binary_reachability(
        postbuild_purls: Dict,
        interesting_postbuild_purls: Dict[str, bool],
        reached_purls: Dict[str, int],
        endpoint_reached_purls: Optional[Dict[str, int]],
        typed_components: Dict[str, list],
        bundled_purls: Set[str],
    ):
        # Return early in we don't have post-build or component type information
        if not postbuild_purls or not typed_components:
            return
        frameworks = typed_components.get("framework", [])
        cryptos = typed_components.get("cryptographic-asset", [])
        # require at least one of framework or crypto to proceed
        if not frameworks and not cryptos:
            return
        versionless_purls = set()
        normalized_to_original_purl = {}
        for p in frameworks + cryptos:
            # A program inside an npm package holds its own frameworks, which
            # says nothing about what the scanned project uses or serves.
            if p in bundled_purls:
                continue
            purl_no_version = strip_version(p)
            versionless_purls.add(purl_no_version)
            normalized_to_original_purl[purl_no_version] = p
        spellings = spelling_index(versionless_purls)
        for purl in postbuild_purls:
            purl_no_version = strip_version(purl)
            if is_endpoint_filterable(purl_no_version):
                continue
            if purl_no_version not in versionless_purls:
                purl_no_version = bom_spelling(purl_no_version, spellings) or ""
            if purl_no_version in versionless_purls:
                reached_purls[normalized_to_original_purl[purl_no_version]] += 1
                # Could this be endpoint reachable.
                if endpoint_reached_purls:
                    endpoint_reached_purls[normalized_to_original_purl[purl_no_version]] += 1

    def process(self) -> ReachabilityResult:
        analysis_options = self.analysis_options
        if not analysis_options:
            return ReachabilityResult(success=False)
        reached_purls = defaultdict(int)
        reached_services = defaultdict(int)
        endpoint_reached_purls = defaultdict(int)
        postbuild_purls = {}
        interesting_postbuild_purls = {}
        typed_components = defaultdict(list)
        bundled_purls: Set[str] = set()
        status = True
        # Collect the endpoint usage information from the openapi files
        usage_targets = {}
        if analysis_options.openapi_spec_files:
            for ospec in analysis_options.openapi_spec_files:
                spec_data = json_load(ospec)
                if not isinstance(spec_data, dict):
                    continue
                paths = spec_data.get("paths") or {}
                if not isinstance(paths, dict):
                    continue
                for url_prefix, path_obj in paths.items():
                    if not isinstance(path_obj, dict):
                        continue
                    for k, v in path_obj.items():
                        # Java, JavaScript, Python etc
                        if k == "x-atom-usages":
                            self._track_usage_targets(usage_targets, v)
                        # Ruby, Scala etc
                        if isinstance(v, dict) and v.get("x-atom-usages"):
                            self._track_usage_targets(usage_targets, v.get("x-atom-usages"))
        # Collect the component types and lifecycles of the BOMs
        documents = load_documents(analysis_options.bom_files)
        # A package the BOMs hold at an inferred version and at the declared
        # one is counted under the declared purl, the one the findings name.
        aliases = version_aliases(documents)
        if documents:
            for data in documents:
                lifecycles = data.get("metadata", {}).get("lifecycles", []) or []
                is_post_build = any(
                    [aline for aline in lifecycles if aline.get("phase") == "post-build"]
                )
                for c in data.get("components", []):
                    purl = c.get("purl", "")
                    purl = aliases.get(purl, purl)
                    # Filter low confidence generic and file components
                    if is_post_build and (
                        purl.startswith("pkg:generic") or purl.startswith("pkg:file")
                    ):
                        confidence = None
                        identity_list_obj = c.get("evidence", {}).get("identity", [])
                        if isinstance(identity_list_obj, dict):
                            identity_list_obj = [identity_list_obj]
                        for aident in identity_list_obj:
                            if (
                                aident
                                and aident.get("confidence")
                                and aident.get("confidence") >= MIN_POSTBUILD_CONFIDENCE
                            ):
                                confidence = aident.get("confidence")
                                break
                        if confidence and confidence < MIN_POSTBUILD_CONFIDENCE:
                            continue
                    if is_post_build:
                        postbuild_purls[purl] = True
                    if shipping_packages(c):
                        bundled_purls.add(purl)
                    component_type = c.get("type")
                    typed_components[component_type].append(purl)
                    # Work harder to track frameworks. See https://github.com/CycloneDX/cdxgen/issues/1750
                    if (
                        component_type != "framework"
                        and c.get("tags")
                        and "framework" in c.get("tags")
                    ):
                        typed_components["framework"].append(purl)
                        # If this purl is also seen in a post-build SBOM, it is likely interesting
                        if postbuild_purls.get(purl):
                            interesting_postbuild_purls[purl] = True
        # Count the direct purls, reached purls, services and endpoint
        # reachability from the evidence records. Each occurrence record of
        # a top-level component of the given BOMs is one direct use of its
        # package, and so is each other place an analyzer names. A package is
        # endpoint-reachable from its occurrences only when one of ITS OWN occurrence files is an atom usage target
        # (x-atom-usages, compared in the adapter's relative spelling), never
        # because usage_targets is globally non-empty; that would attribute
        # endpoints to packages whose own locations are never used. The
        # adapters own service attribution: a record's ``servicePurls``
        # attribute holds exactly the purls the producer marked as services,
        # so this walk never reads tags. An entry point's handler purls are
        # its subject purls and count as services without an attribute.
        sources = _document_sources(analysis_options.bom_files, analysis_options.bom_dir)
        direct_uses = _DirectUses(sources, aliases)
        target_files = _usage_target_files(
            usage_targets, analysis_options.source_root or analysis_options.src_dir
        )
        if analysis_options.evidence_file and os.path.isfile(analysis_options.evidence_file):
            for record in stream_evidence(analysis_options.evidence_file):
                for purl in direct_uses.add(record):
                    location = record.locations[0].file if record.locations else None
                    if location and location in target_files and not is_endpoint_filterable(purl):
                        endpoint_reached_purls[purl] += 1
                        if postbuild_purls.get(purl):
                            interesting_postbuild_purls[purl] = True
                if not counts_as_reached(record):
                    continue
                service_purls = set((record.attributes or {}).get("servicePurls") or [])
                for apurl in (aliases.get(p, p) for p in record.subject.purls):
                    reached_purls[apurl] += 1
                    # Could this be an external service
                    if apurl in service_purls or record.kind == "entry-point":
                        reached_services[apurl] += 1
                        if postbuild_purls.get(apurl):
                            interesting_postbuild_purls[apurl] = True
                    # Could this be endpoint reachable?
                    if apurl in typed_components.get(
                        "framework", []
                    ) and not is_endpoint_filterable(apurl):
                        endpoint_reached_purls[apurl] += 1
                        if postbuild_purls.get(apurl):
                            interesting_postbuild_purls[apurl] = True
        direct_purls = direct_uses.finish(bool(reached_purls))
        # Support for binary reachability
        self._track_binary_reachability(
            postbuild_purls,
            interesting_postbuild_purls,
            reached_purls,
            endpoint_reached_purls if usage_targets else None,
            typed_components,
            bundled_purls,
        )
        if not direct_purls and not reached_purls:
            status = False
        return ReachabilityResult(
            success=status,
            direct_purls=direct_purls,
            reached_purls=reached_purls,
            reached_services=reached_services,
            endpoint_reached_purls=endpoint_reached_purls,
        )
