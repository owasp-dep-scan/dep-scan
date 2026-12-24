"""The atom evidence adapter.

atom is cdxgen's code analysis engine, and its native output is what this
adapter reads: the reachables slices (bare JSON arrays of flow objects, one
``slices.json`` plus ``slices_1..N.json`` split files), the usages slices
(JSON objects with an ``objectSlices`` array), the callsites slices (JSON
objects with a ``callsites`` array) and the OpenAPI documents whose path
objects carry the ``x-atom-usages`` extension atom-tools writes. Each input
becomes one kind of record: a reachables flow becomes a ``reached-flow``
record whose subject is the flow's own purls and whose path is the flow's
nodes, an ``objectSlices`` entry becomes a ``usage`` record, a callsites
entry becomes a ``callsite`` record, and an ``x-atom-usages`` object becomes
an ``entry-point`` record.

atom names no schema version in its reports; the producer block records
the major of the atom version the caller learned from its tool status, or
``unknown``, and the report is read whatever that version is. An object with
a ``reachables`` key is the atom 2 wrapped shape, not the bare array of flow
objects this adapter reads, and is not assessed with that reason. A file
that is neither is not assessed with the reason naming what it holds, and a
truncated or malformed file is not assessed as well; a damaged report in
any input role fails the whole result, because a producer result that read
only part of its input must not read as a complete one.

The run-level markers the runner saw become caveats on every record and in
the producer caveats: the ``--parse-report`` document atom writes on request
lists the files the frontends left out or only partly read (a ``budget``
caveat), and an exit-124 timeout the runner captured is passed through as
the ``timeout`` caveat text it was given. Report elements that are not flow
objects, or flows whose ``purls`` is not an array, are counted in one
``record-skipped`` caveat per reason.

A record's ``source`` is the report file's path relative to the scan
directory the caller names. atom writes file names relative to the scanned
source root; backslashes become forward slashes, an absolute name under the
source root the caller names is made relative, and any other absolute name
is left out with a ``location-outside-root`` caveat.

Service attribution is adapter work: a flow's ``attributes.servicePurls``
holds exactly the purls the positional tag walk in this module marks as
services, so the engine never parses node tags.

The report schema keeps a witness node to ``file``, ``line``, ``method`` and
``symbol``. atom's nodes carry more than that (the source ``code``, the
``tags`` string, signatures and class names); the tag string survives as the
service purls it marks, and a reached flow also keeps the tag words of its
first and last nodes as ``sourceTags`` and ``sinkTags`` attributes, with the
packages named on those two nodes as ``sourcePurls`` and ``sinkPurls``,
because the AI data-flow findings read which tags a flow runs between and
which package owns each end. The rest is
left out of the record rather than reshaped into fields the schema does
not have.
"""

import json
import os
import re
from collections import Counter
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set, Tuple, Union

from analysis_lib.config import SERVICE_TAGS
from analysis_lib.evidence import (
    Evidence,
    EvidenceCaveat,
    EvidenceLocation,
    EvidencePathNode,
    EvidenceProducer,
    content_discriminator,
)
from analysis_lib.source_files import PHP_SOURCE_EXTENSIONS
from analysis_lib.evidence.adapters import (
    STATUS_COMPLETED,
    AdapterResult,
    SkipTally,
    SourcePaths,
    as_dict,
    as_list,
    as_str,
    build_record,
    guard_extract,
    not_assessed,
)

#: A report path as the caller holds it: a string or a path-like object.
StrPath = Union[str, "os.PathLike[str]"]

#: The producer name every record of this adapter carries.
PRODUCER_NAME = "atom"

_SLICE_NAME = re.compile(r"(reachables|usages|callsites)\.slices(?:[_-]\d+)?\.json$")

#: The reachables flow attributes the record keeps as given, when the flow
#: names them.
FLOW_ATTRIBUTE_KEYS = ("reachableFromRoots", "minDepth", "rootIds", "rootLabels")

#: The callsite facts a record keeps in attributes, on top of the location
#: and the subject purl. The callee identity (``resolvedMethod`` or
#: ``path``) is kept as written, so a reader can join the call to the
#: function it calls; the placeholder ``<unknownFullName>`` atom writes for
#: an unresolved callee is dropped. A ``resolvedMethod`` that is a file
#: path (atom writes the header and line of a macro's definition there,
#: for a macro callsite) goes through the same path mapping as every other
#: file: below the source root it is kept relative to it, anywhere else
#: (an SDK or compiler header) it is left out and counted with the files
#: the record names outside the root.
CALLSITE_ATTRIBUTE_KEYS = ("kind", "via", "resolvedMethod", "path")

#: A value that starts like an absolute path: a POSIX root, a Windows
#: drive or a UNC share.
_ABSOLUTE_PATH_RE = re.compile(r"^(?:/|[A-Za-z]:[\\/]|\\\\)")


class _Damaged(Exception):
    """A report file that cannot be assessed, with the reason for the
    not-assessed result it forces."""


def _damaged_reason(path: str, role: str, problem: str) -> str:
    return f"the atom {role} {os.path.basename(path)} {problem}"


def _split_position(value: str) -> Tuple[str, str]:
    """An absolute path followed by ``:line:column...`` as the path and the
    rest (colon included); a Windows drive letter's colon is part of the
    path."""
    start = 2 if value[1:2] == ":" else 0
    colon = value.find(":", start)
    return (value, "") if colon < 0 else (value[:colon], value[colon:])


def _resolved(value: Any, where: "_Where") -> Optional[str]:
    """A ``resolvedMethod`` value as a record may keep it: as written, or
    for a value that is an absolute file path (the header and line atom
    writes for a macro's definition) through the file mapping: relative to
    the source root when the file lies below it, and left out (counted with
    the files outside the root) when it does not."""
    text = _text(value)
    if not text or text == "<unknownFullName>":
        return None
    if not _ABSOLUTE_PATH_RE.match(text):
        return text
    head, rest = _split_position(text)
    relative = where.file(head)
    return relative + rest if relative is not None else None


def _text(value: Any) -> Optional[str]:
    """A non-empty string value, or nothing."""
    return value if isinstance(value, str) and value else None


def _line_number(value: Any) -> Optional[int]:
    """A line number the schema can carry: an integer from 1 up."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 1 else None


def _source_name(path: StrPath, scan_dir: Optional[str] = None) -> str:
    """The record source of a report file: its path relative to the scan
    directory with forward slashes when the file lies in it, else its base
    name."""
    text = os.fspath(path)
    if scan_dir:
        try:
            relative = os.path.relpath(os.path.abspath(text), os.path.abspath(scan_dir))
        except ValueError:
            relative = ""
        if relative and relative != "." and not relative.startswith(".."):
            return relative.replace(os.sep, "/").replace("\\", "/")
    return os.path.basename(text)


class _Where:
    """Builds one record's locations and witness nodes through the
    :class:`SourcePaths` of the analysis, counting the files left out so
    the record can say so."""

    def __init__(self, paths: SourcePaths) -> None:
        self.paths = paths
        self.left_out: set = set()

    def file(self, value: Any) -> Optional[str]:
        if not isinstance(value, str) or not value:
            return None
        relative = self.paths.relative(value)
        if relative is None:
            self.left_out.add(value)
        return relative

    def caveats(self, base: List[EvidenceCaveat]) -> Tuple[EvidenceCaveat, ...]:
        if not self.left_out:
            return tuple(base)
        return tuple(base) + (self.paths.outside_root_caveat(len(self.left_out)),)


def _skip_space(text: str, idx: int) -> int:
    while idx < len(text) and text[idx] in " \t\n\r":
        idx += 1
    return idx


def _read_text(path: str, role: str) -> str:
    try:
        with open(path, encoding="utf-8") as fp:
            return fp.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise _Damaged(_damaged_reason(path, role, f"could not be read ({exc})")) from exc


def _decode_at(
    decoder: json.JSONDecoder, text: str, idx: int, path: str, role: str
) -> Tuple[Any, int]:
    """The JSON value starting at ``idx`` and the position just past it.

    A value that cannot be parsed is a damaged report: the reason names the
    file and where the parse stopped.
    """
    try:
        value, end = decoder.raw_decode(text, idx)
    except json.JSONDecodeError as exc:
        raise _Damaged(
            _damaged_reason(
                path, role, f"is truncated or malformed ({exc.msg} at character {exc.pos})"
            )
        ) from exc
    return value, end


def _iter_array(text: str, idx: int, path: str, role: str) -> Iterator[Any]:
    """Yield each element of the JSON array starting at ``idx``.

    The walk is the engine's raw_decode walk over the array text, with one
    difference: an array that runs past the end of the text is a damaged
    report here, while the engine's walk quietly returns whatever it parsed.
    The adapter must know when an element was lost, so the array has to
    close.
    """
    decoder = json.JSONDecoder()
    idx += 1  # past the opening bracket
    expect_value = True
    while True:
        idx = _skip_space(text, idx)
        if idx >= len(text):
            raise _Damaged(
                _damaged_reason(path, role, "is truncated; the JSON array does not close")
            )
        ch = text[idx]
        if expect_value:
            if ch == "]":
                return
            value, idx = _decode_at(decoder, text, idx, path, role)
            yield value
            expect_value = False
        elif ch == ",":
            expect_value = True
            idx += 1
        elif ch == "]":
            return
        else:
            raise _Damaged(
                _damaged_reason(
                    path, role, f"is malformed: expected ',' or ']' at character {idx}"
                )
            )


def _object_shape_reason(decoder: json.JSONDecoder, text: str, idx: int, path: str) -> str:
    """The not-assessed reason for a reachables file that opens as an object.

    An object with a ``reachables`` key is the atom 2 wrapped shape, which
    this adapter does not read. Any other object is neither shape this
    adapter reads.
    """
    role = "reachables slice"
    document = _decode_at(decoder, text, idx, path, role)[0]
    if isinstance(document, dict) and "reachables" in document:
        return _damaged_reason(
            path, role, "is the atom 2 wrapped shape, which dep-scan does not read"
        )
    if isinstance(document, dict):
        label = next(iter(document), "an empty object")
        return _damaged_reason(
            path,
            role,
            f"is neither a bare array of flow objects nor the atom 2 reachables object; "
            f"it starts with the key {label!r}",
        )
    return _damaged_reason(
        path, role, f"is neither a JSON array nor an object; it holds a {type(document).__name__}"
    )


def _flow_identity(flow: Dict[str, Any], paths: Optional[SourcePaths] = None) -> str:
    """The stable identity of a reachables flow: the content hash of the
    whole flow object, with the source root spelled the same wherever atom
    ran, so a flow repeated in a second split file is seen as the same one."""
    return content_discriminator(paths.neutral(flow) if paths is not None else flow)


def _node_location(node: Dict[str, Any], where: _Where) -> Optional[EvidenceLocation]:
    """The location of a flow node: its method's file, line and name."""
    file = where.file(node.get("parentFileName"))
    if file is None:
        return None
    return EvidenceLocation(
        file=file,
        line=_line_number(node.get("lineNumber")),
        method=_text(node.get("parentMethodName")),
    )


def _node_path_node(node: Dict[str, Any], where: _Where) -> EvidencePathNode:
    symbol = _text(node.get("fullName")) or _text(node.get("name"))
    return EvidencePathNode(
        file=where.file(node.get("parentFileName")),
        line=_line_number(node.get("lineNumber")),
        method=_text(node.get("parentMethodName")),
        symbol=symbol,
    )


def _split_tag_pieces(value: Any) -> List[str]:
    """Flatten a node ``tags`` value (comma-string or list) into stripped
    non-empty pieces, preserving order. atom stores a comma-string; a list is
    accepted too."""
    pieces: List[str] = []

    def _walk(v: Any) -> None:
        if isinstance(v, str):
            for piece in v.split(","):
                piece = piece.strip()
                if piece:
                    pieces.append(piece)
        elif isinstance(v, (list, tuple)):
            for item in v:
                _walk(item)

    _walk(value)
    return pieces


def _node_service_purls(pieces: List[str], flow_purls: List[str]) -> Set[str]:
    """The purls a node's tag string marks as services.

    A node's ``tags`` string interleaves purls and free-form tags in discovery
    order, e.g. ``"pkg:npm/jsonwebtoken@0.4.0, token, web,
    pkg:npm/%40codemirror/lang-json@6.0.2"``: the free-form tags describe the
    NEAREST preceding purl in that string, so ``token``/``web`` belong to
    ``jsonwebtoken`` and ``codemirror`` gets none. Flattening every node tag
    across the whole flow and applying it to EVERY flow purl leaks service
    tags onto unrelated packages, so tags are associated per node.

    atom 4 adds one order this positional walk must also cover: for a call
    whose own tags name no purl, the callee's package URLs are appended AFTER
    them (``withPurls`` in ``ReachableSlicing.scala``), so a service tag can
    PRECEDE every purl in the string (``"web, pkg:npm/express@4.22.2"``). Such
    a tag describes the call, and the purls appended right after it are the
    callee's packages (often two versions of one library), so it applies to
    each purl in the run that directly follows it and to nothing after the
    next free-form tag.

    A node that carries a SERVICE_TAG but names no purl at all keeps the
    fallback to the flow-level ``purls`` so the signal is never lost.
    """
    node_purl_is_service: Dict[str, bool] = {}
    current_purl = None
    pending_service = False
    for piece in pieces:
        if piece.startswith("pkg:"):
            node_purl_is_service.setdefault(piece, False)
            current_purl = piece
            if pending_service:
                node_purl_is_service[piece] = True
            continue
        # A free-form tag ends the run of purls a leading service tag covers.
        pending_service = False
        if piece in SERVICE_TAGS:
            # Attribute to the nearest preceding purl; if none came yet, the
            # pending flag hands the tag to the purls that directly follow.
            if current_purl is not None:
                node_purl_is_service[current_purl] = True
            else:
                pending_service = True
    if any(node_purl_is_service.values()):
        return {p for p, has_svc in node_purl_is_service.items() if has_svc}
    if not node_purl_is_service and any(p in SERVICE_TAGS for p in pieces):
        return set(flow_purls)
    return set()


def _flow_service_purls(flow: Dict[str, Any]) -> Set[str]:
    """The purls in ``flow`` that carry a SERVICE_TAG on their OWN node. See
    :func:`_node_service_purls` for the association rules."""
    flow_purls = [purl for purl in as_list(flow.get("purls")) if isinstance(purl, str)]
    service_purls: Set[str] = set()
    nodes = flow.get("flows")
    if isinstance(nodes, list):
        for node in nodes:
            if not isinstance(node, dict):
                continue
            pieces = _split_tag_pieces(node.get("tags"))
            if not pieces:
                continue
            service_purls.update(_node_service_purls(pieces, flow_purls))
    return service_purls


def _flow_record(
    flow: Dict[str, Any],
    identity: str,
    source: str,
    producer: EvidenceProducer,
    caveats: List[EvidenceCaveat],
    paths: SourcePaths,
) -> Evidence:
    """The reached-flow record of one unique flow object."""
    nodes = [node for node in as_list(flow.get("flows")) if isinstance(node, dict)]
    where = _Where(paths)
    location = _node_location(nodes[0], where) if nodes else None
    path = tuple(_node_path_node(node, where) for node in nodes)
    attributes: Dict[str, Any] = {key: flow[key] for key in FLOW_ATTRIBUTE_KEYS if key in flow}
    service_purls = _flow_service_purls(flow)
    if service_purls:
        attributes["servicePurls"] = sorted(service_purls)
    # The tag words the flow runs between, without the package and
    # component pieces the service walk reads: a prompt-injection flow
    # is a framework-input source reaching an ai-prompt sink, and no
    # other record field states either tag.
    # The packages named on the first and last node say which package owns
    # the source and the sink, so a finding about the flow is about those
    # packages and not about every package the path passes through.
    for attribute, purl_attribute, node in (
        ("sourceTags", "sourcePurls", nodes[0] if nodes else None),
        ("sinkTags", "sinkPurls", nodes[-1] if nodes else None),
    ):
        if node is None:
            continue
        pieces = _split_tag_pieces(node.get("tags"))
        words = [piece for piece in pieces if not piece.startswith(("pkg:", "comp-"))]
        if words:
            attributes[attribute] = words
            node_purls = [piece for piece in pieces if piece.startswith("pkg:")]
            if node_purls:
                attributes[purl_attribute] = list(dict.fromkeys(node_purls))
    return build_record(
        source=source,
        producer=producer,
        kind="reached-flow",
        discriminator=identity,
        purls=tuple(purl for purl in as_list(flow.get("purls")) if _text(purl)),
        locations=(location,) if location is not None else (),
        path=path,
        attributes=attributes or None,
        caveats=where.caveats(caveats),
    )


def _usage_record(
    entry: Dict[str, Any],
    source: str,
    producer: EvidenceProducer,
    caveats: List[EvidenceCaveat],
    paths: SourcePaths,
) -> Evidence:
    """The usage record of one ``objectSlices`` entry.

    The entry's own position is the location; each usage below it contributes
    one witness node shaped from the object the usage targets. Usage
    sub-entries that carry no target object contribute no node; they are
    structure atom gives no schema field to, not lost records.
    """
    where = _Where(paths)
    file_name = where.file(entry.get("fileName"))
    location = (
        EvidenceLocation(
            file=file_name,
            line=_line_number(entry.get("lineNumber")),
            method=_text(entry.get("fullName")),
        )
        if file_name
        else None
    )
    path_nodes: List[EvidencePathNode] = []
    invoked_calls: List[Dict[str, Any]] = []
    for usage in as_list(entry.get("usages")):
        if not isinstance(usage, dict):
            continue
        for call in as_list(usage.get("invokedCalls")):
            if not isinstance(call, dict):
                continue
            callee = _text(call.get("callName")) or _text(call.get("resolvedMethod"))
            if callee and callee != "<unknownFullName>":
                invoked_calls.append(
                    {"name": callee, "line": _line_number(call.get("lineNumber"))}
                )
        target = usage.get("targetObj")
        if not isinstance(target, dict):
            continue
        path_nodes.append(
            EvidencePathNode(
                symbol=_text(target.get("name")),
                line=_line_number(target.get("lineNumber")),
                method=_resolved(target.get("resolvedMethod"), where),
            )
        )
    # The calls this function's usages invoke, kept as written: the only
    # caller-to-callee edges the usages slice states, and the record's own
    # location names the caller. The discriminator covers the whole entry,
    # so keeping them changes no record id.
    attributes: Dict[str, Any] = {"invokedCalls": invoked_calls} if invoked_calls else {}
    defined = _defined_calls(entry)
    if defined:
        attributes["definedCalls"] = defined
    return build_record(
        source=source,
        producer=producer,
        kind="usage",
        discriminator=content_discriminator(paths.neutral(entry)),
        purls=(),
        locations=(location,) if location is not None else (),
        path=tuple(path_nodes),
        attributes=attributes or None,
        caveats=where.caveats(caveats),
    )


def _defined_calls(entry: Dict[str, Any]) -> List[str]:
    """The resolved methods of one ``objectSlices`` entry that the scanned
    code defines itself, which atom marks ``isExternal`` false. Kept for PHP,
    whose namespace join must not credit a package for them."""
    name = str(entry.get("fileName") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    if not name.endswith(PHP_SOURCE_EXTENSIONS) and "." in name:
        return []
    found: Set[str] = set()
    for usage in as_list(entry.get("usages")):
        if not isinstance(usage, dict):
            continue
        for node in (
            usage.get("targetObj"),
            usage.get("definedBy"),
            *as_list(usage.get("invokedCalls")),
        ):
            if isinstance(node, dict) and node.get("isExternal") is False:
                method = _text(node.get("resolvedMethod"))
                if method:
                    found.add(method)
    return sorted(found)


def _callsite_record(
    entry: Dict[str, Any],
    source: str,
    producer: EvidenceProducer,
    caveats: List[EvidenceCaveat],
    paths: SourcePaths,
) -> Evidence:
    """The callsite record of one callsites entry.

    Callsite records never count as reached evidence; they record where a
    package's code is called from and how the call site was resolved.
    """
    where = _Where(paths)
    file_name = where.file(entry.get("file"))
    location = (
        EvidenceLocation(
            file=file_name,
            line=_line_number(entry.get("line")),
            method=_text(entry.get("method")),
        )
        if file_name
        else None
    )
    purl = _text(entry.get("purl"))
    attributes: Dict[str, Any] = {}
    for key in CALLSITE_ATTRIBUTE_KEYS:
        value = _resolved(entry.get(key), where)
        if value:
            attributes[key] = value
    return build_record(
        source=source,
        producer=producer,
        kind="callsite",
        discriminator=content_discriminator(paths.neutral(entry)),
        purls=(purl,) if purl else (),
        locations=(location,) if location is not None else (),
        attributes=attributes or None,
        caveats=where.caveats(caveats),
    )


def _extension_locations(extension: Dict[str, Any], where: _Where) -> List[EvidenceLocation]:
    """The file and line locations an ``x-atom-usages`` object names.

    The values are per-file lists of line numbers, in the shape atom-tools
    writes for both its ``call`` and ``target`` maps; the walk reads every
    map the object carries, the way the engine reads them.
    """
    locations: List[EvidenceLocation] = []
    for _kind, per_file in extension.items():
        if not isinstance(per_file, dict):
            continue
        for file, lines in per_file.items():
            if not isinstance(lines, (list, tuple, set)):
                continue
            file_name = where.file(file)
            if file_name is None:
                continue
            for line in lines:
                number = _line_number(line)
                if number is not None:
                    locations.append(EvidenceLocation(file=file_name, line=number))
    return locations


def _entry_point_records(
    path: str,
    name: str,
    producer: EvidenceProducer,
    caveats: List[EvidenceCaveat],
    skipped: SkipTally,
    paths: SourcePaths,
) -> List[Any]:
    """The entry-point records of one OpenAPI document.

    One record per path object that carries ``x-atom-usages``, either beside
    its methods (the Java, JavaScript and Python shape) or inside one method
    object (the Ruby and Scala shape, which names the method). The records
    carry no purls; the extension maps files to lines, and endpoint reach
    attribution stays the engine's job.
    """
    role = "OpenAPI document"
    try:
        with open(path, encoding="utf-8") as fp:
            document = json.load(fp)
    except (OSError, UnicodeDecodeError) as exc:
        raise _Damaged(_damaged_reason(path, role, f"could not be read ({exc})")) from exc
    except json.JSONDecodeError as exc:
        raise _Damaged(
            _damaged_reason(
                path, role, f"is truncated or malformed ({exc.msg} at character {exc.pos})"
            )
        ) from exc
    if not isinstance(document, dict):
        raise _Damaged(
            _damaged_reason(path, role, f"holds a JSON {type(document).__name__}, not an object")
        )
    path_objects = as_dict(document.get("paths"))
    records: List[Evidence] = []
    for endpoint, path_object in path_objects.items():
        if not isinstance(path_object, dict):
            skipped.add(
                f"paths entries of the atom {role} {name} are not objects and became no record"
            )
            continue
        for method_key, value in path_object.items():
            if method_key == "x-atom-usages":
                extension = value
                method = None
            elif isinstance(value, dict) and value.get("x-atom-usages"):
                extension = value["x-atom-usages"]
                method = method_key
            else:
                continue
            if not isinstance(extension, dict):
                skipped.add(
                    f"x-atom-usages values of the atom {role} {name} are not objects "
                    "and became no record"
                )
                continue
            identity: Dict[str, Any] = {"endpoint": endpoint, "x-atom-usages": extension}
            attributes: Dict[str, Any] = {"endpoint": endpoint}
            if method is not None:
                identity["method"] = method
                attributes["method"] = method
            where = _Where(paths)
            locations = tuple(_extension_locations(extension, where))
            records.append(
                build_record(
                    source=name,
                    producer=producer,
                    kind="entry-point",
                    discriminator=content_discriminator(paths.neutral(identity)),
                    purls=(),
                    locations=locations,
                    attributes=attributes,
                    caveats=where.caveats(caveats),
                )
            )
    return records


def _object_entries(path: str, role: str, key: str) -> List[Any]:
    """The array under ``key`` in one wrapped atom report file."""
    try:
        with open(path, encoding="utf-8") as fp:
            document = json.load(fp)
    except (OSError, UnicodeDecodeError) as exc:
        raise _Damaged(_damaged_reason(path, role, f"could not be read ({exc})")) from exc
    except json.JSONDecodeError as exc:
        raise _Damaged(
            _damaged_reason(
                path, role, f"is truncated or malformed ({exc.msg} at character {exc.pos})"
            )
        ) from exc
    if not isinstance(document, dict):
        raise _Damaged(
            _damaged_reason(
                path,
                role,
                f"is not the atom 4 shape: a {role} carries a JSON object with an array "
                f"under {key!r}, not a JSON {type(document).__name__}",
            )
        )
    entries = document.get(key)
    if not isinstance(entries, list):
        problem = "is missing" if key not in document else "is not an array"
        raise _Damaged(_damaged_reason(path, role, f"is not a readable {role}: {key!r} {problem}"))
    return entries


def _parse_report_caveats(report_paths: Iterable[StrPath]) -> List[EvidenceCaveat]:
    """One budget caveat per atom ``--parse-report`` document that lists
    files the frontends left out or only partly read.

    A report that cannot be read still caveats, naming the file, so the
    runner's request for one is never lost quietly. A report with no failed
    files adds nothing: the run parsed what it was given.
    """
    caveats: List[EvidenceCaveat] = []
    for path in report_paths:
        name = _source_name(path)
        try:
            with open(path, encoding="utf-8") as fp:
                document = json.load(fp)
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            caveats.append(
                EvidenceCaveat(
                    kind="budget",
                    detail=f"the atom parse report {name} could not be read ({exc.__class__.__name__})",
                )
            )
            continue
        records = document.get("records") if isinstance(document, dict) else None
        records = [record for record in records or [] if isinstance(record, dict)]
        if not records:
            continue
        counts = Counter(str(record.get("outcome") or "unknown outcome") for record in records)
        summary = ", ".join(f"{outcome}: {count}" for outcome, count in sorted(counts.items()))
        caveats.append(
            EvidenceCaveat(
                kind="budget",
                detail=(
                    f"the atom parse report {name} lists {len(records)} file(s) the frontends "
                    f"left out or only partly read ({summary})"
                ),
            )
        )
    return caveats


def _timeout_caveats(reasons: Iterable[str]) -> List[EvidenceCaveat]:
    """One timeout caveat per reason the runner captured, kept as given."""
    return [EvidenceCaveat(kind="timeout", detail=reason) for reason in reasons if reason]


def _version_major(producer_version: Any) -> Optional[str]:
    """The major version the caller's atom version names, or ``None``."""
    text = as_str(producer_version).strip().lstrip("vV")
    major = text.split(".", 1)[0]
    return major if major.isdigit() else None


@guard_extract(PRODUCER_NAME)
def slice_role(name: str) -> Optional[str]:
    """Which kind of slice a file of this ``name`` holds (``reachables``,
    ``usages`` or ``callsites``), its numbered parts included, or None.

    atom writes other documents beside its slices, such as the crypto records
    in ``reachables.slices.crypto.json``. Their names say what they are, and
    reading one as a slice would refuse the whole run as damaged."""
    match = _SLICE_NAME.search(os.path.basename(name))
    return match.group(1) if match else None


def extract(
    report: Optional[Iterable["StrPath"]],
    *,
    producer_version: str = "unknown",
    usages_files: Optional[Iterable["StrPath"]] = None,
    callsites_files: Optional[Iterable["StrPath"]] = None,
    openapi_files: Optional[Iterable["StrPath"]] = None,
    parse_reports: Optional[Iterable["StrPath"]] = None,
    timeout_reasons: Optional[Iterable[str]] = None,
    scan_dir: Optional[str] = None,
    source_root: Optional[str] = None,
    scan_root: Optional[str] = None,
) -> AdapterResult:
    """The records of one atom analysis: its reachables, usages and callsites
    slices and its OpenAPI documents.

    ``report`` holds the reachables slices paths, the input the reached sets
    are counted from; the other roles are optional. ``producer_version`` is
    the atom version the caller learned from its tool status, or the default
    ``"unknown"``; its major is the report version the producer block
    records.
    ``scan_dir`` is the scan directory: every record's source is the path of
    the file it was read from relative to it, and the file's base name when
    no scan directory is given or the file lies outside it. ``source_root``
    is the scanned source directory; atom writes file names relative to it,
    and an absolute one under it is made relative.

    A report that cannot be read whole returns a not-assessed result whose
    reason names the file and the problem; the same holds for the atom 2
    wrapped reachables shape. The parse reports and timeout reasons
    the runner saw become caveats on every record and in the producer
    caveats.
    """
    reachables = [str(path) for path in report or []]
    usages = [str(path) for path in usages_files or []]
    callsites = [str(path) for path in callsites_files or []]
    openapi = [str(path) for path in openapi_files or []]
    if not (reachables or usages or callsites or openapi):
        return not_assessed("no atom slices were found, so there was nothing to read")

    schema_version = _version_major(producer_version) or "unknown"
    producer = EvidenceProducer(
        name=PRODUCER_NAME,
        version=producer_version or "unknown",
        report_schema_version=schema_version,
    )
    paths = SourcePaths([source_root], scan_root=scan_root, anchor=source_root)
    # The caveats every record carries: the run-level markers, known before
    # any record is built.
    record_caveats = _parse_report_caveats(parse_reports or [])
    record_caveats.extend(_timeout_caveats(timeout_reasons or []))
    skipped = SkipTally()
    records: List[Evidence] = []
    seen: Set[str] = set()

    try:
        for slice_file in reachables:
            name = _source_name(slice_file, scan_dir)
            role = "reachables slice"
            text = _read_text(slice_file, role)
            lead = _skip_space(text, 0)
            if lead >= len(text):
                return not_assessed(_damaged_reason(slice_file, role, "holds no JSON document"))
            decoder = json.JSONDecoder()
            if text[lead] == "{":
                return not_assessed(_object_shape_reason(decoder, text, lead, slice_file))
            if text[lead] != "[":
                return not_assessed(
                    _damaged_reason(
                        slice_file,
                        role,
                        f"is not a JSON array or object; it starts with {text[lead]!r}",
                    )
                )
            for flow in _iter_array(text, lead, slice_file, role):
                if not isinstance(flow, dict):
                    skipped.add(
                        f"array elements of the atom {role} {name} are not flow objects "
                        "and became no record"
                    )
                    continue
                if (
                    "purls" in flow
                    and flow["purls"] is not None
                    and not isinstance(flow["purls"], list)
                ):
                    skipped.add(
                        f"flows of the atom {role} {name} carry a purls value that is not an "
                        "array and became no record"
                    )
                    continue
                identity = _flow_identity(flow, paths)
                if identity in seen:
                    continue
                seen.add(identity)
                records.append(_flow_record(flow, identity, name, producer, record_caveats, paths))
        for usages_file in usages:
            name = _source_name(usages_file, scan_dir)
            for entry in _object_entries(usages_file, "usages slice", "objectSlices"):
                if not isinstance(entry, dict):
                    skipped.add(
                        f"objectSlices elements of the atom usages slice {name} are not "
                        "objects and became no record"
                    )
                    continue
                records.append(_usage_record(entry, name, producer, record_caveats, paths))
        for callsites_file in callsites:
            name = _source_name(callsites_file, scan_dir)
            for entry in _object_entries(callsites_file, "callsites slice", "callsites"):
                if not isinstance(entry, dict):
                    skipped.add(
                        f"callsites elements of the atom callsites slice {name} are not "
                        "objects and became no record"
                    )
                    continue
                records.append(_callsite_record(entry, name, producer, record_caveats, paths))
        for openapi_file in openapi:
            name = _source_name(openapi_file, scan_dir)
            records.extend(
                _entry_point_records(openapi_file, name, producer, record_caveats, skipped, paths)
            )
    except _Damaged as exc:
        return not_assessed(str(exc))

    outside = paths.producer_caveat()
    return AdapterResult(
        status=STATUS_COMPLETED,
        records=records,
        caveats=[*record_caveats, *skipped.caveats(), *([outside] if outside else [])],
    )
