"""cdxgen CycloneDX BOM and introspection report -> evidence records.

This module is the only code that knows the CycloneDX evidence shapes a
cdxgen BOM carries: a component's ``evidence.occurrences`` (the places a
package's code was seen, with a location, line, symbol and offset), its
``evidence.callstack`` (the frame chain cdxgen recorded for the package),
the document-level ``annotations`` (the SaaSBOM provenance note, whose
subjects are purls, and the bom-audit findings, whose subjects are the BOM
serial number), the ``cdx:kosi:*`` properties cdxgen writes when kosi
analysed a Kotlin project, and the build-introspection report that sits
beside the BOM when cdxgen ran with ``--introspect``.

Five kinds of evidence become records:

1. One ``occurrence`` record per occurrence entry, with the component's
   purl and ``bom-ref``, the occurrence's location relativized, its line
   and symbol, and its remaining fields (``offset``, ``additionalContext``)
   in the attributes. cdxgen releases before 12.4 spelled the line inside
   the location (``app.py#12``); such a location with no ``line`` field is
   read as the file and the line. A ``line`` or ``symbol`` no location carries (a line
   of 0, a symbol that is not a string, or any line when the record has no
   location) stays in the attributes as given. An entry that names no location, or is not a JSON object, still
   becomes a record with no location and the entry in its attributes: a
   non-empty occurrences value is usage evidence, and the presence axis
   must see it. A truthy occurrences value that is not an array becomes
   one such record. An entry identical to an earlier one of the same
   component carries its ordinal in the discriminator, so each entry stays
   one record in the store, the count of uses the BOM states.
   A declaration occurrence is not a use and becomes no record: since
   cdxgen 13.9 a component no analyzer saw in the sources gets the
   manifests that declare it as occurrences, and names them in its
   ``cdx:evidence:occurrences:declaration`` property. An entry whose
   location is one of those manifests and that carries no line, offset or
   symbol is such a declaration, cdxgen's own rule; it is counted in a
   ``record-skipped`` caveat, never read as a use site.
   Occurrence and callstack records name the component's place in the
   BOM in the ``bomPosition`` attribute: ``top-level``, ``nested`` (one
   level below a top-level component) or ``root-nested`` (below the root
   ``metadata.component``).
2. One ``callstack`` record per callstack value, the frames in the
   producer's order as the witness path. The frames are also kept as
   given in the ``frames`` attribute, with ``fullFilename`` relativized
   (``null`` when no root holds it), because a witness node has no field
   for the frame's ``column``, ``parameters`` or the ``package`` a frame
   names beside its ``module``. A callstack whose ``frames`` list is empty
   still becomes a record with no path, and so does a truthy callstack
   that is not a JSON object: either is usage evidence. A falsy callstack
   (``{}``, ``[]``) proves no usage and is counted as a skip.
3. One ``annotation`` record per ``annotations[]`` entry. The subject
   purls are the ``subjects`` entries that are purls; a bom-audit
   annotation subjects the BOM serial number, which is not a purl, so its
   record keeps empty purls while the attributes keep the subjects, the
   annotator and the text as given, a subject that is the BOM's own serial
   number spelled ``<bom>`` (cdxgen renders its ``cdx:audit:*`` facts into
   the text; a properties array is kept too). The annotation timestamp is
   dropped from the record.
4. One ``introspection`` record per introspection report: the
   ``overall``, ``ledger``, ``ecosystems``, ``coverageGaps``,
   ``remediation`` and ``observations`` blocks as given, versioned from
   the report's own ``schemaVersion`` and ``cdxgen`` block.
   ``coverageGaps`` names the ecosystems cdxgen found markers for but
   could not assess. The introspection report is a second input: when it
   is malformed, that costs one ``record-skipped`` caveat on the BOM
   result, never a not-assessed BOM.
   A ledger the producer marked truncated adds a ``budget`` caveat.
5. One ``entry-point`` record per CycloneDX service, whatever producer
   wrote it: a route, an OpenAPI document, a compose or Kubernetes
   service, an outbound call, an MCP server or an AI inference service.
   It names no package in its subject (the purls stay empty), so it is
   kept as attack surface without counting any package as reached; the
   name, endpoints, authentication, trust zone, data flows, provider
   and properties are its attributes, with a ``service`` asset (an
   ``mcp-server`` asset for an MCP server). Authentication is read as
   stated only from a producer that states it (dosai, kosi, golem,
   rusi, scalasem, an MCP configuration, or an OpenAPI ``security``
   requirement on the operation); the value a substring detector
   guessed is kept as given under ``authenticatedGiven`` and the state
   stays unknown. The packages the service joins to, by a dependency
   edge from the service or by a shared occurrence file, are its
   ``joinedPurls`` attribute with the ``join`` that found them.
6. One inventory record per model, dataset, MCP configuration or agent
   configuration component that carries no occurrence or callstack: a
   ``presence`` record with the component's purl, its asset (``model``,
   ``dataset``, ``mcp-server`` or ``agent-config``) and its AI
   properties as attributes. A component that does carry occurrences
   keeps them, with the same asset and properties on those records.

The remaining ``cdx:kosi:*`` properties travel with the records. A
component's own ``cdx:kosi:*`` properties (``reachableFromRoots``,
``dataFlowCategories``, ``pathKind``, ``crossesDependency``) are kept in
the ``kosiProperties`` attribute of that component's occurrence and
callstack records. The run-level properties cdxgen writes on the root
component (``metadata.component``, or ``metadata.properties``) become
caveats, the same way the kosi adapter reads them from kosi's own report:
``cdx:kosi:degraded`` and ``cdx:kosi:diagnosticErrors`` become
``coverage-gap`` caveats, each ``cdx:kosi:diagnostic:<code>`` count
becomes a ``timeout``, ``budget`` or ``coverage-gap`` caveat by its code,
and they land on the result and on every occurrence, callstack and
entry-point record of the BOM. The other run-level properties (the kosi
and Kotlin versions, slice counts, source coverage, the root's own
data-flow facts) are counted by name in a ``record-skipped`` caveat.
A service of the wrong shape (not an object, endpoints that are not an
array of strings, or no name and no bom-ref) becomes no record and is
counted once, never at the cost of the BOM.

The population walk mirrors the package loader's: the root component's
nested ``metadata.component.components``, the top-level ``components``,
and one level of nesting below each of them. Component-type filtering
stays the loader's business; this adapter records the evidence the BOM
actually carries.

No version is checked. The producer block records the cdxgen version the
BOM's ``metadata.tools`` names and the BOM's ``specVersion`` (``unknown``
when either is absent), and the BOM is read whatever they say; the
introspection report is read whatever ``schemaVersion`` it names. A BOM
section of the wrong type (``metadata``, ``components``, ``annotations``,
``services``) costs that section alone, counted, and the other sections
still give records.

No record carries an absolute path, a user name or the scan root. Record
paths are relative to the caller's source root with forward slashes; a
location the root cannot relativize is left out of the record with a
``location-outside-root`` caveat, and every attribute string has the
root and home directories taken out. Record ids are computed with every
path spelled by :meth:`SourcePaths.stable` (relative to the root, or
``<outside>/`` and the file name), so the same BOM produced in another
directory or by another user gives the same ids. An annotation's id
leaves out what changes when the same BOM is generated again: the
timestamp, a subject that is the BOM's own serial number, and the
creation date the SaaSBOM note writes into its text; a bom-audit
annotation is identified by its ``cdx:audit:*`` facts and subjects. The
annotation's attributes spell that serial-number subject ``<bom>`` as
well, so the record content, not only its id, survives a regenerated BOM.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from analysis_lib.evidence import (
    EvidenceAsset,
    EvidenceCaveat,
    EvidenceLocation,
    EvidencePathNode,
    EvidenceProducer,
)
from analysis_lib.evidence.service_facts import (
    authentication_from_words,
    parse_openapi_operation_security,
    redact_credentials,
)
from analysis_lib.evidence.adapters import (
    AdapterResult,
    STATUS_COMPLETED,
    SkipTally,
    SourcePaths,
    TOO_DEEP_REASON,
    as_dict,
    as_hashable_str,
    as_line,
    as_list,
    as_str,
    build_record,
    cdxgen_version_text,
    guard_extract,
    not_assessed,
    stable_discriminator,
)

#: The introspection report blocks the record keeps, in the order the
#: report writes them. ``overall`` and ``ledger`` are objects, the rest
#: arrays.
INTROSPECTION_BLOCKS: Tuple[Tuple[str, type], ...] = (
    ("overall", dict),
    ("ledger", dict),
    ("ecosystems", list),
    ("coverageGaps", list),
    ("remediation", list),
    ("observations", list),
)

PRODUCER_NAME = "cdxgen"

#: The property prefixes that name the producer of a CycloneDX service,
#: in the order a merged service's detector is settled: a service that
#: carries several producers' properties takes the first match, because
#: the later producers in the merge order are the ones whose facts the
#: shared name carried. ``cdx:service:source``, when a producer writes
#: it, names the detector outright and wins over every prefix.
SERVICE_DETECTOR_PREFIXES = (
    ("cdx:dosai:", "dosai"),
    ("cdx:kosi:", "kosi"),
    ("cdx:scalasem:", "scalasem"),
    ("cdx:golem:", "golem"),
    ("cdx:rusi:", "rusi"),
    ("cdx:mcp:", "mcp"),
    ("cdx:ai:", "ai"),
)

#: The detectors whose stated ``authenticated`` a reader may trust.
#: Each records authentication from the framework or configuration it
#: read, not from matching call text: dosai from framework attributes,
#: kosi from annotations and filter chains, scalasem and golem and rusi
#: from their route models, and an MCP configuration from the server
#: entry the user wrote. The atom path is not in this list: it sets
#: ``authenticated`` when the call text contains "auth", which does not
#: state that authentication stands on the route.
TRUSTED_AUTH_DETECTORS = frozenset({"dosai", "kosi", "scalasem", "golem", "rusi", "mcp"})

#: The ``cdx:file:kind`` values of a file component that is an agent or
#: MCP configuration: instruction, settings, hook, permission and skill
#: files, and the MCP configuration files themselves.
AGENT_CONFIG_FILE_KINDS = frozenset(
    {
        "agent-instructions",
        "agent-config",
        "agent-definition",
        "agent-spec",
        "ai-agent-file",
        "copilot-instructions",
        "copilot-setup-workflow",
        "skill-file",
        "settings",
        "permission-policy",
        "hook-file",
        "workflow-file",
        "custom-command",
        "prompt-config-file",
        "mcp-config",
        "mcp-server-manifest",
    }
)

#: The property prefixes of AI inventory facts a record keeps as given,
#: beside the kosi properties the adapter already carries. A reader
#: tolerant of properties a later cdxgen adds keeps every one of these
#: as stated rather than naming each in advance.
AI_PROPERTY_PREFIXES = (
    "cdx:ai:",
    "cdx:mcp:",
    "cdx:mcpb:",
    "cdx:agent:",
    "cdx:skill:",
    "cdx:tool:",
    "cdx:gguf:",
    "cdx:safetensors:",
    "cdx:onnx:",
    "cdx:huggingface:",
    "cdx:file:",
    "cdx:registry:server:",
)

#: The prefix of every property cdxgen writes from a kosi report.
KOSI_PREFIX = "cdx:kosi:"
KOSI_ENDPOINT_PREFIX = "cdx:kosi:endpoint:"
KOSI_SERVICE_PREFIX = "cdx:kosi:service:"
KOSI_DIAGNOSTIC_PREFIX = "cdx:kosi:diagnostic:"
#: The component property cdxgen 13.9 and later writes on a component whose
#: occurrences are only the manifests that declare it, naming those manifests.
DECLARATION_OCCURRENCES_PROPERTY = "cdx:evidence:occurrences:declaration"

#: The date the SaaSBOM provenance note writes into its text
#: (``created on Sunday, November 22, 2026``), and any ISO timestamp.
_DATE_RE = re.compile(
    r"\b(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), "
    r"[A-Z][a-z]+ \d{1,2}, \d{4}\b"
)
_ISO_TIMESTAMP_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?"
)

#: One ``| cdx:audit:<name> | <value> |`` row of a bom-audit annotation's
#: text table.
_AUDIT_ROW_RE = re.compile(r"^\|\s*(cdx:audit:[^|\s]+)\s*\|\s*(.*?)\s*\|\s*$", re.MULTILINE)


#: An occurrence location as cdxgen releases before 12.4 spelled it, and
#: as the AI collector spells a model occurrence today, with the line
#: after a ``#`` (``app.py#12``, ``app.py#L12``).
_LEGACY_LOCATION_RE = re.compile(r"^(.+)#[Ll]?(\d+)$")


def _parse_report(value: Any) -> Tuple[Optional[Any], Optional[str]]:
    """The report as a parsed value, accepting JSON text as well as a
    parsed object."""
    if isinstance(value, (str, bytes)):
        try:
            return json.loads(value), None
        except RecursionError:
            return None, "the report nests its values deeper than this adapter reads"
        except ValueError as e:
            return None, f"the report is not valid JSON: {e}"
    return value, None


#: The BOM sections the adapter reads, with the JSON type each must have
#: when present. A section of another type costs that section alone.
_SECTION_TYPES = (
    ("metadata", dict),
    ("components", list),
    ("annotations", list),
    ("services", list),
)


def _count_section_problems(bom: dict, skipped: SkipTally) -> None:
    """Count every consumed section of the wrong JSON type. A ``null``
    section reads as absent; any other value of the wrong type costs that
    section's objects, and the other sections are still read."""
    for key, expected in _SECTION_TYPES:
        value = bom.get(key)
        if value is not None and not isinstance(value, expected):
            want = "an object" if expected is dict else "an array"
            skipped.add(
                f"{key} sections are a {type(value).__name__}, expected {want}, "
                "and their contents became no record"
            )


#: Where in the BOM a component sits, as the ``bomPosition`` attribute of
#: its occurrence and callstack records: a top-level ``components`` entry,
#: a component nested one level below one, or a component nested in the
#: root ``metadata.component``. The reachability engine counts direct uses
#: from top-level components only, the way the BOM's direct usage has
#: always been counted.
POSITION_TOP_LEVEL = "top-level"
POSITION_NESTED = "nested"
POSITION_ROOT_NESTED = "root-nested"


def _population(bom: dict, skipped: SkipTally) -> List[Tuple[Any, str]]:
    """The components the package loader walks, each with its position:
    the root component's nested components, the top-level components, and
    one level of nesting below each of them.

    A component or components section of the wrong JSON type hides what it
    would have carried; each such section is counted in ``skipped`` so the
    loss is never silent.
    """
    population: List[Tuple[Any, str]] = []
    metadata = bom.get("metadata")
    root_component = metadata.get("component") if isinstance(metadata, dict) else None
    if root_component is not None and not isinstance(root_component, dict):
        skipped.add(
            "metadata.component values are not JSON objects, "
            "so their nested components became no record"
        )
    else:
        population.extend(
            (comp, POSITION_ROOT_NESTED)
            for comp in as_list(as_dict(root_component).get("components"))
        )
    components = as_list(bom.get("components"))
    population.extend((comp, POSITION_TOP_LEVEL) for comp in components)
    for comp in components:
        if not isinstance(comp, dict):
            continue
        nested = comp.get("components")
        if nested is None:
            continue
        if isinstance(nested, list):
            population.extend((child, POSITION_NESTED) for child in nested)
        else:
            skipped.add("nested components values are not arrays and became no record")
    return population


def _purls(component: dict) -> Tuple[str, ...]:
    purl = as_str(component.get("purl"))
    return (purl,) if purl else ()


def _properties(obj: Any) -> List[Tuple[str, Any]]:
    """The ``(name, value)`` pairs of an object's properties array; entries
    that are not objects with a string name are passed over (the caller
    reads only the names it knows)."""
    pairs = []
    for entry in as_list(as_dict(obj).get("properties")):
        if isinstance(entry, dict):
            name = as_hashable_str(entry.get("name"))
            if name is not None:
                pairs.append((name, entry.get("value")))
    return pairs


def _grouped(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """Properties keyed by name; a name stated more than once keeps every
    value, as a list, in the order stated."""
    out: Dict[str, Any] = {}
    for name, value in pairs:
        if name not in out:
            out[name] = value
        elif isinstance(out[name], list):
            out[name].append(value)
        else:
            out[name] = [out[name], value]
    return out


# ---------------------------------------------------------------------------
# kosi properties
# ---------------------------------------------------------------------------


def _kosi_run_caveats(bom: dict, skipped: SkipTally) -> List[EvidenceCaveat]:
    """The caveats the BOM's run-level ``cdx:kosi:*`` properties carry.

    cdxgen writes them on the root component (``metadata.component``);
    ``metadata.properties`` is read as well. ``degraded`` and
    ``diagnosticErrors`` mean parts of kosi's analysis are absent or not
    facts about the code; a diagnostic count is a timeout, a budget or a
    place kosi could not look, by its code. Every other run-level property
    is counted by name, so none disappears without a count."""
    metadata = as_dict(bom.get("metadata"))
    pairs = [
        (name, value)
        for name, value in _properties(metadata.get("component")) + _properties(metadata)
        if name.startswith(KOSI_PREFIX)
    ]
    caveats: List[EvidenceCaveat] = []
    other: List[str] = []
    for name, value in pairs:
        text = value if isinstance(value, str) else json.dumps(value)
        if name == "cdx:kosi:degraded":
            caveats.append(
                EvidenceCaveat(
                    kind="coverage-gap",
                    detail=(
                        f"kosi marked its analysis degraded ({text}), so its counts are not "
                        "facts about the code"
                    ),
                )
            )
        elif name == "cdx:kosi:diagnosticErrors":
            caveats.append(
                EvidenceCaveat(
                    kind="coverage-gap",
                    detail=(
                        f"kosi reported error diagnostics ({text}): those parts of its "
                        "analysis are absent from the BOM"
                    ),
                )
            )
        elif name.startswith(KOSI_DIAGNOSTIC_PREFIX):
            code = name[len(KOSI_DIAGNOSTIC_PREFIX) :]
            detail = f"kosi diagnostic {code} reported {text} time(s)"
            words = code.lower().split("-")
            if "timeout" in words:
                caveats.append(EvidenceCaveat(kind="timeout", detail=detail))
            elif any(
                word.startswith("truncat") or word in ("budget", "cap", "caps") for word in words
            ):
                caveats.append(EvidenceCaveat(kind="budget", detail=detail))
            else:
                caveats.append(EvidenceCaveat(kind="coverage-gap", detail=detail))
        else:
            other.append(name)
    if other:
        skipped.add(
            "root cdx:kosi: properties that describe the kosi run or the application "
            f"rather than a dependency became no record ({', '.join(sorted(set(other)))})",
            len(other),
        )
    return _dedupe(caveats)


def _property_values(pairs: List[Tuple[str, Any]], name: str) -> List[Any]:
    """Every value a property name carries, in the order stated."""
    return [value for prop_name, value in pairs if prop_name == name]


def _property_texts(pairs: List[Tuple[str, Any]], *names: str) -> List[str]:
    """The non-empty string values of the named properties."""
    texts = []
    for name in names:
        for value in _property_values(pairs, name):
            if isinstance(value, str) and value.strip():
                texts.append(value.strip())
    return texts


def _service_detector(service: dict, pairs: List[Tuple[str, Any]]) -> str:
    """Which producer wrote the service, as its property prefix names it.

    A ``cdx:service:source`` property, when a producer writes one, names
    the detector outright. Otherwise the first known prefix wins, then
    the shapes the static producers leave: a compose file's
    ``internal:ServiceName``, an OpenAPI file's ``internal:SrcFile``, and
    the atom path's ``cdx:service:httpMethod`` alone.
    """
    stated = _property_texts(pairs, "cdx:service:source")
    if stated:
        return stated[0]
    names = {name for name, _ in pairs}
    for prefix, detector in SERVICE_DETECTOR_PREFIXES:
        if any(name.startswith(prefix) for name in names):
            return detector
    if as_str(service.get("group")) == "mcp":
        return "mcp"
    for value in _property_texts(pairs, "internal:SrcFile"):
        if "openapi" in value.lower():
            return "openapi-file"
    if "internal:ServiceName" in names:
        return "compose"
    if "cdx:service:httpMethod" in names:
        return "atom"
    return "unknown"


#: The one property a producer may write the authentication of a single
#: OpenAPI operation in, as the operation's ``security`` requirement list.
#: It is read only from a service the OpenAPI file reader wrote.
OPENAPI_OPERATION_SECURITY = "cdx:openapi:operationSecurity"

#: The authentication words of an MCP server entry that name a scheme.
_MCP_AUTH_SCHEMES = frozenset(
    {"bearer", "oauth", "oauth2", "api-key", "apikey", "mtls", "basic", "token"}
)

#: The ``cdx:mcp:inventorySource`` values that name a client's own
#: configuration of an MCP server, not a server this project serves.
_MCP_CLIENT_SOURCES = frozenset({"config-file", "agent-file"})


def _is_openapi_file_service(pairs: List[Tuple[str, Any]]) -> bool:
    """Whether the OpenAPI file reader wrote the service: it names the
    document in ``internal:SrcFile``. A service that only claims a
    detector in ``cdx:service:source`` does not qualify."""
    return any(
        "openapi" in value.lower() or "swagger" in value.lower()
        for value in _property_texts(pairs, "internal:SrcFile")
    )


def _detector_wrote_properties(detector: str, pairs: List[Tuple[str, Any]]) -> bool:
    """Whether the service carries a property of the detector's own prefix.

    ``cdx:service:source`` names a detector, but a service whose only
    claim to a trusted detector is that name has nothing the detector
    stated, so nothing it says is read."""
    prefix = f"cdx:{detector}:"
    return any(name.startswith(prefix) for name, _ in pairs)


def _stated_authentication(
    service: dict, pairs: List[Tuple[str, Any]], detector: str
) -> Optional[bool]:
    """The authentication a service's producer states, or ``None``.

    Only the trusted detector's own properties count (see
    :data:`TRUSTED_AUTH_DETECTORS`). cdxgen merges the producers of one
    route into one service by name and keeps the first producer's
    ``authenticated`` boolean, so that boolean says nothing about which
    producer stated it and is read only for the detectors that write no
    per-route property. The atom path's text match and a whole-API
    OpenAPI flag stay unknown. A per-operation OpenAPI ``security``
    requirement counts when the OpenAPI file reader wrote the service.
    """
    if _is_openapi_file_service(pairs):
        for value in _property_values(pairs, OPENAPI_OPERATION_SECURITY):
            state = parse_openapi_operation_security(value)
            if state is not None:
                return state
    if detector not in TRUSTED_AUTH_DETECTORS or not _detector_wrote_properties(detector, pairs):
        return None
    if detector == "dosai":
        for value in _property_texts(pairs, "cdx:dosai:authorizationRequired"):
            if value.lower() == "true":
                return True
            if value.lower() == "false":
                return False
        # AllowAnonymous is false on every route that carries no
        # attribute, so only true states anything.
        if any(
            value.lower() == "true" for value in _property_texts(pairs, "cdx:dosai:allowAnonymous")
        ):
            return False
        if _property_texts(pairs, "cdx:dosai:authScheme"):
            return True
        return None
    if detector == "kosi":
        return authentication_from_words(
            _property_texts(pairs, KOSI_ENDPOINT_PREFIX + "authentication")
        )
    if detector == "mcp":
        sources = {value.lower() for value in _property_texts(pairs, "cdx:mcp:inventorySource")}
        if sources & _MCP_CLIENT_SOURCES:
            # A client's configuration of a server says what the client
            # sends, not what the server requires.
            return None
        tokens = set()
        for value in _property_texts(pairs, "cdx:mcp:authMode", "cdx:mcp:authPosture"):
            tokens.update(token.strip().lower() for token in value.split(",") if token.strip())
        if tokens & _MCP_AUTH_SCHEMES:
            return True
        if tokens == {"none"}:
            return False
        return None
    stated = service.get("authenticated")
    return stated if isinstance(stated, bool) else None


def _service_direction(service: dict, pairs: List[Tuple[str, Any]]) -> str:
    """Whether the service is one the application serves (``inbound``),
    one it calls or a client configuration (``outbound``), or neither is
    stated (``unknown``). Only what the producer states counts: dosai's
    ``cdx:service:direction``, kosi's ``cdx:kosi:service:`` client rows
    (its routes carry ``cdx:kosi:endpoint:`` properties), golem's external
    ``cdx:golem:service:host``, the ``x-third-party`` mark, and an MCP
    server entry read from a client's configuration."""
    third = service.get("x-third-party")
    if third is True or any(
        value.lower() == "true"
        for value in _property_texts(
            pairs, "x-third-party", "cdx:service:xThirdParty", "cdx:service:x-third-party"
        )
    ):
        return "outbound"
    for value in _property_texts(pairs, "cdx:service:direction"):
        lowered = value.lower()
        if lowered == "outbound":
            return "outbound"
        if lowered in ("inbound", "bidirectional", "bi-directional", "both"):
            return "inbound"
    names = {name for name, _ in pairs}
    has_endpoint = any(name.startswith(KOSI_ENDPOINT_PREFIX) for name in names)
    if any(name.startswith(KOSI_SERVICE_PREFIX) for name in names) and not has_endpoint:
        return "outbound"
    if "cdx:golem:service:host" in names:
        return "outbound"
    if {
        value.lower() for value in _property_texts(pairs, "cdx:mcp:inventorySource")
    } & _MCP_CLIENT_SOURCES:
        return "outbound"
    if has_endpoint or _is_openapi_file_service(pairs):
        return "inbound"
    return "unknown"


def _split_location(value: str) -> Tuple[str, Optional[int]]:
    """A location string as its file and line: ``path:line[:col]`` and the
    legacy ``path#line`` and ``path#Lline`` spellings give both parts, a
    bare path gives no line."""
    text = value.strip()
    match = re.match(r"^(.+?):(\d+)(?::\d+)?$", text)
    if match:
        return match.group(1), as_line(match.group(2))
    legacy = _LEGACY_LOCATION_RE.match(text)
    if legacy:
        return legacy.group(1), as_line(legacy.group(2))
    return text, None


def _parse_property_location(value: Any, paths: SourcePaths) -> Optional[EvidenceLocation]:
    """The location a ``path:line:col`` property states, relativized."""
    if not isinstance(value, str):
        return None
    path, line = _split_location(value)
    if line is None:
        return None
    file = paths.relative(path)
    if file is None:
        return None
    return EvidenceLocation(file=file, line=line)


def _split_location_path(raw: str) -> Tuple[str, Optional[int]]:
    """A component or service occurrence path with its legacy ``#12`` or
    ``#L12`` line suffix taken off."""
    legacy = _LEGACY_LOCATION_RE.match(raw.strip())
    if legacy:
        return legacy.group(1), as_line(legacy.group(2))
    return raw.strip(), None


def _service_locations(
    service: dict, pairs: List[Tuple[str, Any]], paths: SourcePaths
) -> Tuple[EvidenceLocation, ...]:
    """Every place a service states it is served from: its evidence
    occurrences and its ``*:location`` properties, relativized."""
    locations: List[EvidenceLocation] = []
    seen: Set[Tuple[Any, ...]] = set()

    def add(location: Optional[EvidenceLocation]) -> None:
        if location is None:
            return
        key = (location.file, location.line, location.method)
        if key not in seen:
            seen.add(key)
            locations.append(location)

    occurrences = as_list(as_dict(service.get("evidence")).get("occurrences"))
    for occurrence in occurrences:
        if not isinstance(occurrence, dict):
            continue
        raw = occurrence.get("location")
        if isinstance(raw, dict):
            path, legacy_line = _split_location_path(as_str(raw.get("path")))
            file = paths.relative(path)
            if file is not None:
                add(
                    EvidenceLocation(
                        file=file,
                        line=as_line(raw.get("line")) or legacy_line,
                        method=as_str(occurrence.get("symbol")) or None,
                    )
                )
        elif isinstance(raw, str) and raw.strip():
            path, legacy_line = _split_location_path(raw)
            file = paths.relative(path)
            if file is not None:
                add(
                    EvidenceLocation(
                        file=file,
                        line=as_line(occurrence.get("line")) or legacy_line,
                        method=as_str(occurrence.get("symbol")) or None,
                    )
                )
    for name, value in pairs:
        if name.endswith(":location"):
            add(_parse_property_location(value, paths))
    handlers = _property_texts(
        pairs,
        "cdx:kosi:endpoint:handler",
        "cdx:scalasem:endpoint:handler",
        "internal:operationId",
    )
    if handlers and locations and locations[0].method is None:
        first = locations[0]
        locations[0] = EvidenceLocation(file=first.file, line=first.line, method=handlers[0])
    return tuple(locations)


def _service_asset(
    service: dict, pairs: List[Tuple[str, Any]], detector: str, name: str
) -> Optional[EvidenceAsset]:
    """The asset a service is about, when its name builds one.

    An MCP server service carries the ``mcp-server`` asset type; every
    other service the ``service`` type, whose namespace is the service's
    group when it states one. A name the identity rules refuse (it
    carries a separator or reads as a serial number) builds no asset;
    the record still stands on its attributes.
    """
    try:
        from analysis_lib.findings.assets import make_asset
    except Exception:  # noqa: BLE001 - a missing builder costs the asset, not the record
        return None
    ref = as_hashable_str(service.get("bom-ref"))
    try:
        if detector == "mcp" or _property_texts(pairs, "cdx:mcp:transport"):
            asset = make_asset("mcp-server", ref=ref, name=name)
        else:
            fields: Dict[str, str] = {
                "kind": (_property_texts(pairs, "cdx:service:kind") or ["service"])[0],
                "name": name,
            }
            group = as_str(service.get("group"))
            if group:
                fields["namespace"] = group
            asset = make_asset("service", ref=ref, **fields)
    except (TypeError, ValueError):
        return None
    return EvidenceAsset(type=asset.type, identity=asset.identity, ref=asset.ref)


#: The purls seen in each occurrence file, with the lines each was seen
#: at (``None`` for a sighting that states no line).
OccurrenceFiles = Dict[str, Dict[str, Set[Optional[int]]]]


def _service_joins(
    bom: dict, population: List[Tuple[Any, str]], paths: SourcePaths
) -> Tuple[Dict[str, List[str]], Dict[str, str], OccurrenceFiles]:
    """The join indexes of one BOM: dependency edges by bom-ref, the
    purl each component bom-ref resolves to, and the purls seen in each
    occurrence file with their lines."""
    ref_to_purl: Dict[str, str] = {}
    occurrence_files: OccurrenceFiles = {}

    def seen(file: Optional[str], purl: str, line: Optional[int]) -> None:
        if file is not None:
            occurrence_files.setdefault(file, {}).setdefault(purl, set()).add(line)

    for component, _position in population:
        if not isinstance(component, dict):
            continue
        purl = as_str(component.get("purl"))
        ref = as_hashable_str(component.get("bom-ref"))
        if purl and ref and ref not in ref_to_purl:
            ref_to_purl[ref] = purl
        if not purl:
            continue
        evidence = as_dict(component.get("evidence"))
        for occurrence in as_list(evidence.get("occurrences")):
            if not isinstance(occurrence, dict):
                continue
            raw = occurrence.get("location")
            raw_line = occurrence.get("line")
            if isinstance(raw, dict):
                raw_line = raw.get("line") if raw_line is None else raw_line
                raw = as_str(raw.get("path"))
            if not isinstance(raw, str) or not raw.strip():
                continue
            path, legacy_line = _split_location_path(raw)
            seen(paths.relative(path), purl, as_line(raw_line) or legacy_line)
        callstack = evidence.get("callstack")
        if isinstance(callstack, dict):
            for frame in as_list(callstack.get("frames")):
                if isinstance(frame, dict):
                    seen(
                        paths.relative(as_str(frame.get("fullFilename"))),
                        purl,
                        as_line(frame.get("line")),
                    )
    edges: Dict[str, List[str]] = {}
    for entry in as_list(bom.get("dependencies")):
        if not isinstance(entry, dict):
            continue
        ref = as_hashable_str(entry.get("ref"))
        targets = [
            target
            for target in as_list(entry.get("dependsOn"))
            if isinstance(target, str) and target
        ]
        if ref and targets:
            # A ref listed in several entries depends on all their targets.
            edges.setdefault(ref, []).extend(targets)
    return edges, ref_to_purl, occurrence_files


class _ServiceFacts:
    """What one service states, read once for the join and the record."""

    __slots__ = ("pairs", "detector", "stated", "direction", "locations")

    def __init__(
        self,
        service: dict,
        paths: SourcePaths,
    ) -> None:
        self.pairs = _properties(service)
        self.detector = _service_detector(service, self.pairs)
        self.stated = _stated_authentication(service, self.pairs, self.detector)
        self.direction = _service_direction(service, self.pairs)
        self.locations = _service_locations(service, self.pairs, paths)

    @property
    def state(self) -> str:
        if self.stated is None:
            return "unknown"
        return "stated-true" if self.stated else "stated-false"


#: A service served from a file, as the file join compares it: the
#: service's position in the BOM, its authentication state, and the
#: lines it states in the file.
FileGroups = Dict[str, List[Tuple[int, str, Tuple[Optional[int], ...]]]]


def _service_file_groups(facts: Dict[int, _ServiceFacts]) -> FileGroups:
    """The services each file serves, leaving out the ones that describe a
    call the application makes."""
    groups: FileGroups = {}
    for index, fact in facts.items():
        if fact.direction == "outbound":
            continue
        by_file: Dict[str, List[Optional[int]]] = {}
        for location in fact.locations:
            by_file.setdefault(location.file, []).append(location.line)
        for file, lines in by_file.items():
            groups.setdefault(file, []).append((index, fact.state, tuple(lines)))
    return groups


def _service_join(
    service: dict,
    index: int,
    facts: _ServiceFacts,
    edges: Dict[str, List[str]],
    ref_to_purl: Dict[str, str],
    occurrence_files: OccurrenceFiles,
    file_groups: FileGroups,
) -> Tuple[Optional[str], Tuple[str, ...], Tuple[str, ...], List[str]]:
    """The packages a service joins to, in the order the join prefers: a
    dependency edge from the service first, then the packages seen in the
    files the service is served from.

    A file is a coarse join. When every service served from the file
    states the same authentication, every package seen in the file takes
    that answer. When they disagree (a public route and a gated one),
    a package joins the service whose handler span holds its line, a
    span running from the service's line to the next service's line in
    the file; a package with no line, or seen before every service's
    line, or a file where some service states no line, is returned in
    the second tuple as ambiguous, and the caller answers ``unknown`` for
    it. The last value names the files that were ambiguous.
    """
    ref = as_hashable_str(service.get("bom-ref"))
    if ref and ref in edges:
        purls = sorted(
            {ref_to_purl[target] for target in edges[ref] if target in ref_to_purl}
            | {target for target in edges[ref] if target.startswith("pkg:")}
        )
        if purls:
            return "dependency-edge", tuple(purls), (), []
    joined: Set[str] = set()
    ambiguous: Set[str] = set()
    ambiguous_files: List[str] = []
    for file in dict.fromkeys(location.file for location in facts.locations):
        sightings = occurrence_files.get(file, {})
        if not sightings:
            continue
        group = file_groups.get(file, [])
        if len({state for _i, state, _lines in group}) <= 1:
            joined.update(sightings)
            continue
        my_lines = sorted({line for i, _s, lines in group if i == index for line in lines if line})
        starts = sorted({line for _i, _s, lines in group for line in lines if line is not None})
        complete = all(any(line is not None for line in lines) for _i, _s, lines in group)
        file_ambiguous = False
        for purl, lines in sightings.items():
            if not complete or None in lines:
                ambiguous.add(purl)
                file_ambiguous = True
                continue
            for line in (value for value in lines if value is not None):
                start = max((value for value in starts if value <= line), default=None)
                if start is None:
                    ambiguous.add(purl)
                    file_ambiguous = True
                elif start in my_lines:
                    joined.add(purl)
        if file_ambiguous:
            ambiguous_files.append(file)
    ambiguous -= joined
    if joined or ambiguous:
        return "occurrence-file", tuple(sorted(joined)), tuple(sorted(ambiguous)), ambiguous_files
    return None, (), (), []


def _redacted(paths: SourcePaths, value: Any) -> Any:
    """``value`` with the scan root and home directories taken out
    (:meth:`SourcePaths.redact`) and credentials too: the user
    information of a URL, token-like parameters and ``KEY=value`` pairs."""
    return redact_credentials(paths.redact(value))


#: The words that make a service property's whole value a credential.
_SECRET_PROPERTY_RE = re.compile(
    r"(token|secret|password|passwd|credential|api[-_]?key|private[-_]?key)", re.IGNORECASE
)


def _redacted_properties(paths: SourcePaths, grouped: Dict[str, Any]) -> Dict[str, Any]:
    """The grouped service properties with credentials taken out: the
    environment a launch command sets and any property whose name says it
    holds a secret keep their name and lose their value."""
    cleaned: Dict[str, Any] = {}
    for name, value in grouped.items():
        tail = name.rsplit(":", 1)[-1]
        if name.startswith("cdx:mcp:env") or (
            _SECRET_PROPERTY_RE.search(tail) and not tail.lower().endswith(("count", "kind"))
        ):
            cleaned[name] = ["***" for _ in value] if isinstance(value, list) else "***"
        else:
            cleaned[name] = _redacted(paths, value)
    return cleaned


def _service_record(
    service: dict,
    index: int,
    facts: _ServiceFacts,
    producer: EvidenceProducer,
    source: str,
    paths: SourcePaths,
    caveats: List[EvidenceCaveat],
    skipped: SkipTally,
    joins: Tuple[Dict[str, List[str]], Dict[str, str]],
    occurrence_files: OccurrenceFiles,
    file_groups: FileGroups,
):
    """The entry-point record of one CycloneDX service, or ``None`` when
    the service is malformed (counted once in ``skipped``)."""
    edges, ref_to_purl = joins
    pairs = facts.pairs
    name = as_str(service.get("name")) or as_hashable_str(service.get("bom-ref")) or ""
    endpoints_raw = service.get("endpoints")
    endpoints: List[str] = []
    malformed = not name
    if endpoints_raw is not None:
        if isinstance(endpoints_raw, list) and all(
            isinstance(item, str) for item in endpoints_raw
        ):
            endpoints = list(endpoints_raw)
        else:
            malformed = True
    data_raw = service.get("data")
    if data_raw is not None and not isinstance(data_raw, list):
        malformed = True
    if malformed:
        skipped.add(
            "services entries with no name and no bom-ref, or with endpoints or data "
            "values of the wrong type, became no record"
        )
        return None
    detector = facts.detector
    stated = facts.stated
    locations = facts.locations
    join_kind, joined, ambiguous, ambiguous_files = _service_join(
        service, index, facts, edges, ref_to_purl, occurrence_files, file_groups
    )
    attributes: Dict[str, Any] = {
        "name": name,
        "detector": detector,
        "direction": facts.direction,
    }
    if endpoints:
        attributes["endpoints"] = _redacted(paths, endpoints)
    if stated is None:
        attributes["authenticatedState"] = "unknown"
        if service.get("authenticated") is not None:
            attributes["authenticatedGiven"] = _redacted(paths, service.get("authenticated"))
    else:
        attributes["authenticated"] = stated
        attributes["authenticatedState"] = "stated-true" if stated else "stated-false"
    for field in ("group", "version"):
        if service.get(field) is not None:
            attributes[field] = _redacted(paths, service[field])
    trust_zone = (
        as_str(service.get("trustZone"))
        or (_property_texts(pairs, "cdx:service:trustZone") or [None])[0]
    )
    if trust_zone:
        attributes["trustZone"] = _redacted(paths, trust_zone)
    boundary = service.get("x-trust-boundary")
    if boundary is None:
        for value in _property_texts(pairs, "cdx:service:xTrustBoundary"):
            boundary = value.lower() == "true"
            break
    if boundary is not None:
        attributes["x-trust-boundary"] = _redacted(paths, boundary)
    if isinstance(service.get("provider"), (str, dict)):
        attributes["provider"] = _redacted(paths, service["provider"])
    if isinstance(service.get("description"), str):
        attributes["description"] = _redacted(paths, service["description"])
    if isinstance(data_raw, list) and data_raw:
        attributes["data"] = _redacted(paths, data_raw)
    ref = as_hashable_str(service.get("bom-ref"))
    if ref:
        attributes["bomRef"] = _redacted(paths, ref)
    transports = _property_texts(pairs, "cdx:mcp:transport")
    if transports:
        attributes["transport"] = transports[0]
    auth_modes = _property_texts(pairs, "cdx:mcp:authMode")
    if auth_modes:
        attributes["authMode"] = auth_modes[0]
    tool_counts = _property_texts(pairs, "cdx:mcp:toolCount")
    if tool_counts:
        attributes["toolCount"] = tool_counts[0]
    record_caveats = list(caveats)
    if joined:
        attributes["joinedPurls"] = list(joined)
        attributes["join"] = join_kind
    if ambiguous:
        attributes["joinedAmbiguousPurls"] = list(ambiguous)
        attributes["join"] = attributes.get("join") or join_kind
        record_caveats.append(
            EvidenceCaveat(
                kind="coverage-gap",
                detail=(
                    "the services served from "
                    + ", ".join(sorted(set(ambiguous_files)))
                    + " state different authentication and a package seen there names no "
                    "line inside this service's handler, so its exposure through this "
                    "service is unknown"
                ),
            )
        )
    if pairs:
        attributes["properties"] = _redacted_properties(paths, _grouped(pairs))
    asset = _service_asset(service, pairs, detector, name)
    return build_record(
        source=source,
        producer=producer,
        kind="entry-point",
        discriminator=stable_discriminator(service, paths),
        assets=(asset,) if asset is not None else (),
        locations=locations,
        attributes=attributes,
        caveats=tuple(record_caveats),
    )


# ---------------------------------------------------------------------------
# Introspection
# ---------------------------------------------------------------------------


def _introspection_record(
    introspection: Any,
    source: str,
    paths: SourcePaths,
) -> Tuple[Optional[Any], List[EvidenceCaveat]]:
    """The introspection report as its record, plus the caveats it owes.

    The report is a second input: a malformed report costs one
    ``record-skipped`` caveat here, and never a not-assessed BOM. Its record
    carries only its own caveats, not the BOM's.
    """
    parsed, parse_error = _parse_report(introspection)
    if parse_error or not isinstance(parsed, dict):
        reason = parse_error or (
            f"the introspection report is a {type(parsed).__name__}, not the report object"
        )
        return None, [
            EvidenceCaveat(
                kind="record-skipped",
                detail=f"the introspection report became no record: {reason}",
            )
        ]
    caveats: List[EvidenceCaveat] = []
    attributes: Dict[str, Any] = {}
    for block, expected in INTROSPECTION_BLOCKS:
        value = parsed.get(block)
        if value is None:
            continue
        if not isinstance(value, expected):
            want = "object" if expected is dict else "array"
            caveats.append(
                EvidenceCaveat(
                    kind="record-skipped",
                    detail=(
                        f"the introspection report's {block} block is a "
                        f"{type(value).__name__}, not the {want} expected; "
                        "it became no attribute"
                    ),
                )
            )
            continue
        if value:
            attributes[block] = paths.redact(value)
    if as_dict(parsed.get("ledger")).get("truncated"):
        caveats.append(
            EvidenceCaveat(
                kind="budget",
                detail="the introspection ledger is marked truncated, so its counts may be incomplete",
            )
        )
    raw_version = parsed.get("schemaVersion")
    seen_version = (
        str(raw_version).strip()
        if isinstance(raw_version, (str, int, float)) and not isinstance(raw_version, bool)
        else ""
    )
    producer = EvidenceProducer(
        name=PRODUCER_NAME,
        version=as_str(as_dict(parsed.get("cdxgen")).get("version")) or "unknown",
        report_schema_version=seen_version or "unknown",
    )
    # The id covers the verdict blocks only, so a re-run of the same build
    # (a new runId and timestamp, the same verdict) keeps it.
    verdict = {key: attributes[key] for key in ("overall", "ledger") if key in attributes}
    record = build_record(
        source=source,
        producer=producer,
        kind="introspection",
        discriminator=stable_discriminator(verdict, paths),
        attributes=attributes or None,
        caveats=tuple(caveats),
    )
    return record, []


# ---------------------------------------------------------------------------
# Annotations
# ---------------------------------------------------------------------------


def _spelled_subjects(subjects: Any, serial: Optional[str]) -> List[Any]:
    """The subjects of an annotation with the BOM's own serial number
    spelled ``<bom>``: cdxgen writes a fresh ``urn:uuid`` serial on every
    run, so a subject equal to it is a per-run value, not evidence, while
    every other subject (another document's serial, a purl) is kept as
    given. A subjects value that is not an array has no entries to spell."""
    return ["<bom>" if serial and subject == serial else subject for subject in as_list(subjects)]


def _annotation_identity(annotation: dict, serial: Optional[str]) -> Any:
    """What an annotation's id hashes: its content without the parts that
    change when the same BOM is generated again.

    The timestamp is left out, and a subject that is the BOM's own serial
    number (a fresh ``urn:uuid`` every run) reads ``<bom>``. A bom-audit
    annotation is its ``cdx:audit:*`` facts (from the text table and any
    properties array), its subjects and its annotator; any other
    annotation is its content with the creation date and timestamps in its
    text spelled ``<date>``."""
    subjects = _spelled_subjects(annotation.get("subjects"), serial)
    text = annotation.get("text")
    audit: Dict[str, Any] = {}
    if isinstance(text, str):
        for name, value in _AUDIT_ROW_RE.findall(text):
            audit.setdefault(name, value)
    for name, value in _properties(annotation):
        if name.startswith("cdx:audit:"):
            audit.setdefault(name, value)
    if "cdx:audit:ruleId" in audit or "cdx:audit:target:purl" in audit:
        return {"audit": audit, "subjects": subjects, "annotator": annotation.get("annotator")}
    identity = {
        key: value for key, value in annotation.items() if key not in ("timestamp", "subjects")
    }
    identity["subjects"] = subjects
    if isinstance(text, str):
        identity["text"] = _ISO_TIMESTAMP_RE.sub("<date>", _DATE_RE.sub("<date>", text))
    return identity


# ---------------------------------------------------------------------------
# The adapter
# ---------------------------------------------------------------------------


@guard_extract(PRODUCER_NAME)
def extract(
    bom,
    *,
    source: str,
    introspection=None,
    introspection_source: str = "",
    source_root: Optional[str] = None,
    scan_root: Optional[str] = None,
) -> AdapterResult:
    """One cdxgen BOM, with its optional introspection report, as evidence
    records.

    ``bom`` is the parsed CycloneDX BOM or its JSON text. ``source`` is the
    scan-directory-relative file the BOM was read from. ``introspection``
    is the parsed build-introspection report that sits beside the BOM (or
    its JSON text, or ``None`` when there is none), and
    ``introspection_source`` its scan-directory-relative file. ``source_root``
    is the scanned source directory as the caller knows it; record paths are
    relative to it with forward slashes. The result is the records, or
    not-assessed with the reason: a document that is not a BOM object is
    never read as a smaller report. The BOM is read whatever ``specVersion``
    and cdxgen version it names, and both are recorded on the producer. A
    section of the wrong type is a counted skip.
    """
    bom, parse_error = _parse_report(bom)
    if parse_error or not isinstance(bom, dict):
        reason = parse_error or (
            f"the report is a {type(bom).__name__}, not the CycloneDX BOM object"
        )
        return not_assessed(reason)
    tool_version = cdxgen_version_text(bom)
    base_caveats: List[EvidenceCaveat] = []

    raw_spec = bom.get("specVersion")
    seen_version = (
        str(raw_spec).strip()
        if isinstance(raw_spec, (str, int, float)) and not isinstance(raw_spec, bool)
        else ""
    )
    producer = EvidenceProducer(
        name=PRODUCER_NAME,
        version=tool_version,
        report_schema_version=seen_version or "unknown",
    )

    paths = SourcePaths(roots=[source_root], scan_root=scan_root, anchor=source_root)
    skipped = SkipTally()
    records: List = []
    _count_section_problems(bom, skipped)
    kosi_caveats = _kosi_run_caveats(bom, skipped)
    evidence_caveats = base_caveats + kosi_caveats

    repeats: Dict[Tuple[Any, ...], int] = {}
    population = _population(bom, skipped)
    for component, position in population:
        if not isinstance(component, dict):
            skipped.add("components entries are not JSON objects and became no record")
            continue
        try:
            records.extend(
                _component_records(
                    component,
                    producer,
                    source,
                    paths,
                    evidence_caveats,
                    skipped,
                    position=position,
                    repeats=repeats,
                )
            )
        except RecursionError:
            skipped.add(TOO_DEEP_REASON)

    serial = as_hashable_str(bom.get("serialNumber"))
    annotations = bom.get("annotations")
    for annotation in annotations if isinstance(annotations, list) else []:
        try:
            record = _annotation_record(
                annotation, serial, producer, source, paths, base_caveats, skipped
            )
        except RecursionError:
            skipped.add(TOO_DEEP_REASON)
            continue
        if record is not None:
            records.append(record)

    services = bom.get("services")
    edges, ref_to_purl, occurrence_files = _service_joins(bom, population, paths)
    service_list = services if isinstance(services, list) else []
    facts: Dict[int, _ServiceFacts] = {}
    for position, service in enumerate(service_list):
        if isinstance(service, dict):
            try:
                facts[position] = _ServiceFacts(service, paths)
            except RecursionError:
                continue
    file_groups = _service_file_groups(facts)
    for position, service in enumerate(service_list):
        if not isinstance(service, dict):
            skipped.add("services entries are not JSON objects and became no record")
            continue
        if position not in facts:
            skipped.add(TOO_DEEP_REASON)
            continue
        try:
            record = _service_record(
                service,
                position,
                facts[position],
                producer,
                source,
                paths,
                evidence_caveats,
                skipped,
                (edges, ref_to_purl),
                occurrence_files,
                file_groups,
            )
        except RecursionError:
            skipped.add(TOO_DEEP_REASON)
            continue
        if record is not None:
            records.append(record)

    introspection_records: List = []
    introspection_caveats: List[EvidenceCaveat] = []
    if introspection is not None:
        introspection_evidence, introspection_caveats = _introspection_record(
            introspection, introspection_source or source, paths
        )
        if introspection_evidence is not None:
            introspection_records.append(introspection_evidence)
            # The introspection report's own caveats travel with the result
            # as well, so a reader sees its drift without opening its record.
            introspection_caveats.extend(introspection_evidence.caveats)

    outside = paths.producer_caveat()
    caveats = evidence_caveats + introspection_caveats + skipped.caveats()
    if outside:
        caveats.append(outside)
    return AdapterResult(
        status=STATUS_COMPLETED, records=records + introspection_records, caveats=caveats
    )


def _declaration_locations(component: dict) -> Set[str]:
    """The manifest locations the component's
    ``cdx:evidence:occurrences:declaration`` property names (a
    comma-separated list), empty when it has none."""
    locations: Set[str] = set()
    for name, value in _properties(component):
        if name == DECLARATION_OCCURRENCES_PROPERTY:
            locations.update(item.strip() for item in as_str(value).split(",") if item.strip())
    return locations


def _is_declaration(occurrence: Any, declarations: Set[str]) -> bool:
    """Whether an occurrence entry is a declaration site: a bare location
    the declaration property names. An entry with a line, an offset or a
    symbol is a use site even inside a declaring manifest (a call in a
    ``setup.py``), the same rule cdxgen applies."""
    return (
        isinstance(occurrence, dict)
        and as_str(occurrence.get("location")).strip() in declarations
        and all(occurrence.get(key) is None for key in ("line", "offset", "symbol"))
    )


def _purl_without_version(purl: str) -> str:
    """A purl spelled without its version: the identity a model or
    dataset asset carries, so the same model pinned and unpinned is one
    asset. The version separator is the ``@`` after the last ``/`` that
    a scoped name's leading ``@`` does not take."""
    head, separator, tail = purl.rpartition("@")
    if separator and head and "/" in tail:
        return purl
    if separator and head and "@" not in head.split("/", 1)[-1]:
        return head
    if separator and head and head.count("/") >= 2:
        return head
    return purl


def _component_asset(
    component: dict, pairs: List[Tuple[str, Any]], paths: SourcePaths
) -> Optional[EvidenceAsset]:
    """The asset a model, dataset or agent-configuration component is
    about, or ``None`` for every other component.

    A model or dataset is named by its purl without its version where
    it has one, else by its component name. An agent configuration file
    is named by its path below the scanned tree where the path
    relativizes, else by its component name, redacted like every other
    attribute string. A name the identity rules refuse builds no asset.
    """
    ctype = as_str(component.get("type"))
    asset_type: Optional[str] = None
    name: Optional[str] = None
    if ctype == "machine-learning-model":
        asset_type = "model"
        purl = as_str(component.get("purl"))
        name = _purl_without_version(purl) if purl else as_str(component.get("name"))
    elif ctype == "data":
        asset_type = "dataset"
        purl = as_str(component.get("purl"))
        name = _purl_without_version(purl) if purl else as_str(component.get("name"))
    elif ctype == "file":
        kinds = _property_texts(pairs, "cdx:file:kind")
        if set(kinds) & AGENT_CONFIG_FILE_KINDS or _property_texts(
            pairs, "cdx:agent:inventorySource"
        ):
            asset_type = "agent-config"
            src_files = _property_texts(pairs, "internal:SrcFile")
            relative = paths.relative(src_files[0]) if src_files else None
            name = relative or as_str(component.get("name"))
            if name and relative is None:
                name = paths.redact(name)
    if not asset_type or not name:
        return None
    try:
        from analysis_lib.findings.assets import make_asset

        asset = make_asset(
            asset_type, ref=as_hashable_str(component.get("bom-ref")), name=str(name)
        )
    except (TypeError, ValueError):
        return None
    return EvidenceAsset(type=asset.type, identity=asset.identity, ref=asset.ref)


def _ai_properties(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """The AI inventory properties of a component, grouped by name."""
    return _grouped(
        [
            pair
            for pair in pairs
            if any(pair[0].startswith(prefix) for prefix in AI_PROPERTY_PREFIXES)
        ]
    )


def _component_records(
    component: dict,
    producer: EvidenceProducer,
    source: str,
    paths: SourcePaths,
    base_caveats: List[EvidenceCaveat],
    skipped: SkipTally,
    position: str = POSITION_TOP_LEVEL,
    repeats: Optional[Dict[Tuple[Any, ...], int]] = None,
) -> List:
    """The occurrence and callstack records of one component.

    Each record carries the component's ``position`` in the BOM as its
    ``bomPosition`` attribute. An occurrence entry identical to an earlier
    one of the same component in the same document (``repeats`` counts
    them per document) gets its ordinal in the discriminator, so the store
    keeps one record per entry, as the BOM lists them, instead of folding
    the copies into one."""
    records: List = []
    evidence = as_dict(component.get("evidence"))
    purls = _purls(component)
    component_ref = as_hashable_str(component.get("bom-ref"))
    kosi = _grouped([pair for pair in _properties(component) if pair[0].startswith(KOSI_PREFIX)])
    all_pairs = _properties(component)
    ai_properties = _ai_properties(all_pairs)
    asset = _component_asset(component, all_pairs, paths)
    counts = repeats if repeats is not None else {}

    def record(kind: str, obj: Any, **fields: Any):
        attributes = dict(fields.pop("attributes", None) or {})
        attributes["bomPosition"] = position
        if kosi:
            attributes["kosiProperties"] = paths.redact(kosi)
        if ai_properties:
            attributes["aiProperties"] = paths.redact(ai_properties)
        discriminator = stable_discriminator(obj, paths)
        if kind == "occurrence":
            key = (purls, component_ref, position, discriminator)
            ordinal = counts.get(key, 0)
            counts[key] = ordinal + 1
            if ordinal:
                discriminator = f"{discriminator}#{ordinal}"
        return build_record(
            source=source,
            producer=producer,
            kind=kind,
            discriminator=discriminator,
            purls=purls,
            component_ref=component_ref,
            assets=(asset,) if asset is not None else (),
            attributes=attributes or None,
            **fields,
        )

    def finish() -> List:
        """The component's records, plus its inventory record when it is
        a model, a dataset or an agent configuration that no occurrence
        or callstack named: the inventory the reports list must not lose
        a component only because the producer recorded no use of it."""
        if asset is not None and not records:
            attributes: Dict[str, Any] = {
                "bomPosition": position,
                "componentType": as_str(component.get("type")),
            }
            comp_name = as_str(component.get("name"))
            if comp_name:
                attributes["name"] = paths.redact(comp_name)
            if ai_properties:
                attributes["aiProperties"] = paths.redact(ai_properties)
            if "modelCard" in component:
                attributes["modelCardPresent"] = True
            licenses = component.get("licenses")
            if isinstance(licenses, list) and licenses:
                attributes["licenses"] = paths.redact(licenses)
            src_files = _property_texts(all_pairs, "internal:SrcFile")
            locations = ()
            if src_files:
                relative = paths.relative(src_files[0])
                if relative is not None:
                    locations = (EvidenceLocation(file=relative),)
            records.append(
                build_record(
                    source=source,
                    producer=producer,
                    kind="presence",
                    discriminator=stable_discriminator(component, paths),
                    purls=purls,
                    component_ref=component_ref,
                    assets=(asset,),
                    locations=locations,
                    attributes=attributes,
                    caveats=tuple(base_caveats),
                )
            )
        return records

    raw_occurrences = evidence.get("occurrences")
    if isinstance(raw_occurrences, list):
        occurrences = raw_occurrences
    elif raw_occurrences:
        # A truthy value of the wrong type is still usage evidence on the
        # component reading, so it stands as one record with no location.
        occurrences = [raw_occurrences]
    else:
        if raw_occurrences is not None and raw_occurrences != []:
            skipped.add("evidence.occurrences values are empty and became no record")
        occurrences = []

    declarations = _declaration_locations(component)
    if declarations:
        kept = [o for o in occurrences if not _is_declaration(o, declarations)]
        skipped.add(
            "evidence.occurrences entries name the manifest that declares the "
            "component, not a use, and became no record",
            len(occurrences) - len(kept),
        )
        occurrences = kept

    for occurrence in occurrences:
        if not isinstance(occurrence, dict):
            records.append(
                record(
                    "occurrence",
                    occurrence,
                    attributes={"occurrence": paths.redact(occurrence)},
                    caveats=tuple(base_caveats),
                )
            )
            continue
        location = as_str(occurrence.get("location")).strip()
        raw_line = occurrence.get("line")
        legacy = _LEGACY_LOCATION_RE.match(location) if raw_line is None else None
        if legacy:
            location, raw_line = legacy.group(1), int(legacy.group(2))
        file = paths.relative(location) if location else None
        line = as_line(raw_line)
        raw_symbol = occurrence.get("symbol")
        symbol = as_str(raw_symbol) or None
        attributes = {
            key: paths.redact(value)
            for key, value in occurrence.items()
            if key not in ("location", "line", "symbol")
        }
        # A line or symbol that no location carries (there is no location,
        # or the location cannot hold the value) stays in the attributes.
        if raw_line is not None and (file is None or line is None):
            attributes["line"] = raw_line
        if raw_symbol is not None and raw_symbol != "" and (file is None or symbol is None):
            attributes["symbol"] = paths.redact(raw_symbol)
        caveats = list(base_caveats)
        if location and file is None:
            caveats.append(paths.outside_root_caveat(1))
        records.append(
            record(
                "occurrence",
                occurrence,
                locations=(EvidenceLocation(file=file, line=line, method=symbol),)
                if file is not None
                else (),
                attributes=attributes,
                caveats=tuple(caveats),
            )
        )

    raw_callstack = evidence.get("callstack")
    if raw_callstack is None:
        return finish()
    if not raw_callstack:
        # A falsy callstack ({} or []) proves no usage on the component
        # reading either; it is counted, not dropped.
        skipped.add("evidence.callstack values are empty and became no record")
        return finish()
    if not isinstance(raw_callstack, dict):
        records.append(
            record(
                "callstack",
                raw_callstack,
                attributes={"callstack": paths.redact(raw_callstack)},
                caveats=tuple(base_caveats),
            )
        )
        return finish()
    raw_frames = raw_callstack.get("frames")
    if raw_frames is not None and not isinstance(raw_frames, list):
        # The callstack object itself is still truthy usage evidence, so
        # its record stands with no witness path and the loss counted.
        skipped.add("evidence.callstack frames values are not arrays and name no witness node")
        raw_frames = None
    nodes: List[EvidencePathNode] = []
    kept_frames: List[Any] = []
    left_out = 0
    for frame in as_list(raw_frames):
        if not isinstance(frame, dict):
            skipped.add("evidence.callstack frames are not JSON objects and name no witness node")
            kept_frames.append(paths.redact(frame))
            continue
        raw_file = frame.get("fullFilename")
        file = paths.relative(raw_file)
        if isinstance(raw_file, str) and raw_file.strip() and file is None:
            left_out += 1
        kept = {key: paths.redact(value) for key, value in frame.items()}
        if "fullFilename" in frame:
            kept["fullFilename"] = file
        kept_frames.append(kept)
        nodes.append(
            EvidencePathNode(
                file=file,
                line=as_line(frame.get("line")),
                method=as_str(frame.get("function")) or None,
                symbol=as_str(frame.get("module")) or as_str(frame.get("package")) or None,
            )
        )
    caveats = list(base_caveats)
    if left_out:
        caveats.append(paths.outside_root_caveat(left_out))
    other = {key: paths.redact(value) for key, value in raw_callstack.items() if key != "frames"}
    attributes = dict(other)
    if kept_frames:
        attributes["frames"] = kept_frames
    records.append(
        record(
            "callstack",
            raw_callstack,
            path=tuple(nodes),
            attributes=attributes,
            caveats=tuple(caveats),
        )
    )
    return finish()


def _annotation_record(
    annotation: Any,
    serial: Optional[str],
    producer: EvidenceProducer,
    source: str,
    paths: SourcePaths,
    base_caveats: List[EvidenceCaveat],
    skipped: SkipTally,
):
    """The record of one annotation, or ``None`` with the reason counted."""
    if not isinstance(annotation, dict):
        skipped.add("annotations entries are not JSON objects and became no record")
        return None
    raw_subjects = annotation.get("subjects")
    if raw_subjects is not None and not isinstance(raw_subjects, list):
        skipped.add("annotation subjects values are not arrays and name no subject")
    subjects = [s for s in as_list(raw_subjects) if isinstance(s, str)]
    attributes = {}
    annotator = annotation.get("annotator")
    if annotator is not None:
        attributes["annotator"] = paths.redact(annotator)
    if "subjects" in annotation:
        # The attributes spell the BOM's own serial number <bom>, the way
        # the record's id does, so a regenerated BOM (a fresh urn:uuid every
        # cdxgen run) writes the same record content; every other subject is
        # kept as given, and so is a subjects value that is not an array.
        attributes["subjects"] = paths.redact(
            _spelled_subjects(raw_subjects, serial)
            if isinstance(raw_subjects, list)
            else raw_subjects
        )
    properties = annotation.get("properties")
    if properties is not None and not isinstance(properties, list):
        skipped.add("annotation properties values are not arrays and name no property")
    elif isinstance(properties, list):
        attributes["properties"] = paths.redact(properties)
    text = annotation.get("text")
    if isinstance(text, str) and text:
        attributes["text"] = paths.redact(text)
    return build_record(
        source=source,
        producer=producer,
        kind="annotation",
        discriminator=stable_discriminator(_annotation_identity(annotation, serial), paths),
        purls=tuple(s for s in subjects if s.startswith("pkg:")),
        attributes=attributes or None,
        caveats=tuple(base_caveats),
    )


def _dedupe(caveats: List[EvidenceCaveat]) -> List[EvidenceCaveat]:
    out: List[EvidenceCaveat] = []
    for caveat in caveats:
        if caveat not in out:
            out.append(caveat)
    return out


__all__ = [
    "INTROSPECTION_BLOCKS",
    "PRODUCER_NAME",
    "extract",
]
