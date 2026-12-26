"""The evidence record: the Python model behind ``evidence.jsonl``.

One record is what a reachability producer said about one package, kept as
the producer gave it; nothing is inferred from advisory text and no record
carries a timestamp. The JSON Schema in this package's ``schemas/`` directory
is the source of truth for the shape, the dataclasses here mirror it, and a
test walks both so a property that exists in one but not the other fails.
``to_dict`` omits the optional fields that were never set, so a record
written back to JSON stays as small as the schema allows, and ``from_dict``
rejects unknown properties and missing required properties the way the
schema does; the fields the schema lists in ``required`` have no defaults
here, so a record that leaves one out does not read back as an empty one.

The id is stable across runs. It is ``ev-`` followed by the first 16 hex
digits of the SHA-256 digest over the canonical JSON (``sort_keys``, compact
separators) of the array

``["1", producer name, kind, [comparable subject purls sorted], [file,
line, method] of the first location, discriminator]``

where an absent line or method is ``null`` and a record with no locations
carries an empty array for the location part. A record with no locations
cannot be told apart from the same record of another project by its
location, so its id hashes the record's scope as well: the project token
and, in a workspace scan, the repository unit the project belongs to. The
array such a record digests is

``["1", producer name, kind, [comparable subject purls sorted], [], [unit,
project token], discriminator]``

with ``unit`` omitted when the scan ran one repository or a plain tree. The
id of every record that carries a location is unchanged by this: a
location names the file and line that make the record unique. Earlier
versions gave every location-less record of a project the same id and let
the store's collision suffixes tell them apart, which depended on the
order the records were written; the suffixes remain the last resort for
records whose identity parts and discriminator still agree.

The comparable form of a purl
is the one ``analysis_lib.purls.comparable_purl`` computes, so
qualifier-, case- and encoding-spelled variants of one purl share an id. The
discriminator is the producer's own stable object id when the report names
one, and otherwise the MD5 content hash of the report object the record was
built from; it keeps distinct objects that agree on everything else apart.

Sixteen hex digits can still collide, so the store gives every remaining
member of a colliding group a ``-2``, ``-3`` suffix in canonical-JSON order.
That rule is deterministic and documented in ``store.py``; the schema's id
pattern accepts the suffix.
"""

import functools
import hashlib
import json
from dataclasses import MISSING, dataclass, field, fields, is_dataclass
from typing import (
    Any,
    ClassVar,
    Dict,
    Iterable,
    List,
    NamedTuple,
    Optional,
    Self,
    Sequence,
    Tuple,
    Type,
    Union,
    get_args,
    get_origin,
    get_type_hints,
)

#: The record shape this package publishes and every record carries.
EVIDENCE_SCHEMA_VERSION = "1"

#: The id prefix and the digest length behind it.
ID_PREFIX = "ev-"
ID_DIGEST_HEX_LENGTH = 16

#: The most witness nodes a record's path may carry. A producer that gave
#: more has the first ones kept and the truncation recorded as a caveat.
MAX_PATH_NODES = 64

#: The record kinds, in the settled order the schema lists them. The first
#: seven plus ``no-path`` are the reachability producers' kinds; the next
#: four exist so later producers (binary analysis, BOM annotations, observed
#: runtime traces) fit without a schema change. ``weakness`` and
#: ``dangerous-api`` are a producer's own weakness candidates and its
#: reachable calls into dangerous APIs, which dosai reports; neither counts
#: as reached evidence.
KINDS = (
    "reached-flow",
    "usage",
    "callsite",
    "occurrence",
    "callstack",
    "entry-point",
    "exploit-chain",
    "sanitizer",
    "dead-code",
    "dependency",
    "no-path",
    "annotation",
    "presence",
    "introspection",
    "runtime-trace",
    "weakness",
    "dangerous-api",
)

#: Whether a record says something was observed or says it was not.
POLARITIES = ("positive", "negative")

#: The caveats a record or an analyzer entry may carry. ``record-skipped``
#: marks a producer object that could not become a record, ``minimal-api`` an entry point whose attribution the
#: producer itself may have misplaced, ``path-truncated`` a witness path
#: cut at :data:`MAX_PATH_NODES`, and ``location-outside-root`` a file the
#: producer named outside the scanned source root, which the record leaves
#: out rather than carry as an absolute path. Every kind states a
#: limitation of the analysis; how a run was configured is recorded in the
#: ``run`` object of its manifest analyzer entry instead.
CAVEAT_KINDS = (
    "budget",
    "timeout",
    "collapsed-edges",
    "unresolved-call-sites",
    "coverage-gap",
    "path-truncated",
    "minimal-api",
    "record-skipped",
    "location-outside-root",
    "attributed",
)


def comparable_purl(purl: str) -> str:
    """The comparable form of a purl, as the findings module defines it.

    The findings module is imported here rather than at module level so the
    two modules can import each other's names in either order as the
    consumers grow; the comparable form is one definition the whole code
    shares.
    """
    from analysis_lib.purls import comparable_purl as comparable

    return comparable(purl)


def _encode(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return value.to_dict()
    if isinstance(value, list):
        return [_encode(item) for item in value]
    return value


def _unwrap_optional(hint: Any) -> Any:
    if get_origin(hint) is Union:
        args = [arg for arg in get_args(hint) if arg is not type(None)]
        if len(args) == 1:
            return args[0]
    return hint


class _FieldPlan(NamedTuple):
    """How :meth:`_RecordObject.from_dict` reads one field of a record."""

    name: str
    json_key: str
    required: bool
    where: str
    is_list: bool
    record_class: Optional[Type["_RecordObject"]]


@functools.cache
def _field_plans(cls: Type["_RecordObject"]) -> Tuple[_FieldPlan, ...]:
    """The plans of every field of ``cls`` that reaches the JSON, in field
    order.

    Resolving the type hints of a class takes far longer than decoding one
    record, and a store can hold hundreds of thousands of records, so the
    hints are resolved once per class.
    """
    hints = get_type_hints(cls)
    plans = []
    for field_ in fields(cls):
        if field_.name in cls._TRANSIENT:
            continue
        inner = _unwrap_optional(hints[field_.name])
        is_list = get_origin(inner) is list
        if is_list:
            inner = get_args(inner)[0]
        is_record = isinstance(inner, type) and issubclass(inner, _RecordObject)
        plans.append(
            _FieldPlan(
                name=field_.name,
                json_key=cls._KEYS.get(field_.name, field_.name),
                required=field_.default is MISSING and field_.default_factory is MISSING,
                where=f"{cls.__name__}.{field_.name}",
                is_list=is_list,
                record_class=inner if is_record else None,
            )
        )
    return tuple(plans)


def _decode(value: Any, plan: _FieldPlan) -> Any:
    if plan.is_list:
        if not isinstance(value, list):
            raise ValueError(f"{plan.where} expects an array, got {type(value).__name__}")
        if plan.record_class is None:
            return list(value)
        return [plan.record_class.from_dict(item) for item in value]
    if plan.record_class is not None:
        return plan.record_class.from_dict(value)
    return value


@dataclass
class _RecordObject:
    """Shared to_dict and from_dict behaviour for the evidence objects.

    ``_KEYS`` maps a dataclass field name to its JSON property name where
    the two differ; a field absent from the map keeps its name. to_dict
    writes every field whose value is not None, which is how unset optional
    fields stay out of the JSON. from_dict resolves each field's type hint,
    so nested objects decode themselves and a malformed array or object is
    named precisely.
    """

    _KEYS: ClassVar[Dict[str, str]] = {}
    #: Dataclass fields that never reach the JSON: values the store keeps in
    #: its own columns (the discriminator a record's id was hashed from, the
    #: record's place inside its artifact). The schema is the JSON contract,
    #: and a record written back to JSON stays exactly the producer's words.
    _TRANSIENT: ClassVar[frozenset] = frozenset()

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for field_ in fields(self):
            if field_.name in self._TRANSIENT:
                continue
            value = getattr(self, field_.name)
            if value is None:
                continue
            out[self._KEYS.get(field_.name, field_.name)] = _encode(value)
        return out

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Self:
        if not isinstance(data, dict):
            raise ValueError(f"{cls.__name__} expects a JSON object, got {type(data).__name__}")
        plans = _field_plans(cls)
        unknown = sorted(set(data).difference(plan.json_key for plan in plans))
        if unknown:
            raise ValueError(f"unknown properties for {cls.__name__}: {', '.join(unknown)}")
        missing = sorted(
            plan.json_key for plan in plans if plan.required and plan.json_key not in data
        )
        if missing:
            raise ValueError(
                f"missing required properties for {cls.__name__}: {', '.join(missing)}"
            )
        kwargs = {
            plan.name: _decode(data[plan.json_key], plan)
            for plan in plans
            if plan.json_key in data
        }
        return cls(**kwargs)


@dataclass
class EvidenceProducer(_RecordObject):
    """The tool that produced the record, named as it names itself.

    ``report_schema_version`` is the report's own version field, the
    shape-implied version when the report carries none but has one, and the
    literal string ``unknown`` when nothing implies one.
    """

    name: str
    version: str
    report_schema_version: str

    _KEYS: ClassVar[Dict[str, str]] = {"report_schema_version": "reportSchemaVersion"}


@dataclass
class EvidenceAsset(_RecordObject):
    """One asset a record is about: the same fields the finding schema's
    asset definition carries. The identity is the canonical string
    analysis_lib.findings.assets builds."""

    type: str = ""
    identity: str = ""
    ref: Optional[str] = None


@dataclass
class EvidenceSubject(_RecordObject):
    """What the record is about: the package purls, the BOM component
    ``bom-ref`` when the adapter resolved one, and the assets the record is
    about when its subject is not a package."""

    purls: List[str] = field(default_factory=list)
    component_ref: Optional[str] = None
    assets: Optional[List[EvidenceAsset]] = None

    _KEYS: ClassVar[Dict[str, str]] = {"component_ref": "componentRef"}


@dataclass
class EvidenceLocation(_RecordObject):
    """One place the evidence lives, relative to the scanned source root
    with forward slashes."""

    file: str
    line: Optional[int] = None
    method: Optional[str] = None


@dataclass
class EvidencePathNode(_RecordObject):
    """One witness node on a path: the frames the producer walked, kept in
    its order."""

    file: Optional[str] = None
    line: Optional[int] = None
    method: Optional[str] = None
    symbol: Optional[str] = None


@dataclass
class EvidenceCaveat(_RecordObject):
    """One thing a reader of the record should discount or know: a budget
    the producer hit, a schema that drifted, a path that was cut."""

    kind: str
    detail: str


@dataclass
class Evidence(_RecordObject):
    """One record of ``evidence.jsonl``. Everything a producer stated about
    the object is kept as given: the confidence string it used, the
    attributes it attached, the witness path it walked."""

    schema_version: str
    id: str
    producer: EvidenceProducer
    kind: str
    polarity: str
    subject: EvidenceSubject
    source: str
    locations: List[EvidenceLocation]
    caveats: List[EvidenceCaveat]
    path: Optional[List[EvidencePathNode]] = None
    confidence: Optional[str] = None
    attributes: Optional[Dict[str, Any]] = None
    #: The discriminator the id was hashed from, and the place of the record
    #: inside its artifact, as the store's columns carry them. Neither is a
    #: property of the record's JSON.
    discriminator: Optional[str] = None
    place: Optional[str] = None

    _KEYS: ClassVar[Dict[str, str]] = {"schema_version": "schemaVersion"}
    _TRANSIENT: ClassVar[frozenset] = frozenset({"discriminator", "place"})

    def __eq__(self, other: Any) -> bool:
        # Equality is the record's JSON contract, not the dataclass's
        # fields: the store's transient columns (the discriminator, the
        # place) never make two records of the same JSON different.
        return isinstance(other, Evidence) and self.to_dict() == other.to_dict()

    def __ne__(self, other: Any) -> bool:
        return not self.__eq__(other)


def record_id(
    producer_name: str,
    kind: str,
    purls: Iterable[str],
    first_location: Optional[EvidenceLocation],
    discriminator: str,
    scope: Optional[Sequence[Optional[str]]] = None,
) -> str:
    """The record id, reproducible from the identity parts alone.

    ``purls`` are compared and sorted before hashing, so spelling variants
    of one purl do not split ids. ``first_location`` is the record's first
    location when it has one and ``None`` when it does not. ``scope`` is
    the record's project as ``(unit, project type, project token)``, each
    None where the layout names none (the unit of a scan that ran no
    units). It is hashed for a record with no location, as an object keyed
    by the three names so no two scopes spell the same payload, and ignored
    for a record with a location, whose location already makes it unique.
    A record with no location and no scope digests the array earlier
    versions digested, so its id is the bare id of its identity parts.
    """
    subject = sorted(comparable_purl(purl) for purl in purls)
    if first_location is None and scope:
        if len(scope) != 3:
            raise ValueError("scope is (unit, project type, project token)")
        unit, project_type, token = (None if item is None else str(item) for item in scope)
        payload = json.dumps(
            [
                EVIDENCE_SCHEMA_VERSION,
                producer_name,
                kind,
                subject,
                [],
                {"unit": unit, "type": project_type, "token": token},
                discriminator,
            ],
            sort_keys=True,
            separators=(",", ":"),
        )
    elif first_location is None:
        payload = json.dumps(
            [EVIDENCE_SCHEMA_VERSION, producer_name, kind, subject, [], discriminator],
            sort_keys=True,
            separators=(",", ":"),
        )
    else:
        # A located record digests the same array earlier versions digested:
        # its id is unchanged by the scope rule.
        payload = json.dumps(
            [
                EVIDENCE_SCHEMA_VERSION,
                producer_name,
                kind,
                subject,
                [first_location.file, first_location.line, first_location.method],
                discriminator,
            ],
            sort_keys=True,
            separators=(",", ":"),
        )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return ID_PREFIX + digest[:ID_DIGEST_HEX_LENGTH]


def content_discriminator(obj: Any) -> str:
    """The MD5 content hash of a report object, over its canonical JSON.

    This is the discriminator a record uses when the report names no stable
    object id of its own; the rule matches the flow identity hash the
    reachability engine has always applied to dedupe flows.
    """
    return hashlib.md5(
        json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def scoped_id(
    record: "Evidence",
    unit: Optional[str],
    project_type: Optional[str],
    token: Optional[str],
) -> str:
    """The id a record with no location carries for the project ``(unit,
    project type, token)`` names. The same identity parts and discriminator
    under another project give another id, so two projects' records never
    share one; a token repeats across project types, so the type is part
    of the project. A scope that names nothing gives the bare id."""
    scope = (unit or None, project_type or None, token or None)
    return record_id(
        record.producer.name,
        record.kind,
        record.subject.purls,
        None,
        record.discriminator or "",
        scope=scope if any(scope) else None,
    )


def apply_scope(records: Iterable["Evidence"], place_of) -> Iterable["Evidence"]:
    """Give every location-less record the id its project names.

    ``place_of`` maps a record's ``source`` (the report path the record was
    read from) to the ``(layout directory, unit, project type, token)``
    tuple the scan directory's layout spells there, or None when the source
    names no place in the layout. A record with no location cannot be told
    apart from the same record of another project by its identity parts, so
    its id hashes the unit, the project type and the project token of the
    project the report belongs to. A record with a location keeps its id: the location already
    makes it unique. A record whose source names no place in the layout
    keeps the bare id of the identity parts, and the store's collision
    suffixes remain the last resort. The ids are a pure function of the
    record and its project, so a rebuild gives the same ids.

    This is the one place ids are set from the project: the callers are the
    scan's store build and ``depscan store rebuild``, which must agree.
    """
    for record in records:
        if record.locations:
            continue
        place = place_of(record.source or "")
        if not place:
            continue
        _layout, unit, project_type, token = place
        record.id = scoped_id(record, unit, project_type, token)
    return records


__all__ = [
    "CAVEAT_KINDS",
    "EVIDENCE_SCHEMA_VERSION",
    "Evidence",
    "EvidenceAsset",
    "EvidenceCaveat",
    "EvidenceLocation",
    "EvidencePathNode",
    "EvidenceProducer",
    "EvidenceSubject",
    "ID_DIGEST_HEX_LENGTH",
    "ID_PREFIX",
    "KINDS",
    "MAX_PATH_NODES",
    "POLARITIES",
    "apply_scope",
    "comparable_purl",
    "content_discriminator",
    "record_id",
    "scoped_id",
]
