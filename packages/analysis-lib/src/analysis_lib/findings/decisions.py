"""The decisions file: triage decisions, the baseline and the gate.

One file per repository, ``.depscan/decisions.toml``, holds three kinds of
statement people make about findings: triage decisions keyed by finding or
advisory and package, the baseline that marks every finding new or existing,
and the expectations the gate evaluates. This module is the one loader, the
one selector grammar and the one evaluator for that file, shared by the scan
pipeline, ``depscan report``, ``depscan triage`` and the ``get_decisions``
server tool, so a decision reads the same everywhere and the CI line and the
file are one language.

Matching uses the finding identities the scan already carries: ``dsf1``
fingerprints for findings and ``comparable_purl`` with the version handling
the purl parsing gives for components. Nothing here invents a second scheme.
The JSON Schema ``depscan-decisions`` is the contract for the parsed file;
:func:`load_decisions` refuses a file that breaks it, naming the key, the
line and the valid values, the way a configuration error is reported.

The gate evaluation reads the findings document and the manifest stages of
one scan directory and produces the ``depscan-expectations`` document. It
never changes a finding: triage decisions are applied to findings by
:func:`apply_triage` before the gate runs, and suppressed findings stay in
the findings document with their triage state.
"""

import difflib
import hashlib
import json
import os
import re
import tomllib
from dataclasses import dataclass, field
from datetime import date, datetime, time, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from analysis_lib import analyzers as analyzers_lib
from analysis_lib import crypto_versions
from analysis_lib.config import LANG_PKG_TYPES
from analysis_lib.findings.fingerprint import normalise_purl, normalise_rule
from analysis_lib.findings.placement import (
    Placement,
    placement_matches,
    selectors_need_placement,
)
from analysis_lib.findings.schemas import (
    FORMAT_CHECKER,
    _registry as _schema_registry,
    load_schema,
    schema_text,
    validation_errors,
)
from analysis_lib.purls import comparable_purl, folded_purl
from analysis_lib.vex.status import vex_status
from analysis_lib.helpers import vers_scheme_for_purl

#: The published name of the decisions file schema.
DECISIONS_SCHEMA = "depscan-decisions"

#: The findings document inside a scan directory.
FINDINGS_FILE = "depscan.findings.json"

# The enums come from the published schema, so the code and the contract
# cannot drift apart. The schema lists the severities, grades and
# confidences most severe (or most confident) first, the order the floors
# compare in.
_PROPERTIES = load_schema(DECISIONS_SCHEMA)["properties"]
_TRIAGE_KEYS = _PROPERTIES["triage"]["items"]["properties"]
_EXPECT_KEYS = _PROPERTIES["expect"]["items"]["properties"]

#: The triage states of the CycloneDX 1.7 vocabulary.
TRIAGE_STATES = tuple(_TRIAGE_KEYS["state"]["enum"])

#: The states that suppress a finding from the gate. ``in_triage`` and
#: ``exploitable`` never suppress; ``resolved_with_pedigree`` is kept out of
#: this tuple until the maintainer confirms it belongs with ``resolved``,
#: because a pedigree that is not verified is not a shipped fix.
SUPPRESSING_STATES = ("not_affected", "false_positive", "resolved")

#: The CycloneDX 1.7 impact analysis justifications.
JUSTIFICATIONS = tuple(_TRIAGE_KEYS["justification"]["enum"])

#: The CycloneDX 1.7 responses.
RESPONSES = tuple(_TRIAGE_KEYS["responses"]["items"]["enum"])

#: CycloneDX severity names, most severe first, for the severity floor.
SEVERITY_ORDER = tuple(_EXPECT_KEYS["severity"]["enum"])

#: The exploitability grades, most severe first, for the grade floor.
GRADE_ORDER = tuple(_EXPECT_KEYS["grade"]["enum"])

#: The producer confidences, most confident first, for the confidence floor.
CONFIDENCE_ORDER = tuple(_EXPECT_KEYS["confidence"]["enum"])

#: The capabilities a ``[[require]]`` entry can name: the ones a scan stage
#: records in the manifest when it assessed them.
REQUIRE_CAPABILITIES = tuple(_PROPERTIES["require"]["items"]["properties"]["capability"]["enum"])

#: The reach axis values each reach selector matches, as the selector
#: table declares them. A reach assessed as ``unknown`` (analyzers ran, the
#: package was not observed) matches none, because an unobserved package is
#: not a refuted one.
REACH_SELECTOR_VALUES = {
    name: frozenset(values)
    for name, values in analyzers_lib.selector_key("reach").match.classes.items()  # type: ignore[union-attr]
}

#: The barrier axis values each barrier selector matches, as the selector
#: table declares them.
BARRIER_SELECTOR_VALUES = {
    name: frozenset(values)
    for name, values in analyzers_lib.selector_key("barrier").match.classes.items()  # type: ignore[union-attr]
}

#: Severities that may appear as a ``max_severity`` ceiling (``unknown`` is
#: never matched by a ceiling because an unrated finding is not low impact).
MAX_SEVERITY_ORDER = analyzers_lib.selector_key("max_severity").values  # type: ignore[union-attr]


def boolean_selector_keys() -> frozenset:
    """Selector keys whose value is a boolean in TOML, YAML and
    ``key=true|false``: the boolean keys of the registry's selector table,
    read from the table on every call."""
    return frozenset(key.name for key in analyzers_lib.SELECTOR_KEYS if key.type == "boolean")


def list_selector_keys() -> Dict[str, Tuple[str, str]]:
    """The selector keys whose value is a list the grammar spells with the
    key's ``list_separator``, with that separator and the item type: the
    array keys of the table, read from the table on every call."""
    return {
        key.name: (key.list_separator or "|", key.item_type)
        for key in analyzers_lib.SELECTOR_KEYS
        if key.type == "array"
    }


def selector_keys() -> Tuple[str, ...]:
    """The selector keys of an expect entry, the --fail-on grammar and focus
    rules, in the order the registry's selector table publishes them, read
    from the table on every call. ``version_range`` narrows ``purl`` and is
    not a selector on its own. ``unit`` and ``project`` select by where a
    finding lives in a workspace (see :mod:`analysis_lib.findings.placement`).
    There are no exploit-likelihood selectors: the vulnerability database
    carries neither a KEV flag nor an EPSS score, and a selector nothing can
    satisfy would only ever read as a silent clean result."""
    return analyzers_lib.gate_selector_keys()


def __getattr__(name: str) -> Any:
    """``SELECTOR_KEYS``, ``BOOLEAN_SELECTOR_KEYS`` and
    ``LIST_SELECTOR_KEYS``, derived from the registry's selector table when
    they are read rather than captured when this module loads."""
    if name == "SELECTOR_KEYS":
        return selector_keys()
    if name == "BOOLEAN_SELECTOR_KEYS":
        return boolean_selector_keys()
    if name == "LIST_SELECTOR_KEYS":
        return list_selector_keys()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


#: The selector table the shipped registry publishes, captured here so a
#: test or a caller that extends the table gets the decisions entries
#: checked against the schema that table generates, not against the shipped
#: file.
_SHIPPED_SELECTOR_TABLE = analyzers_lib.SELECTOR_KEYS

#: Why ``focus`` is refused wherever a gate reads selectors. The focus set
#: is capped, so whether a finding is in it depends on the cap and on every
#: other finding; a gate over it would pass or fail when the cap changed.
FOCUS_SELECTOR_REFUSAL = (
    "focus is a query-only selector (depscan query --focus, the get_focus tool): the focus "
    "set is capped, so a gate over it would pass or fail with the cap and with the other "
    "findings of the scan; select the facts the focus rules select on instead, for example "
    "grade=high or known_exploits=true"
)

#: The ``--checks`` names no stage assesses yet in the shipped analyzer
#: registry: the checks none of whose analyzers is implemented. A
#: requirement on one of them could never pass, so the loader refuses it
#: with that reason. :func:`requirement_capabilities` gives the same split
#: for the registry in use when it is called.
UNASSESSED_CAPABILITIES = analyzers_lib.REGISTRY.unassessed_checks()

#: The selector keys v7 removed, with the selector to use instead. A file or
#: an expression that still names one is refused with this advice rather
#: than with the generic list of valid keys.
REMOVED_SELECTOR_KEYS = {
    "kev": "known_exploits",
    "epss": "known_exploits",
}


def removed_selector_message(key: str) -> str:
    """Why a removed selector key is refused, and what to write instead."""
    return (
        f"{key} was removed in dep-scan v7: the vulnerability database carries no "
        f"KEV flag or EPSS score; select on {REMOVED_SELECTOR_KEYS[key]} instead"
    )


def requirement_capabilities(
    registry: Optional[analyzers_lib.Registry] = None,
) -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
    """The capabilities a ``[[require]]`` entry may name and the ones it is
    refused for, for ``registry`` (the one
    :func:`analysis_lib.analyzers.default` returns now when None): the
    checks some implemented analyzer serves, and the checks none does.
    """
    registry = registry if registry is not None else analyzers_lib.default()
    if registry is analyzers_lib.REGISTRY:
        return REQUIRE_CAPABILITIES, UNASSESSED_CAPABILITIES
    return registry.implemented_checks(), registry.unassessed_checks()


def _decisions_schema_errors(document: Dict[str, Any]) -> List[Any]:
    """The schema violations of a decisions document, against the
    published schema for the shipped registry and selector table, and
    against the schema the registry generates for any other (its
    ``require.capability`` enum and its selector grammar)."""
    registry = analyzers_lib.default()
    shipped_table = analyzers_lib.SELECTOR_KEYS is _SHIPPED_SELECTOR_TABLE
    if registry is analyzers_lib.REGISTRY and shipped_table:
        return validation_errors(DECISIONS_SCHEMA, document)
    from jsonschema import Draft202012Validator

    text = schema_text(f"{DECISIONS_SCHEMA}.schema.json")
    if not shipped_table:
        # An extended selector table gets the grammar it generates: the
        # probe keys a test or a caller adds are checked by the schema that
        # carries them.
        text = analyzers_lib.selectors_schema_text(text, "decisions-expect")
    schema = json.loads(analyzers_lib.decisions_schema_text(text, registry))
    validator = Draft202012Validator(
        schema, registry=_schema_registry(), format_checker=FORMAT_CHECKER
    )
    return sorted(validator.iter_errors(document), key=lambda e: [str(p) for p in e.path])


#: The finding categories an advisory selects: a malware advisory is still
#: an advisory id matched against a package.
ADVISORY_CATEGORIES = ("vulnerability", "malware")


class DecisionsError(ValueError):
    """A decisions file, a VEX input or a baseline reference was refused.

    The message names every problem, each with its key, its 1-based line in
    the file and, for a constrained value, the valid values. A caller shows
    the message as it stands; nothing needs to be assembled from the
    attributes.
    """


class BaselineError(DecisionsError):
    """A baseline reference could not be read or its digest did not match.

    The scan stops with this reason instead of turning every finding into a
    new one.
    """


@dataclass
class TriageEntry:
    """One triage decision: a selector plus the CycloneDX analysis values
    and the people in the decision."""

    index: int
    state: str
    finding: Optional[str] = None
    advisory: Optional[str] = None
    purl: Optional[str] = None
    version_range: Optional[str] = None
    justification: Optional[str] = None
    responses: List[str] = field(default_factory=list)
    detail: Optional[str] = None
    author: Optional[str] = None
    approver: Optional[str] = None
    proposed_by: Optional[str] = None
    created: Optional[str] = None
    expires: Optional[str] = None
    #: Who owns working the finding (the accountable person or team,
    #: distinct from the author who recorded the decision).
    owner: Optional[str] = None
    #: The mitigation in place or planned while the finding stands, in
    #: plain words: isolation, a compensating control, a refresh plan.
    mitigation: Optional[str] = None
    #: When the work this decision accepts or schedules is due. Unlike
    #: ``expires``, which ends the decision, ``due`` is a deadline on a
    #: decision that stays live until it is worked.
    due: Optional[str] = None
    #: Where the entry came from: the decisions file, or the name of the VEX
    #: document it was loaded from.
    source: str = "decisions file"

    @property
    def is_proposal(self) -> bool:
        """Whether this entry is a proposal: it has ``proposed_by`` and no
        ``approver``. An ``author`` alone never approves a proposal."""
        return bool(self.proposed_by) and not self.approver

    @property
    def suppresses(self) -> bool:
        """Whether a live entry with this state suppresses findings from the
        gate."""
        return self.state in SUPPRESSING_STATES

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        """Whether this entry's expiry has passed. An expired entry
        suppresses nothing and states nothing; readers of a saved triage
        object ask this before they apply what it says."""
        return is_expired(self.expires, now)

    @property
    def handle(self) -> str:
        """The entry's handle; see :func:`entry_handle`."""
        return entry_handle(self)

    def _present(self, keys: Sequence[str]) -> Dict[str, Any]:
        return {key: getattr(self, key) for key in keys if getattr(self, key)}

    def selector_document(self) -> Dict[str, Any]:
        """The selector as the file carries it, for reports and listings."""
        return self._present(("finding", "advisory", "purl", "version_range"))

    def to_triage_document(self) -> Dict[str, Any]:
        """The triage object this decision writes into a finding, the shape
        the finding schema's triage object publishes. ``created`` travels
        with the rest, so a reader of the saved scan can say when the
        decision was made and when its expiry ends it."""
        return {"state": self.state} | self._present(
            (
                "justification",
                "responses",
                "detail",
                "author",
                "approver",
                "proposed_by",
                "created",
                "expires",
                "owner",
                "mitigation",
                "due",
            )
        )

    @classmethod
    def from_triage_document(
        cls, document: Dict[str, Any], *, index: int = 0, source: str = "saved decision"
    ) -> "TriageEntry":
        """The decision a finding's saved ``triage`` object speaks for.

        A saved scan carries the decisions its scan applied as triage
        objects: the state, the analysis values, the people, the date the
        decision was made and its expiry. Readers that turn a saved finding
        into a VEX statement use this so a statement written from the saved
        scan is the decision the scan recorded, not the evidence table's
        guess; an object older than this version carries no ``created``,
        and the statement then names the person without a date."""
        return cls(
            index=index,
            state=str(document.get("state") or "in_triage"),
            justification=(
                str(document["justification"]) if document.get("justification") else None
            ),
            responses=[str(value) for value in document.get("responses") or []],
            detail=str(document["detail"]) if document.get("detail") else None,
            author=str(document["author"]) if document.get("author") else None,
            approver=str(document["approver"]) if document.get("approver") else None,
            proposed_by=(str(document["proposed_by"]) if document.get("proposed_by") else None),
            created=str(document["created"]) if document.get("created") else None,
            expires=str(document["expires"]) if document.get("expires") else None,
            owner=str(document["owner"]) if document.get("owner") else None,
            mitigation=str(document["mitigation"]) if document.get("mitigation") else None,
            due=str(document["due"]) if document.get("due") else None,
            source=source,
        )

    def describe(self) -> str:
        """A one-line description of the selector, for messages."""
        if self.finding:
            return f"finding {self.finding}"
        parts = [f"advisory {self.advisory}", f"purl {self.purl}"]
        if self.version_range:
            parts.append(f"range {self.version_range}")
        return ", ".join(parts)


@dataclass
class ExpectEntry:
    """One expectation the gate evaluates: selectors combined with AND, and
    the action to take when they match."""

    id: str
    action: str
    selectors: Dict[str, Any] = field(default_factory=dict)
    description: Optional[str] = None


@dataclass
class RequireEntry:
    """One capability that must have been assessed, optionally for one
    project type."""

    capability: str
    id: str = ""
    description: Optional[str] = None
    project_type: Optional[str] = None

    def __post_init__(self):
        if not self.id:
            self.id = require_id(self.capability, self.project_type)


def require_id(capability: str, project_type: Optional[str] = None) -> str:
    """The id a require entry without one takes: ``require-<capability>``,
    with ``-<project type>`` when it names one."""
    return f"require-{capability}-{project_type}" if project_type else f"require-{capability}"


#: Project type names dep-scan and cdxgen are known to accept, without
#: trailing version digits, beside the keys of
#: :data:`analysis_lib.config.LANG_PKG_TYPES`. cdxgen owns the full list and
#: extends it between releases, so a name missing here is a reason to warn,
#: never to refuse a file.
_OTHER_PROJECT_TYPES = """
    aab actions agentic agentic-cli ai-authorship ai-cli ai-codegen ai-provenance
    ai-skill ai-tools aicode android apk asar bazel binary blint bom bom-dir bun
    bundler c c++ cabal cargo cargo-cache cargo-index carton caxa charts
    chrome-extension chrome-extensions chromium-extension chromium-extensions clj
    cloudbuild cmake cocoa cocoapods collider composer conan conda container
    containerfile cpan cpanfile cran crystal csproj darwin deno docker
    docker-compose dockerfile dotnet-framework dune dynamic ear edn electron
    electron-asar elm erlang f# flake flutter fs fsharp fsproj gemspec gems
    gleam gomod gopkg gradle gradle-cache gradle-index hardware hatch hbom helm
    helm-index helm-repo hex hmiproj hpi ide ide-extension ide-extensions image
    ios ipados jar java julia kt kubernetes kustomize leiningen linux lua
    luarocks mac macos maven maven-cache maven-core maven-index mcp meson mill
    miniconda mix mojo mvn netcore nim nimble nix nixos node objective-c ocaml
    oci oci-dir opam openshift opentofu openvsx operator os osquery pdm perl
    pip pixi plcproj pnpm podman poetry pub py pyenv pypi quarkus r rb rebar
    renv rootfs rs rubygems rush rust-lang rye sbt sbt-cache sbt-index
    scala-cli shards skaffold skill skills sln spack stack stackage svelte
    sveltekit swarm swift swiftpm tekton terraform tf trace ts tsproj tsx tvos
    twincat typescript universal uv vb vbnet vbproj vcpkg visionos
    visualbasic vscode vscode-extension vscode-extensions vsix war watchos
    windows wordpress yaml-manifest yarn zig zon
""".split()

_KNOWN_PROJECT_TYPES = frozenset(LANG_PKG_TYPES) | frozenset(_OTHER_PROJECT_TYPES)


def unknown_project_type_note(project_type: Optional[str]) -> Optional[str]:
    """What to say about a ``project_type`` no known name matches, with the
    closest known names, or None for a known one. A trailing version, as in
    ``java21`` or ``dotnet9``, is read as part of a known name."""
    if project_type is None:
        return None
    name = str(project_type)
    if name in _KNOWN_PROJECT_TYPES or name.rstrip("0123456789.") in _KNOWN_PROJECT_TYPES:
        return None
    close = difflib.get_close_matches(name.lower(), sorted(_KNOWN_PROJECT_TYPES), n=3)
    note = f"'{name}' is not a project type dep-scan knows"
    if close:
        note += f"; the closest known names are {', '.join(close)}"
    return note


def entry_handle(entry: TriageEntry) -> str:
    """The stable handle of a triage entry: ``tr-`` and the first ten hex
    digits of the SHA-256 of its canonical selector, with ``proposed_by``
    added for a proposal.

    The handle does not move when other entries are added or removed, so a
    command given a handle acts on the entry that was listed. Two live
    entries with the same selector share a handle; a command that edits by
    handle refuses one that names more than one entry.
    """
    canonical = {key: str(value).strip() for key, value in entry.selector_document().items()}
    if entry.finding:
        canonical["finding"] = canonical["finding"].lower()
    if entry.advisory:
        canonical["advisory"] = alias_map_key(canonical["advisory"])
    if entry.purl:
        canonical["purl"] = _identity_with_version(canonical["purl"])
    if entry.is_proposal:
        canonical["proposed_by"] = str(entry.proposed_by)
    payload = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
    return "tr-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:10]


@dataclass
class BaselineSpec:
    """The baseline reference: a scan directory or a findings file, relative
    to the decisions file when it came from there."""

    scan: str
    digest: Optional[str] = None


@dataclass
class Decisions:
    """The loaded decisions: the triage entries, the baseline and the gate."""

    triage: List[TriageEntry] = field(default_factory=list)
    expects: List[ExpectEntry] = field(default_factory=list)
    requires: List[RequireEntry] = field(default_factory=list)
    baseline: Optional[BaselineSpec] = None
    #: The file the decisions were loaded from, None for a document built
    #: from command-line options only.
    path: Optional[str] = None
    #: The SHA-256 hex digest of that file.
    digest: Optional[str] = None
    #: What selected the file: default, option, environment, project-config
    #: or user-config.
    selected_by: str = "default"
    #: Whether the file wrote an ``expect`` or ``require`` key, even an empty
    #: one. ``expect = []`` is how a file says it has no gate and does not
    #: want the scan profile's default either.
    gate_declared: bool = False
    #: What the reader should know about the file that does not refuse it,
    #: such as a ``project_type`` that no known name matches.
    warnings: List[str] = field(default_factory=list)

    @property
    def replaces_default_gate(self) -> bool:
        """Whether the file is the run's gate policy, so the scan profile's
        default gate does not apply: it holds a gate entry or declares an
        empty gate. A file of triage decisions or a baseline alone is not."""
        return self.has_gate or self.gate_declared

    @property
    def has_gate(self) -> bool:
        """Whether a gate would run: any expectation or requirement exists."""
        return bool(self.expects or self.requires)

    @property
    def has_decisions(self) -> bool:
        """Whether anything would change or be checked: any triage entry, a
        baseline or a gate."""
        return bool(self.triage or self.baseline or self.has_gate)


def parse_rfc3339(value: str) -> Optional[datetime]:
    """Parse an RFC 3339 date-time; a naive value is read as UTC."""
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def to_utc_timestamp(value: Any) -> Optional[str]:
    """A date-time as RFC 3339 UTC with the ``Z`` suffix, whatever shape a
    document gave it: an offset is converted to UTC, a zone-less time is
    read as UTC and a date without a time as midnight UTC. None when the
    value does not parse, so a reader leaves the date out rather than
    carrying a value the writers would refuse."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if len(text) > 10 and text[10] in " t":
        text = text[:10] + "T" + text[11:]
    parsed = parse_rfc3339(text)
    if parsed is None:
        return None
    utc = parsed.astimezone(timezone.utc)
    if utc.microsecond:
        fraction = f"{utc.microsecond:06d}".rstrip("0")
        return utc.strftime("%Y-%m-%dT%H:%M:%S") + "." + fraction + "Z"
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def is_expired(expires: Optional[str], now: Optional[datetime] = None) -> bool:
    """Whether the expiry date-time is in the past. A value that cannot be
    parsed never counts as expired; the schema refuses it at load time."""
    if not expires:
        return False
    parsed = parse_rfc3339(expires)
    if parsed is None:
        return False
    return parsed < (now or datetime.now(timezone.utc))


# --- loading ----------------------------------------------------------------------


_HEADER = re.compile(r"^\s*\[\[?\s*([A-Za-z0-9_-]+)\s*\]\]?")
_MULTILINE_DELIMITERS = ('"""', "'''")
_VERS_EXAMPLE = "for example vers:npm/>=4.17.0|<4.17.21"
_DATE_HINT = (
    'write it as a quoted RFC 3339 date-time with an offset, for example "2026-12-31T00:00:00Z"'
)

#: A problem found in the document: its path and the message without the
#: line, which is added when the problems are reported.
Problem = Tuple[Tuple[Any, ...], str]


def _code_lines(lines: Sequence[str]) -> List[bool]:
    """For each line, whether it starts outside a multi-line string, so a
    header or key written inside a string body is never read as one."""
    flags = []
    delimiter: Optional[str] = None
    for line in lines:
        flags.append(delimiter is None)
        if delimiter is None and line.lstrip().startswith("#"):
            continue
        position = 0
        while True:
            if delimiter is None:
                found = [(line.find(d, position), d) for d in _MULTILINE_DELIMITERS]
                found = [item for item in found if item[0] != -1]
                if not found:
                    break
                index, delimiter = min(found)
            else:
                index = line.find(delimiter, position)
                if index == -1:
                    break
                delimiter = None
            position = index + 3
    return flags


def _line_for_path(text: str, path: Sequence[Any]) -> Optional[int]:
    """The 1-based line a document path is written on.

    ``("triage", 2, "state")`` is the ``state`` key of the third
    ``[[triage]]`` entry and ``("baseline", "digest")`` the ``digest`` key of
    the ``[baseline]`` table. A key that appears on no line of its table, a
    missing required key among them, reports the table's header line. An
    array written inline (``triage = [{...}]``) reports the line of its key.
    """
    if not path:
        return 1
    lines = text.splitlines()
    code = _code_lines(lines)
    name = str(path[0])
    headers: List[int] = []
    tables: List[int] = []
    for index, line in enumerate(lines):
        match = _HEADER.match(line) if code[index] else None
        if match:
            tables.append(index)
            if match.group(1) == name:
                headers.append(index)
    rest = list(path[1:])
    if headers:
        occurrence = rest.pop(0) if rest and isinstance(rest[0], int) else 0
        if occurrence >= len(headers):
            return None
        start = headers[occurrence]
        end = min((line for line in tables if line > start), default=len(lines))
    else:
        start, end, rest = 0, min(tables, default=len(lines)), [name]
    if rest and isinstance(rest[0], str):
        key_line = re.compile(rf"^\s*{re.escape(rest[0])}\s*=")
        for index in range(start, end):
            if code[index] and key_line.match(lines[index]):
                return index + 1
        if not headers:
            return None
    return start + 1


def _selector_problem(entry: Any) -> str:
    """Why a triage entry's selector is refused: it needs ``finding``, or
    ``advisory`` with ``purl``, and never both."""
    keys = set(entry) if isinstance(entry, dict) else set()
    if "finding" in keys and keys & {"advisory", "purl"}:
        return "takes finding, or advisory with purl, not both"
    if "advisory" in keys:
        return "an advisory selector needs purl"
    if "purl" in keys:
        return "a purl selector needs advisory"
    return "needs a selector: finding, or advisory with purl"


def _schema_problems(document: Dict[str, Any]) -> List[Tuple[Tuple[Any, ...], str, List[Any]]]:
    """Every schema violation as its path, its message with the valid values,
    and the path whose line reports it."""
    errors = _decisions_schema_errors(document)
    typed = {tuple(error.path) for error in errors if error.validator == "type"}
    problems = []
    for error in errors:
        path = tuple(error.path)
        line_path = list(path)
        valid = [str(value) for value in (error.schema.get("enum") or [])]
        if error.validator == "enum":
            if path in typed:
                continue
            message = f"{error.instance!r} is not a valid value"
        elif error.validator == "oneOf" and path[:1] == ("triage",):
            message = _selector_problem(error.instance)
        elif error.validator == "anyOf" and path[:1] == ("expect",):
            message = "needs at least one selector"
            valid = [
                key.name
                for key in analyzers_lib.SELECTOR_KEYS
                if "gate" in key.surfaces and key.match.kind != "narrows"
            ]
        elif error.validator == "dependentRequired":
            message = "version_range narrows purl and needs purl"
        elif error.validator == "required" and "then" in error.schema_path:
            message = (
                "needs author: an entry without proposed_by is a person's decision and "
                "names who made it"
            )
        else:
            message = error.message
            # An additional-properties violation names the unexpected key in
            # its message instead of its path; the key's own line reports it.
            if error.validator == "additionalProperties":
                unexpected = re.findall(r"'([^']+)'", message)[:1]
                line_path.extend(unexpected)
                valid = list(error.schema.get("properties") or [])
                if unexpected == ["focus"] and path[:1] == ("expect",):
                    message, valid = FOCUS_SELECTOR_REFUSAL, []
                elif unexpected and unexpected[0] in REMOVED_SELECTOR_KEYS:
                    message, valid = removed_selector_message(unexpected[0]), []
        if valid:
            message = f"{message}; valid values: {', '.join(valid)}"
        problems.append((path, message, line_path))
    return problems


def _strings_for_dates(value: Any, path: Tuple[Any, ...], problems: List[Problem]) -> Any:
    """The document with every TOML offset date-time written as its RFC 3339
    string, the form the schema validates. A TOML local date, local time or
    local date-time has no offset and cannot be compared with the clock, so
    it is refused with the quoted form to write instead."""
    if isinstance(value, dict):
        return {
            key: _strings_for_dates(item, (*path, key), problems) for key, item in value.items()
        }
    if isinstance(value, list):
        return [
            _strings_for_dates(item, (*path, index), problems) for index, item in enumerate(value)
        ]
    if isinstance(value, datetime) and value.tzinfo is not None:
        return value.isoformat().replace("+00:00", "Z")
    if isinstance(value, (date, time)):
        problems.append(
            (path, f"{value.isoformat()} is a TOML date without an offset; {_DATE_HINT}")
        )
    return value


def version_range_problem(version_range: str, purl: Optional[str] = None) -> Optional[str]:
    """Why a vers range cannot be used, or None when it can.

    The range must parse as a vers range with its scheme, every constraint
    must name a version (one with a digit, or ``*``), and with a purl the
    scheme must be the one that compares that package type's versions, so a
    pypi range never compares npm versions.
    """
    from vdb.lib.vers import VersError, VersionRange

    try:
        parsed = VersionRange.from_string(version_range.strip())
    except VersError:
        return f"{version_range!r} is not a vers range, {_VERS_EXAMPLE}"
    for constraint in parsed.constraints:
        text = str(constraint.version)
        if constraint.comparator != "*" and not any(char.isdigit() for char in text):
            return f"{version_range!r} names {text!r}, which is not a version; {_VERS_EXAMPLE}"
    if purl:
        expected = vers_scheme_for_purl(purl)
        purl_type = purl.split(":", 1)[-1].split("/", 1)[0].lower()
        if parsed.scheme not in (expected, purl_type):
            return (
                f"{version_range!r} uses the {parsed.scheme} scheme, and {purl} is a "
                f"{purl_type} package; write the range as vers:{expected}/..."
            )
    return None


def vers_range_is_valid(version_range: str) -> bool:
    """Whether a vers range can be used on its own; see
    :func:`version_range_problem`."""
    return version_range_problem(version_range) is None


def _list_of_tables(document: Dict[str, Any], name: str) -> List[Tuple[int, Dict[str, Any]]]:
    """The entries of an array of tables that are tables, with their index."""
    entries = document.get(name)
    if not isinstance(entries, list):
        return []
    return [(index, entry) for index, entry in enumerate(entries) if isinstance(entry, dict)]


def _semantic_problems(document: Dict[str, Any]) -> List[Problem]:
    """The checks the schema cannot express: the CycloneDX rule that a
    not_affected state carries a justification, that the date-times the
    runtime parses later are parseable, that every version range reads and
    suits its purl, that a requirement names a capability a stage assesses,
    and that expect and require ids are unique."""
    problems: List[Problem] = []
    seen: Dict[str, str] = {}
    assessed, unassessed = requirement_capabilities()
    for kind in ("triage", "expect", "require"):
        for index, entry in _list_of_tables(document, kind):
            purl = entry.get("purl") if isinstance(entry.get("purl"), str) else None
            if isinstance(entry.get("version_range"), str):
                if problem := version_range_problem(entry["version_range"], purl):
                    problems.append(((kind, index, "version_range"), problem))
            if kind == "triage":
                if entry.get("state") == "not_affected" and not entry.get("justification"):
                    message = "a not_affected state needs a justification; valid values: "
                    problems.append(
                        (("triage", index, "justification"), message + ", ".join(JUSTIFICATIONS))
                    )
                for key in ("created", "expires", "due"):
                    if isinstance(entry.get(key), str) and parse_rfc3339(entry[key]) is None:
                        message = f"{entry[key]!r} is not an RFC 3339 date-time; {_DATE_HINT}"
                        problems.append((("triage", index, key), message))
                continue
            if entry.get("capability") in unassessed:
                message = (
                    f"dep-scan does not assess {entry['capability']} yet, so no scan can meet "
                    f"this requirement; valid values: {', '.join(assessed)}"
                )
                problems.append(((kind, index, "capability"), message))
            identifier = entry.get("id") or (
                require_id(str(entry.get("capability")), entry.get("project_type"))
                if kind == "require"
                else None
            )
            if isinstance(identifier, str) and identifier in seen:
                message = f"the id {identifier!r} is already used by {seen[identifier]}"
                problems.append(((kind, index, "id"), message + "; every entry needs its own id"))
            elif isinstance(identifier, str):
                seen[identifier] = f"{kind}/{index}"
    return problems


def _document_problems(document: Dict[str, Any]) -> List[Tuple[Tuple[Any, ...], str, List[Any]]]:
    """Every problem of a parsed document: the checks of
    :func:`_semantic_problems`, then the schema violations at paths those
    checks did not already report, each as its path, its message and the
    path whose line reports it."""
    problems = [(path, message, list(path)) for path, message in _semantic_problems(document)]
    covered = {path for path, _, _ in problems}
    return problems + [
        problem for problem in _schema_problems(document) if problem[0] not in covered
    ]


def parse_decisions_document(text: str) -> Dict[str, Any]:
    """Parse the TOML text and validate it against the published schema.

    A leading byte order mark is ignored. TOML offset date-times become
    their RFC 3339 strings, the form the schema and the findings carry.

    Raises :class:`DecisionsError` naming every problem, in line order, each
    with its key, line and valid values, when the file is not usable.
    """
    text = text.removeprefix("\ufeff")
    try:
        parsed = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise DecisionsError(f"the decisions file is not valid TOML: {exc}") from exc
    dates: List[Problem] = []
    document = _strings_for_dates(parsed, (), dates)
    covered = {path for path, _ in dates}
    problems = [(path, message, list(path)) for path, message in dates] + [
        problem for problem in _document_problems(document) if problem[0] not in covered
    ]
    if problems:
        lines = sorted(
            ((_line_for_path(text, line_path) or 0), "/".join(map(str, path)) or "<file>", message)
            for path, message, line_path in problems
        )
        raise DecisionsError(
            "the decisions file was refused:\n"
            + "\n".join(
                f"line {line}: {where}: {message}" if line else f"{where}: {message}"
                for line, where, message in lines
            )
        )
    return document


def _entry_from_document(index: int, entry: Dict[str, Any]) -> TriageEntry:
    return TriageEntry(
        index=index + 1,
        state=str(entry["state"]),
        finding=entry.get("finding"),
        advisory=entry.get("advisory"),
        purl=entry.get("purl"),
        version_range=entry.get("version_range"),
        justification=entry.get("justification"),
        responses=[str(value) for value in entry.get("responses") or []],
        detail=entry.get("detail"),
        author=entry.get("author"),
        approver=entry.get("approver"),
        proposed_by=entry.get("proposed_by"),
        created=entry.get("created"),
        expires=entry.get("expires"),
        owner=entry.get("owner"),
        mitigation=entry.get("mitigation"),
        due=entry.get("due"),
    )


def decisions_from_document(document: Dict[str, Any], *, path: Optional[str] = None) -> Decisions:
    """Build the loaded decisions from a validated document.

    The caller is responsible for validation, through
    :func:`parse_decisions_document` or the published schema; the command
    line builds documents this way too, without a file behind them.
    """
    triage = [
        _entry_from_document(index, entry)
        for index, entry in enumerate(document.get("triage") or [])
    ]
    expects = [
        ExpectEntry(
            id=str(entry["id"]),
            action=str(entry["action"]),
            selectors={key: entry[key] for key in selector_keys() if key in entry},
            description=entry.get("description"),
        )
        for entry in document.get("expect") or []
    ]
    requires = [
        RequireEntry(
            capability=str(entry["capability"]),
            id=str(entry["id"]) if entry.get("id") else "",
            description=entry.get("description"),
            project_type=entry.get("project_type"),
        )
        for entry in document.get("require") or []
    ]
    baseline = None
    if isinstance(document.get("baseline"), dict):
        baseline = BaselineSpec(
            scan=str(document["baseline"]["scan"]),
            digest=document["baseline"].get("digest"),
        )
    return Decisions(
        triage=triage,
        expects=expects,
        requires=requires,
        baseline=baseline,
        path=path,
        gate_declared="expect" in document or "require" in document,
        warnings=[
            f"requirement {entry.id}: {note}"
            for entry in requires
            if (note := unknown_project_type_note(entry.project_type))
        ],
    )


def load_decisions(path: str, *, selected_by: str = "default") -> Decisions:
    """Load and validate the decisions file at ``path``.

    :param path: The file to read, UTF-8 with or without a byte order mark.
    :param selected_by: Recorded on the decisions, saying what picked the
        file: default, option, environment, project-config or user-config.
    :returns: The loaded decisions, carrying the SHA-256 digest of the
        file's bytes.
    :raises DecisionsError: When the file cannot be read, is not UTF-8 text
        or breaks its schema; the message names every problem with its key
        and line.
    """
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        raise DecisionsError(
            f"the decisions file '{path}' cannot be read: {exc.strerror or exc}"
        ) from exc
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise DecisionsError(
            f"the decisions file '{path}' is not UTF-8 text: the byte at offset {exc.start} "
            "cannot be decoded; save the file as UTF-8"
        ) from exc
    decisions = decisions_from_document(parse_decisions_document(text), path=path)
    decisions.digest = hashlib.sha256(raw).hexdigest()
    decisions.selected_by = selected_by
    return decisions


# --- selectors --------------------------------------------------------------------


def _split_purl(purl: str) -> Tuple[str, Optional[str]]:
    """A comparable purl split into its head and its decoded version, None
    when it names none.

    The version starts after the slash that ends the namespace and name, so
    an ``@`` inside a namespace (an npm scoped package) never reads as a
    version marker.
    """
    comparable = comparable_purl(purl)
    at = comparable.find("@", comparable.rfind("/") + 1)
    if at == -1:
        return comparable, None
    return comparable[:at], comparable[at + 1 :] or None


def _identity(purl: str) -> str:
    """A purl without its version, folded the way fingerprints fold it.

    An npm name keeps its capitals, which packageurl drops: ``JSONStream``
    and ``jsonstream`` are two packages, and a decision is about one."""
    head = _split_purl(purl)[0]
    try:
        folded = normalise_purl(purl)
    except ValueError:
        return head
    name = head.rpartition("/")[2]
    if folded.startswith("pkg:npm/") and name != name.lower():
        return f"{folded.rpartition('/')[0]}/{name}"
    return folded


def _identity_with_version(purl: str) -> str:
    """:func:`_identity` with the version of the purl kept."""
    head, version = _identity(purl), purl_version(purl)
    return f"{head}@{version}" if version else head


def purl_version(purl: str) -> Optional[str]:
    """The decoded version of a purl, None when it names none."""
    return _split_purl(purl)[1]


def vers_range_matches(version: Optional[str], version_range: str) -> bool:
    """Whether a version is inside a vers-syntax range.

    A version the range grammar cannot compare never matches, so a range
    that cannot be read narrows instead of matching everything.
    """
    if not version:
        return False
    from vdb.lib.vers import vers_compare

    return bool(vers_compare(version, version_range))


def _identity_equal(component: str, selector_purl: str) -> bool:
    """Whether two purls name the same package.

    :func:`_identity` folds percent-encoding, qualifiers and the per-type
    case rules packageurl applies, except for npm names. packageurl keeps the case of some
    types whose names are lower case, such as Go modules, and
    :func:`folded_purl` folds those.
    """
    if _identity(component) == _identity(selector_purl):
        return True
    return _split_purl(folded_purl(component))[0] == _split_purl(folded_purl(selector_purl))[0]


def _component_matches_purl(
    component: str, selector_purl: str, version_range: Optional[str]
) -> bool:
    """Whether one component purl satisfies a selector purl.

    The identity (type, namespace, name) must be equal after normalisation.
    A version in the selector pins the component's version exactly, and a
    version range narrows further.
    """
    if not _identity_equal(component, selector_purl):
        return False
    selector_version = purl_version(selector_purl)
    if selector_version is not None and purl_version(component) != selector_version:
        return False
    if version_range and not vers_range_matches(purl_version(component), version_range):
        return False
    return True


def _floor_matches(value: Optional[str], floor: str, order: Sequence[str]) -> bool:
    """Whether a value is at a floor or more severe. A value outside the
    order, an absent value included, never matches."""
    if value not in order or floor not in order:
        return False
    return order.index(value) <= order.index(floor)


def finding_properties_map(finding: Dict[str, Any]) -> Dict[str, str]:
    """The finding's extension properties as a name -> value map."""
    props = finding.get("properties")
    if not isinstance(props, list):
        return {}
    out: Dict[str, str] = {}
    for prop in props:
        if isinstance(prop, dict) and isinstance(prop.get("name"), str):
            out[prop["name"]] = str(prop.get("value") or "")
    return out


def finding_insights(finding: Dict[str, Any]) -> List[str]:
    """The plain-text insight lines recorded in ``depscan:insights``."""
    raw = finding_properties_map(finding).get("depscan:insights", "")
    if not raw:
        return []
    return [part.strip() for part in re.split(r"\\n|\n", raw) if part.strip()]


def finding_has_known_exploits(finding: Dict[str, Any]) -> bool:
    """Whether the finding carries known-exploit intelligence."""
    props = finding_properties_map(finding)
    if props.get("depscan:intel:exploits", "").strip().lower() == "true":
        return True
    for line in finding_insights(finding):
        if (
            line
            in (
                "Reachable and Exploitable",
                "Endpoint-Reachable and Exploitable",
                "Known Exploits",
                "Exploitable",
            )
            or "with known exploits" in line.lower()
        ):
            return True
    return False


def finding_has_poc(finding: Dict[str, Any]) -> bool:
    """Whether the finding carries proof-of-concept or bug-bounty links."""
    props = finding_properties_map(finding)
    if props.get("depscan:intel:poc", "").strip().lower() == "true":
        return True
    for line in finding_insights(finding):
        if line in (
            "Has PoC",
            "Bug Bounty target",
            "Reachable Bounty target",
            "Endpoint-Reachable Bounty target",
        ):
            return True
    return False


def finding_has_kev(finding: Dict[str, Any]) -> bool:
    """Whether the finding carries a CISA Known Exploited Vulnerabilities flag."""
    props = finding_properties_map(finding)
    for key in ("depscan:intel:kev", "depscan:kev"):
        if props.get(key, "").strip().lower() == "true":
            return True
    refs = finding.get("references")
    if isinstance(refs, list):
        for ref in refs:
            url = str(ref.get("url") or "").lower() if isinstance(ref, dict) else ""
            if "cisa.gov/known-exploited-vulnerabilities" in url:
                return True
    return False


def finding_epss(finding: Dict[str, Any]) -> Optional[float]:
    """The finding's EPSS probability (0.0 to 1.0), or None when absent."""
    props = finding_properties_map(finding)
    for key in ("depscan:intel:epss", "depscan:epss"):
        raw = props.get(key, "").strip()
        if not raw:
            continue
        try:
            value = float(raw)
        except ValueError:
            continue
        if 0.0 <= value <= 1.0:
            return value
    return None


def _fact_property(finding: Dict[str, Any], name: str) -> Optional[bool]:
    """A true/false fact the analysis recorded as a ``depscan:`` property,
    None when the property is absent or holds something else."""
    raw = finding_properties_map(finding).get(name, "").strip().lower()
    if raw == "true":
        return True
    if raw == "false":
        return False
    return None


#: The selectors whose fact a scan may not have measured. A finding without
#: the fact matches neither true nor false, and the query and the gate name
#: the selector as not assessed instead of answering false.
MEASURED_SELECTOR_KEYS = ("endpoint_reached", "direct", "deployed")


def finding_endpoint_reached_fact(finding: Dict[str, Any]) -> Optional[bool]:
    """Whether the finding carries an Endpoint-Reachable insight, None when
    the scan collected no reachability data for it.

    The analysis writes ``depscan:endpoint_reached`` when the reachability
    analysis of the finding's project type produced endpoint-reached
    packages, with the value of the insight: an
    Endpoint-Reachable line is written for an advisory that links a vendor,
    a proof of concept or a known exploit. A finding written before the
    property existed answers true from its insight and has no answer
    otherwise."""
    recorded = _fact_property(finding, "depscan:endpoint_reached")
    if recorded is not None:
        return recorded
    for line in finding_insights(finding):
        if line.startswith("Endpoint-Reachable"):
            return True
    return None


def finding_direct_fact(finding: Dict[str, Any]) -> Optional[bool]:
    """Whether the project's own code uses the finding's component, None
    when the scan could not tell.

    The analysis writes ``depscan:direct`` when the usage analysis of the
    finding's project type produced reached or directly used packages and
    the component could be assessed. A finding written before the property existed answers true from its
    "Used in" or "Direct dependency with known exploits" insight and has no
    answer otherwise. The "Required dependency" insight, "Direct
    dependency" in older findings, does not count:
    the analysis writes it for any package of the required scope, used or
    not."""
    recorded = _fact_property(finding, "depscan:direct")
    if recorded is not None:
        return recorded
    for line in finding_insights(finding):
        if line.startswith("Used in ") or line.startswith("Direct dependency with known exploits"):
            return True
    return None


def finding_deployed_fact(finding: Dict[str, Any]) -> Optional[bool]:
    """Whether the finding's component appears in a post-build BOM, None
    when the scan read no post-build BOM.

    The analysis writes ``depscan:deployed`` when the scan read a post-build
    BOM for the finding's project type. A finding written before the
    property existed answers true from its "Deployed dependency" insight and
    has no answer otherwise."""
    recorded = _fact_property(finding, "depscan:deployed")
    if recorded is not None:
        return recorded
    for line in finding_insights(finding):
        if line == "Deployed dependency" or line.startswith(
            "Deployed dependency with known exploits"
        ):
            return True
    return None


def finding_is_endpoint_reached(finding: Dict[str, Any]) -> bool:
    """Whether the finding's component is reached from an exposed endpoint."""
    return finding_endpoint_reached_fact(finding) is True


def finding_is_direct(finding: Dict[str, Any]) -> bool:
    """Whether the finding's component is used directly in the scanned code."""
    return finding_direct_fact(finding) is True


def finding_is_deployed(finding: Dict[str, Any]) -> bool:
    """Whether the finding's component is a deployed (post-build) dependency."""
    return finding_deployed_fact(finding) is True


_MEASURED_FACTS = {
    "endpoint_reached": finding_endpoint_reached_fact,
    "direct": finding_direct_fact,
    "deployed": finding_deployed_fact,
}


def selector_fact(finding: Dict[str, Any], key: str) -> Optional[bool]:
    """The finding's answer to one of :data:`MEASURED_SELECTOR_KEYS`, None
    when its scan did not measure it."""
    return _MEASURED_FACTS[key](finding)


def finding_usage_data(finding: Dict[str, Any]) -> Optional[bool]:
    """Whether the usage or reachability analysis of the finding's project
    type produced reached or directly used packages, as the analysis
    recorded it in ``depscan:usage_data``; None when the finding does not
    record it (a finding of another producer, or of an older scan)."""
    return _fact_property(finding, "depscan:usage_data")


#: The insights an older scan wrote only when its usage or reachability
#: analysis named the package: the evidence of usage data on findings that
#: predate the ``depscan:usage_data`` property.
_LEGACY_USAGE_INSIGHTS = ("Reachable", "Reachable Bounty target")
_LEGACY_USAGE_PREFIXES = ("Used in ", "Direct dependency with known exploits")


def scan_has_usage_data(findings: Sequence[Dict[str, Any]]) -> bool:
    """Whether the scan collected usage data: its usage or reachability
    analysis produced reached or directly used packages.

    This is the one definition every surface uses, the same switch the
    prioritization before the focus rules read (reached or directly used
    packages; endpoint-reached packages alone do not count). The analysis
    records it per project type in ``depscan:usage_data``; the scan has
    usage data when any finding records true. Findings written before the
    property existed answer it from the insights only that data produces.
    """
    recorded = [
        value
        for value in (finding_usage_data(f) for f in findings if isinstance(f, dict))
        if value is not None
    ]
    if recorded:
        return any(recorded)
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        for line in finding_insights(finding):
            if line in _LEGACY_USAGE_INSIGHTS or line.startswith(_LEGACY_USAGE_PREFIXES):
                return True
    return False


def finding_audit_mode(finding: Dict[str, Any]) -> Optional[str]:
    """The cdx-audit mode of a supply-chain finding: ``direct`` for a
    finding about the scanned project, ``predictive`` for one about a
    dependency's upstream repository; None for other producers."""
    mode = finding_properties_map(finding).get("cdx-audit:auditMode", "").strip().lower()
    return mode or None


def finding_is_fixable(finding: Dict[str, Any]) -> bool:
    """Whether the finding records at least one fixed version, or the checked
    version of the new name its package continues under."""
    fix = finding.get("fix")
    replacement = fix.get("replacement") if isinstance(fix, dict) else None
    if isinstance(replacement, dict) and isinstance(replacement.get("version"), str):
        return True
    versions = fix.get("fixed_versions") if isinstance(fix, dict) else None
    return isinstance(versions, list) and any(isinstance(v, str) and v for v in versions)


def finding_intelligence_signals(finding: Dict[str, Any]) -> List[str]:
    """External intelligence signals carried by a finding, in stable order."""
    signals: List[str] = []
    if finding_has_kev(finding):
        signals.append("kev")
    if finding_has_known_exploits(finding):
        signals.append("known-exploits")
    epss = finding_epss(finding)
    if epss is not None:
        signals.append(f"epss:{epss:.2f}")
    if finding_has_poc(finding):
        signals.append("poc")
    return signals


def _value_at(document: Any, path: Sequence[str]) -> Any:
    """The value the object keys of ``path`` lead to, None when a step is
    missing or not an object."""
    for step in path:
        if not isinstance(document, dict):
            return None
        document = document.get(step)
    return document


def _ints(values: Any) -> Set[int]:
    """The integers of a list, booleans left out."""
    return {
        value
        for value in (values if isinstance(values, list) else [])
        if isinstance(value, int) and not isinstance(value, bool)
    }


@dataclass(frozen=True)
class _MatchContext:
    """What a fact evaluator may read besides the finding: the whole
    selector object (``version_range`` narrows ``purl``) and the scan facts
    :func:`finding_matches_selectors` was given."""

    selectors: Dict[str, Any]
    alias_map: Optional[Dict[str, Set[str]]]
    has_baseline: bool
    usage_data: Optional[bool]


def _fact_known_exploits(finding, key, value, context) -> bool:
    return finding_has_known_exploits(finding) is bool(value)


def _fact_poc(finding, key, value, context) -> bool:
    return finding_has_poc(finding) is bool(value)


def _fact_measured(finding, key, value, context) -> bool:
    # A fact the scan did not measure matches neither value.
    fact = selector_fact(finding, key)
    return fact is not None and fact is bool(value)


def _fact_usage_data(finding, key, value, context) -> bool:
    effective = finding_usage_data(finding)
    if effective is None:
        effective = (
            scan_has_usage_data([finding])
            if context.usage_data is None
            else bool(context.usage_data)
        )
    return effective is bool(value)


def _fact_audit_mode(finding, key, value, context) -> bool:
    return finding_audit_mode(finding) == str(value)


def _fact_crypto_kind(finding, key, value, context) -> bool:
    return finding_properties_map(finding).get("crypto.kind", "") == str(value)


def _fact_crypto_function(finding, key, value, context) -> bool:
    return finding_properties_map(finding).get("crypto:primitive", "") == str(value)


def _fact_crypto_property(name):
    def evaluate(finding, key, value, context) -> bool:
        return finding_properties_map(finding).get(name, "") == str(value)

    return evaluate


_fact_crypto_class = _fact_crypto_property("crypto:pqc-class")
_fact_cnsa_status = _fact_crypto_property("crypto:cnsa-status")
_fact_pqc_action = _fact_crypto_property("crypto:pqc-action")


def _fact_pq_ready_from(finding, key, value, context) -> bool:
    """The library's first post-quantum version, compared with the version
    rules of the finding's package ecosystem (``1.79`` is ``1.79.0``)."""
    stated = finding_properties_map(finding).get("crypto:pq-ready-from", "")
    if not stated:
        return False
    purl_types = {
        crypto_versions.purl_type_of(component)
        for component in finding.get("components") or []
        if isinstance(component, str)
    } - {""}
    return any(
        crypto_versions.same_version(stated, str(value), purl_type)
        for purl_type in (purl_types or {""})
    )


_fact_effective_kex = _fact_crypto_property("crypto:effective-kex")


def due_has_passed(due: Any) -> bool:
    """Whether an RFC 3339 ``due`` timestamp is already past. A missing or
    unreadable value is not past; a timestamp without a zone is read as
    UTC."""
    text = str(due or "").strip()
    if not text:
        return False
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return False
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment < datetime.now(timezone.utc)


def decision_is_overdue(finding: Dict[str, Any]) -> bool:
    """Whether the finding's triage decision states a ``due`` that is past."""
    triage = finding.get("triage")
    return due_has_passed(triage.get("due") if isinstance(triage, dict) else None)


def _fact_overdue(finding, key, value, context) -> bool:
    return decision_is_overdue(finding) is bool(value)


def _fact_fixable(finding, key, value, context) -> bool:
    return finding_is_fixable(finding) is bool(value)


def _fact_rule(finding, key, value, context) -> bool:
    return bool(
        {alias_map_key(str(rule)) for rule in value} & _aliases_of(finding, context.alias_map)
    )


def _fact_purl(finding, key, value, context) -> bool:
    components = finding.get("components")
    return any(
        _component_matches_purl(component, str(value), context.selectors.get("version_range"))
        for component in (components if isinstance(components, list) else [])
        if isinstance(component, str)
    )


def _fact_new(finding, key, value, context) -> bool:
    if not context.has_baseline:
        return False
    return (finding.get("baseline") == "new") is bool(value)


def _fact_placement(finding, key, value, context) -> bool:
    # unit and project are matched together, after every other key, by the
    # placement the caller passed.
    return True


#: The evaluators of the ``fact`` match kind, by the fact name a selector
#: key's :class:`analysis_lib.analyzers.SelectorMatch` names.
_FACT_EVALUATORS = {
    "known_exploits": _fact_known_exploits,
    "poc": _fact_poc,
    "measured": _fact_measured,
    "usage_data": _fact_usage_data,
    "audit_mode": _fact_audit_mode,
    "crypto_kind": _fact_crypto_kind,
    "crypto_function": _fact_crypto_function,
    "crypto_class": _fact_crypto_class,
    "cnsa_status": _fact_cnsa_status,
    "pqc_action": _fact_pqc_action,
    "pq_ready_from": _fact_pq_ready_from,
    "effective_kex": _fact_effective_kex,
    "overdue": _fact_overdue,
    "fixable": _fact_fixable,
    "rule": _fact_rule,
    "purl": _fact_purl,
    "new": _fact_new,
    "placement": _fact_placement,
}


def _key_matches(
    declaration: analyzers_lib.SelectorKey,
    finding: Dict[str, Any],
    value: Any,
    context: _MatchContext,
) -> bool:
    """Whether one finding matches one selector, by the key's declared
    match.

    :raises ValueError: when the key names a match kind or a fact this
        evaluator does not know: a key with no evaluator must fail loudly,
        never match every finding.
    """
    match = declaration.match
    kind = match.kind
    if kind in ("narrows", "query"):
        return True
    if kind == "fact":
        evaluator = _FACT_EVALUATORS.get(match.fact)
        if evaluator is None:
            raise ValueError(
                f"the selector key {declaration.name} reads the fact {match.fact!r}, "
                "which no evaluator answers"
            )
        return evaluator(finding, declaration.name, value, context)
    found = _value_at(finding, match.path)
    if found is None and match.default:
        found = match.default
    if kind == "equals":
        return found is not None and found == str(value)
    if kind == "one-of":
        wanted = [str(item) for item in value] if isinstance(value, list) else [str(value)]
        return found is not None and found in wanted
    if kind == "floor":
        return _floor_matches(found, str(value), declaration.values)
    if kind == "ceiling":
        order = declaration.values
        if found not in order or value not in order:
            return False
        return order.index(found) >= order.index(value)
    if kind == "class":
        return found in match.classes.get(str(value), ())
    if kind == "is":
        return (found == match.constant) is bool(value)
    if kind == "intersects":
        wanted_ints = _ints(value if isinstance(value, list) else [value])
        return bool(wanted_ints & _ints(found))
    if kind == "item":
        wanted_text = str(value)
        return any(
            isinstance(item, dict) and any(item.get(name) == wanted_text for name in match.fields)
            for item in (found if isinstance(found, list) else [])
        )
    if kind == "asset":
        from analysis_lib.findings.assets import asset_matches

        return any(
            asset_matches(item, str(value)) for item in (found if isinstance(found, list) else [])
        )
    raise ValueError(
        f"the selector key {declaration.name} names the match kind {kind!r}, which no "
        "evaluator answers"
    )


def finding_matches_selectors(
    finding: Dict[str, Any],
    selectors: Dict[str, Any],
    *,
    alias_map: Optional[Dict[str, Set[str]]] = None,
    has_baseline: bool = False,
    placement: Optional[Placement] = None,
    usage_data: Optional[bool] = None,
) -> bool:
    """Whether one finding document matches every selector.

    Each key is evaluated by the match its declaration in the registry's
    selector table (:data:`analysis_lib.analyzers.SELECTOR_KEYS`) names, so
    a key added to the table is evaluated without an edit here, and a key
    the table does not declare is refused with ValueError rather than
    matching every finding. The query-only keys are the query verb's to
    evaluate and pass here.

    ``alias_map`` (see :func:`alias_map_from_vulns`) lets the ``rule``
    selector match an alias of the finding's advisory; without it only the
    rule id itself is compared. ``has_baseline`` says the run compared with a baseline, which
    the ``new`` selector needs; without one the selector matches nothing and
    the gate reports the entry as not evaluated, so a selector the caller
    cannot satisfy never passes silently. ``placement`` places the finding
    in a unit and a project for the ``unit`` and ``project`` selectors, which
    match nothing without it, for the same reason. ``usage_data`` records
    whether the scan collected usage or reachability data for any package.
    """
    context = _MatchContext(
        selectors=selectors,
        alias_map=alias_map,
        has_baseline=has_baseline,
        usage_data=usage_data,
    )
    for key, value in selectors.items():
        if value is None:
            continue
        declaration = analyzers_lib.selector_key(key)
        if declaration is None:
            raise ValueError(f"{key!r} is not a selector key of the registry's selector table")
        if not _key_matches(declaration, finding, value, context):
            return False
    if selectors_need_placement(selectors):
        return placement_matches(
            placement.of(finding) if placement is not None else None, selectors
        )
    return True


def alias_ids_for_vuln(vuln: Dict[str, Any]) -> Set[str]:
    """Every advisory id a VDR entry answers to, lower-cased: its own id,
    the reference ids that name advisories and the advisory titles."""
    ids = set()
    primary = str(vuln.get("id") or "").strip()
    if primary:
        ids.add(normalise_rule(primary).lower())
    for reference in vuln.get("references") or []:
        if isinstance(reference, dict) and reference.get("id"):
            ids.add(normalise_rule(str(reference["id"])).lower())
    for advisory in vuln.get("advisories") or []:
        if not isinstance(advisory, dict):
            continue
        for token in str(advisory.get("title") or "").split():
            if re.match(r"^(CVE|GHSA)-", token, re.IGNORECASE):
                ids.add(normalise_rule(token).lower())
    return ids


def alias_map_key(rule: str) -> str:
    """The alias map's key for a rule id."""
    return normalise_rule(rule.strip()).lower()


def alias_map_from_vulns(vulns: Iterable[Dict[str, Any]]) -> Dict[str, Set[str]]:
    """Map every VDR entry's own id to the advisory ids it answers to.

    The findings document does not carry the reference ids, so the map is
    built from the VDR entries beside it and handed to matching; a caller
    without VDR entries passes no map and only exact rule ids match.
    """
    return {alias_map_key(str(vuln.get("id") or "")): alias_ids_for_vuln(vuln) for vuln in vulns}


def _aliases_of(finding: Dict[str, Any], alias_map: Optional[Dict[str, Set[str]]]) -> Set[str]:
    """The advisory ids a finding answers to, lower-cased: its rule id and
    the aliases the map holds for it."""
    rule_key = alias_map_key(str(finding.get("rule") or ""))
    return {rule_key} | (alias_map or {}).get(rule_key, set())


def entry_matches_finding(
    entry: TriageEntry, finding: Dict[str, Any], *, alias_map: Optional[Dict[str, Set[str]]] = None
) -> bool:
    """Whether one triage decision selects one finding.

    A ``finding`` selector compares the dsf1 id exactly. An ``advisory``
    selector names the advisory id or an alias and needs ``purl``; it
    matches vulnerability and malware findings whose rule or an alias is
    the advisory and whose components satisfy the purl and its optional
    version range.
    """
    if entry.finding:
        return finding.get("id") == entry.finding
    if finding.get("category") not in ADVISORY_CATEGORIES:
        return False
    if alias_map_key(entry.advisory or "") not in _aliases_of(finding, alias_map):
        return False
    components = finding.get("components") or []
    return any(
        _component_matches_purl(str(component), str(entry.purl), entry.version_range)
        for component in components
    )


# --- applying triage ----------------------------------------------------------------


@dataclass
class EntryReport:
    """One triage entry the reader should look at, with what it matched."""

    entry: TriageEntry
    findings: List[str] = field(default_factory=list)

    def to_document(self) -> Dict[str, Any]:
        """The ``entryReport`` shape the expectations schema publishes."""
        document: Dict[str, Any] = {
            "index": self.entry.index,
            "handle": self.entry.handle,
            "selector": self.entry.selector_document(),
            "state": self.entry.state,
            "findings": list(self.findings),
        }
        people = self.entry._present(("author", "approver", "proposed_by", "expires"))
        if "proposed_by" in people:
            people["proposedBy"] = people.pop("proposed_by")
        return document | people


@dataclass
class TriageApplication:
    """What applying the triage decisions did to one findings list.

    Each finding takes one winning decision (see :func:`apply_triage`).
    ``winners`` pairs every finding that has one with it, in findings order,
    and ``ranked`` lists the live decisions in precedence order. ``applied``
    counts the decisions that won at least one finding; ``suppressed_ids``
    holds one id per finding whose winner suppresses it, so two findings that
    share a fingerprint count twice. Proposals set nothing and are pending;
    expired decisions suppress nothing and name what they would have
    matched; a live decision that matched nothing is stale, and one that lost
    a finding to a decision of higher precedence is shadowed there.
    """

    applied: int = 0
    suppressed_ids: List[str] = field(default_factory=list)
    expired: List[EntryReport] = field(default_factory=list)
    stale: List[EntryReport] = field(default_factory=list)
    proposals: List[EntryReport] = field(default_factory=list)
    shadowed: List[EntryReport] = field(default_factory=list)
    winners: List[Tuple[Dict[str, Any], TriageEntry]] = field(default_factory=list)
    ranked: List[TriageEntry] = field(default_factory=list)

    @property
    def suppressed(self) -> int:
        """How many findings a decision suppresses from the gate."""
        return len(self.suppressed_ids)

    def to_document(self) -> Dict[str, Any]:
        """The ``triage`` object the expectations document carries."""
        return {
            "applied": self.applied,
            "suppressed": self.suppressed,
            "expired": [report.to_document() for report in self.expired],
            "stale": [report.to_document() for report in self.stale],
            "proposals": [report.to_document() for report in self.proposals],
            "shadowed": [report.to_document() for report in self.shadowed],
        }


def apply_triage(
    findings: List[Dict[str, Any]],
    entries: Sequence[TriageEntry],
    *,
    alias_map: Optional[Dict[str, Set[str]]] = None,
    now: Optional[datetime] = None,
) -> TriageApplication:
    """Apply the triage decisions to a findings list, in place.

    The ``triage`` object of every finding is removed first, so applying the
    decisions file again, to the saved findings of an earlier scan, reflects
    the file as it is now. A live decision is one that is not a proposal and
    has not expired. Each finding takes one winner among the live decisions
    that select it: a ``finding`` selector beats an ``advisory`` selector,
    and among selectors of the same kind the first in ``entries`` order
    wins. The winner sets the finding's ``triage`` object; a state in
    :data:`SUPPRESSING_STATES` suppresses the finding from the gate. Every
    other live decision that selects the finding is reported as shadowed.
    Nothing is deleted: a suppressed finding stays in the list.
    """
    application = TriageApplication()
    for finding in findings:
        finding.pop("triage", None)
    live: List[Tuple[TriageEntry, List[Dict[str, Any]]]] = []
    for entry in entries:
        matched = [
            finding
            for finding in findings
            if entry_matches_finding(entry, finding, alias_map=alias_map)
        ]
        ids = [str(finding.get("id")) for finding in matched]
        if entry.is_proposal:
            application.proposals.append(EntryReport(entry=entry, findings=ids))
        elif is_expired(entry.expires, now):
            application.expired.append(EntryReport(entry=entry, findings=ids))
        elif not matched:
            application.stale.append(EntryReport(entry=entry))
        else:
            live.append((entry, matched))
    # sorted() is stable, so file order breaks ties within a selector kind.
    live.sort(key=lambda pair: 0 if pair[0].finding else 1)
    application.ranked = [entry for entry, _ in live]
    won: Dict[int, TriageEntry] = {}
    lost: Dict[int, List[str]] = {}
    for entry, matched in live:
        for finding in matched:
            if won.setdefault(id(finding), entry) is not entry:
                lost.setdefault(id(entry), []).append(str(finding.get("id")))
    application.applied = len({id(entry) for entry in won.values()})
    for finding in findings:
        entry = won.get(id(finding))
        if entry is None:
            continue
        finding["triage"] = entry.to_triage_document()
        application.winners.append((finding, entry))
        if entry.suppresses:
            application.suppressed_ids.append(str(finding.get("id")))
    application.shadowed = [
        EntryReport(entry=entry, findings=lost[id(entry)])
        for entry in entries
        if id(entry) in lost
    ]
    return application


# --- baseline -----------------------------------------------------------------------


def read_baseline(spec: BaselineSpec, *, base_dir: Optional[str] = None) -> Set[str]:
    """The finding ids of a baseline findings document.

    ``spec.scan`` is a scan directory, whose ``depscan.findings.json`` is
    read, or the findings file itself. A relative path resolves against
    ``base_dir``, the decisions file's directory for a ``[baseline]`` table,
    and against the working directory when ``base_dir`` is None, the case of
    a ``--baseline`` value. An absolute path, a Windows drive path included
    on every platform, is used as given. The optional digest is checked
    before the file is parsed, so a mismatch is refused as a digest problem
    and not as a parse failure.

    :raises BaselineError: When the file cannot be read, the digest does not
        match, or the document is not a findings document. A scan stops on
        this instead of marking every finding new.
    """
    scan = str(spec.scan).replace("\\", "/")
    if os.path.isabs(scan) or re.match(r"^[A-Za-z]:/", scan):
        path = scan
    elif base_dir:
        path = os.path.join(base_dir, *scan.split("/"))
    else:
        path = scan
    if os.path.isdir(path):
        path = os.path.join(path, FINDINGS_FILE)
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        raise BaselineError(
            f"the baseline '{spec.scan}' cannot be read ({exc.strerror or exc}); a scan "
            "with an unreadable baseline stops instead of marking every finding new"
        ) from exc
    if spec.digest:
        actual = hashlib.sha256(raw).hexdigest()
        if actual != spec.digest.lower():
            raise BaselineError(
                f"the baseline '{spec.scan}' does not match its recorded digest: the file "
                f"digest is {actual}, the decisions file names {spec.digest}"
            )
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BaselineError(
            f"the baseline '{spec.scan}' is not a findings document: {exc}"
        ) from exc
    findings = document.get("findings") if isinstance(document, dict) else None
    if not isinstance(findings, list):
        raise BaselineError(
            f"the baseline '{spec.scan}' is not a findings document: no findings array"
        )
    return {
        finding["id"]
        for finding in findings
        if isinstance(finding, dict) and isinstance(finding.get("id"), str)
    }


def apply_baseline(
    findings: List[Dict[str, Any]], baseline_ids: Optional[Set[str]]
) -> Tuple[int, int]:
    """Mark every finding new or existing against the baseline ids, in
    place, and return the new and existing counts. A finding the baseline
    does not contain is new. With no baseline (None) the ``baseline`` field
    of every finding is removed, so the saved findings of an earlier scan
    never keep marks the current run did not make."""
    new = 0
    existing = 0
    for finding in findings:
        if baseline_ids is None:
            finding.pop("baseline", None)
            continue
        state = "existing" if finding.get("id") in baseline_ids else "new"
        finding["baseline"] = state
        if state == "new":
            new += 1
        else:
            existing += 1
    return new, existing


# --- the gate -----------------------------------------------------------------------


@dataclass
class ExpectationResult:
    """One expect or require entry's gate result."""

    kind: str
    id: str
    status: str
    findings: List[str] = field(default_factory=list)
    action: Optional[str] = None
    description: Optional[str] = None
    reason: Optional[str] = None
    capability: Optional[str] = None
    project_type: Optional[str] = None
    stages: List[Dict[str, Any]] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)

    def to_document(self) -> Dict[str, Any]:
        document: Dict[str, Any] = {
            "kind": self.kind,
            "id": self.id,
            "status": self.status,
            "findings": list(self.findings),
            "evidence": list(self.evidence),
        }
        for key, value in (
            ("action", self.action),
            ("description", self.description),
            ("reason", self.reason),
            ("capability", self.capability),
            ("projectType", self.project_type),
            ("stages", self.stages),
        ):
            if value:
                document[key] = value
        return document


@dataclass
class GateEvaluation:
    """The gate's outcome over one scan directory."""

    results: List[ExpectationResult] = field(default_factory=list)
    triage: TriageApplication = field(default_factory=TriageApplication)
    baseline_document: Optional[Dict[str, Any]] = None
    decisions_document: Optional[Dict[str, Any]] = None
    suppressed: int = 0
    new: int = 0
    existing: int = 0
    warnings: List[str] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        """The gate's exit code, :func:`gate_exit_from_document` of the
        summary. Warnings and not-evaluated entries never change it."""
        return gate_exit_from_document({"summary": self.summary_document()})

    def summary_document(self) -> Dict[str, Any]:
        """The ``summary`` object the expectations document carries.

        ``fail`` counts the expect entries whose action failed, not the
        requirements; a requirement that was not assessed is
        ``requireNotAssessed``, and the two never merge.
        """

        def count(kind: Optional[str], status: str) -> int:
            return sum(
                1 for r in self.results if r.kind == (kind or r.kind) and r.status == status
            )

        return {
            "expect": sum(1 for result in self.results if result.kind == "expect"),
            "require": sum(1 for result in self.results if result.kind == "require"),
            "fail": count("expect", "fail"),
            "warn": count("expect", "warn"),
            "notEvaluated": count(None, "not_evaluated"),
            "requireNotAssessed": count("require", "fail"),
            "suppressed": self.suppressed,
            "new": self.new,
            "existing": self.existing,
        }

    def to_document(self, *, evaluated_utc: str, source: str) -> Dict[str, Any]:
        """The full ``depscan-expectations`` document."""
        document: Dict[str, Any] = {
            "schemaVersion": "1",
            "evaluatedUtc": evaluated_utc,
            "source": source,
            "decisions": self.decisions_document,
            "baseline": self.baseline_document,
            "summary": self.summary_document(),
            "results": [result.to_document() for result in self.results],
            "triage": self.triage.to_document(),
        }
        if self.warnings:
            document["warnings"] = list(self.warnings)
        return document


def _require_result(entry: RequireEntry, stages: Sequence[Dict[str, Any]]) -> ExpectationResult:
    """Evaluate one require entry against the manifest stages and analyzer
    entries.

    ``stages`` holds the manifest's stage entries, which carry a
    ``capabilities`` list, followed by its ``analyzers`` entries, which
    name one ``capability``; a caller with a manifest of this version
    passes both (``depscan.lib.scan_directory.gate_entries``). An analyzer
    entry is the account of one analyzer run, and a capability is assessed
    for a project type only when an entry carrying it completed there:
    ``not-applicable`` (the analyzer does not apply to the target, such as
    reachability of a container image) and ``not-assessed`` never satisfy
    it, and neither does ``failed``. Where entries carry the capability for
    a project type they decide it, and the stages of that type carrying
    the capability are not read; a stage only restates what an entry
    already says.

    The stages decide wherever no entry carries the capability: a stage
    carrying it must have completed, and when the stage records rows of
    the analyzers that were to produce it (a manifest without analyzer
    entries), at least one of those completed. A requirement naming a
    project type no stage ran for is not evaluated rather than failed,
    because nothing was scanned to assess. A stage that runs once for the
    whole scan (the database stage has no project type) is relevant to a
    requirement that names a project type only when its ``projectTypes``
    list names that type, or when it carries no such list; the database
    stage is recorded as not assessed, with the project types whose
    components the database had no data for, when such components were in
    the scan.
    """
    result = ExpectationResult(
        kind="require",
        id=entry.id,
        status="pass",
        capability=entry.capability,
        project_type=entry.project_type,
        evidence=["depscan.manifest.json"],
    )
    stage_entries = [
        stage
        for stage in stages
        if isinstance(stage, dict) and isinstance(stage.get("capabilities"), list)
    ]
    analyzer_entries = [
        analyzer
        for analyzer in stages
        if isinstance(analyzer, dict)
        and not isinstance(analyzer.get("capabilities"), list)
        and analyzer.get("capability") == entry.capability
        and (entry.project_type is None or analyzer.get("projectType") == entry.project_type)
    ]
    relevant = [
        stage
        for stage in stage_entries
        if entry.capability in (stage.get("capabilities") or [])
        and (
            entry.project_type is None
            or stage.get("projectType") == entry.project_type
            or (
                not stage.get("projectType")
                and (
                    stage.get("projectTypes") is None
                    or entry.project_type in stage.get("projectTypes")
                )
            )
        )
    ]
    if entry.project_type is not None and not any(
        stage.get("projectType") == entry.project_type for stage in stage_entries
    ):
        result.status = "not_evaluated"
        result.reason = f"no stage ran for project type '{entry.project_type}'"
        if unknown := unknown_project_type_note(entry.project_type):
            result.reason += f"; {unknown}"
        return result
    if not relevant and not analyzer_entries:
        result.status = "fail"
        result.reason = (
            f"the {entry.capability} capability was not assessed: no manifest stage recorded it"
        )
        return result
    result.stages = [
        {
            key: str(stage[name])
            for key, name in (
                ("name", "name"),
                ("status", "status"),
                ("projectType", "projectType"),
            )
            if stage.get(name)
        }
        for stage in relevant
    ]
    unassessed: List[str] = []
    by_type: Dict[str, List[Dict[str, Any]]] = {}
    for analyzer in analyzer_entries:
        by_type.setdefault(str(analyzer.get("projectType") or ""), []).append(analyzer)
    for project_type, group in by_type.items():
        if any(analyzer.get("status") == "completed" for analyzer in group):
            continue
        listed = ", ".join(f"{a.get('name')} {a.get('status')}" for a in group)
        unassessed.append(
            f"analyzers{f' ({project_type})' if project_type else ''}: "
            f"no analyzer assessed it ({listed})"
        )
    for stage in relevant:
        if stage.get("projectType") and str(stage.get("projectType")) in by_type:
            continue
        analyzers_for_capability = [
            analyzer
            for analyzer in stage.get("analyzers") or []
            if isinstance(analyzer, dict) and analyzer.get("capability") == entry.capability
        ]
        if analyzers_for_capability and not analyzer_entries:
            completed = [a for a in analyzers_for_capability if a.get("status") == "completed"]
            if not completed:
                names = ", ".join(str(a.get("name")) for a in analyzers_for_capability)
                unassessed.append(f"{stage.get('name')}: no analyzer assessed it ({names})")
            continue
        if stage.get("status") != "completed":
            listed = f"{stage.get('name')} ({stage.get('status')}"
            if stage.get("projectType"):
                listed += f", {stage['projectType']}"
            unassessed.append(listed + ")")
    if unassessed:
        result.status = "fail"
        result.reason = f"the {entry.capability} capability was not assessed: " + "; ".join(
            unassessed
        )
    return result


def unmeasured_selectors(
    findings: Sequence[Dict[str, Any]], selectors: Dict[str, Any]
) -> Optional[str]:
    """Why an entry selecting on a fact the scan never measured cannot be
    evaluated, or None when it can.

    For each of :data:`MEASURED_SELECTOR_KEYS` the entry names, the
    findings its other selectors accept are checked: when none of them
    carries the fact (no post-build BOM for ``deployed``, no usage data for
    ``direct``, no reachability data for ``endpoint_reached``), a match or
    a miss would both be guesses, so the entry is not evaluated."""
    keys = [key for key in MEASURED_SELECTOR_KEYS if key in selectors]
    if not keys:
        return None
    # The placement and baseline selectors are left out: the gate reports
    # those as not evaluated on their own, and the scope here only needs
    # the findings the entry is about.
    rest = {
        key: value
        for key, value in selectors.items()
        if key not in MEASURED_SELECTOR_KEYS and key not in ("unit", "project", "new")
    }
    in_scope = [f for f in findings if isinstance(f, dict) and finding_matches_selectors(f, rest)]
    missing = [
        key for key in keys if in_scope and all(selector_fact(f, key) is None for f in in_scope)
    ]
    if not missing:
        return None
    facts = {
        "deployed": "the scan read no post-build BOM",
        "direct": "the scan collected no usage data",
        "endpoint_reached": "the scan found no endpoint-reached package",
    }
    return (
        "the entry selects on "
        + ", ".join(missing)
        + ", which the scan did not assess for any of the "
        + f"{len(in_scope)} findings its other selectors accept: "
        + "; ".join(facts[key] for key in missing)
    )


def evaluate_gate(
    findings: List[Dict[str, Any]],
    stages: Sequence[Dict[str, Any]],
    decisions: Decisions,
    *,
    cli_expects: Sequence[ExpectEntry] = (),
    has_baseline: bool = False,
    baseline_document: Optional[Dict[str, Any]] = None,
    decisions_document: Optional[Dict[str, Any]] = None,
    application: Optional[TriageApplication] = None,
    suppressed: Optional[int] = None,
    new: int = 0,
    existing: int = 0,
    alias_map: Optional[Dict[str, Set[str]]] = None,
    placement: Optional[Placement] = None,
) -> GateEvaluation:
    """Evaluate the gate over one scan's findings and manifest stages.

    ``findings`` is the scan's findings document array, with the triage and
    baseline states already applied. A finding whose triage state suppresses
    it is out of the gate: no expect entry matches it, whatever its other
    fields. ``stages`` is the manifest's stage array. The expect entries
    come from the decisions file with the ``--fail-on`` entries appended;
    the require entries come from the file. An entry selecting on ``new``
    without a baseline is not evaluated, with the reason, rather than
    passed or failed, and so is an entry selecting on ``unit`` or
    ``project`` when the run has no ``placement`` to say where a finding
    lives.

    :returns: The :class:`GateEvaluation`, whose ``exit_code`` is the exit
        code the gate adds to the run.
    """
    if application is None:
        application = TriageApplication()
    evaluation = GateEvaluation(
        triage=application,
        baseline_document=baseline_document,
        decisions_document=decisions_document,
        suppressed=application.suppressed if suppressed is None else suppressed,
        new=new,
        existing=existing,
        warnings=list(decisions.warnings),
    )
    has_usage = scan_has_usage_data(findings)
    for entry in [*decisions.expects, *cli_expects]:
        result = ExpectationResult(
            kind="expect",
            id=entry.id,
            status="pass",
            action=entry.action,
            description=entry.description,
            evidence=["depscan.findings.json"],
        )
        if "new" in entry.selectors and not has_baseline:
            result.status = "not_evaluated"
            result.reason = (
                "the entry selects on new, and the run has no baseline: add [baseline] "
                "to the decisions file or pass --baseline"
            )
            evaluation.results.append(result)
            continue
        if selectors_need_placement(entry.selectors) and placement is None:
            result.status = "not_evaluated"
            result.reason = (
                "the entry selects on unit or project, and the run could not say which "
                "unit or project each finding lives in: the scan's BOMs and evidence "
                "store were not available to place them"
            )
            evaluation.results.append(result)
            continue
        unmeasured = unmeasured_selectors(
            [f for f in findings if not _finding_is_suppressed(f)], entry.selectors
        )
        if unmeasured:
            result.status = "not_evaluated"
            result.reason = unmeasured
            evaluation.results.append(result)
            continue
        result.findings = [
            str(finding.get("id"))
            for finding in findings
            if not _finding_is_suppressed(finding)
            and finding_matches_selectors(
                finding,
                entry.selectors,
                alias_map=alias_map,
                has_baseline=has_baseline,
                placement=placement,
                usage_data=has_usage,
            )
        ]
        if not result.findings:
            result.status = "pass"
        elif entry.action == "fail":
            result.status = "fail"
        else:
            result.status = "warn"
        evaluation.results.append(result)
    for entry in decisions.requires:
        evaluation.results.append(_require_result(entry, stages))
    return evaluation


def _finding_is_suppressed(finding: Dict[str, Any]) -> bool:
    """Whether a live decision suppresses the finding from the gate: its
    triage state is one of the suppressing states. :func:`apply_triage`
    removes every triage object before it writes the winners, so on applied
    findings the object is always the current file's decision."""
    triage = finding.get("triage")
    return isinstance(triage, dict) and triage.get("state") in SUPPRESSING_STATES


# --- the VDR rendering of decisions ---------------------------------------------------

#: The VDR properties that carry the people and expiry of a decision, beside
#: the CycloneDX analysis object the state and justification go into.
TRIAGE_PROPERTY_PREFIX = "depscan:triage:"


#: The VDR property that carries the decision about one affected component,
#: followed by the component's bom-ref.
TRIAGE_COMPONENT_PROPERTY = f"{TRIAGE_PROPERTY_PREFIX}component:"

#: The property this module sets on an entry whose ``analysis`` object it
#: wrote from a person's decision. The VDR records the matching stage made
#: carry an ``analysis`` of their own (a dependency tree, an advisory
#: link); this property tells the VDR writer which analysis is a person's
#: statement and which is the matching stage's, replaceable by the
#: evidence table's.
TRIAGE_ANALYSIS_PROPERTY = f"{TRIAGE_PROPERTY_PREFIX}analysis"


def _analysis_object(entry: TriageEntry) -> Dict[str, Any]:
    """The CycloneDX analysis object a decision writes.

    The statement comes from :func:`analysis_lib.vex.status.vex_status`,
    the one place that maps a decision onto the CycloneDX and OpenVEX
    vocabularies, so the VDR, the standalone VEX documents and the SARIF
    suppressions name the same statement. Its detail names the decision's
    author and date."""
    return vex_status({}, entry).cyclonedx


def _component_decision(entry: TriageEntry) -> Dict[str, Any]:
    """The decision about one component, as the per-component property
    carries it: the analysis object with the people and the expiry."""
    decision = _analysis_object(entry)
    for key, value in (
        ("author", entry.author),
        ("approver", entry.approver),
        ("proposedBy", entry.proposed_by),
        ("expires", entry.expires),
        ("owner", entry.owner),
        ("mitigation", entry.mitigation),
        ("due", entry.due),
    ):
        if value:
            decision[key] = str(value)
    return decision


def component_decisions(vuln: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """The per-component decisions :func:`annotate_vdr_analysis` wrote on a
    VDR entry, by bom-ref. An unreadable property is skipped."""
    decisions: Dict[str, Dict[str, Any]] = {}
    for prop in vuln.get("properties") or []:
        name = str(prop.get("name") or "") if isinstance(prop, dict) else ""
        if not name.startswith(TRIAGE_COMPONENT_PROPERTY):
            continue
        try:
            value = json.loads(str(prop.get("value") or ""))
        except ValueError:
            continue
        if isinstance(value, dict) and value.get("state"):
            decisions[name[len(TRIAGE_COMPONENT_PROPERTY) :]] = value
    return decisions


def _surviving_ref(ref: str) -> bool:
    """Whether an affects ref names a valid package URL, the refs the
    findings and so the written VDR keep; any other ref has no finding and
    no ``affects`` item once the VDR is rendered."""
    try:
        normalise_purl(ref)
    except ValueError:
        return False
    return True


def _decided_key(entry: TriageEntry) -> Tuple[Any, ...]:
    """What two decisions must agree on for one ``analysis`` object to state
    both: the state, the justification and the responses, as the CycloneDX
    analysis object writes them."""
    analysis = _analysis_object(entry)
    return (
        analysis.get("state"),
        analysis.get("justification"),
        tuple(analysis.get("response") or ()),
    )


def _shared_analysis(decided: Dict[str, TriageEntry]) -> Dict[str, Any]:
    """The one ``analysis`` object of components whose decisions agree on
    the decided state. One decision, or several that write the same object,
    give that object; separate decisions that agree on the state but differ
    in who made them or when name each component's decider in the detail,
    and the dates span the earliest and latest decision."""
    analyses = {ref: _analysis_object(entry) for ref, entry in decided.items()}
    first = next(iter(analyses.values()))
    if all(analysis == first for analysis in analyses.values()):
        return dict(first)
    shared: Dict[str, Any] = {
        key: first[key] for key in ("state", "justification", "response") if key in first
    }
    issued = sorted(a["firstIssued"] for a in analyses.values() if a.get("firstIssued"))
    updated = sorted(a["lastUpdated"] for a in analyses.values() if a.get("lastUpdated"))
    if issued:
        shared["firstIssued"] = issued[0]
    if updated:
        shared["lastUpdated"] = updated[-1]
    shared["detail"] = "; ".join(
        f"{ref}: {analysis.get('detail')}" for ref, analysis in analyses.items()
    )
    return shared


def annotate_vdr_analysis(
    vulns: List[Dict[str, Any]],
    triage: TriageApplication,
) -> int:
    """Write the winning triage decisions into the VDR entries, in place,
    and return how many entries carry one.

    ``triage`` is the :class:`TriageApplication` :func:`apply_triage`
    returned for the scan's findings, the application whose winners name
    the decisions each finding carries. The findings are the documents the
    analysis built, so nothing here converts a VDR entry into a finding.

    Each affected component with a winning decision gets a
    ``depscan:triage:component:<bom-ref>`` property holding that decision as
    JSON: the analysis values, the people and the expiry. CycloneDX has one
    ``analysis`` object per vulnerability entry, so the entry's analysis is
    written only when every affected component carries a decision and the
    decisions agree on the decided state, justification and responses,
    whether one decision or several separate ones made them; the components
    counted are the ones the VDR keeps, the refs that are valid package
    URLs. The author, approver, proposer and expiry also travel as
    ``depscan:triage:*`` properties on the entry when every decision names
    the same one. When the components differ, or some have no decision, the
    entry's analysis stays as the scan wrote it, and a reader such as the
    CSAF export or the ``--vex`` reader takes each component's decision
    from its property. The matching stage's own analysis detail (a
    dependency tree, an advisory link) is kept as trailing text of the
    decided statement. Proposals, expired and shadowed decisions annotate
    nothing.
    """
    by_pair: Dict[Tuple[str, str], TriageEntry] = {}
    for finding, entry in triage.winners:
        for component in finding.get("components") or []:
            by_pair[
                (alias_map_key(str(finding.get("rule") or "")), comparable_purl(str(component)))
            ] = entry
    annotated = 0
    for vuln in vulns:
        rule = alias_map_key(str(vuln.get("id") or ""))
        refs = [
            str(affect["ref"])
            for affect in vuln.get("affects") or []
            if isinstance(affect, dict)
            and affect.get("ref")
            and _surviving_ref(str(affect["ref"]))
        ]
        winners = {ref: by_pair.get((rule, comparable_purl(ref))) for ref in refs}
        decided = {ref: entry for ref, entry in winners.items() if entry is not None}
        if not decided:
            continue
        previous = vuln.get("properties") or []
        already_annotated = any(
            isinstance(prop, dict) and prop.get("name") == TRIAGE_ANALYSIS_PROPERTY
            for prop in previous
        )
        properties = [
            prop
            for prop in previous
            if isinstance(prop, dict)
            and not str(prop.get("name") or "").startswith(TRIAGE_PROPERTY_PREFIX)
        ]
        for ref, entry in decided.items():
            properties.append(
                {
                    "name": f"{TRIAGE_COMPONENT_PROPERTY}{ref}",
                    "value": json.dumps(_component_decision(entry), sort_keys=True),
                }
            )
        unanimous = len(decided) == len(winners) and (
            len({_decided_key(entry) for entry in decided.values()}) == 1
        )
        if unanimous:
            old = vuln.get("analysis")
            legacy = (
                str(old.get("detail") or "")
                if isinstance(old, dict) and not already_annotated
                else ""
            )
            analysis = _shared_analysis(decided)
            if legacy and legacy not in str(analysis.get("detail") or ""):
                analysis["detail"] = "; ".join(
                    part for part in (analysis.get("detail"), legacy) if part
                )
            vuln["analysis"] = analysis
            properties.append({"name": TRIAGE_ANALYSIS_PROPERTY, "value": "true"})
            for key, attribute in (
                ("author", "author"),
                ("approver", "approver"),
                ("proposed-by", "proposed_by"),
                ("expires", "expires"),
                ("owner", "owner"),
                ("mitigation", "mitigation"),
                ("due", "due"),
            ):
                values = {getattr(entry, attribute) for entry in decided.values()}
                value = next(iter(values))
                if len(values) == 1 and value:
                    properties.append(
                        {"name": f"{TRIAGE_PROPERTY_PREFIX}{key}", "value": str(value)}
                    )
        vuln["properties"] = properties
        annotated += 1
    return annotated


def gate_exit_from_document(document: Dict[str, Any]) -> int:
    """The exit code an expectations document stands for: 4 when a required
    capability was not assessed, because a gate over missing coverage cannot
    be trusted; else 3 when a fail-action expectation matched; else 0."""
    summary = document.get("summary") or {}
    if summary.get("requireNotAssessed"):
        return 4
    if summary.get("fail"):
        return 3
    return 0


# --- the command-line expression ----------------------------------------------------


def _checked_entry(entry: Dict[str, Any], origin: str) -> ExpectEntry:
    """``entry`` checked by the schema and checks of an ``[[expect]]``
    entry, with each problem prefixed by ``origin``."""
    problems = _document_problems({"expect": [entry]})
    if problems:
        raise DecisionsError(
            f"{origin}: "
            + "; ".join(
                f"{path[2]} {message}" if len(path) > 2 else message
                for path, message, _ in problems
            )
        )
    return decisions_from_document({"expect": [entry]}).expects[0]


def check_selectors(values: Dict[str, Any], *, origin: str = "--fail-on") -> Dict[str, Any]:
    """The selectors ``values`` gives, checked by the schema and checks of
    an ``[[expect]]`` entry, for a caller that holds the values already
    (keyword arguments), so no value is spelled into an expression and
    parsed back: a comma inside a purl's qualifiers stays part of it.

    :raises DecisionsError: With ``origin``, the key and the valid values.
    """
    for key in values:
        if key == "focus":
            raise DecisionsError(f"{origin}: {FOCUS_SELECTOR_REFUSAL}")
        if key in REMOVED_SELECTOR_KEYS:
            raise DecisionsError(f"{origin}: {removed_selector_message(key)}")
        if key not in selector_keys():
            raise DecisionsError(
                f"{origin}: {key!r} is not a selector; valid values: {', '.join(selector_keys())}"
            )
    entry: Dict[str, Any] = {"id": "fail-on", "action": "fail", **values}
    return dict(_checked_entry(entry, origin).selectors)


def parse_fail_on(
    expression: str, *, index: int = 0, default_gate: Optional[str] = None
) -> ExpectEntry:
    """Parse one ``--fail-on`` expression into an expect entry.

    The expression is the file's selector grammar as ``key=value`` pairs
    joined by commas, for example ``category=vulnerability,grade=high``. The
    list-valued ``rule`` selector takes ids joined by ``|``, and ``malware``
    and ``new`` take true or false. A key given twice is refused: a file's
    entry cannot hold a key twice either, and keeping one of two values
    would gate on something the expression did not say. The entry is
    checked by the same schema and checks as an ``[[expect]]`` entry of the
    file. The action is always ``fail``: ``--fail-on`` exists to stop a
    build. The entry's id is ``fail-on:<n>``, a form the file's id pattern
    cannot produce, so it never collides with an id in the file.
    ``default_gate`` names the profile whose default gate the expression is
    when the user typed none: the entry's id is then ``default-gate:<n>``
    and its description says whose gate it is, so a reader of the result
    can tell a default from an expression the command line carried.

    :raises DecisionsError: With the key and the valid values when a pair is
        not a selector, a key is given twice, or a value is not one the
        selector takes.
    """
    grammar = (
        "the grammar is key=value pairs joined by commas, for example grade=high,reach=reached"
    )
    entry: Dict[str, Any] = {"id": "fail-on", "action": "fail"}
    for pair in [pair for pair in expression.split(",") if pair.strip()] or [""]:
        key, sep, value = (part.strip() for part in pair.partition("="))
        if not sep or not key or not value:
            raise DecisionsError(f"--fail-on: {pair!r} is not a key=value pair; {grammar}")
        if key == "focus":
            raise DecisionsError(f"--fail-on: {FOCUS_SELECTOR_REFUSAL}")
        if key in REMOVED_SELECTOR_KEYS:
            raise DecisionsError(f"--fail-on: {removed_selector_message(key)}")
        if key not in selector_keys():
            raise DecisionsError(
                f"--fail-on: {key!r} is not a selector; valid values: {', '.join(selector_keys())}"
            )
        if key in entry:
            raise DecisionsError(
                f"--fail-on: {key} is given twice; give each selector once (a list "
                "selector takes several values joined by |)"
            )
        list_keys = list_selector_keys()
        if key in list_keys:
            separator, item_type = list_keys[key]
            items = [item.strip() for item in value.split(separator) if item.strip()]
            if item_type == "integer":
                try:
                    items = [int(item) for item in items]
                except ValueError:
                    raise DecisionsError(
                        f"--fail-on: {key} takes whole numbers joined by {separator}; "
                        f"got {value!r}"
                    ) from None
            entry[key] = items
        elif key in boolean_selector_keys() and value.lower() in ("true", "false"):
            entry[key] = value.lower() == "true"
        else:
            entry[key] = value
    _checked_entry(entry, "--fail-on")
    if default_gate:
        entry["id"] = f"default-gate:{index + 1}"
        entry["description"] = f"the {default_gate} profile's default gate: {expression}"
    else:
        entry["id"] = f"fail-on:{index + 1}"
        entry["description"] = f"the --fail-on expression: {expression}"
    return decisions_from_document({"expect": [entry]}).expects[0]
