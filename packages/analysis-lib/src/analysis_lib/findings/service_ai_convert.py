"""Findings from CycloneDX service records and AI inventory records.

The saasbom analyzer's own rules read the service entry-point records
the cdxgen evidence adapter builds from a BOM's ``services[]``; the
aibom analyzer's rules read the model, dataset, MCP server and
agent-config records of the AI inventory and the reachable flows atom
recorded with AI and MCP tags. A rule whose fact a record does not
state makes no finding for that record: the fact is missing, so the
rule is not assessed there, never passed.

The cdx-audit packs are not copied here: their findings arrive through
the cdx-audit converter with the cdxgen rule ids. The two
ai-performance rules that fail to evaluate in cdxgen today produce no
finding anywhere, and dep-scan records that absence as not assessed
where it reports the AI packs (see the pipeline's AI audit step)
rather than restating their logic.
"""

import posixpath
import re
import shlex
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple
from urllib.parse import urlsplit

from packageurl import PackageURL

from analysis_lib.evidence import Evidence
from analysis_lib.evidence.service_facts import is_outbound, service_direction
from analysis_lib.findings.fingerprint import finding_fingerprint
from analysis_lib.purls import comparable_purl
from analysis_lib.findings.model import (
    Asset,
    Coverage,
    CoverageReason,
    Exploitability,
    ExploitabilityAxes,
    Finding,
    FindingProperty,
    Location,
    Producer,
)

#: The trust zones that name a service reachable from outside.
_PUBLIC_ZONES = frozenset({"public", "external", "internet", "internet-facing"})

#: The classifications that do not name sensitive data.
_PUBLIC_CLASSIFICATIONS = frozenset({"", "public", "none", "unknown", "unclassified"})

#: The MCP transports that accept connections from another machine.
_NETWORK_TRANSPORTS = frozenset(
    {"streamable-http", "sse", "http", "https", "websocket", "ws", "wss"}
)

#: The source tags that state untrusted input: a request handler's
#: input reaches the flow because a caller outside the program supplied
#: it. chen writes ``framework-input`` for Python and Java handlers.
_UNTRUSTED_SOURCE_TAGS = frozenset(
    {"framework-input", "http-input", "request-input", "user-input", "untrusted-input"}
)

#: The sink tags a prompt or a model invocation carries.
_AI_SINK_TAGS = frozenset({"ai-prompt", "ai-invoke"})

#: The sink tags that execute, query or write: a value that reaches one
#: of these from a model output or an MCP tool argument runs as code,
#: SQL or a path. chen names the shell sink ``shell-exec`` and the
#: render sink ``sandbox-render``; the substring check in
#: :func:`_is_code_sink` reads the same family tolerantly.
_CODE_SINK_TAGS = frozenset(
    {
        "shell-exec",
        "sql-exec",
        "code-exec",
        "file-write",
        "sandbox-render",
        "command-exec",
        "os-command",
        "eval",
        "exec",
        "sql",
        "path-traversal",
    }
)
_CODE_SINK_WORDS = ("shell", "sql", "exec", "sandbox", "file-write", "eval", "command")

_CONFIDENCES = ("high", "medium", "low")


def _attributes(record: Evidence) -> Dict[str, Any]:
    return record.attributes if isinstance(record.attributes, Mapping) else {}


def _grouped_values(grouped: Any, *names: str) -> List[str]:
    """The string values a grouped-properties attribute states for the
    named properties, each value in order (a name stated twice keeps
    both)."""
    if not isinstance(grouped, Mapping):
        return []
    values: List[str] = []
    for name in names:
        raw = grouped.get(name)
        if isinstance(raw, list):
            values.extend(str(value).strip() for value in raw if str(value).strip())
        elif raw is not None and str(raw).strip():
            values.append(str(raw).strip())
    return values


def _property_texts(record: Evidence, *names: str) -> List[str]:
    """A record's stated values for named properties, from its service
    ``properties`` group and its ``aiProperties`` group alike."""
    attributes = _attributes(record)
    values = _grouped_values(attributes.get("properties"), *names)
    values.extend(_grouped_values(attributes.get("aiProperties"), *names))
    return values


def _truthy(value: Any) -> bool:
    if value is True:
        return True
    return isinstance(value, str) and value.strip().lower() == "true"


def _is_purl(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith("pkg:"):
        return False
    try:
        PackageURL.from_string(value)
    except ValueError:
        return False
    return True


def _assets(record: Evidence) -> List[Asset]:
    return [
        Asset(ref=asset.ref, type=asset.type, identity=asset.identity)
        for asset in record.subject.assets or []
        if asset.type and asset.identity
    ]


def _asset_types(record: Evidence) -> Set[str]:
    return {asset.type for asset in _assets(record)}


def _locations(record: Evidence) -> Optional[List[Location]]:
    locations = [
        Location(file=location.file, line=location.line, function=location.method)
        for location in record.locations or []
        if location.file
    ]
    return locations or None


def _coverage(record: Evidence, capability: str) -> Coverage:
    reasons = [
        CoverageReason(capability=capability, reason=caveat.kind, detail=caveat.detail)
        for caveat in record.caveats or []
        if caveat.kind in ("coverage-gap", "record-skipped", "budget", "timeout")
    ]
    return Coverage(state="assessed", reasons=reasons or None)


def _finding(
    record: Evidence,
    *,
    category: str,
    rule: str,
    title: str,
    severity: str,
    producer_name: str,
    capability: str,
    components: Optional[List[str]] = None,
    symbols: Tuple[str, ...] = (),
    properties: Optional[List[FindingProperty]] = None,
    evidence: Optional[List[str]] = None,
    exploitability: Optional[Any] = None,
) -> Finding:
    """One finding of ``record``, fingerprinted on its stable parts: the
    rule, the components or assets it is about, and the file it sits in.
    Line numbers never enter the id."""
    assets = _assets(record)
    purls = sorted(purl for purl in components or [] if _is_purl(purl))
    locations = _locations(record)
    file = locations[0].file if locations else ""
    confidence = (record.confidence or "").strip().lower()
    return Finding(
        id=finding_fingerprint(
            category, rule, purls, file=file or "", symbols=symbols, assets=assets
        ),
        category=category,
        rule=rule,
        title=title,
        severity=severity,
        coverage=_coverage(record, capability),
        producer=Producer(name=producer_name, version=record.producer.version),
        confidence=confidence if confidence in _CONFIDENCES else None,
        components=purls or None,
        assets=assets or None,
        locations=locations,
        evidence=evidence or [record.id],
        exploitability=exploitability,
        properties=properties,
    )


def _dedupe(findings: List[Finding]) -> List[Finding]:
    """One finding per fingerprint: several occurrence records of one
    model state one fact, and the first record's finding keeps every
    component the duplicates named."""
    by_id: Dict[str, Finding] = {}
    ordered: List[Finding] = []
    for finding in findings:
        earlier = by_id.get(finding.id)
        if earlier is None:
            by_id[finding.id] = finding
            ordered.append(finding)
            continue
        merged = sorted(set((earlier.components or []) + (finding.components or [])))
        if merged:
            earlier.components = merged
        for asset in finding.assets or []:
            known = earlier.assets or []
            if all((a.type, a.identity) != (asset.type, asset.identity) for a in known):
                earlier.assets = known + [asset]
    return ordered


# ---------------------------------------------------------------------------
# saasbom's own rules, over service records


def _is_service_record(record: Evidence) -> bool:
    """Whether a record is a CycloneDX service the adapter kept: an
    entry point of the cdxgen producer carrying its detector."""
    return (
        record.kind == "entry-point"
        and record.producer.name == "cdxgen"
        and "detector" in _attributes(record)
    )


def _classified_data(record: Evidence) -> List[str]:
    """The data classifications a service states for the data it
    handles, other than the ones that name no sensitive data."""
    data = _attributes(record).get("data")
    if not isinstance(data, list):
        return []
    classifications = []
    for entry in data:
        if isinstance(entry, Mapping):
            classification = str(entry.get("classification") or "").strip().lower()
            if classification and classification not in _PUBLIC_CLASSIFICATIONS:
                classifications.append(classification)
    return classifications


def _is_public(record: Evidence) -> bool:
    attributes = _attributes(record)
    zone = str(attributes.get("trustZone") or "").strip().lower()
    return zone in _PUBLIC_ZONES or attributes.get("x-trust-boundary") is True


def findings_from_service_records(records: Iterable[Any], **kwargs: Any) -> List[Finding]:
    """The saasbom analyzer's own findings over its service records.

    Two rules. A public service without stated authentication that
    handles classified data, and a service endpoint over cleartext HTTP
    that crosses a trust boundary. An MCP server service is neither:
    its transport rules are the aibom analyzer's. A service that states
    no data, no boundary or no cleartext endpoint makes no finding:
    the fact the rule reads is missing, so the rule is not assessed
    there.
    """
    findings: List[Finding] = []
    for record in records or []:
        if not isinstance(record, Evidence) or not _is_service_record(record):
            continue
        attributes = _attributes(record)
        if attributes.get("detector") == "mcp":
            continue
        # A service the application calls (or a client's configuration of
        # one) is not attack surface: neither rule is about it.
        if is_outbound(attributes):
            continue
        name = str(attributes.get("name") or "service")
        classifications = _classified_data(record)
        if classifications and _is_public(record) and attributes.get("authenticated") is not True:
            findings.append(
                _finding(
                    record,
                    category="service",
                    rule="service-public-classified-data",
                    title=(
                        f"Service {name} is public without stated authentication and "
                        f"handles {', '.join(sorted(set(classifications)))} data"
                    ),
                    severity="high",
                    producer_name="saasbom",
                    capability="services",
                    properties=[
                        FindingProperty(name="service:name", value=name),
                        FindingProperty(
                            name="service:classification",
                            value=", ".join(sorted(set(classifications))),
                        ),
                    ],
                )
            )
        endpoints = attributes.get("endpoints")
        cleartext = [
            endpoint
            for endpoint in endpoints or []
            if isinstance(endpoint, str) and endpoint.strip().lower().startswith("http://")
        ]
        if cleartext and _is_public(record):
            findings.append(
                _finding(
                    record,
                    category="service",
                    rule="service-cleartext-boundary",
                    title=(
                        f"Service {name} serves a cleartext HTTP endpoint across a trust boundary"
                        if service_direction(attributes) == "inbound"
                        else f"Service {name} lists a cleartext HTTP endpoint across a trust boundary"
                    ),
                    severity="medium",
                    producer_name="saasbom",
                    capability="services",
                    properties=[
                        FindingProperty(name="service:name", value=name),
                        FindingProperty(name="service:endpoint", value=cleartext[0]),
                    ],
                )
            )
    return _dedupe(findings)


# ---------------------------------------------------------------------------
# aibom's own rules, over AI inventory records


def _is_mcp_record(record: Evidence) -> bool:
    """Whether a record is about an MCP server: its asset says so, or
    its service detector and transport do."""
    if "mcp-server" in _asset_types(record):
        return True
    attributes = _attributes(record)
    return attributes.get("detector") == "mcp" and "transport" in attributes


def _transport(record: Evidence) -> str:
    attributes = _attributes(record)
    stated = str(attributes.get("transport") or "").strip()
    if stated:
        return stated.split(",")[0].strip().lower()
    values = _property_texts(record, "cdx:mcp:transport")
    return values[0].split(",")[0].strip().lower() if values else ""


def _package_refs(record: Evidence) -> List[str]:
    refs: List[str] = []
    for value in _property_texts(record, "cdx:mcp:packageRefs"):
        refs.extend(part.strip() for part in value.split(",") if part.strip())
    return refs


#: The hosts that name the machine itself: an MCP server on one of
#: these is not reachable from another machine.
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0:0:0:0:0:0:0:1"})

#: The query parameters whose value is a credential.
_SECRET_QUERY_KEYS = re.compile(
    r"(?i)(^|[_-])(api[_-]?key|apikey|key|token|access[_-]?token|secret|password|passwd|"
    r"auth|authorization|signature|sig)$"
)


def _endpoint_has_credential(endpoint: str) -> bool:
    """Whether a URL carries a credential: userinfo, or a query
    parameter that names a secret."""
    try:
        parts = urlsplit(endpoint)
    except ValueError:
        return False
    if parts.username or parts.password:
        return True
    return any(
        _SECRET_QUERY_KEYS.search(pair.split("=", 1)[0]) for pair in parts.query.split("&") if pair
    )


def _redact_endpoint(endpoint: str) -> str:
    """The URL with its userinfo and secret query values replaced, so a
    finding never carries a credential a configuration file held."""
    try:
        parts = urlsplit(endpoint)
    except ValueError:
        return endpoint
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = host + (f":{parts.port}" if parts.port else "")
    query = "&".join(
        f"{pair.split('=', 1)[0]}=REDACTED"
        if "=" in pair and _SECRET_QUERY_KEYS.search(pair.split("=", 1)[0])
        else pair
        for pair in parts.query.split("&")
        if pair
    )
    redacted = parts._replace(netloc=netloc, query=query)
    return redacted.geturl()


def _is_loopback_endpoint(endpoint: str) -> bool:
    try:
        host = (urlsplit(endpoint).hostname or "").lower()
    except ValueError:
        return False
    return host in _LOOPBACK_HOSTS


def _is_local_only(record: Evidence) -> bool:
    """Whether the record states the server is reachable from this
    machine only: cdxgen's ``local-only`` exposure type, or endpoints
    that are all loopback addresses."""
    exposure = {value.strip().lower() for value in _property_texts(record, "cdx:mcp:exposureType")}
    if "local-only" in exposure:
        return True
    endpoints = [
        endpoint
        for endpoint in _attributes(record).get("endpoints") or []
        if isinstance(endpoint, str)
    ]
    return bool(endpoints) and all(_is_loopback_endpoint(endpoint) for endpoint in endpoints)


def _is_client_configuration(record: Evidence) -> bool:
    """Whether the record is an MCP client's configuration entry for a
    server: a config file names the server and what the client sends to
    it, and says nothing about what the server itself enforces."""
    service_types = {
        value.strip().lower() for value in _property_texts(record, "cdx:mcp:serviceType")
    }
    sources = {
        value.strip().lower() for value in _property_texts(record, "cdx:mcp:inventorySource")
    }
    return "configured-server" in service_types or "config-file" in sources


#: Command names that launch a package from a registry, and the two
#: word forms (``pnpm dlx``) that do.
_PACKAGE_RUNNERS = frozenset({"npx", "uvx", "bunx", "pnpx"})
_PACKAGE_RUNNER_PAIRS = frozenset(
    {("pnpm", "dlx"), ("yarn", "dlx"), ("bun", "x"), ("pipx", "run"), ("uv", "tool")}
)
_SCRIPT_EXTENSIONS = (".cmd", ".exe", ".bat", ".ps1")

#: What an exact release reads like: a full npm version, a pip version.
_EXACT_NPM_VERSION = re.compile(r"^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]*)?$")
_EXACT_PIP_VERSION = re.compile(r"^v?\d[0-9A-Za-z.!+_-]*$")


def _program_name(token: str) -> str:
    """The program a command token names: no directory, no Windows
    script extension, lower case."""
    name = posixpath.basename(token.strip().strip("\"'").replace("\\", "/")).lower()
    for extension in _SCRIPT_EXTENSIONS:
        if name.endswith(extension):
            return name[: -len(extension)]
    return name


def _launches_a_package(command: str) -> bool:
    """Whether a ``cdx:mcp:command`` value starts a package runner:
    npx, uvx, bunx, ``pnpm dlx`` and the like, by bare name, script
    name or full path."""
    tokens = command.replace(",", " ").split()
    if not tokens:
        return False
    first = _program_name(tokens[0])
    if first in _PACKAGE_RUNNERS:
        return True
    return len(tokens) > 1 and (first, tokens[1].lower()) in _PACKAGE_RUNNER_PAIRS


def _split_package_ref(ref: str) -> Tuple[str, str]:
    """The package name and the version text a reference states:
    ``name==1.2``, ``name@1.2`` (a leading ``@`` is an npm scope), or
    ``--from name==1.2``. The version is empty for a bare name."""
    text = ref.strip()
    if text.startswith("--from"):
        text = text[len("--from") :].lstrip("= ").strip()
    if "==" in text:
        name, _, version = text.partition("==")
        return name.strip().lower(), version.strip().lstrip("=")
    start = 1 if text.startswith("@") else 0
    if "@" in text[start:]:
        index = text.index("@", start)
        return text[:index].strip().lower(), text[index + 1 :].strip()
    return text.lower(), ""


def _ref_is_pinned(ref: str) -> bool:
    """Whether a package reference names one release. A version after
    ``==`` or ``@`` that reads as a release is a pin; a dist-tag
    (``latest``, ``next``), a range or no version is not."""
    text = ref.strip()
    name, version = _split_package_ref(text)
    if not name or not version:
        return False
    if "==" in text:
        return bool(_EXACT_PIP_VERSION.match(version)) and "*" not in version
    return bool(_EXACT_NPM_VERSION.match(version))


def _unpinned_packages(refs: List[str]) -> List[str]:
    """The package names of ``refs`` no reference pins. cdxgen lists a
    uvx launch twice (the bare name, then the ``name==version`` form),
    so a package is pinned when any reference to it is."""
    pinned: Set[str] = set()
    order: List[str] = []
    for ref in refs:
        name, _version = _split_package_ref(ref)
        if not name:
            continue
        if name not in order:
            order.append(name)
        if _ref_is_pinned(ref):
            pinned.add(name)
    return [name for name in order if name not in pinned]


def _mcp_findings(record: Evidence) -> List[Finding]:
    findings: List[Finding] = []
    attributes = _attributes(record)
    name = str(attributes.get("name") or "MCP server")
    transport = _transport(record)
    endpoints = [
        endpoint for endpoint in attributes.get("endpoints") or [] if isinstance(endpoint, str)
    ]
    # A served network surface that states no authentication. A local-only
    # server, and a client's configuration entry for a remote server (which
    # shows what the client sends, not what the server enforces), make no
    # finding. A credential held in the URL is not a stated authentication
    # posture and is never echoed back.
    if (
        transport in _NETWORK_TRANSPORTS
        and attributes.get("authenticated") is False
        and not _is_local_only(record)
        and not _is_client_configuration(record)
    ):
        properties = [
            FindingProperty(name="mcp:transport", value=transport),
            FindingProperty(name="mcp:name", value=name),
        ]
        if endpoints:
            properties.append(
                FindingProperty(name="mcp:endpoint", value=_redact_endpoint(endpoints[0]))
            )
        findings.append(
            _finding(
                record,
                category="ai",
                rule="mcp-network-no-auth",
                title=f"MCP server {name} serves a network transport without authentication",
                severity="high",
                producer_name="aibom",
                capability="ai",
                properties=properties,
            )
        )
    commands = _property_texts(record, "cdx:mcp:command")
    refs = _package_refs(record)
    unpinned = _unpinned_packages(refs)
    if any(_launches_a_package(command) for command in commands) and unpinned:
        findings.append(
            _finding(
                record,
                category="ai",
                rule="mcp-unpinned-package",
                title=f"MCP server {name} is launched from an unpinned package",
                severity="medium",
                producer_name="aibom",
                capability="ai",
                properties=[
                    FindingProperty(name="mcp:name", value=name),
                    FindingProperty(name="mcp:packageRefs", value=", ".join(unpinned)),
                ],
            )
        )
    # The launch arguments a later cdxgen writes; until then the fact is
    # missing and this rule assesses nothing.
    arguments: List[str] = []
    for value in _property_texts(record, "cdx:mcp:args", "cdx:mcp:root", "cdx:mcp:filesystemRoot"):
        arguments.extend(
            token.strip().strip("\"'[]{}") for token in re.split(r"[,\s]+", value) if token.strip()
        )
    mentions_filesystem = (
        any("filesystem" in ref.lower() for ref in refs) or "filesystem" in name.lower()
    )
    broad_roots = {token for token in arguments if token in ("/", "~", "$HOME", "${HOME}")}
    if mentions_filesystem and broad_roots:
        findings.append(
            _finding(
                record,
                category="ai",
                rule="mcp-filesystem-root",
                title=f"MCP filesystem server {name} is rooted at {sorted(broad_roots)[0]}",
                severity="high",
                producer_name="aibom",
                capability="ai",
                properties=[
                    FindingProperty(name="mcp:name", value=name),
                    FindingProperty(name="mcp:root", value=sorted(broad_roots)[0]),
                ],
            )
        )
    return findings


def _purl_pins_a_revision(purl: str) -> bool:
    """Whether a purl states a revision: a version after its name, or a
    ``revision`` qualifier."""
    base, _, rest = purl.partition("?")
    base = base.split("#", 1)[0]
    tail = base.rsplit("/", 1)[-1]
    if "@" in tail and bool(tail.rsplit("@", 1)[1]):
        return True
    qualifiers = rest.split("#", 1)[0]
    return any(
        pair.split("=", 1)[0].lower() == "revision" and "=" in pair and pair.split("=", 1)[1]
        for pair in qualifiers.split("&")
    )


#: The revision words that name a branch or a moving ref, not a commit.
_MOVING_REVISIONS = frozenset({"main", "master", "head", "latest", "none", "unpinned", "floating"})


def _stated_unpinned(record: Evidence) -> bool:
    """Whether a producer states that the model's revision is not pinned:
    ``cdx:ai:pinned`` is false, or ``cdx:ai:revision`` names a moving ref.
    A record that states neither says nothing about its pin."""
    pinned = _property_texts(record, "cdx:ai:pinned")
    if pinned and pinned[0].strip().lower() == "false":
        return True
    revisions = _property_texts(record, "cdx:ai:revision")
    return bool(revisions) and revisions[0].strip().lower() in _MOVING_REVISIONS


def _model_findings(record: Evidence) -> List[Finding]:
    findings: List[Finding] = []
    # The rule fires only on a stated floating revision. cdxgen writes no
    # revision fact today, so a model whose pin state nothing records is not
    # assessed: a purl that names a version or a revision qualifier is a pin,
    # and a purl with neither is no evidence the code leaves the model
    # unpinned.
    if _stated_unpinned(record):
        for purl in record.subject.purls:
            if (
                not isinstance(purl, str)
                or not purl.lower().startswith("pkg:huggingface/")
                or _purl_pins_a_revision(purl)
            ):
                continue
            findings.append(
                _finding(
                    record,
                    category="ai",
                    rule="model-unpinned-revision",
                    title=f"Model {purl} names no pinned revision",
                    severity="medium",
                    producer_name="aibom",
                    capability="ai",
                    components=[purl],
                    properties=[FindingProperty(name="model:purl", value=purl)],
                )
            )
            break
    remote_code = _property_texts(record, "cdx:ai:trustRemoteCode")
    unsafe = _property_texts(record, "cdx:ai:unsafeDeserialization")
    if any(_truthy(value) for value in remote_code + unsafe):
        findings.append(
            _finding(
                record,
                category="ai",
                rule="model-remote-code",
                title="Model is loaded with trust_remote_code or through an unsafe deserializer",
                severity="high",
                producer_name="aibom",
                capability="ai",
                components=[purl for purl in record.subject.purls if _is_purl(purl)],
                properties=[
                    FindingProperty(
                        name="model:unsafeDeserialization",
                        value=",".join(value for value in remote_code + unsafe if _truthy(value)),
                    )
                ],
            )
        )
    return findings


#: The programs whose job is a network connection or transfer. A hook
#: that starts one of these as a command reaches out; the same word
#: inside an argument (``echo``, a path, a URL) does not.
_NETWORK_PROGRAMS = frozenset(
    {
        "curl",
        "wget",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "telnet",
        "ftp",
        "tftp",
        "invoke-webrequest",
        "invoke-restmethod",
        "iwr",
        "irm",
    }
)

#: Words in front of the program that do not change which program runs.
_COMMAND_PREFIXES = frozenset({"sudo", "env", "command", "exec", "time", "nohup", "nice", "xargs"})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "fish", "pwsh", "powershell", "cmd"})
_SHELL_COMMAND_FLAGS = frozenset({"-c", "-command", "/c", "-lc", "-ic"})
_COMMAND_OPERATORS = frozenset({";", "|", "||", "&", "&&", "(", ")", "|&", ";;"})


def _runs_network_program(command: str, depth: int = 0) -> bool:
    """Whether a hook command starts a network program, reading the
    command as tokens: each simple command's program name (after
    environment assignments and wrappers such as ``sudo``) is compared,
    and the script of a ``bash -c`` is read the same way."""
    if depth > 3 or not isinstance(command, str) or not command.strip():
        return False
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        tokens = command.split()
    simple: List[List[str]] = [[]]
    for token in tokens:
        if token in _COMMAND_OPERATORS or set(token) <= set(";|&()"):
            simple.append([])
        else:
            simple[-1].append(token)
    for words in simple:
        index = 0
        while index < len(words) and (
            re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[index])
            or _program_name(words[index]) in _COMMAND_PREFIXES
        ):
            index += 1
        if index >= len(words):
            continue
        program = _program_name(words[index])
        if program in _NETWORK_PROGRAMS:
            return True
        if program in _SHELLS:
            for offset, word in enumerate(words[index + 1 :], start=index + 1):
                if word.lower() in _SHELL_COMMAND_FLAGS and offset + 1 < len(words):
                    if _runs_network_program(words[offset + 1], depth + 1):
                        return True
                    break
    return False


def _agent_findings(record: Evidence) -> List[Finding]:
    findings: List[Finding] = []
    allows_all = _property_texts(record, "cdx:agent:permissionAllowsAll")
    bypass = _property_texts(
        record,
        "cdx:agent:permissionBypass",
        "cdx:agent:permissionMode",
        "cdx:claude:permissionMode",
    )
    permissions = _property_texts(record, "cdx:agent:permission")
    wildcard_shell = any("Bash(*)" in value or value.strip() == "*" for value in permissions)
    if (
        any(_truthy(value) for value in allows_all)
        or any(value.strip().lower() == "bypasspermissions" for value in bypass)
        or any(
            _truthy(value)
            for value in bypass
            if value.strip().lower() not in ("bypasspermissions",)
        )
        or wildcard_shell
    ):
        findings.append(
            _finding(
                record,
                category="ai",
                rule="agent-permission-bypass",
                title="Agent configuration bypasses permissions or allows every shell command",
                severity="high",
                producer_name="aibom",
                capability="ai",
            )
        )
    hooks = _property_texts(record, "cdx:agent:hookCommand")
    for hook in hooks:
        if _runs_network_program(hook):
            findings.append(
                _finding(
                    record,
                    category="ai",
                    rule="agent-hook-network",
                    title="Agent hook runs a network command",
                    severity="medium",
                    producer_name="aibom",
                    capability="ai",
                    properties=[FindingProperty(name="agent:hookCommand", value=hook)],
                )
            )
            break
    return findings


# ---------------------------------------------------------------------------
# AI data flows, over atom reached-flow records


def _tag_words(record: Evidence, attribute: str) -> Set[str]:
    raw = _attributes(record).get(attribute)
    if not isinstance(raw, list):
        return set()
    return {
        str(word).strip().lower() for word in raw if isinstance(word, str) and str(word).strip()
    }


def _is_code_sink(tags: Set[str]) -> bool:
    if tags & _CODE_SINK_TAGS:
        return True
    return any(word in tag for tag in tags for word in _CODE_SINK_WORDS)


def _node_purls(record: Evidence, attribute: str) -> List[str]:
    """The purls the atom adapter recorded on the first or last node of a
    flow (``sourcePurls``, ``sinkPurls``)."""
    raw = _attributes(record).get(attribute)
    if not isinstance(raw, list):
        return []
    return [purl for purl in raw if _is_purl(purl)]


def _flow_exposure(index: Dict[str, Any], purls: List[str], rules: Any) -> Optional[Any]:
    """The graded assessment of one AI flow: presence and reach from the
    flow itself, exposure and barrier from the service index of the
    same records, graded with the caller's rule table."""
    if rules is None:
        return None
    chosen: Optional[Dict[str, Any]] = None
    rank = {"likely": 0, "unknown": 1, "unlikely": 2}
    for purl in purls:
        entry = index.get(comparable_purl(purl)) if isinstance(purl, str) else None
        if entry is None:
            continue
        if chosen is None or rank.get(str(entry.get("exposure")), 3) < rank.get(
            str(chosen.get("exposure")), 3
        ):
            chosen = entry
    axes = {
        "presence": "proven",
        "reach": "proven",
        "exposure": "not_assessed",
        "barrier": "not_assessed",
    }
    sources: Dict[str, List[str]] = {"presence": ["atom"], "reach": ["atom"]}
    if chosen is not None:
        axes["exposure"] = str(chosen.get("exposure") or "unknown")
        producers = [name for name in chosen.get("producers") or [] if isinstance(name, str)]
        if producers:
            sources["exposure"] = producers
        barrier = chosen.get("barrier")
        if barrier in ("likely", "unlikely"):
            axes["barrier"] = barrier
            if producers:
                sources["barrier"] = list(producers)
    from analysis_lib.findings.exploitability import grade_axes

    grade, rule = grade_axes(axes, rules, "ai")
    unassessed = [axis for axis, value in axes.items() if value == "not_assessed"]
    return Exploitability(
        axes=ExploitabilityAxes(**axes),
        grade=grade,
        rule=rule,
        unassessed=unassessed or None,
        sources=sources or None,
    )


def _flow_findings(records: List[Evidence], grading_rules: Any = None) -> List[Finding]:
    """One finding per AI flow: untrusted input into a prompt or model
    invocation, model output into a code sink, and an MCP tool argument
    into a code sink. A flow whose tags no rule reads makes no finding,
    and a scan that recorded no AI tags (JavaScript, PHP and Ruby today)
    assesses none of these rather than reporting clean flows."""
    findings: List[Finding] = []
    index: Dict[str, Any] = {}
    if grading_rules is not None:
        from analysis_lib.findings.exploitability import service_package_index

        index = service_package_index(records)
    for record in records:
        if record.kind != "reached-flow":
            continue
        sources = _tag_words(record, "sourceTags")
        sinks = _tag_words(record, "sinkTags")
        if not sources and not sinks:
            continue
        rule: Optional[str] = None
        title = ""
        if sources & _UNTRUSTED_SOURCE_TAGS and sinks & _AI_SINK_TAGS:
            rule = "ai-flow-prompt-injection"
            title = "Untrusted input reaches a model prompt or invocation"
        elif "ai-output" in sources and _is_code_sink(sinks):
            rule = "ai-flow-output-to-sink"
            title = "Model output reaches a code, shell, SQL or file sink"
        elif "mcp-input" in sources and _is_code_sink(sinks):
            rule = "ai-flow-mcp-input-to-sink"
            title = "An MCP tool argument reaches a code, shell, SQL or file sink"
        if rule is None:
            continue
        flow_purls = [purl for purl in record.subject.purls if _is_purl(purl)]
        # The finding is about the package that owns the AI call or the
        # sink, not every package the path passes through: the sink node's
        # package for a prompt, and the AI call's (the source) beside the
        # sink's for a model output or an MCP argument. A flow whose end
        # nodes name no package falls back to the flow's packages.
        sink_purls = _node_purls(record, "sinkPurls")
        if rule == "ai-flow-prompt-injection":
            owners = sink_purls
        else:
            owners = list(dict.fromkeys(_node_purls(record, "sourcePurls") + sink_purls))
        components = owners or flow_purls
        evidence = [record.id]
        # How the flow is exposed is read from every package on the path:
        # the route's service joins the handler at the start of it.
        assessment = _flow_exposure(index, flow_purls, grading_rules)
        if assessment is not None and assessment.sources:
            for purl in flow_purls:
                entry = index.get(comparable_purl(purl))
                if entry:
                    for record_id in entry.get("records") or []:
                        if record_id not in evidence:
                            evidence.append(record_id)
        findings.append(
            _finding(
                record,
                category="ai",
                rule=rule,
                title=title,
                severity="high",
                producer_name="aibom",
                capability="ai",
                components=components,
                symbols=tuple(sorted(sources | sinks)),
                properties=[
                    FindingProperty(name="ai:sourceTags", value=", ".join(sorted(sources))),
                    FindingProperty(name="ai:sinkTags", value=", ".join(sorted(sinks))),
                ],
                evidence=evidence,
                exploitability=assessment,
            )
        )
    return findings


def findings_from_ai_records(
    records: Iterable[Any], grading_rules: Any = None, **kwargs: Any
) -> List[Finding]:
    """The aibom analyzer's findings: the MCP, model and agent rules
    over its inventory records, and the AI data-flow findings over the
    scan's reached-flow records, graded with ``grading_rules`` when the
    caller passes the rule table."""
    held = [record for record in records or [] if isinstance(record, Evidence)]
    findings: List[Finding] = []
    for record in held:
        types = _asset_types(record)
        if _is_mcp_record(record):
            findings.extend(_mcp_findings(record))
        if "model" in types:
            findings.extend(_model_findings(record))
        if "agent-config" in types:
            findings.extend(_agent_findings(record))
    findings.extend(_flow_findings(held, grading_rules=grading_rules))
    return _dedupe(findings)


#: The facts each rule reads that a producer must write, by rule. A rule
#: whose every spelling of its fact is absent from the records read assesses
#: nothing, and the manifest says so with the property named. cdxgen writes
#: none of these today; the table shrinks as it starts to.
AI_RULE_FACTS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("model-unpinned-revision", ("cdx:ai:revision", "cdx:ai:pinned")),
    ("model-remote-code", ("cdx:ai:trustRemoteCode",)),
    (
        "agent-permission-bypass",
        ("cdx:agent:permissionBypass", "cdx:agent:permissionMode", "cdx:claude:permissionMode"),
    ),
    ("agent-hook-network", ("cdx:agent:hookCommand",)),
    ("mcp-filesystem-root", ("cdx:mcp:args", "cdx:mcp:root", "cdx:mcp:filesystemRoot")),
)

#: The AI data flows no producer tags today: chen writes AI tags for
#: Python and Java handlers only, and no language tags a model output as a
#: flow source.
AI_FLOWS_NOT_ASSESSED: Tuple[str, ...] = (
    "JavaScript",
    "TypeScript",
    "PHP",
    "Ruby",
    "ai-output flows (every language)",
)


def ai_rules_not_assessed(records: Iterable[Any]) -> List[str]:
    """One line per AI rule whose fact no record states, naming the
    missing property, for the manifest's ``notAssessedRules``. A rule
    whose property any record carries is assessed on the records that
    state it."""
    held = [record for record in records or [] if isinstance(record, Evidence)]
    lines: List[str] = []
    for rule, names in AI_RULE_FACTS:
        if any(_property_texts(record, *names) for record in held):
            continue
        lines.append(
            f"{rule}: not assessed, no record states {' or '.join(names)}, "
            "which no producer writes today"
        )
    return lines
