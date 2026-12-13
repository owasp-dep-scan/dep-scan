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

import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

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


def _ref_is_pinned(ref: str) -> bool:
    """Whether a package reference carries a version: an ``@`` after the
    name (a leading scoped ``@`` does not pin anything)."""
    if ref.startswith("@"):
        rest = ref[1:]
        return "@" in rest and bool(rest.rsplit("@", 1)[1])
    return "@" in ref and bool(ref.rsplit("@", 1)[1])


def _mcp_findings(record: Evidence) -> List[Finding]:
    findings: List[Finding] = []
    attributes = _attributes(record)
    name = str(attributes.get("name") or "MCP server")
    transport = _transport(record)
    if transport in _NETWORK_TRANSPORTS and attributes.get("authenticated") is False:
        findings.append(
            _finding(
                record,
                category="ai",
                rule="mcp-network-no-auth",
                title=f"MCP server {name} runs on a network transport without authentication",
                severity="high",
                producer_name="aibom",
                capability="ai",
                properties=[
                    FindingProperty(name="mcp:transport", value=transport),
                    FindingProperty(name="mcp:name", value=name),
                ],
            )
        )
    commands = {
        value.strip().lower().split(",")[0].strip()
        for value in _property_texts(record, "cdx:mcp:command")
    }
    refs = _package_refs(record)
    pinning = _property_texts(record, "cdx:mcp:pinning")
    if (commands & {"npx", "uvx"} and any(not _ref_is_pinned(ref) for ref in refs)) or (
        pinning and pinning[0].strip().lower() == "unpinned"
    ):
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
                    FindingProperty(
                        name="mcp:packageRefs",
                        value=", ".join(ref for ref in refs if not _ref_is_pinned(ref)),
                    ),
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


def _purl_has_version(purl: str) -> bool:
    """Whether a purl states a version after its name."""
    tail = purl.rsplit("/", 1)[-1]
    return "@" in tail and bool(tail.rsplit("@", 1)[1])


def _model_findings(record: Evidence) -> List[Finding]:
    findings: List[Finding] = []
    for purl in record.subject.purls:
        if not isinstance(purl, str):
            continue
        revisions = _property_texts(record, "cdx:ai:revision")
        pinned = _property_texts(record, "cdx:ai:pinned")
        if (
            purl.lower().startswith("pkg:huggingface/")
            and not _purl_has_version(purl)
            and not revisions
            and not (pinned and pinned[0].strip().lower() == "true")
        ):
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
    network_words = ("curl", "wget", "nc ", "ncat", "socat", "http://", "https://")
    for hook in hooks:
        lowered = hook.lower()
        if any(word in lowered for word in network_words):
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
        components = [purl for purl in record.subject.purls if _is_purl(purl)]
        evidence = [record.id]
        assessment = _flow_exposure(index, components, grading_rules)
        if assessment is not None and assessment.sources:
            for purl in components:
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
