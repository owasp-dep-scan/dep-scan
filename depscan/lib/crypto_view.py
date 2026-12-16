"""The ``depscan crypto`` view: a saved scan laid out by migration action.

One builder over (evidence records, findings, manifest, BOM documents,
project context) feeds every surface: the ``depscan crypto`` verb's
console tables and JSON, the level 2 report, ``depscan.txt``, the HTML
section and the ``list_crypto`` MCP tool, so all of them state the same
facts from the same records. Nothing here runs a producer; every fact is
one cdxgen, an engine, cdx-audit or blint already wrote, or it is listed
as not assessed with the reason.

The six actions are the NSA advisory's, with cdxgen's ids and titles
(:mod:`analysis_lib.findings.crypto_actions`, from cdxgen's
``lib/inventory/pqcView.js``): ``inventory``, ``tls``, ``ca``,
``resign``, ``update`` and ``triage``. An asset sits under every action
cdxgen groups it under; counts are per asset identity and are never
summed across producers. There is no readiness number anywhere: the
view names algorithms, places, reach, classes, deadlines and the next
step the toolchain states.

Readiness facts (the TLS and SSH defaults at the installed version, the
first library version with a post-quantum API, the effective key
exchange, forward secrecy and whether the algorithm is hard-coded or
chosen through configuration) are read from the properties cdxgen writes
on the asset, its providing component or the BOM's metadata component.
A fact no producer wrote for an asset is ``not assessed`` with its
reason: the upstream issue when no producer writes the fact for this
kind of use yet, otherwise ``not found in this scan``.
"""

import csv
import io
import json
import os
from typing import Any, Dict, Iterable, List, Optional, Tuple

from analysis_lib.findings.crypto_actions import ACTIONS, actions_for_asset, action_for_rule
from rich import box
from rich.markup import escape
from rich.table import Table

from depscan.lib import crypto_settings
from depscan.lib.memory_safety_review import load_records

POLICIES = ("nist-ir-8547", "cnsa-2.0")
DEFAULT_POLICY = "nist-ir-8547"

#: The console caps; every cut states how many were left out.
ACTION_ITEMS_CAP = 10
SHORT_ITEMS_CAP = 5
NOT_ASSESSED_CAP = 100

_FUNCTION_ORDER = {
    "key-agree": 0,
    "key-establishment": 0,
    "kem": 0,
    "sign": 1,
    "signature": 1,
    "encrypt": 2,
    "decrypt": 2,
    "hash": 3,
    "mac": 3,
    "kdf": 3,
}

_REACH_ORDER = {
    "proven": 0,
    "likely": 1,
    "unknown": 2,
    "unlikely": 3,
    "refuted": 3,
    "not_assessed": 4,
}
_GRADE_ORDER = {"critical": 0, "high": 1, "moderate": 2, "low": 3, "shielded": 4, "unassessed": 5}

#: The readiness facts and the properties that carry them, in the order
#: the export and the view name them.
READINESS_FACTS = (
    "agility",
    "library",
    "tlsDefault",
    "effectiveKex",
    "forwardSecrecy",
    "sshDefault",
)


def _text(value: Any) -> Optional[str]:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _props_map(finding: Dict[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for prop in finding.get("properties") or []:
        if isinstance(prop, dict) and isinstance(prop.get("name"), str):
            out[prop["name"]] = str(prop.get("value") or "")
    return out


def _axis(finding: Dict[str, Any], axis: str) -> Optional[str]:
    block = finding.get("exploitability")
    if not isinstance(block, dict):
        return None
    axes = block.get("axes")
    if isinstance(axes, dict):
        value = axes.get(axis)
        if isinstance(value, dict):
            return _text(value.get("value")) or _text(value.get("state"))
        return _text(value)
    value = block.get(axis)
    return _text(value.get("value")) if isinstance(value, dict) else _text(value)


def _grade(finding: Dict[str, Any]) -> Optional[str]:
    block = finding.get("exploitability")
    if isinstance(block, dict):
        grade = block.get("grade")
        if isinstance(grade, dict):
            return _text(grade.get("value"))
        return _text(grade)
    return None


def _component_properties(component: Any) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    if not isinstance(component, dict):
        return out
    for prop in component.get("properties") or []:
        if isinstance(prop, dict) and isinstance(prop.get("name"), str):
            value = prop.get("value")
            out.setdefault(prop["name"], []).append("" if value is None else str(value))
    return out


def _first(props: Dict[str, List[str]], name: str) -> Optional[str]:
    values = props.get(name)
    return _text(values[0]) if values else None


def _flatten_components(document: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    def walk(items: Any) -> None:
        for item in items or []:
            if isinstance(item, dict):
                out.append(item)
                walk(item.get("components"))

    metadata = document.get("metadata") if isinstance(document, dict) else None
    if isinstance(metadata, dict) and isinstance(metadata.get("component"), dict):
        out.append(metadata["component"])
    walk(document.get("components") if isinstance(document, dict) else [])
    return out


def _providers_by_ref(document: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """bom-ref to the component that provides the asset through a
    ``provides`` or ``dependsOn`` dependency row of the same document."""
    providers: Dict[str, Dict[str, Any]] = {}
    by_ref = {}
    for component in _flatten_components(document):
        ref = component.get("bom-ref")
        if isinstance(ref, str) and ref:
            by_ref[ref] = component
    for dep in document.get("dependencies") or []:
        if not isinstance(dep, dict):
            continue
        provider_ref = dep.get("ref")
        provider = by_ref.get(provider_ref) if isinstance(provider_ref, str) else None
        if provider is None:
            continue
        targets = []
        for key in ("provides", "dependsOn"):
            for ref in dep.get(key) or []:
                ref = ref.get("ref") if isinstance(ref, dict) else ref
                if isinstance(ref, str):
                    targets.append(ref)
        for ref in targets:
            providers.setdefault(ref, provider)
    return providers


def _readiness(
    facts: Dict[str, Any],
    *,
    agility_anywhere: bool,
) -> Dict[str, Any]:
    """The readiness facts of one asset or dependency from the properties
    cdxgen wrote about it (``facts`` maps the ``cdx:crypto:*`` names to
    their values). A missing fact is not assessed with its reason."""

    def text(name: str) -> Optional[str]:
        value = facts.get(name)
        return _text(value) if value is not None else None

    def boolean(name: str) -> Optional[bool]:
        value = text(name)
        if value is None:
            return None
        return value.lower() == "true"

    missing = {"notAssessed": "not found in this scan for this asset"}
    readiness: Dict[str, Any] = {}
    # Agility: cdxgen writes it only for occurrences with a name source.
    source = text("cdx:crypto:agility:algorithmSource")
    if source:
        readiness["agility"] = {
            "value": source,
            "callSites": text("cdx:crypto:agility:callSites"),
            "providerPluggable": boolean("cdx:crypto:agility:providerPluggable"),
            "configurationKeys": text("cdx:crypto:agility:configurationKeys"),
        }
    elif agility_anywhere:
        readiness["agility"] = dict(missing)
    else:
        readiness["agility"] = {
            "notAssessed": (
                "cdxgen's agility facts cover only the producers that report a name "
                "source for each use yet"
            ),
            "issue": "cdxgen#4968",
        }
    # First library version with a post-quantum API.
    ready_from = text("cdx:crypto:pqc:libraryReadyFrom")
    if ready_from:
        readiness["library"] = {
            "readyFrom": ready_from,
            "hasPqApi": boolean("cdx:crypto:pqc:libraryHasPqApi"),
            "source": text("cdx:crypto:pqc:librarySource"),
        }
    else:
        readiness["library"] = dict(missing)
    # TLS stack default at the installed version.
    default_kex = text("cdx:crypto:tls:defaultKeyExchange")
    if default_kex:
        groups = text("cdx:crypto:tls:defaultGroups")
        readiness["tlsDefault"] = {
            "value": default_kex,
            "groups": [group.strip() for group in groups.split(",")] if groups else [],
            "source": text("cdx:crypto:tls:defaultSource"),
            "override": text("cdx:crypto:tls:defaultOverride"),
            "hybridPqFrom": text("cdx:crypto:tls:hybridPqFrom"),
            "hybridPqSource": text("cdx:crypto:tls:hybridPqSource"),
            "inherited": text("cdx:crypto:tls:defaultInherited"),
        }
    else:
        readiness["tlsDefault"] = dict(missing)
    # Effective key exchange and forward secrecy.
    effective = text("cdx:crypto:tls:effectiveKeyExchange") or text(
        "cdx:crypto:ssh:effectiveKeyExchange"
    )
    if effective:
        readiness["effectiveKex"] = {
            "value": effective,
            "source": text("cdx:crypto:tls:effectiveSource")
            or text("cdx:crypto:ssh:effectiveSource"),
            "conflict": boolean("cdx:crypto:tls:effectiveConflict")
            or boolean("cdx:crypto:ssh:effectiveConflict"),
        }
    else:
        readiness["effectiveKex"] = dict(missing)
    secrecy = boolean("cdx:crypto:tls:forwardSecrecy")
    if secrecy is not None:
        readiness["forwardSecrecy"] = {"value": secrecy}
    else:
        readiness["forwardSecrecy"] = dict(missing)
    # SSH implementation default.
    ssh_default = text("cdx:crypto:ssh:defaultKeyExchange")
    ssh_kex = text("cdx:crypto:ssh:kexAlgorithms")
    if ssh_default or ssh_kex:
        readiness["sshDefault"] = {
            "value": ssh_default,
            "hybridPq": boolean("cdx:crypto:ssh:defaultHybridPq"),
            "source": text("cdx:crypto:ssh:defaultSource"),
            "configuredKexAlgorithms": ssh_kex,
            "mode": text("cdx:crypto:ssh:kexAlgorithmsMode"),
        }
    else:
        readiness["sshDefault"] = dict(missing)
    return readiness


def _fact_summary(readiness: Dict[str, Any], name: str) -> Optional[str]:
    """One readiness fact as one export cell: the stated value, or
    ``not assessed`` with its reason, never a number."""
    fact = readiness.get(name)
    if not isinstance(fact, dict):
        return "not assessed"
    if fact.get("notAssessed"):
        issue = fact.get("issue")
        reason = str(fact["notAssessed"])
        return f"not assessed ({issue}: {reason})" if issue else f"not assessed ({reason})"
    if name == "agility":
        return str(fact.get("value") or "not assessed")
    if name == "library":
        ready = fact.get("readyFrom") or "?"
        state = "has a post-quantum API" if fact.get("hasPqApi") else "has no post-quantum API yet"
        return f"post-quantum API from {ready} ({state})"
    if name == "tlsDefault":
        text = str(fact.get("value") or "not assessed")
        if fact.get("hybridPqFrom"):
            text += f" (hybrid from {fact['hybridPqFrom']})"
        if fact.get("groups"):
            text += f" [{','.join(fact['groups'])}]"
        return text
    if name == "effectiveKex":
        text = str(fact.get("value") or "not assessed")
        if fact.get("source"):
            text += f" ({fact['source']})"
        return text
    if name == "forwardSecrecy":
        return "yes" if fact.get("value") else "no"
    if name == "sshDefault":
        return str(fact.get("value") or fact.get("configuredKexAlgorithms") or "not assessed")
    return "not assessed"


def _step_for(facts: Dict[str, Any], finding_props: List[Dict[str, str]]) -> Optional[str]:
    """The next step the toolchain states for an asset, composed the way
    cdxgen's migration view composes it: the replacement algorithm, else
    the version that turns the hybrid default on, else the first
    post-quantum library version, else a rule's mitigation."""

    def text(name: str) -> Optional[str]:
        value = facts.get(name)
        return _text(value) if value is not None else None

    replacement = text("cdx:crypto:pqc:replacement")
    if replacement:
        step = f"move to {replacement}"
        api = text("cdx:crypto:pqc:replacementApi")
        runtime = text("cdx:crypto:pqc:replacementMinRuntime")
        if api:
            step += f" ({api}"
            step += f", from {runtime})" if runtime else ")"
        return step
    hybrid_from = text("cdx:crypto:tls:hybridPqFrom")
    if hybrid_from and hybrid_from != "never":
        return f"upgrade to {hybrid_from} or later"
    ready_from = text("cdx:crypto:pqc:libraryReadyFrom")
    if ready_from and text("cdx:crypto:pqc:libraryHasPqApi") == "false":
        return f"move to {ready_from} or later"
    for props in finding_props:
        if props.get("crypto:recommendation"):
            return props["crypto:recommendation"]
    return None


def _asset_identity(asset: Any) -> Tuple[str, str]:
    return (str(getattr(asset, "type", "") or ""), str(getattr(asset, "identity", "") or ""))


def _identity_kind(identity: str) -> Optional[str]:
    for part in identity.split(";"):
        if part.startswith("kind="):
            return part[len("kind=") :]
    return None


def _record_facts(record: Any) -> Dict[str, Any]:
    attributes = getattr(record, "attributes", None)
    return dict(attributes) if isinstance(attributes, dict) else {}


def _merge_facts(into: Dict[str, Any], facts: Dict[str, Any]) -> None:
    for key, value in facts.items():
        if value not in (None, "") and key not in into:
            into[key] = value


def _finding_summary(finding: Dict[str, Any]) -> Dict[str, Any]:
    props = _props_map(finding)
    summary: Dict[str, Any] = {
        "id": str(finding.get("id") or ""),
        "rule": str(finding.get("rule") or ""),
        "kind": props.get("crypto.kind") or "",
        "severity": str(finding.get("severity") or ""),
        "producer": str((finding.get("producer") or {}).get("name") or ""),
        "title": str(finding.get("title") or ""),
    }
    grade = _grade(finding)
    if grade:
        summary["grade"] = grade
    reach = _axis(finding, "reach")
    if reach:
        summary["reach"] = reach
    exposure = _axis(finding, "exposure")
    if exposure:
        summary["exposure"] = exposure
    if props.get("crypto:recommendation"):
        summary["recommendation"] = props["crypto:recommendation"]
    triage = finding.get("triage")
    if isinstance(triage, dict) and triage.get("state"):
        summary["decision"] = {
            key: triage[key]
            for key in ("state", "owner", "mitigation", "due", "author", "expires")
            if triage.get(key)
        }
    return summary


def _rank_key(row: Dict[str, Any], context: Optional[Dict[str, Any]]) -> Tuple[Any, ...]:
    """The ranking inside one action: function first (key establishment
    ahead of signatures while the data must stay secret for years, the
    reverse when it need not), then exposure, then misuse over migration,
    then the policy deadline, then the name. No score is computed."""
    function = str(row.get("function") or "").lower()
    rank = _FUNCTION_ORDER.get(function, 4)
    lifetime = (context or {}).get("data_lifetime_years")
    if isinstance(lifetime, int) and not isinstance(lifetime, bool) and lifetime < 10:
        # Data that need not stay secret long cannot be harvested for a
        # later decryption; the long-lived signatures move first instead.
        if rank == 0:
            rank = 1
        elif rank == 1:
            rank = 0
    exposure = str(row.get("exposure") or "")
    exposure_rank = {"proven": 0, "likely": 1}.get(exposure, 2)
    if (context or {}).get("internet_facing") is True and exposure_rank > 0:
        exposure_rank = 1
    kind_rank = 0 if any(f.get("kind") == "misuse" for f in row.get("findings") or []) else 1
    deadline = str(row.get("deadline") or "9999")
    return (rank, exposure_rank, kind_rank, deadline, str(row.get("name") or ""))


def _document_row(uses, use_row, identity, file, name, fingerprint=None):
    """The row a BOM document component belongs to: the record row of the
    same use when one exists, so a use two producers name is one row, not
    two. A record row matches by identity at the same file; lacking that,
    by fingerprint (a key whose record identity is its fingerprint and
    whose document identity is its name), then by the same name at the
    same file when neither identity names an OID the other contradicts."""
    candidates = [
        row
        for (_type, ident, row_file), row in uses.items()
        if row_file == file and ident == identity[1]
    ]
    if candidates:
        return candidates[0]
    if fingerprint:
        by_fingerprint = [
            row for row in uses.values() if fingerprint.lower() in row["identity"].lower()
        ]
        if len(by_fingerprint) == 1:
            return by_fingerprint[0]
    if name:
        # A protocol asset's identity carries no name (kind=protocol), and
        # its record location may be the absolute path the adapter could
        # not relativize while the document spells the same path: join on
        # identity and name when exactly one row fits.
        same = [
            row
            for row in uses.values()
            if row["identity"] == identity[1]
            and (_text(row["_facts"].get("algorithm")) or _identity_name(row["identity"])) == name
        ]
        if len(same) == 1:
            return same[0]
    if name:
        for (_type, _ident, row_file), row in uses.items():
            if row_file != file:
                continue
            known_name = _text(row["_facts"].get("algorithm")) or _identity_name(row["identity"])
            if known_name != name:
                continue
            known_oid = _identity_field(row["identity"], "oid")
            doc_oid = _identity_field(identity[1], "oid")
            if known_oid and doc_oid and known_oid != doc_oid:
                continue
            return row
    return use_row(identity, file)


def _asset_rows(
    records: List[Any],
    findings: List[Dict[str, Any]],
    documents: List[Dict[str, Any]],
    context: Optional[Dict[str, Any]],
    policy: str,
) -> Tuple[List[Dict[str, Any]], Dict[str, bool]]:
    """One row per crypto asset use: the records of one asset identity at
    one file, merged across producers (their facts union, their reach
    answers listed apart), with the findings about it attached. A use no
    record reached, from a BOM document alone, still gets its row."""
    # Facts anywhere in the scan (for the not-assessed reasons).
    anywhere = {"agility": False, "library": False, "tls": False, "effective": False}
    document_components: List[Dict[str, Any]] = []
    providers: Dict[str, Dict[str, Any]] = {}
    for document in documents:
        document_components.extend(_flatten_components(document))
        for ref, provider in _providers_by_ref(document).items():
            providers.setdefault(ref, provider)
    for component in document_components:
        props = _component_properties(component)
        if _first(props, "cdx:crypto:agility:algorithmSource"):
            anywhere["agility"] = True
        if _first(props, "cdx:crypto:pqc:libraryReadyFrom"):
            anywhere["library"] = True
        if _first(props, "cdx:crypto:tls:defaultKeyExchange"):
            anywhere["tls"] = True
        if _first(props, "cdx:crypto:tls:effectiveKeyExchange") or _first(
            props, "cdx:crypto:ssh:effectiveKeyExchange"
        ):
            anywhere["effective"] = True

    uses: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    def use_row(identity: Tuple[str, str], file: str) -> Dict[str, Any]:
        key = (identity[0], identity[1], file)
        row = uses.get(key)
        if row is None:
            row = {
                "type": identity[0],
                "identity": identity[1],
                "kind": _identity_kind(identity[1]),
                "locations": [],
                "producers": [],
                "purls": [],
                "_facts": {},
                "_reachAnswers": [],
                "findings": [],
            }
            uses[key] = row
        return row

    for record in records:
        if getattr(record, "kind", None) not in ("occurrence", "presence"):
            continue
        producer = str(getattr(getattr(record, "producer", None), "name", "") or "")
        attributes = _record_facts(record)
        if attributes.get("cdx:crypto:agility:algorithmSource"):
            anywhere["agility"] = True
        if attributes.get("cdx:crypto:pqc:libraryReadyFrom"):
            anywhere["library"] = True
        if attributes.get("cdx:crypto:tls:defaultKeyExchange"):
            anywhere["tls"] = True
        if attributes.get("cdx:crypto:tls:effectiveKeyExchange") or attributes.get(
            "cdx:crypto:ssh:effectiveKeyExchange"
        ):
            anywhere["effective"] = True
        locations = [
            loc
            for loc in getattr(record, "locations", None) or ()
            if _text(getattr(loc, "file", None))
        ]
        files = [str(loc.file) for loc in locations] or [""]
        for asset in getattr(getattr(record, "subject", None), "assets", None) or ():
            identity = _asset_identity(asset)
            for file in files:
                row = use_row(identity, file)
                if producer and producer not in row["producers"]:
                    row["producers"].append(producer)
                for purl in getattr(record.subject, "purls", None) or ():
                    if isinstance(purl, str) and purl and purl not in row["purls"]:
                        row["purls"].append(purl)
                for loc in locations:
                    entry = {"file": str(loc.file)}
                    line = getattr(loc, "line", None)
                    if isinstance(line, int):
                        entry["line"] = line
                    if entry not in row["locations"]:
                        row["locations"].append(entry)
                _merge_facts(row["_facts"], attributes)
                reach = _text(attributes.get("crypto:reach"))
                if reach and producer:
                    answer = {
                        "producer": producer,
                        "reach": reach,
                        "engine": _text(attributes.get("crypto:reachEngine")),
                        "granularity": _text(attributes.get("crypto:reachGranularity")),
                    }
                    if answer not in row["_reachAnswers"]:
                        row["_reachAnswers"].append(answer)
                ref = _text(getattr(asset, "ref", None))
                if ref and ref not in row["_facts"].get("_refs", []):
                    row["_facts"].setdefault("_refs", []).append(ref)

    # Assets only a BOM document names (no record reached them): one row
    # per component, at its stated location when it has one.
    by_ref = {
        str(component.get("bom-ref")): component
        for component in document_components
        if _text(component.get("bom-ref"))
    }
    seen_refs: set = set()
    for component in document_components:
        if component.get("type") != "cryptographic-asset":
            continue
        ref = _text(component.get("bom-ref"))
        if ref and "redacted" not in ref:
            # The lifecycle BOMs of one scan repeat the same components;
            # a bom-ref already read from an earlier document adds nothing.
            # A redacted ref is no identity at all: every key component
            # dep-scan redacted shares it, so it never dedupes.
            if ref in seen_refs:
                continue
            seen_refs.add(ref)
        props = _component_properties(component)
        crypto = (
            component.get("cryptoProperties")
            if isinstance(component.get("cryptoProperties"), dict)
            else {}
        )
        identity = _document_identity(component, crypto)
        if identity is None:
            continue
        location_text = _first(props, "cdx:crypto:sourceLocation") or ""
        spellings = [location_text] + [
            str(occ.get("location") or "")
            for occ in (component.get("evidence") or {}).get("occurrences") or []
            if isinstance(occ, dict)
        ]
        spellings = [spelling for spelling in spellings if spelling]
        file = _parse_spelling(spellings[0])[0] if spellings else ""
        fingerprint = None
        for holder in (
            crypto.get("relatedCryptoMaterialProperties"),
            crypto.get("certificateProperties"),
        ):
            if isinstance(holder, dict) and isinstance(holder.get("fingerprint"), dict):
                fingerprint = _text(holder["fingerprint"].get("content"))
                if fingerprint:
                    break
        row = _document_row(
            uses, use_row, identity, file, _text(component.get("name")), fingerprint
        )
        for spelling in spellings:
            parsed_file, line = _parse_spelling(spelling)
            entry: Dict[str, Any] = {"file": parsed_file}
            if line is not None:
                entry["line"] = line
            if entry not in row["locations"]:
                row["locations"].append(entry)
        if ref:
            row["_facts"].setdefault("_refs", [])
            if ref not in row["_facts"]["_refs"]:
                row["_facts"]["_refs"].append(ref)
        for name, values in props.items():
            _merge_facts(row["_facts"], {name: values[0] if len(values) == 1 else values})
        protocol_props = crypto.get("protocolProperties")
        cert_props = crypto.get("certificateProperties")
        validity = cert_props.get("validity") if isinstance(cert_props, dict) else None
        _merge_facts(
            row["_facts"],
            {
                "notValidAfter": (
                    _text(validity.get("notValidAfter"))
                    if isinstance(validity, dict)
                    else _text(cert_props.get("notValidAfter"))
                    if isinstance(cert_props, dict)
                    else None
                ),
                "protocolType": _text(protocol_props.get("type"))
                if isinstance(protocol_props, dict)
                else None,
                "algorithm": _text(component.get("name")),
                "primitive": _text((crypto.get("algorithmProperties") or {}).get("primitive"))
                if isinstance(crypto.get("algorithmProperties"), dict)
                else None,
                "assetType": _text(crypto.get("assetType")),
                "oid": _text(crypto.get("oid")),
                "parameterSetIdentifier": _text(
                    (crypto.get("algorithmProperties") or {}).get("parameterSetIdentifier")
                )
                if isinstance(crypto.get("algorithmProperties"), dict)
                else None,
            },
        )
        # A key's class is its algorithm's: cdxgen derives it through the
        # algorithmRef when it classifies a CBOM for its own view, and the
        # key component itself carries no class property.
        material = crypto.get("relatedCryptoMaterialProperties")
        algorithm_ref = _text(material.get("algorithmRef")) if isinstance(material, dict) else None
        if algorithm_ref and "cdx:crypto:pqc:class" not in row["_facts"]:
            algorithm_component = by_ref.get(algorithm_ref)
            if isinstance(algorithm_component, dict):
                klass = _first(_component_properties(algorithm_component), "cdx:crypto:pqc:class")
                if klass:
                    row["_facts"]["cdx:crypto:pqc:class"] = klass
                    row["_facts"]["_algorithmRefClass"] = klass
        provider = providers.get(ref or "")
        if provider is not None:
            _merge_facts(row["_facts"], {"_provider": provider})
            purl = _text(provider.get("purl"))
            if purl and purl not in row["purls"]:
                row["purls"].append(purl)

    rows: List[Dict[str, Any]] = []
    for row in uses.values():
        facts = row.pop("_facts")
        refs = facts.pop("_refs", [])
        provider = facts.pop("_provider", None)
        attached = _findings_for_asset(row, findings)
        row["findings"] = attached
        _finish_asset_row(
            row, facts, refs, provider, attached, anywhere, context, policy, documents
        )
        rows.append(row)
    rows.sort(key=lambda item: _rank_key(item, context))
    return rows, anywhere


def _document_identity(
    component: Dict[str, Any], crypto: Dict[str, Any]
) -> Optional[Tuple[str, str]]:
    """The (type, identity) a BOM crypto component carries, in the shape
    the evidence records spell it, read from its bom-ref when the ref
    names one and from its cryptoProperties otherwise."""
    ref = str(component.get("bom-ref") or "")
    if ref:
        try:
            from analysis_lib.findings.assets import asset_from_bom_ref

            asset = asset_from_bom_ref(ref)
            if asset is not None:
                return (asset.type, asset.identity)
        except Exception:  # noqa: BLE001 - a ref that names no asset falls through
            pass
    asset_type = _text(crypto.get("assetType")) or ""
    kind = {
        "algorithm": "algorithm",
        "certificate": "certificate",
        "protocol": "protocol",
        "related-crypto-material": "material",
    }.get(asset_type)
    if not kind:
        return None
    oid = _text(crypto.get("oid"))
    params = None
    algorithm = crypto.get("algorithmProperties")
    if isinstance(algorithm, dict):
        params = _text(algorithm.get("parameterSetIdentifier"))
    if oid:
        identity = f"kind={kind};oid={oid}"
        if params:
            identity += f";params={params}"
        return ("crypto-asset", identity)
    name = _text(component.get("name")) or kind
    return ("crypto-asset", f"kind={kind};name={name}")


def _findings_for_asset(
    row: Dict[str, Any], findings: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    ident = (row["type"], row["identity"])
    out = []
    files = {loc.get("file") for loc in row["locations"]}
    for finding in findings:
        assets = [
            (str(asset.get("type") or ""), str(asset.get("identity") or ""))
            for asset in finding.get("assets") or []
            if isinstance(asset, dict)
        ]
        if ident not in assets:
            continue
        locations = [
            str(loc.get("file")) for loc in finding.get("locations") or [] if isinstance(loc, dict)
        ]
        if files and locations and not files.intersection(locations) and len(assets) > 1:
            continue
        out.append(_finding_summary(finding))
    return out


def _deadline(facts: Dict[str, Any], policy: str) -> Optional[str]:
    disallowed = facts.get("cdx:crypto:pqc:disallowedAfter")
    if isinstance(disallowed, str) and disallowed.strip():
        return disallowed.strip()
    transition = facts.get("cdx:crypto:pqc:transition")
    return _text(transition)


def _finish_asset_row(
    row: Dict[str, Any],
    facts: Dict[str, Any],
    refs: List[str],
    provider: Optional[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    anywhere: Dict[str, bool],
    context: Optional[Dict[str, Any]],
    policy: str,
    documents: List[Dict[str, Any]],
) -> None:
    facts.pop("_algorithmRefClass", None)
    props_cdx = {key: value for key, value in facts.items() if isinstance(key, str)}
    # Provider facts (library readiness, TLS/SSH defaults) ride beside the
    # asset's own: prefix them so the readiness reader finds both.
    readiness_facts: Dict[str, Any] = dict(props_cdx)
    if isinstance(provider, dict):
        for name, values in _component_properties(provider).items():
            readiness_facts.setdefault(name, values[0] if len(values) == 1 else values)
        if _text(provider.get("version")):
            readiness_facts.setdefault("_providerVersion", provider["version"])
    # The metadata component's TLS defaults describe the stack this asset
    # runs on when nothing closer states them (a Go main module).
    for document in documents:
        metadata = document.get("metadata") if isinstance(document, dict) else None
        root = metadata.get("component") if isinstance(metadata, dict) else None
        if isinstance(root, dict):
            for name, values in _component_properties(root).items():
                if name.startswith("cdx:crypto:tls:default") or name.startswith(
                    "cdx:crypto:tls:hybridPq"
                ):
                    readiness_facts.setdefault(name, values[0] if len(values) == 1 else values)
    name = (
        _text(facts.get("algorithm"))
        or _text(readiness_facts.get("cdx:crypto:algorithm"))
        or _identity_name(row["identity"])
    )
    row["name"] = name
    crypto = facts.get("assetType")
    if crypto and not row.get("kind"):
        row["kind"] = str(crypto)
    row["algorithm"] = name
    oid = _text(facts.get("oid")) or _identity_field(row["identity"], "oid")
    if oid:
        row["oid"] = oid
    params = _text(facts.get("parameterSetIdentifier")) or _identity_field(
        row["identity"], "params"
    )
    if params:
        row["keySize"] = params
    primitive = _text(facts.get("primitive"))
    functions = primitive or _text(facts.get("cdx:crypto:tls:configSource"))
    if primitive:
        row["function"] = primitive
    elif _text(facts.get("cryptoFunctions")):
        row["function"] = facts["cryptoFunctions"]
    for source, target in (
        ("cdx:crypto:pqc:class", "pqcClass"),
        ("cdx:crypto:cnsa:status", "cnsaStatus"),
        ("cdx:crypto:pqc:replacement", "replacement"),
        ("cdx:crypto:pqc:replacementApi", "replacementApi"),
        ("cdx:crypto:pqc:replacementMinRuntime", "replacementMinRuntime"),
        ("cdx:crypto:tls:configuredGroups", "configuredGroups"),
        ("cdx:crypto:tls:configuredHybridPq", "configuredHybridPq"),
        ("cdx:crypto:tls:pqOutcome", "pqOutcome"),
        ("cdx:crypto:ssh:kexAlgorithms", "sshKexAlgorithms"),
        ("cdx:crypto:exposedBy", "exposedBy"),
    ):
        value = _text(facts.get(source))
        if value:
            row[target] = value
    protocol = None
    if row.get("kind") == "protocol":
        # The protocol type cdxgen states (tls, ssh, ipsec), from the
        # component's protocolProperties when a document carried it, else
        # from the configuration source that produced the asset; the
        # asset's name (sshd_config, openssl.cnf) is not its type.
        protocol = _text(facts.get("protocolType")) or _text(facts.get("protocol"))
        if not protocol:
            config_source = _text(facts.get("cdx:crypto:tls:configSource")) or ""
            if config_source == "openssh":
                protocol = "ssh"
            elif config_source == "ipsec":
                protocol = "ipsec"
            elif (name or "").lower() in ("tls", "ssh", "ipsec"):
                protocol = (name or "").lower()
            elif facts.get("cdx:crypto:tls:effectiveKeyExchange") or facts.get(
                "cdx:crypto:tls:configuredGroups"
            ):
                protocol = "tls"
        if protocol:
            protocol = protocol.lower()
            row["protocol"] = protocol
    deadline = _deadline(facts, policy)
    if deadline:
        row["deadline"] = deadline
    row["readiness"] = _readiness(readiness_facts, agility_anywhere=anywhere["agility"])
    if isinstance(provider, dict) and readiness_facts.get("cdx:crypto:pqc:libraryReadyFrom"):
        row["readiness"]["library"]["component"] = _text(provider.get("purl")) or _text(
            provider.get("name")
        )
        row["readiness"]["library"]["version"] = _text(provider.get("version"))
        has = row["readiness"]["library"].get("hasPqApi")
        row["readiness"]["library"]["onPqVersion"] = has
    # Reach: the strongest answer any producer gave for this use, with the
    # answers themselves kept apart per producer.
    answers = row.pop("_reachAnswers", [])
    if answers:
        row["reachAnswers"] = answers
        best = min(answers, key=lambda answer: _REACH_ORDER.get(answer["reach"], 4))
        row["reach"] = best["reach"]
        if best.get("engine"):
            row["reachEngine"] = best["engine"]
        if best.get("granularity"):
            row["reachGranularity"] = best["granularity"]
    elif findings:
        for finding in findings:
            if finding.get("reach"):
                row["reach"] = finding["reach"]
                break
    exposure = None
    for finding in findings:
        if finding.get("exposure"):
            exposure = finding["exposure"]
            break
    if exposure:
        row["exposure"] = exposure
    elif _text(facts.get("crypto:exposure")):
        row["exposure"] = facts["crypto:exposure"]
    grades = [finding["grade"] for finding in findings if finding.get("grade")]
    if grades:
        row["grade"] = min(grades, key=lambda grade: _GRADE_ORDER.get(grade, 6))
    # Owner, mitigation and due: the decision on an attached finding wins,
    # then the project context.
    decision = None
    for finding in findings:
        if finding.get("decision"):
            decision = dict(finding["decision"])
            break
    owner = (decision or {}).get("owner") or (context or {}).get("owner")
    if owner:
        row["owner"] = owner
    if decision:
        row["decision"] = decision
        if decision.get("mitigation"):
            row["mitigation"] = decision["mitigation"]
        if decision.get("due"):
            row["due"] = decision["due"]
    # Non-upgradable marking from the project context.
    subjects = (
        list(row.get("purls") or [])
        + [loc.get("file") for loc in row.get("locations") or []]
        + [row.get("name")]
        + [
            _parse_spelling(str(facts.get("cdx:crypto:sourceLocation") or ""))[0]
            if facts.get("cdx:crypto:sourceLocation")
            else None
        ]
    )
    for subject in subjects:
        reason = crypto_settings.non_upgradable_reason(context, str(subject or ""))
        if reason:
            row["nonUpgradable"] = reason
            break
    # Actions.
    action_facts = dict(facts)
    for key in (
        "cdx:crypto:tls:defaultKeyExchange",
        "cdx:crypto:tls:effectiveKeyExchange",
        "cdx:crypto:tls:configuredHybridPq",
    ):
        if readiness_facts.get(key) is not None:
            action_facts.setdefault(key, readiness_facts[key])
    if row.get("kind"):
        action_facts.setdefault("kind", row["kind"])
    if protocol:
        action_facts.setdefault("protocol", protocol)
    if refs and _tls_reachable(refs, documents):
        action_facts["tlsReachable"] = "true"
    actions = actions_for_asset(action_facts)
    for finding in findings:
        action = _finding_action(finding)
        if action and action not in actions:
            actions.append(action)
    if row.get("nonUpgradable") and "triage" not in actions:
        actions.append("triage")
    row["actions"] = [action for action, _t, _d in ACTIONS if action in actions]
    row["pqcAction"] = next((a for a in row["actions"] if a != "inventory"), "inventory")
    merged_facts = {**facts, **{k: v for k, v in readiness_facts.items() if k not in facts}}
    step = _step_for(
        merged_facts,
        [{"crypto:recommendation": finding.get("recommendation") or ""} for finding in findings],
    )
    if step:
        row["step"] = step
    if row.get("purls"):
        row["component"] = row["purls"][0]
    if context:
        if context.get("data_lifetime_years") is not None:
            row["dataLifetimeYears"] = context["data_lifetime_years"]
        if context.get("impact"):
            row["impact"] = context["impact"]


def _identity_field(identity: str, field: str) -> Optional[str]:
    prefix = field + "="
    for part in identity.split(";"):
        if part.startswith(prefix):
            return part[len(prefix) :]
    return None


def _identity_name(identity: str) -> str:
    return _identity_field(identity, "name") or _identity_field(identity, "oid") or identity


def _parse_spelling(spelling: str) -> Tuple[str, Optional[int]]:
    """A cdxgen location spelling (``file``, ``file:line`` or
    ``file:line:column``) as its file and line."""
    parts = spelling.split(":")
    numbers: List[int] = []
    while len(parts) > 1 and parts[-1].isdigit() and len(numbers) < 2:
        numbers.append(int(parts.pop()))
    numbers.reverse()
    return ":".join(parts), (numbers[0] if numbers else None)


def _tls_reachable(refs: List[str], documents: List[Dict[str, Any]]) -> bool:
    """Whether any of ``refs`` is a constituent of a TLS protocol asset in
    the same documents, through relatedCryptographicAssets or a
    dependency row: cdxgen's reachability, read from the documents."""
    wanted = {ref.split("#")[-1] for ref in refs}
    for document in documents:
        for component in _flatten_components(document):
            crypto = component.get("cryptoProperties")
            if not isinstance(crypto, dict):
                continue
            protocol = crypto.get("protocolProperties")
            if not isinstance(protocol, dict) or str(protocol.get("type") or "").lower() != "tls":
                continue
            for related in protocol.get("relatedCryptographicAssets") or []:
                ref = related.get("ref") if isinstance(related, dict) else None
                if isinstance(ref, str) and ref.split("#")[-1] in wanted:
                    return True
    return False


def _finding_action(finding: Dict[str, Any]) -> Optional[str]:
    if finding.get("kind") != "migration":
        return None
    return action_for_rule(str(finding.get("rule") or "")) or None


def _dependency_rows(
    documents: List[Dict[str, Any]], anywhere: Dict[str, bool]
) -> List[Dict[str, Any]]:
    """One row per component that carries a readiness fact: a library's
    first post-quantum version, a TLS stack's default, an SSH
    implementation's default, on the component itself (the metadata
    component included, which is where a Go main module's TLS defaults
    live)."""
    rows: List[Dict[str, Any]] = []
    seen = set()
    for document in documents:
        for component in _flatten_components(document):
            props = _component_properties(component)
            keys = (
                "cdx:crypto:pqc:libraryReadyFrom",
                "cdx:crypto:tls:defaultKeyExchange",
                "cdx:crypto:ssh:defaultKeyExchange",
                "cdx:crypto:ssh:defaultHybridPq",
            )
            if not any(props.get(key) for key in keys):
                continue
            purl = _text(component.get("purl"))
            name = _text(component.get("name")) or purl or "component"
            version = _text(component.get("version"))
            key = (purl or name, version or "")
            if key in seen:
                continue
            seen.add(key)
            facts = {
                name_: (values[0] if len(values) == 1 else values)
                for name_, values in props.items()
            }
            readiness = _readiness(facts, agility_anywhere=anywhere["agility"])
            if readiness.get("library", {}).get("readyFrom"):
                readiness["library"]["version"] = version
                readiness["library"]["onPqVersion"] = readiness["library"].get("hasPqApi")
            row: Dict[str, Any] = {
                "name": name,
                "component": purl or name,
                "readiness": readiness,
                "actions": [],
            }
            if version:
                row["version"] = version
            for source, target in (
                ("cdx:crypto:pqc:libraryReadyFrom", "pqReadyFrom"),
                ("cdx:crypto:pqc:libraryHasPqApi", "libraryHasPqApi"),
                ("cdx:crypto:tls:defaultKeyExchange", "tlsDefault"),
                ("cdx:crypto:ssh:defaultKeyExchange", "sshDefault"),
                ("cdx:crypto:ssh:defaultHybridPq", "sshDefaultHybridPq"),
            ):
                if _first(props, source):
                    row[target] = _first(props, source)
            actions = []
            if row.get("tlsDefault") == "classical":
                actions.append("tls")
            if row.get("libraryHasPqApi") == "false":
                actions.append("update")
            if row.get("sshDefaultHybridPq") == "false":
                actions.append("update")
            row["actions"] = actions
            step = _step_for(facts, [])
            if step:
                row["step"] = step
            rows.append(row)
    rows.sort(key=lambda row: str(row.get("component") or row.get("name") or ""))
    return rows


def _coverage_rows(
    manifest: Optional[Dict[str, Any]],
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Per-language assessed/not-assessed from the manifest's crypto
    analyzer entries, merged by language, and the entries' reasons."""
    languages: Dict[str, Any] = {}
    reasons: List[Dict[str, Any]] = []
    saw_entry = False
    for entry in (manifest or {}).get("analyzers") or []:
        if not isinstance(entry, dict) or entry.get("name") != "crypto":
            continue
        saw_entry = True
        run = entry.get("run") if isinstance(entry.get("run"), dict) else {}
        coverage = run.get("coverage") if isinstance(run.get("coverage"), dict) else {}
        for language, block in (coverage.get("languages") or {}).items():
            if isinstance(block, dict) and language not in languages:
                languages[language] = block
        if entry.get("status") != "completed" and entry.get("reason"):
            reasons.append(
                {
                    "fact": "crypto analysis",
                    "subject": str(entry.get("projectType") or "scan"),
                    "producer": "dep-scan",
                    "reason": str(entry["reason"]),
                }
            )
        for caveat in entry.get("caveats") or []:
            if isinstance(caveat, dict) and caveat.get("detail"):
                reasons.append(
                    {
                        "fact": "crypto coverage",
                        "subject": str(entry.get("projectType") or "scan"),
                        "producer": "dep-scan",
                        "reason": str(caveat["detail"]),
                    }
                )
    return ({"languages": languages, "sawEntry": saw_entry} if saw_entry else {}), reasons


def _not_assessed(
    manifest: Optional[Dict[str, Any]],
    coverage: Dict[str, Any],
    evidence_problem: Optional[str],
    entry_reasons: List[Dict[str, Any]],
    has_documents: bool,
) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    entries = [
        entry
        for entry in (manifest or {}).get("analyzers") or []
        if isinstance(entry, dict) and entry.get("name") == "crypto"
    ]
    if not entries:
        stages = [
            stage
            for stage in (manifest or {}).get("stages") or []
            if isinstance(stage, dict) and stage.get("name") == "crypto"
        ]
        reason = "the manifest carries no crypto analyzer entry"
        for stage in stages:
            if stage.get("reason"):
                reason = str(stage["reason"])
                break
        rows.append(
            {
                "fact": "crypto analysis",
                "subject": "scan",
                "producer": "dep-scan",
                "reason": reason,
            }
        )
    rows.extend(entry_reasons)
    for language, block in sorted((coverage.get("languages") or {}).items()):
        if block.get("status") == "not-assessed":
            rows.append(
                {
                    "fact": f"crypto coverage ({language})",
                    "subject": language,
                    "producer": ", ".join(block.get("producers") or []) or "cdxgen",
                    "reason": str(block.get("reason") or "no crypto producer read this language"),
                }
            )
    if evidence_problem:
        rows.append(
            {
                "fact": "crypto evidence",
                "subject": "scan",
                "producer": "dep-scan",
                "reason": evidence_problem
                + (
                    "; the assets below are read from the scan's BOM documents"
                    if has_documents
                    else ""
                ),
            }
        )
    seen = set()
    unique = []
    for row in rows:
        key = (row["fact"], row["subject"], row["reason"])
        if key not in seen:
            seen.add(key)
            unique.append(row)
    return unique


def context_from_manifest(
    manifest: Optional[Dict[str, Any]],
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """The ``[crypto]`` table a scan recorded in its manifest options,
    validated; a table the scan recorded wrongly (a hand-edited manifest)
    comes back as a reason, never applied."""
    options = (manifest or {}).get("options") or {}
    raw = options.get("crypto") if isinstance(options, dict) else None
    if raw is None:
        return None, None
    try:
        normalized = crypto_settings.validate(raw)
    except crypto_settings.CryptoSettingsError as exc:
        return None, f"the [crypto] table the scan recorded is unusable: {exc}"
    return (normalized or None), "manifest options" if normalized else None


def context_from_documents(documents: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The project context a CBOM carries on its metadata component as
    ``depscan:crypto:*`` properties, when the scan's CBOM recorded it."""
    wanted = {
        "depscan:crypto:dataLifetimeYears": "data_lifetime_years",
        "depscan:crypto:impact": "impact",
        "depscan:crypto:owner": "owner",
        "depscan:crypto:internetFacing": "internet_facing",
    }
    for document in documents:
        metadata = document.get("metadata") if isinstance(document, dict) else None
        root = metadata.get("component") if isinstance(metadata, dict) else None
        if not isinstance(root, dict):
            continue
        props = _component_properties(root)
        context: Dict[str, Any] = {}
        for name, key in wanted.items():
            value = _first(props, name)
            if value is None:
                continue
            if key == "data_lifetime_years":
                try:
                    context[key] = int(value)
                except ValueError:
                    continue
            elif key == "internet_facing":
                context[key] = value.lower() == "true"
            else:
                context[key] = value
        non_upgradable = _first(props, "depscan:crypto:nonUpgradable")
        if non_upgradable:
            try:
                entries = json.loads(non_upgradable)
            except ValueError:
                entries = None
            normalized = []
            for entry in entries if isinstance(entries, list) else []:
                if not isinstance(entry, dict):
                    continue
                kind = str(entry.get("kind") or "")
                subject = _text(entry.get("subject"))
                reason = _text(entry.get("reason"))
                if kind in crypto_settings.NON_UPGRADABLE_SUBJECTS and subject and reason:
                    normalized.append(
                        {
                            "kind": kind,
                            kind: subject,
                            "subject": subject,
                            "reason": reason,
                        }
                    )
            if normalized:
                context["non_upgradable"] = normalized
        if context:
            return context
    return None


def project_agility(documents: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The project-level agility summary cdxgen writes on the metadata
    component, as stated, or the not-assessed reason when it wrote none."""
    summary: Dict[str, Any] = {}
    for document in documents:
        metadata = document.get("metadata") if isinstance(document, dict) else None
        root = metadata.get("component") if isinstance(metadata, dict) else None
        if not isinstance(root, dict):
            continue
        for name, values in _component_properties(root).items():
            if name.startswith("cdx:crypto:agility:"):
                summary[name[len("cdx:crypto:agility:") :]] = (
                    values[0] if len(values) == 1 else values
                )
    if summary:
        return summary
    return {
        "notAssessed": (
            "cdxgen wrote no project agility summary in this scan; its agility "
            "facts cover only producers that report a name source yet"
        ),
        "issue": "cdxgen#4968",
    }


def view(
    records: Optional[Iterable[Any]],
    findings: Optional[Iterable[Any]],
    manifest: Optional[Dict[str, Any]] = None,
    *,
    documents: Optional[List[Dict[str, Any]]] = None,
    project_context: Optional[Dict[str, Any]] = None,
    context_source: Optional[str] = None,
    context_problem: Optional[str] = None,
    policy: str = DEFAULT_POLICY,
    since: Optional[str] = None,
    evidence_problem: Optional[str] = None,
) -> Dict[str, Any]:
    """The crypto view document of one scan: asset uses and dependency
    readiness rows laid out under the six actions, the findings about
    them, the project context they were ranked with, coverage per
    language, and the explicit not-assessed list. No score anywhere."""
    held_records = list(records or [])
    held_findings = [
        finding
        for finding in findings or []
        if isinstance(finding, dict) and finding.get("category") == "crypto"
    ]
    held_documents = [doc for doc in documents or [] if isinstance(doc, dict)]
    if project_context is None and not context_problem:
        project_context, source = context_from_manifest(manifest)
        if project_context is None:
            project_context = context_from_documents(held_documents)
            if project_context is not None:
                source = "scan CBOM"
        context_source = context_source or source
    context = project_context
    assets, anywhere = _asset_rows(held_records, held_findings, held_documents, context, policy)
    dependencies = _dependency_rows(held_documents, anywhere)
    coverage, entry_reasons = _coverage_rows(manifest)
    not_assessed = _not_assessed(
        manifest, coverage, evidence_problem, entry_reasons, bool(held_documents)
    )
    if context_problem:
        not_assessed.append(
            {
                "fact": "project context",
                "subject": "scan",
                "producer": "dep-scan",
                "reason": context_problem,
            }
        )
    assessed_languages = {
        language
        for language, block in (coverage.get("languages") or {}).items()
        if isinstance(block, dict) and block.get("status") == "assessed"
    }
    crypto_findings = [_finding_summary(finding) for finding in held_findings]
    project = ""
    for document in held_documents:
        metadata = document.get("metadata") if isinstance(document, dict) else None
        root = metadata.get("component") if isinstance(metadata, dict) else None
        if isinstance(root, dict) and _text(root.get("name")):
            project = str(root["name"]).strip()
            break
    actions = []
    for action_id, title, detail in ACTIONS:
        items = [row for row in assets if action_id in (row.get("actions") or [])]
        deps = [row for row in dependencies if action_id in (row.get("actions") or [])]
        action: Dict[str, Any] = {
            "id": action_id,
            "title": title,
            "detail": detail,
            "count": len(items) + len(deps),
            "items": items,
            "dependencies": deps,
        }
        actions.append(action)
    document: Dict[str, Any] = {
        "policy": policy,
        "project": project,
        "actions": actions,
        "assets": assets,
        "dependencies": dependencies,
        "findings": crypto_findings,
        "notAssessed": not_assessed,
        "coverage": coverage.get("languages") or {},
        "projectAgility": project_agility(held_documents),
    }
    if context:
        document["projectContext"] = context
        if context_source:
            document["projectContextSource"] = context_source
    else:
        document["projectContext"] = None
    if not assets and not dependencies and not held_findings:
        if assessed_languages:
            document["emptyState"] = (
                "Crypto was assessed for "
                + ", ".join(sorted(assessed_languages))
                + " and no cryptographic assets were found. That is an assessed "
                "empty inventory for those languages, not a statement that there "
                "is nothing to migrate in languages no producer read."
            )
        elif not coverage.get("sawEntry"):
            document["emptyState"] = (
                "The crypto analysis did not run in this scan, so the crypto "
                "inventory is not assessed. See the not-assessed rows."
            )
        elif coverage.get("languages"):
            document["emptyState"] = (
                "The crypto analysis did not assess any language in this scan, "
                "so the crypto inventory is not assessed. See the not-assessed "
                "rows for the reason."
            )
        else:
            document["emptyState"] = (
                "The crypto analysis did not complete in this scan, so the crypto "
                "inventory is not assessed. See the not-assessed rows for the reason."
            )
    if since is not None:
        document["since"] = {
            "baseline": str(since),
            "available": False,
            "reason": "not available until the progress view",
        }
    return document


def documents_for_scan(scan_dir: Any, manifest: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The BOM and CBOM documents a saved scan directory holds, read from
    the files its manifest lists (the CBOM first), each refused when it
    leads out of the scan directory. A document that cannot be read is
    skipped; the view's caller states the gap from the records instead."""
    from depscan.lib.scan_directory import CBOM_FILE, output_path

    documents: List[Dict[str, Any]] = []
    seen = set()
    candidates: List[str] = []
    if scan_dir and os.path.isfile(os.path.join(str(scan_dir), CBOM_FILE)):
        candidates.append(CBOM_FILE)
    for entry in (manifest or {}).get("files") or []:
        if not isinstance(entry, dict) or entry.get("role") not in ("bom", "cbom"):
            continue
        relative = entry.get("path") or entry.get("file")
        if relative:
            candidates.append(str(relative))
    for relative in candidates:
        if relative in seen:
            continue
        seen.add(relative)
        try:
            path = output_path(str(scan_dir), relative)
        except (ValueError, TypeError):
            continue
        try:
            with open(path, encoding="utf-8") as handle:
                document = json.load(handle)
        except (OSError, ValueError):
            continue
        if isinstance(document, dict) and isinstance(document.get("components"), list):
            documents.append(document)
    return documents


def crypto_facts(
    scan_dir: Any,
    findings: Optional[Iterable[Any]],
    manifest: Optional[Dict[str, Any]] = None,
    *,
    policy: str = DEFAULT_POLICY,
    since: Optional[str] = None,
    project_context: Optional[Dict[str, Any]] = None,
    context_source: Optional[str] = None,
) -> Dict[str, Any]:
    """The crypto view of a saved scan directory, from its evidence
    store, its BOM documents, its findings and its manifest: the HTML
    report, the JSON export and the MCP tool read the same facts."""
    records, problem = load_records(scan_dir)
    documents = documents_for_scan(scan_dir, manifest) if scan_dir else []
    return view(
        records,
        findings,
        manifest,
        documents=documents,
        project_context=project_context,
        context_source=context_source,
        policy=policy,
        since=since,
        evidence_problem=problem,
    )


def view_for_result(
    result: Any,
    *,
    policy: str = DEFAULT_POLICY,
    since: Optional[str] = None,
    project_context: Optional[Dict[str, Any]] = None,
    context_source: Optional[str] = None,
    records: Optional[List[Any]] = None,
    documents: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """The crypto view of a loaded scan result (the verb, the report).
    ``records`` and ``documents`` may be passed by a scan-time caller
    that holds them live; otherwise they are read from the scan
    directory the result came from."""
    scan_dir = getattr(result, "reports_dir", None)
    evidence_problem = None
    if records is None:
        records, evidence_problem = load_records(scan_dir)
    if documents is None:
        documents = documents_for_scan(scan_dir, getattr(result, "manifest", None))
    return view(
        records,
        getattr(result, "findings", []) or [],
        getattr(result, "manifest", None),
        documents=documents,
        project_context=project_context,
        context_source=context_source,
        policy=policy,
        since=since,
        evidence_problem=evidence_problem,
    )


def _item_line(row: Dict[str, Any]) -> str:
    locations = row.get("locations") or []
    where = ""
    if locations:
        first = locations[0]
        where = f" at {first.get('file')}"
        if isinstance(first.get("line"), int):
            where += f":{first['line']}"
    parts = [str(row.get("name") or row.get("component") or "")]
    if row.get("version"):
        parts.append(f" {row['version']}")
    if where:
        parts.append(where)
    detail = []
    if row.get("pqcClass"):
        detail.append(str(row["pqcClass"]))
    if row.get("cnsaStatus"):
        detail.append(f"CNSA {row['cnsaStatus']}")
    if row.get("reach"):
        detail.append(f"reach {row['reach']}")
    if row.get("grade"):
        detail.append(f"grade {row['grade']}")
    if row.get("nonUpgradable"):
        detail.append(f"non-upgradable: {row['nonUpgradable']}")
    if detail:
        parts.append(" (" + ", ".join(detail) + ")")
    if row.get("step"):
        parts.append(f" - {row['step']}")
    return "".join(parts)


def short_rows(document: Dict[str, Any], cap: int = SHORT_ITEMS_CAP) -> List[Dict[str, Any]]:
    """The short form every surface prints: one section per action with
    its count and its first items as lines, the not-assessed count, and
    the empty statement when there is nothing to list. ``cap`` bounds
    the items per action; the full counts ride beside every section."""
    sections = []
    for action in document.get("actions") or []:
        rows = [_item_line(row) for row in action.get("items") or []]
        rows += [_item_line(row) for row in action.get("dependencies") or []]
        total = int(action.get("count") or len(rows))
        sections.append(
            {
                "id": action.get("id"),
                "title": action.get("title"),
                "detail": action.get("detail"),
                "count": total,
                "rows": rows[:cap],
                "truncated": max(0, total - min(total, cap)),
            }
        )
    return sections


def readiness_text(readiness: Optional[Dict[str, Any]]) -> str:
    """All readiness facts of one row as one cell: each fact stated or not
    assessed with its reason, never a score."""
    labels = (
        ("agility", "agility"),
        ("library", "library"),
        ("tlsDefault", "TLS default"),
        ("effectiveKex", "effective kex"),
        ("forwardSecrecy", "forward secrecy"),
        ("sshDefault", "SSH default"),
    )
    return "; ".join(f"{label}: {_fact_summary(readiness or {}, key)}" for key, label in labels)


def _empty_line(document: Dict[str, Any]) -> Optional[str]:
    return _text(document.get("emptyState"))


def print_short_form(document: Dict[str, Any], console: Any, cap: int = SHORT_ITEMS_CAP) -> None:
    """Print the short form on the console (and, through the recording
    console, into ``depscan.txt``): the same lines the level 2 report
    and the HTML section state."""
    empty = _empty_line(document)
    if empty:
        console.print(escape(empty))
    for section in short_rows(document, cap):
        if not section["count"]:
            continue
        console.print(f"{section['title']}: {section['count']} item(s)")
        for line in section["rows"]:
            console.print(f"  - {escape(line)}")
        if section["truncated"]:
            console.print(
                f"  (and {section['truncated']} more; depscan crypto --format json holds them all)"
            )
    not_assessed = document.get("notAssessed") or []
    if not_assessed:
        console.print(f"Not assessed: {len(not_assessed)} item(s)")
        for row in not_assessed[:10]:
            console.print(
                f"  - {escape(str(row.get('fact') or ''))}: {escape(str(row.get('reason') or ''))}"
            )
        if len(not_assessed) > 10:
            console.print(f"  (and {len(not_assessed) - 10} more; the JSON export holds them all)")


def print_tables(document: Dict[str, Any], console: Any) -> None:
    """The full console rendering of the view for ``depscan crypto``
    without a cap: one table per action that holds items, then the
    not-assessed rows. The caption of each table is its item count."""
    empty = _empty_line(document)
    if empty:
        console.print(escape(empty))
    for action in document.get("actions") or []:
        items = list(action.get("items") or []) + list(action.get("dependencies") or [])
        if not items:
            continue
        table = Table(
            title=str(action.get("title") or action.get("id") or ""),
            box=box.DOUBLE_EDGE,
            header_style="bold magenta",
            show_lines=True,
            min_width=120,
            caption=f"count: {len(items)}",
        )
        show_readiness = action.get("id") in ("tls", "update")
        headers = ["Item", "Function", "Class / CNSA", "Reach", "Grade", "Owner", "Due"]
        if show_readiness:
            headers.append("Readiness")
        headers.append("Next step")
        for header in headers:
            table.add_column(
                header=header,
                vertical="top",
                overflow="fold" if header in ("Item", "Readiness", "Next step") else "ellipsis",
            )
        for row in items:
            klass = ", ".join(
                part
                for part in (
                    row.get("pqcClass"),
                    f"CNSA {row['cnsaStatus']}" if row.get("cnsaStatus") else None,
                )
                if part
            )
            cells = [
                escape(_item_line(row)),
                escape(str(row.get("function") or "")),
                escape(klass),
                escape(str(row.get("reach") or "not assessed")),
                escape(str(row.get("grade") or "-")),
                escape(str(row.get("owner") or "")),
                escape(str(row.get("due") or "")),
            ]
            if show_readiness:
                cells.append(escape(readiness_text(row.get("readiness"))))
            cells.append(escape(str(row.get("step") or "no step stated by the toolchain")))
            table.add_row(*cells)
        console.print(table)
    not_assessed = document.get("notAssessed") or []
    if not_assessed:
        table = Table(
            title="Crypto not assessed",
            box=box.DOUBLE_EDGE,
            header_style="bold magenta",
            show_lines=True,
            min_width=120,
            caption=f"count: {len(not_assessed)}",
        )
        for header in ("Fact", "Subject", "Producer", "Reason"):
            table.add_column(header=header, vertical="top", overflow="fold")
        for row in not_assessed[:NOT_ASSESSED_CAP]:
            table.add_row(
                escape(str(row.get("fact") or "")),
                escape(str(row.get("subject") or "")),
                escape(str(row.get("issue") or row.get("producer") or "")),
                escape(str(row.get("reason") or "")),
            )
        console.print(table)
        if len(not_assessed) > NOT_ASSESSED_CAP:
            console.print(
                escape(
                    f"({len(not_assessed) - NOT_ASSESSED_CAP} more not-assessed rows; "
                    "the JSON export holds them all)"
                )
            )


def html_view(document: Dict[str, Any]) -> Dict[str, Any]:
    """The view as the HTML section renders it: the short-form sections
    (the same rows ``depscan.txt`` prints), the not-assessed rows, and
    the empty statement, each with its full count beside it."""
    sections = []
    for section in short_rows(document, cap=50):
        sections.append(
            {
                "title": section["title"],
                "columns": ["Item"],
                "rows": [[line] for line in section["rows"]],
                "total": section["count"],
                "shown": len(section["rows"]),
                "caption": f"count: {section['count']}",
                "truncated": section["truncated"],
            }
        )
    not_assessed = document.get("notAssessed") or []
    return {
        "sections": sections,
        "emptyState": _empty_line(document),
        "notAssessed": {
            "title": "Crypto not assessed",
            "columns": ["Fact", "Reason"],
            "rows": [
                [str(row.get("fact") or ""), str(row.get("reason") or "")]
                for row in not_assessed[:50]
            ],
            "total": len(not_assessed),
            "shown": min(len(not_assessed), 50),
            "caption": f"count: {len(not_assessed)}",
            "truncated": max(0, len(not_assessed) - 50),
        },
    }


#: The inventory export columns cdxgen's ``cbomCsv`` writes, in its
#: order, then dep-scan's own columns after them.
EXPORT_COLUMNS = [
    "component",
    "version",
    "algorithm",
    "oid",
    "function",
    "keySize",
    "location",
    "exposure",
    "rowType",
    "project",
    "pqcClass",
    "cnsaStatus",
    "reach",
    "grade",
    "dataLifetimeYears",
    "impact",
    "owner",
    "mitigation",
    "decision",
    "due",
    "nextStep",
    "deadline",
    "agility",
    "pqReadyFrom",
    "pqApi",
    "tlsDefault",
    "effectiveKex",
    "forwardSecrecy",
    "sshDefault",
]


def _csv_guard(value: Any) -> str:
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _export_row(row: Dict[str, Any], row_type: str, project: str = "") -> Dict[str, Any]:
    readiness = row.get("readiness") or {}
    locations = row.get("locations") or []
    location = ""
    if locations:
        first = locations[0]
        location = str(first.get("file") or "")
        if isinstance(first.get("line"), int):
            location += f":{first['line']}"
    component = row.get("component") or (row.get("purls") or [""])[0]
    version = row.get("version") or ""
    if not version and row.get("purls"):
        purl = row["purls"][0]
        if "@" in purl:
            version = purl.rsplit("@", 1)[-1].split("?")[0]
    decision = row.get("decision") or {}
    return {
        "component": component,
        "version": version,
        "algorithm": row.get("algorithm") or row.get("name") or "",
        "oid": row.get("oid") or "",
        "function": row.get("function") or "",
        "keySize": row.get("keySize") or "",
        "location": location,
        "exposure": row.get("exposure") or "",
        "rowType": row_type,
        "project": project,
        "pqcClass": row.get("pqcClass") or "",
        "cnsaStatus": row.get("cnsaStatus") or "",
        "reach": row.get("reach") or "not assessed",
        "grade": row.get("grade") or "",
        "dataLifetimeYears": row.get("dataLifetimeYears")
        if row.get("dataLifetimeYears") is not None
        else "",
        "impact": row.get("impact") or "",
        "owner": row.get("owner") or "",
        "mitigation": row.get("mitigation") or "",
        "decision": decision.get("state") or "",
        "due": row.get("due") or "",
        "nextStep": row.get("step") or "",
        "deadline": row.get("deadline") or "",
        "agility": _fact_summary(readiness, "agility"),
        "pqReadyFrom": (readiness.get("library") or {}).get("readyFrom")
        or _fact_summary(readiness, "library"),
        "pqApi": _fact_summary(readiness, "library"),
        "tlsDefault": _fact_summary(readiness, "tlsDefault"),
        "effectiveKex": _fact_summary(readiness, "effectiveKex"),
        "forwardSecrecy": _fact_summary(readiness, "forwardSecrecy"),
        "sshDefault": _fact_summary(readiness, "sshDefault"),
    }


def export_rows(document: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The inventory export rows: one per algorithm use, then one per
    readiness dependency row (a library below its first post-quantum
    version may carry no asset use of its own)."""
    project = str(document.get("project") or "")
    rows = [_export_row(row, "asset", project) for row in document.get("assets") or []]
    rows += [_export_row(row, "dependency", project) for row in document.get("dependencies") or []]
    return rows


def export_csv(document: Dict[str, Any]) -> str:
    """The inventory export as CSV: cdxgen's ``cbomCsv`` column names
    first, dep-scan's after them, every cell formula-guarded."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(EXPORT_COLUMNS)
    for row in export_rows(document):
        writer.writerow([_csv_guard(row.get(column, "")) for column in EXPORT_COLUMNS])
    return buffer.getvalue()


def export_document(document: Dict[str, Any]) -> Dict[str, Any]:
    """The inventory export as JSON: the columns and one row per use."""
    return {
        "columns": list(EXPORT_COLUMNS),
        "rows": export_rows(document),
        "policy": document.get("policy"),
        "projectContext": document.get("projectContext"),
    }
