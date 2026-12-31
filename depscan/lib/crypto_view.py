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
``resign``, ``update`` and ``triage``. A seventh group, ``unassessed``,
holds the certificates whose signature algorithm no table classifies or
that state no signature. An asset sits under every action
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
import datetime
import io
import json
import os
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from analysis_lib.terminal import markup_safe
from analysis_lib import crypto_versions
from analysis_lib.findings.assets import asset_handle
from analysis_lib.findings.decisions import due_has_passed
from analysis_lib.findings.crypto_actions import (
    ACTION_IDS,
    ACTIONS,
    NOTE_SSH_DEFAULT,
    NOTE_TLS_DEFAULT,
    action_notes_for_asset,
    actions_for_asset,
    library_update_note,
    provider_fact_applies,
    tls_reachable_refs,
)
from analysis_lib.findings.crypto_transitions import LAST_CLASSICAL_YEAR, CertificateCutoffs
from analysis_lib.purls import comparable_purl
from rich import box
from rich.markup import escape
from rich.table import Table

from depscan.lib import crypto_inventory, crypto_settings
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
    properties = component.get("properties")
    for prop in properties if isinstance(properties, list) else []:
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
        for item in items if isinstance(items, list) else []:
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
    metadata = document.get("metadata") if isinstance(document, dict) else None
    root = metadata.get("component") if isinstance(metadata, dict) else None
    for component in _flatten_components(document):
        ref = component.get("bom-ref")
        # cdxgen lets the project root "provide" every crypto asset nothing
        # else provides, which says nothing about who implements it: the
        # root is never the library an asset is attributed to.
        if isinstance(ref, str) and ref and component is not root:
            by_ref[ref] = component
    for dep in document.get("dependencies") or []:
        if not isinstance(dep, dict):
            continue
        provider_ref = dep.get("ref")
        provider = by_ref.get(provider_ref) if isinstance(provider_ref, str) else None
        if provider is None:
            continue
        for ref in dep.get("provides") or []:
            ref = ref.get("ref") if isinstance(ref, dict) else ref
            if isinstance(ref, str):
                providers.setdefault(ref, provider)
    return providers


def _owners_by_ref(document: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """bom-ref to the software component that holds the asset, as cdxgen's
    flat inventory names it: the first non-crypto component of the
    document (the metadata component excluded) whose dependency row
    depends on or provides the ref."""
    owners: Dict[str, Dict[str, Any]] = {}
    by_ref = {}
    for component in _flatten_components({"components": _list(_dict(document).get("components"))}):
        ref = component.get("bom-ref")
        if isinstance(ref, str) and ref:
            by_ref[ref] = component
    for dep in _list(_dict(document).get("dependencies")):
        if not isinstance(dep, dict):
            continue
        owner = by_ref.get(dep.get("ref")) if isinstance(dep.get("ref"), str) else None
        if owner is None or owner.get("type") == "cryptographic-asset":
            continue
        for ref in _list(dep.get("dependsOn")) + _list(dep.get("provides")):
            ref = ref.get("ref") if isinstance(ref, dict) else ref
            if isinstance(ref, str):
                owners.setdefault(ref, owner)
    return owners


_SUBJECT_LABEL = {
    "algorithm": "an algorithm use",
    "tls": "a TLS protocol asset",
    "ssh": "an SSH protocol asset",
    "protocol": "a protocol asset",
    "certificate": "a certificate",
    "library": "a library",
    "service": "a traced service",
}


def _not_applicable(reason: str) -> Dict[str, Any]:
    return {"notApplicable": reason}


#: How cdxgen's agility kinds (``cdx:crypto:agility:algorithmSource``, one
#: or more joined by commas) read in plain words.
_AGILITY_KINDS = {
    "literal": "hard-coded (the algorithm name is a literal in the code)",
    "constant": "hard-coded (the algorithm name is a named constant)",
    "configuration": "configurable (the algorithm name is read from configuration)",
    "conditional": "chosen by a condition in the code",
    "parameter": "chosen by the caller (the algorithm name is a parameter)",
}


def _agility_summary(
    kinds: List[str],
    call_sites: Optional[str],
    configuration_keys: Optional[str],
    pluggable: Optional[bool],
) -> str:
    """One use's agility in plain words: how the algorithm is chosen, how
    many call sites state it, and whether the runtime's provider can be
    swapped without code changes."""
    parts = [_AGILITY_KINDS.get(kind, kind) for kind in kinds]
    text = " and ".join(parts) if parts else "how the algorithm is chosen is not stated"
    if configuration_keys:
        text += f" via {configuration_keys}"
    if call_sites:
        text += f"; {call_sites} call site(s)"
    if pluggable is True:
        text += "; the runtime's crypto provider can be replaced without code changes"
    elif pluggable is False:
        text += "; the runtime's crypto provider cannot be replaced without code changes"
    return text


def _version_source(facts: Dict[str, Any]) -> Optional[str]:
    """Where the version a library's readiness was decided on came from:
    the library's own fact, else the one cdxgen writes on a Go module for
    its standard library."""
    for key in ("cdx:crypto:pqc:libraryVersionSource", "cdx:go:stdlibVersionSource"):
        value = _text(facts.get(key)) if facts.get(key) is not None else None
        if value:
            return value
    return None


#: What each version source says about a library whose readiness follows a
#: declared version. ``component-version`` is the library's own version and
#: needs no note.
_VERSION_SOURCE_NOTES = {
    "go-directive": "the go directive in go.mod sets the standard library version",
    "toolchain-directive": "the toolchain directive in go.mod sets the standard library version",
    "go-env": (
        "no go or toolchain directive declares a version, so the scanner's own Go "
        "stands for the standard library"
    ),
}


def _purl_package_name(purl: str) -> Optional[str]:
    """The package name of a purl: the last path segment without version,
    qualifiers or subpath."""
    match = re.match(r"^pkg:[^/]+/(.+)$", purl.strip())
    if not match:
        return None
    path = match.group(1).split("?")[0].split("#")[0]
    at = path.rfind("@")
    if at > 0:
        path = path[:at]
    return path.rstrip("/").split("/")[-1] or None


def _readiness(
    facts: Dict[str, Any],
    *,
    agility_anywhere: bool,
    subject: str = "algorithm",
    provider: Optional[str] = None,
) -> Dict[str, Any]:
    """The readiness facts of one asset or dependency from the properties
    cdxgen wrote about it (``facts`` maps the ``cdx:crypto:*`` names to
    their values). ``subject`` is what the row is (``algorithm``, ``tls``,
    ``ssh``, ``protocol``, ``certificate`` or ``library``): a fact that
    cannot describe it is marked not applicable, and one that can but was
    not written is not assessed with the reason that fits (the producer
    writes it for this kind of use, or does not write it at all)."""

    def text(name: str) -> Optional[str]:
        value = facts.get(name)
        return _text(value) if value is not None else None

    def boolean(name: str) -> Optional[bool]:
        value = text(name)
        if value is None:
            return None
        return value.lower() == "true"

    label = _SUBJECT_LABEL.get(subject, f"a {subject}")
    readiness: Dict[str, Dict[str, Any]] = {}
    # Agility: cdxgen writes it only for occurrences with a name source.
    source = text("cdx:crypto:agility:algorithmSource")
    if source:
        kinds = [kind.strip() for kind in source.split(",") if kind.strip()]
        pluggable = boolean("cdx:crypto:agility:providerPluggable")
        readiness["agility"] = {
            "value": source,
            "kinds": kinds,
            "hardCoded": any(kind in ("literal", "constant") for kind in kinds),
            "callSites": text("cdx:crypto:agility:callSites"),
            "providerPluggable": pluggable,
            "configurationKeys": text("cdx:crypto:agility:configurationKeys"),
            "summary": _agility_summary(
                kinds,
                text("cdx:crypto:agility:callSites"),
                text("cdx:crypto:agility:configurationKeys"),
                pluggable,
            ),
        }
    elif subject != "algorithm":
        readiness["agility"] = _not_applicable(
            f"agility describes how an algorithm use names its algorithm, not {label}"
        )
    elif agility_anywhere:
        readiness["agility"] = {
            "notAssessed": (
                "cdxgen wrote agility facts for other uses in this scan, not for this one: "
                "it reports how the algorithm is chosen only for uses whose producer states "
                "a name source"
            ),
            "issue": "cdxgen#4968",
        }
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
        if _version_source(facts):
            readiness["library"]["versionSource"] = _version_source(facts)
            # A go.work line decides before the module's own go.mod does.
            work_fact = {
                "go-directive": "cdx:go:workGoDirective",
                "toolchain-directive": "cdx:go:workToolchainDirective",
            }.get(_version_source(facts) or "")
            if work_fact:
                readiness["library"]["versionFile"] = "go.work" if text(work_fact) else "go.mod"
        if text("cdx:crypto:pqc:librarySuccessorPurl"):
            readiness["library"]["successor"] = text("cdx:crypto:pqc:librarySuccessorPurl")
    elif subject in ("tls", "ssh", "protocol", "certificate", "service"):
        readiness["library"] = _not_applicable(
            f"a first post-quantum library version describes an algorithm or key, not {label}"
        )
    elif subject == "library":
        readiness["library"] = {
            "notAssessed": "cdxgen wrote no first post-quantum version for this library"
        }
    elif provider:
        readiness["library"] = {
            "notAssessed": f"cdxgen wrote no first post-quantum version for {provider}"
        }
    else:
        readiness["library"] = {
            "notAssessed": (
                "no providing library is linked to this asset in the BOM's dependencies"
            )
        }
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
        toolchain = text("cdx:go:resolvedToolchain")
        if toolchain:
            readiness["tlsDefault"]["resolvedToolchain"] = toolchain
        override = text("cdx:crypto:tls:defaultOverride") or ""
        if override.startswith("godebug:"):
            # The places go.mod or go.work states the setting that holds the
            # default back, as cdxgen records them per setting.
            setting = override[len("godebug:") :].partition("=")[0]
            places = text(f"cdx:go:godebug:{setting}:sources")
            if places:
                readiness["tlsDefault"]["overrideSources"] = places
    elif subject == "tls":
        readiness["tlsDefault"] = {
            "notAssessed": "cdxgen wrote no TLS default for this stack and version"
        }
    elif subject == "library":
        readiness["tlsDefault"] = _not_applicable(
            "cdxgen wrote no TLS default for this library, which it does not treat as a TLS stack"
        )
    else:
        readiness["tlsDefault"] = _not_applicable(
            f"a TLS stack default belongs to a TLS protocol asset or a runtime, not {label}"
        )
    # Effective key exchange and forward secrecy.
    effective = text("cdx:crypto:tls:effectiveKeyExchange") or text(
        "cdx:crypto:ssh:effectiveKeyExchange"
    )
    if effective:
        readiness["effectiveKex"] = {
            "value": effective,
            "source": "default, because OpenSSL ignores the configured groups"
            if boolean("cdx:crypto:tls:configuredGroupsIgnored")
            and text("cdx:crypto:tls:effectiveSource") == "default"
            else text("cdx:crypto:tls:effectiveSource") or text("cdx:crypto:ssh:effectiveSource"),
            "conflict": bool(
                boolean("cdx:crypto:tls:effectiveConflict")
                or boolean("cdx:crypto:ssh:effectiveConflict")
            ),
        }
    elif (
        text("cdx:crypto:tls:configSource") == "openssl-cnf"
        and text("cdx:crypto:tls:configuredHybridPq") == "true"
    ):
        readiness["effectiveKex"] = {
            "notAssessed": "a hybrid group is configured, which OpenSSL applies from version 3.5 on, "
            "and the SBOM does not settle which OpenSSL version reads this file"
        }
    elif subject in ("tls", "ssh", "service"):
        readiness["effectiveKex"] = {
            "notAssessed": "cdxgen resolved no effective key exchange for this protocol asset"
        }
    else:
        readiness["effectiveKex"] = _not_applicable(
            f"the effective key exchange belongs to a protocol asset, not {label}"
        )
    secrecy = boolean("cdx:crypto:tls:forwardSecrecy")
    if secrecy is not None:
        readiness["forwardSecrecy"] = {"value": secrecy}
    elif subject == "tls":
        readiness["forwardSecrecy"] = {
            "notAssessed": "cdxgen classified no configured cipher suites for this stack"
        }
    else:
        readiness["forwardSecrecy"] = _not_applicable(
            f"forward secrecy belongs to a TLS configuration, not {label}"
        )
    # SSH implementation default, and the list the configuration states.
    ssh_default = text("cdx:crypto:ssh:defaultKeyExchange")
    ssh_kex = text("cdx:crypto:ssh:kexAlgorithms")
    if ssh_default:
        ssh_fact: Dict[str, Any] = {
            "value": ssh_default,
            "hybridPq": boolean("cdx:crypto:ssh:defaultHybridPq"),
            "source": text("cdx:crypto:ssh:defaultSource"),
        }
        for field, key in (
            ("hybridPqFrom", "cdx:crypto:ssh:hybridPqFrom"),
            ("hybridPqSource", "cdx:crypto:ssh:hybridPqSource"),
            ("hybridPqSourceUrl", "cdx:crypto:ssh:hybridPqSourceUrl"),
        ):
            if text(key):
                ssh_fact[field] = text(key)
        if boolean("cdx:crypto:ssh:cryptoPolicyMayOverride"):
            ssh_fact["cryptoPolicyMayOverride"] = True
        if ssh_kex:
            ssh_fact["configuredKexAlgorithms"] = ssh_kex
            ssh_fact["mode"] = text("cdx:crypto:ssh:kexAlgorithmsMode")
        readiness["sshDefault"] = ssh_fact
    elif subject == "library":
        readiness["sshDefault"] = _not_applicable(
            "cdxgen wrote no SSH default for this library, which it does not treat as an "
            "SSH implementation"
        )
    elif subject == "ssh":
        # cdxgen's reason for an unknown default is the value of the fact;
        # it is shown as the reason, never as a key exchange.
        unassessed: Dict[str, Any] = {
            "notAssessed": text("cdx:crypto:ssh:defaultUnknown")
            or (
                "cdxgen records an SSH implementation default only for an installed "
                "OpenSSH or SSH library package, and none is linked to this asset"
            )
        }
        if ssh_kex:
            unassessed["configuredKexAlgorithms"] = ssh_kex
            unassessed["mode"] = text("cdx:crypto:ssh:kexAlgorithmsMode")
        readiness["sshDefault"] = unassessed
    else:
        readiness["sshDefault"] = _not_applicable(
            f"an SSH default belongs to an SSH implementation or protocol asset, not {label}"
        )
    return readiness


def _fact_summary(readiness: Dict[str, Any], name: str) -> Optional[str]:
    """One readiness fact as one export cell: the stated value, or
    ``not assessed`` with its reason, never a number."""
    fact = readiness.get(name)
    if not isinstance(fact, dict):
        return "not assessed"
    if fact.get("notApplicable"):
        return f"not applicable ({fact['notApplicable']})"
    if fact.get("notAssessed"):
        issue = fact.get("issue")
        reason = str(fact["notAssessed"])
        text = f"not assessed ({issue}: {reason})" if issue else f"not assessed ({reason})"
        if name == "sshDefault" and fact.get("configuredKexAlgorithms"):
            text += f"; configured: {fact['configuredKexAlgorithms']}"
        return text
    if name == "agility":
        return str(fact.get("summary") or fact.get("value") or "not assessed")
    if name == "library":
        ready = fact.get("readyFrom") or "?"
        on_version = fact.get("onPqVersion")
        if on_version is None:
            on_version = fact.get("hasPqApi")
        if on_version is True:
            state = "has a post-quantum API"
        elif on_version is False:
            state = "has no post-quantum API yet"
        else:
            state = "whether this version has it is not assessed"
        return f"post-quantum API from {ready} ({state})"
    if name == "tlsDefault":
        text = str(fact.get("value") or "not assessed")
        if fact.get("hybridPqFrom"):
            text += f" (hybrid from {fact['hybridPqFrom']})"
        if fact.get("override"):
            text += f" (override {fact['override']})"
        if fact.get("groups"):
            text += f" [{','.join(fact['groups'])}]"
        return text
    if name == "effectiveKex":
        text = str(fact.get("value") or "not assessed")
        if fact.get("source"):
            text += f" ({fact['source']})"
        if fact.get("conflict"):
            text += " (the configuration and the stack default disagree)"
        return text
    if name == "forwardSecrecy":
        return "yes" if fact.get("value") else "no"
    if name == "sshDefault":
        text = str(fact.get("value") or "not assessed")
        if fact.get("hybridPqFrom"):
            text += f" (hybrid from {fact['hybridPqFrom']})"
        if fact.get("cryptoPolicyMayOverride"):
            text += "; the system crypto policy may override this default"
        if fact.get("configuredKexAlgorithms"):
            text += f"; configured: {fact['configuredKexAlgorithms']}"
        return text
    return "not assessed"


def _step_for(
    facts: Dict[str, Any],
    finding_props: List[Dict[str, str]],
    name: Optional[str] = None,
    base_image: Optional[str] = None,
) -> Optional[str]:
    """The next step the toolchain states for an asset, composed the way
    cdxgen's migration view composes it: the replacement algorithm, else
    the version that turns the hybrid default on, else the first
    post-quantum library version under the package's own name, else a
    rule's mitigation. ``name`` is the library the first version belongs
    to. ``base_image`` is the container image the operating-system package
    sits in: its TLS default comes from the system library, so the step is
    to move to a base image that ships the library version, not to bump
    the package."""

    def text(key: str) -> Optional[str]:
        value = facts.get(key)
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
        override = text("cdx:crypto:tls:defaultOverride") or ""
        toolchain = text("cdx:go:resolvedToolchain")
        if (
            override.startswith("go-directive")
            and toolchain
            and crypto_versions.reaches(toolchain, hybrid_from, "pkg:golang/go")
        ):
            # The toolchain already has the hybrid default; the go
            # directive in go.mod holds the build at the classical one.
            return (
                f"raise the go directive to {hybrid_from} or later "
                f"(the resolved toolchain {toolchain} already has the hybrid default)"
            )
        if base_image:
            library = (text("cdx:crypto:tls:hybridPqSource") or "").partition("@")[0] or (
                text("cdx:crypto:tls:defaultInherited") or ""
            )
            if library:
                return (
                    f"move the base image {base_image} to one that ships "
                    f"{library} {hybrid_from} or later"
                )
        return f"upgrade to {hybrid_from} or later"
    ssh_hybrid_from = text("cdx:crypto:ssh:hybridPqFrom")
    if ssh_hybrid_from and ssh_hybrid_from != "never" and name:
        package = "golang.org/x/crypto/ssh" if name == "golang.org/x/crypto" else name
        source = text("cdx:crypto:ssh:hybridPqSourceUrl")
        cited = f" ({source})" if source else ""
        if base_image:
            return (
                f"move the base image {base_image} to one that ships "
                f"{package} {ssh_hybrid_from} or later{cited}"
            )
        return f"move to {package} {ssh_hybrid_from} or later{cited}"
    ready_from = text("cdx:crypto:pqc:libraryReadyFrom")
    if ready_from and text("cdx:crypto:pqc:libraryHasPqApi") == "false":
        # A discontinued library moves to its successor package.
        successor = _purl_package_name(text("cdx:crypto:pqc:librarySuccessorPurl") or "")
        package = successor or name
        step = (
            f"move to {package} {ready_from} or later"
            if package
            else f"move to {ready_from} or later"
        )
        note = _VERSION_SOURCE_NOTES.get(_version_source(facts) or "")
        if note:
            step += f" ({note})"
        return step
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
    if props.get("crypto:pqc-action"):
        summary["pqcAction"] = props["crypto:pqc-action"]
    triage = finding.get("triage")
    if isinstance(triage, dict) and triage.get("state"):
        summary["decision"] = {
            key: triage[key]
            for key in ("state", "owner", "mitigation", "due", "author", "expires")
            if triage.get(key)
        }
    return summary


def _today() -> datetime.date:
    return datetime.date.today()


def _deadline_year(row: Dict[str, Any]) -> Optional[int]:
    match = re.match(r"\s*(\d{4})", str(row.get("deadline") or ""))
    return int(match.group(1)) if match else None


def _rank_key(
    row: Dict[str, Any], context: Optional[Dict[str, Any]], policy: str = DEFAULT_POLICY
) -> Tuple[Any, ...]:
    """The ranking inside one action: function first (key establishment
    ahead of signatures while the data must stay secret past the
    algorithm's deadline, the reverse when it need not), then exposure,
    then misuse over migration, then the policy's class order (under
    cnsa-2.0 an asset outside CNSA 2.0 moves ahead of one inside it),
    then the deadline, then the name. No score is computed.

    The project context moves rows like this. A data lifetime that
    reaches the year the algorithm is disallowed (its own deadline, or
    2032 when none is stated) makes harvested traffic still
    sensitive then, so key establishment goes ahead of signatures. An
    internet-facing system, or one of high impact, treats an unproven
    exposure as likely; a system recorded as not internet-facing does not
    promote an exposure that is only likely."""
    function = str(row.get("function") or "").lower()
    rank = _FUNCTION_ORDER.get(function, 4)
    lifetime = (context or {}).get("data_lifetime_years")
    if isinstance(lifetime, int) and not isinstance(lifetime, bool):
        deadline = _deadline_year(row)
        horizon = (deadline or LAST_CLASSICAL_YEAR) - _today().year
        if lifetime < horizon:
            # Data that need not stay secret that long cannot be
            # harvested for a later decryption; the long-lived
            # signatures move first instead.
            if rank == 0:
                rank = 1
            elif rank == 1:
                rank = 0
    exposure = str(row.get("exposure") or "")
    exposure_rank = {"proven": 0, "likely": 1}.get(exposure, 2)
    facing = (context or {}).get("internet_facing")
    if facing is False and exposure_rank == 1:
        exposure_rank = 2
    if (facing is True or (context or {}).get("impact") == "high") and exposure_rank > 1:
        exposure_rank = 1
    kind_rank = 0 if any(f.get("kind") == "misuse" for f in row.get("findings") or []) else 1
    policy_rank = 0
    if policy == "cnsa-2.0":
        policy_rank = {
            "outside-cnsa": 0,
            "cnsa-1.0": 1,
            "cnsa-2.0": 2,
        }.get(str(row.get("cnsaStatus") or ""), 3)
    deadline_text = str(row.get("deadline") or "9999")
    return (
        rank,
        exposure_rank,
        kind_rank,
        policy_rank,
        deadline_text,
        str(row.get("name") or ""),
    )


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _document_project(document: Any) -> str:
    """The project a BOM document describes: the name of its root
    component, empty when it names none."""
    root = _dict(_dict(document).get("metadata")).get("component")
    return _text(_dict(root).get("name")) or ""


class _Sighting:
    """One place a producer or a BOM document saw one asset: the unit a
    use row is built from. A row is one asset at one file and line in one
    project, so a component with several occurrences makes several
    sightings and a record with several locations does too."""

    __slots__ = (
        "source",
        "seq",
        "identity",
        "file",
        "line",
        "symbol",
        "project",
        "doc",
        "name",
        "fingerprint",
        "facts",
        "producer",
        "purls",
        "answer",
        "ref",
        "provider",
        "owner",
        "functions",
    )

    def __init__(self, source: int, seq: int, identity: Tuple[str, str], file: str, line: Any):
        self.source = source
        self.seq = seq
        self.identity = identity
        self.file = file
        self.line = line if isinstance(line, int) and not isinstance(line, bool) else None
        self.symbol: Optional[str] = None
        self.project = ""
        self.doc: Optional[int] = None
        self.name: Optional[str] = None
        self.fingerprint: Optional[str] = None
        self.facts: Dict[str, Any] = {}
        self.producer = ""
        self.purls: List[str] = []
        self.answer: Optional[Dict[str, Any]] = None
        self.ref: Optional[str] = None
        self.provider: Optional[Dict[str, Any]] = None
        self.owner: Optional[Dict[str, Any]] = None
        self.functions: Optional[str] = None

    def order(self) -> Tuple[int, int, int, int]:
        return (0 if self.file else 1, 0 if self.line is not None else 1, self.source, self.seq)


class _RowIndex:
    """The use rows of one view, found by asset identity and by file.

    A sighting joins the rows of its identity at its file. A sighting
    that names a line joins the row at that line, or adopts the one row
    of the file that has no line yet; a sighting that names no line adds
    its facts to every row of the file; a sighting with no file adds its
    facts to every row of the identity. Rows of two projects never join:
    a row belongs to the first project that claims it."""

    def __init__(self) -> None:
        self.rows: List[Dict[str, Any]] = []
        self._by_identity: Dict[str, List[Dict[str, Any]]] = {}
        self._by_file: Dict[str, List[Dict[str, Any]]] = {}

    @staticmethod
    def _compatible(row: Dict[str, Any], project: str) -> bool:
        return not row["project"] or not project or row["project"] == project

    def _new(self, sighting: _Sighting) -> Dict[str, Any]:
        row: Dict[str, Any] = {
            "type": sighting.identity[0],
            "identity": sighting.identity[1],
            "kind": _identity_kind(sighting.identity[1]),
            "project": sighting.project,
            "locations": [],
            "producers": [],
            "purls": [],
            "_facts": {},
            "_reachAnswers": [],
            "_refs": [],
            "_docs": set(),
            "_records": False,
            "_file": sighting.file,
            "_line": sighting.line,
            "findings": [],
        }
        if sighting.file or sighting.line is not None:
            entry: Dict[str, Any] = {"file": sighting.file}
            if sighting.line is not None:
                entry["line"] = sighting.line
            row["locations"].append(entry)
        self.rows.append(row)
        self._by_identity.setdefault(row["identity"], []).append(row)
        self._by_file.setdefault(row["_file"], []).append(row)
        return row

    def _fallback(self, sighting: _Sighting) -> List[Dict[str, Any]]:
        """The row a document component belongs to when its identity is
        spelled differently from the record's: by fingerprint (a key whose
        record identity is its fingerprint and whose document identity is
        its name), by the same identity and name in one row, then by the
        same name at the same file when neither identity names an OID the
        other contradicts."""
        pool = [
            row
            for row in self._by_file.get(sighting.file, ())
            if row["_records"] and self._compatible(row, sighting.project)
        ]
        if sighting.fingerprint:
            wanted = sighting.fingerprint.lower()
            by_fingerprint = [
                row
                for row in self.rows
                if row["_records"]
                and wanted in row["identity"].lower()
                and self._compatible(row, sighting.project)
            ]
            if len(by_fingerprint) == 1:
                return by_fingerprint
        if sighting.name:
            # A protocol asset's identity carries no name (kind=protocol),
            # and its record location may be a path the adapter could not
            # relativize while the document spells the same path: join on
            # identity and name when exactly one row fits.
            same = [
                row
                for row in self._by_identity.get(sighting.identity[1], ())
                if row["_records"]
                and self._compatible(row, sighting.project)
                and (
                    _text(row["_facts"].get("algorithm")) or _identity_name(row["identity"])
                ).lower()
                == sighting.name.lower()
            ]
            if len(same) == 1:
                return same
            found = []
            for row in pool:
                known_name = _text(row["_facts"].get("algorithm")) or _identity_name(
                    row["identity"]
                )
                if known_name.lower() != sighting.name.lower():
                    continue
                known_oid = _identity_field(row["identity"], "oid")
                doc_oid = _identity_field(sighting.identity[1], "oid")
                if known_oid and doc_oid and known_oid != doc_oid:
                    continue
                found.append(row)
            if found:
                return found
        return []

    def _protocol_at_line(self, sighting: _Sighting) -> List[Dict[str, Any]]:
        """The protocol rows at the sighting's file and line. Two producers
        name one protocol use at one line, one with the protocol's name
        (``name=tls``) and one without, so the place is the identity."""
        if sighting.line is None or _identity_kind(sighting.identity[1]) != "protocol":
            return []
        return [
            row
            for row in self._by_file.get(sighting.file, ())
            if row["kind"] == "protocol"
            and row["_line"] == sighting.line
            and self._compatible(row, sighting.project)
        ]

    def place(self, sighting: _Sighting) -> List[Dict[str, Any]]:
        """The rows the sighting adds its facts to, created when none fits."""
        project = sighting.project
        identity = sighting.identity[1]
        if not sighting.file:
            same = [
                row
                for row in self._by_identity.get(identity, ())
                if self._compatible(row, project)
            ]
            return same or [self._new(sighting)]
        same = [
            row
            for row in self._by_identity.get(identity, ())
            if row["_file"] == sighting.file and self._compatible(row, project)
        ]
        if not same:
            same = self._fallback(sighting)
        if sighting.line is None:
            return same or [self._new(sighting)]
        exact = [row for row in same if row["_line"] == sighting.line]
        if exact:
            return exact
        unlined = [row for row in same if row["_line"] is None]
        if not unlined and (at_line := self._protocol_at_line(sighting)):
            return at_line
        if unlined:
            row = unlined[0]
            row["_line"] = sighting.line
            if row["locations"]:
                row["locations"][0]["line"] = sighting.line
            else:
                row["locations"].append({"file": sighting.file, "line": sighting.line})
            return [row]
        return [self._new(sighting)]


def _add_unique(values: List[Any], value: Any) -> None:
    if value and value not in values:
        values.append(value)


def _apply_sighting(row: Dict[str, Any], sighting: _Sighting) -> None:
    if sighting.source == 0:
        row["_records"] = True
    if sighting.project and not row["project"]:
        row["project"] = sighting.project
    if sighting.symbol:
        for location in row["locations"]:
            if not location.get("symbol"):
                location["symbol"] = sighting.symbol
    _add_unique(row["producers"], sighting.producer)
    for purl in sighting.purls:
        _add_unique(row["purls"], purl)
    _merge_facts(row["_facts"], sighting.facts)
    if sighting.answer and sighting.answer not in row["_reachAnswers"]:
        row["_reachAnswers"].append(sighting.answer)
    _add_unique(row["_refs"], sighting.ref)
    if sighting.doc is not None:
        row["_docs"].add(sighting.doc)
    if sighting.provider is not None:
        row["_facts"].setdefault("_provider", sighting.provider)
        _add_unique(row["purls"], _text(sighting.provider.get("purl")))
    if sighting.owner is not None:
        row["_facts"].setdefault("_owner", sighting.owner)
    if sighting.functions:
        row["_facts"].setdefault("_useFunctions", sighting.functions)


def _record_sightings(
    records: List[Any], clean_path: Any, anywhere: Dict[str, bool]
) -> List[_Sighting]:
    sightings: List[_Sighting] = []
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
        reach = _text(attributes.get("crypto:reach"))
        answer = None
        if reach and producer:
            answer = {
                "producer": producer,
                "reach": reach,
                "engine": _text(attributes.get("crypto:reachEngine")),
                "granularity": _text(attributes.get("crypto:reachGranularity")),
            }
        purls = [
            purl
            for purl in getattr(record.subject, "purls", None) or ()
            if isinstance(purl, str) and purl
        ]
        for asset in getattr(getattr(record, "subject", None), "assets", None) or ():
            identity = _asset_identity(asset)
            ref = _text(getattr(asset, "ref", None))
            places = [
                (
                    clean_path(loc.file),
                    getattr(loc, "line", None),
                    _text(getattr(loc, "method", None)),
                )
                for loc in locations
            ] or [("", None, None)]
            for file, line, symbol in dict.fromkeys(places):
                sighting = _Sighting(0, len(sightings), identity, file, line)
                sighting.symbol = symbol
                sighting.producer = producer
                sighting.purls = purls
                sighting.facts = attributes
                sighting.answer = answer
                sighting.ref = ref
                sightings.append(sighting)
    return sightings


def _document_sightings(
    documents: List[Dict[str, Any]],
    infos: List[Dict[str, Any]],
    clean_path: Any,
    start: int,
) -> List[_Sighting]:
    """One sighting per occurrence of every crypto component of every
    document. The lifecycle BOMs of one scan repeat the same components,
    which join the same rows; a second project's component with the same
    bom-ref has its own project and so its own rows."""
    sightings: List[_Sighting] = []
    for info in infos:
        by_ref = info["by_ref"]
        cutoffs = CertificateCutoffs(by_ref, documents[info["index"]].get("dependencies"))
        for component in info["components"]:
            if component.get("type") != "cryptographic-asset":
                continue
            ref = _text(component.get("bom-ref"))
            props = _component_properties(component)
            crypto = _dict(component.get("cryptoProperties"))
            identity = _document_identity(component, crypto)
            if identity is None:
                continue
            location_text = _first(props, "cdx:crypto:sourceLocation") or ""
            occurrences = [
                occ
                for occ in _list(_dict(component.get("evidence")).get("occurrences"))
                if isinstance(occ, dict)
            ]
            spellings: List[Tuple[str, Optional[int], Optional[str], Optional[str]]] = []
            if location_text:
                spellings.append((location_text, None, None, None))
            for occurrence in occurrences:
                occ_line = occurrence.get("line")
                line = occ_line if isinstance(occ_line, int) else None
                spellings.append(
                    (
                        str(occurrence.get("location") or ""),
                        line,
                        _text(occurrence.get("symbol")),
                        _occurrence_functions(occurrence),
                    )
                )
            places: Dict[Tuple[str, Optional[int]], List[Optional[str]]] = {}
            for spelling, occ_line, symbol, functions in spellings:
                if not spelling and occ_line is None and not symbol:
                    continue
                parsed_file, line = _parse_spelling(spelling) if spelling else ("", None)
                parsed_file = clean_path(parsed_file) if parsed_file else ""
                if occ_line is not None:
                    line = occ_line
                held = places.setdefault((parsed_file, line), [None, None])
                held[0] = held[0] or symbol
                held[1] = held[1] or functions
            if not places:
                places[("", None)] = [None, None]
            facts = _document_facts(component, crypto, props, by_ref)
            if facts.get("assetType") == "certificate":
                facts["transitionCutoff"] = cutoffs.cutoff(component, facts)
            fingerprint = _crypto_fingerprint(crypto)
            provider = info["providers"].get(ref or "")
            owner = info["owners"].get(ref or "")
            for (file, line), (symbol, functions) in places.items():
                sighting = _Sighting(1, start + len(sightings), identity, file, line)
                sighting.symbol = symbol
                sighting.functions = functions
                sighting.owner = owner
                sighting.project = info["project"]
                sighting.doc = info["index"]
                sighting.name = _text(component.get("name"))
                sighting.fingerprint = fingerprint
                sighting.facts = facts
                sighting.ref = ref
                sighting.provider = provider
                sightings.append(sighting)
    return sightings


def _occurrence_functions(occurrence: Dict[str, Any]) -> Optional[str]:
    """The operations of one call site, from the ``cryptoFunction=`` part
    of its additionalContext, as cdxgen's flat inventory reads them."""
    for part in str(occurrence.get("additionalContext") or "").split(";"):
        key, _sep, value = part.partition("=")
        if key.strip() == "cryptoFunction" and value.strip():
            names = [name.strip() for name in re.split(r"[,|]", value) if name.strip()]
            if names:
                return ";".join(names)
    return None


def _document_facts(
    component: Dict[str, Any],
    crypto: Dict[str, Any],
    props: Dict[str, List[str]],
    by_ref: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    """What a BOM crypto component says about its asset: its properties,
    its cryptoProperties and the class of the algorithm its key names."""
    facts: Dict[str, Any] = {}
    for name, values in props.items():
        _merge_facts(facts, {name: values[0] if len(values) == 1 else values})
    protocol_props = _dict(crypto.get("protocolProperties"))
    material_props = _dict(crypto.get("relatedCryptoMaterialProperties"))
    cert_props = _dict(crypto.get("certificateProperties"))
    algorithm_props = _dict(crypto.get("algorithmProperties"))
    validity = cert_props.get("validity")
    _merge_facts(
        facts,
        {
            "notValidAfter": (
                _text(validity.get("notValidAfter"))
                if isinstance(validity, dict)
                else _text(cert_props.get("notValidAfter"))
            ),
            "protocolType": _text(protocol_props.get("type")),
            "cdx:crypto:signatureAlgorithmOid": _text(cert_props.get("signatureAlgorithmOid")),
            "cdx:crypto:signatureAlgorithmRef": _text(cert_props.get("signatureAlgorithmRef")),
            "algorithm": _text(component.get("name")),
            "primitive": _text(algorithm_props.get("primitive")),
            "assetType": _text(crypto.get("assetType")),
            "materialType": _text(material_props.get("type")),
            "oid": _text(crypto.get("oid")),
            "parameterSetIdentifier": _text(algorithm_props.get("parameterSetIdentifier")),
            "algorithmFamily": _text(algorithm_props.get("algorithmFamily")),
            "protocolVersion": _text(protocol_props.get("version")),
            "materialSize": _text(str(size)) if (size := material_props.get("size")) else None,
        },
    )
    ref = _text(material_props.get("algorithmRef")) or _text(
        cert_props.get("signatureAlgorithmRef")
    )
    if ref:
        named = by_ref.get(ref)
        facts.setdefault("materialAlgorithm", _text(_dict(named).get("name")) or ref)
    version = _text(component.get("version"))
    if version:
        facts.setdefault("componentVersion", version)
    functions = [
        str(function).strip()
        for function in _list(algorithm_props.get("cryptoFunctions"))
        if str(function).strip()
    ]
    if functions:
        facts.setdefault("cryptoFunctionList", ";".join(functions))
    # A key's class is its algorithm's: cdxgen derives it through the
    # algorithmRef, or the algorithm entry of the key's related assets,
    # when it classifies a CBOM for its own view, and the key component
    # itself carries no class property.
    algorithm_refs: List[str] = []
    if _text(material_props.get("algorithmRef")):
        algorithm_refs.append(str(material_props["algorithmRef"]).strip())
    for related in _list(material_props.get("relatedCryptographicAssets")):
        if (
            isinstance(related, dict)
            and related.get("type") == "algorithm"
            and _text(related.get("ref"))
        ):
            algorithm_refs.append(str(related["ref"]).strip())
    if algorithm_refs and "cdx:crypto:pqc:class" not in facts:
        for algorithm_ref in algorithm_refs:
            algorithm_component = by_ref.get(algorithm_ref)
            if isinstance(algorithm_component, dict):
                klass = _first(_component_properties(algorithm_component), "cdx:crypto:pqc:class")
                if klass:
                    facts["cdx:crypto:pqc:class"] = klass
                    facts["_algorithmRefClass"] = klass
                    break
    if _text(crypto.get("assetType")) == "certificate":
        _derive_certificate_oids(facts, cert_props, by_ref)
    return facts


_OID_PATTERN = re.compile(r"^[0-9]+(\.[0-9]+)+$")
_OID_IN_REF_PATTERN = re.compile(r"@([0-9]+(?:\.[0-9]+)+)(?:-[^/@]*)?$")


def _normal_oid(value: Any) -> Optional[str]:
    """A dotted OID without padding zeros in its arcs, or None when the
    value is no dotted OID, the spelling cdxgen's algorithm tables list."""
    text = _text(value)
    if not text or not _OID_PATTERN.match(text):
        return None
    return ".".join(arc.lstrip("0") or "0" for arc in text.split("."))


def _asset_type_name(value: Any) -> str:
    return re.sub(r"[-_]", "", str(value or "")).lower()


def _oid_from_ref(
    ref: Optional[str], by_ref: Dict[str, Dict[str, Any]], for_signature: bool = False
) -> Optional[str]:
    """The OID a certificate's reference names, as cdxgen's
    ``oidFromRef`` in ``certificateDerivedProps.js`` reads it: the OID of
    the component the reference resolves to, one hop through its
    ``algorithmRef`` when it states none, and the OID inside a
    ``crypto/algorithm/<name>@<oid>`` reference the BOM does not carry. A
    signature OID comes only from an algorithm asset, never from a key."""
    if not ref:
        return None
    target = by_ref.get(ref)
    target_crypto = _dict(_dict(target).get("cryptoProperties"))
    if for_signature and target:
        asset_type = _asset_type_name(target_crypto.get("assetType"))
        if asset_type and asset_type != "algorithm":
            return None
    oid = _normal_oid(target_crypto.get("oid"))
    if oid:
        return oid
    material = _dict(target_crypto.get("relatedCryptoMaterialProperties"))
    algorithm_ref = _text(material.get("algorithmRef"))
    if algorithm_ref and algorithm_ref != ref:
        hop_crypto = _dict(_dict(by_ref.get(algorithm_ref)).get("cryptoProperties"))
        hop = _normal_oid(hop_crypto.get("oid"))
        if hop:
            return hop
        found = _OID_IN_REF_PATTERN.search(algorithm_ref)
        if found:
            return _normal_oid(found.group(1))
    found = _OID_IN_REF_PATTERN.search(ref)
    return _normal_oid(found.group(1)) if found else None


def _related_asset_ref(cert_props: Dict[str, Any], wanted: str) -> Optional[str]:
    for related in _list(cert_props.get("relatedCryptographicAssets")):
        if (
            isinstance(related, dict)
            and _asset_type_name(related.get("type")) == wanted
            and _text(related.get("ref"))
        ):
            return _text(related.get("ref"))
    return None


def _derive_certificate_oids(
    facts: Dict[str, Any], cert_props: Dict[str, Any], by_ref: Dict[str, Dict[str, Any]]
) -> None:
    """Complete the signature and public key OIDs of a certificate the way
    cdxgen's ``effectiveCertificateProperty`` does. A stated property wins
    (the first non-blank one, in normal spelling); otherwise the OID comes
    from the related ``algorithm`` or ``publicKey`` asset, or from the
    deprecated ``signatureAlgorithmRef`` and ``subjectPublicKeyRef``."""
    for name in ("cdx:crypto:signatureAlgorithmOid", "cdx:crypto:publicKeyAlgorithmOid"):
        stated = facts.get(name)
        if isinstance(stated, list):
            stated = next((value for value in stated if _text(value)), None)
        stated_text = _text(stated)
        if stated_text:
            facts[name] = _normal_oid(stated_text) or stated_text
        else:
            facts.pop(name, None)
    if "cdx:crypto:signatureAlgorithmOid" not in facts:
        signature_ref = _related_asset_ref(cert_props, "algorithm") or _text(
            cert_props.get("signatureAlgorithmRef")
        )
        oid = _oid_from_ref(signature_ref, by_ref, for_signature=True)
        if oid:
            facts["cdx:crypto:signatureAlgorithmOid"] = oid
    if "cdx:crypto:publicKeyAlgorithmOid" not in facts:
        oid = _oid_from_ref(_related_asset_ref(cert_props, "publickey"), by_ref) or _oid_from_ref(
            _text(cert_props.get("subjectPublicKeyRef")), by_ref
        )
        if oid:
            facts["cdx:crypto:publicKeyAlgorithmOid"] = oid


#: The facts that describe an asset identity itself, whichever use of it
#: a producer saw: its name, primitive, OID, IR 8547 class, CNSA status,
#: replacement and deadline.
_IDENTITY_FACTS = (
    "algorithm",
    "algorithmFamily",
    "primitive",
    "oid",
    "parameterSetIdentifier",
    "assetType",
    "cdx:crypto:pqc:class",
    "cdx:crypto:pqc:replacement",
    "cdx:crypto:pqc:replacementApi",
    "cdx:crypto:pqc:replacementMinRuntime",
    "cdx:crypto:pqc:disallowedAfter",
    "cdx:crypto:pqc:transition",
    "cdx:crypto:pqc:hybridConstituent",
    "cdx:crypto:cnsa:status",
)


def _named(row: Dict[str, Any], value: Any) -> bool:
    """Whether ``value`` is a name for the row's asset and not just its
    OID spelled again."""
    text = _text(value)
    return (
        bool(text) and text != _identity_field(row["identity"], "oid") and text != row["identity"]
    )


def _share_identity_facts(rows: List[Dict[str, Any]]) -> None:
    """Give every use of one asset identity the identity-level facts any
    use of it carries, so the same algorithm has one name, class and CNSA
    status whichever producer saw it and whatever place it was seen at.
    Uses of other identities, and use-level facts (function, reach,
    protocol configuration), are never copied."""
    groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for row in rows:
        groups.setdefault((row["type"], row["identity"]), []).append(row)
    for group in groups.values():
        if len(group) < 2:
            continue
        shared: Dict[str, Any] = {}
        for row in group:
            for key in _IDENTITY_FACTS:
                value = row["_facts"].get(key)
                if value in (None, ""):
                    continue
                if key == "algorithm" and not _named(row, value):
                    continue
                shared.setdefault(key, value)
        for row in group:
            for key, value in shared.items():
                current = row["_facts"].get(key)
                if current in (None, "") or (key == "algorithm" and not _named(row, current)):
                    row["_facts"][key] = value


def _inventory_columns(
    row: Dict[str, Any],
    facts: Dict[str, Any],
    owner: Optional[Dict[str, Any]],
    use_functions: Optional[str],
) -> None:
    """The facts cdxgen's flat inventory states about a use and the
    export repeats: the software component that holds the asset, the
    algorithm family or protocol, the operations of the call site (else
    of the asset) and the key size."""
    if owner is not None:
        held = {
            key: value
            for key, value in (
                ("name", _text(owner.get("name"))),
                ("version", _text(owner.get("version"))),
                ("purl", _text(owner.get("purl"))),
            )
            if value
        }
        if held:
            row["componentOwner"] = held
    functions = use_functions or _text(facts.get("cryptoFunctionList"))
    if functions:
        row["cryptoFunctions"] = functions
    for fact, key in (
        ("algorithmFamily", "algorithmFamily"),
        ("protocolVersion", "protocolVersion"),
        ("componentVersion", "componentVersion"),
    ):
        value = _text(facts.get(fact))
        if value:
            row[key] = value
    if _text(facts.get("assetType")) in ("related-crypto-material", "certificate"):
        # cdxgen names the algorithm of a key or certificate through its
        # algorithm reference; one that names none leaves the column empty.
        row["algorithmColumn"] = _text(facts.get("materialAlgorithm")) or ""
    if not row.get("keySize") and _text(facts.get("materialSize")):
        row["keySize"] = facts["materialSize"]


def _project_path_aliases(sightings: List[_Sighting]) -> Dict[str, str]:
    """The root-relative spelling of each project-relative record path.

    A producer that ran inside one project directory of a larger tree
    writes its paths relative to that directory (``main.go``), while the
    BOM spells the same file from the scanned root (``go/main.go``). A
    record file that no BOM component names is read as the tail, at a
    directory boundary, of exactly one file a BOM names; when no BOM file
    or more than one fits, the record keeps its own spelling."""
    document_files = {
        sighting.file for sighting in sightings if sighting.source == 1 and sighting.file
    }
    aliases: Dict[str, str] = {}
    for sighting in sightings:
        file = sighting.file
        if sighting.source != 0 or not file or file in document_files or file in aliases:
            continue
        tail = "/" + file.lstrip("/")
        fits = [name for name in document_files if name.endswith(tail)]
        if len(fits) == 1:
            aliases[file] = fits[0]
    return aliases


def _asset_rows(
    records: List[Any],
    findings: List[Dict[str, Any]],
    documents: List[Dict[str, Any]],
    context: Optional[Dict[str, Any]],
    policy: str,
    source_root: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, bool]]:
    """One row per crypto asset use: an asset identity at one file and
    line in one project, merged across producers (their facts union, their
    reach answers listed apart), with the findings located at that use
    attached. A use no record reached, from a BOM document alone, still
    gets its row."""
    from analysis_lib.evidence.adapters import SourcePaths

    paths = SourcePaths([source_root] if source_root else [])

    def clean_path(value: Any) -> str:
        return _normal_path(paths.redact(str(value or "")))

    # Facts anywhere in the scan (for the not-assessed reasons).
    anywhere = {"agility": False, "library": False, "tls": False, "effective": False}
    infos: List[Dict[str, Any]] = []
    for index, document in enumerate(documents):
        components = _flatten_components(document)
        infos.append(
            {
                "index": index,
                "components": components,
                "by_ref": {
                    str(component.get("bom-ref")): component
                    for component in components
                    if _text(component.get("bom-ref"))
                },
                "providers": _providers_by_ref(document),
                "owners": _owners_by_ref(document),
                "project": _document_project(document),
            }
        )
        for component in components:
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

    sightings = _record_sightings(records, clean_path, anywhere)
    sightings += _document_sightings(documents, infos, clean_path, len(sightings))
    aliases = _project_path_aliases(sightings)
    for sighting in sightings:
        if sighting.source == 0:
            sighting.file = aliases.get(sighting.file, sighting.file)
    index = _RowIndex()
    for sighting in sorted(sightings, key=_Sighting.order):
        for row in index.place(sighting):
            _apply_sighting(row, sighting)

    wanted_findings = _finding_index(findings, clean_path, aliases)
    # A finding that names a known asset at a place no producer's record
    # reached is a use of that asset too: it gets its row, so the misuse
    # shows at the place it is.
    for ident, entries in wanted_findings.items():
        known = [row for row in index.rows if (row["type"], row["identity"]) == ident]
        if not known:
            continue
        for locations, finding in entries:
            if not locations or any(
                _located_at(row["locations"][0] if row["locations"] else None, locations)
                for row in known
            ):
                continue
            for file, line in dict.fromkeys(locations):
                sighting = _Sighting(2, len(sightings), ident, file, line)
                sighting.producer = str(_dict(finding.get("producer")).get("name") or "")
                for row in index.place(sighting):
                    _apply_sighting(row, sighting)
            known = [row for row in index.rows if (row["type"], row["identity"]) == ident]
    projects = {info["project"] for info in infos if info["project"]}
    only_project = next(iter(projects)) if len(projects) == 1 else ""
    _share_identity_facts(index.rows)
    rows: List[Dict[str, Any]] = []
    # The walk covers a whole document, so it is done once and not for each row.
    tls_refs = [_refs_reached_from_tls(document) for document in documents]
    for row in index.rows:
        facts = row.pop("_facts")
        refs = row.pop("_refs")
        provider = facts.pop("_provider", None)
        owner = facts.pop("_owner", None)
        use_functions = facts.pop("_useFunctions", None)
        held_in = sorted(row.pop("_docs")) or range(len(documents))
        row_documents = [documents[i] for i in held_in]
        row_tls_refs = [tls_refs[i] for i in held_in]
        row.pop("_file", None)
        row.pop("_line", None)
        row.pop("_records", None)
        if not row["project"]:
            row["project"] = only_project
        attached = _findings_for_use(row, wanted_findings)
        row["findings"] = attached
        _finish_asset_row(
            row,
            facts,
            refs,
            provider,
            attached,
            anywhere,
            context,
            policy,
            row_documents,
            row_tls_refs,
        )
        _inventory_columns(row, facts, owner, use_functions)
        rows.append(row)
    rows.sort(key=lambda item: _rank_key(item, context, policy))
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
        if kind in ("material", "certificate"):
            # The OID of a key or certificate names its algorithm, which two
            # distinct keys share; the fingerprint is what tells them apart.
            fingerprint = _crypto_fingerprint(crypto)
            if fingerprint:
                identity += f";fingerprint={fingerprint.lower()}"
        return ("crypto-asset", identity)
    name = _text(component.get("name")) or kind
    return ("crypto-asset", f"kind={kind};name={name}")


def _crypto_fingerprint(crypto: Dict[str, Any]) -> Optional[str]:
    """The fingerprint a key's or certificate's cryptoProperties state."""
    for holder in (
        crypto.get("relatedCryptoMaterialProperties"),
        crypto.get("certificateProperties"),
    ):
        if isinstance(holder, dict) and isinstance(holder.get("fingerprint"), dict):
            fingerprint = _text(holder["fingerprint"].get("content"))
            if fingerprint:
                return fingerprint
    return None


def _finding_index(
    findings: List[Dict[str, Any]],
    clean_path: Any,
    aliases: Optional[Dict[str, str]] = None,
) -> Dict[Tuple[str, str], List[Tuple[List[Tuple[str, Optional[int]]], Dict[str, Any]]]]:
    """The findings by the asset identities they name, each with the
    places it is located at, so a use takes the findings about it."""
    index: Dict[Tuple[str, str], List[Tuple[List[Tuple[str, Optional[int]]], Dict[str, Any]]]] = {}
    for finding in findings:
        locations: List[Tuple[str, Optional[int]]] = []
        for loc in _list(finding.get("locations")):
            if isinstance(loc, dict) and _text(loc.get("file")):
                line = loc.get("line")
                locations.append(
                    (clean_path(loc["file"]), line if isinstance(line, int) else None)
                )
        seen = set()
        for asset in _list(finding.get("assets")):
            if not isinstance(asset, dict):
                continue
            ident = (str(asset.get("type") or ""), str(asset.get("identity") or ""))
            if ident not in seen:
                seen.add(ident)
                placed = [((aliases or {}).get(file, file), line) for file, line in locations]
                index.setdefault(ident, []).append((placed, finding))
    return index


def _findings_for_use(
    row: Dict[str, Any],
    index: Dict[Tuple[str, str], List[Tuple[List[Tuple[str, Optional[int]]], Dict[str, Any]]]],
) -> List[Dict[str, Any]]:
    """The findings about one use: those that name its asset identity and
    are located at its file and line (a missing line on either side
    matches), or are located nowhere. A finding about the same algorithm
    in another file is about another use."""
    place = row["locations"][0] if row["locations"] else None
    out = []
    for locations, finding in index.get((row["type"], row["identity"]), ()):
        if locations and not _located_at(place, locations):
            continue
        out.append(_finding_summary(finding))
    return out


def _located_at(
    place: Optional[Dict[str, Any]], locations: List[Tuple[str, Optional[int]]]
) -> bool:
    """Whether a use at ``place`` is one of the ``locations``: the same
    file, and the same line when both name one."""
    if place is None:
        return False
    return any(
        file == place.get("file")
        and (line is None or place.get("line") is None or line == place.get("line"))
        for file, line in locations
    )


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
    tls_refs: List[Set[str]],
) -> None:
    facts.pop("_algorithmRefClass", None)
    props_cdx = {key: value for key, value in facts.items() if isinstance(key, str)}
    early_name = _text(facts.get("algorithm")) or _identity_name(row["identity"])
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
            elif (early_name or "").lower() in ("tls", "ssh", "ipsec"):
                protocol = (early_name or "").lower()
            elif facts.get("cdx:crypto:ssh:effectiveKeyExchange") or facts.get(
                "cdx:crypto:ssh:kexAlgorithms"
            ):
                protocol = "ssh"
            elif facts.get("cdx:crypto:tls:effectiveKeyExchange") or facts.get(
                "cdx:crypto:tls:configuredGroups"
            ):
                protocol = "tls"
        if protocol:
            protocol = protocol.lower()
            row["protocol"] = protocol
    # Provider facts (library readiness, TLS/SSH defaults) ride beside the
    # asset's own: prefix them so the readiness reader finds both.
    readiness_facts: Dict[str, Any] = dict(props_cdx)
    asset_type = _text(facts.get("assetType")) or str(row.get("kind") or "")
    protocol_type = protocol or ""
    if isinstance(provider, dict):
        for name, values in _component_properties(provider).items():
            if provider_fact_applies(name, asset_type, protocol_type):
                readiness_facts.setdefault(name, values[0] if len(values) == 1 else values)
        if _text(provider.get("version")):
            readiness_facts.setdefault("_providerVersion", provider["version"])
    # The metadata component's TLS defaults describe the stack of the
    # document this asset belongs to when nothing closer states them (a Go
    # main module). Another document's metadata must not leak onto it.
    wanted_refs = {ref for ref in refs if ref}
    if wanted_refs and asset_type == "protocol" and protocol_type == "tls":
        for document in documents:
            metadata = document.get("metadata") if isinstance(document, dict) else None
            root = metadata.get("component") if isinstance(metadata, dict) else None
            if not isinstance(root, dict):
                continue
            refs_in_document = {
                str(component.get("bom-ref"))
                for component in _flatten_components(document)
                if _text(component.get("bom-ref"))
            }
            if not (wanted_refs & refs_in_document):
                continue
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
        ("cdx:crypto:tls:configuredGroupsIgnored", "configuredGroupsIgnored"),
        ("cdx:crypto:tls:pqOutcome", "pqOutcome"),
        ("cdx:crypto:ssh:kexAlgorithms", "sshKexAlgorithms"),
        ("cdx:crypto:ssh:kexAlgorithmsMode", "sshKexMode"),
        ("cdx:crypto:tls:configSource", "configSource"),
        ("cdx:crypto:tls:settingSource", "settingSource"),
        ("cdx:crypto:keyOrigin", "keyOrigin"),
        ("cdx:crypto:exposedBy", "exposedBy"),
    ):
        value = _text(facts.get(source))
        if value:
            row[target] = value
    if row.get("kind") == "certificate":
        # The certificate facts a re-issue step names: what the certificate
        # is in its chain and what signed it.
        certificate = {
            field: _text(facts.get(source))
            for field, source in (
                ("role", "cdx:crypto:certRole"),
                ("isCA", "cdx:crypto:isCA"),
                ("selfSigned", "cdx:crypto:selfSigned"),
                ("signatureAlgorithm", "cdx:crypto:signatureAlgorithm"),
                ("signatureAlgorithmOid", "cdx:crypto:signatureAlgorithmOid"),
                ("publicKeyAlgorithmOid", "cdx:crypto:publicKeyAlgorithmOid"),
                ("fingerprint", "cdx:crypto:fingerprint"),
                ("notValidAfter", "notValidAfter"),
            )
            if _text(facts.get(source))
        }
        if certificate:
            row["certificate"] = certificate
    deadline = _deadline(facts, policy)
    if deadline:
        row["deadline"] = deadline
    if asset_type == "protocol":
        subject = protocol if protocol in ("tls", "ssh") else "protocol"
    elif asset_type == "certificate":
        subject = "certificate"
    else:
        subject = "algorithm"
    provider_name = (
        (_text(provider.get("purl")) or _text(provider.get("name")))
        if isinstance(provider, dict)
        else None
    )
    row["readiness"] = _readiness(
        readiness_facts,
        agility_anywhere=anywhere["agility"],
        subject=subject,
        provider=provider_name,
    )
    if isinstance(provider, dict) and readiness_facts.get("cdx:crypto:pqc:libraryReadyFrom"):
        _library_position(
            row["readiness"]["library"],
            _text(provider.get("purl")),
            _text(provider.get("version")),
            _text(provider.get("name")),
        )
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
    # Exposure: the strongest answer of the findings about this use.
    exposures = [finding["exposure"] for finding in findings if finding.get("exposure")]
    exposure = min(exposures, key=lambda value: _REACH_ORDER.get(value, 4)) if exposures else None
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
    wanted = {ref.split("#")[-1] for ref in refs}
    if any(not wanted.isdisjoint(reached) for reached in tls_refs):
        action_facts["tlsReachable"] = "true"
    actions = actions_for_asset(action_facts)
    notes = action_notes_for_asset(action_facts)
    if row.get("nonUpgradable") and "triage" not in actions:
        actions.append("triage")
    row["actions"] = [action for action, _t, _d in ACTIONS if action in actions]
    if notes:
        row["actionNotes"] = {
            action: notes[action] for action in row["actions"] if action in notes
        }
    row["pqcAction"] = next((a for a in row["actions"] if a != "inventory"), "inventory")
    merged_facts = {**facts, **{k: v for k, v in readiness_facts.items() if k not in facts}}
    library_state = (row["readiness"].get("library") or {}).get("onPqVersion")
    if library_state is not None:
        merged_facts["cdx:crypto:pqc:libraryHasPqApi"] = "true" if library_state else "false"
    step = _step_for(
        merged_facts,
        [{"crypto:recommendation": finding.get("recommendation") or ""} for finding in findings],
        name=_text(provider.get("name")) if isinstance(provider, dict) else None,
    )
    if step:
        row["step"] = step
    if not row.get("kind"):
        # A use known only by its OID is an algorithm; any other identity
        # that names no kind states none rather than a guess.
        if _identity_field(row["identity"], "oid") and "fingerprint=" not in row["identity"]:
            row["kind"] = "algorithm"
        else:
            row.pop("kind", None)
    row["handle"] = asset_handle(
        str(row.get("type") or "crypto-asset"), str(row.get("identity") or "")
    )
    if row.get("purls"):
        row["component"] = row["purls"][0]
    if context:
        if context.get("data_lifetime_years") is not None:
            row["dataLifetimeYears"] = context["data_lifetime_years"]
        if context.get("impact"):
            row["impact"] = context["impact"]


def _library_position(
    library: Dict[str, Any], purl: Optional[str], version: Optional[str], name: Optional[str]
) -> None:
    """Add where a library stands to its first-post-quantum-version fact:
    the component, its version, and whether that version reaches the
    first release, decided with the version rules of the package's own
    ecosystem. When no rule can order the two versions, cdxgen's own
    answer stands and says so."""
    library["component"] = purl or name
    library["version"] = version
    reached = crypto_versions.reaches(version, library.get("readyFrom"), purl)
    if reached is None:
        library["onPqVersion"] = library.get("hasPqApi")
        library["onPqVersionSource"] = "cdxgen"
    else:
        library["onPqVersion"] = reached
        library["onPqVersionSource"] = "ecosystem version order"


def _identity_field(identity: str, field: str) -> Optional[str]:
    prefix = field + "="
    for part in identity.split(";"):
        if part.startswith(prefix):
            return part[len(prefix) :]
    return None


def _identity_name(identity: str) -> str:
    return _identity_field(identity, "name") or _identity_field(identity, "oid") or identity


def _normal_path(path: Any) -> str:
    """A path spelling with forward slashes and no leading ``./``, so a
    record and a BOM document from either platform compare equal."""
    text = str(path or "").replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text


def _parse_spelling(spelling: str) -> Tuple[str, Optional[int]]:
    """A cdxgen location spelling (``file``, ``file:line`` or
    ``file:line:column``) as its file and line."""
    parts = _normal_path(spelling).split(":")
    numbers: List[int] = []
    while len(parts) > 1 and parts[-1].isdigit() and len(numbers) < 2:
        numbers.append(int(parts.pop()))
    numbers.reverse()
    return ":".join(parts), (numbers[0] if numbers else None)


def _refs_reached_from_tls(document: Dict[str, Any]) -> Set[str]:
    """The last parts of the bom-refs that are reached from a TLS protocol
    asset of the document, by the walk cdxgen's migration view does."""
    reached = tls_reachable_refs(
        _flatten_components(document), _list(document.get("dependencies"))
    )
    return {ref.split("#")[-1] for ref in reached}


#: The root-component property that says where a Go standard library
#: row's version came from, for a BOM whose stdlib component carries no
#: ``cdx:crypto:pqc:libraryVersionSource`` of its own.
_GO_ROOT_FACT = "cdx:go:stdlibVersionSource"


def _flatten_services(document: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The services of a document as component-shaped dictionaries, so the
    properties cdxgen writes on a traced client connection (its observed
    key exchange) read like those of a component."""
    out: List[Dict[str, Any]] = []

    def walk(items: Any) -> None:
        for item in items or []:
            if isinstance(item, dict):
                out.append({**item, "type": "service"})
                walk(item.get("services"))

    walk(document.get("services") if isinstance(document, dict) else [])
    return out


def _owner_for_subject(
    context: Optional[Dict[str, Any]],
    purl: Optional[str],
    name: str,
    images: Tuple[str, ...] = (),
) -> Optional[str]:
    """Why a dependency cannot be upgraded under the ``[crypto]`` table:
    a purl entry (compared without qualifiers, and without the version
    when the entry names none), an image entry naming the image by the
    reference the scan recorded or by the container subject's name, or a
    path entry that names the component."""
    for subject in (purl, name, *images):
        reason = crypto_settings.non_upgradable_reason(context, str(subject or ""))
        if reason:
            return reason
    return None


def _dependency_rows(
    documents: List[Dict[str, Any]],
    anywhere: Dict[str, bool],
    context: Optional[Dict[str, Any]] = None,
    policy: str = DEFAULT_POLICY,
    findings: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """One row per component that carries a readiness fact: a library's
    first post-quantum version, a TLS stack's default, an SSH
    implementation's default, on the component itself (the metadata
    component included, which is where a Go main module's TLS defaults
    live), and a traced service's observed key exchange. The rows carry
    the project context and the decision on a finding about the same
    component, and are ranked like the asset rows. A row sits under the
    actions cdxgen's migration view puts the component under: ``tls``
    for a classical TLS default and ``update`` for a library below its
    first post-quantum version."""
    rows: List[Dict[str, Any]] = []
    seen = set()
    held = findings or []
    for document in documents:
        project = _document_project(document)
        metadata = document.get("metadata") if isinstance(document, dict) else None
        root = metadata.get("component") if isinstance(metadata, dict) else None
        root_props = _component_properties(root)
        image = None
        image_names: Tuple[str, ...] = ()
        if isinstance(root, dict) and str(root.get("type") or "") == "container":
            # The reference the scan recorded for the image, as cdxgen's own
            # view names it, or else the container subject's name when the
            # subject is an image (a directory scan's subject is not). A
            # non_upgradable entry may name the image either way.
            repo_tag = _first(_component_properties(metadata), "oci:image:RepoTag")
            subject_name = None
            if _first(_component_properties(metadata), "oci:image:config:present") != "false":
                subject_name = _text(root.get("name"))
            image = repo_tag or subject_name
            image_names = tuple(str(n) for n in (repo_tag, subject_name) if n)
        for component in _flatten_components(document) + _flatten_services(document):
            props = _component_properties(component)
            keys = (
                "cdx:crypto:pqc:libraryReadyFrom",
                "cdx:crypto:tls:defaultKeyExchange",
                "cdx:crypto:ssh:defaultKeyExchange",
                "cdx:crypto:ssh:defaultHybridPq",
            )
            is_service = component.get("type") == "service"
            if is_service:
                if not props.get("cdx:crypto:tls:effectiveKeyExchange"):
                    continue
            elif not any(props.get(key) for key in keys):
                continue
            purl = _text(component.get("purl"))
            if not purl:
                # cdxgen names the Go standard library by its bom-ref alone.
                ref = _text(component.get("bom-ref")) or ""
                purl = ref if ref.lower().startswith("pkg:") else None
            name = _text(component.get("name")) or purl or "component"
            version = _text(component.get("version"))
            key = (project, purl or name, version or "", is_service)
            if key in seen:
                continue
            seen.add(key)
            facts = {
                name_: (values[0] if len(values) == 1 else values)
                for name_, values in props.items()
            }
            if (
                purl
                and purl.lower().startswith("pkg:golang/stdlib")
                and root_props.get(_GO_ROOT_FACT)
            ):
                facts.setdefault(_GO_ROOT_FACT, root_props[_GO_ROOT_FACT][0])
                for work_fact in ("cdx:go:workGoDirective", "cdx:go:workToolchainDirective"):
                    if root_props.get(work_fact):
                        facts.setdefault(work_fact, root_props[work_fact][0])
            readiness = _readiness(
                facts,
                agility_anywhere=anywhere["agility"],
                subject="library" if not is_service else "service",
            )
            if readiness.get("library", {}).get("readyFrom"):
                _library_position(readiness["library"], purl, version, name)
                state = readiness["library"].get("onPqVersion")
                if state is not None:
                    facts["cdx:crypto:pqc:libraryHasPqApi"] = "true" if state else "false"
            row: Dict[str, Any] = {
                "name": name,
                "component": purl or name,
                "readiness": readiness,
                "actions": [],
                "project": project,
            }
            if is_service:
                row["kind"] = "service"
            if version:
                row["version"] = version
            for source, target in (
                ("cdx:crypto:pqc:libraryReadyFrom", "pqReadyFrom"),
                ("cdx:crypto:tls:defaultKeyExchange", "tlsDefault"),
                ("cdx:crypto:ssh:defaultKeyExchange", "sshDefault"),
                ("cdx:crypto:ssh:defaultHybridPq", "sshDefaultHybridPq"),
            ):
                if _first(props, source):
                    row[target] = _first(props, source)
            if facts.get("cdx:crypto:pqc:libraryHasPqApi") is not None:
                row["libraryHasPqApi"] = str(facts["cdx:crypto:pqc:libraryHasPqApi"])
            actions = []
            notes: Dict[str, str] = {}

            def _note(action: str, text: str) -> None:
                notes[action] = f"{notes[action]}; {text}" if action in notes else text

            if row.get("tlsDefault") == "classical":
                actions.append("tls")
                _note("tls", NOTE_TLS_DEFAULT)
            if row.get("libraryHasPqApi") == "false":
                actions.append("update")
                _note("update", library_update_note(facts.get("cdx:crypto:pqc:libraryReadyFrom")))
            if row.get("sshDefault") and facts.get("cdx:crypto:ssh:hybridPqFrom"):
                # An SSH implementation whose built-in key exchange is
                # classical moves to the release whose default is the hybrid.
                actions.append("update")
                _note("update", NOTE_SSH_DEFAULT)
            reason = _owner_for_subject(context, purl, name, image_names)
            if reason:
                row["nonUpgradable"] = reason
                actions.append("triage")
            row["actions"] = [action for action in ACTION_IDS if action in actions]
            if notes:
                row["actionNotes"] = {a: notes[a] for a in row["actions"] if a in notes}
            os_package = (
                (purl or "").lower().startswith(("pkg:deb/", "pkg:rpm/", "pkg:apk/", "pkg:alpm/"))
            )
            step = _step_for(facts, [], name=name, base_image=image if os_package else None)
            if step:
                row["step"] = step
            if os_package and image:
                row["image"] = image
            _attach_context(row, held, context, purl)
            rows.append(row)
    rows.sort(key=lambda row: _rank_key(row, context, policy) + (str(row.get("component") or ""),))
    return rows


def _attach_context(
    row: Dict[str, Any],
    findings: List[Dict[str, Any]],
    context: Optional[Dict[str, Any]],
    purl: Optional[str],
) -> None:
    """The project context and the decision on a crypto finding about the
    same package (compared as purls without qualifiers) on a dependency
    row, the way an asset row carries them."""
    attached = []
    if purl:
        wanted = comparable_purl(purl)
        for finding in findings:
            if any(
                isinstance(component, str) and comparable_purl(component) == wanted
                for component in finding.get("components") or []
            ):
                attached.append(_finding_summary(finding))
    if attached:
        row["findings"] = attached
        grades = [item["grade"] for item in attached if item.get("grade")]
        if grades:
            row["grade"] = min(grades, key=lambda grade: _GRADE_ORDER.get(grade, 6))
        for item in attached:
            if item.get("exposure"):
                row["exposure"] = item["exposure"]
                break
        decision = next((dict(i["decision"]) for i in attached if i.get("decision")), None)
        if decision:
            row["decision"] = decision
            for field, target in (("mitigation", "mitigation"), ("due", "due")):
                if decision.get(field):
                    row[target] = decision[field]
    owner = ((row.get("decision") or {}).get("owner")) or (context or {}).get("owner")
    if owner:
        row["owner"] = owner
    if context:
        if context.get("data_lifetime_years") is not None:
            row["dataLifetimeYears"] = context["data_lifetime_years"]
        if context.get("impact"):
            row["impact"] = context["impact"]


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
            if not isinstance(block, dict):
                continue
            existing = languages.get(language)
            if existing is None:
                languages[language] = dict(block)
                continue
            if existing.get("status") == "assessed" and block.get("status") == "assessed":
                producers = sorted(
                    set(existing.get("producers") or []) | set(block.get("producers") or [])
                )
                counts = {
                    **(existing.get("counts") or {}),
                }
                for producer, count in (block.get("counts") or {}).items():
                    counts[producer] = counts.get(producer, 0) + int(count or 0)
                languages[language] = {
                    "status": "assessed",
                    "producers": producers,
                    "noneFound": bool(existing.get("noneFound")) and bool(block.get("noneFound")),
                    "counts": counts,
                }
            elif existing.get("status") == "assessed" or block.get("status") == "assessed":
                assessed = existing if existing.get("status") == "assessed" else block
                unassessed = block if assessed is existing else existing
                languages[language] = assessed
                if unassessed.get("reason"):
                    reasons.append(
                        {
                            "fact": f"crypto coverage ({language})",
                            "subject": str(entry.get("projectType") or language),
                            "producer": "dep-scan",
                            "reason": str(unassessed["reason"]),
                        }
                    )
            elif block.get("reason") and block.get("reason") != existing.get("reason"):
                reasons.append(
                    {
                        "fact": f"crypto coverage ({language})",
                        "subject": str(entry.get("projectType") or language),
                        "producer": "dep-scan",
                        "reason": str(block["reason"]),
                    }
                )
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
    if saw_entry and not languages and not reasons:
        reasons.append(
            {
                "fact": "crypto coverage",
                "subject": "scan",
                "producer": "dep-scan",
                "reason": "the crypto analyzer entry recorded no language coverage",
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
) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[str]]:
    """The ``[crypto]`` table a scan recorded in its manifest options,
    validated, its source, and why a table the scan recorded wrongly (a
    hand-edited manifest) was not applied."""
    options = (manifest or {}).get("options") or {}
    raw = options.get("crypto") if isinstance(options, dict) else None
    if raw is None:
        return None, None, None
    try:
        normalized = crypto_settings.validate(raw)
    except crypto_settings.CryptoSettingsError as exc:
        return None, None, f"the [crypto] table the scan recorded is unusable: {exc}"
    if normalized:
        return normalized, "the [crypto] table recorded in the scan manifest at scan time", None
    return None, None, None


def _count(value: Any) -> int:
    try:
        return max(0, int(str(value)))
    except ValueError:
        return 0


def _project_agility_text(summary: Dict[str, Any]) -> str:
    """The project's agility summary in plain words: how many uses state
    how their algorithm is chosen, split by kind, and how many do not."""
    total = _count(summary.get("usesTotal"))
    stated = _count(summary.get("callSites"))
    unassessed = _count(summary.get("unassessedUses"))
    hard_coded = _count(summary.get("literalCount")) + _count(summary.get("constantCount"))
    configurable = _count(summary.get("configurationCount"))
    other = _count(summary.get("conditionalCount")) + _count(summary.get("parameterCount"))
    kinds = []
    if hard_coded:
        kinds.append(f"{hard_coded} hard-coded")
    if configurable:
        kinds.append(f"{configurable} configurable")
    if other:
        kinds.append(f"{other} chosen by a condition or the caller")
    text = f"{stated} of {total} use(s) state how the algorithm is chosen"
    if kinds:
        text += ": " + ", ".join(kinds)
    if unassessed:
        text += (
            f"; {unassessed} not assessed (cdxgen#4968: cdxgen reports a name source only "
            "for producers that record one)"
        )
    return text


def project_agility(documents: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The project-level agility summary cdxgen writes on the metadata
    component, as stated, or the not-assessed reason when it wrote none.

    A summary belongs to the project whose root component carries it: the
    BOM documents of one project (its lifecycle BOMs) give one summary, and
    when the scan holds several projects each keeps its own under
    ``byProject`` instead of the later overwriting the earlier."""
    summaries: Dict[str, Dict[str, Any]] = {}
    for document in documents:
        root = _dict(_dict(document).get("metadata")).get("component")
        if not isinstance(root, dict):
            continue
        summary: Dict[str, Any] = {}
        for name, values in _component_properties(root).items():
            if name.startswith("cdx:crypto:agility:"):
                summary[name[len("cdx:crypto:agility:") :]] = (
                    values[0] if len(values) == 1 else values
                )
        if summary:
            summaries.setdefault(_text(root.get("name")) or "", summary)
    for summary in summaries.values():
        summary["summary"] = _project_agility_text(summary)
    if len(summaries) == 1:
        return next(iter(summaries.values()))
    if summaries:
        return {"byProject": summaries}
    return {
        "notAssessed": (
            "cdxgen wrote no project agility summary in this scan; its agility "
            "facts cover only producers that report a name source yet"
        ),
        "summary": (
            "not assessed (cdxgen#4968: cdxgen wrote no project agility summary in this "
            "scan; its agility facts cover only producers that report a name source yet)"
        ),
        "issue": "cdxgen#4968",
    }


#: The IR 8547 classes that name algorithm use to migrate away from.
IR_8547_MIGRATION_CLASSES = (
    "quantum-vulnerable-public-key",
    "quantum-vulnerable-signature",
    "quantum-vulnerable-key-establishment",
    "key-transport-not-approved",
    "below-minimum-strength",
    "legacy-hash-construction",
    "dsa-generation-not-approved",
)


def _policy_selects(row: Dict[str, Any], policy: str) -> bool:
    """Whether the chosen policy flags an asset for migration, by the fact
    the policy is about: its IR 8547 class under ``nist-ir-8547`` (an asset
    whose class is a post-quantum or hybrid one is done), its CNSA status
    under ``cnsa-2.0`` (an asset already inside CNSA 2.0 is done). An asset
    the policy's fact says nothing about stays selected: the view never
    clears what it cannot show is compliant."""
    if policy == "cnsa-2.0":
        return str(row.get("cnsaStatus") or "") != "cnsa-2.0"
    klass = str(row.get("pqcClass") or "")
    return not klass or klass in IR_8547_MIGRATION_CLASSES


def _apply_policy(assets: List[Dict[str, Any]], policy: str) -> int:
    """Keep under the migration actions only the assets the policy selects;
    the others stay in the inventory. Returns how many were set aside, so
    the document can state it."""
    set_aside = 0
    for row in assets:
        if row.get("actions") == ["inventory"] or _policy_selects(row, policy):
            continue
        row["actions"] = ["inventory"]
        if row.get("actionNotes"):
            kept = {a: n for a, n in row["actionNotes"].items() if a == "inventory"}
            if kept:
                row["actionNotes"] = kept
            else:
                del row["actionNotes"]
        row["pqcAction"] = "inventory"
        row["policySelected"] = False
        set_aside += 1
    return set_aside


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
    evidence_problem: Optional[str] = None,
    source_root: Optional[str] = None,
    decisions_problem: Optional[str] = None,
) -> Dict[str, Any]:
    """The crypto view document of one scan: asset uses and dependency
    readiness rows laid out under the migration actions, the findings about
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
        manifest_context, source, problem = context_from_manifest(manifest)
        if problem:
            context_problem = problem
        elif manifest_context is not None:
            project_context = manifest_context
            context_source = context_source or source
    elif project_context is not None:
        # A context a caller passes is held to the same rules as the
        # table in the manifest: nothing unchecked reaches the view.
        try:
            project_context = crypto_settings.validate(project_context) or None
        except crypto_settings.CryptoSettingsError as exc:
            project_context = None
            context_problem = (
                context_problem or f"the project context passed in is unusable: {exc}"
            )
    context = project_context
    assets, anywhere = _asset_rows(
        held_records, held_findings, held_documents, context, policy, source_root=source_root
    )
    set_aside = _apply_policy(assets, policy)
    dependencies = _dependency_rows(held_documents, anywhere, context, policy, held_findings)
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
    if decisions_problem:
        not_assessed.append(
            {
                "fact": "decisions",
                "subject": "scan",
                "producer": "dep-scan",
                "reason": decisions_problem,
            }
        )
    assessed_languages = {
        language
        for language, block in (coverage.get("languages") or {}).items()
        if isinstance(block, dict) and block.get("status") == "assessed"
    }
    crypto_findings = [_finding_summary(finding) for finding in held_findings]
    for held_row in assets + dependencies:
        if due_has_passed(held_row.get("due")):
            held_row["overdue"] = True
    names = []
    for document in held_documents:
        name = _document_project(document)
        if name and name not in names:
            names.append(name)
    project = ", ".join(names)
    from depscan.lib import compliance

    benchmarks = compliance.cbom_benchmarks(compliance.holds_crypto_assets(held_documents))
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
        "policySelection": {"policy": policy, "keptInInventoryOnly": set_aside},
        "benchmarks": benchmarks,
    }
    if context:
        document["projectContext"] = context
        if context_source:
            document["projectContextSource"] = context_source
    else:
        document["projectContext"] = None
    if not assets and not dependencies and not held_findings:
        recorded_languages = crypto_inventory.counted_languages(coverage.get("languages") or {})
        if recorded_languages:
            document["emptyState"] = (
                "The crypto records say cryptographic assets were found for "
                + ", ".join(recorded_languages)
                + ", but no BOM or CBOM document in this scan holds them (the documents "
                "are missing or unreadable), so the crypto inventory is not assessed. "
                "Scan again, or restore the scan's BOM documents."
            )
        elif assessed_languages:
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
        else:
            document["emptyState"] = (
                "The crypto analysis did not assess any language in this scan, "
                "so the crypto inventory is not assessed. See the not-assessed "
                "rows for the reason."
            )
    return document


def documents_for_scan(
    scan_dir: Any,
    manifest: Optional[Dict[str, Any]],
    *,
    roles: Tuple[str, ...] = ("bom", "cbom"),
) -> List[Dict[str, Any]]:
    """The BOM and CBOM documents a saved scan directory holds, read from
    the files its manifest lists (the CBOM first), each refused when it
    leads out of the scan directory. ``roles`` narrows the file roles read:
    a caller that rebuilds the CBOM from its inputs reads ``("bom",)`` so
    the scan's own CBOM file, whose components already carry dep-scan's
    stamps, is not read as an input of itself. A document that cannot be
    read is skipped; the view's caller states the gap from the records
    instead."""
    from depscan.lib.scan_directory import CBOM_FILE, open_confined, output_path

    documents: List[Dict[str, Any]] = []
    seen = set()
    candidates: List[str] = []
    if "cbom" in roles and scan_dir and os.path.isfile(os.path.join(str(scan_dir), CBOM_FILE)):
        candidates.append(CBOM_FILE)
    for entry in (manifest or {}).get("files") or []:
        if not isinstance(entry, dict) or entry.get("role") not in roles:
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
            with open_confined(path) as handle:
                document = json.load(handle)
        except (OSError, ValueError):
            continue
        if isinstance(document, dict) and isinstance(document.get("components"), list):
            documents.append(document)
    return documents


def _check_store(scan_dir: Any) -> None:
    """Run a confined request's check on the evidence store right before it is
    opened. SQLite opens it by name, so a link swapped in between the check and
    the open is still followed."""
    from depscan.lib.scan_directory import EVIDENCE_DB_FILE, check_read

    if scan_dir:
        check_read(os.path.join(str(scan_dir), EVIDENCE_DB_FILE))


def apply_current_decisions(
    result: Any, *, confine: Optional[Callable[[str], Any]] = None
) -> List[str]:
    """Apply the decisions that stand for a saved scan to its findings in
    place before the view is built, as ``depscan report`` does, and return
    any warnings. A scan whose recorded decisions cannot be used keeps the
    findings the scan saved, and a scan with no decisions changes nothing.

    ``confine`` raises :class:`ValueError` for a path that may not be read; a
    decisions file, VEX document or baseline it refuses is not read, and the
    view states the decisions as not assessed. A server passes its root check."""
    from depscan.lib import decisions as decisions_lib
    from depscan.lib import placement as placement_lib
    from depscan.lib.scan_directory import EXPECTATIONS_FILE, gate_entries, open_confined

    from analysis_lib.findings import decisions as decision_lib

    scan_dir = getattr(result, "reports_dir", None)
    if not scan_dir:
        return []
    saved = None
    expectations_file = os.path.join(str(scan_dir), EXPECTATIONS_FILE)
    if os.path.isfile(expectations_file):
        try:
            with open_confined(expectations_file) as handle:
                loaded = json.load(handle)
            if isinstance(loaded, dict):
                saved = loaded
        except (OSError, ValueError):
            saved = None
    try:
        options = decisions_lib.parse_options(verb="crypto")
        run = decisions_lib.load_for_saved_scan(
            options, getattr(result, "manifest", None), str(scan_dir), saved, confine=confine
        )
        if run.saved is not None:
            return list(run.warnings)
        if run.active:
            decisions_lib.apply_run_decisions(
                run,
                getattr(result, "findings", []) or [],
                stages=gate_entries(getattr(result, "manifest", None) or {}),
                vulns=(
                    vuln
                    for tscan in getattr(result, "types", []) or []
                    for vuln in getattr(tscan, "vulnerabilities", []) or []
                ),
                source="crypto",
                scan_dir=str(scan_dir),
                placement=lambda: placement_lib.from_store(str(scan_dir)),
                confine=confine,
            )
        return list(run.warnings)
    except (
        decisions_lib.DecisionsUsageError,
        decisions_lib.GateUnavailableError,
        decision_lib.BaselineError,
    ) as exc:
        # A refused decisions file must not read as "no decisions": the
        # view lists it as not assessed, and the caller prints it.
        problem = f"the decisions that stand for this scan could not be applied: {exc}"
        try:
            result.decisions_problem = problem
        except AttributeError:
            pass
        return [problem]


def crypto_facts(
    scan_dir: Any,
    findings: Optional[Iterable[Any]],
    manifest: Optional[Dict[str, Any]] = None,
    *,
    policy: str = DEFAULT_POLICY,
    project_context: Optional[Dict[str, Any]] = None,
    context_source: Optional[str] = None,
    source_root: Optional[str] = None,
    decisions_problem: Optional[str] = None,
) -> Dict[str, Any]:
    """The crypto view of a saved scan directory, from its evidence
    store, its BOM documents, its findings and its manifest: the HTML
    report, the JSON export and the MCP tool read the same facts."""
    _check_store(scan_dir)
    records, problem = load_records(scan_dir)
    documents = documents_for_scan(scan_dir, manifest) if scan_dir else []
    if source_root is None and scan_dir:
        from depscan.lib import decisions

        source_root = decisions.manifest_source_root(manifest, str(scan_dir))
    return view(
        records,
        findings,
        manifest,
        documents=documents,
        project_context=project_context,
        context_source=context_source,
        policy=policy,
        evidence_problem=problem,
        source_root=source_root,
        decisions_problem=decisions_problem,
    )


def view_for_result(
    result: Any,
    *,
    policy: str = DEFAULT_POLICY,
    project_context: Optional[Dict[str, Any]] = None,
    context_source: Optional[str] = None,
    records: Optional[List[Any]] = None,
    documents: Optional[List[Dict[str, Any]]] = None,
    source_root: Optional[str] = None,
) -> Dict[str, Any]:
    """The crypto view of a loaded scan result (the verb, the report).
    ``records`` and ``documents`` may be passed by a scan-time caller
    that holds them live; otherwise they are read from the scan
    directory the result came from."""
    scan_dir = getattr(result, "reports_dir", None)
    evidence_problem = None
    if records is None:
        _check_store(scan_dir)
        records, evidence_problem = load_records(scan_dir)
    if documents is None:
        documents = documents_for_scan(scan_dir, getattr(result, "manifest", None))
    if source_root is None and scan_dir:
        from depscan.lib import decisions

        source_root = decisions.manifest_source_root(
            getattr(result, "manifest", None), str(scan_dir)
        )
    return view(
        records,
        getattr(result, "findings", []) or [],
        getattr(result, "manifest", None),
        documents=documents,
        project_context=project_context,
        context_source=context_source,
        policy=policy,
        evidence_problem=evidence_problem,
        source_root=source_root,
        decisions_problem=getattr(result, "decisions_problem", None),
    )


def _item_line(
    row: Dict[str, Any], *, with_decision: bool = False, action: Optional[str] = None
) -> str:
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
    if with_decision:
        if row.get("owner"):
            detail.append(f"owner {row['owner']}")
        if row.get("due"):
            detail.append(f"due {row['due']}" + (" (overdue)" if row.get("overdue") else ""))
        if row.get("mitigation"):
            detail.append(f"mitigation {row['mitigation']}")
    if row.get("nonUpgradable"):
        detail.append(f"non-upgradable: {row['nonUpgradable']}")
    if detail:
        parts.append(" (" + ", ".join(detail) + ")")
    # Why the use sits under this action, in cdxgen's words. The inventory
    # note is the asset type, which the line already shows.
    note = (row.get("actionNotes") or {}).get(action or "") if action != "inventory" else None
    if note:
        parts.append(f" [{note}]")
    if row.get("step"):
        parts.append(f" - {row['step']}")
    return "".join(parts)


def context_line(document: Dict[str, Any]) -> Optional[str]:
    """The project context as one line of text: owner, data lifetime,
    impact, internet-facing and the non-upgradable entries. None when the
    scan recorded no context."""
    context = document.get("projectContext")
    if not isinstance(context, dict) or not context:
        return None
    parts = []
    if context.get("owner"):
        parts.append(f"owner {context['owner']}")
    if context.get("data_lifetime_years") is not None:
        parts.append(f"data lifetime {context['data_lifetime_years']} years")
    if context.get("impact"):
        parts.append(f"impact {context['impact']}")
    if context.get("internet_facing") is not None:
        parts.append("internet-facing " + ("yes" if context["internet_facing"] else "no"))
    for entry in context.get("non_upgradable") or []:
        if isinstance(entry, dict) and entry.get("subject"):
            parts.append(
                f"non-upgradable {entry['subject']}: {entry.get('reason') or 'no reason stated'}"
            )
    return "Project context: " + "; ".join(parts) if parts else None


def policy_line(document: Dict[str, Any]) -> Optional[str]:
    """The statement of what the chosen policy set aside, when it set any
    asset aside, so a shorter list never reads as a cleaner scan."""
    selection = document.get("policySelection")
    if not isinstance(selection, dict) or not selection.get("keptInInventoryOnly"):
        return None
    return (
        f"Policy {selection.get('policy')}: {selection['keptInInventoryOnly']} asset(s) "
        "the policy does not select are listed in the inventory only."
    )


def agility_line(document: Dict[str, Any]) -> Optional[str]:
    """The project's agility in plain words, or the not-assessed statement
    with its upstream issue, so every surface answers whether the
    algorithms are hard-coded or configurable."""
    agility = document.get("projectAgility")
    if not isinstance(agility, dict):
        return None
    if isinstance(agility.get("byProject"), dict):
        parts = [
            f"{name or 'project'}: {entry.get('summary')}"
            for name, entry in agility["byProject"].items()
            if isinstance(entry, dict) and entry.get("summary")
        ]
        return "Agility: " + " | ".join(parts) if parts else None
    summary = agility.get("summary")
    return f"Agility: {summary}" if summary else None


def since_line(document: Dict[str, Any]) -> Optional[str]:
    """The statement a ``--since`` request carries on every surface: the
    baseline, what the comparison found (uses added, removed, changed and
    re-issued, matched against the baseline, per action and by movement),
    or why it could not be made."""
    since = document.get("since")
    if not isinstance(since, dict):
        return None
    head = f"Since {since.get('baseline')}:"
    if not since.get("available"):
        reason = since.get("reason") or "the baseline or this scan holds no crypto inventory"
        return f"{head} not assessed ({reason})"

    def count(name: str) -> int:
        listing = since.get(name)
        return int(listing.get("count") or 0) if isinstance(listing, dict) else 0

    changed_uses = [
        use
        for use in (since.get("changed") or {}).get("uses") or []
        if isinstance(use, dict) and not use.get("dependency")
    ]
    parts = [
        f"{count('added')} added",
        f"{count('removed')} removed",
        f"{count('changed')} changed",
        f"{count('reIssued')} re-issued",
        f"{max((since.get('matched') or 0) - len(changed_uses), 0)} unchanged or moved",
    ]
    line = f"{head} {', '.join(parts)}"
    per_action = [
        f"{action_id} +{block.get('added') or 0} -{block.get('removed') or 0}"
        for action_id, block in (since.get("actions") or {}).items()
        if isinstance(block, dict) and (block.get("added") or block.get("removed"))
    ]
    if per_action:
        line += "; per action: " + ", ".join(per_action)
    from depscan.lib import scan_diff_render

    movements = [
        f"{scan_diff_render.MOVEMENT_LABELS.get(name, name)} {number}"
        for name, number in sorted((since.get("movements") or {}).items())
        if number
    ]
    if movements:
        line += "; movements: " + ", ".join(movements)
    caveats = [
        str(row.get("reason"))
        for row in since.get("notAssessed") or []
        if isinstance(row, dict) and row.get("reason")
    ]
    if caveats:
        line += "; not fully assessed: " + "; ".join(caveats)
    return line


def short_rows(document: Dict[str, Any], cap: int = SHORT_ITEMS_CAP) -> List[Dict[str, Any]]:
    """The short form every surface prints: one section per action with
    its count and its first items as lines, the not-assessed count, and
    the empty statement when there is nothing to list. ``cap`` bounds
    the items per action; the full counts ride beside every section."""
    sections = []
    for action in document.get("actions") or []:
        action_id = action.get("id")
        rows = [
            _item_line(row, with_decision=True, action=action_id)
            for row in action.get("items") or []
        ]
        rows += [
            _item_line(row, with_decision=True, action=action_id)
            for row in action.get("dependencies") or []
        ]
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
    """The readiness facts that can describe one row as one cell: each
    stated or not assessed with its reason, never a score. A fact that
    cannot describe the kind of row (a TLS default on a certificate) is
    left out; the JSON keeps it with its reason."""
    labels = (
        ("agility", "agility"),
        ("library", "library"),
        ("tlsDefault", "TLS default"),
        ("effectiveKex", "effective kex"),
        ("forwardSecrecy", "forward secrecy"),
        ("sshDefault", "SSH default"),
    )
    return "; ".join(
        f"{label}: {_fact_summary(readiness or {}, key)}"
        for key, label in labels
        if not ((readiness or {}).get(key) or {}).get("notApplicable")
    )


def _empty_line(document: Dict[str, Any]) -> Optional[str]:
    return _text(document.get("emptyState"))


def print_short_form(document: Dict[str, Any], console: Any, cap: int = SHORT_ITEMS_CAP) -> None:
    """Print the short form on the console (and, through the recording
    console, into ``depscan.txt``): the same lines the level 2 report
    and the HTML section state."""
    context = context_line(document)
    if context:
        console.print(escape(context))
    policy = policy_line(document)
    if policy:
        console.print(escape(policy))
    agility = agility_line(document)
    if agility:
        console.print(escape(agility))
    empty = _empty_line(document)
    if empty:
        console.print(escape(empty))
    for section in short_rows(document, cap):
        if not section["count"]:
            continue
        console.print(f"{markup_safe(section['title'])}: {section['count']} item(s)")
        for line in section["rows"]:
            console.print(f"  - {escape(line)}")
        if section["truncated"]:
            console.print(
                f"  (and {section['truncated']} more; depscan crypto --format json holds them all)"
            )
    since = since_line(document)
    if since:
        console.print(escape(since))
    not_assessed = document.get("notAssessed") or []
    if not_assessed:
        console.print(f"Not assessed: {len(not_assessed)} item(s)")
        for row in not_assessed[:10]:
            console.print(
                f"  - {escape(str(row.get('fact') or ''))}: {escape(str(row.get('reason') or ''))}"
            )
        if len(not_assessed) > 10:
            console.print(f"  (and {len(not_assessed) - 10} more; the JSON export holds them all)")


def print_tables(document: Dict[str, Any], console: Any, limit: Optional[int] = None) -> None:
    """The console rendering of the view for ``depscan crypto``: one table
    per action that holds items, then the not-assessed rows. ``limit``
    caps the rows each action table shows, with the omitted count stated
    beside it; None shows every row. The caption of each table is its
    full item count."""
    context = context_line(document)
    if context:
        console.print(escape(context))
    policy = policy_line(document)
    if policy:
        console.print(escape(policy))
    agility = agility_line(document)
    if agility:
        console.print(escape(agility))
    empty = _empty_line(document)
    if empty:
        console.print(escape(empty))
    for action in document.get("actions") or []:
        items = list(action.get("items") or []) + list(action.get("dependencies") or [])
        if not items:
            continue
        shown = items[:limit] if limit else items
        table = Table(
            title=markup_safe(action.get("title") or action.get("id") or ""),
            box=box.DOUBLE_EDGE,
            header_style="bold magenta",
            show_lines=True,
            min_width=120,
            caption=f"count: {len(items)}",
        )
        show_readiness = action.get("id") in ("tls", "update")
        headers = [
            "Item",
            "Function",
            "Class / CNSA",
            "Reach",
            "Grade",
            "Owner",
            "Due",
            "Mitigation",
        ]
        if show_readiness:
            headers.append("Readiness")
        headers.append("Next step")
        for header in headers:
            table.add_column(
                header=header,
                vertical="top",
                overflow="fold"
                if header in ("Item", "Mitigation", "Readiness", "Next step")
                else "ellipsis",
            )
        for row in shown:
            klass = ", ".join(
                part
                for part in (
                    row.get("pqcClass"),
                    f"CNSA {row['cnsaStatus']}" if row.get("cnsaStatus") else None,
                )
                if part
            )
            cells = [
                escape(_item_line(row, action=action.get("id"))),
                escape(str(row.get("function") or "")),
                escape(klass),
                escape(str(row.get("reach") or "not assessed")),
                escape(str(row.get("grade") or "-")),
                escape(str(row.get("owner") or "")),
                escape(str(row.get("due") or "")),
                escape(str(row.get("mitigation") or "")),
            ]
            if show_readiness:
                cells.append(escape(readiness_text(row.get("readiness"))))
            cells.append(escape(str(row.get("step") or "no step stated by the toolchain")))
            table.add_row(*cells)
        console.print(table)
        if len(items) > len(shown):
            console.print(
                escape(
                    f"({len(items) - len(shown)} more of {len(items)}; "
                    "depscan crypto --format json holds them all)"
                )
            )
    since = since_line(document)
    if since:
        console.print(escape(since))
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


#: Most items the HTML report lists under one action.
HTML_ITEMS_CAP = 50

#: The ``pqcClass`` values in words.
CLASS_WORDS = {
    "quantum-vulnerable-public-key": "quantum-vulnerable public key",
    "quantum-vulnerable-signature": "quantum-vulnerable signature",
    "quantum-vulnerable-key-establishment": "quantum-vulnerable key establishment",
    "key-transport-not-approved": "RSA key transport, not approved",
    "below-minimum-strength": "below the minimum strength",
    "legacy-hash-construction": "built on a deprecated hash",
    "dsa-generation-not-approved": "DSA key generation, not approved",
    "hash-sha1": "SHA-1 hash",
}
CNSA_WORDS = {"outside-cnsa": "outside CNSA 2.0", "cnsa-2.0": "in CNSA 2.0"}
NOT_CLASSIFIED = "not classified"

#: The movements of a comparison that go away from post-quantum readiness,
#: beside every name ending in ``-regressed``.
_WRONG_WAY = ("quantum-vulnerable-added", "hybrid-group-removed", "classical-kex-added")

_FACT_WORDS = {
    "configuredGroups": "configured groups",
    "configuredHybridPq": "hybrid post-quantum group configured",
    "effectiveKex": "effective key exchange",
    "pqcClass": "class",
    "cnsaStatus": "CNSA status",
    "deadline": "deadline",
    "tlsDefault": "TLS default",
    "sshDefault": "SSH default",
    "pqReadyFrom": "first post-quantum version",
    "libraryHasPqApi": "has a post-quantum API",
}


def class_words(value: Any) -> str:
    """A ``pqcClass`` value in words; ``not classified`` without one."""
    token = str(value or "").strip()
    if not token:
        return NOT_CLASSIFIED
    return CLASS_WORDS.get(token) or token.replace("-", " ")


def _plain(value: Any) -> str:
    return "" if value is None or isinstance(value, (dict, list)) else str(value).strip()


def _html_item(row: Dict[str, Any], action: str) -> Dict[str, Any]:
    """One item of an action as the HTML report's table shows it."""
    locations = [loc for loc in _list(row.get("locations")) if isinstance(loc, dict)]
    place = ""
    if locations:
        place = _plain(locations[0].get("file"))
        if place and isinstance(locations[0].get("line"), int):
            place += f":{locations[0]['line']}"
    note = _plain(_dict(row.get("actionNotes")).get(action)) if action != "inventory" else ""
    cnsa = _plain(row.get("cnsaStatus"))
    readiness = ""
    if action in ("tls", "update"):
        facts = {k: v for k, v in _dict(row.get("readiness")).items() if isinstance(v, dict)}
        if facts:
            readiness = readiness_text(facts)
    return {
        "name": _plain(row.get("name")) or _plain(row.get("component")) or "-",
        "version": _plain(row.get("version")),
        "note": note,
        "non_upgradable": _plain(row.get("nonUpgradable")),
        "place": place,
        "more_places": max(0, len(locations) - 1),
        "klass": class_words(_plain(row.get("pqcClass"))),
        "cnsa": CNSA_WORDS.get(cnsa, cnsa),
        "classified": bool(_plain(row.get("pqcClass")) or cnsa),
        "reach": _plain(row.get("reach")).replace("_", " "),
        "grade": _plain(row.get("grade")),
        "step": _plain(row.get("step")) or "no step stated by the toolchain",
        "deadline": _plain(row.get("deadline")),
        "owner": _plain(row.get("owner")),
        # A due date recorded as midnight UTC is a day.
        "due": _plain(row.get("due")).removesuffix("T00:00:00Z"),
        "overdue": bool(row.get("overdue")),
        "mitigation": _plain(row.get("mitigation")),
        "decision": any(_plain(row.get(key)) for key in ("owner", "due", "mitigation")),
        "readiness": readiness,
    }


def html_view(document: Dict[str, Any]) -> Dict[str, Any]:
    """The view as the HTML section renders it: an overview of the actions,
    the uses by class, one list of structured rows per action that holds
    items, the not-assessed rows and the statements that go with them."""
    actions = []
    for action in _list(document.get("actions")):
        if not isinstance(action, dict):
            continue
        action_id = _plain(action.get("id"))
        items = [
            row
            for row in _list(action.get("items")) + _list(action.get("dependencies"))
            if isinstance(row, dict)
        ]
        rows = [_html_item(row, action_id) for row in items[:HTML_ITEMS_CAP]]
        count = action.get("count")
        total = count if isinstance(count, int) and count > len(items) else len(items)
        actions.append(
            {
                "anchor": f"pqc-action-{len(actions) + 1}",
                "title": _plain(action.get("title")) or action_id or "-",
                "detail": _plain(action.get("detail")),
                "folded": action_id == "inventory",
                "rows": rows,
                "total": total,
                "shown": len(rows),
                "truncated": max(0, total - len(rows)),
                "columns": {
                    name: any(row[name] for row in rows)
                    for name in (
                        "place",
                        "classified",
                        "reach",
                        "grade",
                        "deadline",
                        "decision",
                        "readiness",
                    )
                },
            }
        )
    classes: Dict[str, int] = {}
    for row in _list(document.get("assets")):
        if isinstance(row, dict):
            words = class_words(_plain(row.get("pqcClass")))
            classes[words] = classes.get(words, 0) + 1
    not_assessed = [row for row in _list(document.get("notAssessed")) if isinstance(row, dict)]
    return {
        "actions": actions,
        "classes": sorted(classes.items(), key=lambda item: (-item[1], item[0])),
        "context": context_line(document),
        "policy": policy_line(document),
        "agility": agility_line(document),
        "since": since_line(document),
        "emptyState": _empty_line(document),
        "notAssessed": {
            "title": "Crypto not assessed",
            "columns": ["Fact", "Reason"],
            "rows": [
                [str(row.get("fact") or ""), str(row.get("reason") or "")]
                for row in not_assessed[:HTML_ITEMS_CAP]
            ],
            "total": len(not_assessed),
            "shown": min(len(not_assessed), HTML_ITEMS_CAP),
            "caption": f"count: {len(not_assessed)}",
            "truncated": max(0, len(not_assessed) - HTML_ITEMS_CAP),
        },
    }


def _movement(name: Any) -> Dict[str, Any]:
    from depscan.lib import scan_diff_render

    token = _plain(name)
    return {
        "words": scan_diff_render.MOVEMENT_LABELS.get(token, token),
        "wrong": token.endswith("-regressed") or token in _WRONG_WAY,
    }


def _moved_use(use: Dict[str, Any]) -> Dict[str, Any]:
    """One use of a comparison: what it is, where, and what moved."""
    where = _plain(use.get("file"))
    if where and isinstance(use.get("line"), int):
        where += f":{use['line']}"
    changes = []
    for change in _list(use.get("changes")):
        if isinstance(change, dict):
            fact = _plain(change.get("fact"))
            changes.append(
                {
                    "fact": _FACT_WORDS.get(fact, fact),
                    "before": _plain(change.get("before")) or "not stated",
                    "after": _plain(change.get("after")) or "not stated",
                }
            )
    return {
        "name": _plain(use.get("name")) or _plain(use.get("identity")) or "-",
        "klass": class_words(_plain(use.get("pqcClass"))) if use.get("pqcClass") else "",
        "where": where,
        "changes": changes,
        "movements": [_movement(name) for name in _list(use.get("movements"))],
    }


def _identity_words(use: Any) -> str:
    """A key or certificate by name and the start of its identity."""
    doc = _dict(use)
    identity = _plain(doc.get("identity"))
    digest = re.search(r"sha256:([0-9a-f]{12})", identity)
    short = f"sha256:{digest.group(1)}" if digest else identity[:80]
    name = _plain(doc.get("name"))
    return f"{name} ({short})" if name and short else name or short or "-"


def html_since(section: Dict[str, Any]) -> Dict[str, Any]:
    """The crypto section of a comparison document as the HTML report shows
    it, with every movement in words and those that go the wrong way
    marked. A side that could not be compared is stated with its reason."""

    def listing(name: str) -> Tuple[int, List[Dict[str, Any]]]:
        block = _dict(section.get(name))
        uses = [use for use in _list(block.get("uses")) if isinstance(use, dict)]
        count = block.get("count")
        return (count if isinstance(count, int) else len(uses)), uses

    assessed = _dict(section.get("assessed"))
    reasons = [
        {
            "side": {"old": "the baseline scan", "new": "this scan"}.get(
                _plain(row.get("side")), "the comparison"
            ),
            "reason": _plain(row.get("reason")),
        }
        for row in _list(section.get("notAssessed"))
        if isinstance(row, dict)
    ]
    comparable = not (assessed.get("old") is False or assessed.get("new") is False)
    movements = [
        {**_movement(name), "count": count}
        for name, count in sorted(_dict(section.get("movements")).items())
        if isinstance(count, int) and count
    ]
    groups = []
    for name, title in (("changed", "Changed"), ("added", "Added"), ("removed", "Removed")):
        total, uses = listing(name)
        if total:
            rows = [_moved_use(use) for use in uses]
            groups.append(
                {"title": title, "total": total, "rows": rows, "omitted": total - len(rows)}
            )
    total, uses = listing("reIssued")
    reissued = [
        {
            "where": _plain(use.get("file")) or "no place stated",
            "before": _identity_words(use.get("before")),
            "after": _identity_words(use.get("after")),
        }
        for use in uses
    ]
    return {
        "comparable": comparable,
        "reasons": reasons,
        "movements": movements,
        "groups": groups,
        "reissued": reissued,
        "reissued_total": total,
        "nothing": comparable and not (movements or groups or total),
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
    "purl",
    "primitive",
    "pqcClass",
    "cnsaStatus",
    "reach",
    "exposureAxis",
    "grade",
    "dataLifetimeYears",
    "impact",
    "owner",
    "mitigation",
    "decision",
    "due",
    "overdue",
    "nextStep",
    "deadline",
    "agility",
    "pqReadyFrom",
    "pqApi",
    "tlsDefault",
    "effectiveKex",
    "forwardSecrecy",
    "sshDefault",
    "policy",
    "since",
]


def _csv_guard(value: Any) -> str:
    text = "" if value is None else str(value)
    if text[:1] in ("\t", "\r") or re.match(r"^\s*[=+\-@\t\r]", text):
        return "'" + text
    return text


def _export_row(
    row: Dict[str, Any],
    row_type: str,
    project: str = "",
    policy: str = "",
    since: str = "",
) -> Dict[str, Any]:
    """One export row. The columns cdxgen's flat inventory has mean what
    they mean there: ``component`` and ``version`` name the software
    component that holds the asset (the asset's own name when none
    does), ``algorithm`` the algorithm family or protocol, ``function``
    the operations of the call site, ``exposure`` the ``exposedBy``
    property. dep-scan's own axes come after them."""
    readiness = row.get("readiness") or {}
    locations = row.get("locations") or []
    location = ""
    if locations:
        first = locations[0]
        location = str(first.get("file") or "")
        if isinstance(first.get("line"), int):
            location += f":{first['line']}"
        if first.get("symbol"):
            location += f" ({first['symbol']})"
    owner = row.get("componentOwner") or {}
    purl = owner.get("purl") or ""
    if row_type == "dependency":
        component = str(row.get("name") or row.get("component") or "")
        version = str(row.get("version") or "")
        purl = str(row.get("component") or "") if "pkg:" in str(row.get("component") or "") else ""
        algorithm = ""
    else:
        component = owner.get("name") or row.get("name") or ""
        version = owner.get("version") or ("" if owner else row.get("componentVersion") or "")
        if row.get("protocol"):
            algorithm = " ".join(
                part for part in (row["protocol"], row.get("protocolVersion")) if part
            )
        elif "algorithmColumn" in row:
            algorithm = row["algorithmColumn"]
        else:
            algorithm = row.get("algorithmFamily") or row.get("algorithm") or row.get("name") or ""
    decision = row.get("decision") or {}
    library = readiness.get("library") or {}
    if library.get("notAssessed") or not isinstance(library.get("hasPqApi"), bool):
        pq_api = (
            _fact_summary(readiness, "library") if library.get("notAssessed") else "not assessed"
        )
    else:
        pq_api = "true" if library["hasPqApi"] else "false"
    return {
        "component": component,
        "version": version,
        "algorithm": algorithm,
        "oid": row.get("oid") or "",
        "function": row.get("cryptoFunctions") or "",
        "keySize": row.get("keySize") or "",
        "location": location,
        "exposure": row.get("exposedBy") or "",
        "rowType": row_type,
        "project": row.get("project") or project,
        "purl": purl,
        "primitive": row.get("function") or "",
        "pqcClass": row.get("pqcClass") or "",
        "cnsaStatus": row.get("cnsaStatus") or "",
        "reach": row.get("reach") or "not_assessed",
        "exposureAxis": row.get("exposure") or "",
        "grade": row.get("grade") or "",
        "dataLifetimeYears": row.get("dataLifetimeYears")
        if row.get("dataLifetimeYears") is not None
        else "",
        "impact": row.get("impact") or "",
        "owner": row.get("owner") or "",
        "mitigation": row.get("mitigation") or "",
        "decision": decision.get("state") or "",
        "due": row.get("due") or "",
        "overdue": "yes" if row.get("overdue") else "",
        "nextStep": row.get("step") or "",
        "deadline": row.get("deadline") or "",
        "agility": _fact_summary(readiness, "agility"),
        "pqReadyFrom": (readiness.get("library") or {}).get("readyFrom")
        or _fact_summary(readiness, "library"),
        "pqApi": pq_api,
        "tlsDefault": _fact_summary(readiness, "tlsDefault"),
        "effectiveKex": _fact_summary(readiness, "effectiveKex"),
        "forwardSecrecy": _fact_summary(readiness, "forwardSecrecy"),
        "sshDefault": _fact_summary(readiness, "sshDefault"),
        "policy": policy,
        "since": since,
    }


def export_rows(document: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The inventory export rows: one per algorithm use at one location,
    then one per readiness dependency row (a library below its first
    post-quantum version may carry no asset use of its own)."""
    project = str(document.get("project") or "")
    policy = str(document.get("policy") or "")
    since = since_line(document) or ""
    rows: List[Dict[str, Any]] = []
    for row_type, source in (
        ("asset", document.get("assets") or []),
        ("dependency", document.get("dependencies") or []),
    ):
        for row in source:
            locations = [
                location
                for location in row.get("locations") or []
                if isinstance(location, dict) and location.get("file")
            ]
            if not locations:
                rows.append(_export_row(row, row_type, project, policy, since))
                continue
            for location in locations:
                rows.append(
                    _export_row(
                        {**row, "locations": [location]},
                        row_type,
                        project,
                        policy,
                        since,
                    )
                )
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
        "projectAgility": document.get("projectAgility"),
        "since": document.get("since"),
    }
