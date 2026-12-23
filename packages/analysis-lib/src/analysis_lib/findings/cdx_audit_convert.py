"""Conversion of cdx-audit findings into dep-scan findings.

cdxgen's ``cdx-audit`` is the supply-chain audit engine dep-scan runs: the
rule ids, severities, categories and the components each finding names are
cdx-audit's own, and dep-scan presents them. The findings
reach the findings file from the annotation records the evidence adapter
built from the audit report: the adapter is the only reader of the report
format, and the findings file reads only records.

One finding per cdx-audit rule and component. The category is
``supply-chain``, except for the audit packs that are findings of the
category that already owns them: a ``rootfs-hardening`` rule is a
``binary-hardening`` finding, and the annotations of the three crypto packs
(``cbom-security``, ``cbom-compliance`` and ``cbom-pqc``) are ``crypto``
findings, which :func:`analysis_lib.findings.crypto_convert.findings_from_crypto_records`
builds, so their ids and kinds are the same whether or not the scan also
asked for the crypto check. The fingerprint carries the rule id, the component purls and the finding's file
(the lockfile that declared the component, so two copies in a monorepo stay
apart), all in spellings that survive a rescan from a moved root, so the
same audit of the same tree keeps its ids and a suppression keyed on one
finding does not swallow another. A finding located by a bom-ref that
names an asset (a crypto asset's ``crypto/...`` ref) becomes that asset on
the finding, and the fingerprint hashes the asset's identity, never the
bom-ref; a bom-ref that builds no asset (a rootfs file, a certificate)
names no component and goes into the fingerprint's symbols and a property
instead, in the spelling the evidence adapter kept. A UUID bom-ref, random
per run or the BOM's own serial number, never enters the fingerprint, and
a finding about a machine's hardware or host inventory carries no ref at
all: the adapter dropped it, because those refs spell serial numbers and
hostnames.
A predictive finding names the audited dependency as its component, so the
upstream component and file it matched go into the symbols too.
"""

import json
import re
from typing import Any, Iterable, List, Optional

from packageurl import PackageURL

from analysis_lib.evidence import Evidence
from analysis_lib.findings.crypto_convert import (
    findings_from_crypto_records,
    is_crypto_audit_annotation,
    stable_asset_identity,
)
from analysis_lib.findings.fingerprint import finding_fingerprint
from analysis_lib.findings.model import (
    Asset,
    Coverage,
    CoverageReason,
    Finding,
    FindingProperty,
    Fix,
    Location,
    Producer,
)

#: The severity names the finding schema publishes; cdx-audit uses the same
#: four plus none-like values on results that found nothing.
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_CONFIDENCES = ("high", "medium", "low")


def _pack_categories() -> dict:
    """The finding category of each audit pack, from the cdx-audit
    registry entry: one source for the pack table and for what its
    annotations become."""
    from analysis_lib.analyzers import default

    spec = default().by_name("cdx-audit")
    return dict(spec.run.pack_categories) if spec else {}


def _rule_categories() -> dict:
    """The finding category of the rules that differ from their pack's, from
    the cdx-audit registry entry."""
    from analysis_lib.analyzers import default

    spec = default().by_name("cdx-audit")
    return dict(spec.run.rule_categories) if spec else {}


#: The audit packs whose annotations become a finding category other than
#: ``supply-chain``, the category every pack that is not named here feeds.
CATEGORY_TO_FINDING_CATEGORY = {
    pack: category for pack, category in _pack_categories().items() if category != "supply-chain"
}

#: The ``golem-go`` pack rules whose condition reads the
#: ``cdx:golem:cryptoFinding`` property of the same component, so they restate
#: a golem crypto finding: weak or insecure crypto (GOLEM-SEC-003), a custom
#: TLS root pool (GOLEM-SEC-008), a replaced certificate verification
#: (GOLEM-SEC-009), verification disabled while customised (GOLEM-SEC-010)
#: and an embedded certificate pool (GOLEM-SEC-011). A scan that reads golem's
#: crypto report has the finding with its own rule and place, so these are
#: left out of it.
GOLEM_CRYPTO_DUPLICATE_RULES = frozenset(
    {"GOLEM-SEC-003", "GOLEM-SEC-008", "GOLEM-SEC-009", "GOLEM-SEC-010", "GOLEM-SEC-011"}
)

#: The audit rules whose findings are of another category than their pack's,
#: from the registry entry. For ``package-integrity`` this is INT-009 only:
#: an obfuscated or encoded execution hidden inside an install-time
#: lifecycle hook, which cdxgen calls a high-confidence abuse indicator, so
#: its category and the gate a malware finding fails are those of a
#: ``MAL-`` advisory. A rule whose condition cannot tell a malicious package
#: from an ordinary one stays a supply-chain finding: INT-001 fires on every
#: npm package with an install script, core-js and esbuild included.
#: cdxgen ships no rule yet for a tarball that differs from its repository
#: or for a recently changed maintainer, and either would join the registry
#: table when one lands.
RULE_CATEGORIES = _rule_categories()


def _golem_crypto_ran(records) -> bool:
    """Whether the records hold golem crypto output: when they do, the
    golem crypto restatements of the golem-security pack duplicate findings
    the scan already carries with their own rule and place."""
    for record in records or []:
        if (
            record.producer.name == "golem"
            and record.kind in ("occurrence", "weakness")
            and any(asset.type == "crypto-asset" for asset in record.subject.assets or [])
        ):
            return True
    return False


#: The capability a finding's coverage caveats name, as the doctor names the
#: check that ran the audit.
SUPPLY_CHAIN_CAPABILITY = "supply-chain"


#: A bom-ref that starts with a UUID, bare or as a ``urn:uuid:`` URN; a
#: workflow step's ref is its workflow's UUID with ``-step-<n>`` added.
_RANDOM_REF = re.compile(
    r"^(urn:uuid:)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f])",
    re.IGNORECASE,
)


def _severity(value: Any) -> str:
    """The finding severity of a cdx-audit severity. A finding that states
    none is counted as ``low`` by cdx-audit's own summary, so it is ``low``
    here too and the two counts agree."""
    name = str(value or "").strip().lower()
    if not name:
        return "low"
    return name if name in _SEVERITIES else "unknown"


def _is_purl(value: Any) -> bool:
    """Whether ``value`` is a package URL the fingerprint can normalise."""
    if not isinstance(value, str) or not value.startswith("pkg:"):
        return False
    try:
        PackageURL.from_string(value)
    except ValueError:
        return False
    return True


def _category(attributes: dict) -> str:
    name = str(attributes.get("category") or "")
    if name in CATEGORY_TO_FINDING_CATEGORY:
        return CATEGORY_TO_FINDING_CATEGORY[name]
    rule = str(attributes.get("id") or "")
    if rule in RULE_CATEGORIES:
        return RULE_CATEGORIES[rule]
    if rule.startswith("RFS-"):
        return "binary-hardening"
    return "supply-chain"


def _evidence(value: Any) -> Optional[List[str]]:
    if value in (None, "", {}, []):
        return None
    if isinstance(value, str):
        return [value]
    return [json.dumps(value, sort_keys=True, default=str)]


def _advice(rule: str, attributes: dict) -> Optional[Fix]:
    """The advice of an internal-packages finding, as its recommendation, so
    every report shows what to do about it."""
    mitigation = str(attributes.get("mitigation") or "").strip()
    if rule.startswith("IPK-") and mitigation:
        return Fix(recommendation=mitigation)
    return None


def findings_from_cdx_audit_records(
    records: Optional[Iterable[Evidence]], skip_crypto_packs: bool = False
) -> List[Finding]:
    """The supply-chain findings of the cdx-audit records the adapter made.

    Only the adapter's negative annotation records are findings. The
    producer version is the record's own, which on a live scan is the
    cdxgen version the audit ran under. The annotations of the crypto packs
    become crypto findings through the crypto converter, so a finding's id
    is the same whichever converter runs. ``skip_crypto_packs`` leaves them
    to a crypto converter that runs over the same records, which merges them
    with the engine findings on the same algorithm, and also leaves out the
    ``golem-go`` rules that restate golem's crypto findings
    (:data:`GOLEM_CRYPTO_DUPLICATE_RULES`) when golem's own crypto report
    was read in the same scan. The fingerprint carries the rule
    id, the record's subject purls and the finding's file in its relative
    spelling, so a record from a moved root keeps its finding id and the
    same rule on two components gives two findings that can be suppressed
    separately.

    The finding's components are the record's subject purls: in direct
    audit mode the component the finding names in the user's BOM, in
    predictive mode the audited dependency whose upstream the audit
    cloned. Its coverage carries the record's coverage-gap caveats (a
    target cap, an offline run, a spent time budget, targets skipped or
    failed) as reasons, so a bounded audit never reads as complete; the
    state stays ``assessed``, because the audit ran and reported the
    finding.

    A record whose attributes carry no rule id is skipped. The fingerprint
    keys on the package, not the version, so the same rule on two versions
    of one package collapses onto one finding whose components hold both
    versions' purls: every component the audit named stays named.
    """
    findings: List[Finding] = []
    seen = set()
    by_id = {}
    crypto_records = []
    for record in records or []:
        if record.kind != "annotation" or record.polarity != "negative":
            continue
        if record.producer.name != "cdx-audit":
            continue
        attributes = record.attributes if isinstance(record.attributes, dict) else {}
        rule = str(attributes.get("id") or "").strip()
        if not rule:
            continue
        if is_crypto_audit_annotation(record):
            if not skip_crypto_packs:
                crypto_records.append(record)
            continue
        if (
            skip_crypto_packs
            and rule in GOLEM_CRYPTO_DUPLICATE_RULES
            and _golem_crypto_ran(records)
        ):
            continue
        category = _category(attributes)
        title = str(attributes.get("name") or "").strip() or rule
        confidence = (record.confidence or "").strip().lower()
        file = record.locations[0].file if record.locations else None
        line = record.locations[0].line if record.locations else None
        # The subject's assets name what the finding is about when that is
        # not a package: a crypto asset a bom-ref named carries its
        # canonical identity, and the identity is what the fingerprint
        # hashes, never the bom-ref that spelled it.
        assets = [
            Asset(ref=asset.ref, type=asset.type, identity=asset.identity)
            for asset in record.subject.assets or []
        ]
        properties = []
        for name, key in (
            ("cdx-audit:category", "category"),
            ("cdx-audit:auditMode", "auditMode"),
            ("cdx-audit:targetPurl", "targetPurl"),
            ("cdx-audit:auditSeverity", "auditSeverity"),
            ("cdx-audit:auditScore", "auditScore"),
            ("cdx-audit:message", "message"),
            ("cdx-audit:bomRef", "bomRef"),
            ("cdx-audit:findingPurl", "findingPurl"),
            ("cdx-audit:upstreamFile", "upstreamFile"),
        ):
            value = attributes.get(key)
            if value in (None, ""):
                continue
            if (
                key == "bomRef"
                and assets
                and all(stable_asset_identity(asset) for asset in assets)
            ):
                # The bom-ref that named the asset is on the asset as its
                # ref; the property would say it twice. An asset whose
                # identity is its kind alone (a key material with no hash)
                # keeps the ref, because the path in it is the only place
                # the material's location survives.
                continue
            properties.append(FindingProperty(name=name, value=str(value)))
        reasons = [
            CoverageReason(
                capability=SUPPLY_CHAIN_CAPABILITY, reason=caveat.kind, detail=caveat.detail
            )
            for caveat in record.caveats or []
            if caveat.kind in ("coverage-gap", "record-skipped")
        ]
        # Only package URLs are components; a finding located by a bom-ref
        # that is no purl (a crypto asset, a rootfs file, a device) names an
        # asset when the adapter built one, and otherwise keeps the
        # reference the adapter kept, if any, in its properties and
        # fingerprint.
        purls = sorted(purl for purl in record.subject.purls if _is_purl(purl))
        ref = record.subject.component_ref
        components = purls or None
        # What tells two findings of one rule on the same components apart
        # beyond the file: the bom-ref of a component that has no purl and
        # built no asset, and in predictive mode the upstream component and
        # file the finding was matched on, since every predictive finding
        # of one target names the target as its component.
        symbols = []
        if not purls and ref and not assets and not _RANDOM_REF.match(ref):
            # A UUID ref is random per run, or the BOM's own serial number
            # that cdx-audit names when the component has no ref: neither
            # may enter an id.
            symbols.append(ref)
        if attributes.get("auditMode") == "predictive":
            for key in ("findingPurl", "findingRef", "upstreamFile"):
                value = attributes.get(key)
                if value in (None, ""):
                    continue
                # A bom-ref that is a random UUID (the child SBOM's ref for a
                # workflow or file component) changes on every run, and an
                # id built on it would make one finding new and fixed
                # between two scans of the same tree.
                if key == "findingRef" and _RANDOM_REF.match(str(value)):
                    continue
                symbols.append(f"{key}={value}")
        finding = Finding(
            id=finding_fingerprint(
                category, rule, purls, file=file or "", symbols=symbols, assets=assets
            ),
            category=category,
            rule=rule,
            title=title,
            severity=_severity(attributes.get("severity")),
            coverage=Coverage(state="assessed", reasons=reasons or None),
            producer=Producer(name="cdx-audit", version=record.producer.version),
            confidence=confidence if confidence in _CONFIDENCES else None,
            components=components,
            assets=assets or None,
            locations=[Location(file=file, line=line)] if file else None,
            evidence=_evidence(attributes.get("evidence")),
            properties=properties or None,
            fix=_advice(rule, attributes),
        )
        earlier = by_id.get(finding.id)
        if earlier is None:
            seen.add(finding.id)
            by_id[finding.id] = finding
            findings.append(finding)
        else:
            # The fingerprint keys on the package, not the version (the
            # schema's own rule), so the same rule on two versions of one
            # package lands here. Merge: every component the audit named
            # stays named, and no count disappears.
            merged = sorted(set((earlier.components or []) + (components or [])))
            if merged:
                earlier.components = merged
            for asset in assets:
                known = earlier.assets or []
                if all((a.type, a.identity) != (asset.type, asset.identity) for a in known):
                    earlier.assets = known + [asset]
    findings.extend(findings_from_crypto_records(crypto_records))
    return findings
