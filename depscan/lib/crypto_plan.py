"""The migration plan of a saved crypto scan: ordered steps, not a list.

``depscan crypto --plan`` turns the migration view's rows into steps a
team can apply: seven kinds in the order the guidance ranks them (move the
runtime or base image, then the library, then the setting, then the code,
then re-issue what signs, isolate what cannot move, and last assess the
certificates whose signature algorithm no table classifies). Inside a kind a
step that closes more findings comes first, then the step whose rows the
view ranks first: key establishment ahead of signatures while the data
must stay secret past the deadline, proven exposure and reach ahead of
the rest, and the earlier deadline. Every step names the cdxgen fact and
the property it rests on; where cdxgen gives no step the plan says so
instead of guessing. Facts are read from the view's fields, never from
the English of another field.

Two steps that cannot both hold as they stand are flagged, never
silently ordered: a setting that adds a hybrid group the system TLS
library of the same scan negotiates only from a later version depends on
that library's upgrade, and the plan says which steps and which version.
dep-scan never edits files; a person or an agent with consent applies the
plan.

The document is built once from the view document (the same builder the
console tables read) and rendered three ways: JSON against the published
``depscan-crypto-plan`` schema, a console table, and Markdown for a
ticket.
"""

import posixpath
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from rich.markup import escape

from analysis_lib.findings.crypto_oids import is_no_signature_oid

from depscan.lib import crypto_view

#: The step kinds, in the rank order the migration plan gives them.
KINDS = (
    "upgrade-runtime",
    "upgrade-library",
    "change-setting",
    "change-code",
    "re-issue",
    "isolate",
    "assess",
)

_KIND_TITLES = {
    "upgrade-runtime": "Upgrade a runtime or base image",
    "upgrade-library": "Upgrade a library",
    "change-setting": "Change a setting",
    "change-code": "Change code",
    "re-issue": "Re-issue a key or certificate",
    "isolate": "Isolate and monitor",
    "assess": "Assess a certificate the algorithm tables cannot classify",
}

#: The group a change-setting step adds to a classical TLS configuration,
#: and the one a CNSA 2.0 profile asks for instead (ML-KEM-1024 alone).
_HYBRID_GROUP = "X25519MLKEM768"
_CNSA_GROUP = "MLKEM1024"

#: The directive that holds the TLS groups, by the configuration source
#: cdxgen records in ``cdx:crypto:tls:configSource``.
_DIRECTIVES = {
    "nginx": "ssl_ecdh_curve",
    "openssl-cnf": "Groups",
    "apache": "SSLOpenSSLConfCmd Curves",
    "java-security": "jdk.tls.namedGroups",
    "golem": "tls.Config.CurvePreferences",
}

#: The packages that read a configuration of each source, by name prefix:
#: a setting step on such a configuration depends on the system TLS
#: library those packages use when the library is classical by default.
_CONFIG_READERS = {
    "nginx": ("nginx",),
    "apache": ("apache2", "httpd"),
    "openssl-cnf": ("openssl", "libssl"),
}

#: Where the key or certificate material came from in code, so that the
#: code step replaces it and no file is re-issued.
_CODE_KEY_ORIGINS = ("generated", "literal")

_KEY_KINDS = ("public-key", "private-key")
_CNSA_KEM = "ML-KEM-1024"


def _is_ml_kem(replacement: str) -> bool:
    return bool(re.match(r"^ML-KEM-(512|768|1024)\b", replacement.strip(), re.IGNORECASE))


#: Configuration sources that are code, where the setting is a line of a
#: program and the file holds other uses of the same algorithms.
_CODE_SOURCES = ("golem", "js-ast")


class _Group:
    """The rows one step covers and the fields it takes from the first of
    them; ``render`` rebuilds the fields from every row when the step
    states something that only the whole group knows (all places)."""

    def __init__(
        self,
        kind: str,
        key: str,
        fields: Dict[str, Any],
        render: Optional[Callable[["_Group"], Dict[str, Any]]] = None,
        meta: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.kind = kind
        self.key = key
        self.fields = fields
        self.render = render
        self.meta = dict(meta or {})
        self.rows: List[Dict[str, Any]] = []


class _Collector:
    def __init__(self) -> None:
        self.groups: Dict[Tuple[str, str], _Group] = {}
        self.not_assessed: List[Dict[str, Any]] = []
        self.stated_findings: set = set()

    def add(
        self,
        kind: str,
        key: str,
        fields: Dict[str, Any],
        row: Dict[str, Any],
        render: Optional[Callable[[_Group], Dict[str, Any]]] = None,
        meta: Optional[Dict[str, Any]] = None,
    ) -> _Group:
        held = self.groups.get((kind, key))
        if held is None:
            held = _Group(kind, key, fields, render, meta)
            self.groups[(kind, key)] = held
        elif meta:
            for name, value in meta.items():
                held.meta.setdefault(name, value)
        held.rows.append(row)
        return held

    def skip(self, row: Dict[str, Any], reason: str) -> None:
        """State a use that takes no step. Its migration findings are named
        in the reason, so the plan says once that they stay open."""
        held = [
            finding
            for finding in row.get("findings") or []
            if isinstance(finding, dict)
            and finding.get("id")
            and finding.get("kind") == "migration"
        ]
        for finding in held:
            self.stated_findings.add(str(finding["id"]))
        if held:
            names = ", ".join(
                f"{finding.get('rule') or 'finding'} {finding['id']}" for finding in held
            )
            reason += f"; no step closes {names}, so it stays open"
        self.not_assessed.append(_not_assessed_row(row, reason))


def build_plan(view_document: Dict[str, Any]) -> Dict[str, Any]:
    """The plan document of one scan's migration view: the steps, the
    conflicts between them, and what the plan could not step for, with
    the reason. ``view_document`` is the document :func:`depscan.lib
    .crypto_view.view` built; the plan reads no scan file of its own, so
    the plan and the view can never disagree about the facts."""
    policy = str(view_document.get("policy") or crypto_view.DEFAULT_POLICY)
    collector = _Collector()
    assets = [row for row in view_document.get("assets") or [] if isinstance(row, dict)]
    dependencies = [
        row for row in view_document.get("dependencies") or [] if isinstance(row, dict)
    ]
    misuse = 0
    for row in assets:
        misuse += sum(
            1 for finding in row.get("findings") or [] if finding.get("kind") == "misuse"
        )
    # Settings first: the files they sit in decide which algorithm uses are
    # a setting and not code.
    setting_files: Dict[str, Tuple[str, str]] = {}
    config_files: Dict[str, bool] = {}
    for row in assets:
        if row.get("kind") != "protocol" or _isolated(row):
            continue
        place = _row_file(row)
        in_file = (
            row.get("configSource") not in _CODE_SOURCES and not row.get("settingSource")
        ) and (row.get("configSource") or row.get("sshKexAlgorithms"))
        if place and in_file:
            config_files.setdefault(place, row.get("configuredHybridPq") == "true")
        built = _setting_step(row, policy)
        if built is not None:
            key, fields, render, meta = built
            collector.add("change-setting", key, fields, row, render, meta)
            if place and in_file:
                setting_files[place] = ("change-setting", key)
    # Certificates and keys that live in files: one re-issue step per file.
    reissue_files: Dict[str, Tuple[str, str]] = {}
    code_keys: List[Dict[str, Any]] = []
    for row in assets:
        if row.get("kind") not in ("certificate",) + _KEY_KINDS or _isolated(row):
            continue
        if row.get("policySelected") is False:
            continue
        actions = row.get("actions") or []
        if row.get("kind") == "certificate" and "unassessed" in actions:
            place = _row_file(row) or str(row.get("name") or "")
            collector.add(
                "assess",
                f"assess:{place}:{row.get('name') or ''}:{_identity(row)}",
                {},
                row,
                _render_assess,
                {"file": _row_file(row)},
            )
        if "ca" not in actions and "resign" not in actions:
            continue
        if row.get("keyOrigin") in _CODE_KEY_ORIGINS:
            code_keys.append(row)
            continue
        place = _row_file(row) or str(row.get("name") or "")
        key = f"reissue:{_key_pair_place(place, row, assets)}"
        collector.add("re-issue", key, {}, row, _render_reissue, {"file": place})
        reissue_files[place] = ("re-issue", key)
    for row in assets:
        _asset_steps(row, collector, setting_files, reissue_files, config_files, policy)
    for row in code_keys:
        _code_key(row, collector)
    # Dependencies: what decides the TLS default of a runtime or an image
    # before the version a library must reach, so that a step both rows
    # describe (the go directive) takes its version from the default.
    ordered = sorted(
        dependencies,
        key=lambda row: (
            0 if (row.get("readiness") or {}).get("tlsDefault", {}).get("value") else 1
        ),
    )
    for row in assets:
        if row.get("kind") == "protocol" and not _isolated(row):
            _tls_default_step(row, collector)
    for row in ordered:
        _dependency_steps(row, collector)
    _ssh_unknown(assets, collector)
    steps, resolved = _finish(collector, view_document, policy)
    conflicts = _conflicts(steps, collector)
    not_assessed = collector.not_assessed
    not_assessed.extend(_view_not_assessed(view_document))
    migration_ids = [
        str(finding.get("id"))
        for finding in view_document.get("findings") or []
        if isinstance(finding, dict) and finding.get("kind") == "migration" and finding.get("id")
    ]
    unstepped = sorted(set(migration_ids) - set(resolved) - collector.stated_findings)
    if unstepped:
        not_assessed.append(
            {
                "subject": "migration findings",
                "reason": (
                    f"{len(unstepped)} migration finding(s) sit on uses this plan built no step "
                    "for; their rows are in the view with the facts they carry"
                ),
            }
        )
    if steps and _agility_missing(view_document, steps):
        agility = view_document.get("projectAgility") or {}
        not_assessed.append(
            {
                "subject": "effort",
                "issue": str(agility.get("issue") or "cdxgen#4968"),
                "reason": str(
                    agility.get("notAssessed")
                    or "cdxgen's agility facts cover only the producers that report a name "
                    "source for each use yet, so no step states its effort"
                ),
            }
        )
    outcome = _outcome(view_document, steps)
    if outcome in ("not-assessed", "no-assets") and view_document.get("emptyState"):
        not_assessed.insert(0, {"subject": "scan", "reason": str(view_document["emptyState"])})
    policy_selection = view_document.get("policySelection") or {}
    return {
        "policy": view_document.get("policy"),
        "project": view_document.get("project"),
        "outcome": outcome,
        "inventory": {
            "assets": len(assets),
            "dependencies": len(dependencies),
            "keptInInventoryOnly": int(policy_selection.get("keptInInventoryOnly") or 0),
        },
        "steps": steps,
        "conflicts": conflicts,
        "notAssessed": not_assessed,
        "misuseFindings": {
            "count": misuse,
            "note": (
                "misuse findings are graded findings, not migration steps; their "
                "recommendation rides on the finding, and the view ranks them"
            ),
        },
    }


# --- small readers of the view's rows --------------------------------------------------


def _isolated(row: Dict[str, Any]) -> bool:
    return bool(row.get("nonUpgradable"))


def _row_locations(row: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        {"file": loc.get("file"), "line": loc.get("line")}
        for loc in row.get("locations") or []
        if isinstance(loc, dict) and loc.get("file")
    ]


def _place(location: Dict[str, Any]) -> str:
    line = location.get("line")
    return f"{location['file']}:{line}" if isinstance(line, int) else str(location["file"])


def _first_location(row: Dict[str, Any]) -> str:
    locations = _row_locations(row)
    return _place(locations[0]) if locations else ""


def _row_file(row: Dict[str, Any]) -> str:
    locations = _row_locations(row)
    return str(locations[0].get("file") or "") if locations else ""


def _places(rows: List[Dict[str, Any]], cap: int = 5) -> str:
    seen: List[str] = []
    for row in rows:
        for location in _row_locations(row):
            place = _place(location)
            if place not in seen:
                seen.append(place)
    text = ", ".join(seen[:cap])
    if len(seen) > cap:
        text += f" and {len(seen) - cap} more"
    return text


def _identity(row: Dict[str, Any]) -> str:
    return str(row.get("identity") or row.get("component") or row.get("name") or "")


def _not_assessed_row(row: Dict[str, Any], reason: str) -> Dict[str, Any]:
    return {
        "subject": str(row.get("name") or ""),
        "identity": _identity(row),
        "action": next((a for a in row.get("actions") or [] if a != "inventory"), "inventory"),
        "reason": reason,
    }


def _readiness(row: Dict[str, Any], name: str) -> Dict[str, Any]:
    fact = (row.get("readiness") or {}).get(name)
    return fact if isinstance(fact, dict) else {}


def _isolate(row: Dict[str, Any], collector: _Collector) -> None:
    reason = str(row.get("nonUpgradable") or "")
    subject = str(row.get("component") or _first_location(row) or row.get("name") or "")
    name = str(row.get("name") or subject)
    detail = reason
    if row.get("mitigation"):
        detail += f"; mitigation recorded: {row['mitigation']}"
    collector.add(
        "isolate",
        f"isolate:{subject}:{reason}",
        {
            "title": f"Isolate {name} and monitor it",
            "detail": detail,
            "fact": f"[crypto].non_upgradable={reason}",
            "source": (
                "the [crypto] table of depscan.toml, which marks this use as not upgradable"
            ),
            "command": f"keep {subject} on the replace-or-isolate list and monitor it: {reason}",
        },
        row,
    )


# --- settings --------------------------------------------------------------------------


def _setting_step(row: Dict[str, Any], policy: str):
    """The change-setting step of a protocol asset whose configuration
    leaves out a post-quantum key exchange, or None."""
    protocol = str(row.get("protocol") or "")
    name = str(row.get("name") or "")
    place = _first_location(row)
    if protocol == "tls" and row.get("configuredGroupsIgnored") == "true":
        groups = str(row.get("configuredGroups") or "")
        target = _CNSA_GROUP if policy == "cnsa-2.0" else _HYBRID_GROUP
        return (
            f"setting:{place or name}",
            {
                "title": f"Make OpenSSL apply the TLS groups of {name}",
                "detail": (
                    f"the installed OpenSSL does not know every group of the list ({groups}), so it "
                    "ignores the whole list and uses its default"
                ),
                "fact": "cdx:crypto:tls:configuredGroupsIgnored=true",
                "source": f"cdxgen property cdx:crypto:tls:configuredGroupsIgnored on {name}",
                "command": (
                    f"update OpenSSL to 3.5 or later, which knows {target}, and keep {target} in "
                    f"the groups of {place or name}"
                ),
            },
            None,
            {"config_source": str(row.get("configSource") or ""), "value": target},
        )
    if protocol == "tls" and row.get("configuredHybridPq") in ("false", "true"):
        groups = str(row.get("configuredGroups") or "")
        hybrid = row["configuredHybridPq"] == "true"
        if policy == "cnsa-2.0":
            listed = [group.strip().lower() for group in groups.split(",") if group.strip()]
            if hybrid and listed == [_CNSA_GROUP.lower()]:
                return None
            target = _CNSA_GROUP
        else:
            if hybrid:
                return None
            target = _HYBRID_GROUP
        source = str(row.get("configSource") or "")
        directive = str(row.get("settingSource") or _DIRECTIVES.get(source) or "")
        if source == "golem":
            how = (
                f"at {place or name} add {target} to {directive}, or remove the override so "
                "the Go default applies"
            )
        elif directive:
            how = f"in {place or name} set {directive} so that {target} is {'the only group' if target == _CNSA_GROUP else 'first'}"
        else:
            how = f"at {place or name} add {target} to the configured TLS groups"
        command = how + (f" (the groups now set: {groups})" if groups else "")
        profile = (
            " The CNSA 2.0 profile asks for ML-KEM-1024 alone."
            if target == _CNSA_GROUP
            else " ML-KEM alone is suggested only under the CNSA 2.0 profile."
        )
        return (
            f"setting:{place or name}",
            {
                "title": f"Set {target} in the TLS groups of {name}",
                "detail": (
                    f"the configuration sets {'hybrid and classical' if hybrid else 'classical'} "
                    f"groups ({groups or 'not stated'}); the peers must support {target} before "
                    f"it is the only group.{profile}"
                ),
                "fact": f"cdx:crypto:tls:configuredGroups={groups}"
                if groups
                else "cdx:crypto:tls:configuredHybridPq=false",
                "source": (
                    f"cdxgen properties cdx:crypto:tls:configuredGroups and configuredHybridPq "
                    f"on {name}"
                    + (f" (configSource {source})" if source else "")
                    + (
                        f" (settingSource {row['settingSource']})"
                        if row.get("settingSource")
                        else ""
                    )
                    + (
                        "; the CNSA 2.0 target is the policy profile's, not a cdxgen property"
                        if target == _CNSA_GROUP
                        else ""
                    )
                ),
                "command": command,
            },
            None,
            {"config_source": source, "value": target},
        )
    kex = str(row.get("sshKexAlgorithms") or "")
    effective = _readiness(row, "effectiveKex")
    if protocol == "ssh" and kex and effective.get("value") == "classical":
        mode = str(row.get("sshKexMode") or "")
        modifies = f"; the list modifies the built-in default ({mode})" if mode else ""
        return (
            f"setting:{place or name}",
            {
                "title": f"Put a hybrid key exchange first in KexAlgorithms of {name}",
                "detail": (
                    f"the configuration offers classical key exchanges only ({kex}); the SSH "
                    "implementation must offer a hybrid exchange for any name placed first"
                ),
                "fact": f"cdx:crypto:ssh:kexAlgorithms={kex}",
                "source": (
                    f"cdxgen properties cdx:crypto:ssh:kexAlgorithms and effectiveKeyExchange "
                    f"(classical) on {name}"
                ),
                "command": (
                    f"in {place or name} put a hybrid post-quantum exchange first in "
                    f"KexAlgorithms (set now: {kex}{modifies})"
                ),
            },
            None,
            {"config_source": "openssh"},
        )
    return None


def _ssh_unknown(assets: List[Dict[str, Any]], collector: _Collector) -> None:
    """An SSH protocol asset whose key exchange cdxgen resolved nowhere:
    the reason cdxgen gives, never a guess."""
    for row in assets:
        if row.get("protocol") != "ssh" or _isolated(row):
            continue
        if _readiness(row, "effectiveKex").get("value") or row.get("sshKexAlgorithms"):
            continue
        reason = _readiness(row, "sshDefault").get("notAssessed")
        if reason:
            collector.skip(row, f"the SSH key exchange is not assessed: {reason}")


# --- certificates, keys and algorithm uses --------------------------------------------


def _render_reissue(group: _Group) -> Dict[str, Any]:
    rows = group.rows
    file = group.meta.get("file") or ""
    certificates = [row for row in rows if row.get("kind") == "certificate"]
    deadline = _earliest(row.get("deadline") for row in _all_rows(group))
    classes = sorted({str(r.get("pqcClass")) for r in _all_rows(group) if r.get("pqcClass")})
    if certificates:
        cert = certificates[0]
        facts = cert.get("certificate") or {}
        name = str(cert.get("name") or file)
        signature = facts.get("signatureAlgorithm")
        role = facts.get("role")
        is_ca = str(facts.get("isCA") or "").lower() == "true"
        valid = facts.get("notValidAfter")
        bits = []
        if role:
            bits.append(f"a {role} certificate")
        else:
            bits.append("a certificate")
        if is_ca:
            bits.append("a CA: it signs every certificate below it")
        if signature:
            bits.append(f"signed with {signature}")
        if valid:
            bits.append(f"valid until {valid}")
        detail = f"{name} is " + ", ".join(bits)
        if deadline:
            detail += f"; it must be replaced by {deadline}"
        command = f"re-issue {file or name} (certificate {name}) under a post-quantum or composite signer"
        if is_ca:
            command += " and re-issue every certificate it signs"
        if deadline:
            command += f" before {deadline}"
        if signature:
            fact = f"cdx:crypto:signatureAlgorithm={signature}"
        elif classes:
            fact = f"cdx:crypto:pqc:class={classes[0]}"
        else:
            fact = "cryptoProperties.assetType=certificate"
        source = (
            "cdxgen certificate properties cdx:crypto:signatureAlgorithm, certRole and isCA"
            + (f" (fingerprint {facts['fingerprint']})" if facts.get("fingerprint") else "")
            + " on the certificate"
        )
        title = f"Re-issue the certificate {name}" + (
            f" ({file})" if file and file != name else ""
        )
    else:
        held = [row for row in _all_rows(group) if row.get("kind") in _KEY_KINDS]
        first = held[0] if held else rows[0]
        files = list(
            dict.fromkeys(
                _row_file(row)
                for row in sorted(
                    (row for row in _all_rows(group) if row.get("kind") in _KEY_KINDS),
                    key=lambda row: row.get("kind") != "private-key",
                )
            )
        ) or [file]
        where = " and ".join(item for item in files if item) or str(first.get("name") or "")
        algorithms = sorted(
            {
                str(row.get("name") or "")
                for row in _all_rows(group)
                if row.get("kind") == "algorithm" and row.get("name")
            }
        ) or [str(first.get("name") or "")]
        klass = classes[0] if classes else ""
        pair = len(files) > 1 or {"private-key", "public-key"} <= {row.get("kind") for row in held}
        noun = "key pair" if pair else "key"
        detail = (
            f"the {noun} in {where} ({', '.join(algorithms)}) carries "
            f"{klass or 'a quantum-vulnerable algorithm'}"
        )
        if deadline:
            detail += f"; it must be replaced by {deadline}"
        command = (
            f"generate a new {noun} in place of the one in {where} with a post-quantum or "
            "composite algorithm, and re-issue every certificate that carries it"
        )
        if deadline:
            command += f" before {deadline}"
        fact = (
            f"cdx:crypto:pqc:class={klass}"
            if klass
            else f"cryptoProperties.assetType={first.get('kind') or 'related-crypto-material'}"
        )
        source = "cdxgen property cdx:crypto:pqc:class on the key's algorithm"
        title = f"Replace the {noun} in {where}"
    return {
        "title": title,
        "detail": detail,
        "fact": fact,
        "source": source,
        "command": command,
    }


def _render_assess(group: _Group) -> Dict[str, Any]:
    """The step for a certificate the algorithm tables cannot classify.
    It asks the reader to find out which signature algorithm the certificate
    carries, or to confirm that it is meant to be unsigned, and to rescan.
    It names the certificate and where it sits, never reads or shows its key
    material, and applies nothing."""
    row = group.rows[0]
    name = str(row.get("name") or group.meta.get("file") or "certificate")
    file = str(group.meta.get("file") or "")
    where = f" ({file})" if file and file != name else ""
    oid = str((row.get("certificate") or {}).get("signatureAlgorithmOid") or "")
    if not oid:
        reason = "the BOM names no signature algorithm for it"
        command = (
            f"find out which signature algorithm the certificate {name}{where} carries, from the "
            "certificate's own signature algorithm field or from the tool that wrote the BOM, "
            "then rescan with a producer that states it; if the certificate is meant to be "
            "unsigned, record that decision instead"
        )
        title = f"Identify the signature algorithm of the certificate {name}{where}"
        fact = "cdx:crypto:signatureAlgorithmOid=(not stated)"
    elif is_no_signature_oid(oid):
        reason = f"it states signature algorithm {oid}, which means it carries no signature"
        command = (
            f"confirm that the certificate {name}{where} is meant to be unsigned (a trust anchor "
            "or a certificate trusted by another means); if it is not, re-issue it under a "
            "signer, then rescan"
        )
        title = f"Confirm the certificate {name}{where} is meant to be unsigned"
        fact = f"cdx:crypto:signatureAlgorithmOid={oid}"
    else:
        reason = f"it states signature algorithm {oid}, which no algorithm table classifies"
        command = (
            f"identify the signature algorithm that OID {oid} names for the certificate "
            f"{name}{where}, from the issuer's documentation or the OID registry; a classical "
            "algorithm makes it a certificate to re-issue, a post-quantum one needs no change; "
            "then rescan"
        )
        title = f"Identify the signature algorithm {oid} of the certificate {name}{where}"
        fact = f"cdx:crypto:signatureAlgorithmOid={oid}"
    detail = (
        f"{name}{where} is neither a certificate to re-issue nor a post-quantum one: {reason}"
        "; the plan can make no re-issue step for it until the algorithm is known"
    )
    return {
        "title": title,
        "detail": detail,
        "fact": fact,
        "source": (
            "cdxgen's classical, no-signature and post-quantum signature OID tables "
            "(cdxgen#5089) read against the certificate's signature algorithm OID; "
            "dep-scan reads no key material and applies nothing"
        ),
        "command": command,
    }


def _key_pair_place(place: str, row: Dict[str, Any], assets: List[Dict[str, Any]]) -> str:
    """The file a key step is keyed by: a public key file shares the step
    of the private key file that has the same name without its extension
    (``server.pub`` and ``server.key``), since the two are one key pair."""
    if row.get("kind") != "public-key" or not place:
        return place
    stem = posixpath.splitext(place)[0]
    for other in assets:
        if other.get("kind") != "private-key":
            continue
        held = _row_file(other)
        if held and held != place and posixpath.splitext(held)[0] == stem:
            return held
    return place


def _all_rows(group: _Group) -> List[Dict[str, Any]]:
    return group.rows + list(group.meta.get("joined") or [])


def _join(collector: _Collector, key: Tuple[str, str], row: Dict[str, Any]) -> None:
    group = collector.groups[key]
    group.meta.setdefault("joined", []).append(row)


#: The cryptographic functions a TLS or SSH group setting can move.
_KEY_ESTABLISHMENT_FUNCTIONS = (
    "key-agree",
    "key-establishment",
    "key-exchange",
    "kem",
    "encapsulate",
)


def _is_key_establishment(row: Dict[str, Any]) -> bool:
    """Whether a use is a key establishment, the only kind of use a hybrid
    group setting replaces: a signature on a configuration line is not
    moved by the groups it names."""
    function = str(row.get("function") or "").lower()
    if function:
        return function in _KEY_ESTABLISHMENT_FUNCTIONS
    return "ML-KEM" in str(row.get("replacement") or "").upper()


def _asset_steps(
    row: Dict[str, Any],
    collector: _Collector,
    setting_files: Dict[str, Tuple[str, str]],
    reissue_files: Dict[str, Tuple[str, str]],
    config_files: Dict[str, bool],
    policy: str,
) -> None:
    if row.get("kind") in ("protocol", "certificate") + _KEY_KINDS:
        if _isolated(row):
            _isolate(row, collector)
        return
    if _isolated(row):
        _isolate(row, collector)
        return
    if row.get("policySelected") is False:
        return
    replacement = str(row.get("replacement") or "")
    locations = _row_locations(row)
    if not replacement or not locations:
        if "triage" in (row.get("actions") or []):
            collector.skip(
                row,
                "cdxgen states no replacement, configuration or version fact for this "
                "quantum-vulnerable use, so no step can be composed",
            )
        return
    files = {str(location["file"]) for location in locations}
    if files <= set(reissue_files):
        target = reissue_files[sorted(files)[0]]
        _join(collector, target, row)
        return
    key_establishment = _is_key_establishment(row)
    if files <= set(setting_files) and key_establishment:
        _join(collector, setting_files[sorted(files)[0]], row)
        return
    if files <= set(config_files):
        held = sorted(files)[0]
        if config_files[held] and key_establishment:
            reason = (
                f"the use sits in {held}, whose setting already offers a hybrid group; the "
                "classical group stays as a fallback and no further step is composed (the "
                "CNSA 2.0 profile asks for ML-KEM alone)"
            )
        else:
            reason = (
                f"the use is named in the configuration file {held}, not in code; cdxgen states "
                f"the replacement {replacement} but no setting value that selects it, so no "
                "step is composed"
            )
        collector.skip(row, reason)
        return
    name = str(row.get("name") or "")
    api = str(row.get("replacementApi") or "")
    min_runtime = str(row.get("replacementMinRuntime") or "")
    file = _row_file(row)
    key = f"code:{name}:{replacement}:{api}:{min_runtime}:{file}"

    # Under CNSA 2.0 an ML-KEM replacement is the 1024 parameter set, as in the TLS
    # setting step; cdxgen's replacement fact names the NIST one.
    cnsa_kem = policy == "cnsa-2.0" and _is_ml_kem(replacement) and replacement != _CNSA_KEM
    target = _CNSA_KEM if cnsa_kem else replacement

    def render(group: _Group) -> Dict[str, Any]:
        command = f"replace {name} with {target}"
        if api:
            command += f" using {api}"
        if min_runtime:
            command += f" (from {min_runtime})"
        if cnsa_kem:
            command += (
                f"; the CNSA 2.0 profile asks for {_CNSA_KEM}, so use the 1024 parameter set "
                f"of that API (cdxgen's replacement fact names {replacement})"
            )
        places = _places(group.rows)
        if places:
            command += f"; uses at {places}"
        return {
            "title": f"Replace {name} with {target}" + (f" via {api}" if api else ""),
            "detail": f"the call sites of {name} move to {target}"
            + (f" through {api}" if api else "")
            + (f", first offered by {min_runtime}" if min_runtime else "")
            + (
                f"; the CNSA 2.0 profile asks for {_CNSA_KEM} alone, and cdxgen's own "
                f"replacement fact ({replacement}) is the NIST IR 8547 one"
                if cnsa_kem
                else ""
            ),
            "fact": f"cdx:crypto:pqc:replacement={replacement}",
            "source": (
                f"cdxgen property cdx:crypto:pqc:replacement (cdxgen#4958) on {name}"
                + (
                    "; replacementApi and replacementMinRuntime name the API and the runtime"
                    if api or min_runtime
                    else ""
                )
            ),
            "command": command,
        }

    collector.add("change-code", key, {}, row, render)


def _code_key(row: Dict[str, Any], collector: _Collector) -> None:
    """A key a program generates is replaced by the code step that
    replaces its algorithm in the same file; with none, it is stated."""
    file = _row_file(row)
    here = _first_location(row)
    groups = [group for (kind, _key), group in collector.groups.items() if kind == "change-code"]
    for matches in (
        lambda held: any(_place(loc) == here for loc in _row_locations(held)),
        lambda held: _row_file(held) == file,
    ):
        for group in groups:
            if any(matches(held) for held in group.rows):
                group.meta.setdefault("joined", []).append(row)
                return
    collector.skip(
        row,
        f"the key is generated in {file or 'code'} and cdxgen states no replacement for "
        "its algorithm, so no step can be composed",
    )


# --- dependencies ----------------------------------------------------------------------


def _version_of_source(source: str) -> str:
    """The library name of a data-file selector (``openssl@>=3.5.0,<4.0.0``)."""
    return source.partition("@")[0]


def _tls_default_step(row: Dict[str, Any], collector: _Collector) -> None:
    """The step a classical TLS default takes, for a dependency row or a
    protocol asset that carries its stack's default."""
    tls_default = _readiness(row, "tlsDefault")
    if tls_default.get("value") != "classical":
        return
    name = str(row.get("name") or "")
    hybrid_from = str(tls_default.get("hybridPqFrom") or "")
    if not hybrid_from:
        return
    if hybrid_from == "never":
        collector.skip(
            row,
            "cdxgen states no release of this library whose TLS default is hybrid "
            "(cdx:crypto:tls:hybridPqFrom=never), so no upgrade step can be composed",
        )
        return
    override = str(tls_default.get("override") or "")
    kind, _sep, value = override.partition(":")
    library = (
        str(tls_default.get("inherited") or "")
        or _version_of_source(str(tls_default.get("hybridPqSource") or ""))
        or name
    )
    if override:
        if kind in ("go-directive", "go-work-directive"):
            _go_directive(
                row,
                collector,
                hybrid_from,
                override,
                "go.work" if kind == "go-work-directive" else "go.mod",
            )
            return
        if kind == "godebug":
            _godebug(row, collector, hybrid_from, override, value)
            return
        collector.skip(
            row,
            f"cdxgen names the setting {override} as what holds the TLS default back, and "
            "dep-scan has no step for that kind of setting",
        )
        return
    if library == "go":
        _go_directive(row, collector, hybrid_from, "", "go.mod")
        return
    image = str(row.get("image") or "")
    inherited = bool(tls_default.get("inherited"))
    source = str(tls_default.get("hybridPqSource") or "")
    fact = f"cdx:crypto:tls:hybridPqFrom={hybrid_from}"
    if image:
        key = f"runtime:image:{image}:{library}:{hybrid_from}"
        collector.add(
            "upgrade-runtime",
            key,
            {
                "title": f"Move the base image {image} to a release that ships {library} {hybrid_from} or later",
                "detail": (
                    f"the packages in {image} take their TLS default from the system library; "
                    "one base image closes every TLS finding in it"
                ),
                "fact": fact,
                "source": (
                    f"cdxgen properties cdx:crypto:tls:hybridPqFrom and hybridPqSource"
                    f"{f' ({source})' if source else ''}"
                    + (" and defaultInherited" if inherited else "")
                    + f" on the packages of {image}"
                ),
                "command": f"move the base image {image} to one that ships {library} {hybrid_from} or later",
            },
            row,
            meta={"tls_default": library, "ready_from": hybrid_from},
        )
        return
    collector.add(
        "upgrade-library",
        f"library-default:{library}:{hybrid_from}",
        {
            "title": f"Move {library} to {hybrid_from} or later",
            "detail": (
                f"{library} negotiates a classical key exchange by default; {hybrid_from} turns "
                "the hybrid default on with no code change"
                + (
                    "; the runtimes and packages that take their default from it follow"
                    if inherited or library != name
                    else ""
                )
            ),
            "fact": fact,
            "source": (
                "cdxgen properties cdx:crypto:tls:hybridPqFrom and hybridPqSource"
                f"{f' ({source})' if source else ''}"
                + (" and defaultInherited" if inherited else "")
            ),
            "command": f"upgrade {library} to {hybrid_from} or later",
        },
        row,
        meta={"tls_default": library, "ready_from": hybrid_from},
    )


def _go_directive(
    row: Dict[str, Any], collector: _Collector, version: str, override: str, file: str
) -> None:
    def render(group: _Group) -> Dict[str, Any]:
        toolchain = next(
            (
                _readiness(held, "tlsDefault").get("resolvedToolchain")
                for held in group.rows
                if _readiness(held, "tlsDefault").get("resolvedToolchain")
            ),
            None,
        )
        fields = dict(group.fields)
        if toolchain:
            fields["detail"] += (
                f" (the resolved toolchain {toolchain} already has the hybrid default)"
            )
        return fields

    collector.add(
        "upgrade-runtime",
        f"go-directive:{file}",
        {
            "title": f"Raise the go directive in {file} to {version} or later",
            "detail": f"the go directive in {file} holds the build at the classical default"
            + (
                ""
                if override
                else "; cdxgen named no directive file, so go.mod is assumed (in a go.work "
                "workspace the directive sits in go.work)"
            ),
            "fact": f"cdx:crypto:tls:defaultOverride={override}"
            if override
            else f"cdx:crypto:tls:hybridPqFrom={version}",
            "source": (
                "cdxgen property cdx:crypto:tls:defaultOverride on the module"
                if override
                else "cdxgen properties cdx:crypto:tls:hybridPqFrom and hybridPqSource on the module"
            ),
            "command": f'raise the "go" directive in {file} to {version} or later',
        },
        row,
        render,
    )


def _godebug(
    row: Dict[str, Any], collector: _Collector, version: str, override: str, setting: str
) -> None:
    def render(group: _Group) -> Dict[str, Any]:
        places = sorted(
            {
                part.strip()
                for held in group.rows
                for part in str(_readiness(held, "tlsDefault").get("overrideSources") or "").split(
                    ","
                )
                if part.strip()
            }
        )
        where = f" at {', '.join(places)}" if places else " in go.mod or go.work"
        return {
            "title": f"Remove the godebug setting {setting}",
            "detail": (
                f"the setting {setting} turns the hybrid key exchange off; Go {version} or later "
                "offers it by default once the setting is gone"
            ),
            "fact": f"cdx:crypto:tls:defaultOverride={override}",
            "source": (
                "cdxgen properties cdx:crypto:tls:defaultOverride and cdx:go:godebug:<setting>:sources "
                "on the module"
            ),
            "command": f"remove the godebug setting {setting}{where}",
        }

    collector.add("change-setting", f"godebug:{setting}", {}, row, render)


def _purl_coordinates(purl: str) -> str:
    match = re.match(r"^pkg:([^/]+)/(.+)$", purl.strip())
    if not match:
        return purl
    path = match.group(2).split("?")[0].split("#")[0]
    at = path.rfind("@")
    if at > 0:
        path = path[:at]
    segments = path.rstrip("/").split("/")
    if match.group(1) == "maven" and len(segments) >= 2:
        return ":".join(segments[-2:])
    return "/".join(segments)


def _library_step(row: Dict[str, Any], collector: _Collector) -> None:
    """The step of a component below its first post-quantum library
    version: a move to that version, to the successor package the BOM
    names when the library was discontinued, or a Go directive when the
    Go standard library's version is a directive's."""
    library = _readiness(row, "library")
    ready_from = str(row.get("pqReadyFrom") or library.get("readyFrom") or "")
    if not ready_from or row.get("libraryHasPqApi") != "false":
        return
    name = str(row.get("name") or "")
    component = str(row.get("component") or name)
    source = str(library.get("versionSource") or "")
    version_file = str(library.get("versionFile") or "go.mod")
    version = str(library.get("version") or row.get("version") or "")
    if component.lower().startswith("pkg:golang/stdlib"):
        installed = f" (the standard library stands at {version})" if version else ""
        if source == "go-directive":
            _go_library(
                row,
                collector,
                ready_from,
                f"go-directive:{version_file}",
                version_file,
                "go",
                installed,
                source,
            )
            return
        if source == "toolchain-directive":
            _go_library(
                row,
                collector,
                ready_from,
                f"toolchain-directive:{version_file}",
                version_file,
                "toolchain",
                installed,
                source,
            )
            return
        if source == "go-env":
            collector.add(
                "upgrade-runtime",
                "go-env",
                {
                    "title": f"Declare Go {ready_from} or later for the module",
                    "detail": (
                        "no go or toolchain directive declares a version, so the Go of the machine "
                        f"that built the scan stands for the standard library{installed}"
                    ),
                    "fact": f"cdx:crypto:pqc:libraryReadyFrom={ready_from}",
                    "source": (
                        "cdxgen properties cdx:crypto:pqc:libraryReadyFrom and "
                        "libraryVersionSource (go-env) on the standard library"
                    ),
                    "command": f'add a "go" directive of {ready_from} or later to go.mod, and build with that Go',
                },
                row,
            )
            return
    if component.lower().startswith("pkg:golang/stdlib"):
        collector.add(
            "upgrade-runtime",
            "go-toolchain",
            {
                "title": f"Move Go to {ready_from} or later",
                "detail": (
                    f"the standard library offers no post-quantum API before Go {ready_from}"
                    + (f"; it stands at {version}" if version else "")
                ),
                "fact": f"cdx:crypto:pqc:libraryReadyFrom={ready_from}",
                "source": f"cdxgen property cdx:crypto:pqc:libraryReadyFrom on {component}",
                "command": f"build with Go {ready_from} or later",
            },
            row,
        )
        return
    successor = str(library.get("successor") or "")
    if successor:
        coordinates = _purl_coordinates(successor)
        collector.add(
            "upgrade-library",
            f"library:{component}:{successor}",
            {
                "title": f"Replace {name} with {coordinates} {ready_from} or later",
                "detail": (
                    f"{name} is discontinued: its first post-quantum release ships in the "
                    f"successor package {coordinates}"
                    + (f"; installed {version}" if version else "")
                ),
                "fact": f"cdx:crypto:pqc:librarySuccessorPurl={successor}",
                "source": (
                    "cdxgen properties cdx:crypto:pqc:librarySuccessorPurl and "
                    f"libraryReadyFrom on {component}"
                ),
                "command": f"replace {name} with {coordinates} {ready_from} or later",
            },
            row,
        )
        return
    collector.add(
        "upgrade-library",
        f"library:{component}:{ready_from}",
        {
            "title": f"Move {name} to {ready_from} or later",
            "detail": f"{name} offers no post-quantum API before {ready_from}"
            + (f"; installed {version}" if version else ""),
            "fact": f"cdx:crypto:pqc:libraryReadyFrom={ready_from}",
            "source": f"cdxgen property cdx:crypto:pqc:libraryReadyFrom on {component}",
            "command": f"move to {name} {ready_from} or later",
        },
        row,
    )


def _go_library(
    row: Dict[str, Any],
    collector: _Collector,
    ready_from: str,
    key: str,
    file: str,
    directive: str,
    installed: str,
    source: str,
) -> None:
    collector.add(
        "upgrade-runtime",
        key if directive == "toolchain" else f"go-directive:{file}",
        {
            "title": f"Raise the {directive} directive in {file} to {ready_from} or later",
            "detail": f"the {directive} directive in {file} sets the standard library version"
            + installed,
            "fact": f"cdx:crypto:pqc:libraryVersionSource={source}",
            "source": (
                "cdxgen properties cdx:crypto:pqc:libraryReadyFrom and libraryVersionSource on the "
                "standard library"
            ),
            "command": f'raise the "{directive}" directive in {file} to {ready_from} or later',
        },
        row,
    )


def _ssh_default_step(row: Dict[str, Any], collector: _Collector) -> None:
    ssh = _readiness(row, "sshDefault")
    if ssh.get("value") is None or ssh.get("hybridPq") is not False:
        return
    name = str(row.get("name") or "")
    hybrid_from = str(ssh.get("hybridPqFrom") or "")
    if not hybrid_from or hybrid_from == "never":
        collector.skip(
            row,
            "cdxgen states no release of this SSH implementation whose default key "
            "exchange is hybrid (no cdx:crypto:ssh:hybridPqFrom), so no upgrade step can "
            "be composed",
        )
        return
    package = "golang.org/x/crypto/ssh" if name == "golang.org/x/crypto" else name
    url = str(ssh.get("hybridPqSourceUrl") or "")
    caveat = None
    if ssh.get("cryptoPolicyMayOverride"):
        caveat = (
            "the package's system crypto policy may replace the upstream default, so the "
            "release that turns the hybrid default on is not a guarantee for this host"
        )
    image = str(row.get("image") or "")
    table_row = str(ssh.get("hybridPqSource") or "")
    fields: Dict[str, Any] = {
        "detail": (
            f"{package} offers a classical key exchange by default; its default is hybrid "
            f"from {hybrid_from}"
        ),
        "fact": f"cdx:crypto:ssh:hybridPqFrom={hybrid_from}",
        "source": (
            "cdxgen properties cdx:crypto:ssh:hybridPqFrom, hybridPqSource"
            + (f" ({table_row})" if table_row else "")
            + (f" and hybridPqSourceUrl ({url})" if url else "")
            + f" on {name}"
        ),
    }
    if caveat:
        fields["caveat"] = caveat
    if image:
        fields.update(
            {
                "title": f"Move the base image {image} to a release that ships {package} {hybrid_from} or later",
                "command": f"move the base image {image} to one that ships {package} {hybrid_from} or later"
                + (f" ({url})" if url else ""),
            }
        )
        collector.add(
            "upgrade-runtime", f"runtime:image:{image}:ssh:{package}:{hybrid_from}", fields, row
        )
        return
    fields.update(
        {
            "title": f"Move {package} to {hybrid_from} or later",
            "command": f"move to {package} {hybrid_from} or later" + (f" ({url})" if url else ""),
        }
    )
    collector.add("upgrade-library", f"library-ssh:{package}:{hybrid_from}", fields, row)


def _dependency_steps(row: Dict[str, Any], collector: _Collector) -> None:
    if _isolated(row):
        _isolate(row, collector)
        return
    _tls_default_step(row, collector)
    _library_step(row, collector)
    _ssh_default_step(row, collector)


# --- ranking and assembly -----------------------------------------------------------------


def _earliest(values: Any) -> Optional[str]:
    held = [str(value) for value in values if value]
    if not held:
        return None

    def key(text: str) -> Tuple[int, str]:
        match = re.match(r"\s*(\d{4})", text)
        return (int(match.group(1)) if match else 9999, text)

    return min(held, key=key)


def _row_rank(row: Dict[str, Any], context: Any, policy: str) -> Tuple[Any, ...]:
    """The view's ranking of one row (function with the data lifetime,
    exposure, misuse, policy class, deadline) with the row's reach taken
    in after the exposure."""
    view_key = crypto_view._rank_key(row, context, policy)
    reach = crypto_view._REACH_ORDER.get(str(row.get("reach") or ""), 4)
    return view_key[:2] + (reach,) + view_key[2:]


def _agility_missing(view_document: Dict[str, Any], steps: List[Dict[str, Any]]) -> bool:
    return not any(step.get("effort") for step in steps) and bool(
        (view_document.get("projectAgility") or {}).get("notAssessed")
    )


def _finish(
    collector: _Collector, view_document: Dict[str, Any], policy: str
) -> Tuple[List[Dict[str, Any]], List[str]]:
    context = view_document.get("projectContext")
    built: List[Tuple[Tuple[Any, ...], Dict[str, Any], _Group]] = []
    resolved: List[str] = []
    for (kind, _key), group in collector.groups.items():
        fields = group.render(group) if group.render else dict(group.fields)
        rows = _all_rows(group)
        resolves: List[str] = []
        assets: List[Dict[str, Any]] = []
        seen_assets = set()
        for row in rows:
            for finding in row.get("findings") or []:
                if finding.get("id") and finding.get("kind") == "migration":
                    if finding["id"] not in resolves:
                        resolves.append(finding["id"])
            marker = (_identity(row), str(row.get("name") or ""), _first_location(row))
            if marker in seen_assets:
                continue
            seen_assets.add(marker)
            if row.get("kind") == "algorithm" and any(
                held is not row
                and held.get("kind") in _KEY_KINDS
                and held.get("name") == row.get("name")
                for held in rows
            ):
                # The algorithm of a key in the same step carries the key's name; the
                # key row stands for both, and the algorithm's findings stay resolved.
                continue
            assets.append(
                {
                    "identity": _identity(row),
                    "name": row.get("name"),
                    "kind": row.get("kind")
                    or (
                        "library"
                        if row.get("pqReadyFrom") or row.get("tlsDefault") or row.get("sshDefault")
                        else None
                    ),
                    "actions": list(row.get("actions") or []),
                    "locations": _row_locations(row),
                }
            )
        resolved.extend(resolves)
        deadline = _earliest(row.get("deadline") for row in rows)
        detail = fields.get("detail") or ""
        mitigations = sorted({str(row["mitigation"]) for row in rows if row.get("mitigation")})
        if mitigations and kind != "isolate":
            detail += ("; " if detail else "") + "mitigation recorded: " + "; ".join(mitigations)
        step: Dict[str, Any] = {
            "kind": kind,
            "title": fields["title"],
            "detail": detail,
            "assets": assets,
            "resolves": sorted(resolves),
            "fact": fields.get("fact") or "",
            "source": fields.get("source") or "",
            "command": fields.get("command") or "",
            "closes": len(resolves),
        }
        if fields.get("caveat"):
            step["caveat"] = fields["caveat"]
        effort = _effort(rows)
        if effort:
            step["effort"] = effort
        if deadline:
            step["deadline"] = deadline
        rank = min(_row_rank(row, context, policy) for row in rows)
        built.append(
            (
                (KINDS.index(kind), -len(resolves)) + rank + (str(step["title"]),),
                step,
                group,
            )
        )
    built.sort(key=lambda item: item[0])
    steps = []
    for index, (_rank, step, group) in enumerate(built, start=1):
        step["id"] = f"step-{index:03d}"
        group.meta["id"] = step["id"]
        steps.append({"id": step["id"], **{k: v for k, v in step.items() if k != "id"}})
    return steps, resolved


def _effort(rows: List[Dict[str, Any]]) -> str:
    summaries: List[str] = []
    for row in rows:
        agility = _readiness(row, "agility")
        text = agility.get("summary")
        if text and text not in summaries:
            summaries.append(str(text))
    return "; ".join(summaries)


def _outcome(view_document: Dict[str, Any], steps: List[Dict[str, Any]]) -> str:
    if steps:
        return "steps"
    if view_document.get("assets") or view_document.get("dependencies"):
        return "nothing-to-do"
    coverage = view_document.get("coverage") or {}
    assessed = any(
        isinstance(block, dict) and block.get("status") == "assessed"
        for block in coverage.values()
    )
    return "no-assets" if assessed else "not-assessed"


def _view_not_assessed(view_document: Dict[str, Any]) -> List[Dict[str, Any]]:
    """What the view itself lists as not assessed (languages no producer
    read, a crypto analysis that did not run), carried into the plan so a
    plan of a partly read scan does not read complete."""
    out: List[Dict[str, Any]] = []
    for entry in view_document.get("notAssessed") or []:
        if not isinstance(entry, dict) or not entry.get("reason"):
            continue
        row: Dict[str, Any] = {
            "subject": str(entry.get("subject") or entry.get("fact") or "scan"),
            "fact": str(entry.get("fact") or ""),
            "reason": str(entry["reason"]),
        }
        if not row["fact"]:
            del row["fact"]
        out.append(row)
    return out


def _conflicts(steps: List[Dict[str, Any]], collector: _Collector) -> List[Dict[str, Any]]:
    """The steps that cannot both hold as they stand: a setting that adds
    a hybrid group to a configuration the system TLS library reads, and
    the upgrade of that library to the release that negotiates the group.
    The setting is useless until the library step is applied; the
    conflict names both steps and the version, and removes neither."""
    by_id = {}
    for group in collector.groups.values():
        if group.meta.get("id"):
            by_id[group.meta["id"]] = group
    conflicts: List[Dict[str, Any]] = []
    for step in steps:
        if step["kind"] != "change-setting":
            continue
        setting = by_id.get(step["id"])
        readers = _CONFIG_READERS.get(str((setting.meta if setting else {}).get("config_source")))
        if not setting or not readers:
            continue
        for peer in steps:
            held = by_id.get(peer["id"])
            library = (held.meta if held else {}).get("tls_default")
            if not held or not library:
                continue
            names = [
                str(asset.get("name") or "")
                for asset in peer["assets"]
                if str(asset.get("name") or "").startswith(readers)
            ]
            if not names:
                continue
            ready = str(held.meta.get("ready_from") or "")
            value = setting.meta.get("value") or _HYBRID_GROUP
            conflicts.append(
                {
                    "steps": [step["id"], peer["id"]],
                    "asset": str((step["assets"] or [{}])[0].get("name") or ""),
                    "reason": (
                        f"{step['id']} adds {value}, which the TLS library behind "
                        f"{', '.join(names)} offers only from {library} {ready}; until "
                        f"{peer['id']} is applied the group is not offered, so the two steps "
                        "depend on each other"
                    ),
                    "peerReadyFrom": ready,
                }
            )
    return conflicts


# --- the renderings ------------------------------------------------------------------


_OUTCOME_LINES = {
    "nothing-to-do": (
        "The scan assessed the crypto inventory and no step is needed: no use in it asks for "
        "a migration step under this policy."
    ),
    "no-assets": (
        "The crypto analysis assessed this scan and found no cryptographic assets, so there is "
        "nothing to plan for the languages it read."
    ),
    "not-assessed": (
        "The crypto analysis did not assess this scan, so no plan can be composed; see the "
        "not-assessed rows."
    ),
}


def print_plan(plan: Dict[str, Any], console: Any, limit: Optional[int] = None) -> None:
    """The console view of a plan: one table of the steps in rank order
    with the fact each rests on, then the conflicts, what no step covers,
    and the notes a reader must not miss."""
    from rich.table import Table

    steps = plan.get("steps") or []
    shown = steps[:limit] if limit is not None else steps
    if steps:
        table = Table(box=None, show_header=True, header_style="bold")
        for column in ("Id", "Kind", "Step", "Closes", "Deadline"):
            table.add_column(column, overflow="fold")
        for step in shown:
            table.add_row(
                escape(str(step.get("id") or "")),
                step["kind"],
                escape(str(step.get("title") or "")),
                str(step.get("closes") or 0),
                escape(str(step.get("deadline") or "")),
            )
        console.print(table)
        # The command and the fact are what a reader applies and checks, so
        # they are printed whole under the table, wrapped by the console, never cut.
        for step in shown:
            console.print(
                f"[bold]{escape(str(step.get('id') or ''))}[/bold] "
                f"Command: {escape(str(step.get('command') or ''))}"
            )
            console.print(f"    Fact: {escape(str(step.get('fact') or ''))}", style="dim")
        if len(steps) > len(shown):
            console.print(
                f"[dim]{len(steps) - len(shown)} more step(s) not shown (--limit {limit}); "
                "the JSON and Markdown renderings list every step.[/dim]"
            )
        for step in shown:
            if step.get("caveat"):
                console.print(
                    f"[yellow]Caveat {escape(step['id'])}:[/yellow] {escape(str(step['caveat']))}"
                )
    else:
        console.print(escape(_OUTCOME_LINES.get(plan.get("outcome") or "", "No step.")))
    for conflict in plan.get("conflicts") or []:
        console.print(
            "[yellow]Conflict:[/yellow] "
            + escape(", ".join(conflict.get("steps") or []))
            + ": "
            + escape(str(conflict.get("reason") or ""))
        )
    for entry in plan.get("notAssessed") or []:
        console.print(
            "[dim]Not assessed:[/dim] "
            + escape(str(entry.get("subject") or ""))
            + (f" ({escape(str(entry.get('action')))}): " if entry.get("action") else ": ")
            + escape(str(entry.get("reason") or ""))
        )
    kept = (plan.get("inventory") or {}).get("keptInInventoryOnly") or 0
    if kept:
        console.print(
            f"[dim]{kept} asset(s) the policy did not select stay in the inventory and take "
            "no step.[/dim]"
        )
    misuse = (plan.get("misuseFindings") or {}).get("count") or 0
    if misuse:
        console.print(
            f"[dim]{misuse} misuse finding(s) take no plan step; their "
            "recommendation rides on the finding.[/dim]"
        )


_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>()#+!|~&@])")


def _oneline(value: Any) -> str:
    return " ".join(str(value).split())


def _md(value: Any) -> str:
    """Text for a Markdown line: whitespace (newlines included) collapsed
    and every character Markdown reads as syntax escaped, so a scanned
    file name or algorithm label cannot open a heading, a link or a code
    span in a ticket."""
    return _MD_SPECIAL.sub(r"\\\1", _oneline(value))


def _code(value: Any) -> str:
    """A code span that holds ``value`` whatever backticks it carries."""
    text = _oneline(value)
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def plan_markdown(plan: Dict[str, Any]) -> str:
    """The plan as Markdown a ticket accepts: one section per kind, the
    command of each step as a code span, the conflicts and the
    not-assessed rows before the misuse note. Every value that came from
    the scan is escaped."""
    lines: List[str] = []
    project = str(plan.get("project") or "the project")
    lines.append(f"# Crypto migration plan for {_md(project)}")
    lines.append("")
    steps = plan.get("steps") or []
    if not steps:
        lines.append(_md(_OUTCOME_LINES.get(plan.get("outcome") or "", "No step was composed.")))
        lines.append("")
    current_kind = None
    for step in steps:
        if step["kind"] != current_kind:
            current_kind = step["kind"]
            lines.append(f"## {_KIND_TITLES.get(current_kind, current_kind)}")
            lines.append("")
        lines.append(
            f"- **{_md(step.get('id'))}: {_md(step.get('title'))}** "
            f"(closes {step.get('closes')} finding(s))"
        )
        if step.get("detail"):
            lines.append(f"  {_md(step['detail'])}")
        if step.get("command"):
            lines.append(f"  Command: {_code(step['command'])}")
        if step.get("deadline"):
            lines.append(f"  Deadline: {_md(step['deadline'])}")
        if step.get("effort"):
            lines.append(f"  Effort: {_md(step['effort'])}")
        if step.get("caveat"):
            lines.append(f"  Caveat: {_md(step['caveat'])}")
        lines.append(f"  Fact: {_code(step.get('fact'))} ({_md(step.get('source'))})")
        covered = []
        for asset in step.get("assets") or []:
            places = ", ".join(
                _place(loc) for loc in asset.get("locations") or [] if isinstance(loc, dict)
            )
            covered.append(
                str(asset.get("name") or asset.get("identity") or "")
                + (f" at {places}" if places else "")
            )
        if covered:
            lines.append(f"  Covers: {_md('; '.join(covered))}")
        if step.get("resolves"):
            lines.append(f"  Resolves: {_md(', '.join(step['resolves']))}")
        lines.append("")
    for conflict in plan.get("conflicts") or []:
        lines.append(
            f"**Conflict ({_md(', '.join(conflict.get('steps') or []))}):** "
            f"{_md(conflict.get('reason'))}"
        )
        lines.append("")
    not_assessed = plan.get("notAssessed") or []
    if not_assessed:
        lines.append("## Not assessed")
        lines.append("")
        for entry in not_assessed:
            subject = entry.get("subject") or "scan"
            lines.append(f"- {_md(subject)}: {_md(entry.get('reason'))}")
        lines.append("")
    kept = (plan.get("inventory") or {}).get("keptInInventoryOnly") or 0
    if kept:
        lines.append(
            f"{kept} asset(s) the policy did not select stay in the inventory and take no step."
        )
        lines.append("")
    misuse = (plan.get("misuseFindings") or {}).get("count") or 0
    if misuse:
        lines.append(
            f"{misuse} misuse finding(s) take no plan step; their recommendation "
            "rides on the finding."
        )
        lines.append("")
    lines.append(
        "dep-scan does not apply any of this; a person or an agent with consent "
        "applies the plan and re-scans."
    )
    return "\n".join(lines) + "\n"
