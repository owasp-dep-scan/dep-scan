"""The migration plan of a saved crypto scan: ordered steps, not a list.

``depscan crypto --plan`` turns the migration view's rows into steps a
team can apply: six kinds in the order the guidance ranks them (move the
runtime or base image, then the library, then the setting, then the code,
then re-issue what signs, and isolate what cannot move), and inside a
kind by how many findings a step closes. Every step names the cdxgen fact
and the property it rests on; where cdxgen gives no step the plan says so
instead of guessing, citing the upstream issue when the fact's absence is
one (cdxgen#5083 for the facts the P36 review found wrong or missing).
Two steps on one asset that cannot both hold are flagged, never silently
ordered: a hybrid group a peer library cannot negotiate yet is a
dependency between the setting step and the library upgrade, and the plan
says which. dep-scan never edits files; a person or an agent with consent
applies the plan.

The document is built once from the view document (the same builder the
console tables read) and rendered three ways: JSON against the published
``depscan-crypto-plan`` schema, a console table, and Markdown for a
ticket.
"""

from typing import Any, Dict, List, Optional, Tuple

from rich.markup import escape

#: The step kinds, in the rank order the migration plan gives them.
KINDS = (
    "upgrade-runtime",
    "upgrade-library",
    "change-setting",
    "change-code",
    "re-issue",
    "isolate",
)

_KIND_TITLES = {
    "upgrade-runtime": "Upgrade a runtime or base image",
    "upgrade-library": "Upgrade a library",
    "change-setting": "Change a setting",
    "change-code": "Change code",
    "re-issue": "Re-issue a key or certificate",
    "isolate": "Isolate and monitor",
}

#: The libraries whose successor artifact cdxgen's data names but the BOM
#: does not carry (cdxgen#5083): a step that names this artifact as its
#: target cannot be followed, so it is not built.
_SUPERSEDED_ARTIFACT_SUFFIX = "-jdk15on"

#: The group a change-setting step adds to a classical TLS configuration.
_HYBRID_GROUP = "X25519MLKEM768"


def build_plan(view_document: Dict[str, Any]) -> Dict[str, Any]:
    """The plan document of one scan's migration view: the steps, the
    conflicts between them, and what the plan could not step for, with
    the reason. ``view_document`` is the document :func:`depscan.lib
    .crypto_view.view` built; the plan reads no scan file of its own, so
    the plan and the view can never disagree about the facts."""
    steps: List[Dict[str, Any]] = []
    not_assessed: List[Dict[str, Any]] = []
    misuse = 0
    migration_findings = 0
    stepped_findings: set = set()
    groups: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for row in view_document.get("assets") or []:
        misuse += sum(
            1 for finding in row.get("findings") or [] if finding.get("kind") == "misuse"
        )
        migration_findings += sum(
            1 for finding in row.get("findings") or [] if finding.get("kind") == "migration"
        )
        built = _step_for_row(row)
        if built is None:
            reason = _no_step_reason(row)
            if reason:
                not_assessed.append(_not_assessed_row(row, reason))
            continue
        key, fields = built
        held = groups.setdefault(key, {"rows": [], **fields})
        held["rows"].append(row)
    for row in view_document.get("dependencies") or []:
        built = _step_for_dependency(row)
        if built is None:
            reason = _no_dependency_reason(row)
            if reason:
                not_assessed.append(_not_assessed_dependency(row, reason))
            continue
        key, fields = built
        held = groups.setdefault(key, {"rows": [], **fields})
        held["rows"].append(row)
    for (kind, _fact_key, _file_key), held in sorted(
        groups.items(), key=lambda item: (KINDS.index(item[0][0]), item[0][1], item[0][2])
    ):
        rows = held.pop("rows")
        resolves: List[str] = []
        assets: List[Dict[str, Any]] = []
        for row in rows:
            for finding in row.get("findings") or []:
                if finding.get("id") and finding.get("kind") == "migration":
                    if finding["id"] not in resolves:
                        resolves.append(finding["id"])
                    stepped_findings.add(finding["id"])
            assets.append(
                {
                    "identity": row.get("identity") or row.get("component"),
                    "name": row.get("name"),
                    "kind": row.get("kind")
                    or ("library" if row.get("pqReadyFrom") or row.get("tlsDefault") else None),
                    "actions": list(row.get("actions") or []),
                    "locations": [
                        {"file": loc.get("file"), "line": loc.get("line")}
                        for loc in row.get("locations") or []
                        if isinstance(loc, dict) and loc.get("file")
                    ],
                }
            )
        deadline = next((row.get("deadline") for row in rows if row.get("deadline")), None)
        step: Dict[str, Any] = {
            "id": f"step-{len(steps) + 1:03d}",
            "kind": kind,
            "title": held["title"],
            "detail": held.get("detail") or "",
            "assets": assets,
            "resolves": sorted(resolves),
            "fact": held.get("fact") or "",
            "source": held.get("source") or "",
            "command": held.get("command") or "",
            "closes": len(resolves),
        }
        if held.get("caveat"):
            step["caveat"] = held["caveat"]
        if deadline:
            step["deadline"] = deadline
        steps.append(step)
    # A migration finding no step covers is counted, never dropped.
    unstepped = migration_findings - len(stepped_findings)
    if unstepped:
        not_assessed.append(
            {
                "subject": "migration findings",
                "reason": (
                    f"{unstepped} migration finding(s) sit on uses this plan built no step "
                    "for; their rows are in the view with the facts they carry"
                ),
            }
        )
    if not view_document.get("assets") and not view_document.get("dependencies"):
        statement = (
            view_document.get("emptyState")
            or "the crypto analysis did not assess any language in this scan"
        )
        not_assessed.insert(0, {"subject": "scan", "reason": statement})
    conflicts = _conflicts(steps, view_document)
    steps.sort(key=_rank_key)
    for index, step in enumerate(steps, start=1):
        step["id"] = f"step-{index:03d}"
    return {
        "policy": view_document.get("policy"),
        "project": view_document.get("project"),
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


def _rank_key(step: Dict[str, Any]) -> Tuple[int, int, str, str]:
    """Kind order first, then the steps that close the most findings, then
    the earliest deadline, then the title."""
    deadline = str(step.get("deadline") or "9999")
    return (
        KINDS.index(step["kind"]),
        -int(step.get("closes") or 0),
        deadline,
        str(step.get("title") or ""),
    )


def _finding_kind(finding: Dict[str, Any]) -> Optional[str]:
    value = finding.get("kind")
    if isinstance(value, str) and value:
        return value
    return None


def _assets_of(row: Dict[str, Any]) -> str:
    return str(row.get("identity") or row.get("component") or row.get("name") or "")


def _row_locations(row: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        {"file": loc.get("file"), "line": loc.get("line")}
        for loc in row.get("locations") or []
        if isinstance(loc, dict) and loc.get("file")
    ]


def _first_location(row: Dict[str, Any]) -> str:
    locations = _row_locations(row)
    if not locations:
        return ""
    place = locations[0]["file"]
    line = locations[0].get("line")
    return f"{place}:{line}" if isinstance(line, int) else str(place)


def _step_for_row(row: Dict[str, Any]) -> Optional[Tuple[Tuple[str, str, str], Dict[str, Any]]]:
    """The step one asset use takes, as its group key and the fields the
    step carries, or None when the row takes no step. The precedence
    follows the guidance: what the user marked unmovable isolates, what
    signs re-issues, what negotiates is set, what runs is upgraded, what
    calls is replaced."""
    actions = row.get("actions") or []
    name = str(row.get("name") or "")
    klass = str(row.get("pqcClass") or "")
    kind = str(row.get("kind") or "")
    replacement = str(row.get("replacement") or "")
    api = str(row.get("replacementApi") or "")
    min_runtime = str(row.get("replacementMinRuntime") or "")
    if row.get("nonUpgradable") or row.get("mitigation"):
        reason = row.get("nonUpgradable") or row.get("mitigation")
        subject = row.get("component") or _first_location(row) or name
        return (
            ("isolate", f"isolate:{subject}:{reason}", ""),
            {
                "title": f"Isolate {name} and monitor it",
                "detail": str(reason),
                "fact": "marked not upgradable" + (f": {reason}" if reason else ""),
                "source": "the [crypto] table of depscan.toml, or the triage decision on a finding about this use",
                "command": f"keep {subject} on the replace-or-isolate list and monitor it: {reason}",
            },
        )
    if kind == "certificate" or ("resign" in actions and kind in ("public-key", "private-key")):
        deadline = str(row.get("deadline") or "")
        command = f"re-issue {name} under a post-quantum or composite signer"
        if deadline:
            command += f" before {deadline}"
        return (
            ("re-issue", f"reissue:{klass or name}", ""),
            {
                "title": f"Re-issue {name}",
                "detail": f"{name} carries {klass or 'a quantum-vulnerable algorithm'}"
                + (f"; it must be replaced by {deadline}" if deadline else ""),
                "fact": f"cdx:crypto:pqc:class={klass}" if klass else f"certificate:{name}",
                "source": "cdxgen property cdx:crypto:pqc:class on the certificate or its key"
                if klass
                else "cdxgen certificate facts: the certificate's signature algorithm is classical",
                "command": command,
            },
        )
    if replacement and _row_locations(row):
        command = f"replace {name} with {replacement}"
        if api:
            command += f" using {api}"
        if min_runtime:
            command += f" (from {min_runtime})"
        place = _first_location(row)
        if place:
            command += f"; first use at {place}"
        return (
            ("change-code", f"code:{replacement}:{api}:{_row_file(row)}", _row_file(row)),
            {
                "title": f"Replace {name} with {replacement}" + (f" via {api}" if api else ""),
                "detail": f"the call sites of {name} move to {replacement}"
                + (f" through {api}" if api else "")
                + (f", first offered by {min_runtime}" if min_runtime else ""),
                "fact": f"cdx:crypto:pqc:replacement={replacement}",
                "source": "cdxgen property cdx:crypto:pqc:replacement (cdxgen#4958) on the asset",
                "command": command,
            },
        )
    configured = row.get("configuredHybridPq")
    groups = str(row.get("configuredGroups") or "")
    if configured == "false":
        place = _first_location(row)
        command = f"add {_HYBRID_GROUP} to the configured TLS groups"
        if place:
            command += f" at {place}"
        if groups:
            command += f" (the groups now set: {groups})"
        return (
            ("change-setting", f"setting:{groups}:{_row_file(row)}", _row_file(row)),
            {
                "title": f"Add a post-quantum group to {name}",
                "detail": f"the configuration sets classical groups only ({groups}); the peers must support {_HYBRID_GROUP} before it is the only group",
                "fact": f"cdx:crypto:tls:configuredGroups={groups}"
                if groups
                else "cdx:crypto:tls:configuredHybridPq=false",
                "source": f"cdxgen property cdx:crypto:tls:configuredGroups on {name}",
                "command": command,
            },
        )
    readiness = row.get("readiness") or {}
    tls_default = readiness.get("tlsDefault") or {}
    if (
        isinstance(tls_default, dict)
        and tls_default.get("value") == "classical"
        and tls_default.get("hybridPqFrom")
    ):
        hybrid_from = str(tls_default["hybridPqFrom"])
        override = str(tls_default.get("override") or "")
        if override.startswith("go-directive"):
            command = f'raise the "go" directive in go.mod to {hybrid_from} or later'
            caveat = (
                "cdxgen states the standard library's post-quantum facts from the go "
                "directive, not the resolved toolchain (cdxgen#5083)"
            )
            return (
                ("upgrade-runtime", f"runtime:go-directive:{hybrid_from}", ""),
                {
                    "title": f"Raise the go directive to {hybrid_from} or later",
                    "detail": tls_default.get("resolvedToolchain")
                    and f"the resolved toolchain {tls_default['resolvedToolchain']} already negotiates the hybrid default; the directive holds the build at the classical one"
                    or "the go directive holds the build at the classical default",
                    "fact": f"cdx:crypto:tls:defaultOverride={override}",
                    "source": "cdxgen property cdx:crypto:tls:defaultOverride on the module",
                    "command": command,
                    "caveat": caveat,
                },
            )
        base_image = _base_image_of(row.get("step"))
        if base_image:
            command = f"move the base image {base_image} to one that ships {tls_default.get('hybridPqSource', 'the TLS library')} {hybrid_from} or later"
            return (
                ("upgrade-runtime", f"runtime:image:{base_image}:{hybrid_from}", ""),
                {
                    "title": f"Move the base image {base_image} to a release with {hybrid_from} or later",
                    "detail": f"the packages in {base_image} take their TLS default from the system library; one base image closes every TLS finding in it",
                    "fact": f"cdx:crypto:tls:hybridPqFrom={hybrid_from}",
                    "source": f"cdxgen property cdx:crypto:tls:hybridPqFrom on {name}",
                    "command": command,
                },
            )
        command = f"upgrade {name} to {hybrid_from} or later"
        return (
            ("upgrade-runtime", f"runtime:{name}:{hybrid_from}", ""),
            {
                "title": f"Upgrade {name} to {hybrid_from} or later",
                "detail": f"{name} negotiates a classical key exchange by default; {hybrid_from} turns the hybrid default on with no code change",
                "fact": f"cdx:crypto:tls:hybridPqFrom={hybrid_from}",
                "source": f"cdxgen property cdx:crypto:tls:hybridPqFrom on {name}",
                "command": command,
            },
        )
    library = readiness.get("library") or {}
    if isinstance(library, dict) and library.get("readyFrom") and library.get("hasPqApi") is False:
        return _library_step(name, str(library.get("readyFrom")), library.get("component"))
    return None


def _row_file(row: Dict[str, Any]) -> str:
    locations = _row_locations(row)
    return str(locations[0].get("file") or "") if locations else ""


def _base_image_of(step_text: Any) -> str:
    """The base image name a step text names, when it is a base-image
    step (“move the base image <image> …”)."""
    text = str(step_text or "")
    marker = "move the base image "
    if marker in text:
        after = text.partition(marker)[2]
        return after.partition(" to ")[0].strip()
    return ""


def _library_step(
    name: str, ready_from: str, component: Optional[str]
) -> Optional[Tuple[Tuple[str, str, str], Dict[str, Any]]]:
    """The upgrade-library step of a component below its first
    post-quantum version, or None for the artifact whose successor the
    BOM does not name (cdxgen#5083): ``move to <superseded> <version>``
    cannot be followed, so the plan says so instead."""
    if name.endswith(_SUPERSEDED_ARTIFACT_SUFFIX):
        return None
    command = f"move to {name} {ready_from} or later"
    return (
        ("upgrade-library", f"library:{component or name}:{ready_from}", ""),
        {
            "title": f"Move {name} to {ready_from} or later",
            "detail": f"{name} offers no post-quantum API before {ready_from}",
            "fact": f"cdx:crypto:pqc:libraryReadyFrom={ready_from}",
            "source": f"cdxgen property cdx:crypto:pqc:libraryReadyFrom on {component or name}",
            "command": command,
        },
    )


def _step_for_dependency(
    row: Dict[str, Any],
) -> Optional[Tuple[Tuple[str, str, str], Dict[str, Any]]]:
    """The step one dependency readiness row takes, or None with the
    reason recorded when the row's facts cannot name one."""
    name = str(row.get("name") or "")
    component = str(row.get("component") or name)
    if row.get("nonUpgradable") or row.get("mitigation"):
        reason = row.get("nonUpgradable") or row.get("mitigation")
        return (
            ("isolate", f"isolate:{component}:{reason}", ""),
            {
                "title": f"Isolate {name} and monitor it",
                "detail": str(reason),
                "fact": "marked not upgradable" + (f": {reason}" if reason else ""),
                "source": "the [crypto] table of depscan.toml, or the triage decision on a finding about this component",
                "command": f"keep {component} on the replace-or-isolate list and monitor it: {reason}",
            },
        )
    readiness = row.get("readiness") or {}
    tls_default = readiness.get("tlsDefault") or {}
    if (
        isinstance(tls_default, dict)
        and tls_default.get("value") == "classical"
        and tls_default.get("hybridPqFrom")
    ):
        hybrid_from = str(tls_default["hybridPqFrom"])
        override = str(tls_default.get("override") or "")
        if override.startswith("go-directive"):
            caveat = (
                "cdxgen states the standard library's post-quantum facts from the go "
                "directive, not the resolved toolchain (cdxgen#5083)"
            )
            toolchain = tls_default.get("resolvedToolchain")
            return (
                ("upgrade-runtime", f"runtime:go-directive:{hybrid_from}", ""),
                {
                    "title": f"Raise the go directive to {hybrid_from} or later",
                    "detail": "the go directive holds the build at the classical default"
                    + (
                        f" (the resolved toolchain {toolchain} already has it)"
                        if toolchain
                        else ""
                    ),
                    "fact": f"cdx:crypto:tls:defaultOverride={override}",
                    "source": "cdxgen property cdx:crypto:tls:defaultOverride on the module",
                    "command": f'raise the "go" directive in go.mod to {hybrid_from} or later',
                    "caveat": caveat,
                },
            )
        base_image = _base_image_of(row.get("step"))
        library = str(tls_default.get("hybridPqSource") or tls_default.get("inherited") or name)
        if base_image:
            return (
                ("upgrade-runtime", f"runtime:image:{base_image}:{hybrid_from}", ""),
                {
                    "title": f"Move the base image {base_image} to a release with {hybrid_from} or later",
                    "detail": f"the packages in {base_image} take their TLS default from the system library; one base image closes every TLS finding in it",
                    "fact": f"cdx:crypto:tls:hybridPqFrom={hybrid_from}",
                    "source": f"cdxgen property cdx:crypto:tls:hybridPqFrom on {library}",
                    "command": f"move the base image {base_image} to one that ships {library} {hybrid_from} or later",
                },
            )
        return (
            ("upgrade-runtime", f"runtime:{name}:{hybrid_from}", ""),
            {
                "title": f"Upgrade {name} to {hybrid_from} or later",
                "detail": f"{name} negotiates a classical key exchange by default; {hybrid_from} turns the hybrid default on with no code change",
                "fact": f"cdx:crypto:tls:hybridPqFrom={hybrid_from}",
                "source": f"cdxgen property cdx:crypto:tls:hybridPqFrom on {library}",
                "command": f"upgrade {name} to {hybrid_from} or later",
            },
        )
    ready_from = row.get("pqReadyFrom")
    if ready_from and row.get("libraryHasPqApi") == "false":
        built = _library_step(name, str(ready_from), component)
        if built is not None:
            key, fields = built
            toolchain_note = (readiness.get("library") or {}).get("version")
            if str(component).startswith("pkg:golang/stdlib"):
                fields["caveat"] = (
                    "cdxgen states the standard library's post-quantum facts from the go "
                    "directive, not the resolved toolchain (cdxgen#5083)"
                )
            elif toolchain_note:
                fields["fact"] += f" (installed: {toolchain_note})"
            return key, fields
        return None
    return None


def _no_step_reason(row: Dict[str, Any]) -> Optional[str]:
    """Why an asset use takes no step, when the facts say one is missing
    rather than simply not needed."""
    if row.get("nonUpgradable") or row.get("mitigation"):
        return None
    actions = row.get("actions") or []
    if row.get("kind") == "certificate" or (
        "resign" in actions and row.get("kind") in ("public-key", "private-key")
    ):
        return None
    if row.get("replacement"):
        return None
    if row.get("configuredHybridPq") == "false":
        return None
    readiness = row.get("readiness") or {}
    tls_default = readiness.get("tlsDefault") or {}
    if isinstance(tls_default, dict) and tls_default.get("hybridPqFrom"):
        return None
    library = readiness.get("library") or {}
    if isinstance(library, dict) and library.get("hasPqApi") is False and library.get("readyFrom"):
        return None
    if "triage" in actions:
        return (
            "cdxgen states no replacement, configuration or version fact for this "
            "quantum-vulnerable use, so no step can be composed"
        )
    return None


def _not_assessed_row(row: Dict[str, Any], reason: str) -> Dict[str, Any]:
    return {
        "subject": str(row.get("name") or ""),
        "identity": _assets_of(row),
        "action": next((a for a in row.get("actions") or [] if a != "inventory"), "inventory"),
        "reason": reason,
    }


def _no_dependency_reason(row: Dict[str, Any]) -> Optional[str]:
    if row.get("nonUpgradable") or row.get("mitigation"):
        return None
    if row.get("pqReadyFrom") and row.get("libraryHasPqApi") == "false":
        name = str(row.get("name") or "")
        if name.endswith(_SUPERSEDED_ARTIFACT_SUFFIX):
            return (
                f"{name} is discontinued: its first post-quantum release ships in a "
                "successor artifact cdxgen's data names but the BOM does not carry "
                "(cdxgen#5083), so the step cannot name a target to move to"
            )
        return None
    ssh_default = row.get("readiness", {}).get("sshDefault") or {}
    if isinstance(ssh_default, dict) and ssh_default.get("hybridPq") is False:
        return (
            "cdxgen's SSH defaults state no version from which the default key "
            "exchange turns hybrid (cdxgen#5083), so no upgrade step can be composed "
            "for this SSH implementation"
        )
    if row.get("tlsDefault") == "classical":
        return None
    return None


def _not_assessed_dependency(row: Dict[str, Any], reason: str) -> Dict[str, Any]:
    return {
        "subject": str(row.get("name") or ""),
        "identity": _assets_of(row),
        "action": next((a for a in row.get("actions") or [] if a != "inventory"), "inventory"),
        "reason": reason,
    }


def _conflicts(steps: List[Dict[str, Any]], view_document: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The steps on one asset that cannot both hold as they stand: a
    setting that turns a hybrid group on needs its providing library to
    negotiate it, and a library below its first post-quantum version
    cannot, so the setting step and the library's upgrade step depend on
    each other. The conflict names both steps and the asset; it never
    removes a step."""
    library_steps: Dict[str, str] = {}
    for step in steps:
        if step["kind"] != "upgrade-library":
            continue
        for asset in step.get("assets") or []:
            component = str(asset.get("identity") or "")
            if component:
                library_steps.setdefault(component, step["id"])
    by_id = {step["id"]: step for step in steps}
    conflicts: List[Dict[str, Any]] = []
    seen_pairs: set = set()
    for step in steps:
        if step["kind"] != "change-setting":
            continue
        peers: List[str] = []
        for asset in step.get("assets") or []:
            peers.append(str(asset.get("identity") or ""))
        for row in view_document.get("assets") or []:
            identity = _assets_of(row)
            if identity not in peers:
                continue
            library = (row.get("readiness") or {}).get("library") or {}
            if not isinstance(library, dict) or library.get("hasPqApi") is not False:
                continue
            peer = str(library.get("component") or "")
            partner = library_steps.get(peer)
            pair = (step["id"], partner or "", peer)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            reason = (
                f"the setting makes {identity} negotiate a hybrid group its providing "
                f"library {peer or '(unlinked in this BOM)'} cannot negotiate until it "
                "is upgraded"
            )
            if partner:
                reason += f"; the two steps depend on each other ({step['id']}, {partner})"
            else:
                reason += (
                    "; no step in this plan upgrades it, so the setting alone would "
                    "break the negotiation"
                )
            entry: Dict[str, Any] = {
                "steps": [step["id"]] + ([partner] if partner else []),
                "asset": identity,
                "reason": reason,
            }
            ready = _ready_from_of(view_document, peer) if peer else None
            if ready:
                entry["peerReadyFrom"] = ready
            conflicts.append(entry)
    return conflicts


def _ready_from_of(view_document: Dict[str, Any], component: str) -> Optional[str]:
    for row in view_document.get("dependencies") or []:
        if str(row.get("component") or "") == component:
            return row.get("pqReadyFrom")
    return None


# --- the renderings ------------------------------------------------------------------


def print_plan(plan: Dict[str, Any], console: Any, limit: Optional[int] = None) -> None:
    """The console tables of a plan: one per kind, each step a row with
    what it closes and the command to apply."""
    from rich.table import Table

    shown = plan.get("steps") or []
    total = len(shown)
    if limit is not None:
        shown = shown[:limit]
    table = Table(box=None, show_header=True, header_style="bold")
    table.add_column("Kind")
    table.add_column("Step")
    table.add_column("Closes")
    table.add_column("Deadline")
    table.add_column("Command")
    for step in shown:
        table.add_row(
            step["kind"],
            escape(str(step.get("title") or "")),
            str(step.get("closes") or 0),
            escape(str(step.get("deadline") or "")),
            escape(str(step.get("command") or "")),
        )
    console.print(table)
    if limit is not None and total > len(shown):
        console.print(f"[dim]{total - len(shown)} more step(s) not shown.[/dim]")
    for conflict in plan.get("conflicts") or []:
        console.print("[yellow]Conflict:[/yellow] " + escape(str(conflict.get("reason") or "")))
    for entry in plan.get("notAssessed") or []:
        console.print(
            "[dim]No step:[/dim] "
            + escape(str(entry.get("subject") or ""))
            + (f" ({escape(str(entry.get('action')))}): " if entry.get("action") else ": ")
            + escape(str(entry.get("reason") or ""))
        )
    misuse = (plan.get("misuseFindings") or {}).get("count") or 0
    if misuse:
        console.print(
            f"[dim]{misuse} misuse finding(s) take no plan step; their "
            "recommendation rides on the finding.[/dim]"
        )


def plan_markdown(plan: Dict[str, Any]) -> str:
    """The plan as Markdown a ticket accepts: one section per kind, the
    command of each step as text, the conflicts and the not-assessed rows
    before the misuse note."""
    lines: List[str] = []
    project = str(plan.get("project") or "the project")
    lines.append(f"# Crypto migration plan for {project}")
    lines.append("")
    steps = plan.get("steps") or []
    if not steps:
        lines.append("No step could be composed from this scan; see the plan's not-assessed rows.")
        lines.append("")
    current_kind = None
    for step in steps:
        if step["kind"] != current_kind:
            current_kind = step["kind"]
            lines.append(f"## {_KIND_TITLES.get(current_kind, current_kind)}")
            lines.append("")
        lines.append(f"- **{step.get('title')}** (closes {step.get('closes')} finding(s))")
        if step.get("detail"):
            lines.append(f"  {step['detail']}")
        if step.get("command"):
            lines.append(f"  Command: `{step['command']}`")
        if step.get("deadline"):
            lines.append(f"  Deadline: {step['deadline']}")
        if step.get("caveat"):
            lines.append(f"  Caveat: {step['caveat']}")
        lines.append(f"  Fact: `{step.get('fact')}` ({step.get('source')})")
    for conflict in plan.get("conflicts") or []:
        lines.append("")
        lines.append(f"**Conflict:** {conflict.get('reason')}")
    not_assessed = plan.get("notAssessed") or []
    if not_assessed:
        lines.append("")
        lines.append("## No step composed")
        lines.append("")
        for entry in not_assessed:
            subject = entry.get("subject") or "scan"
            lines.append(f"- {subject}: {entry.get('reason')}")
    misuse = (plan.get("misuseFindings") or {}).get("count") or 0
    if misuse:
        lines.append("")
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
