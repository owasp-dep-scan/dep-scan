"""Scan directory fixtures for the tests that read a saved scan.

A fixture is written the way a scan writes its directory: per-project BOMs in
the layout, one VDR per project type, the projects file, the findings built
by :func:`depscan.lib.scan_directory.build_findings` from the VDR entries and
the exploitability the test states, the decisions applied by the production
functions (triage, baseline, the gate), the evidence store built from the
directory's own documents by the pipeline's row builders, and the manifest
last, with its handle. The tests then read documents shaped by the same
writers a real scan uses, while every fact a test depends on (which unit
declares a package, which record reaches it, what the gate matched) is stated
in the test.

The tools, platform and capability entries of the manifest are copied from
the committed fixture under ``test/data/scan-directory``, a manifest a real
scan wrote.
"""

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from analysis_lib.evidence import (
    EVIDENCE_SCHEMA_VERSION,
    Evidence,
    EvidenceCaveat,
    EvidenceLocation,
    EvidencePathNode,
    EvidenceProducer,
    EvidenceSubject,
    record_id,
)
from analysis_lib.evidence import store as evidence_store
from analysis_lib.findings import decisions as decisions_lib
from analysis_lib.findings.exploitability import Exploitability
from analysis_lib.findings.model import ExploitabilityAxes
from depscan.lib import pipeline, scan_directory

DATA_DIR = Path(__file__).parent / "data"
_BASE_MANIFEST = DATA_DIR / "scan-directory" / "depscan.manifest.json"

NOT_ASSESSED_AXES = {
    "presence": "likely",
    "reach": "not_assessed",
    "exposure": "not_assessed",
    "barrier": "not_assessed",
}


@dataclass
class Dep:
    """One BOM component of a fixture project."""

    purl: str
    scope: Optional[str] = "required"
    #: ``cdx:evidence:occurrences:declaration``, the manifest the producer
    #: says declares the component (relative to the project root).
    declared_in: Optional[str] = "package-lock.json"
    #: ``internal:SrcFile``, the file the producer found it in.
    src_file: Optional[str] = None
    #: The purls of the components this one depends on.
    depends_on: Sequence[str] = ()
    #: The BOM's ``evidence.occurrences`` of the component: (file, line).
    occurrences: Sequence[Tuple[str, Optional[int]]] = ()


@dataclass
class Project:
    """One project of a fixture scan: a BOM and its place in the layout."""

    unit: Optional[str]
    project_type: str
    token: str
    #: The project directory below the scanned tree, / separated.
    root: str
    components: List[Dep] = field(default_factory=list)
    #: The purls the project's root component depends on directly.
    direct: Sequence[str] = ()
    phase: Optional[str] = "pre-build"
    #: False writes the project's row with its reason and no BOM, as a
    #: fixture project the scan listed and did not run.
    assessed: bool = True
    reason: Optional[str] = None
    not_assessed: Sequence[str] = ()
    #: When set, the BOM is not written (the producer gave none).
    write_bom: bool = True

    @property
    def name(self) -> str:
        return self.token


def purl_ref(purl: str) -> str:
    """The bom-ref a fixture BOM gives a component: its purl."""
    return purl


def evidence_record(
    kind: str,
    purls: Sequence[str],
    file: Optional[str],
    line: Optional[int] = None,
    *,
    producer: str = "cdxgen",
    source: str,
    method: Optional[str] = None,
    polarity: str = "positive",
    confidence: Optional[str] = None,
    path: Optional[Sequence[Tuple[str, Optional[int], Optional[str]]]] = None,
    discriminator: str = "",
    attributes: Optional[Dict[str, Any]] = None,
    caveats: Sequence[Tuple[str, str]] = (),
) -> Evidence:
    """One evidence record with the id the record rules give it."""
    location = EvidenceLocation(file=file, line=line, method=method) if file is not None else None
    nodes = (
        [EvidencePathNode(file=f, line=ln, method=sym, symbol=sym) for f, ln, sym in path]
        if path
        else None
    )
    return Evidence(
        schema_version=EVIDENCE_SCHEMA_VERSION,
        id=record_id(producer, kind, purls, location, discriminator or f"{file}:{line}"),
        producer=EvidenceProducer(name=producer, version="1.0.0", report_schema_version="1"),
        kind=kind,
        polarity=polarity,
        subject=EvidenceSubject(purls=list(purls)),
        source=source,
        locations=[location] if location else [],
        caveats=[EvidenceCaveat(kind=k, detail=d) for k, d in caveats],
        path=nodes,
        confidence=confidence,
        attributes=attributes,
        discriminator=discriminator or f"{file}:{line}",
    )


class ScanFixture:
    """Builds one scan directory; call :meth:`write` once."""

    def __init__(
        self,
        path: Path,
        *,
        units: Optional[Dict[str, Dict[str, Any]]] = None,
        depscan_version: str = "7.0.0a4",
        flavor: str = "app-only",
        db_created: str = "2026-11-01T00:00:00+00:00",
        start_utc: str = "2026-12-01T10:00:00Z",
        analyzers: Optional[Dict[str, List[Dict[str, Any]]]] = None,
        type_enrichment: Optional[Dict[str, str]] = None,
    ):
        self.path = Path(path)
        self.units = units or {}
        self.depscan_version = depscan_version
        self.flavor = flavor
        self.db_created = db_created
        self.start_utc = start_utc
        #: The enrichment analyzers per project type; a type without an
        #: entry records atom as completed.
        self.analyzers = analyzers or {}
        self.projects: List[Project] = []
        self.vulns: List[Dict[str, Any]] = []
        self.exploitability: Dict[Tuple[str, str], Exploitability] = {}
        self.records: List[Evidence] = []
        self.decisions: Optional[Dict[str, Any]] = None
        self.baseline_ids: Optional[set] = None
        #: Vulnerability findings an analysis already built, written in
        #: place of the ones built from ``vulns``.
        self.vuln_findings: Optional[List[Dict[str, Any]]] = None
        self.cdx_audit_records: List[Evidence] = []
        #: Analyzers whose findings converter runs over ``records``, in
        #: place of cdx-audit's over its own records.
        self.converters: Sequence[str] = ()
        self.converter_kwargs: Dict[str, Dict[str, Any]] = {}
        self.extra_stages: List[Dict[str, Any]] = []
        #: The source tree the scan read: the decisions file lives in it
        #: (``.depscan/decisions.toml``), and the manifest records it
        #: relative to the scan directory.
        self.tree = self.path.parent / f"{self.path.name}-tree"

    # --- what a test states ------------------------------------------------------

    def project(self, project: Project) -> Project:
        self.projects.append(project)
        return project

    def advisory(
        self,
        advisory: str,
        purl: str,
        *,
        severity: str = "high",
        score: float = 7.5,
        fixed: Optional[str] = "9.9.9",
        cwes: Sequence[int] = (79,),
        aliases: Sequence[str] = (),
        affected_range: Optional[str] = None,
        description: str = "A flaw",
    ) -> Dict[str, Any]:
        """One VDR entry affecting one component (a second call with the
        same advisory adds the component to the entry)."""
        for vuln in self.vulns:
            if vuln["id"] == advisory:
                vuln["affects"].append(
                    {"ref": purl, "versions": self._versions(affected_range, fixed)}
                )
                return vuln
        vuln = {
            "id": advisory,
            "bom-ref": f"{advisory}/{purl}",
            "affects": [{"ref": purl, "versions": self._versions(affected_range, fixed)}],
            "source": {"url": f"https://nvd.nist.gov/vuln/detail/{advisory}", "name": "NVD"},
            "references": [
                {
                    "id": alias,
                    "source": {
                        "name": "GitHub Advisory",
                        "url": f"https://example.invalid/{alias}",
                    },
                }
                for alias in aliases
            ]
            + [
                {
                    "id": advisory,
                    "source": {
                        "name": "NVD",
                        "url": f"https://nvd.nist.gov/vuln/detail/{advisory}",
                    },
                }
            ],
            "cwes": list(cwes),
            "ratings": [{"method": "CVSSv31", "severity": severity, "score": score}],
            "published": "2026-10-01T00:00:00Z",
            "updated": "2026-10-02T00:00:00Z",
            "description": description,
            "advisories": [
                {"title": advisory, "url": f"https://nvd.nist.gov/vuln/detail/{advisory}"}
            ],
        }
        if fixed:
            vuln["fixed_location"] = fixed
        self.vulns.append(vuln)
        return vuln

    @staticmethod
    def _versions(affected_range: Optional[str], fixed: Optional[str]) -> List[Dict[str, str]]:
        versions: List[Dict[str, str]] = []
        if affected_range:
            versions.append({"range": affected_range, "status": "affected"})
        if fixed:
            versions.append({"version": fixed, "status": "unaffected"})
        return versions

    def grade(
        self,
        advisory: str,
        purl: str,
        *,
        axes: Optional[Dict[str, str]] = None,
        grade: str = "moderate",
        rule: str = "reached",
        sources: Optional[Dict[str, List[str]]] = None,
        witness: Optional[str] = None,
    ) -> Exploitability:
        values = dict(NOT_ASSESSED_AXES)
        values.update(axes or {})
        exploitability = Exploitability(
            axes=ExploitabilityAxes(**values),
            grade=grade,
            rule=rule,
            unassessed=[axis for axis, value in values.items() if value == "not_assessed"] or None,
            sources=sources or {"presence": ["vdb", "cdxgen"]},
            witness=witness,
        )
        self.exploitability[(advisory, purl)] = exploitability
        return exploitability

    def record(self, record: Evidence) -> Evidence:
        self.records.append(record)
        return record

    def decide(self, document: Dict[str, Any], baseline: Optional[Sequence[str]] = None) -> None:
        """The decisions document (``triage``, ``expect`` and ``require``
        tables as the TOML parses them) the fixture applies; ``baseline`` is
        the set of finding ids the baseline scan held."""
        self.decisions = document
        self.baseline_ids = set(baseline) if baseline is not None else None

    # --- the documents -----------------------------------------------------------

    def _bom_dir(self, project: Project) -> Path:
        parts = ["boms"]
        if project.unit:
            parts.append(project.unit)
        parts += [project.project_type, project.token]
        return self.path.joinpath(*parts)

    def _bom_rel(self, project: Project) -> str:
        name = f"sbom-{project.project_type}-{project.token}.cdx.json"
        parts = ["boms"]
        if project.unit:
            parts.append(project.unit)
        parts += [project.project_type, project.token, name]
        return "/".join(parts)

    def slices_rel(self, project: Project, kind: str = "usages") -> str:
        parts = ["slices"]
        if project.unit:
            parts.append(project.unit)
        parts += [project.project_type, project.token, f"{kind}.slices.json"]
        return "/".join(parts)

    def _bom_document(self, project: Project) -> Dict[str, Any]:
        root_ref = f"pkg:{project.project_type}/{project.token}-app@1.0.0"
        components = []
        dependencies = [{"ref": root_ref, "dependsOn": list(project.direct)}]
        for dep in project.components:
            properties = []
            if dep.src_file:
                properties.append({"name": "internal:SrcFile", "value": dep.src_file})
            if dep.declared_in:
                properties.append(
                    {"name": "cdx:evidence:occurrences:declaration", "value": dep.declared_in}
                )
            component: Dict[str, Any] = {
                "type": "library",
                "name": dep.purl.split("/")[-1].split("@")[0],
                "version": dep.purl.rsplit("@", 1)[-1] if "@" in dep.purl else "",
                "purl": dep.purl,
                "bom-ref": purl_ref(dep.purl),
            }
            if dep.scope:
                component["scope"] = dep.scope
            if properties:
                component["properties"] = properties
            if dep.occurrences:
                component["evidence"] = {
                    "occurrences": [
                        {"location": file, **({"line": line} if line is not None else {})}
                        for file, line in dep.occurrences
                    ]
                }
            components.append(component)
            dependencies.append({"ref": purl_ref(dep.purl), "dependsOn": list(dep.depends_on)})
        metadata: Dict[str, Any] = {
            "component": {
                "bom-ref": root_ref,
                "type": "application",
                "name": f"{project.token}-app",
                "version": "1.0.0",
                "purl": root_ref,
            }
        }
        if project.phase:
            metadata["lifecycles"] = [{"phase": project.phase}]
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": metadata,
            "components": components,
            "dependencies": dependencies,
        }

    def _types(self) -> List[str]:
        seen: List[str] = []
        for project in self.projects:
            if project.project_type not in seen:
                seen.append(project.project_type)
        return seen

    def _vdr_name(self, project_type: str) -> str:
        return f"sbom-{project_type}.vdr.json"

    def write(self) -> Path:
        reports = self.path
        reports.mkdir(parents=True, exist_ok=True)
        workspace = bool(self.units)
        # The BOMs and the slices placeholders.
        for project in self.projects:
            if project.assessed and project.write_bom:
                directory = self._bom_dir(project)
                directory.mkdir(parents=True, exist_ok=True)
                (reports / self._bom_rel(project)).write_text(
                    json.dumps(self._bom_document(project), indent=2), encoding="utf-8"
                )
        source_dirs = {record.source for record in self.records}
        for source in sorted(source_dirs):
            target = reports / source
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps({"fixture": True}), encoding="utf-8")
        # The projects file, per type, and the workspace section.
        for project_type in self._types():
            entries = []
            for project in self.projects:
                if project.project_type != project_type:
                    continue
                entry: Dict[str, Any] = {
                    "name": project.token,
                    "path": project.root,
                    "assessed": project.assessed,
                    "boms": [self._bom_rel(project)]
                    if project.assessed and project.write_bom
                    else [],
                    "packages": len(project.components) if project.assessed else None,
                    "notAssessed": list(project.not_assessed)
                    + ([project.reason] if project.reason else []),
                }
                if project.unit:
                    entry["unit"] = project.unit
                if not project.assessed:
                    entry["scope"] = "fixture"
                entries.append(entry)
            scan_directory.write_projects(str(reports), project_type, entries)
        if workspace:
            scan_directory.write_workspace(
                str(reports),
                {
                    "repositories": [
                        {
                            "name": name,
                            "path": info.get("path", name),
                            "remote": info.get("remote", ""),
                            "commit": info.get("commit", ""),
                            "dirty": bool(info.get("dirty", False)),
                        }
                        for name, info in sorted(self.units.items())
                    ],
                    "duplicates": [],
                    "excludedDirectories": [],
                },
            )
        # One VDR per type, holding the entries that affect its components.
        by_type: Dict[str, List[Dict[str, Any]]] = {}
        purls_by_type: Dict[str, set] = {}
        for project in self.projects:
            purls_by_type.setdefault(project.project_type, set()).update(
                dep.purl for dep in project.components
            )
        for vuln in self.vulns:
            refs = {affect["ref"] for affect in vuln["affects"]}
            for project_type, purls in purls_by_type.items():
                if refs & purls:
                    by_type.setdefault(project_type, []).append(vuln)
        for project_type in self._types():
            document = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "metadata": {},
                "components": [],
                "vulnerabilities": by_type.get(project_type, []),
            }
            (reports / self._vdr_name(project_type)).write_text(
                json.dumps(document, indent=2), encoding="utf-8"
            )
        # The findings, with the decisions applied.
        from analysis_lib.findings.build import findings_from_entries

        all_vulns = [vuln for vulns in by_type.values() for vuln in vulns]
        unique = {id(vuln): vuln for vuln in all_vulns}
        vuln_findings = (
            [dict(finding) for finding in self.vuln_findings]
            if self.vuln_findings is not None
            else [
                finding.to_dict()
                for finding in findings_from_entries(
                    list(unique.values()),
                    producer_version=self.depscan_version,
                    exploitability=self.exploitability or None,
                )
            ]
        )
        findings = scan_directory.build_findings(
            vuln_findings,
            converters=self.converters or (("cdx-audit",) if self.cdx_audit_records else ()),
            evidence_records=(self.records if self.converters else self.cdx_audit_records) or None,
            converter_kwargs=self.converter_kwargs or None,
        )
        expectations_document = None
        stages_extra: List[Dict[str, Any]] = []
        if self.decisions is not None or self.baseline_ids is not None:
            decisions = decisions_lib.decisions_from_document(self.decisions or {})
            aliases = decisions_lib.alias_map_from_vulns(unique.values())
            application = decisions_lib.apply_triage(findings, decisions.triage, alias_map=aliases)
            new = existing = 0
            if self.baseline_ids is not None:
                new, existing = decisions_lib.apply_baseline(findings, self.baseline_ids)
            evaluation = decisions_lib.evaluate_gate(
                findings,
                [],
                decisions,
                has_baseline=self.baseline_ids is not None,
                application=application,
                new=new,
                existing=existing,
                alias_map=aliases,
            )
            expectations_document = evaluation.to_document(
                evaluated_utc="2026-12-01T10:03:00Z", source="scan"
            )
            scan_directory.atomic_write_json(
                str(reports / scan_directory.EXPECTATIONS_FILE), expectations_document
            )
            decisions_text = ""
            if self.decisions:
                import tomlkit

                decisions_text = tomlkit.dumps(self.decisions)
                target = self.tree / ".depscan" / "decisions.toml"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(decisions_text, encoding="utf-8")
                self._decisions_record = {
                    "file": os.path.relpath(target, reports).replace(os.sep, "/"),
                    "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                    "selectedBy": "default",
                }
            stages_extra.append(
                {
                    "name": "expectations",
                    "status": "completed",
                    "capabilities": [],
                    "outputs": [{"file": scan_directory.EXPECTATIONS_FILE, "status": "completed"}],
                }
            )
        scan_directory.write_findings(str(reports), findings=findings)
        # The store, from the directory's own documents.
        files = scan_directory.walk_files(str(reports))
        repositories = [
            {
                "name": name,
                "path": info.get("path", name),
                "remote": info.get("remote", ""),
                "commit": info.get("commit", ""),
                "dirty": bool(info.get("dirty", False)),
            }
            for name, info in sorted(self.units.items())
        ]
        evidence_store.build(
            str(reports / scan_directory.EVIDENCE_DB_FILE),
            self.records,
            scan={
                "depscan_version": self.depscan_version,
                "layout_version": scan_directory.LAYOUT_VERSION,
                "tools": None,
            },
            repositories=repositories,
            projects=pipeline._project_rows(str(reports)),
            artifacts=pipeline._artifact_rows(files, str(reports)),
            components=pipeline._component_rows(str(reports), files),
            findings=findings,
            places=False,
        )
        # The manifest, last.
        builder = scan_directory.ScanDirectory(str(reports), depscan_version=self.depscan_version)
        builder.started_utc = self.start_utc
        builder.record_stage("setup", "completed")
        builder.record_stage("database", "completed", capabilities=["vulnerabilities"])
        for project_type in self._types():
            bom_outputs = [
                {"file": self._bom_rel(project), "status": "completed"}
                for project in self.projects
                if project.project_type == project_type and project.assessed and project.write_bom
            ]
            builder.record_stage(
                "inventory", "completed", project_type=project_type, outputs=bom_outputs
            )
            builder.record_stage(
                "enrichment",
                "completed",
                project_type=project_type,
                capabilities=["reachability"],
                analyzers=self.analyzers.get(
                    project_type,
                    [{"name": "atom", "capability": "reachability", "status": "completed"}],
                ),
            )
            builder.record_stage(
                "matching",
                "completed",
                project_type=project_type,
                capabilities=["vulnerabilities"],
            )
            builder.record_stage(
                "vdr",
                "completed",
                project_type=project_type,
                outputs=[{"file": self._vdr_name(project_type), "status": "completed"}],
            )
        builder.stages.extend(stages_extra)
        builder.stages.extend(self.extra_stages)
        builder.decisions_record = getattr(self, "_decisions_record", None)
        if workspace:
            builder.repositories_record = {
                "repositories": repositories,
                "duplicates": [],
                "excludedDirectories": [],
            }
        manifest = builder.build(
            options={},
            database_flavor=self.flavor,
            shards_used=[],
        )
        base = json.loads(_BASE_MANIFEST.read_text(encoding="utf-8"))
        manifest["startUtc"] = self.start_utc
        self.tree.mkdir(parents=True, exist_ok=True)
        manifest["sourceRoot"] = os.path.relpath(self.tree, reports).replace(os.sep, "/")
        manifest["tools"] = base["tools"]
        manifest["platform"] = base["platform"]
        manifest["capabilities"] = base["capabilities"]
        manifest["database"] = {
            "vulnerabilityDatabase": {
                "present": True,
                "directory": "~/vdb",
                "image": f"ghcr.io/appthreat/vdb7-{self.flavor}:v7.0.x-xz",
                "flavor": self.flavor,
                "shards": {"enabled": False, "present": []},
                "createdUtc": self.db_created,
                "ageHours": 10.0,
                "stale": False,
                "maxAgeHours": 48,
                "cveDataCount": 100,
                "cveIndexCount": 100,
                "extendedMetadataPresent": False,
                "cveMetadataRows": 0,
            },
            "flavorUsed": self.flavor,
            "shardsUsed": [],
        }
        from analysis_lib.findings import handles

        manifest.pop(handles.MANIFEST_HANDLE_FIELD, None)
        manifest[handles.MANIFEST_HANDLE_FIELD] = handles.scan_handle(manifest)
        scan_directory.write_manifest(builder, manifest)
        return reports


def finding_ids(reports: Path) -> List[str]:
    document = json.loads(
        (Path(reports) / scan_directory.FINDINGS_FILE).read_text(encoding="utf-8")
    )
    return [finding["id"] for finding in document["findings"]]


def relative(reports: Path, *parts: str) -> str:
    return os.path.join(str(reports), *parts)


# --- the standard scans ----------------------------------------------------------

LODASH = "pkg:npm/lodash@4.17.20"
LODASH_NEW = "pkg:npm/lodash@4.17.21"
EXPRESS = "pkg:npm/express@4.18.2"
BABEL = "pkg:npm/%40babel/core@7.24.0"
DEBUG = "pkg:npm/debug@4.3.4"
DEBUG_OLD = "pkg:npm/debug@4.3.1"
SEMVER = "pkg:npm/semver@7.5.0"
RUSTIX = "pkg:cargo/rustix@1.1.5"
SERDE = "pkg:cargo/serde@1.0.200"

#: The advisories the standard scans carry.
LODASH_ADVISORY = "CVE-2021-23337"
LODASH_ALIAS = "GHSA-35jh-r3h4-6jhm"
EXPRESS_ADVISORY = "CVE-2024-29041"
RUSTIX_ADVISORY = "RUSTSEC-2024-0001"
SEMVER_ADVISORY = "CVE-2022-25883"
DEBUG_ADVISORY = "CVE-2017-16137"


def workspace_scan(path: Path, **kwargs: Any) -> Path:
    """A workspace of three units.

    * ``app`` and ``lib`` each declare lodash 4.17.20 in their own
      ``package-lock.json``, at the same relative path; ``app`` also declares
      express (a direct dependency that pulls in ``@babel/core``, which
      depends on semver) and debug 4.3.1, and ``lib`` declares debug 4.3.4,
      so the bare name debug fits two components in two units.
    * ``tools`` holds two Rust projects that both declare rustix 1.1.5, and
      one fixture project the scan listed and did not run.
    * lodash is used at ``app/src/index.js`` line 3 and reached from
      ``app/src/routes.js``, so its finding grades high with reach likely;
      express has a usage record and no reach evidence (reach unknown);
      rustix is assessed for reach and not reached; semver's advisory is
      declared only in ``lib`` and is not assessed for reach.
    * The decisions file triages the express finding as not_affected, holds
      a proposal for semver, and has a gate that fails on a reached finding
      of grade high.
    """
    units = {
        "app": {"path": "app", "remote": "git@example.invalid:team/app.git", "commit": "a" * 40},
        "lib": {"path": "lib", "remote": "git@example.invalid:team/lib.git", "commit": "b" * 40},
        "tools": {
            "path": "tools",
            "remote": "git@example.invalid:team/tools.git",
            "commit": "c" * 40,
            "dirty": True,
        },
    }
    fixture = ScanFixture(path, units=units, **kwargs)
    app = fixture.project(
        Project(
            unit="app",
            project_type="js",
            token="app",
            root="app",
            components=[
                Dep(LODASH, depends_on=(), occurrences=[("package-lock.json", None)]),
                Dep(EXPRESS, depends_on=(BABEL,)),
                Dep(BABEL, depends_on=(SEMVER,), declared_in="package-lock.json,package.json"),
                Dep(SEMVER, scope="optional"),
                Dep(DEBUG_OLD),
            ],
            direct=[LODASH, EXPRESS, DEBUG_OLD],
        )
    )
    fixture.project(
        Project(
            unit="lib",
            project_type="js",
            token="lib",
            root="lib",
            components=[
                Dep(LODASH, depends_on=()),
                Dep(DEBUG, declared_in=None, src_file="src/log.js"),
                Dep(SEMVER),
            ],
            direct=[LODASH, DEBUG],
        )
    )
    for token in ("tools_cdxrs", "tools_cdxui"):
        fixture.project(
            Project(
                unit="tools",
                project_type="rust",
                token=token,
                root="tools/" + token.split("_", 1)[1],
                components=[
                    Dep(RUSTIX, declared_in=None, src_file="Cargo.lock"),
                    Dep(SERDE, declared_in=None, src_file="Cargo.lock"),
                ],
                direct=[RUSTIX, SERDE],
            )
        )
    fixture.project(
        Project(
            unit="tools",
            project_type="js",
            token="tools_test_fixture",
            root="tools/test/fixture",
            assessed=False,
            reason="a fixture project of the repository; not scanned (pass --include-fixtures to scan it)",
        )
    )

    usages = fixture.slices_rel(app, "usages")
    reachables = fixture.slices_rel(app, "reachables")
    fixture.record(
        evidence_record(
            "occurrence",
            [LODASH],
            "app/src/index.js",
            3,
            source=usages,
            discriminator="lodash-index",
        )
    )
    fixture.record(
        evidence_record(
            "occurrence",
            [EXPRESS],
            "app/src/server.js",
            10,
            source=usages,
            discriminator="express",
        )
    )
    witness = fixture.record(
        evidence_record(
            "reached-flow",
            [LODASH],
            "app/src/routes.js",
            12,
            producer="atom",
            source=reachables,
            path=[
                ("app/src/routes.js", 12, "handler"),
                ("app/src/util.js", 40, "merge"),
                ("lodash/template.js", 7, "template"),
            ],
            discriminator="lodash-flow",
        )
    )
    tools_slices = fixture.slices_rel(
        Project("tools", "rust", "tools_cdxrs", "tools/cdxrs"), "reachables"
    )
    fixture.record(
        evidence_record(
            "no-path",
            [RUSTIX],
            "tools/cdxrs/src/main.rs",
            1,
            producer="rusi",
            source=tools_slices,
            polarity="negative",
            discriminator="rustix-nopath",
        )
    )

    fixture.advisory(
        LODASH_ADVISORY,
        LODASH,
        severity="high",
        score=7.2,
        fixed="4.17.21",
        cwes=(94,),
        aliases=(LODASH_ALIAS,),
        affected_range="vers:npm/<4.17.21",
    )
    fixture.advisory(
        EXPRESS_ADVISORY,
        EXPRESS,
        severity="medium",
        score=6.1,
        fixed="4.19.2",
        cwes=(601,),
        affected_range="vers:npm/<4.19.2",
    )
    fixture.advisory(RUSTIX_ADVISORY, RUSTIX, severity="low", score=3.3, fixed="1.1.6")
    fixture.advisory(
        SEMVER_ADVISORY,
        SEMVER,
        severity="high",
        score=7.5,
        fixed="7.5.2",
        cwes=(1333,),
        affected_range="vers:npm/<7.5.2",
    )

    fixture.grade(
        LODASH_ADVISORY,
        LODASH,
        axes={"presence": "proven", "reach": "likely"},
        grade="high",
        rule="anonymous-route-reached",
        sources={"presence": ["vdb", "cdxgen", "atom"], "reach": ["atom"]},
        witness=witness.id,
    )
    fixture.grade(
        EXPRESS_ADVISORY,
        EXPRESS,
        axes={"presence": "proven", "reach": "unknown"},
        grade="low",
        rule="not-observed",
        sources={"presence": ["vdb", "cdxgen"], "reach": ["atom"]},
    )
    fixture.grade(
        RUSTIX_ADVISORY,
        RUSTIX,
        axes={"presence": "likely", "reach": "unknown"},
        grade="low",
        rule="not-observed",
        sources={"presence": ["vdb", "cdxgen"], "reach": ["rusi"]},
    )
    fixture.grade(SEMVER_ADVISORY, SEMVER, grade="moderate", rule="assessed")

    fixture.decide(
        {
            "triage": [
                {
                    "advisory": EXPRESS_ADVISORY,
                    "purl": "pkg:npm/express",
                    "state": "not_affected",
                    "justification": "code_not_reachable",
                    "detail": "The redirect helper is not used.",
                    "author": "release-team",
                    "created": "2026-11-20T00:00:00Z",
                },
                {
                    "advisory": SEMVER_ADVISORY,
                    "purl": "pkg:npm/semver",
                    "state": "not_affected",
                    "justification": "requires_environment",
                    "proposed_by": "triage-agent session 1",
                    "created": "2026-11-21T00:00:00Z",
                },
            ],
            "expect": [
                {
                    "id": "no-reached-high",
                    "description": "No reached finding of grade high or above",
                    "action": "fail",
                    "grade": "high",
                    "reach": "reached",
                },
                {"id": "warn-semver", "action": "warn", "rule": [SEMVER_ADVISORY]},
            ],
        }
    )
    return fixture.write()


def shared_id_scan(path: Path, **kwargs: Any) -> Path:
    """One repository whose two projects declare two versions of debug that
    one advisory affects: two findings with one id, one graded high and one
    low so an explanation of the wrong one shows."""
    fixture = ScanFixture(path, **kwargs)
    fixture.project(
        Project(
            unit=None,
            project_type="js",
            token="web",
            root="services/web",
            components=[Dep(DEBUG_OLD), Dep(EXPRESS)],
            direct=[DEBUG_OLD, EXPRESS],
        )
    )
    fixture.project(
        Project(
            unit=None,
            project_type="js",
            token="api",
            root="services/api",
            components=[Dep(DEBUG)],
            direct=[DEBUG],
        )
    )
    fixture.advisory(DEBUG_ADVISORY, DEBUG_OLD, severity="high", fixed="4.4.0")
    fixture.advisory(DEBUG_ADVISORY, DEBUG, severity="high", fixed="4.4.0")
    fixture.grade(DEBUG_ADVISORY, DEBUG_OLD, grade="high")
    fixture.grade(DEBUG_ADVISORY, DEBUG, grade="low")
    return fixture.write()


def monorepo_scan(path: Path, **kwargs: Any) -> Path:
    """One repository with two projects of one type that declare two
    versions of lodash, so the bare name is ambiguous in it."""
    fixture = ScanFixture(path, **kwargs)
    fixture.project(
        Project(
            unit=None,
            project_type="js",
            token="web",
            root="services/web",
            components=[Dep(LODASH), Dep(EXPRESS)],
            direct=[LODASH, EXPRESS],
        )
    )
    fixture.project(
        Project(
            unit=None,
            project_type="js",
            token="api",
            root="services/api",
            components=[Dep(LODASH_NEW), Dep(DEBUG)],
            direct=[LODASH_NEW, DEBUG],
        )
    )
    fixture.advisory(LODASH_ADVISORY, LODASH, severity="high", fixed="4.17.21", cwes=(94,))
    fixture.grade(LODASH_ADVISORY, LODASH)
    return fixture.write()
