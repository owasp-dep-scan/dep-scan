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
    location = (
        EvidenceLocation(file=file, line=line, method=method) if file is not None else None
    )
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
        self.cdx_audit_records: List[Evidence] = []
        self.extra_stages: List[Dict[str, Any]] = []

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
                vuln["affects"].append({"ref": purl, "versions": self._versions(affected_range, fixed)})
                return vuln
        vuln = {
            "id": advisory,
            "bom-ref": f"{advisory}/{purl}",
            "affects": [{"ref": purl, "versions": self._versions(affected_range, fixed)}],
            "source": {"url": f"https://nvd.nist.gov/vuln/detail/{advisory}", "name": "NVD"},
            "references": [
                {"id": alias, "source": {"name": "GitHub Advisory", "url": f"https://example.invalid/{alias}"}}
                for alias in aliases
            ]
            + [{"id": advisory, "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{advisory}"}}],
            "cwes": list(cwes),
            "ratings": [{"method": "CVSSv31", "severity": severity, "score": score}],
            "published": "2026-10-01T00:00:00Z",
            "updated": "2026-10-02T00:00:00Z",
            "description": description,
            "advisories": [{"title": advisory, "url": f"https://nvd.nist.gov/vuln/detail/{advisory}"}],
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
                    "boms": [self._bom_rel(project)] if project.assessed and project.write_bom else [],
                    "packages": len(project.components) if project.assessed else None,
                    "notAssessed": list(project.not_assessed) + ([project.reason] if project.reason else []),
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
        all_vulns = [vuln for vulns in by_type.values() for vuln in vulns]
        unique = {id(vuln): vuln for vuln in all_vulns}
        findings = scan_directory.build_findings(
            list(unique.values()),
            self.depscan_version,
            exploitability=self.exploitability or None,
            supply_chain=bool(self.cdx_audit_records),
            evidence_records=self.cdx_audit_records or None,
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
            stages_extra.append(
                {
                    "name": "expectations",
                    "status": "completed",
                    "capabilities": [],
                    "outputs": [
                        {"file": scan_directory.EXPECTATIONS_FILE, "status": "completed"}
                    ],
                }
            )
        scan_directory.write_findings(
            str(reports), [], self.depscan_version, findings=findings
        )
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
                "matching", "completed", project_type=project_type, capabilities=["vulnerabilities"]
            )
            builder.record_stage(
                "vdr",
                "completed",
                project_type=project_type,
                outputs=[{"file": self._vdr_name(project_type), "status": "completed"}],
            )
        builder.stages.extend(stages_extra)
        builder.stages.extend(self.extra_stages)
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
    document = json.loads((Path(reports) / scan_directory.FINDINGS_FILE).read_text(encoding="utf-8"))
    return [finding["id"] for finding in document["findings"]]


def relative(reports: Path, *parts: str) -> str:
    return os.path.join(str(reports), *parts)
