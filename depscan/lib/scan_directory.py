"""The scan directory: the manifest and the findings file a scan writes.

A scan directory is the reports directory with a documented layout. The
BOM, VDR and slices files keep the names and places they have always had;
this module adds ``depscan.manifest.json`` and ``depscan.findings.json`` at
the top of the directory and moves the raw reports that dep-scan itself runs
a tool to produce under ``analysis/<producer>/``. Files that cdxgen writes,
or that the user passed in, stay where they are.

The manifest is written last, after every other file, through a temporary
file and a rename: an interrupted scan never leaves a manifest that lists
files that do not exist. A scan that stops partway still writes one, with
the failed stage and its reason.

Nothing outside ``inputs`` may carry an absolute path, a username or a
hostname. Paths in ``files`` are relative to the directory. Options that can
hold a secret are recorded as ``<redacted>``.
"""

import contextlib
import contextvars
import fnmatch
import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from analysis_lib import analyzers as analyzers_lib
from analysis_lib.evidence.adapters import path_below
from analysis_lib.findings import handles
from custom_json_diff.lib.utils import json_load

from depscan.lib.doctor import DoctorReport
from depscan.lib.git_cmd import filter_overrides, run_git

#: The scan directory layout this version writes. A reader never refuses a
#: directory because of the version the manifest names: a directory is read
#: by what it contains, so the scan directories of the earlier alphas load,
#: and a directory that predates a layout's conventions is rebuilt into the
#: current one by ``depscan store rebuild`` rather than rejected.
LAYOUT_VERSION = "3.2"

MANIFEST_FILE = "depscan.manifest.json"
#: The run's log, written beside the manifest while the scan runs. The
#: manifest does not list it: it is still being written when the manifest's
#: digests are taken, and it records the run rather than its results.
SCAN_LOG_FILE = "scan.log"
FINDINGS_FILE = "depscan.findings.json"
#: The cryptographic bill of materials the crypto stage writes from the
#: scan's BOM documents, as CycloneDX 1.7.
CBOM_FILE = "depscan.cbom.json"
EXPECTATIONS_FILE = "depscan.expectations.json"
FOCUS_FILE = "depscan.focus.json"

#: Named in the layout and in the enrichment stage's outputs. ``evidence.db``
#: is the store; ``evidence.jsonl`` is its export, written only when the scan
#: is asked for it. The export of a scan's records is what
#: ``depscan store export`` writes.
EVIDENCE_DB_FILE = "evidence.db"
EVIDENCE_FILE = "evidence.jsonl"

#: The directories the layout gives to the scan's own files: the per-project
#: BOMs (``boms/<type>/<token>/``), the slices and OpenAPI documents
#: (``slices/<type>/<token>/``), and the raw reports of dep-scan's own tool
#: runs (``analysis/<producer>/<type>/<token>/``).
BOMS_DIR = "boms"
SLICES_DIR = "slices"
ANALYSIS_DIR = "analysis"

#: The projects a per-project scan ran, one list per project type: each
#: project's directory below the scanned tree, the token its files are named
#: with, the documents it wrote, and why it was not assessed when it was not.
#: A later read of the scan directory spells the per-project documents' paths
#: from the scanned tree through it, the way the scan did. A scan of a
#: workspace records the units it ran, the duplicates it skipped and the
#: directories it did not walk beside the project types, under
#: ``workspace``; each project entry names its unit in ``unit`` and a
#: fixture project carries the ``fixture`` scope.
PROJECTS_FILE = "depscan-projects.json"
PROJECTS_SCHEMA_VERSION = "2"

#: The value recorded for an option that was set and can hold a secret.
REDACTED = "<redacted>"

#: Options that name the organization's internal packages. The manifest
#: records that they were set, a written config file leaves them out, and
#: ``internal_packages`` is recorded as the number of patterns.
_INTERNAL_NAME_OPTIONS = (
    "private_ns",
    "internal_package_prefix",
    "internal_package_prefix_file",
)
CONFIDENTIAL_OPTIONS = (*_INTERNAL_NAME_OPTIONS, "internal_packages", "internal_packages_config")

#: Option names whose value is treated as a secret: the name rule below plus
#: the free-form arguments, the two URLs, which a user may credentialed, and
#: the internal package names.
_SECRET_NAME_PARTS = ("key", "token", "password", "secret", "credential")
_SECRET_OPTIONS = ("cdxgen_args", "vdb_image", "cdxgen_server", *_INTERNAL_NAME_OPTIONS)

#: Path-valued options. They are recorded in ``inputs`` (as the user gave
#: them) instead of ``options``, so no absolute path appears outside inputs.
_PATH_OPTIONS = (
    "src_dir",
    "reports_dir",
    "src_dir_image",
    "bom",
    "bom_dir",
    "custom_data",
    "report_template",
    "server_allowed_paths",
    "html_report_file",
    "txt_report_file",
    "llm_prompt_file",
    "config",
    "exploitability_rules",
    "focus_rules",
    # Named by its file name and digest in the memory-safety analyzer
    # entry's run object instead.
    "memory_api_config",
)

#: The suffixes of the cdxgen slice files, for role and project type parsing.
_SLICE_KINDS = ("deps", "usages", "callsites", "data-flow", "reachables", "semantics")

#: atom's crypto records, written beside its reachables slices. They hold no
#: slices, so they are listed as a raw report of atom's.
_CRYPTO_RECORDS_SUFFIX = ".slices.crypto.json"

#: The reachables slices dep-scan's earlier versions wrote from a plugin's
#: raw report. Nothing writes them any more; the names stay so a stale file
#: keeps its true producer, kosi's included.
_LANGUAGE_REACHABLES = ("rust", "go", "dotnet", "kosi")

#: A converted reachables slice of an earlier dep-scan version, split parts
#: (``.slices_1.json``, ``.slices-1.json``) included. The other slices of
#: those prefixes, such as ``dotnet-usages.slices.json`` or the
#: ``rust-semantics.slices.json`` raw report, are cdxgen's.
_LANGUAGE_REACHABLES_RE = re.compile(
    r"^(?:%s)-reachables\.slices(?:[_-]\d+)?\.json$" % "|".join(_LANGUAGE_REACHABLES)
)

#: Files the rendering stages and the vex verb write, named for their role.
#: The vex documents are CycloneDX with a vulnerabilities array, so naming
#: them here keeps them out of the branch below that would take any such
#: file for a user's VDR.
_REPORT_FILES = {
    "depscan.html",
    "depscan.txt",
    "depscan-prompts.md",
    "depscan.toml.sample",
    "csaf.toml.sample",
    "rendered.report",
    "depscan.vex.json",
    "depscan.vex.openvex.json",
}

_LIFECYCLE_PREFIXES = ("prebuild", "build", "postbuild", "container", "operations")

#: The SARIF files the scan writes: depscan.sarif, and depscan-2.sarif
#: onwards when one run would exceed the upload caps.
_SARIF_FILE_RE = re.compile(r"^depscan(?:-\d+)?\.sarif$")


def _utcnow() -> str:
    return datetime.now(tz=timezone.utc).isoformat().replace("+00:00", "Z")


def sha256_file(path: str) -> str:
    """The SHA-256 hex digest of a file's bytes."""
    digest = hashlib.sha256()
    with open(path, "rb") as fp:
        for block in iter(lambda: fp.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def option_is_set(value: Any) -> bool:
    """Whether an option carries a value, as opposed to its unset form."""
    if value is None:
        return False
    if isinstance(value, str) and not value.strip():
        return False
    if isinstance(value, (list, tuple, dict, set)) and not value:
        return False
    return True


def option_holds_secret(name: str) -> bool:
    """Whether an option's name says it can hold a secret.

    The rule is a name containing key, token, password, secret or
    credential, plus the free-form cdxgen arguments and the two URLs, where
    credentials are legal parts of the value.
    """
    lowered = name.lower()
    return any(part in lowered for part in _SECRET_NAME_PARTS) or lowered in _SECRET_OPTIONS


#: Options a scan carries internally that are no configuration a user sets:
#: the banner flag, and what ``--checks`` and ``--profile`` resolved to. The
#: manifest records the checks as stages, and a config file read back would
#: turn these into settings of their own, so neither writes them.
INTERNAL_OPTIONS = ("no_banner", "scan_profile", "checks_requested")


def redact_tools(tools: Any) -> Optional[Dict[str, Dict[str, str]]]:
    """The ``[tools]`` configuration for the manifest: which tools received
    extra arguments or environment, with every value redacted.

    A tool with only arguments records ``{"args": "<redacted>"}``, so a saved
    scan shows that it was not a default run without recording what was
    passed. A scan with no tool settings records null.
    """
    from xbom_lib import tool_settings

    described = tool_settings.describe({"tools": tools})
    recorded = {
        tool: {key: REDACTED for key, present in entry.items() if present}
        for tool, entry in sorted(described.items())
    }
    return recorded or None


def redact_options(options: Dict[str, Any]) -> Dict[str, Any]:
    """The parsed options for the manifest, with secrets removed.

    Secret-capable options become ``<redacted>`` when they were set and null
    when they were not, so the manifest shows that a secret was configured
    without recording it. Path-valued options are dropped; ``inputs`` records
    those paths as the user gave them. The resolution markers in
    :data:`INTERNAL_OPTIONS` other than the banner flag are dropped too.
    """
    out: Dict[str, Any] = {}
    for name, value in sorted(options.items()):
        if name in _PATH_OPTIONS or (name in INTERNAL_OPTIONS and name != "no_banner"):
            continue
        if name == "internal_packages_config":
            continue
        if name == "internal_packages":
            out[name] = value.counts()["patterns"] if value is not None else None
        elif name == "tools":
            out[name] = redact_tools(value)
        elif option_holds_secret(name):
            out[name] = REDACTED if option_is_set(value) else None
        else:
            out[name] = value
    return out


def git_state(path: str, timeout: int = 10) -> Optional[Dict[str, Any]]:
    """The git commit and dirty flag of a work tree, or None.

    Runs ``git rev-parse HEAD`` and ``git status`` on ``path`` through
    :func:`depscan.lib.git_cmd.run_git`, with every content filter switched
    off, so the scanned repository's configuration cannot name a command for
    git to run. None means that no commit could be read, as for a directory
    that is not a work tree.

    ``dirty`` covers staged, unstaged and untracked changes and a submodule
    at another commit; changes inside a submodule's work tree are not looked
    at. Because filters are off, a filtered file that git has to read again
    (a git-lfs file whose timestamps changed, for example) counts as changed.
    A tree git could not compare never counts as clean: when ``git status``
    is not run, does not finish or fails, ``dirty`` is True.
    """
    commit = run_git(path, ["rev-parse", "HEAD"], timeout)
    if commit is None or commit.returncode != 0:
        return None
    dirty = True
    overrides = filter_overrides(path, timeout)
    if overrides is not None:
        status = run_git(
            path,
            [
                *overrides,
                "-c",
                "status.submoduleSummary=false",
                "status",
                "--porcelain",
                "--untracked-files=normal",
                "--ignore-submodules=dirty",
            ],
            timeout,
        )
        if status is not None and status.returncode == 0:
            dirty = bool(status.stdout.strip())
    return {"commit": commit.stdout.strip(), "dirty": dirty}


def input_entries(options: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every input the scan read, as the user gave the paths.

    A file input carries its SHA-256 digest; a directory input carries its
    git state when the directory is a work tree. A purl search records the
    purl and nothing else, because nothing was read from disk.
    """
    entries: List[Dict[str, Any]] = []
    seen = set()

    def add(entry: Dict[str, Any]) -> None:
        key = (entry.get("type"), entry.get("path"))
        if key not in seen:
            seen.add(key)
            entries.append(entry)

    if options.get("search_purl"):
        add({"type": "purl", "path": str(options["search_purl"])})
    if options.get("bom"):
        bom = str(options["bom"])
        if os.path.isfile(bom):
            add({"type": "file", "path": bom, "sha256": sha256_file(bom)})
        else:
            add({"type": "file", "path": bom})
    if options.get("bom_dir"):
        add(_dir_input(str(options["bom_dir"])))
    if not (options.get("bom") or options.get("bom_dir") or options.get("search_purl")):
        add(_path_input(str(options.get("src_dir") or ".")))
    if options.get("custom_data"):
        custom = str(options["custom_data"])
        if os.path.isdir(custom):
            add(_dir_input(custom))
        elif os.path.isfile(custom):
            add({"type": "file", "path": custom, "sha256": sha256_file(custom)})
        else:
            add({"type": "file", "path": custom})
    if options.get("exploitability_rules"):
        rules = str(options["exploitability_rules"])
        if os.path.isfile(rules):
            add({"type": "file", "path": rules, "sha256": sha256_file(rules)})
        else:
            add({"type": "file", "path": rules})
    if options.get("focus_rules"):
        frules = str(options["focus_rules"])
        if os.path.isfile(frules):
            add({"type": "file", "path": frules, "sha256": sha256_file(frules)})
        else:
            add({"type": "file", "path": frules})
    if options.get("report_template"):
        template = str(options["report_template"])
        if os.path.isfile(template):
            add({"type": "file", "path": template, "sha256": sha256_file(template)})
        else:
            add({"type": "file", "path": template})
    return entries


def _path_input(path: str) -> Dict[str, Any]:
    """A scanned path: a file (a container image archive, for example) is
    recorded as a file input with its digest, anything else as a directory."""
    if os.path.isfile(path):
        return {"type": "file", "path": path, "sha256": sha256_file(path)}
    return _dir_input(path)


def _dir_input(path: str) -> Dict[str, Any]:
    entry: Dict[str, Any] = {"type": "dir", "path": path}
    git = git_state(path) if os.path.isdir(path) else None
    if git:
        entry["git"] = git
    return entry


def _parse_bom_project_type(stem: str) -> Optional[str]:
    """The project type a BOM name carries, for example python in
    ``sbom-python`` and ``sbom-postbuild-python``."""
    if not stem.startswith("sbom-"):
        return None
    remainder = stem[len("sbom-") :]
    for prefix in _LIFECYCLE_PREFIXES:
        if remainder.startswith(prefix + "-"):
            return remainder[len(prefix) + 1 :] or None
    return remainder or None


def _parse_slice_project_type(name: str) -> Optional[str]:
    """The project type a slices or openapi file name carries."""
    for kind in _SLICE_KINDS:
        suffix = f"-{kind}.slices"
        if name.endswith(suffix):
            return name[: -len(suffix)] or None
    if "-openapi" in name:
        return name.split("-openapi", 1)[0] or None
    return None


def _classify_boms_file(name, project_type, token, is_cyclonedx=None) -> Dict[str, Any]:
    """One file of ``boms/<type>/<token>/``: the project's BOM, its
    introspection report, or its VDR when one is written there."""
    if name.endswith(".introspection.json"):
        return {
            "role": "introspection",
            "producer": "cdxgen",
            "projectType": project_type,
            "projectToken": token,
        }
    if name.endswith(".vdr.json"):
        return {
            "role": "vdr",
            "producer": "dep-scan",
            "projectType": project_type,
            "projectToken": token,
        }
    producer = (
        "blint"
        if name.startswith("sbom-postbuild-") or _document_names_tool(is_cyclonedx, "blint")
        else "cdxgen"
    )
    return {
        "role": "bom",
        "producer": producer,
        "projectType": project_type,
        "projectToken": token,
    }


def _classify_slices_file(name, project_type, token) -> Dict[str, Any]:
    """One file of ``slices/<type>/<token>/``: a slices file named after its
    kind (``usages.slices.json``, or ``usages.slices_1.json`` for a part) or the project's OpenAPI document."""
    for kind in _SLICE_KINDS:
        if re.fullmatch(rf"{kind}\.slices(?:[_-]\d+)?\.json", name):
            return {
                "role": "slices",
                "producer": "cdxgen",
                "projectType": project_type,
                "projectToken": token,
                "sliceKind": kind,
            }
    if name.endswith(_CRYPTO_RECORDS_SUFFIX):
        return {
            "role": "raw-report",
            "producer": "atom",
            "projectType": project_type,
            "projectToken": token,
        }
    if name == "openapi.json" or name.endswith("-openapi.json"):
        return {
            "role": "openapi",
            "producer": "cdxgen",
            "projectType": project_type,
            "projectToken": token,
        }
    if ".slices" in name and name.endswith(".json"):
        return {
            "role": "slices",
            "producer": "cdxgen",
            "projectType": project_type,
            "projectToken": token,
        }
    return {
        "role": "other",
        "producer": "cdxgen",
        "projectType": project_type,
        "projectToken": token,
    }


def _document_names_tool(document, tool: str) -> bool:
    """Whether a parsed CycloneDX document's ``metadata.tools`` names ``tool``.

    Both shapes the spec allows are read: the object form of spec 1.6 and
    later (``{"components": [...]}``) and the bare list of 1.5 and earlier.
    The version is not asked for; naming the tool is enough.
    """
    if not isinstance(document, dict):
        return False
    metadata = document.get("metadata")
    if not isinstance(metadata, dict):
        return False
    tools = metadata.get("tools")
    if isinstance(tools, dict):
        tools = tools.get("components")
    if not isinstance(tools, list):
        return False
    return any(isinstance(entry, dict) and entry.get("name") == tool for entry in tools)


def read_projects(scan_dir: str) -> Dict[str, List[Dict[str, Any]]]:
    """The project entries of a scan directory, keyed by project type; empty
    when the scan listed none or the file is unreadable. The fixture projects
    the scan found and skipped are listed too, also for a type that ran as
    one project, so an entry does not say that its type ran per project:
    :func:`read_scanned_projects` does."""
    document = _read_projects_document(scan_dir)
    types = document.get("projectTypes") if isinstance(document, dict) else None
    if not isinstance(types, dict):
        return {}
    projects: Dict[str, List[Dict[str, Any]]] = {}
    for project_type, entries in types.items():
        if isinstance(project_type, str) and isinstance(entries, list):
            projects[project_type] = [
                entry
                for entry in entries
                if isinstance(entry, dict)
                and isinstance(entry.get("name"), str)
                and isinstance(entry.get("path"), str)
            ]
    return projects


def read_scanned_projects(scan_dir: str) -> Dict[str, List[Dict[str, Any]]]:
    """The entries of :func:`read_projects` for the projects the scan ran,
    whether or not a run gave a BOM. A type is a key only when the scan ran it
    per project; the fixture projects it skipped are left out."""

    def skipped(entry: Dict[str, Any]) -> bool:
        return (
            entry.get("scope") == "fixture" and not entry.get("included") and not entry.get("boms")
        )

    scanned = {
        project_type: [entry for entry in entries if not skipped(entry)]
        for project_type, entries in read_projects(scan_dir).items()
    }
    return {project_type: entries for project_type, entries in scanned.items() if entries}


def read_tree_inventories(scan_dir: str) -> List[Dict[str, Any]]:
    """The runs that listed the packages of a whole tree beside its
    projects' own runs, with ``projectType``, ``unit`` in a workspace and
    whether the run gave a document (``assessed``)."""
    entries = _read_projects_document(scan_dir).get("treeInventories")
    return [
        entry
        for entry in (entries if isinstance(entries, list) else [])
        if isinstance(entry, dict)
        and isinstance(entry.get("projectType"), str)
        and isinstance(entry.get("assessed"), bool)
    ]


def _read_projects_document(scan_dir: str) -> Dict[str, Any]:
    path = os.path.join(scan_dir, PROJECTS_FILE)
    if not os.path.isfile(path):
        return {}
    document = json_load(path)
    return document if isinstance(document, dict) else {}


def read_workspace(scan_dir: str) -> Dict[str, Any]:
    """The workspace section of a scan directory's projects file: the
    repositories, duplicates and excluded directories of a scan that ran
    over a workspace; empty for every other scan."""
    path = os.path.join(scan_dir, PROJECTS_FILE)
    document = load_json(path) if os.path.isfile(path) else {}
    workspace = document.get("workspace") if isinstance(document, dict) else None
    return workspace if isinstance(workspace, dict) else {}


def write_workspace(scan_dir: str, workspace: Dict[str, Any]) -> None:
    """Record the workspace section, keeping the project types."""
    document = _read_projects_document(scan_dir)
    if workspace:
        document["workspace"] = workspace
    elif "workspace" in document:
        document.pop("workspace", None)
    atomic_write_json(
        os.path.join(scan_dir, PROJECTS_FILE),
        {
            "schemaVersion": PROJECTS_SCHEMA_VERSION,
            "projectTypes": document.get("projectTypes")
            if isinstance(document.get("projectTypes"), dict)
            else {},
            **{
                key: document[key] for key in ("treeInventories", "workspace") if document.get(key)
            },
        },
    )


def write_projects(
    scan_dir: str,
    project_type: str,
    entries: List[Dict[str, Any]],
    inventories: Iterable[Dict[str, Any]] = (),
) -> None:
    """Record one type's per-project entries and the runs that listed the
    packages of its whole tree (see :func:`read_tree_inventories`), keeping
    the other types' and the workspace section."""
    document = _read_projects_document(scan_dir)
    types = document.get("projectTypes")
    projects = types if isinstance(types, dict) else {}
    projects[project_type] = entries
    out: Dict[str, Any] = {
        "schemaVersion": PROJECTS_SCHEMA_VERSION,
        "projectTypes": {key: projects[key] for key in sorted(projects)},
    }
    trees = [
        entry for entry in read_tree_inventories(scan_dir) if entry["projectType"] != project_type
    ] + [{"projectType": project_type, **entry} for entry in inventories]
    if trees:
        out["treeInventories"] = trees
    if document.get("workspace"):
        out["workspace"] = document["workspace"]
    atomic_write_json(os.path.join(scan_dir, PROJECTS_FILE), out)


def _project_stems(projects: Dict[str, List[Dict[str, Any]]]) -> Dict[str, str]:
    """``<type>-<name>`` of every recorded project, mapped to its type: the
    stem its BOM, slices files and OpenAPI document are named with."""
    return {
        f"{project_type}-{entry['name']}": project_type
        for project_type, entries in projects.items()
        for entry in entries
    }


def classify_file(
    relative_path: str,
    is_cyclonedx=None,
    project_stems: Optional[Dict[str, str]] = None,
    workspace: Optional[bool] = None,
) -> Dict[str, Any]:
    """One ``files`` entry: role, producer and project type of a file.

    ``relative_path`` uses forward slashes and never starts with a slash.
    ``is_cyclonedx`` is the parsed document when the caller has one, used to
    tell a user's BOM apart from other JSON the directory may hold, and to
    name a BOM's producer from the tool its own ``metadata.tools`` names. The
    manifest itself is never classified; callers leave it out.
    ``project_stems`` maps the ``<type>-<name>`` stem of every project a
    per-project scan ran to its type, so the files named after a project
    (``sbom-js-services_web.cdx.json``) record the project type ``js``.
    ``workspace`` says whether the layout carries the unit level (see
    :func:`layout_place`).
    """
    entry = _classify_file(relative_path, is_cyclonedx, workspace=workspace)
    project_type = entry.get("projectType")
    if project_stems and project_type in project_stems:
        entry["projectType"] = project_stems[project_type]
    return entry


def _classify_file(
    relative_path: str, is_cyclonedx=None, workspace: Optional[bool] = None
) -> Dict[str, Any]:
    name = os.path.basename(relative_path)
    parts = relative_path.split("/")
    stem = name[: -len(".json")] if name.endswith(".json") else None
    entry: Dict[str, Any] = {"path": relative_path}
    # The layout directories carry the project on the path, read through
    # layout_place: boms/<type>/<token>/, slices/<type>/<token>/ and
    # analysis/<producer>/<type>/<token>/, with one more segment, the
    # repository, in a workspace scan. An earlier alpha's shallower
    # analysis tree (analysis/<producer>/<project>/file) keeps classifying,
    # with the project directory left to the file's own name.
    place = layout_place(relative_path, workspace=workspace)
    if parts[0] == ANALYSIS_DIR and len(parts) > 2:
        entry.update(role="raw-report", producer=parts[1])
        if place is not None:
            _, unit, layout_type, token = place
            if unit:
                entry["projectUnit"] = unit
            entry.update(projectType=layout_type, projectToken=token)
        return entry
    if place is not None and parts[0] == BOMS_DIR:
        _, unit, layout_type, token = place
        entry.update(_classify_boms_file(name, layout_type, token, is_cyclonedx))
        if unit:
            entry["projectUnit"] = unit
        return entry
    if place is not None and parts[0] == SLICES_DIR:
        _, unit, layout_type, token = place
        entry.update(_classify_slices_file(name, layout_type, token))
        if unit:
            entry["projectUnit"] = unit
        return entry
    if workspace and parts[0] == BOMS_DIR and len(parts) == 3:
        # The document that lists a whole repository's packages lies in the
        # repository's directory, above its projects.
        entry["projectUnit"] = parts[1]
    if name == FINDINGS_FILE:
        entry.update(role="findings", producer="dep-scan")
        return entry
    if name == CBOM_FILE:
        entry.update(role="cbom", producer="dep-scan")
        return entry
    if name == EXPECTATIONS_FILE:
        entry.update(role="expectations", producer="dep-scan")
        return entry
    if name == FOCUS_FILE:
        entry.update(role="focus", producer="dep-scan")
        return entry
    if name == EVIDENCE_DB_FILE or name == EVIDENCE_FILE:
        entry.update(role="evidence", producer="dep-scan")
        return entry
    if name == PROJECTS_FILE:
        entry.update(role="report", producer="dep-scan")
        return entry
    if name.endswith(".vdr.json"):
        project_type = None
        vdr_stem = name[: -len(".vdr.json")]
        if vdr_stem.startswith("sbom-"):
            project_type = _parse_bom_project_type(vdr_stem)
        if project_type:
            entry.update(role="vdr", producer="dep-scan", projectType=project_type)
        else:
            entry.update(role="vdr", producer="dep-scan")
        return entry
    if name.endswith(".csaf.json"):
        entry.update(role="csaf", producer="dep-scan")
        return entry
    if name.endswith(_CRYPTO_RECORDS_SUFFIX):
        prefix = _parse_slice_project_type(name[: -len(".crypto.json")])
        entry.update(role="raw-report", producer="atom")
        if prefix:
            entry.update(projectType=prefix)
        return entry
    if ".slices" in name and name.endswith(".json"):
        prefix = _parse_slice_project_type(name[: -len(".json")])
        producer = "dep-scan" if _LANGUAGE_REACHABLES_RE.match(name) else "cdxgen"
        if prefix:
            entry.update(role="slices", producer=producer, projectType=prefix)
        else:
            entry.update(role="slices", producer=producer)
        return entry
    if stem and stem.endswith("-openapi"):
        entry.update(role="other", producer="cdxgen", projectType=stem[: -len("-openapi")])
        return entry
    if name.endswith(".cdx.json") and stem:
        bom_stem = name[: -len(".cdx.json")]
        project_type = _parse_bom_project_type(bom_stem)
        if project_type is not None:
            producer = (
                "blint"
                if bom_stem.startswith("sbom-postbuild-")
                or _document_names_tool(is_cyclonedx, "blint")
                else "cdxgen"
            )
            entry.update(role="bom", producer=producer, projectType=project_type)
        else:
            entry.update(role="bom", producer="user")
        return entry
    if (
        name in _REPORT_FILES
        or _SARIF_FILE_RE.match(name)
        or name.startswith("cdx-audit-")
        or name.startswith("license-")
    ):
        entry.update(role="report", producer="dep-scan")
        return entry
    if name.endswith(".json") and is_cyclonedx is not None:
        # A BOM the user dropped here keeps its name and its place.
        if is_cyclonedx.get("bomFormat") == "CycloneDX":
            role = "vdr" if "vulnerabilities" in is_cyclonedx else "bom"
            entry.update(role=role, producer="user")
            return entry
    entry.update(role="other", producer="unknown")
    return entry


def walk_files(reports_dir: str) -> List[Dict[str, Any]]:
    """The files of the scan directory except the manifest, with digests.

    The scan directory is the top level of the reports directory plus the
    ``boms/``, ``slices/`` and ``analysis/`` trees, which is everything a
    scan writes. Other subdirectories are not walked: the reports directory
    can be a BOM directory the user passed, or a directory inside the
    scanned project, and hashing a source tree would be slow and would list
    files no scan wrote. Paths are relative to the directory, always with
    forward slashes, so a manifest written on any platform reads the same
    everywhere.
    """
    entries = []
    project_stems = _project_stems(read_projects(reports_dir))
    workspace = is_workspace_scan(reports_dir)
    layout_roots = tuple(
        os.path.join(reports_dir, name) for name in (ANALYSIS_DIR, BOMS_DIR, SLICES_DIR)
    )
    for root, dirs, names in os.walk(reports_dir):
        if root == reports_dir:
            dirs[:] = [name for name in dirs if os.path.join(reports_dir, name) in layout_roots]
        elif not root.startswith(layout_roots):
            dirs[:] = []
            continue
        for name in sorted(names):
            if name == MANIFEST_FILE or (root == reports_dir and name == SCAN_LOG_FILE):
                continue
            absolute = os.path.join(root, name)
            if not os.path.isfile(absolute):
                continue
            relative = os.path.relpath(absolute, reports_dir).replace(os.sep, "/")
            document = _parse_json_document(absolute) if name.endswith(".cdx.json") else None
            entry = classify_file(
                relative,
                is_cyclonedx=document,
                project_stems=project_stems,
                workspace=workspace,
            )
            try:
                entry["sha256"] = sha256_file(absolute)
                entry["size"] = os.path.getsize(absolute)
            except OSError:
                continue
            entries.append(entry)
    entries.sort(key=lambda entry: entry["path"])
    return entries


def _parse_json_document(path: str):
    """A file parsed as JSON, or None when it cannot be read or parsed.

    Only BOM documents are parsed, to name their producer from the tool the
    document itself states; a file that is not readable as JSON keeps the
    answer its name gives.
    """
    try:
        with open(path, encoding="utf-8") as fp:
            return json.load(fp)
    except (OSError, ValueError):
        return None


def gate_entries(manifest: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """What a decisions file's ``[[require]]`` entries read from a manifest:
    its stage entries followed by its analyzer entries.

    A stage entry carries a ``capabilities`` list and an analyzer entry
    names one ``capability``; the gate tells them apart by that, so one
    sequence carries both through the gate's interface. A manifest written
    before the analyzer entries existed yields its stages alone."""
    manifest = manifest or {}
    stages = [stage for stage in manifest.get("stages") or [] if isinstance(stage, dict)]
    analyzers = [entry for entry in manifest.get("analyzers") or [] if isinstance(entry, dict)]
    return [*stages, *analyzers]


def home_relative(path: Optional[str]) -> Optional[str]:
    """A path with the user's home replaced by ``~``, or the path unchanged.

    The manifest may be shared, so it never carries the home directory or
    the username behind it; the doctor's tool and database paths are the
    machine's, and this keeps them readable without identifying anyone.
    Paths outside the home are machine locations such as ``/opt``, which
    name no user and are kept as they are.
    """
    if not path:
        return path
    home = os.path.expanduser("~")
    if home != "~" and (path == home or path.startswith(home + os.sep)):
        # Forward slashes, so the manifest reads the same on every platform.
        return "~" + path[len(home) :].replace(os.sep, "/")
    return path


def _sanitize_doctor_entry(entry: Dict[str, Any]) -> Dict[str, Any]:
    sanitized = dict(entry)
    if sanitized.get("path"):
        sanitized["path"] = home_relative(str(sanitized["path"]))
    return sanitized


def recorded_path(path: str, scan_dir: str) -> str:
    """A path the manifest records for later use: relative to the scan
    directory with ``/`` separators whenever a relative path exists,
    otherwise (another drive on Windows) absolute. A project moved together
    with its scan directory, or a report run from any working directory,
    then finds the same file. A file in the scan directory is recorded
    below it even when one of the two is named through a symbolic link."""
    below = path_below(path, scan_dir)
    if below:
        return below
    absolute = os.path.abspath(path)
    try:
        relative = os.path.relpath(absolute, os.path.abspath(scan_dir))
    except ValueError:
        return absolute.replace(os.sep, "/")
    return relative.replace(os.sep, "/")


_WORKSPACE_FLAGS: Dict[Tuple[str, float], bool] = {}


def is_workspace_scan(scan_dir: str) -> bool:
    """Whether the scan that wrote ``scan_dir`` ran over a workspace: its
    projects file, or its manifest, records the repositories it ran. The
    answer is cached per directory and projects-file modification time."""
    path = os.path.join(str(scan_dir), PROJECTS_FILE)
    try:
        key = (os.path.realpath(path), os.path.getmtime(path))
    except OSError:
        key = (os.path.realpath(path), -1.0)
    cached = _WORKSPACE_FLAGS.get(key)
    if cached is not None:
        return cached
    found = bool(read_workspace(str(scan_dir)).get("repositories"))
    if not found:
        manifest = os.path.join(str(scan_dir), MANIFEST_FILE)
        document = json_load(manifest) if os.path.isfile(manifest) else None
        record = document.get("repositories") if isinstance(document, dict) else None
        found = isinstance(record, dict) and bool(record.get("repositories"))
    if len(_WORKSPACE_FLAGS) > 256:
        _WORKSPACE_FLAGS.clear()
    _WORKSPACE_FLAGS[key] = found
    return found


def composer_namespace_projects(
    scan_dir: str, bom_files: Iterable[str], aliases: Dict[str, str]
) -> Tuple[Dict, Callable, Callable]:
    """What :func:`analysis_lib.reachability.attribute_atom_usages_namespace`
    needs from a per-project scan directory: each project's path and the
    Composer namespaces its BOMs declare, keyed by ``(repository, type,
    token)``, the function that gives a record's project, and the one that
    reads the types the scanned PHP code declares from atom's usages slices.

    The scan and ``depscan store rebuild`` both call this, so their records
    agree. A scan that ran no type per project has no projects here.
    """
    from analysis_lib.evidence.adapters import as_dict, as_list
    from analysis_lib.evidence.adapters.atom import slice_role
    from analysis_lib.reachability import composer_namespaces

    recorded = read_scanned_projects(scan_dir)
    workspace = is_workspace_scan(scan_dir)

    def key_of(path) -> Optional[Tuple[str, str, str]]:
        place = layout_place(str(path or ""), scan_dir, workspace)
        return None if place is None else (place[1] or "", place[2], place[3])

    projects: Dict[Tuple[str, str, str], Tuple[str, Dict[str, set]]] = {}
    for bom_file in sorted(str(path) for path in bom_files or []) if recorded else []:
        # The caller's paths are relative to the working directory, while a
        # record's source is relative to the scan directory.
        key = key_of(os.path.abspath(bom_file))
        if key is None:
            continue
        try:
            document = json_load(bom_file)
        except (OSError, ValueError, RecursionError):
            continue
        if not isinstance(document, dict):
            continue
        unit, project_type, token = key
        entry = next(
            (
                entry
                for entry in recorded.get(project_type) or []
                if entry["name"] == token and (entry.get("unit") or "") == unit
            ),
            {},
        )
        # The run for the files outside every project is not a project.
        if entry.get("kind") == "outside-projects":
            continue
        relative = entry.get("path", token)
        label = "at the scan root" if relative == "." else relative
        namespaces = projects.setdefault(key, (label, {}))[1]
        for name, purls in composer_namespaces(document, aliases).items():
            namespaces.setdefault(name, set()).update(purls)

    def declared_types() -> List[Tuple[str, str, str]]:
        found = []
        for directory, _subdirs, names in os.walk(os.path.join(scan_dir, SLICES_DIR)):
            for name in sorted(names):
                path = os.path.join(directory, name)
                key = key_of(os.path.abspath(path))
                if key is None or key[1] != "php" or slice_role(name) != "usages":
                    continue
                try:
                    document = json_load(path)
                except (OSError, ValueError, RecursionError):
                    continue
                for entry in as_list(as_dict(document).get("userDefinedTypes")):
                    kind = entry.get("name") if isinstance(entry, dict) else None
                    if isinstance(kind, str) and kind:
                        found.append((key[0], str(entry.get("fileName") or ""), kind))
        return found

    return projects, lambda record: key_of(record.source), declared_types


def composer_documents_of(scan_dir: str, bom_files: Iterable[str]) -> Callable:
    """The function that gives the BOM documents of a record's own project,
    for :func:`analysis_lib.reachability.attribute_php_registrations`: every
    BOM of a scan that did not run the record's type per project, else the
    BOMs of its project alone, which is none when that project's BOM is
    missing or unreadable. The scan and ``depscan store rebuild`` both call
    this."""
    per_project = read_scanned_projects(scan_dir)
    workspace = is_workspace_scan(scan_dir)

    def key_of(path) -> Optional[Tuple[str, str, str]]:
        place = layout_place(str(path or ""), scan_dir, workspace)
        return None if place is None else (place[1] or "", place[2], place[3])

    every: List[dict] = []
    by_project: Dict[Tuple[str, str, str], List[dict]] = {}
    for bom_file in sorted(str(path) for path in bom_files or []):
        try:
            document = json_load(bom_file)
        except (OSError, ValueError, RecursionError):
            continue
        if not isinstance(document, dict):
            continue
        every.append(document)
        key = key_of(os.path.abspath(bom_file))
        if key is not None:
            by_project.setdefault(key, []).append(document)

    def documents_of(record) -> List[dict]:
        key = key_of(record.source)
        if key is None or key[1] not in per_project:
            return every
        return by_project.get(key, [])

    return documents_of


def layout_place(path: str, scan_dir: Optional[str] = None, workspace: Optional[bool] = None):
    """The ``(layout directory, unit, project type, token)`` a file's place
    in the layout names, or None for a file outside the three layout
    directories.

    ``boms/<type>/<token>/`` and ``slices/<type>/<token>/`` name the project
    in their second and third segments, ``analysis/<producer>/<type>/<token>/``
    in its third and fourth. A scan of a workspace holds one more level, the
    repository the project belongs to: ``boms/<unit>/<type>/<token>/``,
    ``slices/<unit>/<type>/<token>/`` and
    ``analysis/<producer>/<unit>/<type>/<token>/``, and the unit segment is
    then the second (or third) one. The unit is None for the layout without
    it, which is every scan of a tree that is one repository or no
    repository.

    Whether the layout has the unit level is ``workspace`` when the caller
    knows it, else what ``scan_dir``'s own records say
    (:func:`is_workspace_scan`); only a caller with neither falls back to
    reading it from the path's depth. A relative path is read as relative
    to the scan directory; an absolute one is made relative to ``scan_dir``
    first, so a directory above the scan directory that happens to be
    called ``boms`` or ``analysis`` never reads as the layout.
    """
    text = str(path)
    if os.path.isabs(text):
        if not scan_dir:
            return None
        text = recorded_path(text, scan_dir)
        if os.path.isabs(text) or text.startswith("../") or text == "..":
            return None
    parts = [part for part in text.replace("\\", "/").split("/") if part]
    if not parts:
        return None
    if workspace is None and scan_dir:
        workspace = is_workspace_scan(scan_dir)
    if parts[0] in (BOMS_DIR, SLICES_DIR):
        head, rest = parts[0], parts[1:]
    elif parts[0] == ANALYSIS_DIR and len(parts) > 2:
        head, rest = parts[0], parts[2:]
    else:
        return None
    # ``rest`` is ``[<unit>,] <type>, <token>, <file>...``.
    if workspace is None:
        workspace = len(rest) >= 4
    if workspace:
        if len(rest) >= 4:
            return head, rest[0], rest[1], rest[2]
        return None
    if len(rest) >= 3:
        return head, None, rest[0], rest[1]
    return None


def source_root_entry(options: Dict[str, Any], scan_dir: str) -> Optional[str]:
    """The scanned source directory as the manifest's ``sourceRoot``
    records it (see :func:`recorded_path`), or None when the scan read a
    BOM, a BOM directory, a purl or an image instead of a directory.

    A scan directory named through a symbolic link gets a spelling that
    leads to the source from the link and from the directory it points at,
    when one does."""
    if any(options.get(key) for key in ("bom", "bom_dir", "search_purl")):
        return None
    source = options.get("src_dir") or "."
    if not os.path.isdir(str(source)):
        return None
    source, scan_dir = str(source), str(scan_dir)
    real_source, real_scan = os.path.realpath(source), os.path.realpath(scan_dir)
    typed = recorded_path(source, scan_dir)

    def leads_there(recorded: str, start: str) -> bool:
        joined = os.path.normpath(os.path.join(os.path.abspath(start), recorded))
        return os.path.realpath(joined) == real_source

    if leads_there(typed, real_scan):
        return typed
    real = recorded_path(real_source, real_scan)
    return real if leads_there(real, scan_dir) else typed


class ScanDirectory:
    """The manifest builder one scan fills in as its stages run."""

    def __init__(
        self,
        reports_dir: str,
        *,
        depscan_version: str,
        doctor_report: Optional[DoctorReport] = None,
    ):
        self.reports_dir = reports_dir
        self.depscan_version = depscan_version
        self.doctor_report = doctor_report
        self.started_utc = _utcnow()
        self.stages: List[Dict[str, Any]] = []
        #: The analyzer entries the stages appended, in the order the
        #: analyzers ran or were asked for; the manifest lists them under
        #: ``analyzers``.
        self.analyzers: List[Dict[str, Any]] = []
        #: The decisions record the manifest carries: which decisions file
        #: was read, with its digest, or None when none was.
        self.decisions_record: Optional[Dict[str, Any]] = None
        #: The focus rule table the scan used (see depscan.lib.focus.rules_record).
        self.focus_rules_record: Optional[Dict[str, Any]] = None
        #: The workspace record the manifest carries for a scan of a tree
        #: that holds several git repositories: the units, the duplicates
        #: with the unit each repeats, and the excluded directories with
        #: their reasons. None for every other scan.
        self.repositories_record: Optional[Dict[str, Any]] = None

    def record_stage(
        self,
        name: str,
        status: str,
        *,
        project_type: Optional[str] = None,
        reason: Optional[str] = None,
        capabilities: Optional[List[str]] = None,
        analyzers: Optional[List[Dict[str, Any]]] = None,
        outputs: Optional[List[Dict[str, Any]]] = None,
        notAssessed: Optional[List[str]] = None,
        analyzer: Optional[str] = None,
        inventoryFailure: Optional[str] = None,
        searchableComponents: Optional[int] = None,
    ) -> None:
        """Append one stage entry, in the order the stages ran.

        ``analyzer`` names the analyzer whose manifest entry the stage's
        status, reason and notAssessed lines restate; a reader of the
        ``analyzers`` entries skips them, so nothing is counted twice."""
        entry: Dict[str, Any] = {
            "name": name,
            "status": status,
            "capabilities": list(capabilities or []),
        }
        if project_type:
            entry["projectType"] = project_type
        if analyzer:
            entry["analyzer"] = analyzer
        if reason:
            entry["reason"] = reason
        if analyzers is not None:
            entry["analyzers"] = analyzers
        if outputs is not None:
            entry["outputs"] = outputs
        if inventoryFailure:
            entry["inventoryFailure"] = inventoryFailure
        if searchableComponents is not None:
            entry["searchableComponents"] = searchableComponents
        if notAssessed:
            entry["notAssessed"] = list(notAssessed)
        self.stages.append(entry)

    def record_analyzer(self, entry: Dict[str, Any]) -> None:
        """Append one analyzer entry, in the order the analyzers ran.

        Every analyzer that ran or was asked for one project type carries
        one entry: its status (``completed``, ``not-assessed``,
        ``not-applicable`` or ``failed``), the reason it did not complete,
        the caveats its adapter reported, and the record and finding counts
        the pipeline knows. ``not-applicable`` means the analyzer does not
        apply to this target and is never counted as assessed. The entry is
        kept as given, not copied: the pipeline completes an entry in place
        when a later stage learns more about the same run.
        """
        self.analyzers.append(entry)

    def build(
        self,
        *,
        options: Dict[str, Any],
        database_flavor: Optional[str],
        shards_used: List[str],
        database_coverage=None,
    ) -> Dict[str, Any]:
        """Assemble the manifest document.

        The file walk happens here, at write time, so the ``files`` list
        names exactly the files that exist. ``database_coverage`` is the
        scan's analysis_lib.dbcoverage.DatabaseCoverage record; its two
        lists, the uncovered purl types and the stale shards, are separate
        conditions and stay separate keys.
        """
        manifest: Dict[str, Any] = {
            "layoutVersion": LAYOUT_VERSION,
            "depscanVersion": self.depscan_version,
            "startUtc": self.started_utc,
            "endUtc": _utcnow(),
            "inputs": input_entries(options),
            "stages": self.stages,
            "options": redact_options(options),
            "files": walk_files(self.reports_dir),
            "database": {
                "vulnerabilityDatabase": {},
                "flavorUsed": database_flavor,
                "shardsUsed": list(shards_used or []),
            },
        }
        # Written even when empty, so a manifest of this version is told
        # apart from one written before the entries existed.
        manifest["analyzers"] = [dict(entry) for entry in self.analyzers]
        if database_coverage is not None:
            manifest["database"]["coverage"] = database_coverage.to_manifest()
        if self.doctor_report is not None:
            report_doc = self.doctor_report.to_dict()
            manifest["tools"] = [_sanitize_doctor_entry(tool) for tool in report_doc["tools"]]
            manifest["platform"] = report_doc["platform"]
            manifest["capabilities"] = report_doc["capabilities"]
            database = dict(report_doc["data"]["vulnerabilityDatabase"])
            database["directory"] = home_relative(database.get("directory"))
            manifest["database"]["vulnerabilityDatabase"] = database
        source_root = source_root_entry(options, self.reports_dir)
        if source_root is not None:
            manifest["sourceRoot"] = source_root
        # Written whether or not a file was read, so a scan that read none
        # says so and is told apart from a manifest older than the key.
        manifest["decisions"] = self.decisions_record
        if self.focus_rules_record is not None:
            manifest["focusRules"] = self.focus_rules_record
        if self.repositories_record is not None:
            manifest["repositories"] = self.repositories_record
        # The handle names the document as written, so it is computed last,
        # over everything else the manifest holds.
        manifest[handles.MANIFEST_HANDLE_FIELD] = handles.scan_handle(manifest)
        return manifest


def atomic_write_json(path: str, document: Any) -> None:
    """Write a JSON document through a temporary file and a rename.

    A reader of ``path`` therefore sees either the previous content or the
    complete new one, never a half-written document.
    """
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=directory,
        prefix=os.path.basename(path) + ".",
        suffix=".tmp",
        delete=False,
    )
    try:
        with tmp as fp:
            json.dump(document, fp, indent=2)
            fp.write("\n")
        os.replace(tmp.name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp.name)
        raise


def write_manifest(scan_dir: ScanDirectory, manifest: Dict[str, Any]) -> None:
    """Write the manifest into the scan directory, last of every file."""
    atomic_write_json(os.path.join(scan_dir.reports_dir, MANIFEST_FILE), manifest)


def build_findings(
    vuln_findings: List[Dict[str, Any]],
    converters: Iterable[str] = (),
    evidence_records: Optional[Iterable[Any]] = None,
    grading_rules: Optional[Any] = None,
    converter_kwargs: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Build the findings list of ``depscan.findings.json`` without writing
    it, one document per finding.

    ``vuln_findings`` are the documents the analysis built from the
    vulnerability and malware matches; they are copied as they stand.
    ``converters`` names the analyzers whose findings are built here from
    the evidence records, in the given order; each name is a registry
    entry with a findings converter (blint's binary-hardening findings,
    cdx-audit's supply-chain findings). ``grading_rules`` grades those
    findings: the registry entry that grades a finding's category declares
    the axes it can fill and the evidence kinds they are read from, and a
    finding that carries no block yet takes the one its own records and the
    rule table give it (an informational finding, such as a boundary
    inventory entry, takes none). The vulnerability findings arrive graded
    from the matching stage and are not graded again. The caller applies the triage
    decisions and the baseline to the returned documents before they are
    written, so a decisions file runs on plain finding documents the same
    way in the scan, in ``depscan report`` and in the server tools.
    """

    def _document(finding):
        return finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)

    findings: List[Any] = [_document(finding) for finding in vuln_findings or []]
    records = list(evidence_records or [])
    converted: List[Any] = []
    for name in converters:
        spec = analyzers_lib.default().by_name(name)
        convert = analyzers_lib.import_findings_converter(spec) if spec else None
        if convert is None:
            continue
        kwargs = (converter_kwargs or {}).get(name) or {}
        converted.extend(_document(finding) for finding in convert(records, **kwargs))
    if grading_rules is not None:
        from analysis_lib.findings.exploitability import assess_finding_axes

        for finding in converted:
            if finding.get("exploitability"):
                continue
            spec = analyzers_lib.default().grader_for(str(finding.get("category") or ""))
            assessment = (
                assess_finding_axes(finding, spec, grading_rules, records) if spec else None
            )
            if assessment is not None:
                finding["exploitability"] = assessment.to_dict()
    findings.extend(converted)
    for finding in findings:
        components = finding.get("components")
        if components:
            finding["component_handles"] = handles.component_handles(components)
    return findings


def write_findings(
    reports_dir: str,
    findings: Optional[List[Dict[str, Any]]] = None,
):
    """Write ``depscan.findings.json`` from the findings of the scan.

    A scan with no findings writes the file with an empty findings array,
    so a reader can tell an assessed-empty scan from a directory nobody
    scanned. ``findings`` passes finding documents built by
    :func:`build_findings` in, for a caller that applied decisions to them
    before the write.
    Returns the document written.
    """
    document = {"findings": findings or []}
    atomic_write_json(os.path.join(reports_dir, FINDINGS_FILE), document)
    return document


#: The files a scan, or a tool it runs, writes at the top of its reports
#: directory, as patterns. BOM files (``*.cdx.json``) are apart, because in a
#: BOM directory scan they are the input.
_WRITTEN_FILES = (
    "depscan*",
    "scan.log",
    "evidence.*",
    "csaf*",
    "*.csaf.json",
    "*.vdr.json",
    "*.introspection.json",
    "*.introspection.md",
    "*.slices*.json",
    "*-openapi.json",
    "findings.json",
    "reviews.json",
    "analysis-coverage.json",
    "binary-facts.json",
    "*-memory-safety.json",
    "rusi.json",
    "golem.json",
    "kosi.json",
    "dotnet-dataflows.json",
    "dotnet-methods.json",
    "dotnet-crypto.json",
    "cdx-audit-*",
    "flowsummary-*",
    "*.atom",
)

#: The directories a scan and the MCP server write into below the reports
#: directory. ``binaries`` holds blint's review of a multi project scan.
_WRITTEN_DIRS = (ANALYSIS_DIR, BOMS_DIR, SLICES_DIR, "binaries", "mcp")

_WRITTEN_NAMES = (*_WRITTEN_FILES, *_WRITTEN_DIRS)


def _matches(name: str, patterns) -> bool:
    # Case is folded because macOS and Windows file systems ignore it.
    folded = name.lower()
    return any(fnmatch.fnmatch(folded, pattern.lower()) for pattern in patterns)


def _below(path: str, root: str) -> bool:
    """Whether the real path of ``path`` is ``root``, a real path, or below it."""
    resolved = os.path.normcase(os.path.realpath(path))
    root = os.path.normcase(root)
    return resolved == root or resolved.startswith(root.rstrip(os.sep) + os.sep)


def leaves_source(reports_dir: str, source_dir: str) -> bool:
    """Whether ``reports_dir``, as given, lies below ``source_dir`` while its
    real path does not.

    A project can carry a link as its reports directory, or as a parent of it,
    and every report would follow it. Links above ``source_dir``, such as
    ``/tmp`` on macOS, are not the project's and do not count.
    """
    root = os.path.realpath(source_dir)
    ancestor = os.path.abspath(reports_dir)
    inside = False
    while not inside:
        parent = os.path.dirname(ancestor)
        if parent == ancestor:
            break
        ancestor = parent
        inside = os.path.normcase(os.path.realpath(ancestor)) == os.path.normcase(root)
        if not inside:
            with contextlib.suppress(OSError):
                inside = os.path.samefile(ancestor, root)
    return inside and not _below(reports_dir, root)


def linked_outputs(
    reports_dir: str, holds_input: bool, extra_names: Iterable[str] = ()
) -> List[str]:
    """The paths in ``reports_dir`` that a scan writes and that are links to a
    place outside it, relative to it.

    The default reports directory sits in the scanned project, which could
    bring such links along and have the scan overwrite any file its user can.
    The directories a scan writes into are checked at any depth.
    ``holds_input`` says that the directory is the scanned BOM directory, whose
    BOM files are only read. ``extra_names`` adds names at the top, such as
    the custom report's.
    """
    from depscan.lib.workspace import is_link

    extra = set(extra_names)
    patterns = _WRITTEN_NAMES if holds_input else (*_WRITTEN_NAMES, "*.cdx.json")
    default_vdr = os.getenv("DEPSCAN_DEFAULT_VDR_FILE")
    if default_vdr:
        extra.add(os.path.basename(default_vdr))
    try:
        names = sorted(os.listdir(reports_dir))
    except OSError:
        return []
    root = os.path.realpath(reports_dir)
    linked: List[str] = []
    pending: List[str] = []
    for name in names:
        if not (name in extra or _matches(name, patterns)):
            continue
        path = os.path.join(reports_dir, name)
        if is_link(path) and not _below(path, root):
            linked.append(name)
        elif _matches(name, _WRITTEN_DIRS) and os.path.isdir(path):
            pending.append(path)
    seen: Set[str] = set()
    while pending:
        directory = pending.pop()
        real = os.path.realpath(directory)
        if real in seen:
            continue
        seen.add(real)
        try:
            entries = os.listdir(directory)
        except OSError:
            continue
        for name in entries:
            path = os.path.join(directory, name)
            link = is_link(path)
            if link and not _below(path, root):
                if not (holds_input and name.endswith(".cdx.json") and not os.path.isdir(path)):
                    linked.append(os.path.relpath(path, reports_dir).replace(os.sep, "/"))
            elif os.path.isdir(path):
                # A link that stays inside is followed here, once.
                pending.append(path)
    return sorted(linked)


def output_path(reports_dir: str, relative: str) -> str:
    """The file a manifest output names, joined under ``reports_dir``.

    Manifest outputs are scan-directory-relative paths with ``/``
    separators. One that resolves outside the scan directory (a ``..``
    segment, or a symlink that leads out) raises ValueError naming it, so a
    hand-edited or hostile manifest cannot make a reader open a file
    elsewhere.
    """
    path = os.path.join(str(reports_dir), *str(relative).split("/"))
    root = os.path.realpath(str(reports_dir))
    resolved = os.path.realpath(path)
    if resolved != root and not resolved.startswith(root.rstrip(os.sep) + os.sep):
        raise ValueError(
            f"The manifest output '{relative}' resolves outside the scan "
            f"directory '{reports_dir}'."
        )
    return path


#: The check the shared readers run on a file as they open it, set for the
#: duration of one request by a server that answers other clients. None, the
#: command line's case, reads files as they are.
_READ_CONFINE: contextvars.ContextVar[Optional[Callable[[str], str]]] = contextvars.ContextVar(
    "depscan_read_confine", default=None
)

#: Set while a real scan runs inside a request: the tree it scans is one the
#: scan fetched itself, which may lie outside the roots (a git checkout).
_SCANNING_TARGET: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "depscan_scanning_target", default=False
)


class FileSwappedError(ValueError):
    """The file that was opened is not the file its path names now."""


@contextlib.contextmanager
def confined_reads(confine: Optional[Callable[[str], str]]):
    """Run a block with ``confine`` checking every file the shared readers
    open. ``confine`` returns the real path of a path it allows and raises
    :class:`ValueError` for one it does not."""
    token = _READ_CONFINE.set(confine)
    try:
        yield
    finally:
        _READ_CONFINE.reset(token)


@contextlib.contextmanager
def scanning_target():
    """Mark the block as a real scan, see :func:`scanning`."""
    token = _SCANNING_TARGET.set(True)
    try:
        yield
    finally:
        _SCANNING_TARGET.reset(token)


def scanning() -> bool:
    """Whether a real scan is running inside this request."""
    return _SCANNING_TARGET.get()


def read_confine() -> Optional[Callable[[str], str]]:
    """The check of the request being served, or None."""
    return _READ_CONFINE.get()


def check_read(path: str) -> None:
    """Run the request's check on ``path``, for a reader that cannot open
    through :func:`open_confined` (SQLite opens a store by its name)."""
    confine = _READ_CONFINE.get()
    if confine is not None:
        confine(path)


def open_confined(path: str, mode: str = "r"):
    """Open ``path`` for reading, as text in UTF-8 unless ``mode`` is binary.

    Under :func:`confined_reads` the handle is checked after it is open: the
    real path of ``path`` must be allowed, and must name the very file the
    handle holds (the same device and inode). A link swapped in before the
    open is therefore refused or harmless, and everything read afterwards
    comes from the checked handle.
    """
    handle = open(path, mode, encoding=None if "b" in mode else "utf-8")
    confine = _READ_CONFINE.get()
    if confine is None:
        return handle
    try:
        resolved = confine(path)
        opened = os.fstat(handle.fileno())
        named = os.stat(resolved)
        if (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino):
            raise FileSwappedError(f"refusing {path}: the file changed while it was being opened")
    except BaseException:
        handle.close()
        raise
    return handle


def load_json(path: str) -> Any:
    """``json_load``, through :func:`open_confined` under a confined request.
    A file that cannot be read or parsed gives ``{}`` in both cases; a
    refused one raises."""
    if _READ_CONFINE.get() is None:
        return json_load(path)
    try:
        with open_confined(path) as handle:
            return json.load(handle)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}


def read_manifest(reports_dir: str) -> Optional[Dict[str, Any]]:
    """The manifest of a scan directory, or None when there is none.

    A manifest that exists but cannot be parsed raises, because a reader
    must not fall back to the older layout and present a broken directory
    as a valid scan.
    """
    path = os.path.join(str(reports_dir), MANIFEST_FILE)
    if not os.path.isfile(path):
        return None
    document = load_json(path)
    if not isinstance(document, dict):
        raise ValueError(f"The manifest at '{path}' is not a JSON object.")
    return document


def read_findings(reports_dir: str) -> Optional[Dict[str, Any]]:
    """The findings document of a scan directory, or None when absent.

    A file that exists but is not valid JSON raises: the error names the
    file and the parse failure, because a corrupted findings document must
    never read back as a scan with no findings.
    """
    path = os.path.join(str(reports_dir), FINDINGS_FILE)
    if not os.path.isfile(path):
        return None
    try:
        with open_confined(path) as fp:
            document = json.load(fp)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"The findings file at '{path}' is unreadable: it is not valid JSON ({exc})."
        ) from exc
    if not isinstance(document, dict):
        raise ValueError(f"The findings file at '{path}' is not a JSON object.")
    return document


def matching_completed_types(manifest: Dict[str, Any]) -> List[str]:
    """The project types whose matching stage completed, in scan order.

    This is what lets a manifest-backed type with no VDR file load as a
    result with no vulnerabilities: its matching stage ran and found
    nothing. A type whose matching stage was skipped, failed or never
    recorded must not load as clean.
    """
    types: List[str] = []
    for stage in manifest.get("stages") or []:
        if stage.get("name") != "matching" or stage.get("status") != "completed":
            continue
        project_type = stage.get("projectType")
        if project_type and project_type not in types:
            types.append(project_type)
    return types


def analysis_without_packages(manifest: Dict[str, Any]) -> bool:
    """Whether the scan had no packages to match but analysed its tree.

    A C or C++ tree with no package manifest (or one with only files no
    inventory reads) skips inventory and matching for every type, while the
    memory-safety stage still reads its sources. Such a scan loads with no
    type results, so its findings and posture can be reported; it never
    loads as a clean vulnerability result, because no type is listed as
    assessed. A failed inventory, or a scan whose only completed stages are
    setup and rendering, does not qualify.
    """
    stages = [stage for stage in manifest.get("stages") or [] if isinstance(stage, dict)]
    inventory = [stage for stage in stages if stage.get("name") == "inventory"]
    if not inventory or any(stage.get("status") != "skipped" for stage in inventory):
        return False
    return any(
        stage.get("name") == "memory-safety" and stage.get("status") == "completed"
        for stage in stages
    )


#: The schema objects the documentation documents as field tables, in page
#: order. The top-level manifest fields come first.
_DOCUMENTED_DEFS = ("input", "database", "stage", "analyzer", "stageOutput", "file")


def _mdx_safe(text: str) -> str:
    """Escape angle brackets outside code spans, so the markdown tables can
    be embedded in the MDX documentation page, which parses ``<redacted>``
    as a JSX element otherwise."""
    parts = text.split("`")
    for index in range(0, len(parts), 2):
        parts[index] = parts[index].replace("<", "&lt;").replace(">", "&gt;")
    return "`".join(parts)


def _field_table(properties: Dict[str, Any]) -> List[str]:
    """One markdown table of field names and descriptions, from the schema."""
    lines = ["| Field | What it holds |", "| --- | --- |"]
    for name, spec in properties.items():
        description = str(spec.get("description") or "").strip()
        lines.append(f"| `{name}` | {_mdx_safe(description)} |")
    return lines


def manifest_fields_markdown() -> str:
    """The manifest schema's fields as the markdown tables the docs embed.

    The documentation page carries the output of this function, so the
    published tables cannot drift from the schema.
    """
    from analysis_lib.findings.schemas import load_schema

    schema = load_schema("depscan-manifest")
    lines = ["### Manifest fields", ""]
    lines += _field_table(schema["properties"])
    for def_name in _DOCUMENTED_DEFS:
        definition = schema["$defs"][def_name]
        lines += ["", f"### {def_name} fields", ""]
        lines += _field_table(definition["properties"])
    return "\n".join(lines)


def project_types(manifest: Dict[str, Any]) -> List[str]:
    """The project types the manifest recorded, in the order they ran."""
    types = []
    for stage in manifest.get("stages") or []:
        project_type = stage.get("projectType")
        if project_type and project_type not in types:
            types.append(project_type)
    return types


def stage_outputs(manifest: Dict[str, Any], name: str, status: str = "completed") -> List[Any]:
    """The (project type, file path) pairs a completed stage recorded with
    the given output status.

    The inventory stage records the BOM document it settled on and the vdr
    stage records the VDR it wrote, which maps each file to the project type
    that produced it; the file name alone does not always carry the type.
    """
    outputs = []
    for stage in manifest.get("stages") or []:
        if stage.get("name") != name or stage.get("status") != "completed":
            continue
        for output in stage.get("outputs") or []:
            if output.get("file") and output.get("status") == status:
                outputs.append((stage.get("projectType"), output["file"]))
    return outputs
