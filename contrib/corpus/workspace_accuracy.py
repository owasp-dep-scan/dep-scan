"""The workspace accuracy checks: the BOM, the evidence precision and the
evidence recall of a workspace scan, scored from code rather than quoted.

Three commands over one workspace scan directory and the workspace it
scanned. The store is read as data here (the question corpus is the piece
that must travel through the MCP server); every lockfile is read by the
small independent readers in this module, never by cdxgen, so a wrong BOM
cannot agree with its own input.

- ``bom``: for every npm, pnpm, pip/uv, go and cargo project of the units
  named, the purls the project's lockfile or manifest pins, read here,
  against the purls the project's BOM carries: missing and extra per
  project, and the share of projects whose BOM names every pinned purl.
- ``precision``: a seeded sample of located occurrences per language; for
  each, the workspace file's line is opened and must import, require or
  call the package or one of its module names. The share that does, and
  every miss, is the answer.
- ``recall``: for the js and python projects of one unit, the declared
  direct dependencies whose import or require appears in the project's
  tracked, non-fixture sources, read here, against those with located
  evidence in the scan's store.
"""

import argparse
import json
import os
import random
import re
import sys
from typing import Set
from collections import defaultdict
from pathlib import Path

from depscan.lib import scan_directory


def _scan_paths(scan_dir: Path):
    """The scan directory's manifest and the absolute paths it names."""
    manifest = scan_directory.read_manifest(str(scan_dir))
    if manifest is None:
        raise SystemExit(f"'{scan_dir}' carries no manifest; scan the workspace first")
    return manifest


def _projects_of(scan_dir: Path, manifest, units, project_types):
    """The scanned (non-fixture) projects of the named units and types,
    from the projects file, with their BOM paths."""
    recorded = scan_directory.read_projects(str(scan_dir))
    out = []
    for project_type, entries in sorted(recorded.items()):
        if project_types and project_type not in project_types:
            continue
        for entry in entries:
            unit = entry.get("unit")
            if units and unit not in units:
                continue
            if entry.get("scope") == "fixture" and not entry.get("boms"):
                continue
            if not entry.get("assessed", True):
                continue
            boms = [
                str(scan_dir.joinpath(*name.split("/")))
                for name in entry.get("boms") or []
                if isinstance(name, str)
            ]
            out.append(
                {
                    "unit": unit,
                    "projectType": project_type,
                    "token": entry["name"],
                    "path": entry["path"],
                    "bom": boms[0] if boms else None,
                }
            )
    del manifest
    return out


def _bom_purls(bom_path: Path):
    """The distinct purls of one BOM document, or an empty set when the BOM
    is missing or unreadable."""
    try:
        document = json.loads(bom_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    purls = set()
    for component in document.get("components") or []:
        purl = component.get("purl")
        if isinstance(purl, str) and purl:
            purls.add(purl)
    metadata = document.get("metadata") or {}
    root = metadata.get("component") or {}
    purl = root.get("purl")
    if isinstance(purl, str) and purl:
        purls.add(purl)
    return purls


def _norm_purl(purl: str) -> str:
    """A purl reduced to type, name and version, with the npm scope
    spellings (%40 and @) folded together, so a lockfile purl and a BOM
    purl for one package meet."""
    match = re.match(r"^pkg:([^/@]+)/(.*?)(\?.*)?$", purl)
    if not match:
        return purl
    eco, remainder = match.group(1), match.group(2)
    remainder = remainder.split("#", 1)[0].rstrip("/").replace("%40", "@")
    # The version starts at the last @: an npm scope carries one before it.
    name, _sep, version = remainder.rpartition("@")
    if eco in ("npm", "golang"):
        # cdxgen spells npm scopes and go module paths lower case; the
        # comparison follows that spelling, which is the one the module
        # proxy protocol treats as canonical for resolution.
        name = name.lower()
    return f"pkg:{eco}/{name}@{version}"


# --- the independent lockfile readers ---------------------------------------


def _npm_lockfile_purls(path: Path):
    """The purls of a package-lock.json v2/v3 ``packages`` map, root
    entry included as none."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    purls = set()
    for key, entry in (document.get("packages") or {}).items():
        if not isinstance(entry, dict):
            continue
        if key == "":
            # The root package is a purl the lockfile holds: cdxgen writes
            # it into the BOM as the project's own component.
            name = entry.get("name")
            version = entry.get("version")
            if isinstance(name, str) and name and isinstance(version, str):
                purls.add(
                    f"pkg:npm/{name.replace('@', '%40', 1) if name.startswith('@') else name}@{version}"
                )
            continue
        name = key[len("node_modules/") :]
        version = entry.get("version")
        if name and isinstance(version, str):
            purls.add(f"pkg:npm/{name.replace('@', '%40', 1) if name.startswith('@') else name}@{version}")
    return purls


def _pnpm_lockfile_purls(path: Path):
    """The purls of a pnpm-lock.yaml ``packages`` section, by a line scan:
    entries read ``'@scope/name@version':`` or ``name@version:``, with the
    integrity line ``resolution:`` beside them."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    purls = set()
    in_packages = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if not line[0].isspace():
            in_packages = stripped.startswith("packages:")
            continue
        if not in_packages:
            continue
        scoped = re.match(r"^'?'?(@[^:@]+/[^:@]+)@([^:']+?)'?(?::|$)", stripped)
        plain = re.match(r"^'?'?([^:@']+@[0-9][^:']*?)'?(?::|$)", stripped)
        if scoped:
            # The scoped spelling splits at the version: the group already
            # holds the name and the version apart.
            name, version = scoped.group(1), scoped.group(2)
        elif plain:
            name, _sep, version = plain.group(1).rpartition("@")
        else:
            continue
        if name and version:
            purls.add(
                f"pkg:npm/{name.replace('@', '%40', 1) if name.startswith('@') else name}@{version}"
            )
    return purls


def _requirements_purls(path: Path):
    """The purls of a requirements.txt: ``name==version`` pins, comments
    and options skipped."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    purls = set()
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "-")):
            continue
        name, sep, version = stripped.partition("==")
        if sep:
            name = name.strip().split("[", 1)[0]
            purls.add(f"pkg:pypi/{name.strip().lower()}@{version.strip().lower()}")
    return purls


def _uv_lockfile_purls(path: Path):
    """The purls of a uv.lock: the ``[[package]]`` name and version pairs,
    by a line scan that avoids a toml dependency in the scorer."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    purls = set()
    name = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[[package]]"):
            name = None
        elif stripped.startswith("name = ") and name is None:
            name = stripped.split("=", 1)[1].strip().strip('"')
        elif stripped.startswith("version = ") and name:
            version = stripped.split("=", 1)[1].strip().strip('"')
            purls.add(f"pkg:pypi/{name.lower()}@{version.lower()}")
            name = None
    return purls


def _gomod_purls(path: Path):
    """The purls of a go.mod: the module path and the require pairs, the
    replaced modules at their replacement."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    purls = set()
    in_block = False
    replacements = {}
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("replace ("):
            in_block = True
            continue
        if in_block:
            if stripped == ")":
                in_block = False
            else:
                parts = stripped.split()
                if len(parts) >= 4:
                    replacements[parts[0]] = (parts[2], parts[3])
            continue
        if stripped.startswith("replace "):
            parts = stripped.split()
            if len(parts) >= 4:
                replacements[parts[1]] = (parts[2], parts[3])
    def add(path_name, version):
        version = version.strip('"')
        if path_name and version:
            purls.add(f"pkg:golang/{path_name}@{version}")

    for line in text.splitlines():
        stripped = line.strip()
        matched = re.match(r"^require\s+(\S+)\s+(\S+)(?:\s+//.*)?$", stripped)
        if matched:
            path_name, version = matched.group(1), matched.group(2)
            if path_name in replacements:
                path_name, version = replacements[path_name]
            add(path_name, version)

    # The parenthesised require block.
    block = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == "require (":
            block = True
            continue
        if block:
            if stripped == ")":
                block = False
            elif stripped and not stripped.startswith("//"):
                parts = stripped.split()
                if len(parts) >= 2:
                    path_name, version = parts[0], parts[1]
                    if path_name in replacements:
                        path_name, version = replacements[path_name]
                    add(path_name, version)
    return purls


def _cargo_lockfile_purls(path: Path):
    """The purls of a Cargo.lock ``[[package]]`` name/version pairs."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    purls = set()
    name = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == "[[package]]":
            name = None
        elif stripped.startswith("name = ") and name is None:
            name = stripped.split("=", 1)[1].strip().strip('"')
        elif stripped.startswith("version = ") and name:
            version = stripped.split("=", 1)[1].strip().strip('"')
            purls.add(f"pkg:cargo/{name}@{version}")
            name = None
    return purls


#: The lockfile reader of each project type: the manifest and lockfile
#: names a project may pin its packages with, tried in order.
LOCKFILE_READERS = {
    "js": (
        ("package-lock.json", _npm_lockfile_purls),
        ("pnpm-lock.yaml", _pnpm_lockfile_purls),
    ),
    "python": (
        ("requirements.txt", _requirements_purls),
        ("uv.lock", _uv_lockfile_purls),
    ),
    "go": (("go.mod", _gomod_purls),),
    "rust": (("Cargo.lock", _cargo_lockfile_purls),),
}


def score_boms(scan_dir: Path, workspace: Path, units, project_types):
    """Every named project's lockfile purls against its BOM's purls."""
    projects = _projects_of(scan_dir, None, units, project_types)
    rows = []
    for project in projects:
        readers = LOCKFILE_READERS.get(project["projectType"], ())
        root = workspace.joinpath(*project["path"].split("/"))
        expected = None
        used = None
        for name, reader in readers:
            candidate = root / name
            if candidate.is_file():
                expected = reader(candidate)
                used = name
                if expected:
                    break
        if expected is None:
            rows.append(
                {
                    **project,
                    "lockfile": None,
                    "pinned": None,
                    "missing": None,
                    "extra": None,
                    "note": "no lockfile this scorer reads; the BOM is not assessed",
                }
            )
            continue
        if not project["bom"] or not Path(project["bom"]).is_file():
            rows.append(
                {
                    **project,
                    "lockfile": used,
                    "pinned": len(expected),
                    "missing": sorted(expected),
                    "extra": None,
                    "note": "the project wrote no BOM",
                }
            )
            continue
        actual = {_norm_purl(purl) for purl in _bom_purls(Path(project["bom"]))}
        expected_norm = {_norm_purl(purl) for purl in expected}
        missing = sorted(expected_norm - actual)
        extra = sorted(actual - expected_norm)
        rows.append(
            {
                **project,
                "lockfile": used,
                "pinned": len(expected_norm),
                "missing": missing,
                "extra": extra,
                "note": "",
            }
        )
    assessed = [row for row in rows if row["pinned"] is not None and row["missing"] is not None]
    complete = sum(1 for row in assessed if not row["missing"])
    return {
        "projects": rows,
        "assessed": len(assessed),
        "complete": complete,
        "share": (complete / len(assessed)) if assessed else None,
    }


# --- the evidence precision check -------------------------------------------


def _module_names_of_purl(purl: str):
    """The names a line must carry to read as a use of the package."""
    match = re.match(r"^pkg:([^/@]+)/(.*)$", purl)
    if not match:
        return []
    eco, remainder = match.group(1), match.group(2)
    remainder = remainder.split("?")[0].split("#")[0].replace("%40", "@")
    name, _sep, _version = remainder.rpartition("@")
    names = set()
    if eco == "npm":
        base = name.split("/")[-1] if name.startswith("@") else name
        names.add(base.lower())
        names.add(name.lower())
    elif eco == "pypi":
        names.add(name.lower())
        names.add(name.lower().replace("-", "_"))
        names.add(name.lower().replace("-", ""))
    elif eco == "golang":
        names.add(name.lower())
        names.add(name.rsplit("/", 1)[-1].lower())
    elif eco == "cargo":
        names.add(name.replace("-", "_").lower())
        names.add(name.lower())
    elif eco in ("nuget", "conda"):
        names.add(name.lower())
    return sorted(names)


def _imported_symbols(file_text: str, names) -> Set[str]:
    """The symbols a file imports from the package whose module ``names``
    are given: the bindings of the import, require, from-import and use
    statements that name one of them.

    ``import { parse } from "@babel/parser"`` gives ``parse``;
    ``from jsonschema import validate`` gives ``validate``;
    ``import semver from "semver"`` gives ``semver``; a go import of
    ``golang.org/x/net/http2/hpack`` gives ``hpack``; a rust ``use
    zstd::stream`` gives ``zstd`` and ``stream``. Empty when the file
    imports nothing from the package, which is itself the signal the
    precision check reports."""
    symbols: Set[str] = set()
    for line in file_text.splitlines():
        stripped = line.strip()
        lowered = stripped.lower()
        if not any(name and name in lowered for name in names):
            continue
        # JS: import { a, b as c } from "..." / import x from "..." /
        # const { a } = require("...")
        match = re.match(r'import\s*{([^}]*)}\s*from', stripped) or re.match(
            r'const\s*{([^}]*)}\s*=\s*require', stripped
        )
        if match:
            for piece in match.group(1).split(","):
                piece = piece.strip()
                if not piece:
                    continue
                bound = piece.split(" as ")[-1].strip()
                bound = bound.split(":")[0].strip() or bound
                if bound:
                    symbols.add(bound)
            continue
        match = re.match(r'import\s+([A-Za-z_$][\w$]*)\s+from', stripped)
        if match:
            symbols.add(match.group(1))
            continue
        match = re.match(r'import\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from', stripped)
        if match:
            symbols.add(match.group(1))
            continue
        # Python: from X import a, b / import X as y
        match = re.match(r'from\s+[.\w]+\s+import\s+(.+)$', stripped)
        if match:
            for piece in match.group(1).split(","):
                bound = piece.strip().split(" as ")[-1].strip()
                if bound:
                    symbols.add(bound)
            continue
        match = re.match(r'import\s+([.\w]+)(?:\s+as\s+(\w+))?', stripped)
        if match:
            symbols.add(match.group(2) or match.group(1).split(".")[0])
            continue
        # Rust: use a::b::c and use a::b::{C, D}; every segment the use
        # statement names is a binding of the package.
        match = re.match(r'use\s+([\w:]+)', stripped)
        if match:
            for segment in match.group(1).split("::"):
                if segment:
                    symbols.add(segment)
            braced = re.search(r'{([^}]*)}', stripped)
            if braced:
                for piece in braced.group(1).split(","):
                    piece = piece.strip().split(" as ")[-1].strip()
                    if piece:
                        symbols.add(piece)
            continue
        # Go's parenthesised import block names each path in quotes on its
        # own line; the binding is the path's last segment.
        match = re.search(r'"([^"]+)"', stripped)
        if match:
            path_name = match.group(1)
            if path_name.rstrip("/").split("/")[-1]:
                symbols.add(path_name.rstrip("/").split("/")[-1])
    return symbols


def _line_uses(line_text: str, names, symbols=None) -> bool:
    """Whether a line reads as a use of the package: it names one of the
    package's module names, or one of the symbols the file imports from
    it (the import line itself names the module; a use site calls the
    binding)."""
    lowered = line_text.lower()
    for name in names:
        if not name:
            continue
        if name in lowered:
            return True
    for symbol in symbols or ():
        if re.search(r"[^\w]" + re.escape(symbol) + r"[^\w]|^" + re.escape(symbol) + r"[^\w]|[^\w]" + re.escape(symbol) + r"$", line_text):
            return True
    return False


def score_precision(scan_dir: Path, workspace: Path, per_language: int, seed: int):
    """The share of located occurrences whose line uses the package."""
    from analysis_lib.evidence.store import open_ro

    store = str(scan_dir / "evidence.db")
    if not Path(store).is_file():
        raise SystemExit(f"'{scan_dir}' carries no evidence.db")
    by_language = defaultdict(list)
    conn = open_ro(store)
    try:
        rows = conn.execute(
            "SELECT e.document AS document, a.repository AS unit FROM evidence e "
            "JOIN artifact a ON a.path = e.artifact"
        )
        for row in rows:
            record = json.loads(row["document"])
            locations = record.get("locations") or []
            purls = ((record.get("subject") or {}).get("purls") or [])
            if not locations or not purls or not purls[0]:
                continue
            # The type is the first segment after the pkg: scheme: cargo
            # and pypi purls carry a single slash, so a slash split cannot
            # read it.
            eco = purls[0][4:].split("/", 1)[0] if purls[0].startswith("pkg:") else "other"
            by_language[eco].append(
                {
                    "id": record.get("id"),
                    "file": locations[0].get("file"),
                    "line": locations[0].get("line"),
                    "purl": purls[0],
                }
            )
    finally:
        conn.close()
    rng = random.Random(seed)
    report = {}
    misses = []
    for eco, entries in sorted(by_language.items()):
        sample = rng.sample(entries, min(per_language, len(entries)))
        checked = 0
        good = 0
        eco_misses = []
        for entry in sample:
            if not entry["file"] or entry["line"] is None:
                eco_misses.append({**entry, "why": "no line to read"})
                continue
            path = workspace.joinpath(*entry["file"].split("/"))
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                eco_misses.append({**entry, "why": "the file is not in the workspace"})
                continue
            if entry["line"] < 1 or entry["line"] > len(lines):
                eco_misses.append({**entry, "why": "the line is past the end of the file"})
                continue
            text = lines[entry["line"] - 1]
            checked += 1
            symbols = _imported_symbols(
                "\n".join(lines), _module_names_of_purl(entry["purl"])
            )
            if _line_uses(
                text,
                _module_names_of_purl(entry["purl"]),
                symbols or None,
            ):
                good += 1
            else:
                eco_misses.append({**entry, "why": "the line does not name the package", "text": text.strip()[:160]})
        report[eco] = {
            "located": len(entries),
            "sampled": len(sample),
            "checked": checked,
            "good": good,
            "share": (good / checked) if checked else None,
        }
        misses.extend(eco_misses)
    return {"languages": report, "misses": misses}


# --- the evidence recall check ----------------------------------------------


def _import_scan(root: Path, tracked: set):
    """The module names a plain import scan of the tracked sources finds:
    ``import x``, ``from x import``, ``require("x")`` and ``import x from
    "y"`` spellings, one pass, no resolving."""
    found = set()
    files = set()
    patterns = (
        re.compile(r"""(?:^|[^\w.])(?:import\s+[^;]*?\sfrom\s+|require\(\s*|import\s+)["']([^"']+)["']"""),
        re.compile(r"""(?:^|\s)from\s+([.\w]+)\s+import\s"""),
    )
    for path in root.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        relative = str(path.relative_to(root)).replace(os.sep, "/")
        if relative not in tracked:
            continue
        if path.suffix not in (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".py"):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files.add(relative)
        for line in text.splitlines():
            for pattern in patterns:
                for hit in pattern.findall(line):
                    found.add(hit)
    return found, files


def _declared_direct_deps(root: Path, project_type: str):
    """The declared direct dependencies of a project: npm dependencies and
    devDependencies from package.json, python dependencies from
    pyproject.toml (a line scan over its ``dependencies`` array)."""
    deps = {}
    if project_type == "js":
        manifest = root / "package.json"
        try:
            document = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return deps
        for key in ("dependencies", "devDependencies", "optionalDependencies"):
            values = document.get(key) or {}
            if isinstance(values, dict):
                for name, version in values.items():
                    deps.setdefault(name, str(version))
    elif project_type == "python":
        for manifest_name in ("pyproject.toml",):
            manifest = root / manifest_name
            if not manifest.is_file():
                continue
            try:
                text = manifest.read_text(encoding="utf-8")
            except OSError:
                continue
            match = re.search(r"^dependencies\s*=\s*\[(.*?)\]", text, re.MULTILINE | re.DOTALL)
            if match:
                for name in re.findall(r"['\"]([^'\"]+)['\"]", match.group(1)):
                    base = re.split(r"[<>=!~\[; ]", name.strip(), 1)[0].strip()
                    if base:
                        deps.setdefault(base, name.strip())
    return deps


def _module_names_of_dep(name: str) -> set:
    """The import names one declared dependency is imported under: the
    name itself, its underscore spelling and, for a scoped npm package,
    its scope-less tail."""
    names = {name, name.replace("-", "_")}
    if name.startswith("@") and "/" in name:
        names.add(name.split("/", 1)[1])
        names.add(name.split("/", 1)[1].replace("-", "_"))
    return {n.lower() for n in names if n}


def score_recall(scan_dir: Path, workspace: Path, unit: str, tracked_files_of):
    """The declared direct dependencies of the unit's js and python
    projects that its tracked sources import, against those with located
    evidence."""
    from analysis_lib.evidence.store import open_ro

    store = str(scan_dir / "evidence.db")
    projects = _projects_of(scan_dir, None, {unit}, {"js", "python"})
    evidence_purls = defaultdict(set)
    conn = open_ro(store)
    try:
        rows = conn.execute(
            "SELECT es.purl AS purl, a.token AS token FROM evidence_subject es "
            "JOIN evidence e ON e.id = es.evidence_id "
            "JOIN artifact a ON a.path = e.artifact"
        )
        for row in rows:
            evidence_purls[row["token"]].add(_norm_purl(row["purl"]))
    finally:
        conn.close()
    results = []
    for project in projects:
        root = workspace.joinpath(*project["path"].split("/"))
        if not root.is_dir():
            continue
        deps = _declared_direct_deps(root, project["projectType"])
        repository = tracked_files_of(unit)
        if repository is None:
            continue
        tracked = {
            path
            for path in repository
            if not any(
                part in ("test", "tests", "__tests__", "fixtures", "testdata")
                or part.endswith("-repotest")
                for part in path.split("/")
            )
        }
        imported, files = _import_scan(root, tracked)
        rows = []
        for dep, spec in sorted(deps.items()):
            names = _module_names_of_dep(dep)
            in_source = any(any(name in hit.lower() for name in names) for hit in imported)
            if not in_source:
                continue
            eco = "npm" if project["projectType"] == "js" else "pypi"
            purl = f"pkg:{eco}/{dep}@"
            with_evidence = any(
                candidate.startswith(purl) or candidate.rsplit("@", 1)[0] == f"pkg:{eco}/{dep}".split("@", 1)[0] or candidate == f"pkg:{eco}/{dep}"
                for candidate in evidence_purls.get(project["token"], ())
            ) or any(
                _norm_purl(candidate).startswith(f"pkg:{eco}/{dep.lower()}")
                for candidate in evidence_purls.get(project["token"], ())
            )
            rows.append(
                {
                    "dependency": dep,
                    "spec": spec,
                    "importedInSource": True,
                    "withLocatedEvidence": bool(with_evidence),
                }
            )
        covered = sum(1 for row in rows if row["withLocatedEvidence"])
        results.append(
            {
                **project,
                "sourceFiles": len(files),
                "declaredDirect": len(deps),
                "importedInSource": len(rows),
                "withLocatedEvidence": covered,
                "share": (covered / len(rows)) if rows else None,
                "misses": [row["dependency"] for row in rows if not row["withLocatedEvidence"]],
            }
        )
    total_imported = sum(row["importedInSource"] for row in results)
    total_covered = sum(row["withLocatedEvidence"] for row in results)
    return {
        "unit": unit,
        "projects": results,
        "importedInSource": total_imported,
        "withLocatedEvidence": total_covered,
        "share": (total_covered / total_imported) if total_imported else None,
    }


def main() -> int:

    parser = argparse.ArgumentParser(description=__doc__)
    command = parser.add_subparsers(dest="command", required=True)
    for name in ("bom", "precision", "recall"):
        sub = command.add_parser(name)
        sub.add_argument("--scan-dir", required=True)
        sub.add_argument("--workspace", required=True)
        sub.add_argument("--units", default="cdxgen,cdxgen-plugins-bin")
        sub.add_argument("--sample", type=int, default=200)
        sub.add_argument("--seed", type=int, default=42)
        sub.add_argument("--unit", default="cdxgen")
        sub.add_argument(
            "--out",
            default=None,
            help="write the JSON report here instead of stdout",
        )
    args = parser.parse_args()
    scan_dir = Path(args.scan_dir).resolve()
    workspace = Path(args.workspace).resolve()
    units = {part.strip() for part in args.units.split(",") if part.strip()} or None
    if args.command == "bom":
        report = score_boms(scan_dir, workspace, units, None)
    elif args.command == "precision":
        report = score_precision(scan_dir, workspace, args.sample, args.seed)
    else:
        from depscan.lib.workspace import tracked_files

        repository = {"tracked": tracked_files(str(workspace / args.unit))}
        def tracked_files_of(name):
            if name == args.unit:
                return repository["tracked"]
            return tracked_files(str(workspace / name))

        report = score_recall(scan_dir, workspace, args.unit, tracked_files_of)
    text = json.dumps(report, indent=1)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text)
    if args.command == "bom":
        print(
            f"BOM: {report['complete']} of {report['assessed']} assessed projects name every pinned purl"
            + (f" (share {report['share']:.3f})" if report["share"] is not None else "")
        )
    elif args.command == "precision":
        for eco, entry in sorted(report["languages"].items()):
            share = f"{entry['share']:.3f}" if entry["share"] is not None else "n/a"
            print(f"precision[{eco}]: {entry['good']} of {entry['checked']} checked lines use the package (share {share})")
        print(f"precision misses: {len(report['misses'])}")
    else:
        share = f"{report['share']:.3f}" if report["share"] is not None else "n/a"
        print(
            f"recall[{args.unit}]: {report['withLocatedEvidence']} of {report['importedInSource']} imported direct dependencies have located evidence (share {share})"
        )
        for project in report["projects"]:
            if project["misses"]:
                print(f"  {project['token']} misses: {', '.join(project['misses'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
