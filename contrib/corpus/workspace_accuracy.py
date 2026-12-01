"""The workspace accuracy checks: the BOM, the evidence precision and the
evidence recall of a workspace scan, scored from code rather than quoted.

Three commands over one workspace scan directory and the workspace it
scanned. The store is read as data here (the question corpus is the piece
that must travel through the MCP server); every lockfile is read by the
small independent readers in this module, never by cdxgen, so a wrong BOM
cannot agree with its own input.

- ``bom``: for every npm, pnpm, pip/uv, go and cargo project of the units
  named, the purls the project's lockfile or manifest pins, read here,
  against the purls the project's BOM carries: missing, extra and
  case-only spelling differences per project, and the share of projects
  whose BOM names every pinned purl. A project whose lockfile pins nothing
  beyond its own package is not scorable and stays out of the share.
- ``precision``: a seeded sample of located evidence records per
  language; for each, the workspace file's line is opened and must name
  the package's import name or a symbol the file imports from it, as a
  whole word on a line that is not only a comment. The share that does,
  and every miss, is the answer; a sampled record whose file or line
  cannot be read counts as a miss.
- ``recall``: for the js and python projects of one unit, the declared
  direct dependencies whose import specifier appears in the project's
  tracked, non-fixture sources, read here, against those with located
  evidence (a file and a line) for the same package and project in the
  scan's store.
"""

import argparse
import json
import os
import random
import re
import sys
import tomllib
from collections import defaultdict
from pathlib import Path
from typing import Optional, Set, Tuple
from urllib.parse import unquote

from depscan.lib import scan_directory


def _projects_of(scan_dir: Path, units, project_types):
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


def _pep503(name: str) -> str:
    """A python distribution name under PEP 503 normalisation."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _norm_purl(purl: str) -> str:
    """A purl reduced to type, name and version, percent-decoded on every
    segment, so a lockfile purl and a BOM purl for one package meet.

    npm names compare lower case (the registry refuses new names that
    differ from an existing one only in case) and pypi names under PEP 503,
    which the purl specification prescribes for the type. Go module paths
    are compared as spelled: the module proxy protocol escapes capitals
    because paths are case sensitive, so a case-only difference is a
    different module path, reported as a spelling difference by the BOM
    check rather than folded away here."""
    match = re.match(r"^pkg:([^/@]+)/(.*?)(\?.*)?$", purl)
    if not match:
        return purl
    eco, remainder = match.group(1).lower(), match.group(2)
    remainder = remainder.split("#", 1)[0].rstrip("/")
    # The version starts at the last encoded or literal @: an npm scope
    # carries one before it.
    name, _sep, version = remainder.replace("%40", "@").rpartition("@")
    if not _sep:
        name, version = remainder, ""
    name = unquote(name)
    version = unquote(version)
    if eco == "npm":
        name = name.lower()
    elif eco == "pypi":
        name = _pep503(name)
        version = version.lower()
    return f"pkg:{eco}/{name}@{version}"


def _npm_purl(name: str, version: str) -> str:
    """The purl of one npm package, the scope's @ encoded."""
    spelled = name.replace("@", "%40", 1) if name.startswith("@") else name
    return f"pkg:npm/{spelled}@{version}"


# --- the independent lockfile readers ---------------------------------------
#
# Every reader returns ``(purls, own)``: the purls the file pins, and the
# subset that is the project's own package or a local member of it (the
# npm root, a workspace member, a path crate, a virtual uv project). A
# project whose lockfile pins nothing beyond its own purls has no
# dependency the BOM can be checked against. A reader returns None when
# the file cannot be read or parsed.

LockRead = Optional[Tuple[Set[str], Set[str]]]


def _npm_lockfile_purls(path: Path) -> LockRead:
    """The purls of a package-lock.json v2/v3 ``packages`` map.

    A key's package name is the part after its last ``node_modules/``
    (nested copies sit under their parent's ``node_modules``); an entry's
    own ``name`` wins when present, which is how npm records an alias
    installed under another directory name. Keys outside ``node_modules``
    are the root and the workspace members, the project's own purls; link
    entries carry no version and name no package of their own."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    purls: Set[str] = set()
    own: Set[str] = set()
    for key, entry in (document.get("packages") or {}).items():
        if not isinstance(entry, dict) or entry.get("link"):
            continue
        version = entry.get("version")
        if not isinstance(version, str) or not version:
            continue
        marker = "node_modules/"
        if marker in key:
            name = entry.get("name") or key[key.rindex(marker) + len(marker) :]
        else:
            name = entry.get("name")
        if not isinstance(name, str) or not name:
            continue
        purl = _npm_purl(name, version)
        purls.add(purl)
        if marker not in key:
            own.add(purl)
    return purls, own


def _pnpm_key(key: str):
    """The (name, version) of one pnpm ``packages`` key, or None for a key
    that names no registry version.

    pnpm 9 spells ``name@version``; pnpm 6 to 8 ``/name@version``; pnpm 5
    ``/name/version``. Peer suffixes (``(peer@1.0.0)`` from pnpm 6 on,
    ``_peer@1.0.0`` before) are not part of the version. An alias key
    ``alias@npm:real@version`` names the real package. A tarball, git,
    file or link key names no registry version and is left out."""
    key = key.strip().strip("'\"")
    key = key.split("(", 1)[0]
    if key.startswith("/"):
        key = key[1:]
    legacy = re.match(r"^(?P<name>(?:@[^/@]+/)?[^/@]+)/(?P<version>[^/]+)$", key)
    if legacy:
        # pnpm 5: the last path segment is the version, its peers after _.
        name = legacy.group("name")
        version = legacy.group("version").split("_", 1)[0]
    elif "@npm:" in key:
        name, _at, version = key.split("@npm:", 1)[1].rpartition("@")
    else:
        name, _at, version = key.rpartition("@")
    if not name or not version:
        return None
    if ":" in version or "/" in version:
        return None
    return name, version


def _pnpm_project_document(text: str):
    """The project document of a pnpm-lock.yaml. pnpm 10 and later may
    write the lock of pnpm's own environment (``packageManagerDependencies``
    and ``configDependencies``, the ``@pnpm/exe.*`` binaries) as a first
    YAML document ahead of the project's; that document is not the
    project's and is skipped."""
    import yaml

    project = None
    for document in yaml.safe_load_all(text):
        if not isinstance(document, dict):
            continue
        importers = document.get("importers") or {}
        environment_only = bool(importers) and all(
            isinstance(entry, dict)
            and set(entry) <= {"configDependencies", "packageManagerDependencies"}
            for entry in importers.values()
        )
        if environment_only:
            continue
        project = document
    return project


def _pnpm_lockfile_purls(path: Path) -> LockRead:
    """The purls of a pnpm-lock.yaml's project document ``packages``
    section."""
    import yaml

    try:
        text = path.read_text(encoding="utf-8")
        document = _pnpm_project_document(text)
    except (OSError, yaml.YAMLError):
        return None
    purls: Set[str] = set()
    if document is None:
        return purls, set()
    for key in document.get("packages") or {}:
        parsed = _pnpm_key(str(key))
        if parsed:
            purls.add(_npm_purl(*parsed))
    return purls, set()


def _logical_requirement_lines(text: str):
    """The logical lines of a requirements file: backslash continuations
    joined, comments (a ``#`` at the start or after whitespace) dropped."""
    joined = []
    current = ""
    for raw in text.splitlines():
        line = re.sub(r"(^|\s)#.*$", "", raw).rstrip()
        if line.endswith("\\"):
            current += line[:-1] + " "
            continue
        current += line
        if current.strip():
            joined.append(current.strip())
        current = ""
    if current.strip():
        joined.append(current.strip())
    return joined


def _requirements_entries(text: str):
    """The requirements of a requirements file as packaging Requirement
    objects: option lines (``-r``, ``--index-url``) skipped, per-line
    options such as ``--hash`` cut, markers kept on the requirement."""
    from packaging.requirements import InvalidRequirement, Requirement

    entries = []
    for line in _logical_requirement_lines(text):
        if line.startswith("-"):
            continue
        line = re.split(r"\s+--?[A-Za-z]", line, maxsplit=1)[0].strip()
        try:
            entries.append(Requirement(line))
        except InvalidRequirement:
            continue
    return entries


def _requirements_purls(path: Path) -> LockRead:
    """The purls of a requirements.txt: every requirement pinned to one
    version with ``==`` or ``===``. A pin under an environment marker is
    a pin of the file whatever the marker selects."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    purls: Set[str] = set()
    for requirement in _requirements_entries(text):
        specifiers = list(requirement.specifier)
        if len(specifiers) != 1 or specifiers[0].operator not in ("==", "==="):
            continue
        version = specifiers[0].version
        if "*" in version:
            continue
        purls.add(f"pkg:pypi/{_pep503(requirement.name)}@{version.lower()}")
    return purls, set()


def _uv_lockfile_purls(path: Path) -> LockRead:
    """The purls of a uv.lock's ``[[package]]`` tables. A package whose
    source is ``virtual``, ``editable`` or ``directory`` is the project or
    a local member of it."""
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None
    purls: Set[str] = set()
    own: Set[str] = set()
    for package in document.get("package") or []:
        name = package.get("name")
        version = package.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        purl = f"pkg:pypi/{_pep503(name)}@{version.lower()}"
        purls.add(purl)
        source = package.get("source") or {}
        if any(key in source for key in ("virtual", "editable", "directory")):
            own.add(purl)
    return purls, own


def _strip_go_comment(line: str) -> str:
    return line.split("//", 1)[0].strip()


def _go_directives(text: str, verb: str):
    """The argument strings of one go.mod verb, from both the single-line
    form and the parenthesised block, comments removed."""
    out = []
    block = False
    for raw in text.splitlines():
        line = _strip_go_comment(raw)
        if not line:
            continue
        if block:
            if line == ")":
                block = False
            else:
                out.append(line)
            continue
        if re.match(rf"^{verb}\s*\($", line):
            block = True
            continue
        match = re.match(rf"^{verb}\s+(.+)$", line)
        if match:
            out.append(match.group(1).strip())
    return out


def _go_module_path(token: str) -> str:
    return token.strip().strip('"').strip("`")


def _gomod_purls(path: Path) -> LockRead:
    """The purls of a go.mod: the require pairs, each replaced module at its
    replacement.

    A replace directive spells ``old [version] => new [version]``. With an
    old version it applies only to that required version; a module
    replacement (``new version``) moves the purl to the new path and
    version; a filesystem replacement (a path with no version) leaves the
    module at the path and version the require pins, since no other module
    version is involved."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    replacements = {}
    for directive in _go_directives(text, "replace"):
        if "=>" not in directive:
            continue
        left, right = (part.split() for part in directive.split("=>", 1))
        if not left or not right:
            continue
        old_path = _go_module_path(left[0])
        old_version = left[1] if len(left) > 1 else None
        new_path = _go_module_path(right[0])
        new_version = right[1] if len(right) > 1 else None
        replacements[(old_path, old_version)] = (new_path, new_version)
    purls: Set[str] = set()
    for directive in _go_directives(text, "require"):
        parts = directive.split()
        if len(parts) < 2:
            continue
        module, version = _go_module_path(parts[0]), parts[1]
        target = replacements.get((module, version)) or replacements.get((module, None))
        if target and target[1]:
            module, version = target
        purls.add(f"pkg:golang/{module}@{version}")
    return purls, set()


def _cargo_lockfile_purls(path: Path) -> LockRead:
    """The purls of a Cargo.lock's ``[[package]]`` tables. A package with no
    ``source`` is a path crate: the project's own crate or a workspace
    member."""
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None
    purls: Set[str] = set()
    own: Set[str] = set()
    for package in document.get("package") or []:
        name = package.get("name")
        version = package.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        purl = f"pkg:cargo/{name}@{version}"
        purls.add(purl)
        if not package.get("source"):
            own.add(purl)
    return purls, own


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


def _case_only_pairs(missing, extra):
    """The (pinned, BOM) purl pairs among the missing and extra purls that
    differ only in letter case."""
    by_folded = defaultdict(list)
    for purl in extra:
        by_folded[purl.lower()].append(purl)
    pairs = []
    for purl in missing:
        candidates = by_folded.get(purl.lower())
        if candidates:
            pairs.append((purl, candidates.pop(0)))
    return pairs


def score_boms(scan_dir: Path, workspace: Path, units, project_types):
    """Every named project's lockfile purls against its BOM's purls.

    A project whose lockfile pins no purl beyond its own is not scorable
    and stays out of the share. A pinned purl the BOM spells with other
    letter case (a go module path, which is case sensitive) is reported
    under ``spelling``, not under missing and extra, and still keeps the
    project from counting as complete."""
    projects = _projects_of(scan_dir, units, project_types)
    rows = []
    for project in projects:
        readers = LOCKFILE_READERS.get(project["projectType"], ())
        root = workspace.joinpath(*project["path"].split("/"))
        read = None
        used = None
        unreadable = None
        for name, reader in readers:
            candidate = root / name
            if not candidate.is_file():
                continue
            result = reader(candidate)
            if result is None:
                unreadable = unreadable or name
                continue
            if read is None or not read[0] - read[1]:
                read, used = result, name
            if read[0] - read[1]:
                break
        base = {
            **project,
            "lockfile": used,
            "pinned": None,
            "missing": None,
            "extra": None,
            "spelling": None,
        }
        if read is None:
            note = (
                "no lockfile this scorer reads; the BOM is not assessed"
                if unreadable is None
                else f"{unreadable} could not be read; the BOM is not assessed"
            )
            rows.append({**base, "scorable": False, "note": note})
            continue
        expected, own = read
        expected_norm = {_norm_purl(purl) for purl in expected}
        own_norm = {_norm_purl(purl) for purl in own}
        if not expected_norm - own_norm:
            rows.append(
                {
                    **base,
                    "pinned": len(expected_norm),
                    "scorable": False,
                    "note": f"{used} pins no package beyond the project's own; not scorable",
                }
            )
            continue
        if not project["bom"] or not Path(project["bom"]).is_file():
            rows.append(
                {
                    **base,
                    "pinned": len(expected_norm),
                    "missing": sorted(expected_norm),
                    "scorable": True,
                    "note": "the project wrote no BOM",
                }
            )
            continue
        actual = {_norm_purl(purl) for purl in _bom_purls(Path(project["bom"]))}
        missing = expected_norm - actual
        extra = actual - expected_norm
        pairs = _case_only_pairs(sorted(missing), sorted(extra))
        missing -= {pinned for pinned, _bom in pairs}
        extra -= {spelled for _pinned, spelled in pairs}
        rows.append(
            {
                **base,
                "pinned": len(expected_norm),
                "missing": sorted(missing),
                "extra": sorted(extra),
                "spelling": [{"pinned": pinned, "bom": spelled} for pinned, spelled in pairs],
                "scorable": True,
                "note": "",
            }
        )
    assessed = [row for row in rows if row["scorable"]]
    complete = sum(1 for row in assessed if not row["missing"] and not row["spelling"])
    return {
        "projects": rows,
        "assessed": len(assessed),
        "notScorable": len(rows) - len(assessed),
        "complete": complete,
        "spelling": sum(len(row["spelling"] or ()) for row in assessed),
        "share": (complete / len(assessed)) if assessed else None,
    }


# --- the evidence precision check -------------------------------------------

#: Python distributions whose import name is not their distribution name,
#: from each project's own documentation of its top-level module.
PYPI_IMPORT_NAMES = {
    "pyyaml": ("yaml",),
    "beautifulsoup4": ("bs4",),
    "python-dateutil": ("dateutil",),
    "pillow": ("pil",),
    "scikit-learn": ("sklearn",),
    "protobuf": ("google.protobuf",),
    "attrs": ("attr", "attrs"),
    "pyjwt": ("jwt",),
    "python-dotenv": ("dotenv",),
    "msgpack-python": ("msgpack",),
    "pycryptodome": ("crypto",),
    "opencv-python": ("cv2",),
    "typing-extensions": ("typing_extensions",),
}

_IDENT = r"[A-Za-z_$][\w$]*"


def _purl_name(purl: str):
    """The (type, decoded name) of a purl, or None."""
    match = re.match(r"^pkg:([^/@]+)/(.*)$", purl)
    if not match:
        return None
    eco, remainder = match.group(1).lower(), match.group(2)
    remainder = remainder.split("?")[0].split("#")[0].replace("%40", "@")
    name, sep, _version = remainder.rpartition("@")
    if not sep:
        name = remainder
    return eco, unquote(name)


def _go_package_name(path: str) -> str:
    """The package name a go import path binds by default: its last
    segment, or the one before a major-version suffix such as ``/v4``."""
    segments = [segment for segment in path.split("/") if segment]
    if len(segments) > 1 and re.fullmatch(r"v\d+", segments[-1]):
        return segments[-2]
    return segments[-1] if segments else path


def _module_names_of_purl(purl: str):
    """The import names of the package a purl names: the module specifiers
    a source file imports it under. An npm package is imported by its full
    name (scope included); a pypi distribution by its PEP 503 name's
    underscore spelling or the top-level module its project documents; a
    go module by its path and its package name; a cargo crate by its
    underscore spelling."""
    parsed = _purl_name(purl)
    if not parsed:
        return []
    eco, name = parsed
    names = set()
    if eco == "npm":
        names.add(name.lower())
    elif eco == "pypi":
        normalised = _pep503(name)
        names.add(normalised)
        names.add(normalised.replace("-", "_"))
        names.update(PYPI_IMPORT_NAMES.get(normalised, ()))
    elif eco == "golang":
        names.add(name.lower())
        names.add(_go_package_name(name).lower())
    elif eco == "cargo":
        names.add(name.replace("-", "_").lower())
        names.add(name.lower())
    elif eco in ("nuget", "conda"):
        names.add(name.lower())
    return sorted(names)


def _specifier_matches(specifier: str, names, separator: str) -> bool:
    """Whether an import specifier names the package: equal to one of its
    names, or a sub-path of one (``lodash/fp``, ``jsonschema.exceptions``,
    ``golang.org/x/mod/modfile``)."""
    lowered = specifier.lower()
    return any(
        name and (lowered == name or lowered.startswith(name + separator)) for name in names
    )


def _js_bindings(clause: str) -> Set[str]:
    """The local names one import clause or destructuring pattern binds:
    ``x``, ``* as ns``, ``{ a, b as c }``, ``{ t: list }``, ``x, { a }``."""
    bound: Set[str] = set()
    braced = re.search(r"\{([^}]*)\}", clause)
    if braced:
        for piece in braced.group(1).split(","):
            piece = re.sub(r"^type\s+", "", piece.strip())
            if not piece:
                continue
            if re.search(r"\sas\s", piece):
                piece = re.split(r"\sas\s", piece)[-1]
            elif ":" in piece:
                piece = piece.split(":", 1)[1]
            piece = piece.split("=", 1)[0].strip()
            if re.fullmatch(_IDENT, piece):
                bound.add(piece)
    rest = re.sub(r"\{[^}]*\}", "", clause)
    for piece in rest.split(","):
        piece = re.sub(r"^type\s+", "", piece.strip())
        namespace = re.fullmatch(r"\*\s+as\s+(" + _IDENT + ")", piece)
        if namespace:
            bound.add(namespace.group(1))
        elif re.fullmatch(_IDENT, piece):
            bound.add(piece)
    return bound


def _imported_symbols(file_text: str, names, suffix: str = "") -> Set[str]:
    """The local names a file binds to the package whose import ``names``
    are given, read from the file's import statements whose specifier is
    one of those names (or a sub-path of one).

    ``import { parse } from "@babel/parser"`` gives ``parse``;
    ``const { t: list } = await import("tar")`` gives ``list``;
    ``from jsonschema import validate`` gives ``validate``; a go import of
    ``golang.org/x/net/http2/hpack`` gives ``hpack``; a rust ``use
    zstd::stream`` gives ``zstd`` and ``stream``. Empty when the file
    imports nothing from the package, which is itself the signal the
    precision check reports. Go import paths are read from import
    declarations only, never from other quoted strings."""
    symbols: Set[str] = set()
    suffix = suffix.lower()
    if suffix in (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ""):
        for match in re.finditer(
            r"\bimport\s+(?!\()([^;]*?)\s+from\s+[\"']([^\"']+)[\"']", file_text
        ):
            if _specifier_matches(match.group(2), names, "/"):
                symbols |= _js_bindings(match.group(1).replace("type ", " "))
        for match in re.finditer(
            r"\b(?:const|let|var)\s+(\{[^}]*\}|" + _IDENT + r")\s*=\s*"
            r"(?:await\s+import|require)\(\s*[\"']([^\"']+)[\"']\s*\)",
            file_text,
        ):
            if _specifier_matches(match.group(2), names, "/"):
                symbols |= _js_bindings(match.group(1))
    if suffix in (".py", ".pyi", ""):
        for match in re.finditer(
            r"^\s*from\s+([\w.]+)\s+import\s+(?:\(([^)]*)\)|([^\n]+))",
            file_text,
            re.MULTILINE,
        ):
            if not _specifier_matches(match.group(1), names, "."):
                continue
            for piece in (match.group(2) or match.group(3) or "").split(","):
                piece = piece.split("#", 1)[0].strip()
                bound = re.split(r"\s+as\s+", piece)[-1].strip()
                if re.fullmatch(r"\w+", bound):
                    symbols.add(bound)
        for match in re.finditer(r"^\s*import\s+([^\n]+)", file_text, re.MULTILINE):
            for piece in match.group(1).split("#", 1)[0].split(","):
                parts = re.split(r"\s+as\s+", piece.strip())
                module = parts[0].strip()
                if module and _specifier_matches(module, names, "."):
                    symbols.add(parts[1].strip() if len(parts) > 1 else module.split(".")[0])
    if suffix in (".rs", ""):
        for match in re.finditer(r"\buse\s+(?:::)?([^;]+);", file_text):
            tree = match.group(1)
            first = re.split(r"::|\s", tree.strip(), maxsplit=1)[0]
            if first.lower() not in names:
                continue
            for identifier in re.findall(r"[A-Za-z_]\w*", tree):
                if identifier not in ("as", "self", "super", "crate"):
                    symbols.add(identifier)
    if suffix in (".go", ""):
        declarations = []
        for match in re.finditer(r"^\s*import\s*\(([^)]*)\)", file_text, re.MULTILINE):
            declarations.extend(match.group(1).splitlines())
        for match in re.finditer(r"^\s*import\s+([^\n(]+)$", file_text, re.MULTILINE):
            declarations.append(match.group(1))
        for declaration in declarations:
            spec = re.fullmatch(r"\s*(?:([\w.]+)\s+)?\"([^\"]+)\"\s*(?://.*)?", declaration)
            if not spec or not _specifier_matches(spec.group(2), names, "/"):
                continue
            alias = spec.group(1)
            if alias in ("_", "."):
                continue
            symbols.add(alias or _go_package_name(spec.group(2)))
    return symbols


#: The comment prefixes of a comment-only line, by source suffix.
_COMMENT_PREFIXES = {
    ".py": ("#",),
    ".pyi": ("#",),
    ".rb": ("#",),
}
_C_COMMENT_PREFIXES = ("//", "/*", "*")


def _is_comment_line(line_text: str, suffix: str = "") -> bool:
    """Whether a line holds only a comment, for the file's language."""
    stripped = line_text.strip()
    if not stripped:
        return False
    prefixes = _COMMENT_PREFIXES.get(suffix.lower(), _C_COMMENT_PREFIXES)
    return stripped.startswith(prefixes)


def _line_uses(line_text: str, names, symbols=None, suffix: str = "") -> bool:
    """Whether a line reads as a use of the package: it names one of the
    package's import names, or one of the symbols the file binds to it,
    each as a whole word (``tar`` does not match ``target``, ``glob`` does
    not match ``global``). A comment-only line uses nothing."""
    if _is_comment_line(line_text, suffix):
        return False
    lowered = line_text.lower()
    for name in names:
        if name and re.search(r"(?<![\w$.\-/@])" + re.escape(name) + r"(?![\w$\-])", lowered):
            return True
    for symbol in symbols or ():
        if re.search(r"(?<![\w$])" + re.escape(symbol) + r"(?![\w$])", line_text):
            return True
    return False


def score_precision(scan_dir: Path, workspace: Path, per_language: int, seed: int):
    """The share of sampled located evidence records whose line uses the
    package. The records are read in id order before the seeded sample is
    drawn, so the sample does not depend on the store's insertion order. A
    sampled record whose file is not in the workspace, whose line is past
    the end of the file or which names no line counts as a miss, with its
    reason, and stays in the share's denominator."""
    from analysis_lib.evidence.store import open_ro

    store = str(scan_dir / "evidence.db")
    if not Path(store).is_file():
        raise SystemExit(f"'{scan_dir}' carries no evidence.db")
    by_language = defaultdict(list)
    conn = open_ro(store)
    try:
        rows = conn.execute(
            "SELECT e.id AS id, e.document AS document FROM evidence e "
            "JOIN artifact a ON a.path = e.artifact ORDER BY e.id"
        )
        for row in rows:
            record = json.loads(row["document"])
            locations = record.get("locations") or []
            purls = (record.get("subject") or {}).get("purls") or []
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
        good = 0
        unreadable = 0
        eco_misses = []
        for entry in sample:
            if not entry["file"] or entry["line"] is None:
                unreadable += 1
                eco_misses.append({**entry, "why": "no line to read"})
                continue
            path = workspace.joinpath(*entry["file"].split("/"))
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                unreadable += 1
                eco_misses.append({**entry, "why": "the file is not in the workspace"})
                continue
            if entry["line"] < 1 or entry["line"] > len(lines):
                unreadable += 1
                eco_misses.append({**entry, "why": "the line is past the end of the file"})
                continue
            text = lines[entry["line"] - 1]
            names = _module_names_of_purl(entry["purl"])
            symbols = _imported_symbols("\n".join(lines), names, path.suffix)
            if _line_uses(text, names, symbols, path.suffix):
                good += 1
            else:
                eco_misses.append(
                    {
                        **entry,
                        "why": "the line does not name the package",
                        "text": text.strip()[:160],
                    }
                )
        report[eco] = {
            "located": len(entries),
            "sampled": len(sample),
            "checked": len(sample),
            "unreadable": unreadable,
            "good": good,
            "share": (good / len(sample)) if sample else None,
        }
        misses.extend(eco_misses)
    return {"languages": report, "misses": misses}


# --- the evidence recall check ----------------------------------------------

_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")
_JS_SPECIFIER = re.compile(
    r"""(?:\bimport\s+[^;]*?\bfrom\s*|\bexport\s+[^;]*?\bfrom\s*|\bimport\s*\(\s*|"""
    r"""\brequire\s*\(\s*|^\s*import\s+)["']([^"']+)["']""",
    re.MULTILINE,
)
_PY_FROM = re.compile(r"^\s*from\s+([\w.]+)\s+import\b", re.MULTILINE)
_PY_IMPORT = re.compile(r"^\s*import\s+([^\n#]+)", re.MULTILINE)


def _source_specifiers(text: str, suffix: str) -> Set[str]:
    """The import specifiers one source file names: the module strings of
    js ``import``, ``export ... from``, ``require()`` and ``import()``, and
    the dotted modules of python ``import`` and ``from ... import``.
    Relative specifiers name the project's own files and are left out."""
    found: Set[str] = set()
    if suffix in _JS_SUFFIXES:
        for specifier in _JS_SPECIFIER.findall(text):
            if not specifier.startswith((".", "/")):
                found.add(specifier)
    elif suffix == ".py":
        for module in _PY_FROM.findall(text):
            if not module.startswith("."):
                found.add(module)
        for clause in _PY_IMPORT.findall(text):
            for piece in clause.split(","):
                module = re.split(r"\s+as\s+", piece.strip())[0].strip()
                if re.fullmatch(r"[\w.]+", module):
                    found.add(module)
    return found


def _import_scan(root: Path, tracked: set):
    """The import specifiers of the project's tracked js and python
    sources, by language, and the files read. One pass, no resolving."""
    found = {"js": set(), "python": set()}
    files = set()
    for path in root.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        relative = str(path.relative_to(root)).replace(os.sep, "/")
        if relative not in tracked:
            continue
        suffix = path.suffix.lower()
        language = "js" if suffix in _JS_SUFFIXES else "python" if suffix == ".py" else None
        if language is None:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files.add(relative)
        found[language] |= _source_specifiers(text, suffix)
    return found, files


def _python_requirement_names(entries) -> dict:
    """``{PEP 503 name: requirement string}`` of PEP 508 requirement
    strings, the unparseable ones skipped."""
    from packaging.requirements import InvalidRequirement, Requirement

    out = {}
    for entry in entries:
        if not isinstance(entry, str):
            continue
        try:
            requirement = Requirement(entry)
        except InvalidRequirement:
            continue
        out.setdefault(_pep503(requirement.name), entry.strip())
    return out


def _declared_direct_deps(root: Path, project_type: str):
    """The declared direct dependencies of a project: npm dependencies,
    devDependencies and optionalDependencies from package.json; python
    requirements from pyproject.toml (``project.dependencies``, every
    ``project.optional-dependencies`` extra, every ``dependency-groups``
    group and poetry's dependency tables) and from requirements.txt, the
    python names under PEP 503 normalisation."""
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
        manifest = root / "pyproject.toml"
        if manifest.is_file():
            try:
                document = tomllib.loads(manifest.read_text(encoding="utf-8"))
            except (OSError, tomllib.TOMLDecodeError):
                document = {}
            project = document.get("project") or {}
            entries = list(project.get("dependencies") or [])
            for extra in (project.get("optional-dependencies") or {}).values():
                entries.extend(extra or [])
            for group in (document.get("dependency-groups") or {}).values():
                entries.extend(item for item in group or [] if isinstance(item, str))
            for name, spec in _python_requirement_names(entries).items():
                deps.setdefault(name, spec)
            poetry = (document.get("tool") or {}).get("poetry") or {}
            tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
            tables += [
                (group or {}).get("dependencies") for group in (poetry.get("group") or {}).values()
            ]
            for table in tables:
                for name, spec in (table or {}).items():
                    if name.lower() != "python":
                        deps.setdefault(_pep503(name), f"{name} {spec}")
        requirements = root / "requirements.txt"
        if requirements.is_file():
            try:
                text = requirements.read_text(encoding="utf-8")
            except OSError:
                text = ""
            for requirement in _requirements_entries(text):
                deps.setdefault(_pep503(requirement.name), str(requirement))
    return deps


def _module_names_of_dep(name: str, project_type: str) -> set:
    """The import specifiers one declared dependency is imported under: an
    npm package by its own name; a python distribution by its PEP 503
    name's underscore spelling or the top-level module its project
    documents."""
    if project_type == "js":
        return {name.lower()}
    normalised = _pep503(name)
    return {normalised.replace("-", "_"), *PYPI_IMPORT_NAMES.get(normalised, ())}


def _imported(dep: str, project_type: str, specifiers) -> bool:
    """Whether one of the source's import specifiers is the dependency or
    a sub-module of it (``lodash/fp``, ``jsonschema.exceptions``)."""
    separator = "/" if project_type == "js" else "."
    return any(
        _specifier_matches(specifier, _module_names_of_dep(dep, project_type), separator)
        for specifier in specifiers
    )


def _dep_key(project_type: str, name: str):
    """The comparable (purl type, name) of a declared dependency."""
    if project_type == "js":
        return "npm", name.lower()
    return "pypi", _pep503(name)


def _evidence_key(purl: str):
    """The comparable (purl type, name) of an evidence subject purl."""
    parsed = _purl_name(purl)
    if not parsed:
        return None
    eco, name = parsed
    if eco == "npm":
        return eco, name.lower()
    if eco == "pypi":
        return eco, _pep503(name)
    return eco, name


def _located_evidence_packages(store: str):
    """``{(project type, token): {(purl type, name)}}`` of the evidence
    records that name a file and a line, by the project of their raw
    report."""
    from analysis_lib.evidence.store import open_ro

    packages = defaultdict(set)
    conn = open_ro(store)
    try:
        rows = conn.execute(
            "SELECT DISTINCT es.purl AS purl, a.project_type AS project_type, a.token AS token "
            "FROM evidence_subject es "
            "JOIN evidence e ON e.id = es.evidence_id "
            "JOIN artifact a ON a.path = e.artifact "
            "WHERE EXISTS (SELECT 1 FROM evidence_location l WHERE l.evidence_id = e.id "
            "AND l.file IS NOT NULL AND l.file != '' AND l.line IS NOT NULL)"
        )
        for row in rows:
            key = _evidence_key(row["purl"])
            if key:
                packages[(row["project_type"], row["token"])].add(key)
    finally:
        conn.close()
    return packages


def score_recall(scan_dir: Path, workspace: Path, unit: str, tracked_files_of):
    """The declared direct dependencies of the unit's js and python
    projects that its tracked sources import, against those with located
    evidence (a record naming a file and a line) from the same project."""
    store = str(scan_dir / "evidence.db")
    projects = _projects_of(scan_dir, {unit}, {"js", "python"})
    evidence = _located_evidence_packages(store)
    results = []
    for project in projects:
        root = workspace.joinpath(*project["path"].split("/"))
        if not root.is_dir():
            continue
        project_type = project["projectType"]
        deps = _declared_direct_deps(root, project_type)
        repository = tracked_files_of(unit)
        if repository is None:
            continue
        prefix = project["path"].split("/", 1)[1] + "/" if "/" in project["path"] else ""
        tracked = {
            path[len(prefix) :]
            for path in repository
            if path.startswith(prefix)
            and not any(
                part in ("test", "tests", "__tests__", "fixtures", "testdata")
                or part.endswith("-repotest")
                for part in path.split("/")
            )
        }
        imported, files = _import_scan(root, tracked)
        located = evidence.get((project_type, project["token"]), set())
        rows = []
        for dep, spec in sorted(deps.items()):
            if not _imported(dep, project_type, imported[project_type]):
                continue
            rows.append(
                {
                    "dependency": dep,
                    "spec": spec,
                    "importedInSource": True,
                    "withLocatedEvidence": _dep_key(project_type, dep) in located,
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
            + f"; {report['notScorable']} projects not scorable"
            + f"; {report['spelling']} purls spelled with other letter case"
        )
    elif args.command == "precision":
        for eco, entry in sorted(report["languages"].items()):
            share = f"{entry['share']:.3f}" if entry["share"] is not None else "n/a"
            print(
                f"precision[{eco}]: {entry['good']} of {entry['checked']} checked lines use the package (share {share})"
            )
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
