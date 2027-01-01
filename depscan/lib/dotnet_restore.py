"""The .NET restore output that dosai has to be told about.

``dotnet restore`` writes ``project.assets.json``, which lists the packages of
a project and where their assemblies are. dosai needs it to tell which
packages the code uses, and looks for it only below the directory it
analyzes. The artifacts output layout and a redirected
``BaseIntermediateOutputPath`` put the file elsewhere, so a run of dosai on
one project folder has to name it.

cdxgen works out where the build files make restore write and reads the file
there. The BOM names it as a source file of the packages, relative to the
scanned directory or as an absolute path, so no build file is read again
here. The BOM is not trusted to name the right file: a file is passed on only
when it is a ``project.assets.json`` that records a project file of the
scanned directory. dosai applies the same rule.
"""

import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from analysis_lib.evidence.adapters import as_dict, as_list
from analysis_lib.evidence.adapters.cdx_audit import SRC_FILE_PROPERTIES

ASSETS_FILE = "project.assets.json"
PROJECT_FILE_SUFFIXES = (".csproj", ".vbproj", ".fsproj")

#: How many files are named to dosai. cdxgen has the same limit.
MAX_RESTORE_OUTPUTS = 64

#: The largest assets file that is read. Those of large solutions have some
#: tens of megabytes.
_MAX_ASSETS_BYTES = 128 * 1024 * 1024

_MAX_PATH_CHARS = 4096
_SKIPPED_DIRS = ("node_modules", ".git")

#: The arguments that let dosai find restore output in another way, which
#: ``[tools.dosai] args`` can set.
_OWN_RESTORE_ARGS = ("--restore-output", "--restore", "--build")

#: How every gap starts. The console shortens a long line, so the effect comes
#: first.
_EFFECT = "used packages may show as unknown"

UNSUPPORTED = (
    f"{_EFFECT}: the restore output ({ASSETS_FILE}) lies outside the scanned folder and this "
    "dosai does not support --restore-output; upgrade dosai or set DOSAI_CMD to a newer one"
)


@dataclass
class RestoreOutputs:
    """What the BOM of a .NET scan says about its restore output."""

    #: The files to name to dosai: real paths, sorted.
    files: List[str] = field(default_factory=list)
    #: Why a file the BOM names is not among them, with the number of files.
    refused: Dict[str, int] = field(default_factory=dict)
    #: The project files that are the only source of some package.
    declaring: List[str] = field(default_factory=list)
    #: The projects whose restore output the BOM names, in comparison form.
    restored: Set[str] = field(default_factory=set)
    #: Whether dosai ran without the files because it has no option for them.
    unsupported: bool = False


def _inside(path: str, root: str) -> bool:
    """Whether the real path ``path`` lies below the real path ``root``.
    Windows paths compare without case."""
    path, root = os.path.normcase(path), os.path.normcase(root)
    try:
        return path != root and os.path.commonpath([path, root]) == root
    except ValueError:
        return False


def _local_path(value: Any) -> str:
    """``value`` when it can be a path on this machine, else nothing.

    A path that starts with two separators names another host on Windows, and
    looking at it already opens a connection there."""
    if (
        not isinstance(value, str)
        or not 0 < len(value) <= _MAX_PATH_CHARS
        or re.match(r"[\\/]{2}", value)
        or any(ord(char) < 32 for char in value)
    ):
        return ""
    return value


def _source_files(component: dict) -> Set[str]:
    """The manifests a BOM component was read from."""
    values = [
        prop.get("value")
        for prop in as_list(component.get("properties"))
        if isinstance(prop, dict) and prop.get("name") in SRC_FILE_PROPERTIES
    ]
    identities = as_dict(component.get("evidence")).get("identity")
    for identity in identities if isinstance(identities, list) else [identities]:
        for method in as_list(as_dict(identity).get("methods")):
            if isinstance(method, dict) and method.get("technique") == "manifest-analysis":
                values.append(method.get("value"))
    return {path for path in map(_local_path, values) if path}


def _located(value: str, base: str) -> str:
    """The real path of a file a BOM names. ``base`` is the directory cdxgen
    scanned. cdxgen shortens a path below the temporary directory to the part
    after it, so a file that is not below ``base`` is looked for there too."""
    path = os.path.normpath(os.path.join(os.path.abspath(base), value))
    if not os.path.isabs(value) and not os.path.lexists(path):
        temporary = os.path.join(os.environ.get("CDXGEN_TEMP_DIR") or tempfile.gettempdir(), value)
        if os.path.lexists(temporary):
            path = temporary
    return os.path.realpath(path)


def _recorded_project(assets_file: str, root: str) -> str:
    """The project file below ``root`` that an assets file was restored for,
    or nothing when it records none."""
    try:
        if os.path.getsize(assets_file) > _MAX_ASSETS_BYTES:
            return ""
        with open(assets_file, encoding="utf-8-sig") as handle:
            recorded = json.load(handle)["project"]["restore"]["projectPath"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return ""
    recorded = _local_path(recorded)
    if not os.path.isabs(recorded) or not recorded.lower().endswith(PROJECT_FILE_SUFFIXES):
        return ""
    project = os.path.realpath(recorded)
    return project if _inside(project, root) and os.path.isfile(project) else ""


def restore_outputs(
    documents: Iterable[Tuple[Any, str]],
    src_dir: str,
    allowed_paths: Optional[Sequence[str]] = None,
) -> RestoreOutputs:
    """The restore output to name to a dosai run on ``src_dir``.

    ``documents`` are the parsed BOMs of the scan, each with the directory its
    relative paths start from. ``allowed_paths`` are the only directories a
    server may read, when it is confined to some.
    """
    root = os.path.realpath(src_dir)
    allowed = None if allowed_paths is None else [os.path.realpath(p) for p in allowed_paths]
    named: Set[str] = set()
    declaring: Set[str] = set()
    for document, base in documents:
        for component in as_list(as_dict(document).get("components")):
            if not isinstance(component, dict):
                continue
            sources = _source_files(component)
            named.update(
                _located(source, base)
                for source in sources
                if os.path.normcase(re.split(r"[\\/]", source)[-1]) == ASSETS_FILE
            )
            if (
                str(component.get("purl") or "").startswith("pkg:nuget/")
                and sources
                and all(source.lower().endswith(PROJECT_FILE_SUFFIXES) for source in sources)
            ):
                declaring.update(_located(source, base) for source in sources)
    result = RestoreOutputs(declaring=sorted(p for p in declaring if _inside(p, root)))

    def refuse(reason: str) -> None:
        result.refused[reason] = result.refused.get(reason, 0) + 1

    for path in sorted(named):
        if not os.path.isfile(path):
            refuse("a named path is not an existing regular file")
        elif os.path.normcase(os.path.basename(path)) != ASSETS_FILE:
            refuse("a named path is a link to a file with another name")
        elif _inside(path, root):
            # dosai finds it itself.
            result.restored.add(os.path.normcase(_recorded_project(path, root)))
        elif allowed is not None and not any(_inside(path, place) for place in allowed):
            refuse("a named path lies outside what the server may read")
        elif len(result.files) == MAX_RESTORE_OUTPUTS:
            refuse(f"it is given no more than {MAX_RESTORE_OUTPUTS}")
        elif project := _recorded_project(path, root):
            result.files.append(path)
            result.restored.add(os.path.normcase(project))
        else:
            refuse("a named file records no project of the scanned folder")
    return result


def _unrestored_projects(outputs: RestoreOutputs, root: str) -> List[str]:
    """The projects that declare packages and have no restore output, neither
    named by the BOM nor below ``root``.

    An assets file below ``root`` that cannot be tied to a project may belong
    to any of them, and then none is reported."""
    missing = {
        os.path.normcase(project): project
        for project in outputs.declaring
        if os.path.normcase(project) not in outputs.restored
    }
    if not missing:
        return []
    for directory, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in _SKIPPED_DIRS]
        if ASSETS_FILE in files:
            project = _recorded_project(os.path.join(directory, ASSETS_FILE), root)
            if not project:
                return []
            missing.pop(os.path.normcase(project), None)
    return sorted(missing.values())


def restore_gaps(
    outputs: RestoreOutputs,
    src_dir: str,
    *,
    label_root: Optional[str] = None,
    extra_args: Sequence[str] = (),
) -> List[str]:
    """What the coverage states after a dosai run that could not read the
    restore output of every project.

    The projects are named relative to ``label_root``, the scanned tree, and
    ``extra_args`` are the user's own dosai arguments.
    """
    lines = [UNSUPPORTED] if outputs.unsupported else []
    for reason, count in sorted(outputs.refused.items()):
        lines.append(
            f"{_EFFECT}: the BOM names {count} restore output file{'s' if count > 1 else ''} "
            f"({ASSETS_FILE}) that dosai was not given, because {reason}"
        )
    if any(arg.split("=", 1)[0] in _OWN_RESTORE_ARGS for arg in extra_args):
        return lines
    root = os.path.realpath(src_dir)
    projects = _unrestored_projects(outputs, root)
    if projects:
        base = os.path.realpath(label_root or src_dir)
        labels = [os.path.relpath(path, base).replace(os.sep, "/") for path in projects]
        more = f" and {len(labels) - 3} more" if len(labels) > 3 else ""
        lines.append(
            f"{_EFFECT}: no restore output ({ASSETS_FILE}) is known for "
            f"{', '.join(labels[:3])}{more}; run dotnet restore; a cdxgen newer than "
            "13.12.0 is needed to find a file outside the scanned folder"
        )
    return lines
