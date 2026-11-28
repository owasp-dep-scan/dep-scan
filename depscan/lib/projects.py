"""Project roots of one project type inside a scanned tree.

A scan that runs the evidence path for a type with several projects in the
tree runs cdxgen once per project, from that project's directory, so the
BOM it writes carries the evidence for exactly that project's components
(the invocation matrix behind this module ran the commands by hand on the
cdxgen, dosai and cdxgen-plugins-bin trees). The marker file names below are
the ones cdxgen's own builders walk per ecosystem, so the roots found here
are the projects cdxgen would find; the walk is dep-scan's own so ``--exclude``
patterns and the directory skip list behave like every other dep-scan walk.

Three shapes are not plain manifest walks:

- Cargo workspaces resolve as one project: the topmost ``Cargo.toml`` is the
  root and its members come with it (``cargo metadata`` from any member
  returns the whole workspace).
- Gradle builds resolve as one build: the directory holding the
  ``settings.gradle*`` file is the root, and so is a directory holding a
  ``build.gradle*`` with no settings file of its own above it. The build
  files of the subprojects are not separate roots.
- ``.sln`` directories are not roots. A ``--no-recurse`` cdxgen run at a
  solution root produces no language components (its introspection names the
  ecosystem absent), so the ``*.csproj`` directories are the roots a scan
  starts from.
"""

import os
from typing import Dict, List, Sequence, Tuple

from depscan.lib.exclusions import ExclusionSet, project_roots

#: The manifest and lockfile names of each project type, matching the
#: patterns cdxgen's builders walk (docs/BOM_PIPELINE.md, lib/cli/*.js).
#: A name starting with ``.`` matches any file name with that suffix.
PROJECT_TYPE_MARKERS: Dict[str, Tuple[str, ...]] = {
    "js": (
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "deno.lock",
        "npm-shrinkwrap.json",
    ),
    "python": (
        "pyproject.toml",
        "poetry.lock",
        "Pipfile",
        "requirements.txt",
        "uv.lock",
        "setup.py",
    ),
    "java": ("pom.xml", "build.sbt", "gradle.lockfile"),
    "gradle": (
        "settings.gradle",
        "settings.gradle.kts",
        "build.gradle",
        "build.gradle.kts",
    ),
    "go": ("go.mod", "go.work"),
    "rust": ("Cargo.toml",),
    "php": ("composer.json",),
    "ruby": ("Gemfile", "*.gemspec"),
    "dotnet": ("*.csproj", "*.vbproj", "*.fsproj"),
    "swift": ("Package.swift",),
}

#: Types whose walk stops below the first root found.
TOPMOST_TYPES = ("rust", "gradle")

#: Directory names no walk of dep-scan's own enters: VCS data, dependency
#: caches and the two build-output trees whose layouts cannot hold a
#: project manifest (a Cargo ``target/`` and a dotnet ``obj/``). cdxgen
#: skips the VCS data and ``node_modules`` on its own walk; the build
#: outputs never carry a manifest it would read.
SKIPPED_DIRS = (".git", ".hg", ".svn", "node_modules", "target", "obj")


def _gradle_roots(src_dir: str, exclusions: ExclusionSet) -> List[str]:
    return project_roots(
        src_dir, exclusions, PROJECT_TYPE_MARKERS["gradle"], SKIPPED_DIRS, stop_below_roots=True
    )


def type_project_roots(
    src_dir: str, project_type: str, exclusions: ExclusionSet
) -> List[str]:
    """The project directories of ``project_type`` below ``src_dir``.

    The list is sorted, absolute and deduplicated; a type with no markers
    (a type dep-scan does not run per project, such as ``bom`` or
    ``universal``) gives an empty list.
    """
    ptype = str(project_type or "").lower()
    if ptype not in PROJECT_TYPE_MARKERS:
        return []
    stop = ptype in TOPMOST_TYPES
    roots = sorted(
        project_roots(
            src_dir,
            exclusions,
            PROJECT_TYPE_MARKERS[ptype],
            SKIPPED_DIRS,
            stop_below_roots=stop,
        )
    )
    if ptype == "java":
        # A Gradle build inside a tree of Maven projects is one project of
        # its own; its settings directory joins the pom and sbt roots.
        roots = sorted(set(roots) | set(_gradle_roots(src_dir, exclusions)))
    return roots


def safe_root_name(root: str, src_dir: str) -> str:
    """A file-name-safe token for one project root, stable for a given tree.

    The root's path below ``src_dir`` with every separator and unsafe
    character made ``_``; the scan root itself gives ``root``.
    """
    rel = os.path.relpath(os.path.abspath(root), os.path.abspath(src_dir))
    if rel == ".":
        return "root"
    name = rel.replace(os.sep, "_")
    return "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name) or "root"


def per_project_roots(
    src_dir: str, project_type: str, exclusions: ExclusionSet
) -> List[Tuple[str, str]]:
    """The (root, safe name) pairs of one type, in scan order.

    An empty list means the type has no marker tables (per-project treatment
    does not apply) or nothing was found below the scan root.
    """
    roots = type_project_roots(src_dir, project_type, exclusions)
    return [(root, safe_root_name(root, src_dir)) for root in roots]


def markers_for_type(project_type: str) -> Sequence[str]:
    """The marker file names of one project type, empty when it has none."""
    return PROJECT_TYPE_MARKERS.get(str(project_type or "").lower(), ())
