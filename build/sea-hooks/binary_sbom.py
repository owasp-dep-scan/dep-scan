#!/usr/bin/env python3
"""Write the CycloneDX SBOM of a standalone dep-scan binary.

A PyInstaller ``--onefile`` executable is a bootloader with a compressed
archive behind it, so a scan of the executable sees the bootloader and its
system libraries only. This tool describes what went into the archive:

* the Python distributions whose files PyInstaller collected, read from the
  table of contents it leaves in its work directory, with the versions
  installed in the locked environment;
* the CPython interpreter and the PyInstaller bootloader;
* the shared libraries and extension modules no distribution owns, as file
  components named by their place in the archive, with the sha256 of the file
  PyInstaller collected (PyInstaller signs libraries again on macOS, so the
  copy in a macOS binary differs from it);
* the bundled cdxgen, with the components of the SBOM cdxgen publishes for
  that release asset when there is one;
* the binary itself, with its sha256, as ``metadata.component``.

What is left out is recorded in ``metadata.properties``: the number of
standard library modules, the other files that belong to no distribution,
and that statically linked libraries are not listed.

Run it with the interpreter that ran PyInstaller, so that the installed
distributions are the ones that were bundled.

Usage:
    python binary_sbom.py --binary dist/depscan-linux-amd64 \\
        --work-dir build/depscan-linux-amd64 \\
        --cdxgen-version v13.12.0 --cdxgen-asset cdxgen-linux-amd64 \\
        --cdxgen-sha256-file build/local_bin/cdxgen.sha256 \\
        --output dist/depscan-linux-amd64.cdx.json
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import platform
import re
import sys
import sysconfig
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path

#: actions/attest refuses a larger SBOM.
MAX_SBOM_BYTES = 16 * 1024 * 1024

#: Components without which the SBOM does not describe a dep-scan binary.
REQUIRED_COMPONENTS = ("owasp-depscan", "blint", "cdxgen")

#: The type codes of the entries PyInstaller's tables of contents hold.
TOC_TYPECODES = frozenset(
    {"PYMODULE", "PYMODULE-1", "PYMODULE-2", "PYSOURCE", "EXTENSION", "BINARY", "DATA"}
)

#: What no table of contents can show.
STATIC_NOTE = "Libraries linked statically into a bundled file are not listed separately."

CDXGEN_RELEASES = "https://github.com/cdxgen/cdxgen/releases/download"


def _key(path: object) -> str:
    return os.path.normcase(os.path.realpath(str(path)))


def toc_entries(work_dir: Path) -> list[tuple[str, str, str]]:
    """``(name in the archive, source file, type)`` of everything PyInstaller
    collected, from ``Analysis-*.toc``."""
    tables = sorted(Path(work_dir).glob("Analysis-*.toc"))
    if not tables:
        raise SystemExit(f"no PyInstaller Analysis table of contents in {work_dir}")
    entries: dict[tuple[str, str], tuple[str, str, str]] = {}

    def walk(node):
        if isinstance(node, tuple) and len(node) == 3 and node[2] in TOC_TYPECODES:
            if isinstance(node[1], str) and os.path.isabs(node[1]):
                name = str(node[0]).replace("\\", "/")
                entries[(name, node[2])] = (name, node[1], node[2])
        elif isinstance(node, (list, tuple)):
            for child in node:
                walk(child)

    for table in tables:
        walk(ast.literal_eval(table.read_text(encoding="utf-8")))
    return sorted(entries.values())


def _editable_root(dist: metadata.Distribution) -> str | None:
    """The source directory of an editable install, else None."""
    text = dist.read_text("direct_url.json")
    if not text:
        return None
    data = json.loads(text)
    if not data.get("dir_info", {}).get("editable"):
        return None
    url = urllib.parse.urlparse(data.get("url", ""))
    if url.scheme != "file":
        return None
    return _key(urllib.request.url2pathname(url.path))


def attribute(
    sources: set[str], distributions=None, prefix: str | None = None
) -> tuple[list[metadata.Distribution], set[str]]:
    """The distributions that own at least one of ``sources``, and the sources
    none of them owns.

    A file of an installed distribution is matched by its RECORD. An editable
    install records no source files, so its files are matched by the source
    directory, the deepest one first; files under the environment itself are
    never matched that way, because the environment can sit inside the source
    directory of the project.
    """
    distributions = list(metadata.distributions() if distributions is None else distributions)
    prefix_key = _key(prefix or sys.prefix) + os.sep
    owners: dict[str, metadata.Distribution] = {}
    roots: list[tuple[str, metadata.Distribution]] = []
    for dist in distributions:
        for file in dist.files or []:
            owners[_key(dist.locate_file(file))] = dist
        root = _editable_root(dist)
        if root:
            roots.append((root + os.sep, dist))
    roots.sort(key=lambda item: len(item[0]), reverse=True)

    found: dict[str, metadata.Distribution] = {}
    unowned: set[str] = set()
    for source in sources:
        key = _key(source)
        dist = owners.get(key)
        if dist is None and not key.startswith(prefix_key):
            dist = next((d for root, d in roots if key.startswith(root)), None)
        if dist is None:
            unowned.add(source)
        else:
            found[_normalize(dist.metadata["Name"])] = dist
    return [found[name] for name in sorted(found)], unowned


def _sha256(path: str | os.PathLike) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def unowned_parts(
    entries: list[tuple[str, str, str]], unowned: set[str], stdlib: str | None = None
) -> tuple[list[dict], list[dict]]:
    """File components for the unowned shared libraries, and the properties
    that record what else of the unowned files the SBOM does not list.

    Only names inside the archive are written, never where a file came from.
    """
    stdlib_key = _key(stdlib or sysconfig.get_paths()["stdlib"]) + os.sep
    files: dict[str, dict] = {}
    standard: set[str] = set()
    other: set[str] = set()
    for name, source, kind in entries:
        if source not in unowned:
            continue
        if os.path.isabs(name):
            name = os.path.basename(name)
        if kind in ("BINARY", "EXTENSION"):
            files[name] = {
                "type": "file",
                "name": name,
                "bom-ref": f"file:{name}",
                "hashes": [{"alg": "SHA-256", "content": _sha256(source)}],
            }
        elif kind.startswith("PY") and _key(source).startswith(stdlib_key):
            standard.add(name)
        else:
            other.add(name)
    properties = [
        {"name": "depscan:sbom:omitted:stdlib-modules", "value": str(len(standard))},
        {"name": "depscan:sbom:omitted:files", "value": str(len(other))},
        {"name": "depscan:sbom:omitted:static-libraries", "value": STATIC_NOTE},
    ]
    if other:
        properties.append(
            {"name": "depscan:sbom:omitted:file-names", "value": " ".join(sorted(other))}
        )
    return [files[name] for name in sorted(files)], properties


def _normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def python_component(dist: metadata.Distribution) -> dict[str, object]:
    name = _normalize(dist.metadata["Name"])
    purl = f"pkg:pypi/{name}@{dist.version}"
    component: dict[str, object] = {
        "type": "library",
        "name": name,
        "version": dist.version,
        "purl": purl,
        "bom-ref": purl,
    }
    expression = (
        dist.metadata["License-Expression"] if "License-Expression" in dist.metadata else None
    )
    if expression:
        component["licenses"] = [{"expression": expression}]
    return component


def fetch_cdxgen_sbom(url: str) -> dict | None:
    """The SBOM cdxgen publishes for an asset, or None when it has none."""
    try:
        with urllib.request.urlopen(url, timeout=120) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def cdxgen_components(version: str, sha256: str, published: dict | None):
    """The components and dependencies that describe the bundled cdxgen."""
    version = version.removeprefix("v")
    purl = f"pkg:generic/%40cdxgen/cdxgen@{version}"
    root: dict[str, object] = {"type": "application", "bom-ref": purl, "purl": purl}
    components: list[dict] = []
    dependencies: list[dict] = []
    if published:
        described = published.get("metadata", {}).get("component") or {}
        if described.get("version") != version:
            raise SystemExit(
                f"the published cdxgen SBOM describes version {described.get('version')!r}, "
                f"not {version!r}"
            )
        root = {k: v for k, v in described.items() if k not in ("hashes", "components")}
        root.setdefault("bom-ref", purl)
        components = list(described.get("components") or []) + list(
            published.get("components") or []
        )
        dependencies = list(published.get("dependencies") or [])
    root.update(
        {
            "name": "cdxgen",
            "group": "@cdxgen",
            "version": version,
            "hashes": [{"alg": "SHA-256", "content": sha256}],
        }
    )
    return [root, *components], dependencies


def build_sbom(
    binary: Path,
    distributions: list[metadata.Distribution],
    cdxgen_version: str,
    cdxgen_sha256: str,
    published: dict | None,
    files: list[dict] | None = None,
    properties: list[dict] | None = None,
) -> dict:
    files = files or []
    versions = {_normalize(d.metadata["Name"]): d.version for d in distributions}
    depscan_version = versions.get("owasp-depscan")
    if not depscan_version:
        raise SystemExit("owasp-depscan is not among the bundled distributions")

    components = [python_component(dist) for dist in distributions]
    python_version = platform.python_version()
    components.append(
        {
            "type": "platform",
            "name": "cpython",
            "version": python_version,
            "purl": f"pkg:generic/cpython@{python_version}",
            "bom-ref": f"pkg:generic/cpython@{python_version}",
        }
    )
    extra, dependencies = cdxgen_components(cdxgen_version, cdxgen_sha256, published)
    components.extend(extra)
    components.extend(files)

    seen: set[str] = set()
    unique = []
    for component in components:
        ref = str(component.get("bom-ref") or "")
        if ref in seen:
            continue
        if ref:
            seen.add(ref)
        unique.append(component)

    root_ref = f"depscan-binary:{binary.name}"
    direct = [c["bom-ref"] for c in unique[: len(distributions) + 1]] + [extra[0]["bom-ref"]]
    direct += [c["bom-ref"] for c in files]
    graph = [{"ref": root_ref, "dependsOn": direct}]
    listed: set[str] = set()
    for entry in dependencies:
        ref = entry.get("ref")
        if ref in seen and ref not in listed:
            listed.add(ref)
            depends = [r for r in entry.get("dependsOn") or [] if r in seen]
            graph.append({"ref": ref, "dependsOn": depends})

    spec_version = "1.6"
    if published and published.get("specVersion", "") > spec_version:
        spec_version = published["specVersion"]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "component": {
                "type": "application",
                "name": binary.name,
                "version": depscan_version,
                "bom-ref": root_ref,
                "hashes": [{"alg": "SHA-256", "content": _sha256(binary)}],
            },
            "properties": properties or [],
        },
        "components": unique,
        "dependencies": graph,
    }


def write_sbom(document: dict, output: Path) -> None:
    """Check that the required components are listed and the file can be attested."""
    names = {component.get("name") for component in document["components"]}
    missing = [name for name in REQUIRED_COMPONENTS if name not in names]
    if missing:
        raise SystemExit(f"the binary SBOM does not list {', '.join(missing)}")
    data = json.dumps(document, separators=(",", ":")).encode("utf-8")
    if len(data) >= MAX_SBOM_BYTES:
        raise SystemExit(f"the binary SBOM is {len(data)} bytes; the limit is {MAX_SBOM_BYTES}")
    output.write_bytes(data)
    print(f"{output}: {len(document['components'])} components, {len(data)} bytes")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--work-dir", required=True, type=Path, help="PyInstaller work directory")
    parser.add_argument("--cdxgen-version", required=True)
    parser.add_argument("--cdxgen-asset", required=True, help="cdxgen release asset name")
    parser.add_argument("--cdxgen-sha256-file", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)

    fields = args.cdxgen_sha256_file.read_text(encoding="utf-8-sig").split()
    sha256 = fields[0].lower() if fields else ""
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise SystemExit(f"{args.cdxgen_sha256_file} holds no sha256")
    asset = args.cdxgen_asset.removesuffix(".exe")
    url = f"{CDXGEN_RELEASES}/{args.cdxgen_version}/{asset}-postbuild.cdx.json"
    published = fetch_cdxgen_sbom(url)
    if published is None:
        print(f"::warning::cdxgen publishes no SBOM at {url}")

    entries = toc_entries(args.work_dir)
    distributions, unowned = attribute({source for _, source, _ in entries})
    files, properties = unowned_parts(entries, unowned)
    bootloader = metadata.distribution("pyinstaller")
    if not any(_normalize(d.metadata["Name"]) == "pyinstaller" for d in distributions):
        distributions.append(bootloader)
    document = build_sbom(
        args.binary,
        distributions,
        args.cdxgen_version,
        sha256,
        published,
        files,
        properties,
    )
    write_sbom(document, args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
