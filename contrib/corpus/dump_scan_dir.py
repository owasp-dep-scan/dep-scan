"""Dump a scan directory to a normalised form for before-and-after comparisons.

The document carries the manifest with its timestamps, durations, absolute
paths and tool build ids removed, the findings file sorted by fingerprint
(the finding id), the evidence store's rows as ``depscan store dump``
prints them, and normalised copies of the documents a grading or VDR
change shows in: every VDR (``*.vdr.json``), every SARIF file and every
license report. Two scans of the same inputs that agree on everything but
their run times and their directories dump identically, so a comparison of
two runs isolates what the code between them changed:

    uv run --no-sync python contrib/corpus/dump_scan_dir.py \
        --scan-dir <dir> > <item>.json

Relative paths and handles are kept: they name the same file or component
on every machine, and a change in them is a change worth seeing. Only
absolute paths are replaced. ``--strip PATH`` replaces one absolute prefix
(the scans root of the run, for example) before the generic scrubbing;
repeat the option for every root the manifests may name.

The manifest's file digests are kept, except for the files whose bytes
change on every run: a JSON document's digest is taken over its normalised
content (timestamps, serial numbers and absolute paths removed), so a BOM
or a VDR compares by what it says, and the files that are not JSON and
carry the run in their bytes (the evidence store, the rendered HTML and
console reports, the run log) lose theirs; the store is compared row by
row below instead.

``--drop-analyzers`` leaves the manifest's ``analyzers`` entries and the
stages' ``analyzer`` key out, for comparing a scan of this version with
one written before the entries existed. The output is canonical JSON, so
``diff`` on two runs' files shows exactly the documents' differences.
"""

import argparse
import hashlib
import json
import os
import re
import sys
from typing import Any, Dict

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

#: Keys whose value is a run time or a run identity: a timestamp, a
#: duration, a BOM serial number.
_TIMESTAMP_KEYS = frozenset(
    {
        "startUtc",
        "endUtc",
        "createdUtc",
        "generatedAt",
        "ageHours",
        "scanStartedUtc",
        "evaluatedUtc",
        "timestamp",
        "serialNumber",
        "startTimeUtc",
        "endTimeUtc",
    }
)

#: Keys whose value names a directory or file, replaced only when the
#: value is absolute: a relative path is the same on every machine.
_PATH_KEYS = frozenset(
    {"sourceRoot", "directory", "path", "src", "scanDir", "reportsDir", "reports_dir"}
)

#: A tool build id behind a version: ``5.0.0+1a2b3c4`` and friends.
_BUILD_ID = re.compile(r"\+[0-9a-fA-F]{6,}\b")

#: An absolute POSIX path with at least two segments, inside a longer text.
_ABS_PATH_IN_TEXT = re.compile(
    r"(?<![\w~])/(?:Users|home|tmp|var|opt|private)/[\w.@+-]+(?:/[\w.@+-]+)+"
)

#: An absolute Windows path inside a longer text.
_WIN_PATH_IN_TEXT = re.compile(r"\b[A-Za-z]:\\(?:[^\s\"'\\]+\\)*[^\s\"'\\]*")

#: An RFC 3339 timestamp inside a longer text, with its fraction and zone.
_TIMESTAMP_IN_TEXT = re.compile(
    r"\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})?"
)

#: A BOM serial number used as a reference (an annotation's subject).
_URN_UUID = re.compile(r"urn:uuid:[0-9a-fA-F-]{36}")

#: A date written out in prose, as cdxgen's SBOM annotation writes it.
_PROSE_DATE = re.compile(
    r"\b(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), "
    r"(?:January|February|March|April|May|June|July|August|September|October|November|December)"
    r" \d{1,2}, \d{4}\b"
)

#: The files whose bytes carry the run and that are not JSON documents
#: whose normalised content could stand in (an atom CPG is rebuilt with new
#: internal ids on every run): their digests are dropped.
_VOLATILE_SUFFIXES = (".db", ".atom", ".html", ".txt", ".log")


def _is_absolute(value: str) -> bool:
    """Whether ``value`` is an absolute path on any platform, or a home path."""
    return (
        value.startswith(("/", "~", "\\\\"))
        or bool(re.match(r"^[A-Za-z]:[\\/]", value))
        or value.startswith("file:/")
    )


def scrub(value, strips):
    """The value with run times, absolute machine paths and build ids
    replaced; relative paths and handles stay."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            name = str(key)
            if name in _TIMESTAMP_KEYS and item not in (None, ""):
                out[name] = "<timestamp>"
            elif name in _PATH_KEYS and isinstance(item, str) and item and _is_absolute(item):
                out[name] = "<path>"
            elif name == "platform":
                out[name] = "<platform>"
            else:
                out[name] = scrub(item, strips)
        return out
    if isinstance(value, list):
        return [scrub(item, strips) for item in value]
    if isinstance(value, str):
        for prefix in strips:
            if prefix and value.startswith(prefix):
                return "<path>"
        value = _BUILD_ID.sub("+<build>", value)
        value = _TIMESTAMP_IN_TEXT.sub("<timestamp>", value)
        value = _URN_UUID.sub("urn:uuid:<serial>", value)
        value = _PROSE_DATE.sub("<date>", value)
        value = _WIN_PATH_IN_TEXT.sub("<path>", value)
        return _ABS_PATH_IN_TEXT.sub("<path>", value)
    return value


def _canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _read_json(path):
    """The parsed JSON of ``path``, or None when it is not JSON."""
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError, RecursionError):
        return None


def _normalised_digest(path, relative, strips):
    """The SHA-256 of a JSON file's normalised content, in the stable order
    its content dump uses, or None for a file that is not JSON."""
    document = _read_json(path)
    if document is None:
        return None
    document = scrub(document, strips)
    normalise = _content_kind(relative)
    if normalise is not None:
        document = normalise(document)
    return hashlib.sha256(_canonical(document).encode("utf-8")).hexdigest()


def _file_digests(scan_dir, manifest, strips):
    """Replace each manifest file entry's digest with the one the
    comparison can use: the normalised content digest of a JSON file, the
    recorded digest of any other stable file, and none for a file whose
    bytes carry the run."""
    for entry in manifest.get("files") or []:
        if not isinstance(entry, dict):
            continue
        relative = str(entry.get("path") or "")
        full = os.path.join(scan_dir, *relative.split("/")) if relative else ""
        if relative.endswith(_VOLATILE_SUFFIXES):
            entry.pop("sha256", None)
            entry.pop("size", None)
            continue
        digest = (
            _normalised_digest(full, relative, strips) if full and os.path.isfile(full) else None
        )
        if digest is not None:
            entry["sha256"] = f"normalised:{digest}"
            entry.pop("size", None)


def _sorted_by_canonical(rows):
    return sorted(rows, key=_canonical)


def _vdr_content(document):
    """A VDR with its vulnerabilities and components in a stable order."""
    if not isinstance(document, dict):
        return document
    out = dict(document)
    for key in ("vulnerabilities", "components", "dependencies"):
        if isinstance(out.get(key), list):
            out[key] = _sorted_by_canonical(out[key])
    return out


def _sarif_content(document):
    """A SARIF log with each run's results and rules in a stable order."""
    if not isinstance(document, dict):
        return document
    out = dict(document)
    runs = []
    for run in out.get("runs") or []:
        if not isinstance(run, dict):
            runs.append(run)
            continue
        run = dict(run)
        run.pop("invocations", None)
        if isinstance(run.get("results"), list):
            run["results"] = _sorted_by_canonical(run["results"])
        driver = (
            (run.get("tool") or {}).get("driver") if isinstance(run.get("tool"), dict) else None
        )
        if isinstance(driver, dict) and isinstance(driver.get("rules"), list):
            driver["rules"] = _sorted_by_canonical(driver["rules"])
        runs.append(run)
    out["runs"] = runs
    return out


def _license_content(document):
    """A license report with its rows in a stable order."""
    if isinstance(document, list):
        return _sorted_by_canonical(document)
    if isinstance(document, dict):
        return {
            key: _sorted_by_canonical(value) if isinstance(value, list) else value
            for key, value in document.items()
        }
    return document


def _content_kind(relative: str):
    """Which normaliser a scan-directory file's content dump uses, or None
    for a file whose content is not dumped."""
    name = relative.rsplit("/", 1)[-1]
    if name.endswith(".vdr.json"):
        return _vdr_content
    if name.endswith((".sarif", ".sarif.json")):
        return _sarif_content
    if relative.startswith("analysis/license/") or (
        name.startswith("license-") and name.endswith(".json")
    ):
        return _license_content
    return None


def _contents(scan_dir, strips):
    """Normalised dumps of the VDRs, SARIF files and license reports the
    scan directory holds, keyed by relative path."""
    contents = {}
    for root, _dirs, files in os.walk(scan_dir):
        for name in files:
            full = os.path.join(root, name)
            relative = os.path.relpath(full, scan_dir).replace(os.sep, "/")
            normalise = _content_kind(relative)
            if normalise is None:
                continue
            document = _read_json(full)
            if document is None:
                contents[relative] = "<not JSON>"
                continue
            contents[relative] = normalise(scrub(document, strips))
    return dict(sorted(contents.items()))


def dump_scan_dir(scan_dir, strips, drop_analyzers=False) -> Dict[str, Any]:
    """The normalised document for one scan directory."""
    from depscan.lib import scan_directory
    from depscan.lib.store_rebuild import dump_store

    document: Dict[str, Any] = {
        "manifest": None,
        "findings": None,
        "evidence": None,
        "contents": {},
    }
    manifest = scan_directory.read_manifest(scan_dir)
    if manifest is not None:
        _file_digests(scan_dir, manifest, strips)
        if drop_analyzers:
            manifest.pop("analyzers", None)
            for stage in manifest.get("stages") or []:
                if isinstance(stage, dict):
                    stage.pop("analyzer", None)
        document["manifest"] = scrub(manifest, strips)
    findings = scan_directory.read_findings(scan_dir)
    if findings is not None:
        rows = findings.get("findings")
        if isinstance(rows, list):
            # The finding id is the fingerprint; two findings with one id
            # keep a stable order through their content.
            rows = sorted(rows, key=lambda f: (str(f.get("id") or ""), _canonical(f)))
            findings = dict(findings, findings=rows)
        document["findings"] = scrub(findings, strips)
    store = os.path.join(scan_dir, scan_directory.EVIDENCE_DB_FILE)
    if os.path.isfile(store):
        lines = [line for line in dump_store(scan_dir).splitlines() if line.strip()]
        rows = [json.loads(line) for line in lines]
        for row in rows:
            # An artifact row's digest covers a file whose bytes carry the
            # run (a BOM's serial number); the records compare in full.
            inner = row.get("row")
            if isinstance(inner, dict):
                inner.pop("sha256", None)
                inner.pop("size", None)
        document["evidence"] = [scrub(row, strips) for row in rows]
    document["contents"] = _contents(scan_dir, strips)
    return document


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scan-dir", required=True, help="The scan directory to dump.")
    parser.add_argument(
        "--strip",
        action="append",
        default=[],
        help="An absolute path prefix to replace with <path>; repeat as needed.",
    )
    parser.add_argument(
        "--drop-analyzers",
        action="store_true",
        help="Leave the manifest's analyzers entries and the stages' analyzer key out, "
        "to compare with a scan written before the entries existed.",
    )
    args = parser.parse_args(argv)
    strips = [os.path.abspath(os.path.expanduser(p)) for p in args.strip]
    strips.sort(key=len, reverse=True)
    print(
        json.dumps(
            dump_scan_dir(args.scan_dir, strips, drop_analyzers=args.drop_analyzers),
            indent=1,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
