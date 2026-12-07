"""Dump a scan directory to a normalised form for before-and-after comparisons.

The document carries the manifest with its timestamps, durations, absolute
paths and tool build ids removed, the findings file sorted by fingerprint,
and the evidence store's rows as ``depscan store dump`` prints them. Two
scans of the same inputs that agree on everything but their run times and
their directories dump identically, so a comparison of two runs isolates
what the code between them changed:

    uv run --no-sync python contrib/corpus/dump_scan_dir.py \
        --scan-dir <dir> > <item>.json

``--strip PATH`` removes one absolute prefix (the scans root of the run,
for example) before the generic scrubbing; repeat the option for every root
the manifests may name. The output is canonical JSON, so ``diff`` on two
runs' files shows exactly the documents' differences.
"""

import argparse
import json
import os
import re
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

#: Keys whose value is a run time or a document identity derived from one.
_TIMESTAMP_KEYS = frozenset(
    {"startUtc", "endUtc", "createdUtc", "generatedAt", "ageHours", "scanStartedUtc"}
)

#: Keys whose value names this machine or the directories it holds.
_PATH_KEYS = frozenset(
    {"sourceRoot", "directory", "path", "src", "scanDir", "reportsDir", "reports_dir"}
)

#: A tool build id behind a version: ``5.0.0+1a2b3c4`` and friends.
_BUILD_ID = re.compile(r"\+[0-9a-fA-F]{6,}\b")

#: An absolute POSIX path with at least two segments, inside a longer text.
_ABS_PATH_IN_TEXT = re.compile(r"(?<![\w~])/(?:Users|home|tmp|var|opt|private)/[\w.@+-]+(?:/[\w.@+-]+)+")

#: An RFC 3339 timestamp inside a longer text, with its fraction and zone.
_TIMESTAMP_IN_TEXT = re.compile(
    r"\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})?"
)


def scrub(value, strips):
    """The value with run times, machine paths and build ids replaced."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            name = str(key)
            if name in _TIMESTAMP_KEYS:
                out[name] = "<timestamp>"
            elif name in _PATH_KEYS and isinstance(item, str) and item:
                out[name] = "<path>"
            elif name == "handle":
                out[name] = "<handle>"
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
        return _ABS_PATH_IN_TEXT.sub("<path>", value)
    return value


def dump_scan_dir(scan_dir, strips):
    """The normalised document for one scan directory."""
    from depscan.lib import scan_directory
    from depscan.lib.store_rebuild import dump_store

    document = {"manifest": None, "findings": None, "evidence": None}
    manifest = scan_directory.read_manifest(scan_dir)
    if manifest is not None:
        # The file digests cover derived artifacts whose bytes carry the
        # run's identity (a BOM serial number, sqlite page layout, a
        # rendered report), so they are dropped; the documents themselves
        # are compared from the findings and the store dump below.
        for entry in manifest.get("files") or []:
            if isinstance(entry, dict):
                entry.pop("sha256", None)
                entry.pop("size", None)
        document["manifest"] = scrub(manifest, strips)
    findings = scan_directory.read_findings(scan_dir)
    if findings is not None:
        rows = findings.get("findings")
        if isinstance(rows, list):
            rows = sorted(rows, key=lambda f: str(f.get("id") or ""))
            findings = dict(findings, findings=rows)
        document["findings"] = scrub(findings, strips)
    store = os.path.join(scan_dir, scan_directory.EVIDENCE_DB_FILE)
    if os.path.isfile(store):
        lines = [line for line in dump_store(scan_dir).splitlines() if line.strip()]
        rows = [json.loads(line) for line in lines]
        for row in rows:
            # The artifact rows carry the file digests, and a BOM's bytes
            # carry its serial number, so the digests are dropped; the
            # records themselves compare in full.
            inner = row.get("row")
            if isinstance(inner, dict):
                inner.pop("sha256", None)
                inner.pop("size", None)
        document["evidence"] = [scrub(row, strips) for row in rows]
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
    args = parser.parse_args(argv)
    strips = [os.path.abspath(os.path.expanduser(p)) for p in args.strip]
    strips.sort(key=len, reverse=True)
    print(json.dumps(dump_scan_dir(args.scan_dir, strips), indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
