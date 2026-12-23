#!/usr/bin/env python3
"""The corpus scorer: run dep-scan on the corpus, score it against the labels.

Every corpus item states what dep-scan must find and what it must not. This
script runs the item's scan (or reads a scan directory made earlier), scores
per item, per finding category and per join, and writes ``score.json`` with a
Markdown table beside it. A result dep-scan did not assess is its own column
with its reason; it is never a miss and never a clean pass.

Usage:
    # Run every item whose inputs are present, cloning what is missing; the
    # clones, scans and pulled data default to ~/.cache/depscan/corpus/
    python contrib/corpus/score.py --fetch

    # Score a few items, from scans made earlier
    python contrib/corpus/score.py --scan-dir /tmp/corpus-scans \
        --items js-express-realworld,py-vulpy

    # The CI subset, failing on a dropped floor or a fired negative control
    python contrib/corpus/score.py --subset ci --scans-root /tmp/corpus-scans \
        --testdata-root repotests-data --floors contrib/corpus/floors.json

Inputs are resolved without the network unless a repository clone is missing:
repository items are cloned at the pinned commit of the corpus root and
checked by the digest of ``git archive``; BOM items read the repo-test data
pulled by digest under ``--testdata-root``; fixture items are the committed
directories beside this manifest, checked by a digest over their contents.
contrib/corpus/inputs.py resolves them. The scorer runs a scanned
repository's build tooling only for the items whose arguments say
``--install-deps``, the Java repositories, because cdxgen links Maven packages
to source from their jar files (a fixture's own build script runs in the
fixture's copy). It never parses console output (it reads the scan directory
through :func:`depscan.api.load_scan`), and compares every purl through
``comparable_purl``.
"""

from __future__ import annotations

import argparse
import functools
import glob
import json
import os
import posixpath
import re
import sys
from pathlib import Path
from urllib.parse import unquote
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
for _src in (
    os.path.join(_REPO_ROOT, "packages", "analysis-lib", "src"),
    os.path.join(_REPO_ROOT, "packages", "xbom-lib", "src"),
):
    if os.path.isdir(_src):
        sys.path.insert(0, _src)

from analysis_lib import analyzers  # noqa: E402
from analysis_lib.evidence.store import read as read_store  # noqa: E402
from analysis_lib.purls import comparable_purl  # noqa: E402
from analysis_lib.reachability import get_reachability_impl  # noqa: E402
from analysis_lib.reachability import ReachabilityAnalysisKV  # noqa: E402

if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from contrib.corpus import crypto_table  # noqa: E402
from contrib.corpus.inputs import cache_dir, fixture_digest, git, resolve_payload  # noqa: E402
from vdb.lib.utils import parse_purl  # noqa: E402

#: The analysers the reachability scores are reported for, in report order.
ANALYZERS = ("FrameworkReachability", "SemanticReachability")


def stage_categories(registry=None):
    """Manifest stage name to the finding categories whose assessment
    depends on it, from the analyzer registry (the one
    ``analyzers.default()`` returns now when None): each analyzer's corpus
    stage gates the categories it emits. Two analyzers that name the same
    stage gate the union of their categories, in registration order."""
    registry = registry if registry is not None else analyzers.default()
    stages = {}
    for spec in registry.specs:
        if spec.corpus.stage:
            known = stages.get(spec.corpus.stage, ())
            stages[spec.corpus.stage] = known + tuple(
                category for category in spec.categories if category not in known
            )
    return stages


#: The shipped registry's stage map. A stage that did not complete turns
#: the category's score into a not-assessed entry with the stage's reason,
#: never into a zero; the scorer reads :func:`stage_categories` when it
#: scores, so this constant is for readers of the shipped map.
STAGE_CATEGORIES = stage_categories(analyzers.REGISTRY)

#: The finding categories an advisory match produces.
ADVISORY_CATEGORIES = ("vulnerability", "malware")

#: Component properties that record the image layer a component was found
#: in: the field the draft upstream issue asks for, and the two trivy writes.
LAYER_PROPERTIES = (
    "cdx:image:layerDigest",
    "aquasecurity:trivy:LayerDigest",
    "aquasecurity:trivy:LayerDiffID",
)

#: Component properties that name the manifest or lock file a component was
#: read from; cdxgen writes internal:SrcFile.
DECLARING_PATH_PROPERTIES = ("SrcFile", "internal:SrcFile", "depscan:srcFile")

#: The lifecycle phase each BOM file-name prefix stands for.
PHASE_PREFIXES = {"prebuild-": "pre-build", "build-": "build", "postbuild-": "post-build"}


class ScoreError(RuntimeError):
    """The scorer could not produce a score; the message says why."""


def load_json(path: str):
    """Read one JSON document, or None when it cannot be read."""
    try:
        with open(path, encoding="utf-8") as fp:
            return json.load(fp)
    except (OSError, ValueError):
        return None


@functools.lru_cache(maxsize=None)
def split_purl(purl: str):
    """A purl's comparable_purl form split into (key, version), or
    (comparable form, None) when it has no version. The version comes from
    the parsed purl, so a version that holds a slash once decoded
    (``refs/heads/main``) and the ``@`` of an npm scope are both read right."""
    comparable = comparable_purl(str(purl))
    if comparable[:9].lower() == "pkg:pypi/":
        # PyPI names compare equal under PEP 503: case and runs of "-", "_"
        # and "." do not matter.
        name, sep, version = comparable[9:].partition("@")
        comparable = "pkg:pypi/" + re.sub(r"[-_.]+", "-", name).lower() + sep + version
    try:
        version = (parse_purl(str(purl)) or {}).get("version")
    except Exception:  # noqa: BLE001 - an unparsable purl has no version to split
        version = None
    if version and comparable.lower().endswith("@" + str(version).lower()):
        return comparable[: -len(str(version)) - 1], comparable[-len(str(version)) :]
    return comparable, None


def purl_key(purl: str) -> str:
    """The version-less comparable key of a purl."""
    return split_purl(purl)[0]


def label_key(purl: str) -> str:
    """The key a label matches on: the whole comparable purl when the label
    names a version, so it matches only that version, and the version-less
    key otherwise, so it matches any version."""
    key, version = split_purl(purl)
    return f"{key}@{version}" if version is not None else key


def label_keys(purls) -> set:
    """The match keys of several label purls."""
    return {label_key(p) for p in purls or []}


def keys_of(purls) -> set:
    """Every key a seen purl answers to: its version-less key, and its whole
    comparable form when it carries a version. A label key is in this set
    exactly when the label matches one of the purls."""
    keys = set()
    for purl in purls or []:
        keys |= {purl_key(purl), label_key(purl)}
    return keys


def rate(hit_count: int, total: int):
    """A recall or precision rate, or None when nothing is labelled."""
    return round(hit_count / total, 4) if total else None


# ---------------------------------------------------------------------------
# corpus and labels


def load_manifest(path: str) -> dict:
    """Read the corpus manifest, refusing an unknown schema version."""
    document = load_json(path)
    if not isinstance(document, dict) or not isinstance(document.get("items"), list):
        raise ScoreError(f"Cannot read the corpus manifest '{path}'.")
    if document.get("schemaVersion") != 1:
        raise ScoreError(
            f"The corpus manifest '{path}' has schemaVersion "
            f"{document.get('schemaVersion')!r}, which this scorer does not know."
        )
    return document


def load_labels(manifest_dir: str, item: dict):
    """Read an item's label file, or None when it is missing."""
    document = load_json(os.path.join(manifest_dir, item.get("labels", "")))
    if document is not None and document.get("item") != item["name"]:
        raise ScoreError(
            f"The label file '{item.get('labels')}' names item "
            f"'{document.get('item')}', but the manifest item is '{item['name']}'."
        )
    return document


def select_items(manifest: dict, args) -> list:
    """The items this run scores, in manifest order."""
    items = manifest["items"]
    if args.items:
        wanted = {name.strip() for name in args.items.split(",") if name.strip()}
        unknown = sorted(wanted - {item["name"] for item in items})
        if unknown:
            raise ScoreError("The manifest holds no item named: " + ", ".join(unknown))
        items = [item for item in items if item["name"] in wanted]
    if args.subset:
        items = [item for item in items if item.get("subset") == args.subset]
        if not items:
            raise ScoreError(f"The subset '{args.subset}' holds no items.")
    return items


# ---------------------------------------------------------------------------
# scanning


def build_scan_options(item: dict, payload, reports_dir: str, profile=None):
    """The internal options of the item's scan command line: the payload,
    one ``-t`` with every type (a repeated ``-t`` replaces), then the item's
    arguments, converted the way the scan verb converts them. ``profile``
    names the scan profile of an item whose arguments name none."""
    from depscan.commands import build_parser
    from depscan.commands import checks as checks_table
    from depscan.commands.scan import _apply_target_options, detect_kind, scan_namespace

    tokens = ["scan", str(payload)]
    if item["scan"].get("types"):
        tokens += ["-t", *item["scan"]["types"]]
    tokens += ["--reports-dir", reports_dir, *(item["scan"].get("args") or [])]
    if item["scan"].get("lifecycles"):
        tokens += ["--lifecycle", *item["scan"]["lifecycles"]]
    if profile and "--profile" not in (item["scan"].get("args") or []):
        tokens += ["--profile", profile]
    args = build_parser().parse_args(tokens)
    resolution = checks_table.resolve(args)
    options = argparse.Namespace(**vars(scan_namespace(args, resolution=resolution)))
    kind, _ = detect_kind(str(payload), vars(args).get("project_type"))
    _apply_target_options(options, str(payload), kind, args, resolution)
    options.reports_dir = reports_dir
    options.no_banner = True
    return options, resolution


def run_item_scan(item: dict, payload, reports_dir: str, profile=None):
    """Run the item's scan through :func:`depscan.api.scan` with rendering
    off, and return (result, None) or (None, reason). The scan runs to its
    end; the workflow's job timeout bounds a scan that hangs."""
    from depscan import api

    options, resolution = build_scan_options(item, payload, reports_dir, profile)
    try:
        result = api.scan(
            options, render=False, checks_not_assessed=resolution.not_assessed or None
        )
    except api.ScanError as exc:
        return None, f"the scan stopped early: {exc}"
    except Exception as exc:  # noqa: BLE001 - a failed scan is the item's result
        return None, f"{type(exc).__name__}: {exc}"
    return result, None


# ---------------------------------------------------------------------------
# one item's scan directory, read once


class ItemScan:
    """One item's scan: the :class:`depscan.api.ScanResult` (or an object
    with its ``reports_dir``, ``findings``, ``manifest`` and
    ``project_types``), with the BOMs, evidence records and analyser results
    each read or computed once. ``src_dir`` is the scanned source, if any."""

    def __init__(self, item: dict, result, src_dir=None):
        self.item = item
        self.result = result
        self.reports_dir = result.reports_dir
        self.src_dir = src_dir if isinstance(src_dir, str) and os.path.isdir(src_dir) else None
        self._reach: dict = {}

    @property
    def findings(self) -> list:
        return list(getattr(self.result, "findings", None) or [])

    @property
    def stages(self) -> list:
        return (getattr(self.result, "manifest", None) or {}).get("stages") or []

    @property
    def project_types(self) -> list:
        return list(
            self.item.get("scan", {}).get("types")
            or getattr(self.result, "project_types", None)
            or []
        )

    @functools.cached_property
    def boms(self) -> dict:
        """Every ``sbom-*.cdx.json`` of the scan directory, by the file name's
        stem (``js``, ``build-js``, ``postbuild-python``)."""
        boms = {}
        try:
            names = sorted(os.listdir(self.reports_dir))
        except OSError:
            names = []
        for name in names:
            if name.startswith("sbom-") and name.endswith(".cdx.json"):
                bom = load_json(os.path.join(self.reports_dir, name))
                if isinstance(bom, dict):
                    boms[name[len("sbom-") : -len(".cdx.json")]] = bom
        return boms

    def components(self, phases=(None, "build")) -> list:
        """The component dicts of the BOMs of the given lifecycle phases,
        where a BOM without a phase prefix (a type BOM) is phase None."""
        return [
            component
            for stem, bom in self.boms.items()
            if next((p for pre, p in PHASE_PREFIXES.items() if stem.startswith(pre)), None)
            in phases
            for component in bom.get("components") or []
            if isinstance(component, dict)
        ]

    @functools.cached_property
    def evidence(self) -> list:
        """The scan directory's evidence records, or an empty list."""
        path = os.path.join(self.reports_dir, "evidence.db")
        if not os.path.isfile(path):
            return []
        try:
            return list(read_store(path))
        except (OSError, ValueError):
            return []

    def reach(self, analyzer: str):
        """One analyser's result over the scan directory, as (result, None),
        or (None, reason) when it produced nothing, which is a not-assessed
        entry, never a zero. Each analyser runs once per item."""
        if analyzer not in self._reach:
            evidence_file = os.path.join(self.reports_dir, "evidence.db")
            options = ReachabilityAnalysisKV(
                project_types=self.project_types,
                src_dir=self.src_dir or self.reports_dir,
                bom_dir=self.reports_dir,
                evidence_file=evidence_file if os.path.isfile(evidence_file) else None,
            )
            res = get_reachability_impl(analyzer, options).process()
            if not res.success and not (res.direct_purls or res.reached_purls):
                self._reach[analyzer] = (
                    None,
                    "the analyzer produced no result over this scan directory",
                )
            else:
                self._reach[analyzer] = (res, None)
        return self._reach[analyzer]


# ---------------------------------------------------------------------------
# finding categories and reachability


def brief(finding: dict, **extra) -> dict:
    """The id, rule and purls of a finding, for a score's lists."""
    return {
        "rule": finding.get("rule"),
        "purls": finding.get("components") or [],
        "id": finding.get("id"),
        **extra,
    }


def finding_files(finding: dict) -> set:
    """The files a finding's locations name, as written in the finding."""
    return {
        str(location.get("file"))
        for location in finding.get("locations") or []
        if isinstance(location, dict) and location.get("file")
    }


def finding_asset_identities(finding: dict) -> set:
    """The identity strings of the crypto assets a finding names."""
    return {
        str(asset.get("identity"))
        for asset in finding.get("assets") or []
        if isinstance(asset, dict) and asset.get("identity")
    }


def finding_locates(finding: dict, entry: dict) -> bool:
    """Whether the finding is of the entry's category and names one of the
    entry's locators. A locator is the purl, the file, or the crypto
    assets; a file is how a label names a finding in the scanned project's
    own source, which carries no purl of its own, and an asset is how a
    label names a finding the producers locate by what it is about (a
    certificate by its hash, an algorithm by its OID). An entry that names
    assets matches when any of its locators does, because producers give
    one or the other; an entry without assets keeps the older rule that
    every locator it names must hold."""
    if finding.get("category") != entry["category"]:
        return False
    purl_ok = bool(entry.get("purl")) and label_key(entry["purl"]) in keys_of(
        finding.get("components")
    )
    file_ok = bool(entry.get("file")) and entry["file"] in finding_files(finding)
    if not entry.get("assets"):
        return (not entry.get("purl") or purl_ok) and (not entry.get("file") or file_ok)
    asset_ok = all(asset in finding_asset_identities(finding) for asset in entry["assets"])
    return asset_ok or purl_ok or file_ok


def finding_matches(finding: dict, entry: dict) -> bool:
    """Whether a finding is of a label entry's category, carries one of its
    rules (any rule when the entry names none) and names one of its
    locators, in the sense :func:`finding_locates` spells."""
    rules = {str(rule).lower() for rule in entry.get("rules") or []}
    return finding_locates(finding, entry) and (
        not rules or str(finding.get("rule") or "").lower() in rules
    )


#: The finding categories whose labelled files are closed-world: a finding
#: in a file the labels name that no expected entry accounts for, by rule
#: as well as by place, is unexpected. Other categories keep the older
#: reading, where the rules list proves the advisory without bounding it.
CLOSED_WORLD_CATEGORIES = ("crypto",)


def _no_producer_rule(entry: dict) -> bool:
    """Whether an expected entry names a use no producer has a rule for:
    its rules list is empty, and its misuse class says why. Such an entry
    is recorded truth the findings cannot reach, so it counts apart from
    recall."""
    return "rules" in entry and not entry["rules"]


def finding_crypto_kind(finding: dict) -> str:
    """The ``crypto.kind`` property a finding carries, or an empty string."""
    for prop in finding.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == "crypto.kind":
            return str(prop.get("value") or "")
    return ""


def score_findings(findings: list, expected: list, forbidden: list) -> dict:
    """Score the findings of one result against expected and forbidden
    label entries of one category.

    Recall counts the expected (category, purl, rules) entries the result
    matched. Precision counts, over the findings on labelled purls, how many
    an expected entry accounts for; findings on purls no label names are
    neither hits nor misses, because the labels do not pass judgement on
    them. A fired forbidden entry (a negative control) is reported with the
    finding's id. In a closed-world category (crypto) a labelled file is
    judged by its rules too: a finding there that no expected entry names by
    file and rule is unexpected. An entry with no rules (no producer has a
    rule for the use) is listed under ``noProducerRule`` and takes no part
    in recall.
    """
    unreachable = [entry for entry in expected if _no_producer_rule(entry)]
    scorable = [entry for entry in expected if not _no_producer_rule(entry)]
    matched_findings = set()
    accounted = set()
    missed = []
    kind_checked = 0
    kind_wrong = []
    for entry in scorable:
        index = None
        for i, finding in enumerate(findings):
            if finding_matches(finding, entry):
                accounted.add(i)
                if index is None:
                    index = i
        if index is None:
            missed.append(entry)
            continue
        matched_findings.add(index)
        if entry.get("cryptoKind"):
            kind_checked += 1
            found = finding_crypto_kind(findings[index])
            if found != entry["cryptoKind"]:
                kind_wrong.append(
                    brief(findings[index], expected=entry["cryptoKind"], found=found)
                )
    hits = len(scorable) - len(missed)
    fired_pairs = [
        (control, index)
        for control in forbidden
        for index, finding in enumerate(findings)
        if finding_matches(finding, control)
    ]
    # A control with ``trackedBy`` names an open product gap: when it fires
    # it still counts against precision and is listed apart, but it does not
    # fail the run. One that stays quiet is listed so the label can drop it.
    fired = [
        brief(findings[index], reason=control.get("reason"))
        for control, index in fired_pairs
        if not control.get("trackedBy")
    ]
    tracked_fired = [
        brief(findings[index], reason=control.get("reason")) | {"trackedBy": control["trackedBy"]}
        for control, index in fired_pairs
        if control.get("trackedBy")
    ]
    fired_controls = {id(control) for control, _ in fired_pairs}
    tracked_quiet = [
        {"reason": control.get("reason"), "trackedBy": control["trackedBy"]}
        for control in forbidden
        if control.get("trackedBy") and id(control) not in fired_controls
    ]
    # A finding on a purl or in a file an expected entry names is a true
    # positive of the label even when its rule id differs: the rules list
    # proves the advisory, it does not bound it. Any other finding on a purl
    # or in a file the same category's controls name is unexpected; a
    # forbidden purl or file is controlled for its own category only.
    expected_keys = label_keys(e["purl"] for e in expected if e.get("purl"))
    expected_files = {e["file"] for e in expected if e.get("file")}
    expected_assets = {str(asset) for e in expected for asset in e.get("assets") or []}
    controlled: dict = {}
    controlled_files: dict = {}
    for control in forbidden:
        if control.get("purl"):
            controlled.setdefault(control["category"], set()).add(label_key(control["purl"]))
        if control.get("file"):
            controlled_files.setdefault(control["category"], set()).add(control["file"])

    def is_unexpected(index: int, finding: dict) -> bool:
        keys, files = keys_of(finding.get("components")), finding_files(finding)
        category = finding.get("category")
        if category in CLOSED_WORLD_CATEGORIES:
            labelled = expected_files | controlled_files.get(category, set())
            return index not in accounted and bool(files & labelled)
        if keys & expected_keys or files & expected_files:
            return False
        if finding_asset_identities(finding) & expected_assets:
            return False
        return bool(
            keys & controlled.get(category, set()) or files & controlled_files.get(category, set())
        )

    unexpected_indices = [
        index
        for index, finding in enumerate(findings)
        if index not in matched_findings and is_unexpected(index, finding)
    ]
    unexpected = [brief(findings[index]) for index in unexpected_indices]
    bad = set(unexpected_indices) | {index for _, index in fired_pairs}
    scored = {
        "expected": len(scorable),
        "hits": hits,
        "recall": rate(hits, len(scorable)),
        "unexpected": len(unexpected),
        # A finding that fired a control is a false positive too, counted once
        # when it is also unexpected.
        "precision": rate(hits, hits + len(bad)),
        "missed": missed,
        "unexpectedFindings": unexpected,
        "forbiddenFired": fired,
        "forbiddenFiredTracked": tracked_fired,
        "trackedControlsQuiet": tracked_quiet,
        "byRule": score_by_rule(findings, scorable, bad),
    }
    scored["byProducer"] = score_by_producer(scored["byRule"])
    if unreachable:
        scored["noProducerRule"] = unreachable
    if kind_checked:
        scored["cryptoKind"] = {
            "checked": kind_checked,
            "correct": kind_checked - len(kind_wrong),
            "wrong": kind_wrong,
        }
    return scored


def _entry_language(entry: dict) -> str:
    return crypto_table.language_of(entry.get("file") or "")


def score_by_rule(findings: list, expected: list, bad: set) -> dict:
    """Recall and precision per rule id an expected entry names.

    A rule's recall counts the entries naming it that a finding carrying
    exactly that rule located. An entry in a language the rule's producer
    does not read is left out of the rule's count, because that producer
    could not have fired it. A rule's precision counts the findings that
    carry it and are unexpected or fired a control, each finding once,
    against its located entries; a rule no entry names still gets a row
    for its false positives. An entry can name several rules and a rule
    can serve several entries; each pair counts once.
    """
    entries_by_rule: dict = {}
    for index, entry in enumerate(expected):
        language = _entry_language(entry)
        for name in entry.get("rules") or []:
            key = str(name).lower()
            producer = crypto_table.producer_of_rule(key)
            if producer and language and not crypto_table.reads(producer, language):
                continue
            entries_by_rule.setdefault(key, []).append(index)
    for index in bad:
        # A rule no entry names still shows its false positives.
        entries_by_rule.setdefault(str(findings[index].get("rule") or "").lower(), [])
    by_rule: dict = {}
    for key, indices in sorted(entries_by_rule.items()):
        hits = {
            index
            for index in indices
            if any(
                str(finding.get("rule") or "").lower() == key
                and finding_locates(finding, expected[index])
                for finding in findings
            )
        }
        bad_carrying = sum(
            1 for index in bad if str(findings[index].get("rule") or "").lower() == key
        )
        by_rule[key] = {
            "expected": len(indices),
            "hits": len(hits),
            "recall": rate(len(hits), len(indices)),
            "unexpected": bad_carrying,
            "precision": rate(len(hits), len(hits) + bad_carrying),
        }
    return by_rule


def score_by_producer(by_rule: dict) -> dict:
    """The per-rule rows grouped by the producer each rule belongs to, with
    a producer-wide row beside them. The producer's recall counts every
    (entry, rule) pair its rules name, so a producer is scored on what it
    can fire and never on another producer's hits; the categories' own
    recall and precision sum every engine and are no floor to pin."""
    producers: dict = {}
    for key, row in by_rule.items():
        producer = crypto_table.producer_of_rule(key) or "other"
        group = producers.setdefault(
            producer, {"expected": 0, "hits": 0, "unexpected": 0, "rules": {}}
        )
        group["expected"] += row["expected"]
        group["hits"] += row["hits"]
        group["unexpected"] += row["unexpected"]
        group["rules"][key] = row
    for group in producers.values():
        group["recall"] = rate(group["hits"], group["expected"])
        group["precision"] = rate(group["hits"], group["hits"] + group["unexpected"])
    return dict(sorted(producers.items()))


def stage_outcome(scan: ItemScan, category: str):
    """Whether the stages behind a category ran, as (reason, skipped types).

    Stages are recorded per project type. A category is not assessed (a
    reason comes back) only when no stage that produces it completed for any
    project type; otherwise the reason is None and the types whose stage did
    not complete are listed beside the score.

    An analyzer whose corpus stage the manifest no longer records as a
    stage (blint's binary review, once its ``binary-review`` stage) is read
    from its analyzer entries instead: a completed entry is the stage that
    completed and a failed one the stage that failed, the two outcomes the
    stage recorded, so the scorer gates the category as it always did. A
    not-assessed entry is a stage that did not complete, with the entry's
    reason: an analyzer whose type the inventory dropped never ran, and its
    category is not assessed rather than scored as a miss.
    """
    names = [name for name, cats in stage_categories().items() if category in cats]
    stages = [stage for stage in scan.stages if stage.get("name") in names]
    manifest = getattr(scan.result, "manifest", None) or {}
    entries = manifest.get("analyzers")
    if isinstance(entries, list):
        recorded = {stage.get("name") for stage in scan.stages}
        gated = {
            spec.name: spec.corpus.stage
            for spec in analyzers.default().specs
            if spec.corpus.stage in names and spec.corpus.stage not in recorded
        }
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("name") not in gated:
                continue
            if entry.get("status") not in ("completed", "failed", "not-assessed"):
                continue
            stages.append(
                {
                    "name": gated[entry["name"]],
                    "projectType": entry.get("projectType"),
                    "status": entry.get("status"),
                    "reason": entry.get("reason"),
                }
            )
    skipped = [
        {
            "projectType": stage.get("projectType") or "",
            "stage": stage.get("name"),
            "status": stage.get("status"),
            "reason": stage.get("reason")
            or f"the {stage.get('name')} stage {stage.get('status')}",
        }
        for stage in stages
        if stage.get("status") != "completed"
    ]
    if not stages or len(skipped) < len(stages):
        return None, skipped
    return "; ".join(
        f"{entry['projectType']}: {entry['reason']}" if entry["projectType"] else entry["reason"]
        for entry in skipped
    ), skipped


def score_categories(scan: ItemScan, labels: dict) -> dict:
    """Every category the findings or the labels name, plus every category
    whose stage did not complete: an unassessed check is its own column,
    never silence."""
    findings = scan.findings
    section = labels.get("findings") or {}
    expected = section.get("expected") or []
    forbidden = section.get("forbidden") or []
    names = {str(f.get("category")) for f in findings}
    names |= {e["category"] for e in expected + forbidden}
    names |= {
        category
        for cats in stage_categories().values()
        for category in cats
        if stage_outcome(scan, category)[0]
    }
    categories = {}
    for category in sorted(names):
        reason, skipped = stage_outcome(scan, category)
        if reason:
            categories[category] = {
                "status": "not-assessed",
                "reason": reason,
                "recall": None,
                "precision": None,
            }
            continue
        own_expected = [e for e in expected if e["category"] == category]
        own_forbidden = [e for e in forbidden if e["category"] == category]
        scored = score_findings(findings, own_expected, own_forbidden)
        if own_expected or own_forbidden:
            scored["status"] = "assessed"
        else:
            scored["status"] = "unlabelled"
            scored["reason"] = "the item labels no expected or forbidden findings of this category"
        if skipped:
            scored["notAssessedTypes"] = skipped
        if category == "crypto":
            gate_producer_rows(scored, scan)
        categories[category] = scored
    return categories


def score_purl_set(keys: set, used: set, unused: set, unmapped_used: int = 0) -> dict:
    """Recall and precision of one purl set against used and unused labels.

    Recall is the share of used packages the set holds, where the
    ``unmapped_used`` names the derivation could not turn into a purl count
    as used packages the set misses. Precision is the share of used packages
    among everything the set holds that a label covers; a purl no label
    names counts nowhere, because the labels do not pass judgement on it.
    """
    labelled = keys & (used | unused)
    true_positive = keys & used
    return {
        "recall": rate(len(true_positive), len(used) + unmapped_used),
        "unmappedUsed": unmapped_used,
        "precision": rate(len(true_positive), len(labelled)),
        "missed": sorted(used - keys),
        "wrong": sorted(keys & unused),
        "labelledSeen": len(labelled),
        "seen": len({purl_key(key) for key in keys}),
    }


def usage_labels(labels: dict):
    """The used and unused label keys of an item, and the number of used
    names the derivation left unmapped."""
    section = labels.get("reachability") or {}
    return (
        label_keys(e["purl"] for e in section.get("used") or []),
        label_keys(e["purl"] for e in section.get("unused") or []),
        len(section.get("unmapped") or {}),
    )


#: The finding categories whose exploitability grading has a reach axis.
REACH_GRADED_CATEGORIES = ("vulnerability", "malware")


def reach_assessed_share(findings: list) -> dict:
    """The share of findings whose reach axis was assessed, by purl type.

    Only the categories the exploitability grading covers count:
    vulnerability and malware findings. A supply-chain or license finding
    has no reach axis to assess, so counting it would lower the share of an
    ecosystem by the number of its packages cdx-audit reported on. A counted
    finding's reach is assessed when the grading graded the reach axis at
    anything but ``not_assessed``. The shares are what the floors of a
    polyglot repository item pin: per ecosystem, the smallest share of
    findings the scan must judge reachability for.
    """
    counts: dict = {}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if finding.get("category") not in REACH_GRADED_CATEGORIES:
            continue
        types = set()
        for purl in finding.get("components") or []:
            if isinstance(purl, str) and purl.startswith("pkg:") and "/" in purl:
                types.add(purl[4:].split("/", 1)[0].split("?")[0].lower() or "other")
        axes = (finding.get("exploitability") or {}).get("axes") or {}
        assessed = axes.get("reach") not in (None, "not_assessed")
        for ptype in types or {"other"}:
            entry = counts.setdefault(ptype, {"findings": 0, "reachAssessed": 0})
            entry["findings"] += 1
            if assessed:
                entry["reachAssessed"] += 1
    return {
        ptype: {
            "findings": entry["findings"],
            "share": rate(entry["reachAssessed"], entry["findings"]),
        }
        for ptype, entry in sorted(counts.items())
    }


def score_reachability(scan: ItemScan, labels: dict) -> dict:
    """Both analysers scored against the reachability labels, per project."""
    used, unused, unmapped = usage_labels(labels)
    scores = {}
    for analyzer in ANALYZERS:
        res, reason = scan.reach(analyzer)
        if res is None:
            scores[analyzer] = {"status": "not-assessed", "reason": reason}
            continue
        scores[analyzer] = {
            "status": "assessed",
            "direct": score_purl_set(keys_of(res.direct_purls), used, unused, unmapped),
            "reached": score_purl_set(keys_of(res.reached_purls), used, unused, unmapped),
        }
    return scores


# ---------------------------------------------------------------------------
# crypto inventory


#: The producers whose crypto records the inventory scorer reads, the same
#: names the evidence adapter and the store carry.
CRYPTO_PRODUCERS = ("cdxgen", "golem", "dosai", "kosi", "rusi")

#: The engines whose crypto pass the manifest's run block records and whose
#: score is not assessed, never zero, when the pass did not complete.
CRYPTO_ENGINES = ("golem", "rusi", "kosi", "dosai")


def _identity_fields(identity: str) -> dict:
    fields = {}
    for part in str(identity).split(";"):
        if "=" in part:
            key, _, value = part.partition("=")
            fields[key] = value
    return fields


def _norm_name(name) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


def _crypto_run_block(scan: ItemScan) -> dict:
    """The crypto analyzer entries' run block, merged across the project
    types: a producer counts as completed when its pass completed for any
    type, and its reasons are joined when it never did. The coverage block
    is the languages' union."""
    manifest = getattr(scan.result, "manifest", None) or {}
    producers: dict = {}
    languages: dict = {}
    for entry in manifest.get("analyzers") or []:
        if not (isinstance(entry, dict) and entry.get("name") == "crypto"):
            continue
        run = entry.get("run") or {}
        for name, block in (run.get("producers") or {}).items():
            known = producers.setdefault(name, {})
            if block.get("status") == "completed" or not known:
                producers[name] = dict(block)
        for language, block in ((run.get("coverage") or {}).get("languages") or {}).items():
            known = languages.setdefault(language, {})
            if block.get("status") == "assessed" or not known:
                languages[language] = dict(block)
    coverage = {"languages": languages} if languages else None
    return {"producers": producers, "coverage": coverage}


def _producer_state(run_block: dict, producer: str, has_records: bool):
    """A producer's pass status and reason from the run block: a producer
    the block does not name completed when it left records, and otherwise
    did not run at all."""
    block = run_block["producers"].get(producer) or {}
    status = block.get("status") or ("completed" if has_records else "not-assessed")
    reason = block.get("reason") or f"the scan recorded no {producer} crypto pass"
    return status, reason


def gate_producer_rows(scored: dict, scan: ItemScan) -> None:
    """Replace the per-producer finding rows of an engine whose crypto pass
    did not complete with a not-assessed entry and its reason: an engine
    that never ran has not missed anything. cdx-audit audits the CBOM and
    has no pass of its own, so its rows stay."""
    run_block = _crypto_run_block(scan)
    findings = scan.findings
    for producer in CRYPTO_ENGINES:
        if producer not in scored.get("byProducer", {}):
            continue
        has_records = any(
            (finding.get("producer") or {}).get("name") == producer for finding in findings
        )
        status, reason = _producer_state(run_block, producer, has_records)
        if status != "completed":
            scored["byProducer"][producer] = {"status": status, "reason": reason}


def _record_assets(record):
    """The (identity) strings of the crypto assets a record names."""
    subject = getattr(record, "subject", None)
    assets = getattr(subject, "assets", None) or []
    return [str(getattr(asset, "identity", "") or "") for asset in assets]


def _record_files(record) -> set:
    """The files a record's locations name; an empty set for a record the
    producer did not attribute to any file."""
    return {
        str(getattr(location, "file", "") or "")
        for location in getattr(record, "locations", None) or []
        if getattr(location, "file", None)
    }


def _field_value(key: str, value: str) -> str:
    """A canonical field value for matching: case folded, and a
    fingerprint compared without its digest-algorithm prefix, which the
    labels and the records spell differently."""
    value = str(value).strip().lower()
    if key == "fingerprint":
        _, _, tail = value.rpartition(":")
        return tail
    return value


def _entry_field_sets(entry: dict) -> list:
    """The identity field sets an inventory entry accepts: the entry's
    asset string may spell alternatives separated by ``|`` when the same
    algorithm has two standard identifiers (AES's generic OID and its GCM
    one, for instance)."""
    sets = []
    for alternative in str(entry.get("asset") or "").split("|"):
        fields = _identity_fields(alternative)
        if fields:
            sets.append(fields)
    return sets or [{}]


def _record_names_asset(record, entry: dict) -> bool:
    """Whether an evidence record's crypto assets name an inventory entry's
    asset: one of the entry's field sets is present in one of the record's
    assets, or, when the record spells none of them, its plain name matches
    the entry's. A fingerprint compares without its digest-algorithm
    prefix, and its case does not matter. The file is not looked at here;
    :func:`_record_in_scope` decides whether the record may answer for the
    entry's file."""
    field_sets = _entry_field_sets(entry)
    entry_name = entry.get("name")

    def spell_ok(record_fields: dict) -> bool:
        for fields in field_sets:
            if fields and all(
                key in record_fields
                and _field_value(key, record_fields[key]) == _field_value(key, value)
                for key, value in fields.items()
            ):
                return True
        if entry_name and not any(key in record_fields for fields in field_sets for key in fields):
            return _norm_name(record_fields.get("name")) == _norm_name(entry_name)
        return False

    return any(spell_ok(_identity_fields(identity)) for identity in _record_assets(record))


def _record_in_scope(record, entry: dict) -> bool:
    """Whether the record may answer for the entry's file. A file-level
    entry is answered only by a record that names the file: a record the
    producer did not attribute to a file is reported as unlocated and
    never satisfies the label, because a label that names a file is a
    claim about that file. An entry with no file is answered by any
    record."""
    if not entry.get("file"):
        return True
    return str(entry["file"]) in _record_files(record)


#: The words of a record's primitive or operation that state each label
#: function.
_FUNCTION_WORDS = {
    "digest": ("hash", "digest", "message-digest"),
    "encrypt": ("encrypt", "block-cipher", "stream-cipher", "cipher", "ae", "aead"),
    "sign": ("sign", "signature"),
    "key-exchange": ("key-agree", "key-agreement", "key-exchange", "kem"),
    "mac": ("mac",),
}


def _stated_parameter(record):
    """The key size or curve a record states, or None. Only the producer's
    own attributes count; nothing is derived from the algorithm's name."""
    attributes = getattr(record, "attributes", None)
    if isinstance(attributes, dict):
        for key in ("keySizeBits", "curve"):
            if attributes.get(key):
                return str(attributes[key]).strip().lower()
    return None


def _stated_function(record):
    """The label function a record's primitive or operation states, or None
    when it states none of them."""
    attributes = getattr(record, "attributes", None)
    if not isinstance(attributes, dict):
        return None
    for key in ("primitive", "operation"):
        word = str(attributes.get(key) or "").strip().lower()
        if not word:
            continue
        for function, words in _FUNCTION_WORDS.items():
            if word in words:
                return function
    return None


def _detail_counts(matches: dict, entries: list, key: str, stated) -> dict:
    """How many hit entries carry the label detail, how many of those a
    matching record states, and how many of the stated ones are right."""
    checked = stated_count = correct = 0
    for index, records in matches.items():
        wanted = entries[index].get(key)
        if not wanted:
            continue
        checked += 1
        values = [value for value in (stated(record) for record in records) if value]
        if not values:
            continue
        stated_count += 1
        if str(wanted).strip().lower() in values:
            correct += 1
    return {"expected": checked, "stated": stated_count, "correct": correct}


def score_inventory(scan: ItemScan, labels: dict) -> dict:
    """The crypto inventory scored per producer against the labels.

    A producer's recall counts the expected assets in the languages it
    reads, from the corpus's producer table, that its attributed records
    name. A record the producer did not attribute to a file never satisfies
    a label that names one; it counts as ``unlocated``. Labelled files are
    closed-world: a record in a file some entry or control names, whose
    asset the labels do not list for that file, is unexpected. Precision
    counts records: the records that match an expected entry against those
    plus the fired controls and the unexpected records. Assets in files no
    label names, and correct records for entries in languages the table does
    not credit to the producer, are ``unjudged``. A producer
    whose stage block did not complete, or that left no record, is a
    not-assessed entry with its reason, never a zero: not having run is
    not having missed.
    """
    section = labels.get("inventory") or {}
    expected = section.get("expected") or []
    controls = section.get("forbidden") or []
    labelled_files = {str(e["file"]) for e in expected + controls if e.get("file")}
    run_block = _crypto_run_block(scan)
    records = []
    seen = set()
    for record in scan.evidence:
        if getattr(getattr(record, "producer", None), "name", "") not in CRYPTO_PRODUCERS:
            continue
        # The inventory is what the producer perceived, not the weaknesses
        # it judged, so the weakness records stay out.
        if getattr(record, "kind", "") != "occurrence":
            continue
        assets = tuple(sorted(identity for identity in _record_assets(record) if identity))
        # A record that names no crypto asset (cdxgen's plain component
        # occurrences share the producer name) is not inventory.
        if not assets:
            continue
        # cdxgen writes the tree's crypto into every project type's BOM, so
        # the same use arrives once per BOM; it is one use.
        key = (
            record.producer.name,
            assets,
            tuple(
                sorted(
                    (
                        str(getattr(location, "file", "") or ""),
                        getattr(location, "line", None) or 0,
                    )
                    for location in getattr(record, "locations", None) or []
                )
            ),
        )
        if key in seen:
            continue
        seen.add(key)
        records.append(record)
    scores = {"coverage": run_block.get("coverage"), "producers": {}}
    fired = []
    for producer in CRYPTO_PRODUCERS:
        producer_records = [record for record in records if record.producer.name == producer]
        status, reason = _producer_state(run_block, producer, bool(producer_records))
        if status != "completed":
            scores["producers"][producer] = {"status": status, "reason": reason}
            continue
        own_expected = [
            entry for entry in expected if crypto_table.reads(producer, entry.get("language"))
        ]
        matches: dict = {}
        unlocated = unjudged = unexpected = producer_fired = 0
        for record in producer_records:
            if not _record_files(record):
                unlocated += 1
            index = next(
                (
                    i
                    for i, entry in enumerate(own_expected)
                    if _record_in_scope(record, entry) and _record_names_asset(record, entry)
                ),
                None,
            )
            if index is not None:
                matches.setdefault(index, []).append(record)
                continue
            if any(
                _record_in_scope(record, entry) and _record_names_asset(record, entry)
                for entry in expected
            ):
                # A correct record for an entry in a language the table does
                # not credit to this producer: right, but not this producer's
                # to score.
                unjudged += 1
                continue
            files = _record_files(record)
            control = next(
                (
                    c
                    for c in controls
                    if _record_names_asset(record, c)
                    and (not c.get("file") or str(c["file"]) in files)
                ),
                None,
            )
            if control is not None:
                producer_fired += 1
                fired.append(
                    {
                        "producer": producer,
                        "reason": control.get("reason"),
                        "assets": sorted(
                            identity for identity in _record_assets(record) if identity
                        ),
                    }
                )
            elif files & labelled_files:
                unexpected += 1
            else:
                unjudged += 1
        hits = len(matches)
        scores["producers"][producer] = {
            "status": "completed",
            "expected": len(own_expected),
            "hits": hits,
            "recall": rate(hits, len(own_expected)),
            "unlocated": unlocated,
            "unjudged": unjudged,
            "unexpected": unexpected,
            # Precision counts records on both sides: a producer that reports
            # one labelled use on five lines is right five times.
            "precision": rate(
                sum(len(found) for found in matches.values()),
                sum(len(found) for found in matches.values()) + producer_fired + unexpected,
            ),
            "parameterSet": _detail_counts(
                matches, own_expected, "parameterSet", _stated_parameter
            ),
            "function": _detail_counts(matches, own_expected, "function", _stated_function),
        }
    scores["forbiddenFired"] = fired
    return scores


# crypto reach


#: The label reach classes that mean the program reaches the use from an
#: entry point.
REACHED_REACH_CLASSES = ("handler", "background")

#: The classes that mean the use is not in what ships: test or example
#: code, and dead code.
UNSHIPPED_REACH_CLASSES = ("test", "dead")

#: The axis values the reach attributes carry that read as reached and as
#: dead, the vocabulary the exploitability grading reads.
REACHED_ANSWERS = ("proven", "likely")
DEAD_ANSWERS = ("unlikely", "refuted")

#: The record attributes the crypto reach work writes.
_REACH_ATTR = "crypto:reach"
_REACH_ENGINE_ATTR = "crypto:reachEngine"
_REACH_GRANULARITY_ATTR = "crypto:reachGranularity"
_PRESENCE_ATTR = "crypto:presence"


def _crypto_reach_answers(scan: ItemScan) -> dict:
    """The reach answers of one scan, by file and by producer and
    granularity.

    Every crypto occurrence or weakness record that carries an answer
    contributes its answer under the file it names, keyed by the producer
    whose record carries it and the granularity the answer was given at:
    the corpus's producer table scopes which languages an answer is scored
    over, and no cell sums two producers' answers. The answering tool
    behind the producer (atom-tools for the golem, rusi and kosi joins, the
    atom slices for the flow answers) is named by the record's own
    ``crypto:reachEngine`` attribute."""
    answers: dict = {}
    for record in scan.evidence:
        producer = getattr(getattr(record, "producer", None), "name", "")
        if producer not in CRYPTO_PRODUCERS:
            continue
        if getattr(record, "kind", "") not in ("occurrence", "weakness"):
            continue
        attributes = getattr(record, "attributes", None) or {}
        if not attributes.get(_REACH_ENGINE_ATTR):
            continue
        for location in getattr(record, "locations", None) or []:
            file = getattr(location, "file", "") or ""
            if not file:
                continue
            cells = answers.setdefault(file, {})
            key = (producer, str(attributes.get(_REACH_GRANULARITY_ATTR) or ""))
            answer = {
                "producer": producer,
                "reach": attributes.get(_REACH_ATTR),
                "presence": attributes.get(_PRESENCE_ATTR),
            }
            held = cells.get(key)
            cells[key] = answer if held is None else _merge_answers(held, answer)
    return answers


#: The reach answers from the strongest to the weakest. Several records of
#: one file give one answer per cell: the strongest reach any of them gives,
#: so the scores do not depend on the order the records came in.
_REACH_ORDER = ("proven", "likely", "unknown", "unlikely", "not_assessed")


def _reach_rank(value) -> int:
    return _REACH_ORDER.index(value) if value in _REACH_ORDER else len(_REACH_ORDER)


def _merge_answers(first: dict, second: dict) -> dict:
    """One file's two records of one cell as one answer: the strongest
    reach, and presence ``unlikely`` only when both records say so (a file
    with a reached use is in the shipping tree)."""
    reach = min((first.get("reach"), second.get("reach")), key=_reach_rank)
    unshipped = first.get("presence") == "unlikely" and second.get("presence") == "unlikely"
    return {
        "producer": first["producer"],
        "reach": reach,
        "presence": "unlikely" if unshipped else None,
    }


def _package_grain_answers(answers: dict) -> dict:
    """The package-grain answers of one scan, by directory.

    A package answer covers every file of the package it was given on: the
    engine reports the package on the file of its own finding, and the
    labelled use may sit in a sibling file of the same Go or Rust package.
    Function, record and flow answers stay where they were given."""
    by_dir: dict = {}
    for file, cells in answers.items():
        directory = posixpath.dirname(file)
        if not directory:
            continue
        dir_cells = by_dir.setdefault(directory, {})
        for key, answer in cells.items():
            if key[1] == "package" and key not in dir_cells:
                dir_cells[key] = answer
    return by_dir


def score_crypto_reach(scan: ItemScan, labels: dict) -> dict:
    """The reach answers scored per engine and granularity against the
    labels' reach classes.

    A labelled use is correct when the engine's answer for its file says
    what the label says: reached (``handler``, ``background``) when the
    answer is proven or likely; unshipped with its evidence
    (``test``) when presence reads unlikely; dead (``dead``) when reach
    reads unlikely. A cell is one engine at one granularity, over the
    labelled entries in the languages the producer behind the engine
    reads: nothing is summed across engines, and four granularities do not
    average into one number. Precision counts the reached answers on
    labelled files, so an engine that answers reached on a test-file entry
    loses it there. A label no engine answered is counted apart, with its
    files, because no answer is not a wrong answer."""
    section = labels.get("findings") or {}
    expected = [entry for entry in section.get("expected") or [] if entry.get("reach")]
    answers = _crypto_reach_answers(scan)
    package_by_dir = _package_grain_answers(answers)
    cells: dict = {}
    unanswered = []
    for entry in expected:
        file = str(entry.get("file") or "")
        language = crypto_table.language_of(file)
        file_answers = {
            key: answer
            for key, answer in (answers.get(file) or {}).items()
            if not language or crypto_table.reads(answer["producer"], language)
        }
        if not file_answers:
            file_answers = {
                key: answer
                for key, answer in (package_by_dir.get(posixpath.dirname(file)) or {}).items()
                if not language or crypto_table.reads(answer["producer"], language)
            }
        if not file_answers:
            unanswered.append(file)
            continue
        expected_reached = entry["reach"] in REACHED_REACH_CLASSES
        expected_test = entry["reach"] == "test"
        expected_dead = entry["reach"] == "dead"
        for key, answer in sorted(file_answers.items()):
            cell = cells.setdefault(
                f"{key[0]}:{key[1] or 'record'}",
                {
                    "expected": 0,
                    "hits": 0,
                    "reachedPredicted": 0,
                    "reachedCorrect": 0,
                },
            )
            cell["expected"] += 1
            reached = answer.get("reach") in REACHED_ANSWERS
            dead = answer.get("reach") in DEAD_ANSWERS
            unshipped = answer.get("presence") == "unlikely"
            if (
                (expected_reached and reached)
                or (expected_test and unshipped)
                or (expected_dead and dead)
            ):
                cell["hits"] += 1
            if reached:
                cell["reachedPredicted"] += 1
                if expected_reached:
                    cell["reachedCorrect"] += 1
    engines = {}
    for name, cell in sorted(cells.items()):
        engines[name] = {
            **cell,
            "recall": rate(cell["hits"], cell["expected"]),
            "precision": rate(cell["reachedCorrect"], cell["reachedPredicted"]),
        }
    return {
        "labels": len(expected),
        "engines": engines,
        "unanswered": sorted(dict.fromkeys(unanswered)),
    }


def analyzer_not_assessed(scan: ItemScan) -> list:
    """The reachability not-assessed reasons the manifest records."""
    for stage in scan.stages:
        if stage.get("name") == "enrichment":
            return [
                {"analyzer": entry.get("name"), "reason": entry.get("reason")}
                for entry in stage.get("analyzers") or []
                if entry.get("status") in ("not-assessed", "failed")
            ]
    return []


# ---------------------------------------------------------------------------
# joins


def _location_key(location):
    return (os.path.normpath(str(getattr(location, "file", ""))), getattr(location, "line", None))


def score_join_advisory_usage_reach(scan: ItemScan, labels: dict) -> dict:
    """Reached and not-reached advisory findings (vulnerability and malware,
    the categories a match produces) against the used and unused labels.

    ``reachedOnUsed`` counts the reached findings on a used package, the
    join working; a reached finding on an unused package is its false
    positive, and a reached finding on a package no label names is counted
    apart, because the labels do not pass judgement on it.
    """
    used, unused, _ = usage_labels(labels)
    if not used and not unused:
        return {"outcome": "partial", "reason": "the item carries no usage labels"}
    res, reason = scan.reach("SemanticReachability")
    if res is None:
        return {"outcome": "partial", "reason": reason}
    reached = keys_of(res.reached_purls)
    advisories = [f for f in scan.findings if f.get("category") in ADVISORY_CATEGORIES]
    reached_on_used = 0
    reached_unlabelled = 0
    not_reached_on_used = []
    reached_on_unused = []
    for finding in advisories:
        keys = keys_of(finding.get("components"))
        short = {"id": finding.get("id"), "rule": finding.get("rule")}
        if not keys & reached:
            if keys & used:
                not_reached_on_used.append(short)
        elif keys & used:
            reached_on_used += 1
        elif keys & unused:
            reached_on_unused.append(short)
        else:
            reached_unlabelled += 1
    return {
        "outcome": "measured",
        "findings": len(advisories),
        "reachedOnUsed": reached_on_used,
        "notReachedOnUsed": not_reached_on_used,
        "reachedOnUnused": reached_on_unused,
        "reachedUnlabelled": reached_unlabelled,
        "reachedPurls": len({purl_key(p) for p in res.reached_purls or []}),
    }


def score_join_route_package(scan: ItemScan, labels: dict) -> dict:
    """Each labelled route must name the packages its handlers use.

    Two producers carry route evidence. An OpenAPI specification maps every
    route to the files and lines its handlers occupy (``x-atom-usages``), and
    the evidence store says which packages those places use. dosai writes
    the .NET routes as entry-point records whose id names the method and
    path, and its flow records name the packages with the handler locations
    they run through; the handler's span ends at the next entry-point record
    of the same file. A route neither producer puts a package on is a miss.
    """
    routes = ((labels.get("joins") or {}).get("route-package") or {}).get("routes") or []
    if not routes:
        return {"outcome": "partial", "reason": "the item labels no routes"}
    by_route = _openapi_usage_locations(scan.reports_dir)
    entry_points = _dosai_entry_points(scan.evidence)
    matched = 0
    missed = []
    for route in routes:
        found = None
        method = str(route.get("method") or "GET").upper()
        locations = by_route.get((method, route["path"]))
        if locations is not None:
            mechanism = "openapi"
            found = _packages_where(scan.evidence, lambda key: key in locations)
        else:
            mechanism = "dosai"
            span = _handler_span(entry_points, route["path"], method)
            if span is not None:
                file_name, start, end = span
                found = _packages_where(
                    scan.evidence,
                    lambda key: (
                        key[0] == file_name and isinstance(key[1], int) and start <= key[1] < end
                    ),
                )
        if found is None:
            missed.append(
                {"path": route["path"], "reason": "no route evidence from either producer"}
            )
            continue
        missing = label_keys(route.get("packages")) - found
        wrong = label_keys(route.get("controls")) & found
        if missing or wrong:
            missed.append(
                {
                    "path": route["path"],
                    "via": mechanism,
                    "missing": sorted(missing),
                    "wrong": sorted(wrong),
                }
            )
        else:
            matched += 1
    return {
        "outcome": "partial" if missed else "measured",
        "routes": len(routes),
        "routesMatched": matched,
        "missed": missed,
    }


def _openapi_usage_locations(reports_dir: str) -> dict:
    """(method, path) to the (file, line) set the OpenAPI operation's
    handlers occupy, from the ``x-atom-usages`` maps of every spec."""

    def mapping(value):
        return value.items() if isinstance(value, dict) else ()

    by_route: dict = {}
    for name in sorted(glob.glob(os.path.join(reports_dir, "*openapi*.json"))):
        for path, operations in mapping((load_json(name) or {}).get("paths")):
            for method, operation in mapping(operations):
                usages = operation.get("x-atom-usages") if isinstance(operation, dict) else None
                for kind, by_file in mapping(usages):
                    for file_name, lines in mapping(by_file) if kind in ("call", "target") else ():
                        by_route.setdefault((method.upper(), path), set()).update(
                            (os.path.normpath(file_name), line)
                            for line in (lines if isinstance(lines, list) else ())
                            if isinstance(line, int)
                        )
    return by_route


def _dosai_entry_points(records: list) -> list:
    """dosai's HTTP entry-point records as (file, line, method, path)."""
    entries = []
    for record in records:
        if record.producer.name != "dosai" or record.kind != "entry-point" or not record.locations:
            continue
        entry_id = str((record.attributes or {}).get("entryPointId") or "")
        marker = entry_id.split("#")[-1] if "#" in entry_id else ""
        if ":" in marker:
            method, _, path = marker.partition(":")
            entries.append((*_location_key(record.locations[0]), method, path))
    return entries


def _handler_span(entry_points: list, path: str, method: str):
    """The (file, first line, next entry's line) span of one route's handler,
    or None when no dosai record names the route."""
    matches = sorted(
        (r for r in entry_points if r[3] == path and r[2] == method),
        key=lambda r: (r[0], r[1] or 0),
    )
    if not matches:
        return None
    file_name, line = matches[0][0], matches[0][1] or 0
    following = sorted(r[1] or 0 for r in entry_points if r[0] == file_name and (r[1] or 0) > line)
    return (file_name, line, following[0] if following else 10**9)


def _packages_where(records: list, wanted) -> set:
    """The purl keys of the evidence records with a location ``wanted``
    accepts."""
    found = set()
    for record in records:
        purls = keys_of(record.subject.purls)
        if purls and any(wanted(_location_key(loc)) for loc in record.locations or []):
            found |= purls
    return found


def development_marker(component: dict):
    """What marks a component as a development-only dependency in the BOM:
    cdxgen's ``cdx:npm:package:development`` property, or an optional or
    excluded scope; None when nothing does."""
    if any(
        isinstance(p, dict)
        and p.get("name") == "cdx:npm:package:development"
        and str(p.get("value")).lower() == "true"
        for p in component.get("properties") or []
    ):
        return "cdx:npm:package:development"
    if component.get("scope") in ("optional", "excluded"):
        return f"scope {component['scope']}"
    return None


def is_development(component: dict) -> bool:
    """Whether the BOM marks a component as a development-only dependency."""
    return development_marker(component) is not None


#: The lifecycle labels, in report order.
LIFECYCLE_PHASES = ("shipped", "build-only", "dev-only")


def score_join_lifecycle_phase(scan: ItemScan, labels: dict) -> dict:
    """Packages labelled shipped, build-only or dev-only against what the
    scan says ships, reported per label.

    A post-build BOM that holds components is the shipped state: a shipped
    package must be in it, a build-only or dev-only one must not. A source
    scan's post-build BOM is empty, since nothing was built, so the build
    BOM (or the type BOM of a scan without lifecycles) answers instead: a
    shipped package must be in it without a development marker, a
    build-only or dev-only one must carry the marker
    (:func:`development_marker`). cdxgen marks a package a build script runs
    and one only a linter runs with the same property, and no property names
    the packages a build script runs, so the score says per label which
    marker it saw, and ``buildOnlyDistinct`` stays false: a build-only
    package that holds is one that does not ship, not one the BOM told
    apart from a dev-only one.
    """
    entries = ((labels.get("joins") or {}).get("lifecycle-phase") or {}).get("packages") or []
    if not entries:
        return {"outcome": "partial", "reason": "the item labels no lifecycle packages"}
    shipped = scan.components(("post-build",))
    build = scan.components(("build",)) or scan.components((None,))
    if not shipped and not build:
        return {"outcome": "partial", "reason": "the scan directory holds no component BOM"}
    matched = 0
    missed = []
    by_phase: dict = {}
    for entry in entries:
        key = label_key(entry["purl"])
        marker = None
        if shipped:
            observed = any(key in keys_of([c.get("purl") or ""]) for c in shipped)
            state = "shipped" if observed else "not shipped"
        else:
            found = [c for c in build if key in keys_of([c.get("purl") or ""])]
            markers = [development_marker(c) for c in found]
            state = "absent" if not found else "development" if all(markers) else "shipped"
            marker = markers[0] if found and all(markers) else None
        expected = (
            {"shipped"} if entry.get("phase") == "shipped" else {"not shipped", "development"}
        )
        phase = by_phase.setdefault(
            entry.get("phase") or "shipped", {"packages": 0, "matched": 0, "observed": []}
        )
        phase["packages"] += 1
        observation = {"purl": entry["purl"], "state": state}
        if marker:
            observation["marker"] = marker
        phase["observed"].append(observation)
        if state in expected:
            matched += 1
            phase["matched"] += 1
        else:
            missed.append({**entry, "observed": state})
    return {
        "outcome": "partial" if missed else "measured",
        "measuredFrom": "post-build" if shipped else "build-scope",
        "packages": len(entries),
        "matched": matched,
        "byPhase": {p: by_phase[p] for p in LIFECYCLE_PHASES if p in by_phase},
        "buildOnlyDistinct": False,
        "missed": missed,
    }


def score_join_component_layer(scan: ItemScan, labels: dict) -> dict:
    """The image layer each labelled component is attributed to.

    A component's layer is the value of one of ``LAYER_PROPERTIES``. The
    labels say whether a package belongs to the OS base or the application
    layers; an attribution holds when no component of the other kind shares
    the layer. No labelled component with a layer property means the join is
    a gap today, and the draft issue names the producer.
    """
    entries = ((labels.get("joins") or {}).get("component-layer") or {}).get("packages") or []
    components = scan.components()
    if not components:
        return {"outcome": "partial", "reason": "the scan directory holds no component BOM"}
    layers = {}
    seen = set()
    for entry in entries:
        key = label_key(entry["purl"])
        for component in components:
            if key in keys_of([component.get("purl") or ""]):
                seen.add(entry["purl"])
                for prop in component.get("properties") or []:
                    if isinstance(prop, dict) and prop.get("name") in LAYER_PROPERTIES:
                        layers[entry["purl"]] = str(prop.get("value") or "")
    if not layers:
        return {
            "outcome": "gap",
            "labelledSeen": len(seen),
            "withLayer": 0,
            "reason": (
                "no labelled component of the image BOM carries a layer property: "
                "the join cannot be made from what the BOM records today"
            ),
        }
    by_kind: dict = {}
    for entry in entries:
        if entry["purl"] in layers:
            by_kind.setdefault(entry.get("layer"), set()).add(layers[entry["purl"]])
    missed = []
    for entry in entries:
        others = set().union(*(v for k, v in by_kind.items() if k != entry.get("layer")))
        if entry["purl"] not in layers or layers[entry["purl"]] in others:
            missed.append({**entry, "observedLayer": layers.get(entry["purl"], "")})
    return {
        "outcome": "partial" if missed else "measured",
        "labelledSeen": len(seen),
        "withLayer": len(layers),
        "matched": len(entries) - len(missed),
        "missed": missed,
    }


def score_join_component_runtime(scan: ItemScan, labels: dict) -> dict:
    """Components observed at runtime against the trace's labels: the
    evidence records of the tracebom producer name the components the run
    observed."""
    entries = ((labels.get("joins") or {}).get("component-runtime") or {}).get("packages") or []
    if not entries:
        return {"outcome": "partial", "reason": "the item labels no runtime packages"}
    records = [r for r in scan.evidence if r.producer.name == "tracebom"]
    if not records:
        return {
            "outcome": "partial",
            "reason": (
                "no tracebom record reached the evidence store: the scan "
                "read no trace BOM whose components the tracebom adapter "
                "could attribute"
            ),
        }
    observed = keys_of(p for r in records for p in r.subject.purls)
    wanted = label_keys(e["purl"] for e in entries)
    return {
        "outcome": "measured" if wanted <= observed else "partial",
        "observed": len(observed),
        "matched": len(wanted & observed),
        "missed": sorted(wanted - observed),
    }


#: The BOM producers the two-producers join tells apart, by the tool name a
#: BOM's metadata records. A toolchain listed beside them (cdxgen records
#: the ``go`` it ran) is not a producer.
BOM_PRODUCERS = ("cdxgen", "blint", "trivy", "syft", "dosai")


def bom_producer(stem: str, bom: dict) -> str:
    """The producer of one BOM: the first known producer among the tools of
    its metadata, or the BOM's file-name stem when it records none."""
    tools = (bom.get("metadata") or {}).get("tools") or {}
    entries = tools.get("components") if isinstance(tools, dict) else tools
    names = [str(t.get("name") or "") for t in entries or [] if isinstance(t, dict)]
    return next((name for name in names if name in BOM_PRODUCERS), f"unknown ({stem})")


def score_join_two_producers(scan: ItemScan, labels: dict) -> dict:
    """One component identity for the same package seen by two producers.

    Each BOM is attributed to the producer its metadata names (cdxgen for a
    source scan, blint for a binary), so a source BOM and its build-phase
    copy are one producer, not two. The join holds when the labelled
    package appears under at least two producers with the same comparable
    purl. A scan in which fewer than two producers wrote a BOM cannot
    measure the join and reports it not assessed.
    """
    package = ((labels.get("joins") or {}).get("two-producers") or {}).get("package")
    if not package:
        return {"outcome": "partial", "reason": "the item names no package"}
    key = label_key(package)
    boms: dict = {}
    by_producer: dict = {}
    for stem, bom in scan.boms.items():
        producer = bom_producer(stem, bom)
        boms.setdefault(producer, []).append(stem)
        purls = {
            comparable_purl(c["purl"])
            for c in bom.get("components") or []
            if isinstance(c, dict) and c.get("purl") and key in keys_of([c["purl"]])
        }
        if purls:
            by_producer[producer] = sorted(set(by_producer.get(producer, [])) | purls)
    if len(boms) < 2:
        return {
            "outcome": "not-assessed",
            "reason": f"{len(boms)} BOM producer ran ({', '.join(sorted(boms)) or 'none'}); "
            "the join needs two",
            "boms": boms,
        }
    if len(by_producer) < 2:
        return {
            "outcome": "partial",
            "reason": f"the package was found by {len(by_producer)} of the {len(boms)} producers",
            "byProducer": by_producer,
            "boms": boms,
        }
    identical = len({p for purls in by_producer.values() for p in purls}) == 1
    return {
        "outcome": "measured" if identical else "partial",
        "byProducer": by_producer,
        "boms": boms,
        "identical": identical,
        "producers": sorted({r.producer.name for r in scan.evidence}),
    }


def score_join_two_manifests(scan: ItemScan, labels: dict) -> dict:
    """One dependency declared at two versions must stay two components.

    The score counts the distinct versions the scan holds for the labelled
    package and how many of the components record which manifest declared
    them.
    """
    section = (labels.get("joins") or {}).get("two-manifests") or {}
    if not section.get("package"):
        return {"outcome": "partial", "reason": "the item names no package"}
    key = label_key(section["package"])
    expected_versions = set(section.get("versions") or [])
    components = []
    for component in scan.components():
        purl = component.get("purl")
        if not isinstance(purl, str) or key not in keys_of([purl]):
            continue
        declaring = [
            str(p.get("value") or "")
            for p in component.get("properties") or []
            if isinstance(p, dict) and p.get("name") in DECLARING_PATH_PROPERTIES
        ]
        components.append(
            {
                "version": split_purl(purl)[1] or "",
                "declaringPath": declaring[-1] if declaring else "",
            }
        )
    if not components:
        return {
            "outcome": "partial",
            "reason": "the scan holds no component for the labelled package",
        }
    distinct = {c["version"] for c in components if c["version"]}
    two = len(distinct) >= 2 if expected_versions else len(components) >= 2
    scored = {
        "outcome": "measured" if (expected_versions <= distinct and two) else "partial",
        "components": components,
        "distinctVersions": sorted(distinct),
        "distinctVersionCount": len(distinct),
        "withDeclaringPath": sum(1 for c in components if c["declaringPath"]),
    }
    if not two:
        scored["reason"] = (
            f"the scan holds {len(distinct)} version(s), not the two the labels name"
        )
    return scored


def _finding_exposures(findings: list, purl: str) -> set:
    """The exposure values the scan's findings carry for one package.

    Only findings that name the package (comparable purl) and carry an
    exploitability block count; a finding whose exposure axis was not
    assessed contributes ``not_assessed``."""
    wanted = comparable_purl(purl)
    values = set()
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        components = [c for c in finding.get("components") or [] if isinstance(c, str)]
        if wanted not in {comparable_purl(component) for component in components}:
            continue
        axes = (finding.get("exploitability") or {}).get("axes")
        if isinstance(axes, dict):
            values.add(str(axes.get("exposure") or "not_assessed"))
    return values


def score_join_service_exposure(scan: ItemScan, labels: dict) -> dict:
    """Each labelled package must carry the exposure the labels say.

    The answer is read from the scan's own findings: the exposure axis of
    the findings that name the package, as the pipeline graded them, so
    the join, the authentication reading and the grading are all under
    test and none is recomputed here. A package no finding names has no
    graded exposure; its answer is read from the service index of the
    scan's evidence records, which is the only place such a package's
    service join shows.

    An entry carries ``exposure``, the hand truth read from the fixture
    source, and may carry ``producerStates``: the answer the producers
    give today when none of them states a fact the hand truth needs (a
    producer that does not write a route's authentication reads as
    unknown). A package at its hand truth is ``matched``; one at its
    ``producerStates`` answer only is a ``gap``, a known producer limit;
    anything else is ``missed``, a regression. ``consistent`` counts
    matched and gap entries, so a floor on it fails on a regression and
    a floor on ``matched`` rises when a producer starts stating the fact.
    """
    packages = ((labels.get("joins") or {}).get("service-exposure") or {}).get("packages") or []
    if not packages:
        return {"outcome": "partial", "reason": "the item labels no service-exposed packages"}
    from analysis_lib.findings.exploitability import service_package_index

    index = None
    findings = scan.findings
    matched = 0
    gaps = []
    missed = []
    for entry in packages:
        found_values = _finding_exposures(findings, entry["purl"])
        if found_values:
            found = sorted(found_values)[0] if len(found_values) == 1 else "mixed"
        else:
            if index is None:
                index = service_package_index(scan.evidence)
            found_entry = index.get(comparable_purl(entry["purl"]))
            found = str(found_entry.get("exposure")) if found_entry else "not_assessed"
        if found == entry["exposure"]:
            matched += 1
        elif entry.get("producerStates") is not None and found == entry["producerStates"]:
            gaps.append({"purl": entry["purl"], "expected": entry["exposure"], "found": found})
        else:
            missed.append({"purl": entry["purl"], "expected": entry["exposure"], "found": found})
    return {
        "outcome": "partial" if missed else "measured",
        "packages": len(packages),
        "matched": matched,
        "gaps": gaps,
        "consistent": matched + len(gaps),
        "missed": missed,
    }


def score_join_ai_inventory(scan: ItemScan, labels: dict) -> dict:
    """Each labelled inventory entry must be among the scan's AI records.

    An entry matches by its purl (comparable) or by the name its asset
    identity carries, against the evidence records' ``model``,
    ``dataset``, ``mcp-server`` and ``agent-config`` assets. A model or
    dataset names itself in its asset identity by purl, and cdxgen's
    multi-type pass spells some model purls with the wrong type
    (``pkg:npm/openai/gpt-4o-mini``), so a model or dataset entry's
    ``name`` is compared with the last segment of that purl, whatever its
    type or vendor, besides the identity name itself. An entry the
    inventory pass did not produce is a miss: the pass is the only
    producer of these records, so a miss names a broken pass or a
    collector gap, never a clean inventory.
    """
    section = (labels.get("joins") or {}).get("ai-inventory") or {}
    groups = (
        ("models", "model"),
        ("datasets", "dataset"),
        ("mcpServers", "mcp-server"),
        ("agentConfigs", "agent-config"),
    )
    expected = [(kind, entry) for group, kind in groups for entry in section.get(group) or []]
    if not expected:
        return {"outcome": "partial", "reason": "the item labels no AI inventory"}
    by_kind: dict = {}
    for record in scan.evidence:
        subject = getattr(record, "subject", None)
        purls = {
            comparable_purl(purl)
            for purl in getattr(subject, "purls", None) or []
            if isinstance(purl, str)
        }
        for asset in getattr(subject, "assets", None) or []:
            name = ""
            for part in str(getattr(asset, "identity", "") or "").split(";"):
                key, _, value = part.partition("=")
                if key == "name":
                    name = value
            names = {name}
            if str(getattr(asset, "type", "")) in ("model", "dataset") and name.startswith("pkg:"):
                # The model's own name: the last segment of its purl, with
                # the version and encoding removed.
                tail = unquote(name.rsplit("/", 1)[-1].split("?", 1)[0])
                names.add(tail.rsplit("@", 1)[0] if "@" in tail else tail)
            by_kind.setdefault(str(getattr(asset, "type", "")), []).append((names, purls))
    matched = 0
    missed = []
    for kind, entry in expected:
        candidates = by_kind.get(kind, [])
        hit = False
        for names, purls in candidates:
            if entry.get("purl") and comparable_purl(entry["purl"]) in purls:
                hit = True
                break
            if entry.get("name") and entry["name"] in names:
                hit = True
                break
        if hit:
            matched += 1
        else:
            missed.append({"kind": kind, "entry": entry, "found": len(candidates)})
    return {
        "outcome": "partial" if missed else "measured",
        "expected": len(expected),
        "matched": matched,
        "missed": missed,
    }


#: The join evaluators, in the report order of the vision's table.
JOIN_EVALUATORS = {
    "advisory-usage-reach": score_join_advisory_usage_reach,
    "route-package": score_join_route_package,
    "lifecycle-phase": score_join_lifecycle_phase,
    "component-layer": score_join_component_layer,
    "component-runtime": score_join_component_runtime,
    "two-producers": score_join_two_producers,
    "two-manifests": score_join_two_manifests,
    "service-exposure": score_join_service_exposure,
    "ai-inventory": score_join_ai_inventory,
}


# ---------------------------------------------------------------------------
# items, floors and the score document


def inventory_failed(scan: ItemScan):
    """The reason no inventory completed, when every one failed. A scan
    whose BOM generation failed for every project type assessed nothing, so
    the item reads as not assessed rather than as one with no findings; one
    failed type beside a completed one leaves the item scored."""
    inventories = [stage for stage in scan.stages if stage.get("name") == "inventory"]
    failed = [stage for stage in inventories if stage.get("status") == "failed"]
    if failed and not any(stage.get("status") == "completed" for stage in inventories):
        return "; ".join(stage.get("reason") or "the inventory stage failed" for stage in failed)
    return None


def score_item(scan: ItemScan, labels: dict) -> dict:
    """One item's score entry from its scan; a section the labels do not
    carry is left out, never written as null."""
    entry = {
        "item": scan.item["name"],
        "kind": scan.item.get("kind"),
        "state": "scored",
        "components": sum(len(bom.get("components") or []) for bom in scan.boms.values()),
        "findings": len(scan.findings),
        "categories": score_categories(scan, labels),
        "reachabilityNotAssessed": analyzer_not_assessed(scan),
        "joins": {
            join: evaluate(scan, labels)
            for join, evaluate in JOIN_EVALUATORS.items()
            if join in (labels.get("joins") or {})
        },
    }
    if labels.get("reachability"):
        entry["reachability"] = score_reachability(scan, labels)
    if labels.get("inventory"):
        entry["inventory"] = score_inventory(scan, labels)
    if any(entry.get("reach") for entry in (labels.get("findings") or {}).get("expected") or []):
        entry["cryptoReach"] = score_crypto_reach(scan, labels)
    entry["reachAssessedShare"] = reach_assessed_share(scan.findings)
    return entry


def score_one(item: dict, labels, args) -> dict:
    """Run or read one item's scan and score it, or say why it was not
    assessed."""

    def not_assessed(reason):
        return {
            "item": item["name"],
            "kind": item.get("kind"),
            "state": "not-assessed",
            "reason": reason,
        }

    from depscan import api

    if labels is None:
        return not_assessed(f"no label file {item.get('labels')}")
    if item.get("notProduced"):
        # A join no producer can feed yet: the item states the gap and why,
        # and nothing is scanned.
        gap = item["notProduced"]
        entry = not_assessed(gap["reason"])
        entry["joins"] = {gap["join"]: {"outcome": "gap", "reason": gap["reason"]}}
        return entry
    if args.scan_dir:
        reports_dir = os.path.abspath(os.path.join(args.scan_dir, item["name"]))
        if not os.path.isdir(reports_dir):
            return not_assessed(f"no scan directory at {reports_dir}")
        try:
            result = api.load_scan(reports_dir)
        except api.ScanError as exc:
            return not_assessed(str(exc))
        # The analysers spell OpenAPI usage targets against the scanned
        # source, so a repository item reads its clone when one is present.
        payload = os.path.join(args.corpus_root, item["name"])
        if item.get("kind") != "repository" or not os.path.isdir(payload):
            payload = reports_dir
    else:
        payload, reason = resolve_payload(item, args)
        if payload is None:
            return not_assessed(reason)
        reports_dir = os.path.abspath(os.path.join(args.scans_root, item["name"]))
        result, reason = run_item_scan(item, payload, reports_dir, args.profile)
        if result is None:
            return not_assessed(reason)
    scan = ItemScan(item, result, payload)
    reason = inventory_failed(scan)
    return not_assessed(reason) if reason else score_item(scan, labels)


def run_workspace_questions(scan_dir: Path, tree: Path, questions_path: str, output: str):
    """The question corpus answered by the MCP client runner over a copy of
    the recorded scan directory, as ``(summary, None)`` or ``(None,
    reason)``.

    The MCP server writes the documents it spills into the scan directory
    it answers about, so the runner reads a copy made under ``output`` and
    the copy is removed afterwards: the run writes nothing outside its
    output directory. A runner that exits with anything other than 0 (every
    answer matched) or 1 (some answers differed), writes no results file,
    or answers another number of questions than the label file holds is a
    failed run."""
    import shutil
    import subprocess

    questions_document = load_json(questions_path)
    total = len((questions_document or {}).get("questions") or [])
    copy_root = Path(output).resolve() / "workspace-scan"
    copy = copy_root / scan_dir.name
    results_path = Path(output).resolve() / "workspace-questions.json"
    if copy.exists():
        shutil.rmtree(copy)
    results_path.unlink(missing_ok=True)
    shutil.copytree(scan_dir, copy, ignore=shutil.ignore_patterns("mcp"), symlinks=True)
    runner = Path(_REPO_ROOT) / "contrib" / "corpus" / "workspace_questions.py"
    try:
        run = subprocess.run(
            [
                sys.executable,
                str(runner),
                "--scan-dir",
                str(copy),
                "--workspace",
                str(tree),
                "--questions",
                str(Path(questions_path).resolve()),
                "--json",
                str(results_path),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=3600,
        )
    finally:
        shutil.rmtree(copy_root, ignore_errors=True)
    tail = " ".join((run.stderr or "").strip().splitlines()[-3:])
    if run.returncode not in (0, 1):
        return None, f"the question runner exited with {run.returncode}: {tail}"
    results = load_json(str(results_path))
    rows = (results or {}).get("results") if isinstance(results, dict) else None
    if not isinstance(rows, list):
        return None, f"the question runner wrote no results file: {tail}"
    if len(rows) != total or not total:
        return None, (
            f"the question runner answered {len(rows)} questions, the label file holds {total}"
        )
    misses = [row.get("id") for row in rows if not row.get("passed")]
    if (run.returncode == 0) != (not misses):
        return None, (
            f"the question runner exited with {run.returncode} but recorded {len(misses)} misses"
        )
    return {
        "total": total,
        "passed": total - len(misses),
        "passedShare": (total - len(misses)) / total,
        "misses": misses,
    }, None


def load_workspace_accuracy():
    """The workspace accuracy module, loaded by path as the scorer's own
    tests load it, or None. Its checks only read the scan directory and the
    workspace."""
    import importlib.util

    accuracy_path = Path(_REPO_ROOT) / "contrib" / "corpus" / "workspace_accuracy.py"
    spec = importlib.util.spec_from_file_location("workspace_accuracy", accuracy_path)
    if spec is None or spec.loader is None:
        return None
    accuracy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(accuracy)
    return accuracy


def score_workspace(item: dict, args, manifest_dir: str) -> dict:
    """One workspace item's score: the question corpus answered through
    the MCP server, and the accuracy shares of the BOM, the evidence
    precision and the evidence recall, all from the recorded scan
    directory. No scan runs here: the recorded scan is the input, and the
    runner and the accuracy scorer are the pieces the corpus has for the
    rest. The entry carries no categories, reachability or joins; a
    question run that failed leaves the question shares empty, with the
    reason, so their floors drop."""
    payload, reason = resolve_payload(item, args)
    if payload is None:
        return {
            "item": item["name"],
            "kind": item.get("kind"),
            "state": "not-assessed",
            "reason": reason,
        }
    scan_dir = Path(payload["scanDir"]).resolve()
    tree = Path(payload["tree"]).resolve()
    questions_path = os.path.join(manifest_dir, item.get("labels") or "")
    questions_document = load_json(questions_path)
    if not isinstance(questions_document, dict):
        return {
            "item": item["name"],
            "kind": item.get("kind"),
            "state": "error",
            "reason": f"the questions document '{item.get('labels')}' is unreadable",
        }
    questions, failure = run_workspace_questions(scan_dir, tree, questions_path, args.output)
    if questions is None:
        questions = {
            "total": len(questions_document.get("questions") or []),
            "passed": None,
            "passedShare": None,
            "misses": [],
            "failed": failure,
        }

    accuracy = load_workspace_accuracy()
    if accuracy is None:
        return {
            "item": item["name"],
            "kind": item.get("kind"),
            "state": "error",
            "reason": "the accuracy module could not be loaded",
        }
    from depscan.lib.workspace import tracked_files

    def tracked_files_of(name):
        return tracked_files(str(tree / name))

    bom = accuracy.score_boms(scan_dir, tree, None, None)
    precision = accuracy.score_precision(scan_dir, tree, 200, 42)
    recall = accuracy.score_recall(scan_dir, tree, "cdxgen", tracked_files_of)

    return {
        "item": item["name"],
        "kind": item.get("kind"),
        "state": "scored",
        "categories": {},
        "units": len(questions_document.get("units") or []),
        "questions": questions,
        "bom": {
            "assessed": bom.get("assessed"),
            "notScorable": bom.get("notScorable"),
            "complete": bom.get("complete"),
            "spelling": bom.get("spelling"),
            "share": bom.get("share"),
        },
        "precision": {
            eco: {
                "share": entry.get("share"),
                "checked": entry.get("checked"),
                "good": entry.get("good"),
                "unreadable": entry.get("unreadable"),
            }
            for eco, entry in (precision.get("languages") or {}).items()
        },
        "recall": {
            "unit": recall.get("unit"),
            "importedInSource": recall.get("importedInSource"),
            "withLocatedEvidence": recall.get("withLocatedEvidence"),
            "share": recall.get("share"),
        },
    }


def score_guarded(item: dict, manifest_dir: str, args) -> dict:
    """:func:`score_one`, with an unexpected exception (a broken label file,
    a tool the host lacks) recorded as the item's error instead of ending
    the run, so the other items are still scored and exit 1 keeps meaning a
    dropped floor or a fired control."""
    try:
        if item.get("kind") == "workspace":
            return score_workspace(item, args, manifest_dir)
        return score_one(item, load_labels(manifest_dir, item), args)
    except Exception as exc:  # noqa: BLE001 - one item's failure is its result
        return {
            "item": item["name"],
            "kind": item.get("kind"),
            "state": "error",
            "reason": f"{type(exc).__name__}: {exc}",
        }


def selected_floors(floors_doc: dict, score_doc: dict) -> list:
    """The floors of the items this run scored: a run over a few items
    (``--items``) checks their floors and skips the others'."""
    names = {entry["item"] for entry in score_doc.get("items", [])}
    return [floor for floor in floors_doc.get("floors") or [] if floor.get("item") in names]


#: The path segments that parent the per-producer rows. A floor under one
#: of them whose producer did not complete is not assessed, with the
#: producer's reason, instead of a violation: a producer that never ran
#: has not dropped below anything.
PRODUCER_ROW_PARENTS = ("producers", "byProducer")


def floor_outcomes(floors_doc: dict, score_doc: dict):
    """The recorded floors of the run's items that dropped, each with its
    current value, and the floors that were not assessed.

    A floor names an item, a dotted path into its score entry, such as
    ``reachability.SemanticReachability.reached.recall``, and the
    ``minimum`` the value must reach. A missing value (an item not scored, a
    None rate) is a violation too, except for a workspace item that was not
    assessed: such an item is scored only on the machine that holds its
    workspace copy and recorded scan, so elsewhere its floors are reported
    as not assessed, with the item's reason, instead of as violations. A
    floor on a per-producer row (``inventory.producers.golem.recall``,
    ``categories.crypto.byProducer.golem.recall``) is not assessed the same
    way when that producer's row is a not-assessed entry.
    Floors of items the run did not select are not checked.
    """
    violations = []
    not_assessed = []
    by_item = {entry["item"]: entry for entry in score_doc.get("items", [])}
    for floor in selected_floors(floors_doc, score_doc):
        entry = by_item.get(floor["item"]) or {}
        if entry.get("kind") == "workspace" and entry.get("state") == "not-assessed":
            not_assessed.append(
                {
                    **{k: floor.get(k) for k in ("item", "path", "minimum")},
                    "reason": entry.get("reason") or "",
                }
            )
            continue
        node = entry if entry.get("state") == "scored" else None
        parts = floor["path"].split(".")
        per_producer = any(part in PRODUCER_ROW_PARENTS for part in parts)
        unassessed = None
        for position, part in enumerate(parts):
            node = node.get(part) if isinstance(node, dict) else None
            if (
                per_producer
                and position < len(parts) - 1
                and isinstance(node, dict)
                and node.get("status") not in (None, "completed", "assessed")
            ):
                unassessed = node.get("reason") or str(node.get("status"))
                break
        if unassessed is not None:
            not_assessed.append(
                {**{k: floor.get(k) for k in ("item", "path", "minimum")}, "reason": unassessed}
            )
            continue
        value = node if isinstance(node, (int, float)) and not isinstance(node, bool) else None
        if value is None or value < floor["minimum"]:
            violations.append(
                {**{k: floor[k] for k in ("item", "path", "minimum")}, "value": value}
            )
    return violations, not_assessed


def check_floors(floors_doc: dict, score_doc: dict) -> list:
    """The recorded floors of the run's items that dropped, each with its
    current value; see :func:`floor_outcomes`."""
    return floor_outcomes(floors_doc, score_doc)[0]


def rates(score: dict) -> str:
    """A score's recall and precision as ``recall/precision``, with ``-``
    for a rate nothing was labelled for."""
    return "/".join(
        "-" if score.get(k) is None else str(score[k]) for k in ("recall", "precision")
    )


def _share(value) -> str:
    return "-" if value is None else f"{value:.3f}"


def workspace_cells(entry: dict) -> str:
    """A scored workspace entry's numbers as one table cell: the questions
    answered, the BOM completeness, the precision per language and the
    recall."""
    questions = entry.get("questions") or {}
    if questions.get("failed"):
        question_cell = f"questions: run failed ({questions['failed'][:80]})"
    else:
        question_cell = f"questions {questions.get('passed')}/{questions.get('total')}" + (
            f" (missed {', '.join(questions['misses'])})" if questions.get("misses") else ""
        )
    bom = entry.get("bom") or {}
    bom_cell = (
        f"BOM {bom.get('complete')}/{bom.get('assessed')} complete, "
        f"{bom.get('notScorable')} not scorable, {bom.get('spelling')} case-only spellings"
    )
    precision_cell = "precision " + ", ".join(
        f"{eco} {_share(score.get('share'))}"
        for eco, score in sorted((entry.get("precision") or {}).items())
    )
    recall = entry.get("recall") or {}
    recall_cell = (
        f"recall {recall.get('withLocatedEvidence')}/{recall.get('importedInSource')} "
        f"({_share(recall.get('share'))})"
    )
    return "; ".join((question_cell, bom_cell, precision_cell, recall_cell))


def render_markdown(score_doc: dict) -> str:
    """The Markdown table of one run."""
    lines = [
        "# Corpus score",
        "",
        f"Generated {score_doc.get('generatedAt') or 'at an unknown time'} at commit "
        f"{score_doc.get('commit') or 'unknown'} with dep-scan "
        f"{score_doc.get('depscanVersion') or 'of an unknown version'}.",
        "",
        "| Item | State | Reachability recall/precision | Categories | Joins |",
        "| --- | --- | --- | --- | --- |",
    ]
    for entry in score_doc["items"]:
        if entry["state"] != "scored":
            reason = (entry.get("reason") or "").replace("|", "/")
            state = "error" if entry["state"] == "error" else "not assessed"
            lines.append(f"| {entry['item']} | {state} | | | {reason[:120]} |")
            continue
        if entry.get("kind") == "workspace":
            lines.append(
                f"| {entry['item']} | scored | | {workspace_cells(entry).replace('|', '/')} | |"
            )
            continue
        assessed = {
            analyzer: scores
            for analyzer, scores in (entry.get("reachability") or {}).items()
            if scores.get("status") == "assessed"
        }
        reach_cells = [
            f"{analyzer.replace('Reachability', '')} {bucket} {rates(scores[bucket])}"
            for analyzer, scores in assessed.items()
            for bucket in ("direct", "reached")
        ]
        unmapped = max((s["reached"].get("unmappedUsed", 0) for s in assessed.values()), default=0)
        if unmapped:
            reach_cells.append(f"{unmapped} unmapped used names counted as misses")
        category_cells = [
            f"{category}: not assessed"
            if score.get("status") == "not-assessed"
            else f"{category}: {rates(score)}"
            for category, score in sorted((entry.get("categories") or {}).items())
            if score.get("status") != "unlabelled"
        ]
        join_cells = [
            f"{join}: {score['outcome']}" for join, score in (entry.get("joins") or {}).items()
        ]
        lines.append(
            f"| {entry['item']} | scored | {'; '.join(reach_cells)} | "
            f"{'; '.join(category_cells)} | {'; '.join(join_cells)} |"
        )
    lines += ["", "## Joins", "", "| Join | Outcome |", "| --- | --- |"]
    for join in JOIN_EVALUATORS:
        outcomes = sorted(
            {
                entry["joins"][join]["outcome"]
                for entry in score_doc["items"]
                if join in (entry.get("joins") or {})
            }
        )
        lines.append(f"| {join} | {', '.join(outcomes) or 'not labelled'} |")
    crypto_items = [
        entry
        for entry in score_doc["items"]
        if ((entry.get("categories") or {}).get("crypto") or {}).get("byProducer")
    ]
    if crypto_items:
        lines += [
            "",
            "## Crypto findings per producer",
            "",
            "| Item | Producer | Recall | Precision |",
            "| --- | --- | --- | --- |",
        ]
        for entry in crypto_items:
            rows = entry["categories"]["crypto"]["byProducer"]
            for producer, row in sorted(rows.items()):
                if row.get("status"):
                    reason = str(row.get("reason") or row["status"]).replace("|", "/")
                    lines.append(
                        f"| {entry['item']} | {producer} | not assessed ({reason[:80]}) | |"
                    )
                    continue
                lines.append(
                    f"| {entry['item']} | {producer} | "
                    f"{row.get('hits')}/{row.get('expected')} ({_share(row.get('recall'))}) | "
                    f"{_share(row.get('precision'))} |"
                )
    inventories = [entry for entry in score_doc["items"] if entry.get("inventory")]
    if inventories:
        lines += [
            "",
            "## Crypto inventory per producer",
            "",
            "| Item | Producer | Recall | Precision | Unlocated | Unexpected |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for entry in inventories:
            producers = (entry.get("inventory") or {}).get("producers") or {}
            for producer, score in sorted(producers.items()):
                if score.get("status") != "completed":
                    reason = str(score.get("reason") or score.get("status")).replace("|", "/")
                    lines.append(
                        f"| {entry['item']} | {producer} | not assessed ({reason[:80]}) | | | |"
                    )
                    continue
                lines.append(
                    f"| {entry['item']} | {producer} | "
                    f"{score.get('hits')}/{score.get('expected')} ({_share(score.get('recall'))}) | "
                    f"{_share(score.get('precision'))} | "
                    f"{score.get('unlocated')} | {score.get('unexpected')} |"
                )
        fired = [
            f"{entry['item']}: {control['producer']} named {', '.join(control.get('assets') or [])[:80]}"
            for entry in inventories
            for control in (entry.get("inventory") or {}).get("forbiddenFired") or []
        ]
        if fired:
            lines += ["", "Fired inventory controls:"]
            lines += [f"- {line}" for line in fired]
    lines += ["", "## Categories dep-scan does not produce yet", ""]
    lines += [
        f"- {e['category']}: tracked by {e['issue']}" for e in score_doc.get("notProduced") or []
    ]
    return "\n".join(lines + [""])


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    add = parser.add_argument
    add("--manifest", default=os.path.join(_HERE, "depscan.corpus.json"), help="The manifest.")
    add("--items", help="Comma-separated item names.")
    add("--subset", choices=("ci",), help="Score only the items a pull-request job can run.")
    add("--scan-dir", help="Score the scan directories under this root instead of scanning.")
    add(
        "--scans-root",
        default=cache_dir("scans"),
        help="Where run mode writes the scans and fixture copies, outside the dep-scan "
        "checkout (default: %(default)s).",
    )
    add("--corpus-root", default=cache_dir("clones"), help="Clones (default: %(default)s).")
    add(
        "--testdata-root",
        default=cache_dir("repotests-data"),
        help="Pulled repo-test data (default: %(default)s).",
    )
    add(
        "--profile",
        help="The dep-scan scan profile of every scan whose item names none; offline keeps "
        "the scans off the network.",
    )
    add("--floors", help="Floors file; exit 1 when a floor drops or a negative control fires.")
    add("--output", default=".", help="Directory for score.json and score.md.")
    add("--fetch", action="store_true", help="Clone missing repository items first.")
    add("--digest-fixture", help="Print the digest of one fixture directory and exit.")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    """Score the selected items. Exit 0 when the run held, 1 when a floor
    dropped or a negative control fired, and 2 on a usage error (an unknown
    item, an unreadable manifest, labels or floors file)."""
    args = parse_args(argv)
    if args.digest_fixture:
        print(fixture_digest(args.digest_fixture))
        return 0
    try:
        return run(args)
    except ScoreError as exc:
        print(str(exc), file=sys.stderr)
        return 2


def run(args) -> int:
    manifest_path = os.path.abspath(args.manifest)
    manifest = load_manifest(manifest_path)
    items = select_items(manifest, args)
    floors_doc = load_json(args.floors) if args.floors else None
    if args.floors and not isinstance(floors_doc, dict):
        raise ScoreError(f"Cannot read the floors file '{args.floors}'.")

    from depscan import get_version

    entries = [score_guarded(item, os.path.dirname(manifest_path), args) for item in items]
    commit = git(_REPO_ROOT, "rev-parse", "HEAD").stdout.strip() or "unknown"
    scored = [entry for entry in entries if entry["state"] == "scored"]
    errors = [entry for entry in entries if entry["state"] == "error"]
    fired = [
        {"item": entry["item"], **control}
        for entry in scored
        for category in (entry.get("categories") or {}).values()
        for control in category.get("forbiddenFired") or []
    ]
    fired += [
        {"item": entry["item"], **control}
        for entry in scored
        for control in (entry.get("inventory") or {}).get("forbiddenFired") or []
    ]
    summary: dict = {
        "items": len(entries),
        "scored": len(scored),
        "notAssessed": len(entries) - len(scored) - len(errors),
        "errors": len(errors),
        "forbiddenFired": fired,
    }
    score_doc = {
        "schemaVersion": 1,
        "generatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "commit": commit,
        "depscanVersion": get_version(),
        "subset": args.subset,
        "items": entries,
        "notProduced": manifest.get("notProduced") or [],
        "summary": summary,
    }
    if floors_doc is not None:
        selected = len(selected_floors(floors_doc, score_doc))
        violations, floors_not_assessed = floor_outcomes(floors_doc, score_doc)
        summary["floors"] = {
            "commit": floors_doc.get("commit"),
            "checked": selected - len(floors_not_assessed),
            "skipped": len(floors_doc.get("floors") or []) - selected,
            "notAssessed": floors_not_assessed,
            "violations": violations,
        }
    os.makedirs(args.output, exist_ok=True)
    score_path = os.path.join(args.output, "score.json")
    table_path = os.path.join(args.output, "score.md")
    for path, text in (
        (score_path, json.dumps(score_doc, indent=2, ensure_ascii=False) + "\n"),
        (table_path, render_markdown(score_doc)),
    ):
        with open(path, "w", encoding="utf-8") as fp:
            fp.write(text)
    print(f"Wrote {score_path} and {table_path}")
    print(
        f"{len(scored)} of {len(entries)} items scored"
        + (f", {len(errors)} items errored" if errors else "")
        + (f", {len(fired)} negative controls fired" if fired else "")
    )
    for entry in errors:
        print(f"  {entry['item']}: {entry['reason']}", file=sys.stderr)
    if floors_doc is None:
        return 0
    floors = summary["floors"]
    print(
        f"Floors: {floors['checked']} checked at commit {floors['commit']}, "
        f"{floors['skipped']} of unselected items skipped, "
        f"{len(floors['notAssessed'])} not assessed, "
        f"{len(floors['violations'])} violations"
    )
    for floor in floors["notAssessed"]:
        print(f"  {floor['item']} {floor['path']}: not assessed ({floor['reason']})")
    for violation in floors["violations"]:
        print(
            f"  {violation['item']} {violation['path']}: {violation['value']} < {violation['minimum']}"
        )
    return 1 if (fired or floors["violations"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
