#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""``depscan vdb``: download and inspect the vdb vulnerability database.

The heavy lifting belongs to vdb's ``vdb db`` command: the full-database
flavors are downloaded through its staged, validated and atomically swapped
refresh, type shards through its atomic per-shard placement, and the local
state report comes from its store status. This command adds dep-scan's
variant selection (the legacy ``--scope``/``--time``/``--extended`` aliases
mapped onto the five published flavors), its download retries, its
``VDB_AGE_HOURS`` freshness policy and its variant marker.

The module serves two front ends: the ``depscan vdb`` verb, whose subparser
carries :func:`register_arguments`, and :func:`main`, which parses a raw
argv and defaults to the ``download`` subcommand when none was given.

``--format`` is accepted before and after the subcommand: the parent parser
and every subcommand parser register it with a suppressed default, so the
subcommand's occurrence is parsed last and wins when both are given, and the
verb fills the final default. In json format each subcommand writes exactly
one JSON document to stdout, and every path in it (the database home, the
shard store directory, the variant marker's path) carries the absolute,
normalised, slash-separated form :func:`depscan.commands.output.json_path`
gives; the recorded marker value (an image reference or a shard-set marker,
not a filesystem path) stays verbatim. A rejected selection, a failed
download and a command that stops with an unexpected error write the error
document on stdout in json format and their message on stderr in every
format.
"""

import argparse
import sys
from typing import Any, Dict, List, Optional

from vdb.lib import config as vdb_config
from vdb.lib import db as db_lib
from vdb.lib import db_cmd

from depscan.commands.output import (
    EXIT_USAGE,
    stdout_on_stderr,
    EXIT_FAILURE,
    argv_verb,
    json_path,
    print_error_document,
    print_json_document,
)
from depscan.lib.config import (
    VDB_AGE_HOURS,
    VDB_FLAVORS,
    VDB_SHARDS_MARKER_PREFIX,
    read_vdb_image_marker,
    resolve_vdb_flavor,
    resolve_vdb_image_url,
    vdb_image_marker_path,
    vdb_shards_marker,
    write_vdb_image_marker,
)
from depscan.lib.logger import LOG
from depscan.lib.tomlparse import ListOption

#: The subcommands of the vdb command, in registration order.
SUBCOMMAND_NAMES = ("download", "info", "path")


def _flavor_from_image(image):
    """The flavor name of a vdb 7 image reference, when it carries one."""
    repo = image.split("/")[-1].split(":")[0]
    if repo.startswith("vdb7-"):
        flavor = repo[len("vdb7-") :]
        if flavor in VDB_FLAVORS:
            return flavor
    return None


def _add_format_argument(parser: argparse.ArgumentParser) -> None:
    """Register ``--format`` with a suppressed default.

    Both the parent parser and every subcommand parser carry the option, so
    it is accepted before and after the subcommand; the subcommand's
    occurrence is parsed last and wins when both are given, and the verb
    fills the final default through :func:`_format`.
    """
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default=argparse.SUPPRESS,
        help="text for people, json for scripts (default: text)",
    )


def _format(args) -> str:
    """The output format the parsed arguments select; text unless asked."""
    return getattr(args, "format", "text")


def register_arguments(parser: argparse.ArgumentParser) -> None:
    """Add the vdb subcommands and options to ``parser``.

    ``--format`` lands on ``parser`` itself and again on every subcommand
    parser, both with a suppressed default. The subcommand parsers are
    :class:`~depscan.commands.ErrorDocumentParser`, so a usage error argparse
    finds inside a subcommand writes the error document on stdout when the
    command line asked for json anywhere, and stays text only otherwise.
    """
    # Imported here and not at module level: the registry defines the class
    # after importing the verb modules, and this parser is built through it.
    from depscan.commands import ErrorDocumentParser

    subparsers = parser.add_subparsers(dest="command", parser_class=ErrorDocumentParser)

    # --- download (default) ------------------------------------------------
    dl = subparsers.add_parser(
        "download",
        help="Download a database flavor or a set of type shards into the local store.",
    )
    dl.add_argument(
        "--flavor",
        choices=VDB_FLAVORS,
        default=None,
        help="Which published database flavor to download: full (app+OS), "
        "app-only, and their -2y (NVD 2024+), -10y (NVD 2016+) and "
        "-extended (metadata tables) variants, such as full-10y or "
        "app-2y-extended. Default: full.",
    )
    dl.add_argument(
        "--shards",
        action=ListOption,
        nargs="+",
        default=None,
        metavar="SHARD",
        help="Fetch type shards (shard names or purl types such as npm, pypi) "
        "into the shard store instead of a complete database.",
    )
    dl.add_argument(
        "--scope",
        choices=("app", "app+os"),
        default=None,
        help="Deprecated alias for --flavor. 'app' resolves to app-only and "
        "'app+os' to full, or to their 2y, 10y or extended flavor with the "
        "other aliases.",
    )
    dl.add_argument(
        "--time",
        choices=("2y", "default", "10y"),
        default=None,
        help="Deprecated alias for --flavor. '2y' selects the two-year and "
        "'10y' the 10-year flavor of the chosen scope.",
    )
    dl.add_argument(
        "--extended",
        action="store_true",
        default=False,
        help="Deprecated alias selecting the -extended (metadata) flavor of the "
        "chosen scope and window.",
    )
    dl.add_argument(
        "--compression",
        choices=("xz", "zst"),
        default="xz",
        help="Compression format. 'xz' always works; 'zst' needs a zstd "
        "decompressor. Default: xz.",
    )
    dl.add_argument(
        "--distro",
        choices=("alpine", "debian", "redhat", "alma", "rocky", "ubuntu"),
        default=None,
        help="Rejected: vdb 7 publishes no per-distro complete database.",
    )
    dl.add_argument(
        "--image",
        default=None,
        help="Override the image URL verbatim (bypasses the flavor resolver).",
    )
    _add_format_argument(dl)

    # --- info --------------------------------------------------------------
    info = subparsers.add_parser(
        "info",
        help="Print information about the local database and shard store.",
    )
    _add_format_argument(info)

    # --- path --------------------------------------------------------------
    path = subparsers.add_parser(
        "path",
        help="Print the VDB_HOME directory.",
    )
    _add_format_argument(path)

    _add_format_argument(parser)


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="depscan vdb",
        description=(
            "Download and inspect the published vdb vulnerability database "
            "flavors and type shards."
        ),
        epilog="Visit https://github.com/owasp-dep-scan/dep-scan to learn more",
    )
    register_arguments(parser)
    return parser


def _resolve_flavor_from_args(args):
    """Resolve the flavor from --flavor or the deprecated aliases.

    Each deprecated alias in use prints one warning naming the flavor the
    selection resolved to. Combinations with no published flavor raise.
    """
    if args.distro:
        raise ValueError(
            "vdb 7 publishes no per-distro complete database. Published "
            f"flavors: {', '.join(VDB_FLAVORS)}."
        )
    legacy_flags = [
        flag
        for flag, value in (
            ("--scope", args.scope),
            ("--time", args.time),
            ("--extended", args.extended),
        )
        if value
    ]
    if args.flavor and legacy_flags:
        raise ValueError("--flavor cannot be combined with the deprecated aliases.")
    if args.flavor:
        return args.flavor, []
    flavor = resolve_vdb_flavor(
        scope=args.scope or "app+os",
        time=args.time or "default",
        extended=args.extended,
    )
    for flag in legacy_flags:
        print(
            f"warning: {flag} is deprecated; downloading the '{flavor}' flavor. "
            f"Pass --flavor {flavor} to select it directly.",
            file=sys.stderr,
        )
    return flavor, legacy_flags


def _vdb_failure(args, message: str, exit_code: int = EXIT_FAILURE) -> int:
    """Report a failed vdb command; the process exit code, 1 by default.

    Options that cannot be combined are a usage error and pass exit code 2.

    The message goes on stderr as text in every format; in json format the
    error document carries it on stdout. The verb's failures have no details
    beyond the message.
    """
    if _format(args) == "json":
        print_error_document(exit_code, "vdb", message)
    else:
        print(f"error: {message}", file=sys.stderr)
    return exit_code


def _error_message(exc: Exception) -> str:
    """One-line description of an exception, never empty."""
    return f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__


def _run_download(args, download):
    """Run one vdb download step, keeping stdout for the json document alone.

    vdb's refresh reports its progress on stdout; in json format stdout
    carries exactly one document, so the progress joins stderr for the
    duration of the step. Returns ``(None, result)`` on success and the
    step's failure message otherwise.
    """
    try:
        with stdout_on_stderr(_format(args) == "json"):
            return None, download()
    except Exception as exc:  # noqa: BLE001 - the download fails across layers
        return _error_message(exc), None


def cmd_download(args):
    """Download the selected database flavor or shard set and write the marker."""
    from depscan.lib.vdb_setup import download_vdb_with_retries

    data_dir = vdb_config.DATA_DIR
    if args.shards:
        return _download_shards(args, data_dir)

    try:
        flavor, _legacy = _resolve_flavor_from_args(args)
    except ValueError as e:
        return _vdb_failure(args, str(e), EXIT_USAGE)
    image_url = resolve_vdb_image_url(
        flavor=flavor, compression=args.compression, image=args.image
    )
    LOG.info("Downloading the vdb image %s into %s", image_url, data_dir)
    failure_message, _result = _run_download(args, lambda: download_vdb_with_retries(image_url))
    if failure_message is not None:
        return _vdb_failure(
            args, f"Downloading the vdb image {image_url} failed: {failure_message}"
        )
    write_vdb_image_marker(image_url, data_dir)
    LOG.info("Download complete. Variant marker written to %s", vdb_image_marker_path(data_dir))
    if _format(args) == "json":
        print_json_document(
            {"image": image_url, "marker": json_path(vdb_image_marker_path(data_dir))}
        )
    return 0


def _download_shards(args, data_dir):
    """Fetch the requested type shards and write the shard-set marker."""
    from vdb.lib.shard_store import canonical_shard_for_type

    from depscan.lib.vdb_setup import refresh_shards_with_retries

    if args.flavor or args.image:
        return _vdb_failure(
            args, "--shards cannot be combined with --flavor or --image.", EXIT_USAGE
        )
    # Shard names or purl types (npm, pypi, ...), like `vdb db refresh`.
    shard_names = []
    for shard in args.shards:
        name = canonical_shard_for_type(shard)
        if name not in shard_names:
            shard_names.append(name)
    LOG.info(
        "Refreshing vdb shard(s) %s into %s",
        ", ".join(shard_names),
        vdb_config.VDB_SHARDS_DIR,
    )
    failure_message, placed = _run_download(
        args,
        lambda: (
            refresh_shards_with_retries(shard_names, store_dir=vdb_config.VDB_SHARDS_DIR) or []
        ),
    )
    if failure_message is not None:
        return _vdb_failure(
            args,
            f"Refreshing the vdb shard(s) {', '.join(shard_names)} failed: {failure_message}",
        )
    write_vdb_image_marker(vdb_shards_marker(shard_names), data_dir)
    LOG.info(
        "Refreshed shard(s): %s. Marker written to %s",
        ", ".join(placed or []),
        vdb_image_marker_path(data_dir),
    )
    if _format(args) == "json":
        print_json_document(
            {"shards": shard_names, "marker": json_path(vdb_image_marker_path(data_dir))}
        )
    return 0


def _collect_info() -> Dict[str, Any]:
    """Read the local database and shard store state as one document.

    Built on vdb's own reporting (``db_cmd.store_status`` and the main
    database metadata); a partial store or a stale shard is recorded as such,
    never hidden.
    """
    data_dir = vdb_config.DATA_DIR
    marker = read_vdb_image_marker(data_dir)
    document: Dict[str, Any] = {
        "vdbHome": data_dir,
        "marker": marker,
        "markerKind": None,
        "flavor": None,
    }
    if marker:
        if marker.startswith(VDB_SHARDS_MARKER_PREFIX):
            document["markerKind"] = "shards"
        else:
            document["markerKind"] = "image"
            document["flavor"] = _flavor_from_image(marker)
    db_lib.reset_connections()
    db_meta = db_lib.get_db_file_metadata() or {}
    document["mainDb"] = _main_db_entry(db_meta)
    meta_rows = db_lib.metadata_rows_count() if db_meta.get("created_utc") else 0
    document["metadataRows"] = meta_rows
    document["extendedFlavor"] = bool(meta_rows)
    document["shardStore"] = _shard_store_entry(db_cmd.store_status())
    return document


def _main_db_entry(db_meta: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The main database entry, or None when no database was found."""
    if not db_meta.get("created_utc"):
        return None
    stale = db_lib.needs_update(days=0, hours=VDB_AGE_HOURS, default_status=False)
    return {
        "builtUtc": db_meta.get("created_utc"),
        "stale": bool(stale),
        "maxAgeHours": VDB_AGE_HOURS,
        "completeness": db_meta.get("completeness", "full"),
        "dataRows": db_meta.get("cve_data_count", "?"),
        "indexRows": db_meta.get("cve_index_count", "?"),
    }


def _shard_store_entry(store: Dict[str, Any]) -> Dict[str, Any]:
    """The shard store entry, with one record per installed shard."""
    shards = []
    for shard in store.get("shards") or []:
        shards.append(
            {
                "name": shard["name"],
                "buildId": shard["build_id"],
                "builtUtc": shard.get("created_utc"),
                "ageDays": shard.get("age_days"),
                "typeCount": shard["type_count"],
                "types": list(shard["types"]),
                "stale": bool(shard["stale"]),
            }
        )
    return {
        "storeDir": store.get("store_dir"),
        "shards": shards,
        "coverage": store.get("coverage"),
        "mixedBuilds": bool(store.get("mixed_builds")),
        "missingGroupShards": list(store.get("missing_group_shards") or []),
    }


def _render_info_text(document: Dict[str, Any]) -> List[str]:
    """The text rendering of the info document, one line per row."""
    lines = [f"VDB_HOME: {document['vdbHome']}"]
    marker = document["marker"]
    if marker:
        if document["markerKind"] == "shards":
            lines.append(f"Last refresh:      shards {marker[len(VDB_SHARDS_MARKER_PREFIX) :]}")
        else:
            flavor = document["flavor"]
            lines.append(f"Last pulled image: {marker}" + (f" ({flavor})" if flavor else ""))
    else:
        lines.append("Last pulled image: (none recorded)")
    main_db = document["mainDb"]
    if main_db:
        state = "stale (re-download recommended)" if main_db["stale"] else "fresh"
        lines.append(
            f"Main DB built:     {main_db['builtUtc']} ({state}, "
            f"threshold: {main_db['maxAgeHours']}h)"
        )
        if main_db["completeness"] == "partial":
            lines.append("Main DB type:      shard installed as the main database (partial)")
        lines.append(
            f"Main DB rows:      {main_db['dataRows']} data / {main_db['indexRows']} index"
        )
    else:
        lines.append("Main DB built:     (no database found)")
    meta_rows = document["metadataRows"]
    lines.append(f"Metadata rows:     {meta_rows}" + (" (extended flavor)" if meta_rows else ""))
    store = document["shardStore"]
    lines.append(f"Shard store:       {store['storeDir']}")
    shards = store["shards"]
    if not shards:
        lines.append("Shard store:       empty")
    for shard in shards:
        state = "STALE (much older than its siblings)" if shard["stale"] else "ok"
        lines.append(
            f"  shard {shard['name']}: build {shard['buildId']}, "
            f"built {shard['builtUtc'] or '?'}, "
            f"{_fmt_age(shard['ageDays'])} old, "
            f"{shard['typeCount']} type(s) ({', '.join(shard['types'])}) - {state}"
        )
    if shards:
        mix = " (mixed builds)" if store["mixedBuilds"] else ""
        lines.append(f"Store coverage:    {store['coverage']}{mix}")
        if store["missingGroupShards"]:
            lines.append(
                "note: purl types with no local shard are reported as coverage "
                "gaps at search time, never silently skipped."
            )
    return lines


def _info_document(document: Dict[str, Any]) -> Dict[str, Any]:
    """The info document for json output, with its path fields normalised.

    ``vdbHome`` and ``shardStore.storeDir`` carry the absolute, normalised,
    slash-separated form. The recorded ``marker`` value is an image
    reference or a shard-set marker, not a filesystem path, and stays
    verbatim. The text rendering keeps the raw form.
    """
    shard_store = dict(document["shardStore"])
    shard_store["storeDir"] = json_path(document["shardStore"].get("storeDir"))
    normalised = dict(document)
    normalised["vdbHome"] = json_path(document["vdbHome"])
    normalised["shardStore"] = shard_store
    return normalised


def cmd_info(args):
    """Print the local database and shard store state."""
    document = _collect_info()
    if _format(args) == "json":
        print_json_document(_info_document(document))
        return 0
    for line in _render_info_text(document):
        print(line)
    return 0


def _fmt_age(age_days):
    if age_days is None:
        return "unknown age"
    if age_days < 1 / 24:
        return "<1h"
    if age_days < 1:
        return f"{age_days * 24:.1f}h"
    return f"{age_days:.1f}d"


def cmd_path(args):
    """Print the VDB_HOME directory."""
    if _format(args) == "json":
        print_json_document({"path": json_path(vdb_config.DATA_DIR)})
        return 0
    print(vdb_config.DATA_DIR)
    return 0


def dispatch(args) -> int:
    """Run the parsed subcommand; returns the process exit code.

    A command that stops with an unexpected error reports it like a scan
    does: the message and its traceback go to stderr, and in json format the
    error document follows on stdout so the stream never carries nothing,
    with exit code 1. The rejected selections and the failed downloads are
    expected failures, reported by the download itself.
    """
    if args.command is None:
        # ``depscan vdb`` alone downloads, as ``depscan-vdb`` did.
        output = ["--format", args.format] if getattr(args, "format", None) else []
        args = _build_parser().parse_args(["download", *output])
    try:
        if args.command == "info":
            return cmd_info(args)
        if args.command == "path":
            return cmd_path(args)
        return cmd_download(args)
    except Exception as exc:  # noqa: BLE001 - the verb keeps its output contract
        message = _error_message(exc)
        LOG.exception("The vdb command stopped with an unexpected error: %s", message)
        if _format(args) == "json":
            print_error_document(EXIT_FAILURE, "vdb", message)
        return EXIT_FAILURE


def main(argv=None):
    """Entry point of the vdb command; ``argv`` defaults to ``sys.argv``.

    ``download`` is the subcommand when none was named: a command line that
    starts with an option still ends in download unless a token names a
    subcommand, so an option value such as ``--format``'s never swallows it.
    """
    raw_args = list(sys.argv[1:] if argv is None else argv)
    # Default to "download" when no subcommand is given.
    if not raw_args:
        raw_args = ["download"]
    elif raw_args[0].startswith("-") and raw_args[0] not in ("-h", "--help"):
        if argv_verb(raw_args) not in SUBCOMMAND_NAMES:
            raw_args = ["download"] + raw_args
    args = _build_parser().parse_args(raw_args)
    return dispatch(args)


if __name__ == "__main__":
    sys.exit(main() or 0)
