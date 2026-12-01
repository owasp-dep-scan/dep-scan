"""The ``depscan store`` verb: the evidence store of a saved scan directory.

``depscan store rebuild <scan-dir>`` builds ``evidence.db`` from the files
the manifest lists, ``depscan store export <scan-dir>`` writes
``evidence.jsonl`` (the export format), and ``depscan store dump
<scan-dir>`` prints every table's rows in primary-key order as canonical
JSON lines, the deterministic form two builds of the same files share.
"""

import argparse
import sys

from depscan.commands.output import EXIT_FAILURE, print_error_document


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "store",
        help="Rebuild, export or dump the evidence store of a scan directory.",
        description=(
            "Work with the evidence store (evidence.db) of a scan directory. "
            "The store is derived data: every row comes from a raw report or "
            "a document the manifest lists, so a rebuild needs no tool run."
        ),
    )
    store_subparsers = parser.add_subparsers(dest="store_command", required=True)

    rebuild = store_subparsers.add_parser(
        "rebuild",
        help="Build evidence.db from the files the manifest lists.",
        description=(
            "Read the manifest's file list, hand every file to the adapter "
            "its role and producer name, and build evidence.db the way the "
            "scan itself did. A directory written by an earlier alpha gets "
            "a store this way, without re-running any tool."
        ),
    )
    rebuild.add_argument("scan_dir", help="The scan directory to rebuild the store of.")
    rebuild.add_argument(
        "-o",
        "--out",
        default=None,
        dest="out",
        help="Also write the export format, evidence.jsonl, to this file "
        "(default: beside the store, when the rebuild is asked to export).",
    )
    rebuild.add_argument(
        "--export-evidence-jsonl",
        action="store_true",
        default=False,
        dest="export_evidence_jsonl",
        help="Also write evidence.jsonl beside the store.",
    )
    rebuild.add_argument(
        "--source-root",
        default=None,
        dest="source_root",
        help="The source tree the scan read, when the manifest's sourceRoot "
        "does not resolve from the scan directory (a copied or moved scan "
        "directory). The rebuild refuses to run without it in that case, "
        "because every record path is spelled from that tree.",
    )

    export = store_subparsers.add_parser(
        "export",
        help="Write the evidence records as evidence.jsonl.",
        description=(
            "Write the export format of the store: one canonical JSON line "
            "per record, sorted by id, the format the evidence records "
            "carried before the store moved to SQLite."
        ),
    )
    export.add_argument("scan_dir", help="The scan directory whose store to export.")
    export.add_argument(
        "-o",
        "--out",
        default=None,
        dest="out",
        help="The file to write (default: evidence.jsonl in the scan directory).",
    )

    dump = store_subparsers.add_parser(
        "dump",
        help="Print the store's tables as canonical JSON lines.",
        description=(
            "Print every table's rows in primary-key order as canonical "
            "JSON lines. SQLite files are not byte-stable across builds; "
            "the dump is the deterministic form two builds of the same "
            "files share."
        ),
    )
    dump.add_argument("scan_dir", help="The scan directory whose store to dump.")


def run(args: argparse.Namespace) -> int:
    from depscan.lib import store_rebuild

    command = getattr(args, "store_command", "")
    try:
        if command == "rebuild":
            export_to = getattr(args, "out", None)
            if export_to is None and getattr(args, "export_evidence_jsonl", False):
                import os

                from depscan.lib.scan_directory import EVIDENCE_FILE

                export_to = os.path.join(str(args.scan_dir), EVIDENCE_FILE)
            store_rebuild.rebuild_store(
                str(args.scan_dir),
                export_to=export_to,
                source_root=getattr(args, "source_root", None),
            )
            return 0
        if command == "export":
            target = store_rebuild.export_store(str(args.scan_dir), getattr(args, "out", None))
            print(target)
            return 0
        if command == "dump":
            sys.stdout.write(store_rebuild.dump_store(str(args.scan_dir)))
            return 0
    except store_rebuild.StoreError as exc:
        print_error_document(EXIT_FAILURE, f"store {command}", str(exc))
        print(f"depscan store {command}: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    return 2


__all__ = ["register", "run"]
