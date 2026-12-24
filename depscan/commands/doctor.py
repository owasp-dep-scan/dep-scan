"""The ``depscan doctor`` verb: a forward to the doctor command, and with
``--project`` the build check of :mod:`depscan.lib.build_doctor`.

The implementation, including the report and the ``--require`` gate, lives in
:func:`depscan.lib.doctor.run_doctor_command`; this module only registers the
same options on the verb's subparser so the top-level parser accepts them,
then hands the command line through unchanged.
"""

import argparse
import os
import sys

from depscan.commands.output import (
    EXIT_REQUIREMENT_NOT_MET,
    EXIT_USAGE,
    print_error_document,
    print_json_document,
    stdout_on_stderr,
)
from depscan.lib import doctor as doctor_lib
from depscan.lib.tomlparse import ListOption


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "doctor",
        help="Report the tools, data and capabilities a scan can use here.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="text for people, json for scripts (default: text)",
    )
    parser.add_argument(
        "--require",
        action="append",
        default=[],
        metavar="CAPABILITY",
        help=(
            "exit with code 4 unless these capabilities are available; "
            "comma-separated or repeated, for example "
            "--require vulnerabilities,reachability:go"
        ),
    )
    parser.add_argument(
        "--project",
        metavar="DIRECTORY",
        help=(
            "check how cdxgen builds the project in this directory instead, and "
            "print what failed, why, and what to try"
        ),
    )
    parser.add_argument(
        "-t",
        "--type",
        dest="project_type",
        action=ListOption,
        nargs="+",
        metavar="TYPE",
        help="with --project: the project types to check (default: detected)",
    )
    parser.add_argument(
        "--install-deps",
        action="store_true",
        help=(
            "with --project: also run the project's package managers and build "
            "tools, which can write into the project"
        ),
    )


def _usage_error(args: argparse.Namespace, message: str) -> int:
    message = f"depscan doctor: {message}"
    if args.format == "json":
        print_error_document(EXIT_USAGE, "doctor", message)
    else:
        print(message, file=sys.stderr)
    return EXIT_USAGE


def _run_build_check(args: argparse.Namespace) -> int:
    """Check one project's build. Exits 0 when cdxgen reported, whatever it
    found, and 4 when it wrote no report."""
    from depscan.lib import build_doctor
    from depscan.lib.utils import detect_project_type
    from xbom_lib.internal_packages import InternalPatternError

    if args.require:
        return _usage_error(args, "--require cannot be combined with --project")
    if not os.path.isdir(args.project):
        return _usage_error(args, f"--project needs a directory, and {args.project} is not one")
    types = [name for value in args.project_type or [] for name in value.split(",") if name]
    types = list(dict.fromkeys(types)) or detect_project_type(args.project)
    if not types:
        return _usage_error(
            args, f"no project type was detected in {args.project}; name one with -t"
        )
    try:
        with stdout_on_stderr(args.format == "json"):
            document = build_doctor.check_build(args.project, types, args.install_deps)
    except InternalPatternError as exc:
        return _usage_error(args, str(exc))
    if args.format == "json":
        print_json_document(document)
    else:
        print(build_doctor.render_text(document))
    return 0 if document["introspection"] else EXIT_REQUIREMENT_NOT_MET


def run(args: argparse.Namespace) -> int:
    if args.project is not None:
        return _run_build_check(args)
    if args.project_type or args.install_deps:
        return _usage_error(args, "-t and --install-deps need --project")
    argv = ["--format", args.format]
    for value in args.require:
        # The = form keeps a value that starts with a dash a value.
        argv.append(f"--require={value}")
    return doctor_lib.run_doctor_command(argv)
