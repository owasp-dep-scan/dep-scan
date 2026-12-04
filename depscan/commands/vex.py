"""The ``depscan vex`` verb: a forward to the vex command.

The implementation lives in :mod:`depscan.lib.vex_write`; this module
registers its arguments on the verb's subparser and runs the parsed
command.
"""

from depscan.lib import vex_write


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "vex",
        help="Write the VEX document of a saved scan, decisions applied.",
        description=(
            "Write the CycloneDX VEX or OpenVEX document of a saved scan's "
            "findings, with the current decisions applied. It reads the scan "
            "directory, never scans again, and changes nothing in it unless "
            "--write is given. The documents it writes are the ones --vex "
            "reads back."
        ),
    )
    vex_write.register_arguments(parser)


def run(args) -> int:
    return vex_write.run_vex_args(args)
