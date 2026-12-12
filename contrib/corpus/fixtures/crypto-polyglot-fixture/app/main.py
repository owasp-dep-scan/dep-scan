"""The entrypoint of the Python sources.

The scheduler runs the nightly digest job over the queries given on the
command line.
"""

import sys

from app.jobs.digest_job import rebuild_keys
from app.gcm_encrypt import seal_export


def main(argv: list) -> int:
    keys = rebuild_keys(argv)
    seal_export("\n".join(keys).encode("utf-8"), bytes(32))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
