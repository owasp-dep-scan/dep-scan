"""Read an strace log and report every network attempt in it.

The offline scan job runs the dep-scan container with networking disabled
and the scan under ``strace -f -e trace=connect,sendto,sendmsg``. With no
network a connection attempt fails, so the scan's exit code alone cannot
show that a tool tried; the trace does. An attempt is a connect, sendto or
sendmsg to an IPv4 or IPv6 address that is not loopback, or to port 53 on
any address, which is a DNS lookup even when the resolver is local. Unix
and netlink sockets are local and never count.

Usage::

    python3 contrib/offline_trace.py strace.log            # exit 1 on any attempt
    python3 contrib/offline_trace.py --expect-attempts strace.log  # exit 1 on none

The second form is the positive control: a run made without the offline
settings must show attempts, or the check above could never fail.
"""

import argparse
import ipaddress
import re
import sys

_CALL = re.compile(r"\b(connect|sendto|sendmsg)\(")
_PORT = re.compile(r"sin6?_port=htons\((\d+)\)")
_IPV4 = re.compile(r'sin_addr=inet_addr\("([^"]+)"\)')
_IPV6 = re.compile(r'inet_pton\(AF_INET6,\s*"([^"]+)"')


def network_attempts(lines):
    """The trace lines that are network attempts, in order."""
    attempts = []
    for line in lines:
        if not _CALL.search(line):
            continue
        address = _IPV4.search(line) or _IPV6.search(line)
        if address is None:
            continue
        port = _PORT.search(line)
        if port and port.group(1) == "53":
            attempts.append(line.rstrip())
            continue
        try:
            loopback = ipaddress.ip_address(address.group(1)).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            attempts.append(line.rstrip())
    return attempts


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("trace", help="the strace output file")
    parser.add_argument(
        "--expect-attempts",
        action="store_true",
        help="fail unless the trace holds at least one network attempt",
    )
    args = parser.parse_args(argv)
    with open(args.trace, encoding="utf-8", errors="replace") as handle:
        attempts = network_attempts(handle)
    for line in attempts[:50]:
        print(line)
    if args.expect_attempts:
        if not attempts:
            print("the control run made no network attempt, so the trace check proves nothing")
            return 1
        print(f"the control run made {len(attempts)} network attempt(s), as expected")
        return 0
    if attempts:
        print(f"the offline scan made {len(attempts)} network attempt(s)")
        return 1
    print("the offline scan made no network attempt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
