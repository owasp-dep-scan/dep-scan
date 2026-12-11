#!/bin/sh
# Build the fixture package's C extension from source, for a manual run of
# the D2 path against a tree whose package carries a compiled module beside
# its sources. The tests never run this script and never download anything:
# they scan the sources as installed.
set -e
cd "$(dirname "$0")"
CC="${CC:-cc}"
$CC -shared -fPIC -o tree/site-packages/nativepkg/_accel.so tree/site-packages/nativepkg/_accel.c
echo "Built tree/site-packages/nativepkg/_accel.so"
