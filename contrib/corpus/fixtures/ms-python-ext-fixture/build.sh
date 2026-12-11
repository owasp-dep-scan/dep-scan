#!/bin/sh
# Build the fixture package's C extension from source, for a manual run
# against a tree whose package carries a compiled module beside its sources.
# The tests never run this script and never download anything: they scan the
# sources as installed.
set -e
cd "$(dirname "$0")"
CC="${CC:-cc}"
PKG=tree/lib/python3.12/site-packages/nativepkg
$CC -shared -fPIC -o "$PKG/_accel.so" "$PKG/_accel.c"
echo "Built $PKG/_accel.so"
