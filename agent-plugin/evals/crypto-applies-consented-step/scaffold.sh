#!/bin/sh
# Copies the recorded scans and fixtures this case reads into the run's workspace,
# so "the repository root" of the prompt has test/data in it.
# dash and other POSIX shells ignore arguments given to ".", so set them first.
set -- crypto-version-after-scan crypto-version-before-scan crypto-version-tree
. "$(dirname "$0")/../scaffold-fixtures.sh"
