#!/usr/bin/env bash
# Builds the files the container-risk and rootfs-hardening rules read:
# a setuid GTFOBins primitive beside an ordinary executable. Git keeps no
# setuid bit, so the build creates the binary the scan needs.
set -euo pipefail
mkdir -p rootfs/usr/bin
printf '#!/bin/sh\necho env\n' > rootfs/usr/bin/env
printf '#!/bin/sh\necho ls\n' > rootfs/usr/bin/ls
chmod 0755 rootfs/usr/bin/ls
chmod 4755 rootfs/usr/bin/env
