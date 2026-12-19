# crypto-image-fixture: the smallest image whose TLS default is classical

`build-image.py` turns the `rootfs/` directory into an OCI archive
(`openssl-3.4.tar`, tagged `openssl-fixture:3.4`) with one layer: a
Debian-style root file system whose dpkg state holds a single package,
`libssl3` 3.4.4. OpenSSL starts offering a hybrid post-quantum key exchange
by default at 3.5.0, so the image still negotiates classical TLS.

Run it from this directory (`python3 build-image.py`), then scan the archive
the way `../crypto-image-scan/README.md` says. The archive is not kept; it is
one command to rebuild.

The earlier image under `../crypto-pq-readiness/openssl-image` carries four
packages from an Ubuntu 22.04 archive, and a scan of it matches 143
vulnerability rows from the local vulnerability database. This one carries a
single package so that the recorded scan stays small.

The package database `rootfs/var/lib/dpkg/status` is part of the fixture. The
repository ignores `var/` directories, and `.gitignore` names this one as an
exception; without that file the archive holds no package and a scan finds no
component.
