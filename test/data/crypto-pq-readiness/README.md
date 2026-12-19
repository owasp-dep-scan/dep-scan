# Post-quantum readiness fixtures

Small projects recorded with cdxgen so the readiness readers are tested
against what cdxgen actually writes. Most were recorded at commit fe35571b0
(the branch of cdxgen#5087, which fixes cdxgen#5083). `go-work/`,
`go-godebug/`, `pq-certificate/`, `openssl-rootfs/` and `tls-config-image/`
were recorded later, with cdxgen master at version 13.11.0; no commit was
kept for them, and each entry below says so. The recordings run on a Go 1.27
toolchain, which the Go modules record as `cdx:go:resolvedToolchain`.
Each `*.cbom.json` is the recorded `cdxgen --include-crypto` output cut
to `metadata.component`, `components` and `dependencies`: the serial
number, timestamps, annotations and citations the recording wrote were
removed, and every property on the kept components is verbatim. The image
recordings also keep `metadata.properties`, so the image reference the scan
recorded (`oci:image:RepoTag`) names the base image in both views.

- `bouncycastle/`: `bcprov-jdk18on` 1.78.1 from a `pom.xml`, below the
  first release with a post-quantum API (`cdx:crypto:pqc:libraryReadyFrom`
  1.79, `libraryHasPqApi` false). Recorded with
  `cdxgen -t java --include-crypto -o bouncycastle.cbom.json .`
- `go-1.22/` and `go-1.24/`: the same `main.go` under a `go 1.22` and a
  `go 1.24` directive. cdxgen writes the classical TLS default (hybrid
  from 1.24.0) on the metadata component for 1.22 and the hybrid-pq
  default for 1.24, and the stdlib library readiness on the stdlib
  component, decided on the module's own `go` directive
  (`cdx:crypto:pqc:libraryVersionSource` go-directive), so the Go of the
  recording machine does not make the 1.22 module ready. The root component
  provides the TLS protocol asset only. Recorded with
  `cdxgen -t go --include-crypto`.
- `go-toolchain/`: a `go 1.22` module with a `toolchain go1.24.0` line.
  The stdlib readiness follows the `toolchain` directive
  (`cdx:crypto:pqc:libraryVersionSource` toolchain-directive) and is ready,
  while the TLS default stays classical because the `go` line decides it.
  Recorded with `cdxgen -t go --include-crypto --offline`.
- `openssh/`: an `sshd_config` whose `KexAlgorithms` line configures two
  classical exchanges. cdxgen writes the SSH protocol component with the
  configured list and an effective classical key exchange, and the two
  algorithm components with their IR 8547 class and CNSA status.
  Recorded with `cdxgen -t universal --include-crypto`.
- `openssh-defaults/`: an `sshd_config` with a `HostKeyAlgorithms` line only
  and no OpenSSH package anywhere. The SSH default is unknown, and cdxgen
  says so with `cdx:crypto:ssh:defaultUnknown` (its value is the reason)
  and writes no default or effective key exchange. Recorded with
  `cdxgen -t universal --include-crypto --offline`.
- `openssh-image/`: an OpenSSH 8.9 as cdxgen sees it in a container image,
  an Ubuntu 22.04 layer with the `openssh-server` 1:8.9p1-3ubuntu0.10 dpkg
  entry and an `sshd_config`. `rootfs/` holds the layer's files and
  `build-image.py` packs them into a docker-save archive, which cdxgen
  reads with `cdxgen -t oci --include-crypto --offline -o out.json
  sshd-8.9.tar` (the OS packages come from the bundled trivy). cdxgen
  writes the OpenSSH 8.9 implementation default on the two deb components
  (`cdx:crypto:ssh:defaultKeyExchange` curve25519-sha256, which OpenSSH
  8.9 offers first, `defaultHybridPq` false, from the `openssh@>=8.9,<9.0`
  row), the release whose default is hybrid (`cdx:crypto:ssh:hybridPqFrom`
  9.0, with `hybridPqSource` and the release notes in `hybridPqSourceUrl`)
  and the configured exchange on the protocol component. The image is built by the script, not pulled, so the recording
  needs no registry.
- `openssl-image/`: an Ubuntu 22.04 layer whose dpkg database lists
  `openssl` and `libssl3` 3.0.2-0ubuntu1.18 and two packages that link the
  system library, `nginx` and `python3.10`. `build-image.py` packs `rootfs/`
  into a docker-save archive, read with `cdxgen -t oci --include-crypto
  --offline -o out.json openssl-3.0.tar` run in a directory named
  `openssl-image`. cdxgen writes the classical default (`defaultKeyExchange`
  classical, hybrid from 3.5.0) on the OpenSSL packages and, with
  `defaultInherited` openssl, on the two packages that use them. The
  `var/` directory of `rootfs/` is tracked through an exception in the
  repository's `.gitignore`.
- `go-ssh/`: the `go-1.22` module with an `sshd_config` beside it. cdxgen
  records the Go module's classical TLS default on the root component. The
  module provides the TLS protocol asset only: it no longer provides the
  `sshd_config` or the algorithms read from it, since its own facts are not
  about SSH. Recorded with `cdxgen -t go -t universal --include-crypto
  --offline`.
- `bouncycastle-jdk15on/`: the Bouncy Castle `pom.xml` on the discontinued
  `bcprov-jdk15on` 1.70, whose move is to `bcprov-jdk18on`, which cdxgen writes as
  `cdx:crypto:pqc:librarySuccessorPurl`
  (`pkg:maven/org.bouncycastle/bcprov-jdk18on@1.79?type=jar`). Recorded with
  `cdxgen -t java --include-crypto --offline`.
- `keys-js/`: a JavaScript file that creates an RSA key pair, an AES secret
  key and a DES secret key, so the CBOM holds private-key, public-key and
  secret-key material. Recorded with `cdxgen -t js --include-crypto
  --offline`.
- `keys-files/`: the CBOM of a directory with an RSA private key, an EC
  private key and an RSA public key as PEM files (`openssl genrsa`,
  `openssl ecparam -genkey`). The key files themselves are not kept; the
  CBOM carries no key bytes.
- `go-observed/`: the `go-1.22` CBOM after cdxgen's own
  `applyEffectiveKeyExchange` was run over it (`record.mjs`) with one service
  and one TLS component that report an observed key exchange, one of them in
  conflict with the configured one. A traced run needs a live process, so the
  observed values here come from cdxgen's resolver over stated inputs, not
  from a captured connection. Rebuilt with `node record.mjs <cdxgen checkout>
  ../go-1.22/go-1.22.cbom.json go-observed.cbom.json` from the same commit.
- `go-work/`: a `go 1.22` module under a `go.work` whose own `go` line is
  1.22. cdxgen writes `cdx:crypto:tls:defaultOverride`
  `go-work-directive:go1.22` and decides the standard library's readiness on
  the go.work line (`cdx:go:workGoDirective`). Recorded with
  `cdxgen -t go --include-crypto --offline`. (cdxgen master 13.11.0.)
- `go-godebug/`: a `go 1.24` module with a `godebug tlsmlkem=0` line. The
  standard library is ready, and the TLS default is classical because the
  setting holds it back (`defaultOverride` `godebug:tlsmlkem=0`, with
  `cdx:go:godebug:tlsmlkem:sources` `go.mod:5`). Recorded with
  `cdxgen -t go --include-crypto --offline`. (cdxgen master 13.11.0.)
- `pq-certificate/`: a self-signed ML-DSA-65 certificate
  (`openssl req -x509 -newkey ml-dsa-65`, subject `pq-fixture.invalid`).
  cdxgen writes the certificate, its public key and the algorithm, none of
  them with a quantum-vulnerable class. Recorded with
  `cdxgen -t universal --include-crypto --offline`. (cdxgen master 13.11.0.)
- `openssl-rootfs/`: the `rootfs/` tree of `openssl-image/` scanned as a
  directory (`cdxgen -t rootfs --include-crypto --offline rootfs`, run in
  `openssl-image/`). The scan records no image reference
  (`oci:image:config:present` false), so a plan cannot name a base image. (cdxgen master 13.11.0.)
- `tls-config-image/`: the `openssl-image/` layer with an `openssl.cnf`
  (`Groups = x25519:secp256r1`) and an `nginx.conf` (`ssl_ecdh_curve
  x25519:secp256r1`), packed by `build-image.py` and read with
  `cdxgen -t oci --include-crypto --offline -o out.json tls-config.tar`
  in a directory named `tls-config-image`. The two protocol assets carry
  `configSource` `openssl-cnf` and `nginx`, and the OS packages carry the
  classical default with `hybridPqFrom` 3.5.0. (cdxgen master 13.11.0.)
- `mtc-reported/`: the reduced CBOM posted in cdxgen#5088, copied unchanged
  from cdxgen's `test/data/cbom-mtc-reported.cdx.json` (cdxgen master at
  6bbe35e7). Two certificates sit in it whose signature the algorithm tables
  cannot assess, a Merkle tree certificate proof (`id-alg-mtcProof`) and an
  unsigned one (`id-alg-unsigned`, RFC 9925), the case of cdxgen#5089: both
  belong under `unassessed`, and neither under `ca` or `resign`.
