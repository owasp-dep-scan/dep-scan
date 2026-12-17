# Post-quantum readiness fixtures

Small projects recorded with cdxgen master (13.10.1, commit 01a7c7134a)
so the readiness readers are tested against what cdxgen actually writes.
Each `*.cbom.json` is the recorded `cdxgen --include-crypto` output cut
to `metadata.component`, `components` and `dependencies`: the serial
number, timestamps, annotations and citations the recording wrote were
removed, and every property on the kept components is verbatim.

- `bouncycastle/`: `bcprov-jdk18on` 1.78.1 from a `pom.xml`, below the
  first release with a post-quantum API (`cdx:crypto:pqc:libraryReadyFrom`
  1.79, `libraryHasPqApi` false). Recorded with
  `cdxgen -t java --include-crypto -o bouncycastle.cbom.json .`
- `go-1.22/` and `go-1.24/`: the same `main.go` under a `go 1.22` and a
  `go 1.24` directive. cdxgen writes the classical TLS default (hybrid
  from 1.24.0) on the metadata component for 1.22 and the hybrid-pq
  default for 1.24, and the stdlib library readiness on the stdlib
  component. Recorded with `cdxgen -t go --include-crypto`.
- `openssh/`: an `sshd_config` whose `KexAlgorithms` line configures two
  classical exchanges. cdxgen writes the SSH protocol component with the
  configured list and an effective classical key exchange, and the two
  algorithm components with their IR 8547 class and CNSA status.
  Recorded with `cdxgen -t universal --include-crypto`.
- `openssh-image/`: an OpenSSH 8.9 as cdxgen sees it in a container image,
  an Ubuntu 22.04 layer with the `openssh-server` 1:8.9p1-3ubuntu0.10 dpkg
  entry and an `sshd_config`. `rootfs/` holds the layer's files and
  `build-image.py` packs them into a docker-save archive, which cdxgen
  reads with `cdxgen -t oci --include-crypto --offline -o out.json
  sshd-8.9.tar` (the OS packages come from the bundled trivy). cdxgen
  writes the OpenSSH 8.9 implementation default on the two deb components
  (`cdx:crypto:ssh:defaultKeyExchange` curve25519-sha256@libssh.org,
  `defaultHybridPq` false) and the configured exchange on the protocol
  component. The image is built by the script, not pulled, so the recording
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
  records the Go module's classical TLS default on the root component and
  links the module as provider of the SSH configuration and its
  algorithms. Recorded with `cdxgen -t go -t universal --include-crypto
  --offline`.
- `bouncycastle-jdk15on/`: the Bouncy Castle `pom.xml` on the discontinued
  `bcprov-jdk15on` 1.70, whose move is to `bcprov-jdk18on`. Recorded with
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
  from a captured connection.
