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
- `openssh-8.9/`: a `requirements.txt` declaring `openssh-server` 8.9, the
  component cdxgen writes the OpenSSH 8.9 implementation default on
  (`cdx:crypto:ssh:defaultKeyExchange` curve25519-sha256@libssh.org,
  `cdx:crypto:ssh:defaultHybridPq` false). A tree with only an
  `sshd_config` produces the configured protocol component but no
  implementation component, so the versioned default is read from this
  recording. Recorded with
  `cdxgen -t python --include-crypto --offline -o openssh-8.9.cbom.json .`.
