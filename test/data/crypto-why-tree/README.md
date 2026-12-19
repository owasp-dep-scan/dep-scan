crypto-why-tree/
The tree the crypto-why-scan fixture was recorded from: a Go module whose
`main.go` hashes a cache key with MD5 and dials with
`InsecureSkipVerify`, and an `openssl.cnf` whose `Groups` list offers no
hybrid group. The recording also generated a self-signed RSA certificate in
`certs/` (the command is in `../crypto-why-scan/README.md`); the directory is
not kept, because no committed fixture carries a private key.

    depscan scan <path to this tree> --profile research --checks crypto \
      --offline --no-banner -o <path to a fresh scan directory>
