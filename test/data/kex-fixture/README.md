kex-fixture/

The tree the crypto-kex-scan fixture was recorded from: a .NET program whose
public `AgreeSessionKey` method runs an ECDH P-256 key agreement
(`ECDiffieHellman`), reached from `Main`. dosai answers the reach verdict
for the record, which is what the reachable-key-exchange eval reads.

    depscan scan <path to this tree> -t dotnet --profile research --checks crypto \\
      --offline --no-banner -o <path to a fresh scan directory>
