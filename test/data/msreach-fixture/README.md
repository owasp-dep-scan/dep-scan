msreach-fixture/

The tree the memsafe-reach-scan fixture was recorded from: one C source whose
`main` calls `copy_name` with a local initialised from `argv` (atom states the
call edge, so the copy defect reads `likely`), and a `batch_worker` nothing
calls (its defect reads `unknown`).

    depscan scan <path to this tree> --checks memory-safety --offline --no-banner \\
      -o <path to a fresh scan directory>
