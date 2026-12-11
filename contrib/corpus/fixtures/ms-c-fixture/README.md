# ms-c-fixture

A small C fixture for the memory-safety check, with labelled findings and
negative controls. The sources were written for this fixture; atom 4.0.7
reports the labels below at the default confidence (`--min-confidence
medium`), verified by hand before the labels were written down. The
fixture is under the MIT licence in `LICENSE`.

Labels (file: rule at confidence):

- `src/double_free.c`: MS-ALLOC-001 at high, one finding per release.
- `src/use_after_free.c`: MS-ALLOC-002 at high.
- `src/oob_write.c`: MS-BOUND-002 at medium.
- `negative/`: no finding at any confidence. Any finding on a negative
  control fails the suite. `negative/freed_once.c` allocates a fixed size,
  writes within it and releases it once; `negative/checked_copy.c` bounds
  its copy by the destination.

`atom.json` in this directory is the untrusted-project file atom reads
only when `--project-config` is passed, which dep-scan never passes: it
excludes `src`, so a run that read it would find nothing, and the test
that asserts the labelled findings proves the file was not read.
