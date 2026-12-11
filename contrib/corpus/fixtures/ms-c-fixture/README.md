# ms-c-fixture

A small C fixture for the memory-safety check, with labelled findings and
negative controls. The sources were written for this fixture; atom 4.0.7
reports the labels below at the default confidence (`--min-confidence
medium`), verified by hand before the labels were written down.

Labels (file: rule at confidence):

- `src/double_free.c`: MS-ALLOC-001 at high, one finding per release.
- `src/use_after_free.c`: MS-ALLOC-002 at high.
- `src/oob_write.c`: MS-BOUND-002 at medium.
- `negative/`: no finding at the default confidence. Any finding on a
  negative control fails the suite. At `--min-confidence low`,
  `negative/freed_once.c` reports MS-ALLOC-008 (uncontrolled allocation
  size) at low, which is the rule that makes the file a negative control
  only at the default confidence.

`atom.json` in this directory is the untrusted-project file atom reads
only when `--project-config` is passed, which dep-scan never passes: it
excludes `src`, so a run that read it would find nothing, and the test
that asserts the labelled findings proves the file was not read.
