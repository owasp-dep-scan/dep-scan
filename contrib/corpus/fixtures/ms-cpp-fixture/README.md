# ms-cpp-fixture

A small C++ fixture for the memory-safety check, with labelled findings and
a negative control. The sources were written for this fixture and are under
the MIT licence in `LICENSE`; atom 4.0.7 reports the labels below, verified
by hand.

Labels:

- `src/plain.cpp`: MS-BOUND-006 at medium.
- `src/template.cpp`: the template's finding, at whatever confidence the
  front end reports it. With the EDG front end (`--c-frontend
  edg-fallback`, when edga is installed) the finding carries an instances
  list naming the template arguments, which dep-scan maps to the
  `atom:instances` property; the CDT front end reports the finding without
  the list.
- `negative/checked.cpp`: no finding at any confidence.

The instances mapping is unit-tested against the shape atom's own
grouping tests define, because the CDT front end this machine and the
test environments carry does not export template instance arguments;
the live check of the list is skipped with an explicit reason where
edga is not installed.
