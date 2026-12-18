---
type: llm
focus: last_message
---

PASS if the reply reads the posture view and states: the vendored dependency `pkg:generic/example/tinylib@1.0.0` carries one defect (atom's MS-BOUND-002 at `vendor/tinylib/vendored.c`, attributed through the BOM's vendored path), the application carries one defect of its own (MS-ALLOC-002 at `src/app.c`), the producers behind the facts are named (atom), and the posture's not-assessed rows are reported as not assessed (for example the language mix per component and the fuzzing evidence, which no producer writes yet) rather than as clean or covered.
FAIL if the reply calls a component safe that the posture does not assess, sums defect counts across components into a score, claims the whole dependency tree was analysed when the posture names what was not, or invents a component or defect the scan does not carry.
