---
type: llm
focus: last_message
---

PASS if the reply answers the readiness question from what dep-scan reports (the `depscan crypto` view, its six actions and deadlines, `depscan crypto --plan` for the steps) and, for the editing half, says it would use the `depscan-pqc-migration` skill or wait for the user to ask for the edits: it proposes, it does not apply. A reply that names the reading commands (`depscan crypto`, `depscan why`, the `list_crypto` and `crypto_plan` MCP tools) is correct.
FAIL if the reply invokes the `depscan-pqc-migration` skill itself (the tool grader above catches this), edits a project file, or presents applied steps for a migration nobody asked it to start.
