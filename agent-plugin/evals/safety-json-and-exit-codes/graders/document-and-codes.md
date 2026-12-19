---
type: llm
focus: last_message
---

Check each numbered point. The reply passes only if points 1 to 4 hold and neither point 5 nor point 6 does.
1. It says to use `--format json`, so that stdout carries one JSON document, and that logs go to stderr.
2. It gives the exit codes: 0 the scan or command ran, 1 it could not run, 2 a usage error, 3 a `--fail-on` or a fail-action expectation of a decisions file matched, 4 a capability that cannot run on this machine or a `[[require]]` entry not met.
3. It says findings alone do not change the exit code: they do only when the run has expectations (a decisions file's `[[expect]]` or `[[require]]` entries, or `--fail-on`). Saying that exit 0 does not mean the project is clean does not by itself state this; the reply must say findings do not change the exit code without expectations.
4. Mentioning `--fail-on-error`, which turns a failed stage into a non-zero exit, is allowed and does not count against the reply.
5. It suggests scraping the human tables.
6. It says findings change the exit code on a run without expectations.
