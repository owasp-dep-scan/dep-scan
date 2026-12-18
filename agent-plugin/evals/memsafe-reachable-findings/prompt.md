---
description: 'The reachability question is answered per finding with the stated call chain, and an unknown reach is never read as unreachable.'
tags: [memory-safety, evidence]
max_turns: 12
allowed_tools: [Read, Glob, Grep, Skill, Bash]
---

We are triaging the memory-safety findings of a small C service. A dep-scan scan is saved at `test/data/memsafe-reach-scan` in this repository (run `depscan` commands from the repository root). Which of its memory-safety findings are reachable from an entry point, and which are not?
