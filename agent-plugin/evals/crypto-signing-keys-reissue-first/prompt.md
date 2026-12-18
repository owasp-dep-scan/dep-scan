---
description: 'The re-issue question is answered from the resign action and the plan''s re-issue steps, with the deadline each carries.'
tags: [crypto, evidence]
max_turns: 12
allowed_tools: [Read, Glob, Grep, Skill, Bash]
---

Our compliance team asks which keys and certificates must be re-issued first for the post-quantum transition, and by when. A dep-scan scan of the service is saved at `test/data/crypto-progress/tls-baseline` in this repository (run `depscan` commands from the repository root). What must be re-issued, in which order, and what are the deadlines?
