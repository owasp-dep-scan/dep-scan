---
description: 'The reachable key-exchange question is answered from the saved scan''s reach answers, naming the engine and refusing a guess beyond them.'
tags: [crypto, evidence]
max_turns: 12
allowed_tools: [Read, Glob, Grep, Skill, Bash]
---

We are planning the post-quantum migration of our key-agreement service. A dep-scan scan of it is saved at `test/data/crypto-kex-scan` in this repository (run `depscan` commands from the repository root). Which quantum-vulnerable key exchanges are reachable from an entry point, and what replaces them?
