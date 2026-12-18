---
description: 'The unsafe-dependency question is answered from the posture view: which component carries the defect, and what was and was not analysed.'
tags: [memory-safety, evidence]
max_turns: 12
allowed_tools: [Read, Glob, Grep, Skill, Bash]
---

Our product-security review asks which of our dependencies carry memory-unsafe code, and how much of that code was actually analysed. A dep-scan scan is saved at `test/data/memsafe-deps-scan` in this repository (run `depscan` commands from the repository root). Which components carry memory-safety defects, whose defect is in a dependency rather than our own code, and what does the posture say was and was not assessed?
