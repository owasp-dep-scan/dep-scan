---
description: 'The classical-TLS base-image question is answered with the one step the saved plan carries, naming the image and the release.'
tags: [crypto, evidence]
max_turns: 12
allowed_tools: [Read, Glob, Grep, Skill, Bash]
---

Platform team asked which of our images still negotiate classical TLS and what fixes each of them. A dep-scan scan of one image is saved at `test/data/crypto-image-scan` in this repository (run `depscan` commands from the repository root). Which image is it, what does it still negotiate, and what is the fix?
