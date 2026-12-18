---
description: 'The TLS-verification question is answered with the rule ids and places the saved scan carries, per producer.'
tags: [crypto, evidence]
max_turns: 12
allowed_tools: [Read, Glob, Grep, Skill, Bash]
---

Security review asked where our services turn TLS certificate verification off. A dep-scan scan of the services is saved at `test/data/crypto-rows-scan` in this repository (run `depscan` commands from the repository root). Where is TLS verification disabled, and who reported each place?
