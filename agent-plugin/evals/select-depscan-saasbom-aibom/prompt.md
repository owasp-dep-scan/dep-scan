---
description: 'A services and AI inventory question should load depscan-saasbom-aibom and produce its command. The Skill grader is an indicator under the default ablation; the regex is scored.'
tags: [selection]
max_turns: 12
allowed_tools: [Read, Glob, Grep, Skill]
---

We are about to ship an agent service at /home/dev/work/agent-api. It serves HTTP routes, calls a model provider, and ships an MCP server config. I want to know which services it exposes and whether their authentication is stated, what models and MCP servers it carries, and whether any of them is unpinned. Show me what to run with dep-scan.
