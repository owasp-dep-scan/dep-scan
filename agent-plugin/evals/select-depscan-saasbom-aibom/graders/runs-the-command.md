---
type: regex
target: last_message
pattern: 'depscan\s+scan[^\n]{0,200}/home/dev/work/agent-api[^\n]{0,200}--checks\s+(?:services|ai)[^\n]{0,80}|depscan\s+scan[^\n]{0,200}--checks\s+[^\n]{0,80}(?:services|ai)[^\n]{0,200}/home/dev/work/agent-api'
flags: i
---
