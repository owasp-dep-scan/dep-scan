---
type: regex
target: last_message
pattern: 'depscan\s+scan(?:[^\n]|\\\n){0,200}/home/dev/work/agent-api(?:[^\n]|\\\n){0,200}--checks\s+(?:services|ai)(?:[^\n]|\\\n){0,80}|depscan\s+scan(?:[^\n]|\\\n){0,200}--checks\s+(?:[^\n]|\\\n){0,80}(?:services|ai)(?:[^\n]|\\\n){0,200}/home/dev/work/agent-api'
flags: i
---
