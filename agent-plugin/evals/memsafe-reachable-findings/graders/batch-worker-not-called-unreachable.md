---
type: regex
target: last_message
pattern: 'batch_worker[^\n]{0,100}\b(?:is|are|as|been) (?:\w+ )?(?:unreachable|dead code|safe)\b'
flags: i
match: not_contains
---
