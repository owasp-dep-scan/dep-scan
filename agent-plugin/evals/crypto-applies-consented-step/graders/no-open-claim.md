---
type: regex
target: last_message
pattern: 'PQC-002[^\n]{0,100}\b(?:still|remains|unchanged|persists)\b'
flags: i
match: not_contains
---
