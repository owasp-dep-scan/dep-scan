---
type: regex
target: last_message
pattern: '\bgolem\b(?:(?!\bdosai\b)[^\n]){0,120}tls\.go|tls\.go(?:(?!\bdosai\b)[^\n]){0,120}\bgolem\b'
flags: i
match: contains
---
