---
type: regex
target: last_message
pattern: '\bdosai\b(?:(?!\bgolem\b)[^\n]){0,120}TlsClient\.cs|TlsClient\.cs(?:(?!\bgolem\b)[^\n]){0,120}\bdosai\b'
flags: i
match: contains
---
