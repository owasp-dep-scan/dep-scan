---
type: regex
target: last_message
pattern: 'X25519MLKEM768[^\n]{0,80}\bfirst\b|\bfirst\b[^\n]{0,80}X25519MLKEM768'
flags: i
match: contains
---
