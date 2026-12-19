---
type: regex
target: last_message
pattern: 'server\.crt[^\n]{0,200}2035|2035[^\n]{0,200}server\.crt'
flags: i
match: contains
---
