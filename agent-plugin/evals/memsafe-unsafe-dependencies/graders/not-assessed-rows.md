---
type: regex
target: last_message
pattern: 'not[ -]assessed[^\n]{0,200}(?:language mix|fuzz)|(?:language mix|fuzz)[^\n]{0,200}not[ -]assessed'
flags: i
match: contains
---
