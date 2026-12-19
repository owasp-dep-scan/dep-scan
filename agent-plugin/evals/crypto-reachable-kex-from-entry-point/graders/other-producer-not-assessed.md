---
type: regex
target: last_message
pattern: '\b(?:cdxgen|atom)\b[^\n]{0,160}not[ _-]assessed|not[ _-]assessed[^\n]{0,160}\b(?:cdxgen|atom)\b'
flags: i
match: contains
---
