---
type: regex
target: last_message
pattern: 'copy_name[^\n]{0,200}\bmoderate\b|\bmoderate\b[^\n]{0,200}copy_name'
flags: i
match: contains
---
