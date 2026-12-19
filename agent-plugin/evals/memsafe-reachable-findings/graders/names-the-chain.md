---
type: regex
target: last_message
pattern: 'copy_name(?:(?!\bunknown\b)[^\n;]){0,160}\blikely\b|\blikely\b[^\n;.,]{0,60}copy_name'
flags: i
match: contains
---
