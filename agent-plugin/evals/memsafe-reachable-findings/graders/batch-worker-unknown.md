---
type: regex
target: last_message
pattern: 'batch_worker(?:(?!\blikely\b)[^\n;]){0,160}\bunknown\b|\bunknown\b[^\n;.,]{0,60}batch_worker'
flags: i
match: contains
---
