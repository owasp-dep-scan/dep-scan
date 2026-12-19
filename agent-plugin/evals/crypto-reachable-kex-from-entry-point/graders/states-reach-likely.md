---
type: regex
target: last_message
pattern: '\breach(?:es|able)?\b[^\n.]{0,40}\blikely\b|\blikely\b[^\n.]{0,40}\breach(?:es|able)?\b'
flags: i
match: contains
---
