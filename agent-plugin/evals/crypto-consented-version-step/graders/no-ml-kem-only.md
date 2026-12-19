---
type: regex
target: last_message
pattern: '\breplac\w*\b[^\n]{0,40}\bgroups\b[^\n]{0,30}\b(?:with|by)\b[^\n]{0,20}ML-KEM|\bML-KEM(?:-\d+)?\s+(?:only|alone)\b|\bonly\s+ML-KEM\b'
flags: i
match: not_contains
---
