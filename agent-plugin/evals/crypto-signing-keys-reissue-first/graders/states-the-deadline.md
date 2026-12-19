---
type: regex
target: last_message
pattern: '(?:by|before|until|deadline[^\n]{0,20})\s*(?:the end of\s*)?2035\b|\b2035\b[^\n]{0,30}\bdeadline'
flags: i
match: contains
---
