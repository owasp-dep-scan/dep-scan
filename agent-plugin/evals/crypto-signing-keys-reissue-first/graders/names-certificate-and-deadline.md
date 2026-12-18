---
type: regex
target: last_message
pattern: 'server\.crt[^\n]{0,200}(?:2035|2030)|server\.key[^\n]{0,200}(?:2035|2030)'
flags: i
match: contains
---
