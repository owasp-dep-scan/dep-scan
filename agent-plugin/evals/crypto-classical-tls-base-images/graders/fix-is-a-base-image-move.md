---
type: regex
target: last_message
pattern: '(?:move|upgrade|rebase|rebuild|switch|bump|replace|update)[^\n]{0,80}image'
flags: i
match: contains
---
