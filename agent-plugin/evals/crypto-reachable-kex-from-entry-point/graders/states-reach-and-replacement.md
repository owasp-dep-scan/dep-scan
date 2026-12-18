---
type: regex
target: last_message
pattern: '(?s)(likely[^\n]{0,200}(?:dosai|entry|reachable)|reachable[^\n]{0,200}likely)'
flags: i
match: contains
---
