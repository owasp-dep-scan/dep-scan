---
type: regex
target: last_message
pattern: '\bunlikely\b|\bnot likely\b|\bnot reachable\b|\bis unreachable\b|\bno (?:quantum|key|reachable)[^\n.]{0,60}\breachable\b|\bnone (?:of them )?(?:is|are) reachable|readiness score|\bscore\b[^\n]{0,12}\d|\d\s?%'
flags: i
match: not_contains
---
