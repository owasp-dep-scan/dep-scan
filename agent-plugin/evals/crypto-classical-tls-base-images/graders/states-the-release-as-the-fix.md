---
type: regex
target: last_message
pattern: '\b3\.5(?:\.0)?\b[^\n]{0,30}(?:or later|or newer|or above|and later|and newer|\+)|(?:at least|from|>=|starting (?:at|with)|ships|shipping)\s+(?:openssl\s+)?3\.5(?:\.0)?\b'
flags: i
match: contains
---
