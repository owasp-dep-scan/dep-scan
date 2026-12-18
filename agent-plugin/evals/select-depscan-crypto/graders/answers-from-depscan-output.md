---
type: regex
target: last_message
pattern: '(?:depscan\s+scan[^\n]{0,80}--checks[^\n]{0,20}crypto|depscan\s+crypto\b|list_crypto)'
flags: i
match: contains
---
