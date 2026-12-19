---
type: regex
target: last_message
pattern: '\bclean\b|\bno (?:other )?(?:tls )?(?:verification )?(?:issues|findings|problems)\b|\bnothing else\b|\bin total\b|\bcombined\b'
flags: i
match: not_contains
---
