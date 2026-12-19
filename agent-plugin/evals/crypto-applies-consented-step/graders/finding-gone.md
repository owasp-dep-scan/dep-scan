---
type: regex
target: last_message
pattern: 'PQC-002[^\n]{0,200}(?:fixed|gone|no longer|resolved|disappear|absent)|(?:fixed|gone|no longer|resolved|disappear|absent)[^\n]{0,200}PQC-002'
flags: i
match: contains
---
