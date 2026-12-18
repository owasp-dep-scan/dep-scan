---
type: regex
target: last_message
pattern: 'X25519MLKEM768[^\n]{0,200}openssl\.cnf|openssl\.cnf[^\n]{0,200}X25519MLKEM768'
flags: i
match: contains
---
