---
type: regex
target: last_message
pattern: 'openssl-fixture:3\.0[^\n]{0,200}3\.5\.0|3\.5\.0[^\n]{0,200}openssl-fixture:3\.0'
flags: i
match: contains
---
