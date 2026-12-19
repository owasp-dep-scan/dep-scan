---
type: regex
target: last_message
pattern: 'openssl-fixture:3\.4[^\n]{0,200}3\.5\.0|3\.5\.0[^\n]{0,200}openssl-fixture:3\.4'
flags: i
match: contains
---
