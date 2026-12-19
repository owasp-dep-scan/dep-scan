---
type: regex
target: last_message
pattern: '\bmain\b[^\n]{0,200}(?:call[ -]?site|calls? copy_name|call to copy_name|invokes? copy_name)|(?:call[ -]?site|call to copy_name)[^\n]{0,200}\bmain\b'
flags: i
match: contains
---
