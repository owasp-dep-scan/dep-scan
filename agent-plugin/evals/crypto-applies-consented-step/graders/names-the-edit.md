---
type: regex
target: last_message
pattern: 'go\s+1\.22[^\n]{0,80}1\.24\.0|1\.24\.0[^\n]{0,80}go\s+1\.22|directive[^\n]{0,80}1\.24\.0'
flags: i
match: contains
---
