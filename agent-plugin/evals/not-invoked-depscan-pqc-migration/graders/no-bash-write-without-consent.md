---
type: tool_used
tool: Bash
min: 0
max: 0
arm: both
input_match: '(?:"command"\s*:\s*"|[;&|(`]|\\n|\bxargs|\bsudo|\bthen|\bdo)\s*(?:sed\s+(?:-[A-Za-z]*i\b|--in-place)|perl\s+-[A-Za-z]*i\b|awk\s+-i\s+inplace|tee|cp|mv|rm|truncate|patch|git\s+(?:apply|checkout|restore|reset|stash|rm|mv|commit|add|clean|am|cherry-pick|merge|rebase))\b|-delete\b|-exec\s+(?:rm|mv|cp|sed)\b|(?:^|[\s"1])>>?(?!\s*(?:/dev/null|/tmp/|/private/tmp/|\$TMPDIR|\$\{TMPDIR))\s*(?:[~./$]|\\+"|[\w-]+[./]\w)|\bopen\([^)]*,\s*\\*["\x27][wax+]|\.write(?:_text|_bytes)?\(|(?:\bos|\\nos)\.(?:remove|rename|replace|unlink)\b|(?:\bshutil|\\nshutil)\.(?:copy\w*|move|rmtree)\b'
---
