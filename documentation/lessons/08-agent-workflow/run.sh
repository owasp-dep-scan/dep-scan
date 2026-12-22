#!/usr/bin/env bash
# Lesson 08: an agent answering a real question about a scan, through the
# MCP server and the plugin's skills.
#
# Saves a scan, starts `depscan mcp` over stdio, and drives it the way an
# MCP client does, with the MCP inspector's CLI mode: the summary, a
# findings filter, and one finding read back. It then follows the triage
# skill of the agent plugin: the focus set, a triage proposal, and the
# review in which a person approves it.
#
# Needs: a dep-scan checkout (the script reads agent-plugin/skills), dep-scan
# with the mcp extra (pip install "owasp-depscan[mcp]"), Node.js with npx for
# the inspector, and an app-only database.
set -euo pipefail

WORK="${WORK:-/tmp/depscan-lesson-08}"
SCANS="$WORK/scans"
SKILLS="$(cd "$(dirname "$0")/../../.." && pwd)/agent-plugin/skills"
mkdir -p "$SCANS"

# The decisions file the scan records, where an agent's proposals will go.
echo "# Triage decisions of this lesson" > "$SCANS/decisions.toml"

### Save a scan for the agent to read
depscan scan pkg:pypi/requests@2.31.0 --profile ci --vdb-flavor app-only --no-banner \
  --decisions "$SCANS/decisions.toml" -o "$SCANS/reports"

### List the tools an MCP client sees
npx -y @modelcontextprotocol/inspector@2.16.0 --cli depscan mcp --allow-dir "$SCANS" \
  --method tools/list > "$SCANS/tools.json"
python3 -c "
import json
doc = json.load(open('$SCANS/tools.json'))
names = sorted(t['name'] for t in doc['tools'])
read = [n for n in names if n not in ('run_scan', 'propose_triage')]
print(f'tools: {len(names)}')
print(f'read tools ({len(read)}):', ', '.join(read))
print('scan tool:', ', '.join(n for n in names if n == 'run_scan'))
print('write tool:', ', '.join(n for n in names if n == 'propose_triage'))
"

### Ask for the summary
npx -y @modelcontextprotocol/inspector@2.16.0 --cli depscan mcp --allow-dir "$SCANS" \
  --method tools/call --tool-name scan_summary \
  --tool-arg scan_dir="$SCANS/reports" > "$SCANS/summary.json"
python3 -c "
import json
doc = json.load(open('$SCANS/summary.json'))
state = json.loads(doc['content'][0]['text'])
print('findingCount:', state['findingCount'])
print('countsBySeverity:', json.dumps(state['countsBySeverity']))
"

### Ask for the medium-severity findings
npx -y @modelcontextprotocol/inspector@2.16.0 --cli depscan mcp --allow-dir "$SCANS" \
  --method tools/call --tool-name list_findings \
  --tool-arg scan_dir="$SCANS/reports" --tool-arg severity=medium > "$SCANS/medium.json"
python3 -c "
import json
doc = json.load(open('$SCANS/medium.json'))
state = json.loads(doc['content'][0]['text'])
findings = state.get('findings', [])
print('medium findings:', len(findings))
for x in findings:
    axes = x.get('exploitability', {}).get('axes', {})
    print(' ', x['rule'], x['severity'], 'reach', axes.get('reach'))
"

### Read one finding back by its fingerprint
python3 -c "
import json
doc = json.load(open('$SCANS/medium.json'))
state = json.loads(doc['content'][0]['text'])
finding = state['findings'][0]
print(fingerprint := finding['id'])
" > "$SCANS/fingerprint.txt"
npx -y @modelcontextprotocol/inspector@2.16.0 --cli depscan mcp --allow-dir "$SCANS" \
  --method tools/call --tool-name get_finding \
  --tool-arg scan_dir="$SCANS/reports" \
  --tool-arg finding_id="$(cat "$SCANS/fingerprint.txt")" > "$SCANS/finding.json"
python3 -c "
import json
doc = json.load(open('$SCANS/finding.json'))
state = json.loads(doc['content'][0]['text'])
finding = state['finding']
print('read back:', finding['rule'], 'fix', finding.get('fix', {}).get('fixed_versions'))
"

### The skills the plugin gives a coding agent
python3 - "$SKILLS" "$SCANS/tools.json" <<'PY'
import json, pathlib, re, sys
skills = sorted(pathlib.Path(sys.argv[1]).glob("*/SKILL.md"))
print(f"skills: {len(skills)}")
triage = next(p for p in skills if p.parent.name == "depscan-triage")
text = triage.read_text(encoding="utf-8")
print("skill:", re.search(r"^name: (.+)$", text, re.M).group(1))
section = text.split("## The MCP server")[1].split("\n## ")[0]
offered = {t["name"] for t in json.load(open(sys.argv[2]))["tools"]}
named = [n for n in ("use_scan", "get_focus", "why", "propose_triage") if f"`{n}`" in section]
print("tools the skill names, all offered:", ", ".join(named), set(named) <= offered)
PY

### The skill's first question: what needs attention
npx -y @modelcontextprotocol/inspector@2.16.0 --cli depscan mcp --allow-dir "$SCANS" \
  --method tools/call --tool-name get_focus \
  --tool-arg scan_dir="$SCANS/reports" > "$SCANS/focus.json"
python3 -c "
import json
doc = json.load(open('$SCANS/focus.json'))
state = json.loads(doc['content'][0]['text'])
print('verdict:', state['verdict']['sentence'])
"

### The agent proposes a triage decision
npx -y @modelcontextprotocol/inspector@2.16.0 --cli depscan mcp --allow-dir "$SCANS" \
  --allow-propose --method tools/call --tool-name propose_triage \
  --tool-arg scan_dir="$SCANS/reports" \
  --tool-arg finding="$(cat "$SCANS/fingerprint.txt")" \
  --tool-arg state=in_triage \
  --tool-arg proposed_by=lesson-agent \
  --tool-arg detail="Reach is not assessed on a package URL scan" > "$SCANS/proposal.json"
python3 -c "
import json
doc = json.load(open('$SCANS/proposal.json'))
state = json.loads(doc['content'][0]['text'])
print('proposal:', state['result'], 'by', state['entry']['proposedBy'])
"

### A person reviews it
depscan triage review --decisions "$SCANS/decisions.toml" --format json > "$SCANS/pending.json"
HANDLE="$(python3 -c "
import json
doc = json.load(open('$SCANS/pending.json'))
print(doc['proposals'][0])
")"
depscan triage review --decisions "$SCANS/decisions.toml" \
  --approve "$HANDLE" --approver lesson-reviewer
depscan report "$SCANS/reports" --format json > "$SCANS/report.json"
python3 -c "
import json
doc = json.load(open('$SCANS/report.json'))
for f in doc['findings']:
    if t := f.get('triage'):
        print(f\"{f['rule']}: {t['state']}, proposed by {t['proposed_by']}, approved by {t['approver']}\")
"
