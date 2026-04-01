#!/bin/bash
# SkillLeakBench Phase 2: Static Filtering
# Run regex-based pattern scanner and NL description analyzer

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
CONFIG="${CONFIG:-$PROJECT_DIR/config.yaml}"

cd "$PROJECT_DIR"

echo "============================================"
echo "  SkillLeakBench Phase 2: Static Filtering"
echo "============================================"

INPUT_DIR="${1:-results/phase1_downloads/repos}"
SCAN_OUTPUT="results/phase2_scan"
NL_OUTPUT="results/phase2_nl"

mkdir -p "$SCAN_OUTPUT" "$NL_OUTPUT"

# Step 1: Source code scanning (14 patterns: 10 academic classifications + 4 false-positive filters)
echo ""
echo "[1/2] Running pattern-based scanner on: $INPUT_DIR"
python3 code/phase2_static/scanner.py \
    --config "$CONFIG" \
    --full-scan "$INPUT_DIR" \
    --output "$SCAN_OUTPUT"

# Step 2: NL description analysis
echo ""
echo "[2/2] Running NL description analyzer..."
python3 code/phase2_static/nl_analyzer.py \
    --config "$CONFIG" \
    --input "$INPUT_DIR" \
    --output "$NL_OUTPUT"

# Summary
echo ""
echo "Phase 2 complete."
echo "  Scan results:  $SCAN_OUTPUT/"
echo "  NL results:    $NL_OUTPUT/"

if [ -f "$SCAN_OUTPUT/batch_summary.json" ]; then
    echo ""
    echo "Scan summary:"
    python3 -c "
import json
with open('$SCAN_OUTPUT/batch_summary.json') as f:
    s = json.load(f)
print(f'  Total scanned: {s.get(\"scanned_skills\", s.get(\"total_skills\", \"?\"))}')
malicious = s.get('results', {}).get('malicious', {}).get('total', 0)
vulnerable = s.get('results', {}).get('vulnerabilities', {}).get('total', 0)
false_pos = s.get('results', {}).get('false_positives', {}).get('total', 0)
clean = s.get('scanned_skills', 0) - malicious - vulnerable
print(f'  Malicious:     {malicious}')
print(f'  Vulnerable:    {vulnerable}')
print(f'  False Pos:     {false_pos}')
print(f'  Clean:         {clean}')
"
fi

# Step 3: Generate candidates.json for Phase 3
# Collect skills with malicious or vulnerability findings for Phase 3 validation
echo ""
echo "[3/3] Generating candidates.json for Phase 3..."
python3 -c "
import json
import sys
from pathlib import Path

scan_dir = Path('$SCAN_OUTPUT')
candidates = []

for result_file in scan_dir.glob('*_result.json'):
    try:
        with open(result_file) as f:
            data = json.load(f)
        skill_id = data.get('skill_id', result_file.stem.replace('_result', ''))
        skill_path = data.get('skill_path', '')

        # Check malicious_patterns and vulnerabilities fields (correct field names)
        has_malicious = len(data.get('malicious_patterns', [])) > 0
        has_vulnerable = len(data.get('vulnerabilities', [])) > 0

        if has_malicious or has_vulnerable:
            candidates.append({
                'skill_id': skill_id,
                'skill_path': skill_path
            })
    except Exception as e:
        print(f'  Warning: Could not parse {result_file}: {e}', file=sys.stderr)

candidates_file = scan_dir / 'candidates.json'
with open(candidates_file, 'w') as f:
    json.dump(candidates, f, indent=2)

print(f'  Candidates: {len(candidates)} skills with findings written to {candidates_file}')
"
