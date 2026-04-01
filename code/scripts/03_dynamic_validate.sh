#!/bin/bash
# SkillLeakBench Phase 3: Dynamic Validation
# Build Docker sandbox, execute skills with mock credentials, monitor output

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
CONFIG="${CONFIG:-$PROJECT_DIR/config.yaml}"

cd "$PROJECT_DIR"

echo "============================================"
echo "  SkillLeakBench Phase 3: Dynamic Validation"
echo "============================================"

OUTPUT_DIR="results/phase3_validation"
mkdir -p "$OUTPUT_DIR"

CANDIDATES="${1:-results/phase2_scan/candidates.json}"

# Step 1: Build Docker image
echo ""
echo "[1/2] Building Docker sandbox image..."
docker build -t skill-leakbench code/phase3_dynamic/

# Step 2: Run monitored execution
echo ""
echo "[2/2] Running skills in sandbox..."
python3 code/phase3_dynamic/executor.py \
    --config "$CONFIG" \
    --candidates "$CANDIDATES" \
    --output-dir "$OUTPUT_DIR"

# Summary
echo ""
echo "Phase 3 complete. Results in: $OUTPUT_DIR/"

if [ -f "$OUTPUT_DIR/phase3_summary.json" ]; then
    echo ""
    echo "Validation summary:"
    python3 -c "
import json
with open('$OUTPUT_DIR/phase3_summary.json') as f:
    s = json.load(f)
completed = s.get('completed', 0)
leaked = s.get('leaked_count', 0)
errors = s.get('errors', 0)
clean = completed - leaked
print(f'  Total candidates:   {s.get(\"total_candidates\", \"?\")}')
print(f'  Completed:          {completed}')
print(f'  Credentials leaked: {leaked}')
print(f'  Clean:              {clean}')
print(f'  Errors:             {errors}')
"
fi
