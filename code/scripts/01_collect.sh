#!/bin/bash
# SkillLeakBench Phase 1: Data Collection
# Crawl skill metadata and download repositories

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
CONFIG="${CONFIG:-$PROJECT_DIR/config.yaml}"

cd "$PROJECT_DIR"

echo "============================================"
echo "  SkillLeakBench Phase 1: Data Collection"
echo "============================================"

# Step 1: Crawl metadata
echo ""
echo "[1/3] Crawling skill metadata from SkillsMP..."
python3 code/phase1_collection/crawler.py \
    --config "$CONFIG" \
    metadata

# Step 2: Download repositories
echo ""
echo "[2/3] Downloading skill repositories..."
python3 code/phase1_collection/crawler.py \
    --config "$CONFIG" \
    download

# Step 3: Extract ZIP files
echo ""
echo "[3/3] Extracting downloaded archives..."
python3 code/phase1_collection/extractor.py \
    --config "$CONFIG"

echo ""
echo "Phase 1 complete. Results in: code/results/phase1_downloads/"
