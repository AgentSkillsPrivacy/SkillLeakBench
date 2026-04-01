# SkillLeakBench Pipeline Code

Three-phase credential leakage detection pipeline.

## Phases

| Phase | Directory | Components |
|-------|-----------|------------|
| 1. Collection | `phase1_collection/` | `crawler.py`, `extractor.py` |
| 2. Static | `phase2_static/` | `scanner.py` (14 rules), `nl_analyzer.py` |
| 3. Dynamic | `phase3_dynamic/` | `executor.py`, `monitor.py`, `Dockerfile` |

## Detection Rules (14 patterns)

| Category | Count | Examples |
|----------|-------|----------|
| Malicious | 6 | RCE, credential theft, exfiltration |
| Vulnerability | 4 | Hardcoding, insecure storage, leaks |
| False-positive filters | 4 | Placeholders, env vars, public keys |

See `phase2_static/README.md` for details.

## Scripts (`scripts/`)

| Script | Purpose |
|--------|---------|
| `01_collect.sh` | Phase 1 |
| `02_static_filter.sh` | Phase 2 |
| `03_dynamic_validate.sh` | Phase 3 (Docker) |
| `run_all.sh` | Full pipeline |
