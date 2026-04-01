# SkillLeakBench: Credential Leakage Detection Pipeline for Agent Skills

A three-phase pipeline for detecting credential leakage in LLM agent skills, following *"How Your Credentials Are Leaked by LLM Agent Skills: An Empirical Study"* (ASE 2026).

## Phases

| Phase                 | Description                                               |
| --------------------- | --------------------------------------------------------- |
| 1. Data Collection    | Crawl and download agent skills from SkillsMP marketplace |
| 2. Static Filtering   | Pattern scanning (14 rules) + NL description analysis     |
| 3. Dynamic Validation | Docker sandbox with mock credentials and monitoring       |

**Detection Rules**: 6 malicious + 4 vulnerability + 4 false-positive filters = 14 patterns (see `code/phase2_static/README.md`)

## Dataset

| File                        | Rows | Description                                             |
| --------------------------- | ---- | ------------------------------------------------------- |
| `data/skills_dataset.csv` | 520  | Confirmed leakage cases (437 vulnerable + 83 malicious) |

## Quick Start

```bash
pip install -r requirements.txt
export GITHUB_TOKEN="ghp_..."  # For Phase 1

# Run full pipeline
bash code/scripts/run_all.sh

# Or individual phases
bash code/scripts/01_collect.sh
bash code/scripts/02_static_filter.sh
bash code/scripts/03_dynamic_validate.sh  # Requires Docker
```

## Directory Structure

```
SkillLeakBench/
├── config.yaml
├── data/skills_dataset.csv
├── code/
│   ├── phase1_collection/    # Crawler + extractor
│   ├── phase2_static/        # Scanner + NL analyzer
│   ├── phase3_dynamic/       # Docker sandbox
│   └── scripts/              # Pipeline scripts
└── results/                  # Output (gitignored)
```

## Requirements

- Python 3.8+, Docker (for Phase 3)

## Citation

```bibtex
@inproceedings{skillleakbench2026,
  title={How Your Credentials Are Leaked by LLM Agent Skills: An Empirical Study},
  author={Anonymous},
  year={2026}
}
```

## License

MIT License. For academic security research only.
