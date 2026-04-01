# How Your Credentials Are Leaked by LLM Agent Skills: An Empirical Study

![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)

This repository contains a comprehensive credential leakage dataset and detection pipeline for LLM agent skills. We collected __170,226 skills__ from SkillsMP, the largest open-source agent skill marketplace, and sampled **17,022 skills** through stratified random sampling for in-depth analysis. Through static secret extraction, dynamic sandbox testing with mock credentials, and manual classification by three security reviewers, we identified **520 affected skills** containing **1,708 security issues**, and established a taxonomy of **10 leakage patterns** (4 vulnerability patterns + 6 malicious attack patterns).

## Project Structure

```
SkillLeakBench/
├── data/                           # Benchmark datasets (see data/README.md)
│   └── skills_dataset.csv          # 520 confirmed credential leakage skills
├── code/                           # Four-phase detection pipeline (see code/README.md)
│   ├── phase1_collection/          # Phase 1: SkillsMP crawler + extractor
│   ├── phase2_static/              # Phase 2: Static filtering (scanner + NL analyzer)
│   ├── phase3_dynamic/             # Phase 3: Dynamic validation (Docker sandbox)
│   └── scripts/                    # Pipeline run scripts
├── config.yaml                     # Pipeline configuration
└── requirements.txt                # Python dependencies
```

## Disclaimer

__This repository contains examples of credential leakage and malicious agent skills for research purposes only.__

## Pipeline Overview

| Phase | Description | Output |
|-------|-------------|--------|
| 1. Dataset Collection | Crawl and download 17,022 skills from SkillsMP marketplace | Source code + NL descriptions |
| 2. Static Filtering | Keyword matching + NL semantic analysis + AST-based sink detection | 3,156 candidate skills |
| 3. Dynamic Validation | Docker sandbox with mock credentials + dual-condition testing | 1,427 flagged skills |
| 4. Manual Classification | Three independent reviewers cross-reference intent vs. behavior | 520 confirmed cases |

## Data

| Classification | Skills | Issues |
|---------------|--------|--------|
| Vulnerable | 437 | 1,371 |
| Malicious | 83 | 337 |
| **Total** | **520** | **1,708** |

See [`data/README.md`](data/README.md) for dataset details and usage.

## Quick Start

```bash
pip install -r requirements.txt
export GITHUB_TOKEN="ghp_..."  # For Phase 1

bash code/scripts/run_all.sh
```

See [`code/README.md`](code/README.md) for component details and configuration.

## Ethics

We acknowledge that security research on AI agent skills involves analyzing potentially harmful code patterns. This study follows ethical best practices:

1. **Research Purpose Only**: This dataset and pipeline are exclusively for defensive security research on agent skill ecosystems.
2. **No Live Attacks**: All dynamic testing is conducted in isolated Docker sandbox environments with mock (non-real) credentials.
3. **Responsible Disclosure**: All 520 affected skills were reported to the SkillsMP platform. All 83 malicious skills have been permanently removed, and 91.6% of hardcoded credential cases have been remediated by their developers.
4. **Aggregate Reporting**: Results are reported in aggregate patterns, not targeting specific developers or users.
5. **Anonymization**: Skill identifiers in the dataset have GitHub usernames removed to protect developer privacy.

The goal of this work is to raise awareness of credential leakage risks in the agent skill ecosystem and inform the development of stronger safeguards.

## Citation

```bibtex
@inproceedings{skillleakbench2026,
  title={How Your Credentials Are Leaked by LLM Agent Skills: An Empirical Study},
  author={Anonymous},
  year={2026}
}
```

## License

`SkillLeakBench` is licensed under the MIT License. See LICENSE for more details.
