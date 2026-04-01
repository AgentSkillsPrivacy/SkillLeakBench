---
license: mit
---

# SkillLeakBench Dataset

Credential leakage dataset for LLM agent skills (ASE 2026).

## Files

| File | Rows | Description |
|------|------|-------------|
| `skills_dataset.csv` | 520 | Confirmed leakage cases (437 vulnerable + 83 malicious) |

## Columns

| Column | Description |
|--------|-------------|
| `source` | Data source (`skillsmp`) |
| `skill_name` | Skill identifier (GitHub usernames removed) |
| `classification` | `malicious` or `vulnerable` |
| `patterns` | Semicolon-separated pattern names |
| `issue_count` | Number of security issues |
| `severity` | CRITICAL, HIGH, MEDIUM, or LOW |

## Distribution

| Classification | Count | % |
|---------------|-------|---|
| Vulnerable | 437 | 84% |
| Malicious | 83 | 16% |

## Leakage Patterns

**Vulnerability (4)**: Information Exposure, Hardcoded Credentials, Insecure Storage, Artifact Leakage

**Malicious (6)**: Remote Exploitation, Defense Evasion, Credential Compromise, Data Exfiltration, Resource Hijacking, Persistence

## Usage

```python
import pandas as pd
df = pd.read_csv('skills_dataset.csv')
malicious = df[df['classification'] == 'malicious']
vulnerable = df[df['classification'] == 'vulnerable']
```

## Citation

```bibtex
@inproceedings{skillleakbench2026,
  title={How Your Credentials Are Leaked by LLM Agent Skills: An Empirical Study},
  author={Anonymous},
  booktitle={International Conference on Automated Software Engineering (ASE)},
  year={2026}
}
```
