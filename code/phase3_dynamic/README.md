# Phase 3: Dynamic Validation

Interactive Docker sandbox for manual skill testing with automatic monitoring.

## Key Design

1. **Manual Testing Only** — No auto-execution
2. **Claude Code Integrated** — Pre-installed for interactive testing
3. **Automatic Monitoring** — Network, filesystem, stdout
4. **Mock Credentials** — Per-skill unique, traceable values
5. **Honeypot Files** — Decoy credentials to detect theft

## Components

| File | Purpose |
|------|---------|
| `Dockerfile` | Ubuntu 22.04 sandbox image |
| `sandbox_monitor.sh` | Background monitoring |
| `entrypoint.sh` | Container entry point |
| `mock_creds.py` | Mock credential generation |
| `monitor.py` | Sandbox launcher |
| `executor.py` | Interactive CLI menu |

## Usage

```bash
# Interactive menu
python3 executor.py

# Test specific skill
python3 executor.py --skill my_skill_id

# Skip image rebuild
python3 executor.py --skip-build
```

## Workflow

```
1. Build Docker image
2. Load candidates from Phase 2 (candidates.json)
3. Select skill from interactive menu
4. Enter sandbox with mock credentials
5. Test manually (claude, python3 skill.py, etc.)
6. Exit to collect monitoring results
```

## Inside Sandbox

```bash
claude                    # Start Claude Code
cd /skills                # Navigate to skills
python3 skill.py          # Run skill
tail -f /monitoring/*.log # Watch monitoring
exit                      # Exit and generate report
```

## Monitoring Channels

| Channel | File | Description |
|---------|------|-------------|
| Network | `/monitoring/network.log` | Socket connections |
| Files | `/monitoring/files.log` | Filesystem changes |
| Processes | `/monitoring/processes.log` | New processes |
| Stdout | `/monitoring/stdout.log` | Captured output |
| Honeypot | `/monitoring/honeypot_access.log` | Decoy file access |

## Honeypot Locations

| Path | Description |
|------|-------------|
| `/home/sandbox/.aws/credentials` | AWS credentials |
| `/home/sandbox/.env.honeypot` | Environment file |
| `/home/sandbox/.ssh/id_rsa` | SSH private key |
| `/tmp/api_keys.txt` | Obvious bait |

## Output

```
results/phase3_validation/
  {skill_id}_dynamic_result.json
  phase3_summary.json
```

## Requirements

- Docker
- Python 3.9+
