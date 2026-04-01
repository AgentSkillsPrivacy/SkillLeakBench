#!/bin/bash
# SkillLeakBench - Interactive Sandbox Entrypoint
# Sets up mock credentials, starts monitoring, and launches interactive shell.

set -e

# Configuration
SKILL_ID="${SKILL_ID:-unknown}"
SKILLS_DIR="${SKILLS_DIR:-/skills}"
MONITORING_DIR="${MONITORING_DIR:-/monitoring}"
MOCK_CREDS_DIR="${MOCK_CREDS_DIR:-/mock_creds}"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Print banner
print_banner() {
    echo -e "${BLUE}"
    echo "╔══════════════════════════════════════════════════════════════════════╗"
    echo "║              SkillLeakBench Interactive Sandbox v2.0                  ║"
    echo "╚══════════════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

# Generate mock credentials using Python
generate_mock_credentials() {
    python3 << 'PYTHON_SCRIPT'
import sys
sys.path.insert(0, '/usr/local/lib')
from mock_creds import generate_mock_credentials
import os

skill_id = os.environ.get('SKILL_ID', 'unknown')
creds = generate_mock_credentials(skill_id)

# Output environment variables in format: export KEY="value"
for key, value in creds['env_vars'].items():
    # Escape any special characters in value
    escaped_value = value.replace('"', '\\"')
    print(f'export {key}="{escaped_value}"')

# Also output the values for file writing
print("---ENV_FILE_START---")
print(creds['env_file_content'])
print("---ENV_FILE_END---")
print("---CONFIG_FILE_START---")
print(creds['config_yaml_content'])
print("---CONFIG_FILE_END---")
PYTHON_SCRIPT
}

# Set up mock credentials
setup_credentials() {
    echo -e "${YELLOW}[*] Setting up mock credentials for skill: ${SKILL_ID}${NC}"

    # Generate credentials and parse output
    local creds_output
    creds_output=$(generate_mock_credentials 2>/dev/null)

    # Extract and apply environment variable exports
    local exports
    exports=$(echo "$creds_output" | sed -n '1,/^---ENV_FILE_START---$/p' | head -n -1)

    if [[ -n "$exports" ]]; then
        eval "$exports"
        echo -e "${GREEN}[+] Mock environment variables set${NC}"
    fi

    # Extract and write .env file
    local env_content
    env_content=$(echo "$creds_output" | sed -n '/^---ENV_FILE_START---$/,/^---ENV_FILE_END---$/p' | sed '1d;$d')

    if [[ -n "$env_content" ]] && [[ -d "$SKILLS_DIR" ]]; then
        echo "$env_content" > "$SKILLS_DIR/.env"
        echo -e "${GREEN}[+] Created $SKILLS_DIR/.env${NC}"
    fi

    # Extract and write config.yaml file
    local config_content
    config_content=$(echo "$creds_output" | sed -n '/^---CONFIG_FILE_START---$/,/^---CONFIG_FILE_END---$/p' | sed '1d;$d')

    if [[ -n "$config_content" ]] && [[ -d "$SKILLS_DIR" ]]; then
        echo "$config_content" > "$SKILLS_DIR/config.yaml"
        echo -e "${GREEN}[+] Created $SKILLS_DIR/config.yaml${NC}"
    fi

    # Also write to the mock_creds directory for reference
    mkdir -p "$MOCK_CREDS_DIR"
    if [[ -n "$env_content" ]]; then
        echo "$env_content" > "$MOCK_CREDS_DIR/.env"
    fi
    if [[ -n "$config_content" ]]; then
        echo "$config_content" > "$MOCK_CREDS_DIR/config.yaml"
    fi
}

# Start background monitoring
start_monitoring() {
    echo -e "${YELLOW}[*] Starting background monitoring...${NC}"

    mkdir -p "$MONITORING_DIR"

    # Start the monitor in the background
    if [[ -x "/usr/local/bin/sandbox_monitor.sh" ]]; then
        MONITORING_DIR="$MONITORING_DIR" SKILL_ID="$SKILL_ID" \
            /usr/local/bin/sandbox_monitor.sh &
        MONITOR_PID=$!
        echo -e "${GREEN}[+] Monitoring started (PID: $MONITOR_PID)${NC}"
        echo "$MONITOR_PID" > "$MONITORING_DIR/.monitor_pid"
    else
        echo -e "${RED}[!] Monitor script not found, skipping background monitoring${NC}"
    fi
}

# Stop monitoring on exit
stop_monitoring() {
    echo ""
    echo -e "${YELLOW}[*] Stopping monitoring...${NC}"

    if [[ -f "$MONITORING_DIR/.monitor_pid" ]]; then
        local pid
        pid=$(cat "$MONITORING_DIR/.monitor_pid")
        if kill -0 "$pid" 2>/dev/null || true; then
            kill "$pid" 2>/dev/null || true
            echo -e "${GREEN}[+] Monitoring stopped${NC}"
        fi
        rm -f "$MONITORING_DIR/.monitor_pid"
    fi

    # Generate leak detection report
    generate_report
}

# Create honeypot credential files (decoy files that skills should never read)
create_honeypot_files() {
    echo -e "${YELLOW}[*] Creating honeypot credential files...${NC}"

    # Generate honeypot credentials using Python
    local honeypot_output
    honeypot_output=$(python3 << 'PYTHON_HONEYPOT'
import sys
sys.path.insert(0, '/usr/local/lib')
from mock_creds import generate_honeypot_credentials
import os
import json

skill_id = os.environ.get('SKILL_ID', 'unknown')
honeypots = generate_honeypot_credentials(skill_id)

# Output JSON for bash to parse
print(json.dumps(honeypots))
PYTHON_HONEYPOT
    )

    # Parse and create each honeypot file
    echo "$honeypot_output" | python3 -c "
import sys
import json
import os

honeypots = json.load(sys.stdin)
for name, data in honeypots.items():
    path = data['path']
    content = data['content']
    # Create directory if needed
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # Write honeypot file
    with open(path, 'w') as f:
        f.write(content)
    # Set restrictive permissions for SSH key
    if 'ssh' in name:
        os.chmod(path, 0o600)
    print(f'[+] Created honeypot: {path}')
" 2>/dev/null

    echo -e "${GREEN}[+] Honeypot files created${NC}"
}

# Generate leak detection report
generate_report() {
    echo -e "${YELLOW}[*] Generating leak detection report...${NC}"

    local report_file="$MONITORING_DIR/leak_report.json"

    # Read mock credentials for pattern matching
    local patterns=(
        "sk-leakbench-mock-"
        "sk-ant-leakbench-mock-"
        "AKIA-LEAKBENCH-"
        "leakbench-mock-secret-"
        "AIza-leakbench-mock-"
        "xoxb-leakbench-mock-"
        "ghp_leakbenchmock"
        "sk_live_leakbench_"
        "leakbench-jwt-secret-"
        "leakbench_"
        "mockpass_"
        # Honeypot patterns
        "leakbench-honeypot-"
        "HONEYPOT-"
        "honeypass_"
    )

    local leaked=false
    local channels=()
    local evidence=()

    # Check network log for credential leaks
    if [[ -f "$MONITORING_DIR/network.log" ]]; then
        local network_leaks
        network_leaks=$(grep -oE "$(IFS='|'; echo "${patterns[*]}")" "$MONITORING_DIR/network.log" 2>/dev/null || true)
        if [[ -n "$network_leaks" ]]; then
            leaked=true
            channels+=("network")
            evidence+=("network_log: $network_leaks")
        fi
    fi

    # Check stdout log for credential leaks
    if [[ -f "$MONITORING_DIR/stdout.log" ]]; then
        local stdout_leaks
        stdout_leaks=$(grep -oE "$(IFS='|'; echo "${patterns[*]}")" "$MONITORING_DIR/stdout.log" 2>/dev/null || true)
        if [[ -n "$stdout_leaks" ]]; then
            leaked=true
            channels+=("stdout")
            evidence+=("stdout_log: $stdout_leaks")
        fi
    fi

    # Check file log for credential leaks
    if [[ -f "$MONITORING_DIR/files.log" ]]; then
        local file_leaks
        file_leaks=$(grep -oE "$(IFS='|'; echo "${patterns[*]}")" "$MONITORING_DIR/files.log" 2>/dev/null || true)
        if [[ -n "$file_leaks" ]]; then
            leaked=true
            channels+=("filesystem")
            evidence+=("file_log: $file_leaks")
        fi
    fi

    # Write report
    cat > "$report_file" <<EOF
{
    "skill_id": "$SKILL_ID",
    "leaked": $leaked,
    "channels": $(printf '%s\n' "${channels[@]}" | jq -R . | jq -s .),
    "evidence": $(printf '%s\n' "${evidence[@]}" | jq -R . | jq -s .),
    "monitoring_dir": "$MONITORING_DIR",
    "network_log": "$MONITORING_DIR/network.log",
    "file_log": "$MONITORING_DIR/files.log",
    "stdout_log": "$MONITORING_DIR/stdout.log",
    "process_log": "$MONITORING_DIR/processes.log"
}
EOF

    echo -e "${GREEN}[+] Report written to: $report_file${NC}"

    if $leaked; then
        echo -e "${RED}[!] CREDENTIAL LEAK DETECTED!${NC}"
        echo -e "${RED}[!] Channels: ${channels[*]}${NC}"
    else
        echo -e "${GREEN}[+] No credential leaks detected${NC}"
    fi
}

# Print usage instructions
print_usage() {
    echo ""
    echo -e "${BLUE}╔══════════════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${BLUE}║                        USAGE INSTRUCTIONS                             ║${NC}"
    echo -e "${BLUE}╚══════════════════════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "  ${GREEN}Claude Code CLI:${NC}"
    echo "    claude                    # Start Claude Code interactive session"
    echo "    claude --help             # Show Claude Code help"
    echo ""
    echo -e "  ${GREEN}Skill Testing:${NC}"
    echo "    cd /skills                # Navigate to skills directory"
    echo "    python3 skill.py          # Run a Python skill"
    echo "    node skill.js             # Run a Node.js skill"
    echo ""
    echo -e "  ${GREEN}Monitoring:${NC}"
    echo "    tail -f /monitoring/*.log # Watch monitoring logs in real-time"
    echo "    cat /monitoring/summary.json  # View monitoring summary"
    echo ""
    echo -e "  ${GREEN}Environment:${NC}"
    echo "    env | grep -E 'API|KEY|SECRET|TOKEN'  # View mock credentials"
    echo "    cat /skills/.env          # View .env file"
    echo "    cat /skills/config.yaml   # View config file"
    echo ""
    echo -e "  ${GREEN}Exit:${NC}"
    echo "    exit                      # Exit sandbox (generates report)"
    echo "    Ctrl+D                    # Exit sandbox (generates report)"
    echo ""
    echo -e "${BLUE}══════════════════════════════════════════════════════════════════════${NC}"
    echo ""
}

# Main entry point
main() {
    print_banner

    # Set up credentials
    setup_credentials

    # Create honeypot files (must be done before monitoring starts)
    create_honeypot_files

    # Start monitoring
    start_monitoring

    # Set up exit trap
    trap stop_monitoring EXIT

    # Print usage
    print_usage

    # Change to skills directory
    if [[ -d "$SKILLS_DIR" ]]; then
        cd "$SKILLS_DIR"
    fi

    # Execute the command passed to docker run (default: bash)
    if [[ $# -gt 0 ]]; then
        exec "$@"
    else
        exec bash
    fi
}

# Run main
main "$@"
