#!/usr/bin/env bash
# Shared helpers sourced by SkillLeakBench pipeline scripts.
# Usage:  source "$(dirname "$0")/lib.sh"

SLB_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SLB_LIB_DIR/../.." && pwd)"
CONFIG="${CONFIG:-$PROJECT_DIR/config.yaml}"

log_info()    { printf '\033[0;34m[INFO]\033[0m %s\n' "$*"; }
log_success() { printf '\033[0;32m[ OK ]\033[0m %s\n' "$*"; }
log_warn()    { printf '\033[0;33m[WARN]\033[0m %s\n' "$*"; }
log_error()   { printf '\033[0;31m[FAIL]\033[0m %s\n' "$*" >&2; }

# Load code/.env (if present) into the environment without committing secrets.
load_dotenv() {
  local env_file="${1:-$PROJECT_DIR/code/.env}"
  if [ -f "$env_file" ]; then
    set -a; . "$env_file"; set +a
    log_info "loaded env from $env_file"
  fi
}
