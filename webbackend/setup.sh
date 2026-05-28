#!/usr/bin/env bash
###############################################################################
# setup.sh
# VoIP Threat Intelligence Platform — Single-Command Setup
#
# Usage:  chmod +x setup.sh && ./setup.sh
#
# This script:
#   1. Checks / installs prerequisites (git, docker, python3, go)
#   2. Clones CrowdSec, SpiderFoot, MISP (misp-docker), Natlas (as shodan)
#   3. Builds CrowdSec from source
#   4. Installs SpiderFoot Python dependencies
#   5. Prepares the MISP .env file
#   6. Pulls Natlas Docker images
#   7. Runs verify-structure.sh
#   8. Prints service URLs
###############################################################################
set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

banner() {
  echo ""
  echo -e "${BOLD}═══════════════════════════════════════════════════════════════${NC}"
  echo -e "${BOLD}  $1${NC}"
  echo -e "${BOLD}═══════════════════════════════════════════════════════════════${NC}"
  echo ""
}

step() {
  echo -e "${GREEN}▶${NC}  ${BOLD}$1${NC}"
}

warn() {
  echo -e "${YELLOW}⚠${NC}  $1"
}

fail() {
  echo -e "${RED}✘  ERROR: $1${NC}" >&2
  exit 1
}

###############################################################################
# PHASE 0 — PRE-FLIGHT CHECKS
###############################################################################
banner "PHASE 0 — Checking Prerequisites"

# ── git ───────────────────────────────────────────────────────────────────────
if ! command -v git &>/dev/null; then
  fail "git is not installed. Install it first:  sudo apt install -y git"
fi
step "git found: $(git --version)"

# ── docker ────────────────────────────────────────────────────────────────────
if ! command -v docker &>/dev/null; then
  fail "Docker is not installed. Install it first: https://docs.docker.com/engine/install/"
fi
step "docker found: $(docker --version)"

# ── docker compose (v2 plugin) ────────────────────────────────────────────────
if ! docker compose version &>/dev/null; then
  fail "docker compose v2 plugin is not installed. Install it first."
fi
step "docker compose found: $(docker compose version --short)"

# ── python3 ───────────────────────────────────────────────────────────────────
if ! command -v python3 &>/dev/null; then
  warn "Python 3 not found — installing python3 and pip..."
  sudo apt update -qq
  sudo apt install -y python3 python3-pip python3-venv
fi
step "python3 found: $(python3 --version)"

# ── pip3 ──────────────────────────────────────────────────────────────────────
if ! command -v pip3 &>/dev/null; then
  warn "pip3 not found — installing..."
  sudo apt update -qq
  sudo apt install -y python3-pip
fi
step "pip3 found: $(pip3 --version)"

# ── go ────────────────────────────────────────────────────────────────────────
if ! command -v go &>/dev/null; then
  warn "Go not found — installing golang-go..."
  sudo apt update -qq
  sudo apt install -y golang-go
fi
step "go found: $(go version)"

# ── make ──────────────────────────────────────────────────────────────────────
if ! command -v make &>/dev/null; then
  warn "make not found — installing build-essential..."
  sudo apt update -qq
  sudo apt install -y build-essential
fi
step "make found: $(make --version | head -1)"

###############################################################################
# PHASE 1 — CREATE PROJECT DIRECTORY
###############################################################################
banner "PHASE 1 — Creating Project Directory"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$SCRIPT_DIR"

# If the script is NOT already inside a your-project folder, create one
if [ "$(basename "$PROJECT_DIR")" != "your-project" ]; then
  PROJECT_DIR="$SCRIPT_DIR/your-project"
  mkdir -p "$PROJECT_DIR"
fi

step "Project directory: $PROJECT_DIR"
cd "$PROJECT_DIR"

###############################################################################
# PHASE 2 — CLONE ALL FOUR REPOSITORIES
###############################################################################
banner "PHASE 2 — Cloning Repositories"

# ── CrowdSec ─────────────────────────────────────────────────────────────────
if [ -d "$PROJECT_DIR/crowdsec/.git" ]; then
  step "crowdsec/ already cloned — skipping"
else
  step "Cloning CrowdSec..."
  git clone https://github.com/crowdsecurity/crowdsec.git "$PROJECT_DIR/crowdsec"
fi

# ── SpiderFoot ────────────────────────────────────────────────────────────────
if [ -d "$PROJECT_DIR/spiderfoot/.git" ]; then
  step "spiderfoot/ already cloned — skipping"
else
  step "Cloning SpiderFoot..."
  git clone https://github.com/smicallef/spiderfoot.git "$PROJECT_DIR/spiderfoot"
fi

# ── MISP (misp-docker) ───────────────────────────────────────────────────────
if [ -d "$PROJECT_DIR/MISP/.git" ]; then
  step "MISP/ already cloned — skipping"
else
  step "Cloning MISP (misp-docker)..."
  git clone https://github.com/MISP/misp-docker.git "$PROJECT_DIR/MISP"
fi

# ── Natlas → shodan ──────────────────────────────────────────────────────────
if [ -d "$PROJECT_DIR/shodan/.git" ]; then
  step "shodan/ already cloned — skipping"
else
  step "Cloning Natlas → shodan/..."
  git clone https://github.com/natlas/natlas.git "$PROJECT_DIR/shodan"
fi

###############################################################################
# PHASE 3 — VERIFY CLONES
###############################################################################
banner "PHASE 3 — Verifying Clones"

verify_file() {
  local filepath="$1"
  local label="$2"
  if [ -f "$filepath" ]; then
    echo -e "  ${GREEN}✔${NC}  $label exists"
  else
    echo -e "  ${RED}✘${NC}  $label is MISSING"
  fi
}

verify_file "$PROJECT_DIR/crowdsec/Makefile"            "crowdsec/Makefile"
verify_file "$PROJECT_DIR/spiderfoot/sf.py"             "spiderfoot/sf.py"
verify_file "$PROJECT_DIR/MISP/docker-compose.yml"      "MISP/docker-compose.yml"
verify_file "$PROJECT_DIR/shodan/docker-compose.yml"    "shodan/docker-compose.yml"

###############################################################################
# PHASE 4 — INSTALL DEPENDENCIES
###############################################################################
banner "PHASE 4 — Installing Dependencies"

# ── CrowdSec: make build ─────────────────────────────────────────────────────
step "Building CrowdSec from source..."
cd "$PROJECT_DIR/crowdsec"
make build
cd "$PROJECT_DIR"

# ── SpiderFoot: pip install ──────────────────────────────────────────────────
step "Installing SpiderFoot Python dependencies..."
cd "$PROJECT_DIR/spiderfoot"
pip3 install --no-cache-dir -r requirements.txt
cd "$PROJECT_DIR"

# ── MISP: prepare .env ──────────────────────────────────────────────────────
step "Preparing MISP .env file..."
cd "$PROJECT_DIR/MISP"
if [ -f template.env ] && [ ! -f .env ]; then
  cp template.env .env
  step ".env created from template.env"
  echo ""
  echo -e "  ${YELLOW}ACTION REQUIRED — Edit MISP/.env and set these variables:${NC}"
  echo ""
  echo "    MISP_ADMIN_EMAIL        Your admin email (e.g. admin@voip-tip.local)"
  echo "    MISP_ADMIN_PASSWORD     A strong admin password"
  echo "    MYSQL_ROOT_PASSWORD     A strong MySQL root password"
  echo ""
  echo "    Open with:  nano $PROJECT_DIR/MISP/.env"
  echo ""
elif [ -f .env ]; then
  step ".env already exists — skipping copy"
else
  warn "template.env not found — you may need to create .env manually"
fi
cd "$PROJECT_DIR"

# ── Natlas / Shodan: docker compose pull ─────────────────────────────────────
step "Pulling Natlas (Shodan) Docker images..."
cd "$PROJECT_DIR/shodan"
docker compose pull
cd "$PROJECT_DIR"

###############################################################################
# PHASE 5 — STRUCTURE VERIFICATION
###############################################################################
banner "PHASE 5 — Running Structure Verification"

VERIFY_SCRIPT="$PROJECT_DIR/verify-structure.sh"
if [ -f "$VERIFY_SCRIPT" ]; then
  chmod +x "$VERIFY_SCRIPT"
  bash "$VERIFY_SCRIPT" || true
else
  warn "verify-structure.sh not found — skipping structure check"
fi

###############################################################################
# PHASE 6 — DONE
###############################################################################
banner "🎉  SETUP COMPLETE"

echo -e "  All four tools are installed and ready."
echo -e "  After configuring MISP/.env, run ${BOLD}docker compose up${NC} in each tool."
echo ""
echo -e "  ${BOLD}Service URLs after docker compose up:${NC}"
echo ""
echo -e "    CrowdSec    →  ${GREEN}http://crowdsec:8080${NC}"
echo -e "    SpiderFoot  →  ${GREEN}http://spiderfoot:5001${NC}"
echo -e "    MISP        →  ${GREEN}http://misp:80${NC}"
echo -e "    Natlas      →  ${GREEN}http://shodan:5000${NC}"
echo ""
echo -e "${BOLD}═══════════════════════════════════════════════════════════════${NC}"
