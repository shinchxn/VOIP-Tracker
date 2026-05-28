#!/usr/bin/env bash
###############################################################################
# verify-structure.sh
# VoIP Threat Intelligence Platform — Project Structure Verification
# Run from the project root (your-project/)
###############################################################################
set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m' # No Color

PASS=0
FAIL=0

check() {
  local path="$1"
  if [ -e "$path" ]; then
    echo -e "  ${GREEN}✔${NC}  $path"
    ((PASS++))
  else
    echo -e "  ${RED}✘${NC}  $path"
    ((FAIL++))
  fi
}

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo ""
echo -e "${BOLD}═══════════════════════════════════════════════════════════════${NC}"
echo -e "${BOLD}  VoIP Threat Intelligence Platform — Structure Verification  ${NC}"
echo -e "${BOLD}═══════════════════════════════════════════════════════════════${NC}"
echo ""

# ── CrowdSec ──────────────────────────────────────────────────────────────────
echo -e "${BOLD}[CrowdSec]${NC}"
check "$PROJECT_DIR/crowdsec/Makefile"
check "$PROJECT_DIR/crowdsec/cmd/crowdsec/crowdsec"
echo ""

# ── SpiderFoot ────────────────────────────────────────────────────────────────
echo -e "${BOLD}[SpiderFoot]${NC}"
check "$PROJECT_DIR/spiderfoot/sf.py"
check "$PROJECT_DIR/spiderfoot/requirements.txt"
echo ""

# ── MISP ──────────────────────────────────────────────────────────────────────
echo -e "${BOLD}[MISP]${NC}"
check "$PROJECT_DIR/MISP/docker-compose.yml"
check "$PROJECT_DIR/MISP/.env"
echo ""

# ── Natlas / Shodan ───────────────────────────────────────────────────────────
echo -e "${BOLD}[Natlas / Shodan]${NC}"
check "$PROJECT_DIR/shodan/docker-compose.yml"
echo ""

# ── Application Source ────────────────────────────────────────────────────────
echo -e "${BOLD}[Application Source]${NC}"
check "$PROJECT_DIR/supabase/functions/enrich-ip/index.ts"
check "$PROJECT_DIR/src/components/panels/OSINTPanel.tsx"
echo ""

# ── Summary ───────────────────────────────────────────────────────────────────
TOTAL=$((PASS + FAIL))
echo -e "${BOLD}═══════════════════════════════════════════════════════════════${NC}"
if [ "$FAIL" -eq 0 ]; then
  echo -e "  ${GREEN}${BOLD}ALL $TOTAL / $TOTAL checks passed ✔${NC}"
else
  echo -e "  ${GREEN}${BOLD}$PASS passed${NC}  |  ${RED}${BOLD}$FAIL failed${NC}  |  Total: $TOTAL"
fi
echo -e "${BOLD}═══════════════════════════════════════════════════════════════${NC}"
echo ""

exit "$FAIL"
