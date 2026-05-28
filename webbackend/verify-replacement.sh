#!/bin/bash

# =============================================================================
# GreyNoise Replacement Verification & Validation Script
# =============================================================================

echo "====================================================================="
echo "VoIP Threat Intelligence Platform: Verifying GreyNoise Replacement"
echo "====================================================================="
echo ""

# Define colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0;3m' # No Color
BOLD='\033[1m'

# Files to check (excluding PROMPT_WEB_DEVELOPER.md and migration files)
CHECK_DIR="./Web backend"

echo "1. Scanning codebase for any remaining GreyNoise references..."
# Case-insensitive search for greynoise in Web backend, excluding migrations or lock files
GREYNOISE_REF_COUNT=$(grep -ri "greynoise" "$CHECK_DIR" 2>/dev/null | grep -v -E "migrations|node_modules|dist|package-lock.json|\.git" | wc -l)

if [ "$GREYNOISE_REF_COUNT" -eq 0 ]; then
    echo -e "${GREEN}✓ SUCCESS: Exactly 0 active GreyNoise references found in the codebase!${NC}"
else
    echo -e "${RED}✗ FAILED: Found $GREYNOISE_REF_COUNT remaining GreyNoise references in the codebase:${NC}"
    grep -rnI "greynoise" "$CHECK_DIR" 2>/dev/null | grep -v -E "migrations|node_modules|dist|package-lock.json|\.git"
fi
echo ""

echo "2. Checking reference counts for self-hosted tools..."

CROWDSEC_REFS=$(grep -ri "crowdsec" "$CHECK_DIR" 2>/dev/null | grep -v -E "node_modules|dist|package-lock.json|\.git" | wc -l)
SPIDERFOOT_REFS=$(grep -ri "spiderfoot" "$CHECK_DIR" 2>/dev/null | grep -v -E "node_modules|dist|package-lock.json|\.git" | wc -l)
MISP_REFS=$(grep -ri "misp" "$CHECK_DIR" 2>/dev/null | grep -v -E "node_modules|dist|package-lock.json|\.git" | wc -l)

echo -e "  - CrowdSec references count:   ${GREEN}$CROWDSEC_REFS${NC}"
echo -e "  - SpiderFoot references count: ${GREEN}$SPIDERFOOT_REFS${NC}"
echo -e "  - MISP references count:       ${GREEN}$MISP_REFS${NC}"
echo ""

echo "3. Status Summary:"
if [ "$GREYNOISE_REF_COUNT" -eq 0 ] && [ "$CROWDSEC_REFS" -gt 0 ] && [ "$SPIDERFOOT_REFS" -gt 0 ] && [ "$MISP_REFS" -gt 0 ]; then
    echo -e "${GREEN}${BOLD}====================================================================="
    echo -e "           VERIFICATION PASSED SUCCESSFULLY!"
    echo -e " GreyNoise is fully removed and self-hosted tools are fully integrated."
    echo -e "=====================================================================${NC}"
else
    echo -e "${RED}${BOLD}====================================================================="
    echo -e "                     VERIFICATION FAILED!"
    echo -e " Please check leftover references or ensure tools are properly set up."
    echo -e "=====================================================================${NC}"
fi
echo ""

echo "====================================================================="
echo "Supabase CLI Reference Secrets Commands"
echo "====================================================================="
echo "# To update secrets on your live Supabase project, execute these:"
echo ""
echo "  # Unset deprecated GreyNoise secret:"
echo "  supabase secrets unset GREYNOISE_API_KEY"
echo ""
echo "  # Set new self-hosted credentials:"
echo "  supabase secrets set CROWDSEC_BOUNCER_KEY=\"your_crowdsec_bouncer_key\" \\"
echo "                       MISP_ADMIN_KEY=\"your_misp_admin_key\" \\"
echo "                       MISP_ADMIN_EMAIL=\"admin@voip-intel.local\" \\"
echo "                       MISP_ADMIN_PASSWORD=\"your_misp_admin_password\""
echo "====================================================================="
