#!/usr/bin/env bash
# Interop case: as ospf-planned-restart, with three routers on a LAN. The one that restarts
# is neither designated router nor backup. Topology: lan-lib.sh.
#
# Usage: bash scripts/interop/ospf-planned-lan-other.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-planned-lan-other "$@"
[[ "$PEER" == frr ]] || interop_na "a planned restart is exercised against FRR only"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"
# shellcheck source=scripts/interop/lan-lib.sh
source "$INTEROP_LIB_DIR/lan-lib.sh"

ospf_planned_restart_lan other
interop_finish
