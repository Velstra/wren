#!/usr/bin/env bash
# Interop case: as ospf-planned-restart, with three routers on a LAN. The one that restarts
# is the backup. Topology: lan-lib.sh.
#
# Usage: bash scripts/interop/ospf-planned-lan-backup.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-planned-lan-backup "$@"
[[ "$PEER" == frr ]] || interop_na "a planned restart is exercised against FRR only"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"
# shellcheck source=scripts/interop/lan-lib.sh
source "$INTEROP_LIB_DIR/lan-lib.sh"

# Wren takes the third router for the DR and the backup, and does not look again when the
# peer declares itself the backup: no adjacency with it, so no help either.
backup_missed() {
  sed 's/\x1b\[[0-9;]*m//g' "$CASE_DIR/wren.log" \
    | grep -q "DR election interface=$WREN_IF .*dr=$THIRD_RID bdr=$THIRD_RID"
}
interop_known_fail "helper helper-ends" \
  "Wren does not notice that a neighbor declares itself backup designated router, so it does not help it" \
  backup_missed

ospf_planned_restart_lan backup
interop_finish
