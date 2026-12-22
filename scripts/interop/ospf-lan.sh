#!/usr/bin/env bash
# Interop case: OSPFv2 with three routers on one LAN. The designated router crashes, comes
# back, and its successor is cut off at the switch and returns, so that for a while
# there are two designated routers. Topology: lan-lib.sh.
#
# Usage: bash scripts/interop/ospf-lan.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-lan "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"
# shellcheck source=scripts/interop/lan-lib.sh
source "$INTEROP_LIB_DIR/lan-lib.sh"

IGP=ospf FAMS=4 IGP_EXT=0
OSPF_TYPE=broadcast WREN_PRIO=10 PEER_PRIO=100 THIRD_PRIO=50
lan_start
ospf_lan_up 40
ospf_lan_crash 40 25
ospf_lan_split third peer 40 25
interop_finish
