#!/usr/bin/env bash
# Interop case: OSPFv3 with three routers on one LAN. The designated router gives up its
# role and stays up; its backup takes over. Topology: lan-lib.sh.
#
# Usage: bash scripts/interop/ospf3-lan-resign.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf3-lan-resign "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"
# shellcheck source=scripts/interop/lan-lib.sh
source "$INTEROP_LIB_DIR/lan-lib.sh"

IGP=ospf3 FAMS=6 IGP_EXT=0
OSPF_TYPE=broadcast WREN_PRIO=10 PEER_PRIO=100 THIRD_PRIO=50
lan_start
ospf_lan_up 70
ospf_lan_resign 40
interop_finish
