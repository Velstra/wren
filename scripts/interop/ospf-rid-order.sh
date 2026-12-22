#!/usr/bin/env bash
# Interop case: OSPFv2 on a broadcast link where the Router IDs and the interface
# addresses of the two routers sort in opposite orders. The router with the higher
# Router ID is the master of the database exchange (RFC 2328 section 10.8), whatever
# the addresses are.
#
# Usage: bash scripts/interop/ospf-rid-order.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-rid-order "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf FAMS=4
OSPF_TYPE=broadcast WREN_RID=5.5.5.5 PEER_RID=1.1.1.1
ospf_start
interop_known_fail up-adj "Wren compares its Router ID with the neighbour's address to choose the master: both sides claim the same role and the adjacency never leaves ExStart/Exchange" ospf_stuck
igp_converged up 40
interop_finish
