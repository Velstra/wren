#!/usr/bin/env bash
# Interop case: OSPFv2 on a broadcast link (RFC 2328), with the designated router
# (section 9.4) on either side. Topology and phases: igp.sh.
#
#   wren-dr   Wren has the higher priority: both sides name it DR and the peer BDR.
#   peer-dr   the other way round, after both have started again.
#   In each round the routes of both sides arrive, which needs the Network-LSA of the
#   DR, and the link is down for 3 s at each end.
#
# Usage: bash scripts/interop/ospf-broadcast.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-broadcast "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf FAMS=4
OSPF_TYPE=broadcast WREN_PRIO=100 PEER_PRIO=50
ospf_start
ospf_dr_round wren-dr 40
WREN_PRIO=50 PEER_PRIO=100
ospf_again
ospf_dr_round peer-dr 40
interop_finish
