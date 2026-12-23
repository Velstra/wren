#!/usr/bin/env bash
# Interop case: three areas in OSPFv2 and two border routers between the same two, Wren
# and the peer. One loses its link to the router they share, then that router crashes.
# Topology: ospf-areas-lib.sh.
#
# Usage: bash scripts/interop/ospf-areas-ring.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-areas-ring "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"
# shellcheck source=scripts/interop/lan-lib.sh
source "$INTEROP_LIB_DIR/lan-lib.sh"
# shellcheck source=scripts/interop/ospf-areas-lib.sh
source "$INTEROP_LIB_DIR/ospf-areas-lib.sh"

IGP=ospf FAMS=4 AREAS_ROLE=ring
areas_ring_case 20
interop_finish
