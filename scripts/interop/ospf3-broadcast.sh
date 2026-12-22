#!/usr/bin/env bash
# Interop case: OSPFv3 on a broadcast link (RFC 5340), with the designated router on
# either side. Topology and phases: igp.sh. The rounds are those of ospf-broadcast;
# the wait timer before an election is the RFC default of 40 s here, because Wren
# has no timer options for OSPFv3.
#
# Usage: bash scripts/interop/ospf3-broadcast.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf3-broadcast "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf3 FAMS=6
OSPF_TYPE=broadcast WREN_PRIO=100 PEER_PRIO=50
ospf_start
ospf3_known_dd wren-dr-adj
ospf_dr_round wren-dr 70
WREN_PRIO=50 PEER_PRIO=100
ospf_again
ospf_dr_round peer-dr 70
interop_finish
