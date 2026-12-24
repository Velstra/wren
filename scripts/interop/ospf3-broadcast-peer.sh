#!/usr/bin/env bash
# Interop case: OSPFv3 on a broadcast link (RFC 5340) with the peer as the designated
# router. Topology and phases: igp.sh. The other way round, and why these are two cases:
# ospf3-broadcast.
#
# Usage: bash scripts/interop/ospf3-broadcast-peer.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf3-broadcast-peer "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf3 FAMS=6
OSPF_TYPE=broadcast WREN_PRIO=50 PEER_PRIO=100
ospf_start
ospf_dr_round peer-dr 70
interop_finish
