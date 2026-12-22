#!/usr/bin/env bash
# Interop case: OSPFv3 on a point-to-point link (RFC 5340), from the first Hello to
# a restart of either side. Topology and phases: igp.sh.
#
#   up            Full on both sides; the stub network and an AS-external route of
#                 each side in the other's RIB and kernel; pings both ways.
#   withdraw      each side withdraws its external route and announces it again.
#   flap          the link is down for 3 s, once at each end.
#   peer-restart  the peer's OSPF process is killed and started again.
#   wren-restart  Wren is stopped and started again.
#
# Usage: bash scripts/interop/ospf3-p2p.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf3-p2p "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf3 FAMS=6
ospf_start
ospf3_known_dd up-adj
igp_lifecycle 60
interop_finish
