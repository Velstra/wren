#!/usr/bin/env bash
# Interop case: OSPFv2 on a link with MTU 9000. The interface MTU is part of every
# Database Description packet, and a router rejects the packet of a neighbour that
# names a larger one than its own (RFC 2328 section 10.6).
#
# Usage: bash scripts/interop/ospf-mtu9000.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-mtu9000 "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf FAMS=4 IGP_MTU=9000
ospf_start
interop_known_fail up-adj "Wren names MTU 1500 in its Database Description packets and rejects the peer's 9000: the adjacency stays in ExStart" ospf_stuck
igp_converged up 60
# The path carries what the MTU promises.
check big-ping "a 9000-byte packet crosses the link unfragmented" ospf_big_ping
interop_finish
