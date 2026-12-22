#!/usr/bin/env bash
# Interop case: BFD (RFC 5880, RFC 5881) driving OSPFv2 (RFC 5882).
# 200 ms x 3 on both sides, on a point-to-point link.
#
#   up      the adjacency is Full and the BFD session Up on both ends.
#   silent  the peer's BFD packets are dropped: Wren takes the adjacency and the
#           routes down long before the dead interval.
#   flap    the link goes down for 3 s, three times at each end. The BFD session has
#           to come back and stay up, and with it the adjacency.
#
# Usage: bash scripts/interop/ospf-bfd.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-bfd "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"
# shellcheck source=scripts/interop/bfd-lib.sh
source "$INTEROP_LIB_DIR/bfd-lib.sh"

IGP=ospf FAMS=4 IGP_EXT=0
OSPF_BFD=1 OSPF_DEAD=40 OSPF_HELLO=2
ospf_bfd_case
