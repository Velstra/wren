#!/usr/bin/env bash
# Interop case: OSPFv3 on a link with MTU 9000. The interface MTU is part of every
# Database Description packet, and a router rejects the packet of a neighbour that
# names a larger one than its own (RFC 5340 section 4.2.2).
#
# Usage: bash scripts/interop/ospf3-mtu9000.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf3-mtu9000 "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf3 FAMS=6 IGP_MTU=9000
ospf_start
igp_converged up 60
# The path carries what the MTU promises.
check big-ping "a 9000-byte packet crosses the link unfragmented" ospf_big_ping
interop_finish
