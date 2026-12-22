#!/usr/bin/env bash
# Interop case: IS-IS (ISO/IEC 10589, RFC 1195, RFC 5308) at level 2 on a
# point-to-point link, for IPv4 and IPv6. FRR only: BIRD has no IS-IS.
# Topology and phases: igp.sh.
#
# Usage: bash scripts/interop/isis.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main isis "$@"
[[ "$PEER" == frr ]] || interop_na "BIRD does not implement IS-IS"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/isis-lib.sh
source "$INTEROP_LIB_DIR/isis-lib.sh"

IGP=isis FAMS="4 6"

isis_start
interop_known_fail up-fib4 "Wren takes the next hop from the interface addresses in the neighbour's LSP, where FRR puts its loopback address, and not from its Hellos: no route can be installed" \
  not out_has "^${PEER_NET[4]//./\\.} via 10\.0\.0\.2 " wren_cli show routes
igp_lifecycle 40
interop_finish
