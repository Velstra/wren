#!/usr/bin/env bash
# Interop case: the peer's OSPFv2 daemon is restarted on purpose, with Wren as the helper
# (RFC 3623). The peer announces the restart and goes on sending Hellos until it is
# stopped, then it comes back within the grace period: Wren must not touch the routes. The
# peer also has an opaque LSA of its own (RFC 5250), which must not hold up the exchange.
#
# Usage: bash scripts/interop/ospf-planned-restart.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-planned-restart "$@"
[[ "$PEER" == frr ]] || interop_na "a planned restart is exercised against FRR only"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf FAMS=4
igp_topology
# shellcheck disable=SC2046
wren_conf $(wren_ext_prefixes)
peer_conf
ospf_gr_conf
igp_peer_start
pcap_start
wren_start
require_within 60 up "both sides have each other's routes" igp_routes_back
ospf_planned_restart "${PEER_NET[4]}" "${PEER_EXT[4]}"
check_within 20 back "both sides have each other's routes" igp_routes_back
igp_snapshot back
interop_finish
