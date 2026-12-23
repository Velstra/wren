#!/usr/bin/env bash
# Interop case: IS-IS over two parallel LANs of the same cost: both sides install
# both next hops, and either link can fail. Topology: parallel-lib.sh.
#
# Usage: bash scripts/interop/isis-parallel.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main isis-parallel "$@"
[[ "$PEER" == frr ]] || interop_na "BIRD does not implement IS-IS"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/isis-lib.sh
source "$INTEROP_LIB_DIR/isis-lib.sh"
# shellcheck source=scripts/interop/parallel-lib.sh
source "$INTEROP_LIB_DIR/parallel-lib.sh"

IGP=isis FAMS="4 6" IGP_EXT=0 ISIS_LINK2=1 ISIS_TYPE=broadcast
igp_topology
parallel_link
wren_conf
peer_conf
igp_peer_start
pcap_start
wren_start
# Both neighbours are still Up 5 s after the link went down.
isis_stays() { [[ "$(grep -c 'state Up' "$CASE_DIR/down-wren-neighbors.txt")" == 2 ]]; }
interop_known_fail "down-wren-adj down-peer-adj" \
  "Wren does not react when an interface goes down: the neighbour on it stays until the hold time ends" isis_stays
parallel_case 40 20
interop_finish
