#!/usr/bin/env bash
# Interop case: OSPFv3 over two parallel links of the same cost: both sides install
# both next hops, and either link can fail. Topology: parallel-lib.sh.
#
# Usage: bash scripts/interop/ospf3-parallel.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf3-parallel "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"
# shellcheck source=scripts/interop/parallel-lib.sh
source "$INTEROP_LIB_DIR/parallel-lib.sh"

IGP=ospf3 FAMS=6 IGP_EXT=0 OSPF_LINK2=1
igp_topology
parallel_link
wren_conf
peer_conf
igp_peer_start
pcap_start
wren_start
interop_known_fail "both down-wren-adj down-peer-adj down-wren down-wren-outage6 down-peer down-peer-outage6" \
  "$OSPF_ONE_LINK" ospf_one_link
parallel_case 60 50
interop_finish
