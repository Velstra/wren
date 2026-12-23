#!/usr/bin/env bash
# Interop case: OSPFv2 over two parallel links of the same cost, one of which fails in one
# direction: the peer does not hear Wren there any more. The traffic has to stay on the
# other link. Topology: parallel-lib.sh.
#
# Usage: bash scripts/interop/ospf-parallel-one-way.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-parallel-one-way "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"
# shellcheck source=scripts/interop/parallel-lib.sh
source "$INTEROP_LIB_DIR/parallel-lib.sh"

IGP=ospf FAMS=4 IGP_EXT=0 OSPF_LINK2=1
igp_topology
parallel_link
wren_conf
peer_conf
igp_peer_start
pcap_start
wren_start
parallel_one_way_case 40 30
interop_finish
