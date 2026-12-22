#!/usr/bin/env bash
# Interop case: how soon Wren's routes are back in the kernel after a link flap. The
# kernel removes the routes of a link that goes down. Wren keeps the adjacency for
# 3 s without a Hello, so at first no protocol event brings the routes back; Wren has
# to notice the kernel's change. Its periodic pass, every 15 s since its start, would
# do that too, so the link comes up right after a pass: the next one is far away.
#
# Usage: bash scripts/interop/reinstall.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main reinstall "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf FAMS=4 IGP_EXT=0
OSPF_DEAD=40
ospf_start
interop_known_fail reinstall "Wren puts routes that the kernel dropped with the link back only at its next periodic pass, up to 15 s later, or when the adjacency has formed again"
adjacent_with_route() { adjacent && in_wren_fib 4 "${PEER_NET[4]}"; }
# Right after the link came up, both ends can still show the old adjacency.
settled() { adjacent_with_route && sleep 5 && adjacent_with_route; }
igp_converged up 30
igp_link_flap wren
check_within 40 first "first flap: adjacency and route are back" settled
# Down for 3 s from 13.5 s after one pass, up 1.5 s after the next one.
age=$(( $(igp_ms) - $(stat -c %Y "$WREN_SOCK") * 1000 ))
sleep "$(( (28500 - age % 15000) % 15000 ))e-3"
igp_link_flap wren
t0=$(igp_ms)
check_within 3 reinstall "second flap: the route is back in the FIB within 3 s" in_wren_fib 4 "${PEER_NET[4]}"
wait_until 20 "the route is back" in_wren_fib 4 "${PEER_NET[4]}" || true
igp_timing reinstall "$t0"
check_within 30 fwd "forwarding between the stub networks, both directions" both_ways 4
igp_snapshot reinstalled
interop_finish
