#!/usr/bin/env bash
# Interop case: how soon Wren's routes are back in the kernel after a link flap. The
# kernel removes the routes of a link that goes down. The route here is a static one, and
# no routing protocol runs: a neighbour that starts over after the flap, or a protocol of
# Wren that reacts to it, would withdraw the route and bring it back with an event of its
# own. So Wren has to notice the kernel's change. Its periodic pass, every 15 s since its
# start, would do that too, so the link comes up right after a pass: the next one is far
# away.
#
# Usage: bash scripts/interop/reinstall.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main reinstall "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"

FAMS=4 IGP_EXT=0
igp_topology
cat >"$CASE_DIR/wren.toml" <<CONF
router-id = "$WREN_RID"
[[static]]
prefix = "${PEER_NET[4]}"
via = "10.0.0.2"
CONF
in_peer ip route add "${WREN_NET[4]}" via 10.0.0.1  # stays: at the peer only the carrier goes
pcap_start
wren_start
route_there() { in_wren_fib 4 "${PEER_NET[4]}"; }
require_within 10 up "the static route is in the FIB" route_there
check_within 10 up-fwd "forwarding between the stub networks, both directions" both_ways 4
# Down for 3 s from 13.5 s after one pass, up 1.5 s after the next one.
age=$(( $(igp_ms) - $(stat -c %Y "$WREN_SOCK") * 1000 ))
sleep "$(( (28500 - age % 15000) % 15000 ))e-3"
ip link set "$WREN_IF" down
sleep 1.5
check gone "the kernel removed the route with the link" not route_there
sleep 1.5
ip link set "$WREN_IF" up
t0=$(igp_ms)
check_within 3 reinstall "the route is back in the FIB within 3 s" route_there
wait_until 20 "the route is back" route_there || true
igp_timing reinstall "$t0"
check_within 5 fwd "forwarding between the stub networks, both directions" both_ways 4
interop_finish
