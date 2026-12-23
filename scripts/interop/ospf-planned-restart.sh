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
helper_says() { grep -q "graceful-restart helper: .*$1" "$CASE_DIR/wren.log"; }

igp_topology
# shellcheck disable=SC2046
wren_conf $(wren_ext_prefixes)
peer_conf
sed -i 's/^router ospf$/&\n capability opaque\n router-info area\n graceful-restart grace-period 60/' \
  "$CASE_DIR/frr/frr.conf"
igp_peer_start
pcap_start
wren_start
require_within 60 up "both sides have each other's routes" igp_routes_back
check opaque "the peer has an opaque LSA of area scope" \
  out_has "Opaque-Type 4" vtysh -c "show ip ospf database opaque-area"
igp_snapshot up

ip -ts monitor route >"$CASE_DIR/route-changes.txt" & monitor=$!
vtysh -c "graceful-restart prepare ip ospf"
check_within 5 helper "Wren enters helper mode" helper_says "entering helper mode"
sleep $(( 2 * OSPF_HELLO + 1 ))  # Hellos before the stop are not the return
check helper-stays "Wren is still the helper" not helper_says "exiting helper mode"
frr_kill ospfd TERM
sleep 2
# The daemon has to know at its start that it restarts gracefully, so it reads its part of
# the configuration itself. vtysh would apply it too late.
sed -n -e '/^router ospf$/,/^exit/p' -e '/^interface/,/^exit/p' "$CASE_DIR/frr/frr.conf" \
  >"$CASE_DIR/frr/ospfd.conf"
frr_daemon ospfd -f "$CASE_DIR/frr/ospfd.conf"
check_within 40 helper-ends "the peer is back: Wren leaves helper mode" helper_says "exiting helper mode"
sleep 5
kill "$monitor"
wait "$monitor" 2>/dev/null || true
check complete "the restart is over before the grace period" not helper_says "grace period expired"
for net in "${PEER_NET[4]}" "${PEER_EXT[4]}"; do
  check "kept-$net" "Wren never touched its route to $net" not grep -qF "$net" "$CASE_DIR/route-changes.txt"
done
check_within 20 back "both sides have each other's routes" igp_routes_back
igp_snapshot back
interop_finish
