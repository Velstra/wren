# shellcheck shell=bash
# BFD helpers for ospf-bfd, ospf3-bfd and bgp-bfd-flap, on top of igp.sh.
# shellcheck disable=SC2034

# The address each side knows the other by. Single hop: OSPFv3 runs over link-local
# addresses, everything else over the addresses of the link.
bfd_addresses() {  # <4|6>
  if [[ "$IGP" == ospf3 ]]; then echo "$PEER_LL $WREN_LL"
  elif [[ $1 == 4 ]]; then echo "10.0.0.2 10.0.0.1"
  else echo "2001:db8::2 2001:db8::1"; fi
}
bfd_both_up() {
  local f p w
  for f in $FAMS; do
    read -r p w <<<"$(bfd_addresses "$f")"
    out_has "^${p//./\\.} +Up" wren_cli show bfd || return 1
    if [[ "$PEER" == frr ]]; then
      has "$(vtysh -c "show bfd peers" | grep -A12 "peer $w")" 'Status: up' || return 1
    else
      out_has "^${w//./\\.} .*Up" birdc show bfd sessions || return 1
    fi
  done
}
# How often a session of Wren's came Up so far. A session that is lost again right
# after coming Up shows as more than one per flap and address family.
bfd_ups() { grep -c 'BFD session state change.*"Up"' "$CASE_DIR/wren.log" || true; }

# Wait for BFD on both ends and for 5 s without another transition, longer than a
# peer needs to agree on the fast timers. True if every session came Up only once.
bfd_settles() {  # <ups before the link came up>
  local want
  want=$(( $1 + $(wc -w <<<"$FAMS") ))
  wait_until 30 "BFD Up on both ends" bfd_both_up || return 1
  sleep 5
  bfd_both_up && [[ "$(bfd_ups)" -eq "$want" ]]
}
# Up on both ends, and no transition for 5 s.
bfd_holds() {
  local before
  before=$(bfd_ups)
  bfd_both_up || return 1
  sleep 5
  bfd_both_up && [[ "$(bfd_ups)" -eq "$before" ]]
}
# Three flaps at each end, each has to settle.
bfd_flaps() {
  local side i before held=0 n=0
  for side in peer wren; do
    for i in 1 2 3; do
      n=$((n + 1))
      before=$(bfd_ups)
      igp_link_flap "$side"
      if bfd_settles "$before"; then held=$((held + 1)); else say "flap $i at $side: BFD did not settle"; fi
    done
  done
  echo "flaps=$n held=$held" | tee -a "$CASE_DIR/timing.txt"
  check flap-bfd "each BFD session came back once and stayed Up after $held of $n link flaps" test "$held" -eq "$n"
  check_within 60 flap-routes "after the flaps routes and forwarding are back" igp_routes_back
}

# Drop the peer's BFD control packets at its egress.
bfd_silence() {
  in_peer nft add table inet interop
  in_peer nft add chain inet interop out '{ type filter hook output priority 0; }'
  in_peer nft add rule inet interop out udp dport 3784 drop
}
bfd_resume() { in_peer nft delete table inet interop; }

# More transitions to Up than sessions: at least one was lost again.
bfd_came_up_twice() { (( $(bfd_ups) > $(wc -w <<<"$FAMS") )); }

BFD_LATE_FINAL="Wren answers FRR's Poll only with its next periodic packet, so the BFD session is lost again right after coming Up"

ospf_bfd_case() {
  local t0
  ospf_start bfdd
  if [[ "$PEER" == frr ]]; then interop_known_fail "up-bfd flap-bfd flap-routes" "$BFD_LATE_FINAL"; fi
  ospf3_known_dd up-adj
  igp_converged up 60
  check up-bfd "BFD came Up once on both ends and stayed" bfd_settles 0
  require_within 40 up-bfd-both "BFD session Up on both ends" bfd_both_up
  bfd_silence
  t0=$(igp_ms)
  check_within 5 silent-adj "the peer's BFD is silent: Wren leaves Full within 5 s" not wren_adj
  igp_timing silent-adj "$t0"
  check_within 5 silent-fib "the peer's BFD is silent: ${PEER_NET[$FAMS]} left the FIB" not in_wren_fib "$FAMS" "${PEER_NET[$FAMS]}"
  igp_snapshot silent
  bfd_resume
  check_within 60 resumed "BFD resumes: routes and forwarding are back" igp_routes_back
  require_within 40 resumed-bfd "BFD resumes: session Up on both ends" bfd_both_up
  sleep 5
  bfd_flaps
  igp_snapshot flapped
  interop_finish
}
