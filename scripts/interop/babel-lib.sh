# shellcheck shell=bash
# Configuration files for the Babel cases, on top of igp.sh.
# shellcheck disable=SC2034

BABEL_INFEASIBLE="Wren keeps the received metric as feasibility distance and not the one it advertises, so a route that was lost once is infeasible until its sequence number changes, and Wren does not request a new one"

# The neighbours hear each other, and still Wren has no route. Wren's cost for a
# neighbour is infinite for a moment whenever an IHU is a little late, so wait.
babel_no_route() { wait_until 20 "adjacency" adjacent && not in_wren_rib "${PEER_NET[6]}"; }

wren_conf() {  # [static prefixes to redistribute...]
  cat >"$CASE_DIR/wren.toml" <<CONF
router-id = "$WREN_RID"
$(wren_statics "$@")
$(wren_bfd)
[babel]
enabled = true
$(wren_bfd_on)
interfaces = ["$WREN_IF", "dum0"${WREN_LINK2:+, \"wren1\"}]
redistribute = ["static"]
CONF
}
# Neither FRR nor BIRD runs BFD for Babel, so the peer has the session on its own.
peer_conf() {
  local wren=fe80::ff:fe00:1 self=fe80::ff:fe00:2
  if [[ "$PEER_RID" == "${THIRD_RID:-}" ]]; then wren=fe80::ff:fe00:101 self=fe80::ff:fe00:102; fi
  if [[ "$PEER" == frr ]]; then
    cat >"$CASE_DIR/frr/frr.conf" <<CONF
frr defaults traditional
hostname peer
$(frr_statics)
$(frr_bfd " peer $wren local-address $self interface $PEER_IF" "  profile fast" " exit")
access-list EXPORT seq 5 permit ${PEER_NET[4]} exact-match
access-list EXPORT seq 10 permit ${PEER_EXT[4]} exact-match
access-list EXPORT seq 15 permit 10.44.0.0/24 exact-match
ipv6 access-list EXPORT6 seq 5 permit ${PEER_NET[6]} exact-match
ipv6 access-list EXPORT6 seq 10 permit ${PEER_EXT[6]} exact-match
ipv6 access-list EXPORT6 seq 15 permit 2001:db8:44::/64 exact-match
interface $PEER_IF
 babel wired
exit
router babel
 network $PEER_IF
 network dum0
 redistribute ipv4 connected
 redistribute ipv4 static
 redistribute ipv6 connected
 redistribute ipv6 static
 distribute-list EXPORT out $PEER_IF
 ipv6 distribute-list EXPORT6 out $PEER_IF
exit
CONF
  else
    {
      bird_base
      bird_bfd "neighbor $wren dev \"$PEER_IF\" local $self;"
      cat <<CONF
protocol babel dut {
$(for f in $FAMS; do echo "  ipv$f { import all; export where source ~ [ RTS_STATIC, RTS_DEVICE, RTS_BABEL ]; };"; done)
  interface "$PEER_IF" { type wired; };
}
CONF
    } >"$CASE_DIR/bird.conf"
  fi
}

babel_start() {
  igp_topology
  # shellcheck disable=SC2046
  wren_conf $(wren_ext_prefixes)
  peer_conf
  igp_peer_start
  pcap_start
  wren_start
}
