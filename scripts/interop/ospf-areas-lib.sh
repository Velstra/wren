# shellcheck shell=bash
# Three routers and several areas, for OSPFv2 and OSPFv3. The third router is a second
# instance of the peer's daemon (as_third of lan-lib.sh).
#
#   border:  peer --- area 0 --- Wren --- area 1 --- third router
#   inside:  Wren --- area 0 --- peer --- area 1 --- third router
#   ring:    as border, and the peer has a link to the third router in area 1 as well
#
# The peer and the third router announce an external network each, and so does Wren
# inside. Every router has a network on dum0: Wren in area 2, the peer in area 3, the
# third router in area 1. Source it after lan-lib.sh.
# shellcheck disable=SC2034

declare -A THIRD_EXT=([4]=10.33.5.0/24 [6]=2001:db8:33:5::/64)
declare -A THIRD_EXT_ADDR=([4]=10.33.5.1 [6]=2001:db8:33:5::1)
OSPF_TYPE=point-to-point
AREAS_ROLE=border   # of Wren: border | inside | ring
AREAS_NSSA=0        # 1: area 1 is an NSSA (OSPFv2, border)

interop_topology() {
  interop_netns PEER_PID
  interop_netns THIRD_PID
  ip link add "$WREN_IF" type veth peer name "$PEER_IF" netns "$PEER_PID"
  if [[ $AREAS_ROLE == inside ]]; then MIDDLE_PID="$PEER_PID" MIDDLE_IF=peer1; else MIDDLE_PID=$$ MIDDLE_IF=wren1; fi
  in_middle ip link add "$MIDDLE_IF" type veth peer name "$PEER_IF" netns "$THIRD_PID"
  if [[ $AREAS_ROLE == ring ]]; then in_peer ip link add peer1 type veth peer name peer1 netns "$THIRD_PID"; fi
  ip link set "$WREN_IF" up
  in_peer ip link set "$PEER_IF" up
  local p
  for p in "$PEER_PID" "$THIRD_PID"; do
    nsenter -t "$p" -n -- ip link set lo up
    nsenter -t "$p" -n -- sysctl -qw net.ipv6.conf.all.accept_ra=0 net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  done
  sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
}
in_middle() { nsenter -t "$MIDDLE_PID" -n -- "$@"; }
in_third() { nsenter -t "$THIRD_PID" -n -- "$@"; }

areas_start() {
  mkdir -p "$CASE_DIR/third/frr" /run/frr/third /var/lib/frr/third
  igp_topology
  local f="$FAMS"
  in_third ip link add dum0 type dummy
  in_middle sysctl -qw "net.ipv6.conf.$MIDDLE_IF.accept_dad=0"
  in_third sysctl -qw "net.ipv6.conf.$PEER_IF.accept_dad=0"
  if [[ $f == 4 ]]; then
    in_middle ip addr add 10.0.3.1/24 dev "$MIDDLE_IF"
    in_third ip addr add 10.0.3.3/24 dev "$PEER_IF"
    in_third ip addr add 10.33.0.1/24 dev dum0
  else
    in_middle ip -6 addr add 2001:db8:3::1/64 dev "$MIDDLE_IF" nodad
    in_third ip -6 addr add 2001:db8:3::3/64 dev "$PEER_IF" nodad
    in_third ip -6 addr add 2001:db8:33::1/64 dev dum0 nodad
  fi
  in_third ip -"$f" addr add "${THIRD_EXT_ADDR[$f]}" dev lo
  in_third ip link set dum0 up
  in_middle ip link set "$MIDDLE_IF" up
  in_third ip link set "$PEER_IF" up
  if [[ $AREAS_ROLE == ring ]]; then
    areas_ring_end in_peer 2
    areas_ring_end in_third 3
  fi
  areas_conf
  igp_peer_start
  as_third igp_peer_start
  pcap_start
  wren_start
}

# An end of the link between the peer and the third router.
areas_ring_end() {  # <in_peer|in_third> <host>
  if [[ $FAMS == 4 ]]; then "$1" ip addr add "10.0.4.$2/24" dev peer1
  else "$1" ip -6 addr add "2001:db8:4::$2/64" dev peer1 nodad; fi
  "$1" sysctl -qw net.ipv6.conf.peer1.accept_dad=0
  "$1" ip link set peer1 up
}

areas_conf() {
  local third_ext="${THIRD_EXT[$FAMS]}"
  WREN_STUB_AREA=0.0.0.2 PEER_STUB_AREA=0.0.0.3
  if [[ $AREAS_ROLE != inside ]]; then
    IGP_EXT=0 wren_conf
    printf '[[%s.interface]]\nname = "%s"\narea = "0.0.0.1"\n' "$IGP" "$MIDDLE_IF" >>"$CASE_DIR/wren.toml"
    if (( AREAS_NSSA )); then sed -i '/^network-type/a nssa-areas = ["0.0.0.1"]' "$CASE_DIR/wren.toml"; fi
    peer_conf
    if [[ $AREAS_ROLE == ring ]]; then areas_peer_link; fi
  else
    WREN_STUB_AREA=""
    wren_conf "${WREN_EXT[$FAMS]}"
    peer_conf
    areas_peer_link
  fi
  (
    declare -A PEER_EXT=(["$FAMS"]="$third_ext")
    OSPF_AREA=0.0.0.1 PEER_STUB_AREA=""
    if (( AREAS_NSSA )); then OSPF_AREA_KIND=nssa; fi
    if [[ $AREAS_ROLE == ring ]]; then OSPF_LINK2=1; fi
    as_third peer_conf
  )
}
# The peer's link to the third router.
areas_peer_link() {
  local timers="hello $OSPF_HELLO; dead $OSPF_DEAD;"
  case "$PEER/$IGP" in
    frr/ospf) printf 'interface %s\n ip ospf area 0.0.0.1\n ip ospf network point-to-point\n ip ospf hello-interval %s\n ip ospf dead-interval %s\nexit\n' \
      peer1 "$OSPF_HELLO" "$OSPF_DEAD" >>"$CASE_DIR/frr/frr.conf" ;;
    frr/ospf3) printf 'interface %s\n ipv6 ospf6 area 0.0.0.1\n ipv6 ospf6 network point-to-point\nexit\n' peer1 >>"$CASE_DIR/frr/frr.conf" ;;
    bird/*)
      if [[ "$IGP" == ospf3 ]]; then timers="hello 10; dead 40;"; fi
      sed -i "\$s/.*/  area 0.0.0.1 { interface \"peer1\" { type ptp; $timers }; };\n}/" "$CASE_DIR/bird.conf" ;;
  esac
}

areas_case() {
  local f="$FAMS"
  areas_start
  require_within 60 adj "Wren and the peer are adjacent" adjacent
  if [[ $AREAS_ROLE == border ]]; then
    check_within 40 peer-area1 "peer: ${THIRD_NET[$f]}, a network of area 1" in_peer_all "$f" "${THIRD_NET[$f]}"
    check_within 20 third-area2 "third router: ${WREN_NET[$f]}, a network of Wren's area 2" as_third in_peer_all "$f" "${WREN_NET[$f]}"
    check_within 20 third-area3 "third router: ${PEER_NET[$f]}, a network of area 3 behind the peer" as_third in_peer_all "$f" "${PEER_NET[$f]}"
    check_within 20 peer-ext "peer: ${THIRD_EXT[$f]}, external, from the ASBR in area 1" in_peer_all "$f" "${THIRD_EXT[$f]}"
    check_within 20 third-ext "third router: ${PEER_EXT[$f]}, external, from the ASBR in area 0" as_third in_peer_all "$f" "${PEER_EXT[$f]}"
    check_within 5 fwd "the peer reaches the third router's external network" peer_ping "${PEER_ADDR[$f]}" "${THIRD_EXT_ADDR[$f]}"
    check_within 5 fwd-back "the third router reaches the peer's" as_third peer_ping "${THIRD_ADDR[$f]}" "${PEER_EXT_ADDR[$f]}"
  else
    check_within 40 wren-area1 "Wren: ${THIRD_NET[$f]}, a network of area 1" eval "in_wren_rib ${THIRD_NET[$f]} && in_wren_fib $f ${THIRD_NET[$f]}"
    check_within 20 wren-ext "Wren: ${THIRD_EXT[$f]}, external, from the ASBR in area 1" eval "in_wren_rib ${THIRD_EXT[$f]} && in_wren_fib $f ${THIRD_EXT[$f]}"
    check_within 20 third-ext "third router: ${WREN_EXT[$f]}, external, from Wren" as_third in_peer_all "$f" "${WREN_EXT[$f]}"
    check_within 5 fwd "Wren reaches the third router's external network" ping_from "${WREN_ADDR[$f]}" "${THIRD_EXT_ADDR[$f]}"
  fi
  igp_snapshot up
  mkdir -p "$CASE_DIR/third/snap-up"
  as_third igp_snapshot up
  # The third router's external network goes, then the router itself.
  as_third areas_third_ext withdraw
  if [[ $AREAS_ROLE == border ]]; then check_within 20 gone "the peer loses the external network when it is withdrawn" gone_from_peer "$f" "${THIRD_EXT[$f]}"
  else check_within 20 gone "Wren loses the external network when it is withdrawn" gone_from_wren "$f" "${THIRD_EXT[$f]}"; fi
}
areas_third_ext() {
  declare -A PEER_EXT=(["$FAMS"]="${THIRD_EXT[$FAMS]}")
  igp_peer_ext "$1"
}

# Two border routers between the same areas. What one announces into an area, the other
# must not lead back: a network that is gone would stay for ever.
areas_ring_case() {  # <seconds after which a dead neighbour is noticed>
  local f="$FAMS"
  areas_start
  require_within 60 adj "Wren and the peer are adjacent" adjacent
  check_within 60 all "all three routers have all networks" areas_ring_all wren1 peer0
  igp_snapshot up
  in_third ip link set "$PEER_IF" down
  check_within "$1" cut "Wren's link in area 1 is gone: both directions run over the backbone and the peer" areas_ring_cut
  check_within 5 cut-stay "still so after a while" eval "sleep 3 && areas_ring_all wren0 peer1 && areas_ring_cut"
  igp_snapshot cut
  as_third igp_peer_kill
  check_within "$1" gone "the third router crashed: Wren and the peer lose its networks" areas_ring_gone
  check_within 12 gone-stay "they do not come back" eval "sleep 10 && areas_ring_gone"
  check_within 5 keep "Wren and the peer keep each other's networks" eval "areas_wren_has wren0 ${PEER_NET[$f]} && in_peer_all $f ${WREN_NET[$f]}"
  igp_snapshot gone
}
areas_wren_has() { in_wren_rib "$2" && WREN_IF="$1" in_wren_fib "$FAMS" "$2"; }       # <link> <prefix>
areas_third_has() { PEER_IF="$1" as_third in_peer_all "$FAMS" "$2"; }                   # <link> <prefix>
# All three routers have all networks, over the links that lead there.
areas_ring_all() {  # <Wren's link to the third router> <the third router's link to Wren>
  local f="$FAMS"
  areas_wren_has wren0 "${PEER_NET[$f]}" && areas_wren_has "$1" "${THIRD_NET[$f]}" && areas_wren_has "$1" "${THIRD_EXT[$f]}" \
    && in_peer_all "$f" "${WREN_NET[$f]}" \
    && PEER_IF=peer1 in_peer_all "$f" "${THIRD_NET[$f]}" && PEER_IF=peer1 in_peer_all "$f" "${THIRD_EXT[$f]}" \
    && areas_third_has "$2" "${WREN_NET[$f]}" \
    && areas_third_has peer1 "${PEER_NET[$f]}" && areas_third_has peer1 "${PEER_EXT[$f]}"
}
areas_ring_cut() {
  ping_from "${WREN_ADDR[$FAMS]}" "${THIRD_EXT_ADDR[$FAMS]}" \
    && as_third peer_ping "${THIRD_ADDR[$FAMS]}" "${WREN_ADDR[$FAMS]}"
}
areas_ring_gone() {
  local f="$FAMS" net
  for net in "${THIRD_NET[$f]}" "${THIRD_EXT[$f]}"; do
    gone_from_wren "$f" "$net" && gone_from_peer "$f" "$net" && PEER_IF=peer1 gone_from_peer "$f" "$net" || return 1
  done
}
