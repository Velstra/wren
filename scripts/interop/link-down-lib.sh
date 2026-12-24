# shellcheck shell=bash
# A link fails and Wren has a second path over another router. On top of igp.sh, the
# protocol's library, lan-lib.sh (as_third) and parallel-lib.sh (parallel_gap).
#
#   wren0 10.0.0.1 --- switch --- 10.0.0.2 peer0, the peer          dum0 10.22.0.1
#   wren1 10.0.1.1 --- switch --- 10.0.1.2 peer0, the third router  dum0 10.33.0.1
#   both routers: dum0 10.44.0.1/24 2001:db8:44::1/64, the network that Wren uses
#
# OSPF and IS-IS: the path over the third router costs more. With two equal ones the
# kernel itself leaves out a next hop whose interface is set down, and Wren would look
# as if it had reacted.
#
# Nobody but Wren can move the traffic to the other router: behind the switch the
# routers do not see that Wren's link is gone. Three ways to lose the link in use:
#   down     the interface is set down at Wren
#   carrier  Wren loses the carrier, the router does not
#   silent   both keep the carrier and nothing arrives any more
# A ping every 100 ms measures the outage; it goes to timing.txt. For the first two
# one second is allowed. How long a silent failure takes is up to the protocol's
# timers, so it is only measured, and only on request.
#
#   WREN_INTEROP_LINK_DOWN       the ways to test, default "down carrier"
#   WREN_INTEROP_LINK_DOWN_WAIT  seconds to wait for the traffic, default 5
#   WREN_INTEROP_LINK_DOWN_COST  cost of the third router's networks, default 50; empty
#                                for two paths of the same cost
#   WREN_INTEROP_LINK_DOWN_BFD   1: with BFD at 200 ms x 3, not for RIPng
#   WREN_INTEROP_LINK_DOWN_TIMER the hold time of BGP or the dead interval of OSPFv2
# The last two are workarounds to measure. Set WREN_INTEROP_STRICT=1 with them, because
# the marks for the known defects describe the case without them.
# shellcheck disable=SC2034

declare -A BOTH_NET=([4]=10.44.0.0/24 [6]=2001:db8:44::/64)
declare -A BOTH_ADDR=([4]=10.44.0.1 [6]=2001:db8:44::1)
LINK_DOWN_LIMIT_MS=1000
THIRD_STUB_COST="${WREN_INTEROP_LINK_DOWN_COST-50}"
LINK_DOWN_TIMER="${WREN_INTEROP_LINK_DOWN_TIMER:-}"
if [[ "${WREN_INTEROP_LINK_DOWN_BFD:-0}" == 1 ]]; then IGP_BFD=1 OSPF_BFD=1; fi
if [[ -n "$LINK_DOWN_TIMER" ]]; then OSPF_DEAD=$LINK_DOWN_TIMER OSPF_HELLO=$(( LINK_DOWN_TIMER / 4 )); fi
LINK_DOWN_STAYS="The protocol does not react when an interface goes down or loses the carrier: the neighbours on it stay until the hold time ends, and the traffic with them"

# As documented: the traffic did not move in time, for either way to lose the link.
link_down_stays() { [[ "$(grep -c '=not moved after' "$CASE_DIR/timing.txt")" -ge 1 ]]; }

interop_topology() {
  interop_netns SWITCH_PID
  interop_netns PEER_PID
  interop_netns THIRD_PID
  link_down_wire 0 "$PEER_PID"
  link_down_wire 1 "$THIRD_PID"
  local p
  for p in "$PEER_PID" "$THIRD_PID"; do
    nsenter -t "$p" -n -- ip link set lo up
    nsenter -t "$p" -n -- sysctl -qw net.ipv6.conf.all.accept_ra=0 net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  done
}
link_down_wire() {  # <0|1> <pid of the router>: wren<n> - switch - peer0
  in_switch ip link add "br$1" type bridge
  in_switch ip link set "br$1" up
  # With its own number: the kernel can take up to a second to report the loss of the carrier
  # on a veth that has the same number as its peer in the other namespace.
  in_switch ip link add "w$1" type veth peer name "wren$1" index "$((100 + $1))" netns $$
  in_switch ip link add "r$1" type veth peer name "$PEER_IF" netns "$2"
  in_switch ip link set "w$1" master "br$1" up
  in_switch ip link set "r$1" master "br$1" up
  ip link set "wren$1" up
  nsenter -t "$2" -n -- ip link set "$PEER_IF" up
}

link_down_start() {  # [extra FRR daemons...]
  mkdir -p "$CASE_DIR/third/frr" /run/frr/third /var/lib/frr/third
  igp_topology
  sysctl -qw net.ipv6.conf.wren1.accept_dad=0
  ip link set wren1 down
  ip link set wren1 addrgenmode eui64 address 02:00:00:00:01:01
  ip link set wren1 up
  as_third in_peer bash -c "
    sysctl -qw net.ipv6.conf.all.keep_addr_on_down=1 net.ipv6.conf.$PEER_IF.accept_dad=0
    ip link set $PEER_IF down
    ip link set $PEER_IF addrgenmode eui64 address 02:00:00:00:01:02
    ip link set $PEER_IF up
    ip link add dum0 type dummy; ip link set dum0 up"
  if [[ " $FAMS " == *" 4 "* ]]; then
    ip addr add 10.0.1.1/24 dev wren1
    as_third in_peer ip addr add 10.0.1.2/24 dev "$PEER_IF"
    as_third in_peer ip addr add 10.33.0.1/24 dev dum0
    in_peer ip addr add 10.44.0.1/24 dev dum0
    as_third in_peer ip addr add 10.44.0.1/24 dev dum0
  fi
  if [[ " $FAMS " == *" 6 "* ]]; then
    ip -6 addr add 2001:db8:1::1/64 dev wren1 nodad
    as_third in_peer ip -6 addr add 2001:db8:1::2/64 dev "$PEER_IF" nodad
    as_third in_peer ip -6 addr add 2001:db8:33::1/64 dev dum0 nodad
    in_peer ip -6 addr add 2001:db8:44::1/64 dev dum0 nodad
    as_third in_peer ip -6 addr add 2001:db8:44::1/64 dev dum0 nodad
  fi
  OSPF_LINK2=1 ISIS_LINK2=1 WREN_LINK2=1 wren_conf
  peer_conf
  as_third peer_conf
  igp_peer_start "$@"
  as_third igp_peer_start "$@"
  pcap_start
  wren_start
}

# The link that Wren's kernel uses to <address>: 0 or 1; fails if there is no route.
link_down_dev() {  # <4|6> <address>
  local o
  o="$(ip -"$1" route get "$2" from "${WREN_ADDR[$1]}" 2>/dev/null)" || return 1
  if has "$o" 'dev wren0( |$)'; then echo 0; elif has "$o" 'dev wren1( |$)'; then echo 1; else return 1; fi
}
# Wren has the routes of both routers, each over its own link, and they answer.
link_down_ready() {
  local f
  if (( IGP_BFD )); then [[ "$(wren_cli show bfd | grep -c ' Up ')" -eq 2 ]] || return 1; fi
  for f in $FAMS; do
    in_wren_rib "${PEER_NET[$f]}" && in_wren_rib "${THIRD_NET[$f]}" && in_wren_rib "${BOTH_NET[$f]}" || return 1
    [[ "$(link_down_dev "$f" "${PEER_ADDR[$f]}")$(link_down_dev "$f" "${THIRD_ADDR[$f]}")" == 01 ]] || return 1
    ping_from "${WREN_ADDR[$f]}" "${PEER_ADDR[$f]}" && ping_from "${WREN_ADDR[$f]}" "${THIRD_ADDR[$f]}" \
      && ping_from "${WREN_ADDR[$f]}" "${BOTH_ADDR[$f]}" || return 1
  done
}
link_down_stable() { link_down_ready && sleep 4 && link_down_ready; }
link_down_moved() {  # <the link that is left>
  local f
  for f in $FAMS; do
    [[ "$(link_down_dev "$f" "${BOTH_ADDR[$f]}")" == "$1" ]] && ping_from "${WREN_ADDR[$f]}" "${BOTH_ADDR[$f]}" || return 1
  done
}

link_down_round() {  # <down|carrier|silent>
  local f used gap wait="${WREN_INTEROP_LINK_DOWN_WAIT:-5}"
  local -A log=() pid=()
  used="$(link_down_dev "${FAMS%% *}" "${BOTH_ADDR[${FAMS%% *}]}")"
  for f in $FAMS; do
    log[$f]="$CASE_DIR/ping-$1-$f.log"
    stdbuf -oL ping -D -n -i 0.1 -I "${WREN_ADDR[$f]}" "${BOTH_ADDR[$f]}" >"${log[$f]}" 2>&1 &
    pid[$f]=$!
  done
  sleep 1
  case "$1" in
    down) ip link set "wren$used" down ;;
    carrier) in_switch ip link set "w$used" down ;;
    silent) in_switch ip link set "w$used" nomaster ;;
  esac
  wait_until "$wait" "$1: the traffic moves to the other router" link_down_moved $(( 1 - used )) \
    || echo "$1=not moved after ${wait}s" | tee -a "$CASE_DIR/timing.txt"
  sleep 1
  for f in $FAMS; do
    kill "${pid[$f]}"
    wait "${pid[$f]}" 2>/dev/null || true
    gap="$(parallel_gap "${log[$f]}")"
    echo "$1-outage$f=${gap}ms" | tee -a "$CASE_DIR/timing.txt"
    if [[ $1 != silent ]]; then
      check "$1-outage$f" "$1: Wren's traffic moves to the other router within a second" test "$gap" -le "$LINK_DOWN_LIMIT_MS"
    fi
  done
  igp_snapshot "$1"
  case "$1" in
    down) ip link set "wren$used" up ;;
    carrier) in_switch ip link set "w$used" up ;;
    silent) in_switch ip link set "w$used" master "br$used" ;;
  esac
}
link_down_case() {  # <seconds to converge> [extra FRR daemons...]
  local how secs="$1"; shift
  if (( IGP_BFD )) && [[ " $* " != *" bfdd "* ]]; then set -- "$@" bfdd; fi
  link_down_start "$@"
  require_within "$secs" up "Wren has the routes of both routers and forwards" link_down_stable
  igp_snapshot up
  for how in ${WREN_INTEROP_LINK_DOWN:-down carrier}; do
    link_down_round "$how"
    require_within "$secs" "$how-back" "$how, link back: Wren has the routes of both routers" link_down_stable
  done
}
