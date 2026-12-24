# shellcheck shell=bash
# Three routers on one LAN, on top of igp.sh: Wren, the peer, and a third router, a
# second instance of the peer's daemon with its own network behind it.
#
#   wren0 10.0.0.1 ----+
#   peer0 10.0.0.2 ----+ switch (a bridge in its own namespace)
#   peer0 10.0.0.3 ----+
#   the third router's network: dum0 10.33.0.1/24 2001:db8:33::1/64
#
# A router that stops or is cut off takes nobody's carrier away: the others have to
# notice by themselves. Source it after igp.sh and the protocol's library.
# shellcheck disable=SC2034

THIRD_PRIO=1
THIRD_RID=10.0.0.3
declare -A THIRD_NET=([4]=10.33.0.0/24 [6]=2001:db8:33::/64)
declare -A THIRD_ADDR=([4]=10.33.0.1 [6]=2001:db8:33::1)

# Replaces the direct link of lib.sh; igp_topology adds the addresses.
interop_topology() {
  interop_netns SWITCH_PID
  interop_netns PEER_PID
  interop_netns THIRD_PID
  in_switch ip link add br0 type bridge
  in_switch ip link set br0 up
  lan_port "$WREN_IF" $$
  lan_port "$PEER_IF" "$PEER_PID"
  lan_port "$PEER_IF" "$THIRD_PID" third
  local p
  for p in "$PEER_PID" "$THIRD_PID"; do
    nsenter -t "$p" -n -- ip link set lo up
    nsenter -t "$p" -n -- sysctl -qw net.ipv6.conf.all.accept_ra=0 net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  done
}
in_switch() { nsenter -t "$SWITCH_PID" -n -- "$@"; }
lan_port() {  # <interface> <pid of its namespace> [name of the port, default the interface]
  in_switch ip link add "p-${3:-$1}" type veth peer name "$1" netns "$2"
  in_switch ip link set "p-${3:-$1}" master br0 up
  nsenter -t "$2" -n -- ip link set "$1" up
}
lan_cut() { in_switch ip link set "p-$1" nomaster; }      # wren0 | peer0 | third
lan_heal() { in_switch ip link set "p-$1" master br0; }

# Run a function of the peer for the third router. In a subshell, so a check inside
# would not count: put as_third inside the check.
as_third() {
  (
    PEER_PID="$THIRD_PID" PEER_RID="$THIRD_RID" PEER_PRIO="$THIRD_PRIO"
    PEER_AREA="${THIRD_AREA:-${PEER_AREA:-}}" PEER_LEVEL="${THIRD_LEVEL:-${PEER_LEVEL:-}}"
    PEER_NET=([4]="${THIRD_NET[4]}" [6]="${THIRD_NET[6]}")
    PEER_ADDR=([4]="${THIRD_ADDR[4]}" [6]="${THIRD_ADDR[6]}")
    PEER_STUB_COST="${THIRD_STUB_COST:-}"
    FRR_RUN=/run/frr/third FRR_NAME=(-N third)
    BIRD_CTL=/run/bird-third.ctl BIRD_PIDFILE=/run/bird-third.pid
    CASE_DIR="$CASE_DIR/third"
    "$@"
  )
}
as_peer() { "$@"; }

lan_start() {
  mkdir -p "$CASE_DIR/third/frr" /run/frr/third /var/lib/frr/third
  igp_topology
  as_third in_peer bash -c "
    sysctl -qw net.ipv6.conf.all.keep_addr_on_down=1 net.ipv6.conf.$PEER_IF.accept_dad=0
    ip link set $PEER_IF down
    ip link set $PEER_IF addrgenmode eui64 address 02:00:00:00:00:03
    ip link set $PEER_IF up
    ip link add dum0 type dummy; ip link set dum0 up"
  if [[ " $FAMS " == *" 4 "* ]]; then
    as_third in_peer ip addr add 10.0.0.3/24 dev "$PEER_IF"
    as_third in_peer ip addr add 10.33.0.1/24 dev dum0
  fi
  if [[ " $FAMS " == *" 6 "* ]]; then
    as_third in_peer ip -6 addr add 2001:db8::3/64 dev "$PEER_IF" nodad
    as_third in_peer ip -6 addr add 2001:db8:33::1/64 dev dum0 nodad
  fi
  wren_conf
  peer_conf
  as_third peer_conf
  if [[ -n "${LAN_CONF_HOOK:-}" ]]; then "$LAN_CONF_HOOK"; as_third "$LAN_CONF_HOOK"; fi
  igp_peer_start
  as_third igp_peer_start
  pcap_start
  wren_start
}

# Wren and <member> have each other's routes and forward.
lan_with() {  # peer|third
  local f net addr
  for f in $FAMS; do
    if [[ $1 == peer ]]; then net="${PEER_NET[$f]}" addr="${PEER_ADDR[$f]}"
    else net="${THIRD_NET[$f]}" addr="${THIRD_ADDR[$f]}"; fi
    in_wren_rib "$net" && in_wren_fib "$f" "$net" && "as_$1" in_peer_all "$f" "${WREN_NET[$f]}" \
      && ping_from "${WREN_ADDR[$f]}" "$addr" && "as_$1" peer_ping "$addr" "${WREN_ADDR[$f]}" || return 1
  done
}
lan_without() {  # peer|third: its network left Wren's RIB and FIB
  local f net
  for f in $FAMS; do
    if [[ $1 == peer ]]; then net="${PEER_NET[$f]}"; else net="${THIRD_NET[$f]}"; fi
    gone_from_wren "$f" "$net" || return 1
  done
}
# Everything works, and still does 3 s later.
lan_complete() { lan_all && sleep 3 && lan_all; }
lan_all() { lan_with peer && lan_with third; }
