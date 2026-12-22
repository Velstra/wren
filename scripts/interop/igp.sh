# shellcheck shell=bash
# Shared by the IGP cases (ospf-*, ospf3-*, rip*, babel, isis*). Source it after
# lib.sh and interop_main.
#
#                wren0 10.0.0.1/24 2001:db8::1/64  ---  peer0 10.0.0.2/24 2001:db8::2/64
#                      fe80::ff:fe00:1                        fe80::ff:fe00:2
#   in the IGP   dum0  10.11.0.1/24 2001:db8:11::1/64      dum0  10.22.0.1/24 2001:db8:22::1/64
#   external     10.11.5.0/24 2001:db8:11:5::/64           10.22.5.0/24 2001:db8:22:5::/64
#
# The stub networks sit on a dummy interface that runs the protocol. The external
# routes are blackhole statics that are redistributed; the address .1 of each is
# on `lo`, so it answers pings although nothing but the static announces it.
#
# A case sets
#   IGP      ospf | ospf3 | rip | ripng | babel | isis | bgp
#   FAMS     the address families the protocol carries: "4", "6" or "4 6"
#   and defines wren_conf [static prefixes...] and peer_conf, which write the
#   configuration files,
# and then calls igp_topology, igp_peer_start, wren_start and the phases below.
#
# These variables belong to the cases or to lib.sh.
# shellcheck disable=SC2034,SC2153

declare -A WREN_NET=([4]=10.11.0.0/24 [6]=2001:db8:11::/64)
declare -A WREN_EXT=([4]=10.11.5.0/24 [6]=2001:db8:11:5::/64)
declare -A WREN_ADDR=([4]=10.11.0.1 [6]=2001:db8:11::1)
declare -A WREN_EXT_ADDR=([4]=10.11.5.1 [6]=2001:db8:11:5::1)
declare -A PEER_NET=([4]=10.22.0.0/24 [6]=2001:db8:22::/64)
declare -A PEER_EXT=([4]=10.22.5.0/24 [6]=2001:db8:22:5::/64)
declare -A PEER_ADDR=([4]=10.22.0.1 [6]=2001:db8:22::1)
declare -A PEER_EXT_ADDR=([4]=10.22.5.1 [6]=2001:db8:22:5::1)

IGP_MTU=1500
IGP_EXT=1            # 0: the case redistributes nothing
PEER_EXT_VIA=""      # next hop of the peer's external route instead of a blackhole
WREN_RID=10.0.0.1    # the router ID each side is configured with
PEER_RID=10.0.0.2
WREN_LL=fe80::ff:fe00:1
PEER_LL=fe80::ff:fe00:2

# Links, addresses and dummies on both sides. A link flap must not change the
# addresses: the kernel keeps the global ones (keep_addr_on_down) and generates the
# same link-local one again, from a fixed MAC address and without DAD.
igp_topology() {
  interop_topology
  local f
  sysctl -qw net.ipv6.conf.all.keep_addr_on_down=1 net.ipv6.conf.default.keep_addr_on_down=1
  in_peer sysctl -qw net.ipv6.conf.all.keep_addr_on_down=1 net.ipv6.conf.default.keep_addr_on_down=1
  sysctl -qw "net.ipv6.conf.$WREN_IF.accept_dad=0"
  in_peer sysctl -qw "net.ipv6.conf.$PEER_IF.accept_dad=0"
  ip link set "$WREN_IF" down
  in_peer ip link set "$PEER_IF" down
  ip link set "$WREN_IF" addrgenmode eui64 address 02:00:00:00:00:01
  in_peer ip link set "$PEER_IF" addrgenmode eui64 address 02:00:00:00:00:02
  ip link set "$WREN_IF" up
  in_peer ip link set "$PEER_IF" up
  ip link add dum0 type dummy
  in_peer ip link add dum0 type dummy
  ip link set "$WREN_IF" mtu "$IGP_MTU"
  in_peer ip link set "$PEER_IF" mtu "$IGP_MTU"
  ip link set dum0 up
  in_peer ip link set dum0 up
  # Only the families under test: an IPv6 protocol has to work without IPv4.
  if [[ " $FAMS " == *" 4 "* ]]; then
    ip addr add 10.0.0.1/24 dev "$WREN_IF"
    in_peer ip addr add 10.0.0.2/24 dev "$PEER_IF"
    ip addr add 10.11.0.1/24 dev dum0
    in_peer ip addr add 10.22.0.1/24 dev dum0
  fi
  if [[ " $FAMS " == *" 6 "* ]]; then
    ip -6 addr add 2001:db8::1/64 dev "$WREN_IF" nodad
    in_peer ip -6 addr add 2001:db8::2/64 dev "$PEER_IF" nodad
    ip -6 addr add 2001:db8:11::1/64 dev dum0 nodad
    in_peer ip -6 addr add 2001:db8:22::1/64 dev dum0 nodad
  fi
  for f in $FAMS; do
    ip -"$f" addr add "${WREN_EXT_ADDR[$f]}" dev lo
    in_peer ip -"$f" addr add "${PEER_EXT_ADDR[$f]}" dev lo
  done
}

# The blackhole statics Wren redistributes, for wren_conf.
# IGP_BFD=1: BFD at 200 ms x 3, for the libraries of RIP, Babel and IS-IS, and for BGP.
IGP_BFD=0
wren_bfd() { if (( IGP_BFD )); then printf '[bfd]\nmin-tx = 200\nmin-rx = 200\ndetect-mult = 3\n'; fi; }
wren_bfd_on() { if (( IGP_BFD )); then echo "bfd = true"; fi; }
frr_bfd() { if (( IGP_BFD )); then printf '%s\n' bfd ' profile fast' '  receive-interval 200' '  transmit-interval 200' '  detect-multiplier 3' ' exit' "$@" exit; fi; }
bird_bfd() {  # [neighbor statements]
  if (( IGP_BFD )); then echo "protocol bfd { interface \"$PEER_IF\" { min rx interval 200 ms; min tx interval 200 ms; multiplier 3; }; ${1:-} }"; fi
}
wren_statics() {  # [prefixes...]
  local n
  for n in "$@"; do printf '[[static]]\nprefix = "%s"\nblackhole = true\n' "$n"; done
}
# The external prefixes of the families this case runs, Wren's side.
wren_ext_prefixes() {
  local f
  (( IGP_EXT )) || return 0
  for f in $FAMS; do echo "${WREN_EXT[$f]}"; done
}
# FRR configuration lines for the peer's externals.
frr_static() {  # <4|6>
  if [[ $1 == 4 ]]; then echo "ip route ${PEER_EXT[4]} ${PEER_EXT_VIA:-blackhole}"; else echo "ipv6 route ${PEER_EXT[6]} ${PEER_EXT_VIA:-blackhole}"; fi
}
frr_statics() {
  local f
  (( IGP_EXT )) || return 0
  for f in $FAMS; do frr_static "$f"; done
}
# BIRD: everything around the protocol under test, which must be named `dut`.
bird_base() {
  local f
  cat <<CONF
log "$CASE_DIR/bird.log" all;
router id $PEER_RID;
protocol device { scan time 2; }
protocol direct { ipv4; ipv6; interface "dum0"; }
CONF
  for f in $FAMS; do
    echo "protocol kernel kern$f { ipv$f { export where source !~ [ RTS_STATIC, RTS_DEVICE ]; }; }"
    if (( IGP_EXT )); then
      echo "protocol static extra$f { ipv$f; route ${PEER_EXT[$f]} ${PEER_EXT_VIA:+via }${PEER_EXT_VIA:-blackhole}; }"
    fi
  done
}

# ---------------------------------------------------------------------------
# The peer's daemons.
# ---------------------------------------------------------------------------

igp_frr_daemon() {
  case "$IGP" in
    ospf) echo ospfd ;; ospf3) echo ospf6d ;; rip) echo ripd ;; ripng) echo ripngd ;;
    babel) echo babeld ;; isis) echo isisd ;; bgp) echo bgpd ;;
  esac
}

igp_peer_start() {  # [extra FRR daemons, e.g. bfdd]
  if [[ "$PEER" == frr ]]; then
    [[ -x "$(frr_bin "$(igp_frr_daemon)")" ]] || interop_skip "this FRR build has no $(igp_frr_daemon)"
    frr_start staticd "$@" "$(igp_frr_daemon)"
  else
    bird_start
  fi
}

# Kill the routing process as a crash would, and start it again. The killed FRR
# daemon leaves its vty socket behind, so wait until the new one answers.
igp_peer_kill() { if [[ "$PEER" == frr ]]; then frr_kill "$(igp_frr_daemon)" KILL; else bird_kill KILL; fi; }
igp_peer_again() {
  if [[ "$PEER" == frr ]]; then
    frr_daemon "$(igp_frr_daemon)"
    wait_until 10 "$(igp_frr_daemon) answers" vtysh -d "$(igp_frr_daemon)" -c "show version"
    frr_apply
  else
    bird_start
  fi
}

# The peer stops or resumes announcing its external prefixes.
igp_peer_ext() {  # withdraw|announce
  local f no=""
  [[ "$1" == withdraw ]] && no="no "
  for f in $FAMS; do
    if [[ "$PEER" == frr ]]; then
      frr_conf "$no$(frr_static "$f")"
    elif [[ "$1" == withdraw ]]; then
      birdc disable "extra$f"
    else
      birdc enable "extra$f"
    fi
  done >>"$CASE_DIR/peer-ext.log"
}

# ---------------------------------------------------------------------------
# State, usable as check commands.
# ---------------------------------------------------------------------------

# The adjacency is complete, as each side sees it. RIP has none.
wren_adj() {
  case "$IGP" in
    ospf|ospf3) out_has "^${PEER_RID//./\\.} .*dev $WREN_IF state Full" wren_cli show "$IGP" neighbors ;;
    babel) out_has "^$PEER_LL .*cost [0-9]+\$" wren_cli show babel neighbors ;;
    isis) out_has "dev $WREN_IF .*state Up" wren_cli show isis neighbors ;;
    *) true ;;
  esac
}
peer_adj() {
  local rid="${WREN_RID//./\\.}"
  case "$PEER/$IGP" in
    frr/ospf) out_has "^$rid .*Full/" vtysh -c "show ip ospf neighbor" ;;
    frr/ospf3) out_has "^$rid .*Full/" vtysh -c "show ipv6 ospf6 neighbor" ;;
    frr/babel) out_has "$WREN_LL .*reach [0-9a-f]*[1-9a-f]" vtysh -c "show babel neighbor" ;;
    frr/isis) out_has "$PEER_IF +[12] +Up" vtysh -c "show isis neighbor" ;;
    bird/ospf|bird/ospf3) out_has "^$rid.*Full/" birdc show ospf neighbors dut ;;
    bird/babel) out_has "^$WREN_LL " birdc show babel neighbors dut ;;
    *) true ;;
  esac
}
adjacent() { wren_adj && peer_adj; }
not_adjacent() { ! wren_adj && ! peer_adj; }

# The kernel's name for the routes Wren installs.
igp_rtproto() { case "$IGP" in ospf*) echo ospf ;; rip*) echo rip ;; *) echo "$IGP" ;; esac; }

# Every one of these reads a command's whole output before it looks at it: with
# pipefail, `cmd | grep -q` fails at random when grep leaves before cmd has finished.
in_wren_rib() { out_has "^${1//./\\.} .*proto $(igp_rtproto) " wren_cli show routes; }
in_wren_fib() {  # <4|6> <prefix>
  local o; o="$(ip -"$1" route show "$2" | grep "proto $(igp_rtproto)")" || return 1
  has "$o" "dev $WREN_IF" && ! has "$o" linkdown
}
gone_from_wren() { ! in_wren_rib "$2" && [[ -z "$(ip -"$1" route show "$2")" ]]; }  # <4|6> <prefix>
in_peer_fib() {
  local o; o="$(in_peer ip -"$1" route show "$2")"
  has "$o" "$PEER_IF" && ! has "$o" linkdown
}
in_peer_rib() {
  if [[ "$PEER" == frr ]]; then
    # Babel keeps a retracted route as unreachable for a while: ask for the link.
    if [[ $1 == 4 ]]; then out_has "via $PEER_IF" vtysh -c "show ip route $2"
    else out_has "via $PEER_IF" vtysh -c "show ipv6 route $2"; fi
  else
    out_has "on $PEER_IF" birdc show route "$2"
  fi
}
gone_from_peer() { ! in_peer_rib "$1" "$2" && ! in_peer_fib "$1" "$2"; }
in_peer_all() { in_peer_rib "$1" "$2" && in_peer_fib "$1" "$2"; }

# One ping started on each side: `both_ways <4|6>` between the stub networks,
# `both_ways_ext <4|6>` from a stub network to the other side's external one.
peer_ping() {  # <src> <dst>
  local fam=-4; [[ "$2" == *:* ]] && fam=-6
  in_peer ping "$fam" -c 1 -W 1 -I "$1" "$2"
}
both_ways() { ping_from "${WREN_ADDR[$1]}" "${PEER_ADDR[$1]}" && peer_ping "${PEER_ADDR[$1]}" "${WREN_ADDR[$1]}"; }
both_ways_ext() { ping_from "${WREN_ADDR[$1]}" "${PEER_EXT_ADDR[$1]}" && peer_ping "${PEER_ADDR[$1]}" "${WREN_EXT_ADDR[$1]}"; }

# The RIB as well: a route that Wren gave up can stay in the kernel and still forward.
igp_routes_back() {
  local f
  for f in $FAMS; do
    in_wren_rib "${PEER_NET[$f]}" && in_wren_fib "$f" "${PEER_NET[$f]}" && in_peer_all "$f" "${WREN_NET[$f]}" && both_ways "$f" || return 1
  done
}

# Right after a flap the routes can come back and go again, for instance when the
# peer drops the adjacency from before.
igp_routes_stay() { igp_routes_back && sleep 5 && igp_routes_back; }

# ---------------------------------------------------------------------------
# Evidence.
# ---------------------------------------------------------------------------

igp_snapshot() {  # <phase>
  local d="$CASE_DIR/snap-$1" what
  mkdir -p "$d"
  wren_cli show routes >"$d/wren-show-routes.txt" || true
  local -a shows
  case "$IGP" in
    ospf|isis) shows=(neighbors interfaces database) ;;
    ospf3) shows=(neighbors interfaces) ;;
    babel) shows=(neighbors routes) ;;
    bgp) shows=("" neighbors) ;;
    *) shows=("") ;;
  esac
  for what in "${shows[@]}"; do
    # shellcheck disable=SC2086
    wren_cli show "$IGP" $what >"$d/wren-show-$IGP${what:+-$what}.txt" || true
  done
  wren_cli show bfd >"$d/wren-show-bfd.txt" || true
  ip -4 route show >"$d/wren-ip-route.txt" 2>&1
  ip -6 route show >"$d/wren-ip6-route.txt" 2>&1
  in_peer ip -4 route show >"$d/peer-ip-route.txt" 2>&1
  in_peer ip -6 route show >"$d/peer-ip6-route.txt" 2>&1
  if [[ "$PEER" == frr ]]; then
    local -a cmds
    case "$IGP" in
      ospf) cmds=("show ip ospf neighbor detail" "show ip ospf interface" "show ip ospf database" "show ip ospf route") ;;
      ospf3) cmds=("show ipv6 ospf6 neighbor detail" "show ipv6 ospf6 interface" "show ipv6 ospf6 database detail" "show ipv6 ospf6 route") ;;
      rip) cmds=("show ip rip" "show ip rip status") ;;
      ripng) cmds=("show ipv6 ripng" "show ipv6 ripng status") ;;
      babel) cmds=("show babel neighbor" "show babel route" "show babel interface") ;;
      isis) cmds=("show isis neighbor detail" "show isis database detail" "show isis route") ;;
      bgp) cmds=("show bgp summary" "show bgp neighbors" "show bgp ipv4 unicast" "show bgp ipv6 unicast") ;;
    esac
    for what in "${cmds[@]}" "show ip route" "show ipv6 route" "show bfd peers"; do
      vtysh -c "$what" >"$d/vtysh-${what// /-}.txt" || true
    done
  else
    birdc show protocols all >"$d/birdc-show-protocols-all.txt" || true
    birdc show route all >"$d/birdc-show-route-all.txt" || true
    case "$IGP" in
      ospf*) birdc show ospf neighbors dut; birdc show ospf interface dut; birdc show ospf state all dut ;;
      rip*) birdc show rip neighbors dut ;;
      babel) birdc show babel neighbors dut; birdc show babel entries dut; birdc show babel routes dut ;;
    esac >"$d/birdc-show-$IGP.txt" || true
    birdc show bfd sessions >"$d/birdc-show-bfd-sessions.txt" || true
  fi
}

# How long a condition took, for timing.txt.
igp_ms() { date +%s%3N; }
igp_timing() { echo "$1=$(( $(igp_ms) - $2 ))ms" | tee -a "$CASE_DIR/timing.txt"; }  # <label> <start>

# ---------------------------------------------------------------------------
# Phases. Every check id starts with the phase name.
# ---------------------------------------------------------------------------

# Everything both sides announce has arrived, is in both kernels and forwards.
igp_converged() {  # <phase> <seconds>
  local p="$1" secs="$2" f t0
  t0=$(igp_ms)
  require_within "$secs" "$p-adj" "adjacency complete on both sides" adjacent
  for f in $FAMS; do
    require_within "$secs" "$p-rib$f" "Wren: ${PEER_NET[$f]} in the RIB" in_wren_rib "${PEER_NET[$f]}"
    require_within 5 "$p-fib$f" "Wren: ${PEER_NET[$f]} in the FIB" in_wren_fib "$f" "${PEER_NET[$f]}"
    require_within "$secs" "$p-peer$f" "peer: ${WREN_NET[$f]} in RIB and FIB" in_peer_all "$f" "${WREN_NET[$f]}"
    check_within 5 "$p-fwd$f" "forwarding between the stub networks, both directions" both_ways "$f"
    (( IGP_EXT )) || continue
    check_within "$secs" "$p-ext-fib$f" "Wren: external ${PEER_EXT[$f]} in the FIB" in_wren_fib "$f" "${PEER_EXT[$f]}"
    check_within "$secs" "$p-ext-peer$f" "peer: external ${WREN_EXT[$f]} in RIB and FIB" in_peer_all "$f" "${WREN_EXT[$f]}"
    check_within 5 "$p-ext-fwd$f" "forwarding to the external networks, both directions" both_ways_ext "$f"
  done
  igp_timing "$p" "$t0"
  igp_snapshot "$p"
}

# Each side takes its external prefix back and announces it again.
igp_withdraw() {  # <seconds>
  local secs="$1" f
  igp_peer_ext withdraw
  for f in $FAMS; do
    check_within "$secs" "wd-peer-gone$f" "peer withdrew: ${PEER_EXT[$f]} left Wren's RIB and FIB" gone_from_wren "$f" "${PEER_EXT[$f]}"
    check "wd-peer-dead$f" "peer withdrew: ${PEER_EXT_ADDR[$f]} is unreachable" \
      not ping_from "${WREN_ADDR[$f]}" "${PEER_EXT_ADDR[$f]}"
    check "wd-peer-keep$f" "peer withdrew: the stub networks still forward" both_ways "$f"
  done
  igp_snapshot peer-withdrew
  wren_conf
  wren_reload
  for f in $FAMS; do
    check_within "$secs" "wd-wren-gone$f" "Wren withdrew: ${WREN_EXT[$f]} left the peer's RIB and FIB" gone_from_peer "$f" "${WREN_EXT[$f]}"
    check_within 5 "wd-wren-keep$f" "Wren withdrew: the stub networks still forward" both_ways "$f"
  done
  igp_snapshot wren-withdrew
  igp_peer_ext announce
  # shellcheck disable=SC2046
  wren_conf $(wren_ext_prefixes)
  wren_reload
  for f in $FAMS; do
    check_within "$secs" "wd-back-wren$f" "announced again: ${PEER_EXT[$f]} in Wren's FIB" in_wren_fib "$f" "${PEER_EXT[$f]}"
    check_within "$secs" "wd-back-peer$f" "announced again: ${WREN_EXT[$f]} in the peer's RIB and FIB" in_peer_all "$f" "${WREN_EXT[$f]}"
    check_within 5 "wd-back-fwd$f" "announced again: the external networks forward" both_ways_ext "$f"
  done
}

# Take the link down for 3 s at one end and bring it up again.
igp_link_flap() {  # peer|wren [seconds]
  if [[ $1 == peer ]]; then in_peer ip link set "$PEER_IF" down; else ip link set "$WREN_IF" down; fi
  sleep "${2:-3}"
  if [[ $1 == peer ]]; then in_peer ip link set "$PEER_IF" up; else ip link set "$WREN_IF" up; fi
}

# The link is down for 3 s, once at each end. The bound allows for the 15 s at
# which Wren compares the kernel with its RIB; the case `reinstall` is about that.
igp_flap() {  # <seconds>
  local side t0
  for side in peer wren; do
    igp_link_flap "$side"
    t0=$(( $(igp_ms) + 5000 ))  # not counting the 5 s of igp_routes_stay
    require_within "$1" "flap-$side" "link down for 3 s at $side: routes and forwarding return" igp_routes_stay
    igp_timing "flap-$side" "$t0"
    # The routes can be back before the peer notices that it lost the adjacency.
    check_within 20 "flap-$side-adj" "link down for 3 s at $side: adjacency complete" adjacent
  done
  igp_snapshot flapped
}

igp_restart_peer() {  # <seconds>
  igp_peer_kill
  sleep 1
  igp_peer_again
  igp_converged peer-restart "$1"
}

# Wren stops with SIGTERM. It leaves its routes in the kernel on purpose, so that
# traffic keeps flowing across a restart; the RIB shows what it learned afterwards.
igp_restart_wren() {  # <seconds>
  local f
  wren_stop
  for f in $FAMS; do
    check "wren-stop$f" "Wren stopped: ${PEER_NET[$f]} stays in its kernel" in_wren_fib "$f" "${PEER_NET[$f]}"
  done
  wren_start
  wait_until 10 "wren answers" wren_cli show routes
  igp_converged wren-restart "$1"
}

# Each side crashes and is back within a second, long before the other one misses
# it, and announces another external prefix than before. The old one has to go:
# nobody but the restarted router can say that it is gone.
igp_quick_restart() { igp_quick_peer "$1"; igp_quick_wren "$1"; }  # <seconds>
igp_quick_peer() {  # <seconds>
  local f p
  local -A old
  for f in $FAMS; do
    old[$f]="${PEER_EXT[$f]}"
    if [[ $f == 4 ]]; then PEER_EXT[4]=10.22.6.0/24 PEER_EXT_ADDR[4]=10.22.6.1
    else PEER_EXT[6]=2001:db8:22:6::/64 PEER_EXT_ADDR[6]=2001:db8:22:6::1; fi
    in_peer ip -"$f" addr add "${PEER_EXT_ADDR[$f]}" dev lo
  done
  igp_peer_kill
  # staticd keeps running, so take its old route away before the protocol is back.
  if [[ "$PEER" == frr ]]; then
    for f in $FAMS; do p="$(frr_static "$f")"; frr_conf "no ${p/"${PEER_EXT[$f]}"/"${old[$f]}"}"; done >>"$CASE_DIR/peer-ext.log"
  fi
  peer_conf
  igp_peer_again
  for f in $FAMS; do
    check_within "$1" "peer-new$f" "peer restarted with another external: ${PEER_EXT[$f]} in Wren's FIB" in_wren_fib "$f" "${PEER_EXT[$f]}"
    require_within "$1" "peer-old$f" "peer restarted with another external: ${old[$f]} left Wren's RIB and FIB" gone_from_wren "$f" "${old[$f]}"
  done
  igp_converged peer-quick "$1"
}
igp_quick_wren() {  # <seconds>
  local f
  local -A old
  for f in $FAMS; do
    old[$f]="${WREN_EXT[$f]}"
    if [[ $f == 4 ]]; then WREN_EXT[4]=10.11.6.0/24 WREN_EXT_ADDR[4]=10.11.6.1
    else WREN_EXT[6]=2001:db8:11:6::/64 WREN_EXT_ADDR[6]=2001:db8:11:6::1; fi
    ip -"$f" addr add "${WREN_EXT_ADDR[$f]}" dev lo
  done
  # shellcheck disable=SC2046
  wren_conf $(wren_ext_prefixes)
  kill -KILL "$WREN_PID"
  wren_stop
  wren_start
  wait_until 10 "wren answers" wren_cli show routes
  for f in $FAMS; do
    check_within "$1" "wren-new$f" "Wren restarted with another external: ${WREN_EXT[$f]} in the peer's RIB and FIB" in_peer_all "$f" "${WREN_EXT[$f]}"
    check_within "$1" "wren-old$f" "Wren restarted with another external: ${old[$f]} left the peer's RIB and FIB" gone_from_peer "$f" "${old[$f]}"
  done
  igp_converged wren-quick "$1"
}

# The whole life of an adjacency.
igp_lifecycle() {  # <seconds to converge>
  igp_converged up "$1"
  igp_withdraw "$1"
  igp_flap "$1"
  igp_restart_peer "$1"
  igp_restart_wren "$1"
}
