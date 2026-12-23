# shellcheck shell=bash
# A second link between Wren and the peer, on top of igp.sh and the protocol's
# library: wren1 10.0.1.1/24 2001:db8:1::1/64 --- peer1 10.0.1.2/24 2001:db8:1::2/64.
# Both links cost the same, so every route has two next hops.

parallel_link() {
  ip link add wren1 type veth peer name peer1 netns "$PEER_PID"
  ip link set wren1 addrgenmode eui64 address 02:00:00:00:01:01
  in_peer ip link set peer1 addrgenmode eui64 address 02:00:00:00:01:02
  sysctl -qw net.ipv6.conf.wren1.accept_dad=0
  in_peer sysctl -qw net.ipv6.conf.peer1.accept_dad=0
  ip link set wren1 up
  in_peer ip link set peer1 up
  if [[ " $FAMS " == *" 4 "* ]]; then
    ip addr add 10.0.1.1/24 dev wren1
    in_peer ip addr add 10.0.1.2/24 dev peer1
  fi
  if [[ " $FAMS " == *" 6 "* ]]; then
    ip -6 addr add 2001:db8:1::1/64 dev wren1 nodad
    in_peer ip -6 addr add 2001:db8:1::2/64 dev peer1 nodad
  fi
}

# The kernel route of both sides uses exactly the links <a> (wren0/peer0) and <b>.
parallel_uses() {  # both|0|1
  local f o i n
  for f in $FAMS; do
    for n in wren peer; do
      if [[ $n == wren ]]; then o="$(ip -"$f" route show "${PEER_NET[$f]}")"
      else o="$(in_peer ip -"$f" route show "${WREN_NET[$f]}")"; fi
      for i in 0 1; do
        if [[ $1 == both || $1 == "$i" ]]; then
          has "$o" "dev $n$i( |\$)" || return 1
        else
          not has "$o" "dev $n$i( |\$)" || return 1
        fi
      done
      not has "$o" linkdown || return 1
    done
    both_ways "$f" || return 1
  done
}
parallel_stays() { parallel_uses "$1" && sleep 5 && parallel_uses "$1"; }

# Both adjacencies are up and traffic runs, over whichever link. Ask the peer too: after
# a short outage Wren can still show the neighbour from before.
parallel_works() {
  local f
  [[ "$(wren_cli show "$IGP" neighbors | grep -cE 'state (Full|Up)')" == 2 ]] || return 1
  [[ "$(parallel_peer_neighbors | grep -cE 'Full/|[12] +Up ')" == 2 ]] || return 1
  for f in $FAMS; do in_wren_rib "${PEER_NET[$f]}" && both_ways "$f" || return 1; done
}
parallel_peer_neighbors() {
  case "$PEER/$IGP" in
    frr/ospf) vtysh -c "show ip ospf neighbor" ;;
    frr/ospf3) vtysh -c "show ipv6 ospf6 neighbor" ;;
    frr/isis) vtysh -c "show isis neighbor" ;;
    bird/*) birdc show ospf neighbors dut ;;
  esac
}
# The link that carries Wren's pings to the peer: 0 or 1.
parallel_in_use() {
  local f="${FAMS%% *}" o
  o="$(ip -"$f" route get "${PEER_ADDR[$f]}" from "${WREN_ADDR[$f]}")"
  if has "$o" 'dev wren1( |$)'; then echo 1; else echo 0; fi
}
# The link fails without anybody losing the carrier: nothing arrives any more. Dropped
# at egress, because packet sockets (IS-IS) see a frame before an ingress filter does.
parallel_silent() {  # <0|1>
  tc qdisc add dev "wren$1" clsact
  tc filter add dev "wren$1" egress matchall action drop
  in_peer tc qdisc add dev "peer$1" clsact
  in_peer tc filter add dev "peer$1" egress matchall action drop
}

# The link in use fails, and the traffic has to move to the other one. A ping every
# 100 ms measures the outage; it goes to timing.txt. Both ends see a link that goes
# down, so a fast change can be the peer's merit: look at Wren's neighbour as well.
parallel_failover() {  # <phase> <wren|peer|silent> <seconds>
  local used other what f gap
  local -A log=() pid=()
  used="$(parallel_in_use)"
  other=$(( 1 - used ))
  for f in $FAMS; do
    log[$f]="$CASE_DIR/ping-$1-$f.log"
    stdbuf -oL ping -D -n -i 0.1 -I "${WREN_ADDR[$f]}" "${PEER_ADDR[$f]}" >"${log[$f]}" 2>&1 &
    pid[$f]=$!
  done
  sleep 1
  case "$2" in
    wren) what="link $used, in use, down at Wren"; ip link set "wren$used" down ;;
    peer) what="link $used, in use, down at the peer"; in_peer ip link set "peer$used" down ;;
    silent) what="link $used, in use, silently broken"; parallel_silent "$used" ;;
  esac
  if [[ "$2" != silent ]]; then
    check_within 5 "$1-adj" "$what: Wren drops the neighbour on it, without waiting for the hold time" \
      not out_has "dev wren$used .*state (Full|Up)" wren_cli show "$IGP" neighbors
    wren_cli show "$IGP" neighbors >"$CASE_DIR/$1-neighbors.txt"
  fi
  check_within "$3" "$1" "$what: both sides use the other one only" parallel_uses "$other"
  sleep 1
  for f in $FAMS; do
    kill "${pid[$f]}"
    wait "${pid[$f]}" 2>/dev/null || true
    gap="$(parallel_gap "${log[$f]}")"
    echo "$1-outage$f=${gap}ms" | tee -a "$CASE_DIR/timing.txt"
    check "$1-outage$f" "$what: traffic runs again within $3 s" test "$gap" -le $(( $3 * 1000 ))
  done
  igp_snapshot "$1"
  case "$2" in
    wren) ip link set "wren$used" up ;;
    peer) in_peer ip link set "peer$used" up ;;
  esac
}
# The longest time without an answer, up to now.
parallel_gap() {  # <log of ping -D>
  awk -F'[][]' -v now="$(date +%s.%N)" '
    / bytes from / { if (last && $2 - last > max) max = $2 - last; last = $2 }
    END { if (now - last > max) max = now - last; printf "%d\n", max * 1000 }' "$1"
}

# Both links are used, and each way to lose the one that carries the traffic.
parallel_case() {  # <seconds to converge> <seconds to notice a silent failure>
  require_within "$1" up "both adjacencies are complete and traffic runs" parallel_works
  parallel_both both 20
  parallel_failover down-wren wren 10
  require_within "$1" up-again "link back: both adjacencies are complete and traffic runs" parallel_works
  parallel_both both-again 20
  parallel_failover down-peer peer 10
  require_within "$1" up-last "link back: both adjacencies are complete and traffic runs" parallel_works
  parallel_both both-last 20
  parallel_failover silent silent "$2"
}
# OSPF only: on the link that carries the traffic, Wren's OSPF packets get lost and the
# peer's still arrive. Its Hellos keep Wren's dead interval from ending, but say that it
# does not hear Wren (1-Way). Both sides have to use the other link only, without a gap.
parallel_one_way_case() {  # <seconds to converge> <seconds after which the peer notices>
  local used other f="$FAMS" log="$CASE_DIR/ping-one-way.log" pid gap
  require_within "$1" up "both adjacencies are complete and traffic runs" parallel_works
  require_within 20 both "both sides use both links" parallel_stays both
  igp_snapshot both
  used="$(parallel_in_use)"
  other=$(( 1 - used ))
  stdbuf -oL ping -D -n -i 0.1 -I "${WREN_ADDR[$f]}" "${PEER_ADDR[$f]}" >"$log" 2>&1 &
  pid=$!
  nft add table inet interop
  nft add chain inet interop out '{ type filter hook output priority 0; }'
  nft add rule inet interop out oifname "wren$used" meta l4proto 89 drop
  check_within "$2" one-way "Wren's packets on link $used, in use, get lost: both sides use the other one only" \
    parallel_stays "$other"
  check one-way-adj "Wren is not Full on link $used any more" \
    not out_has "dev wren$used .*state Full" wren_cli show "$IGP" neighbors
  igp_snapshot one-way
  kill "$pid"
  wait "$pid" 2>/dev/null || true
  gap="$(parallel_gap "$log")"
  echo "one-way-outage$f=${gap}ms" | tee -a "$CASE_DIR/timing.txt"
  check one-way-outage "traffic ran all the time" test "$gap" -le 1000
  nft delete table inet interop
  check_within "$1" back "the packets arrive again: both sides use both links" parallel_stays both
  igp_snapshot back
}
# If that failed once, do not wait for it again.
parallel_both() {  # <id> <seconds>
  if grep -q '^FAIL both ' "$CHECKS"; then return 0; fi
  check_within "$2" "$1" "both sides use both links" parallel_stays both
  igp_snapshot "$1"
}
