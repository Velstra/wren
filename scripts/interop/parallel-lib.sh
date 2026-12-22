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

# Each link goes down once, at either end, and comes back.
parallel_case() {  # <seconds>
  require_within "$1" both "both sides use both links" parallel_stays both
  igp_snapshot both
  ip link set wren1 down
  check_within "$1" one-0 "second link down at Wren: both sides use the first one only" parallel_uses 0
  ip link set wren1 up
  require_within "$1" both-again "second link up: both sides use both links again" parallel_stays both
  in_peer ip link set "$PEER_IF" down
  check_within "$1" one-1 "first link down at the peer: both sides use the second one only" parallel_uses 1
  igp_snapshot one-1
  in_peer ip link set "$PEER_IF" up
  require_within "$1" both-last "first link up: both sides use both links again" parallel_stays both
  igp_snapshot both-last
}
