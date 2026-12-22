#!/usr/bin/env bash
# Multihop BFD (RFC 5883) smoke test. Self-contained, rootless.
#
# Topology: A and B have no link in common. Router R1 connects them, and R2 does as well
# with a worse metric:
#
#   A --10.1.0.0/24-- R1 --10.2.0.0/24-- B      metric 10
#   A --10.3.0.0/24-- R2 --10.4.0.0/24-- B      metric 20
#
# Three BGP sessions with a 180 s hold time run between loopback addresses, so only BFD
# can take one down quickly:
#   ibgp4  10.255.0.1  -- 10.255.0.2   nothing but `bfd = true`: multihop by itself
#   ibgp6  2001:db8::1 -- 2001:db8::2  with `bfd-min-ttl = 254`: one router at most
#   ebgp4  10.255.1.1  -- 10.255.1.2   with `ttl-security = 2`: the same limit from there
#
# Checked are:
#   1. all three come Up as multihop sessions, with the configured local address;
#   2. forged packets that say Down and carry A's discriminator do nothing if they come
#      from too far away, are sent to another address of A, come from another address, or
#      go to the port for single-hop; the same packet without a fault is the control;
#   3. the way over R1 fails and comes back: no session is lost;
#   4. a reload changes the limit of ibgp4 without starting it over, and leaves the others;
#   5. a reload takes BFD away from ibgp4: B is told so, and keeps the BGP session;
#   6. both ways fail: BFD goes Down and BGP with it, long before the hold time.
#
# With `vrf`, A has all of this in a VRF.
#
# Usage:  bash scripts/bfd-multihop-smoke.sh [vrf]
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="${WREN:-$REPO/target/debug/wren}"

if [[ "$WREN" == "$REPO/target/debug/wren" ]]; then
  echo "building wren (debug) ..."
  (cd "$REPO" && cargo build -p wren-daemon)
fi

VRF=""
[[ "${1:-}" == vrf ]] && VRF=blue

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# config OWN-LAST-DIGIT PEER-LAST-DIGIT EBGP-LOCAL-AS EBGP-REMOTE-AS [LINES-FOR-IBGP4]
config() {
  cat <<EOF
router-id = "10.255.0.$1"
[bfd.multihop]
min-tx = 300
min-rx = 300
[bgp]
enabled             = true
local-as            = 65001
hold-time           = 180
ebgp-require-policy = false
$([[ $1 == 2 || -z $VRF ]] || echo "vrf = \"$VRF\"")
[[bgp.neighbor]]
address       = "10.255.0.$2"
remote-as     = 65001
update-source = "10.255.0.$1"
${5:-bfd = true}
[[bgp.neighbor]]
address       = "2001:db8::$2"
remote-as     = 65001
update-source = "2001:db8::$1"
bfd           = true
bfd-min-ttl   = 254
[[bgp.neighbor]]
address       = "10.255.1.$2"
remote-as     = $4
local-as      = $3
update-source = "10.255.1.$1"
ttl-security  = 2
bfd           = true
EOF
  [[ $1 == 2 || -z $VRF ]] || printf '[[vrf]]\nname = "%s"\ntable = 100\n' "$VRF"
}
config 1 2 65001 65002 >"$WORK/a.toml"
config 2 1 65002 65001 >"$WORK/b.toml"
config 1 2 65001 65002 $'bfd = true\nbfd-min-ttl = 200' >"$WORK/a2.toml"
config 1 2 65001 65002 "bfd = false" >"$WORK/a3.toml"

# forge.py SRC DST TTL YOUR-DISCRIMINATOR [PORT]: ten Control packets with state Down.
cat >"$WORK/forge.py" <<'EOF'
import socket, struct, sys, time
src, dst, ttl, discr = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
port = int(sys.argv[5]) if len(sys.argv) > 5 else 4784
v6 = ":" in dst
s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
if v6:
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, ttl)
else:
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
s.bind((src, 0))
packet = struct.pack(">BBBBIIIII", 0x20, 1 << 6, 3, 24, 0x666, discr, 1000000, 300000, 0)
for _ in range(10):
    s.sendto(packet, (dst, port))
    time.sleep(0.02)
EOF

export WREN WORK VRF
smoke_ns --timeout 170 bash -c '
  set -e
  ip link set lo up
  for r in B R1 R2; do
    setsid unshare -n -- sleep 160 & declare "$r=$!"
  done
  sleep 0.3
  in_ns() { nsenter -t "$1" -n -- "${@:2}"; }
  # link NETNS-1 IF-1 NETNS-2 IF-2 SUBNET: the first end gets .1, the second .2
  link() {
    ip link add "$2" type veth peer name "$4"
    if [[ $1 != $$ ]]; then ip link set "$2" netns "$1"
    elif [[ -n $VRF ]]; then ip link set "$2" master "$VRF"; fi
    ip link set "$4" netns "$3"
    in_ns "$1" ip addr add "10.$5.0.1/24" dev "$2"
    in_ns "$1" ip addr add "2001:db8:$5::1/64" dev "$2" nodad
    in_ns "$3" ip addr add "10.$5.0.2/24" dev "$4"
    in_ns "$3" ip addr add "2001:db8:$5::2/64" dev "$4" nodad
    in_ns "$1" ip link set "$2" up; in_ns "$3" ip link set "$4" up
  }
  lo=lo; in_vrf=()
  if [[ -n $VRF ]]; then
    lo=$VRF; in_vrf=(vrf "$VRF")
    ip link add "$VRF" type vrf table 100; ip link set "$VRF" up
  fi
  link $$ a1 $R1 r1a 1; link $B b1 $R1 r1b 2
  link $$ a2 $R2 r2a 3; link $B b2 $R2 r2b 4
  # loopbacks NETNS LAST-DIGIT INTERFACE
  loopbacks() {
    in_ns "$1" ip link set lo up
    in_ns "$1" ip addr add "10.255.0.$2/32" dev "$3"
    in_ns "$1" ip addr add "10.255.1.$2/32" dev "$3"
    in_ns "$1" ip addr add "2001:db8::$2/128" dev "$3" nodad
  }
  loopbacks $$ 1 $lo; loopbacks $B 2 lo
  # route NETNS LAST-DIGIT SUBNET ROUTER-DIGIT METRIC
  route() {
    local table=(); [[ $1 == $$ ]] && table=("${in_vrf[@]}")
    for to in "10.255.0.$2" "10.255.1.$2"; do
      in_ns "$1" ip route replace "${table[@]}" "$to" via "10.$3.0.$4" metric "$5"
    done
    in_ns "$1" ip route replace "${table[@]}" "2001:db8::$2" via "2001:db8:$3::$4" metric "$5"
  }
  first() { route $$ 2 1 2 10; route $B 1 2 2 10; }
  second() { route $$ 2 3 2 20; route $B 1 4 2 20; }
  first; second
  in_ns $B ip route add 2001:db8:1::/64 via 2001:db8:2::2
  for r in "$R1 1 2" "$R2 3 4"; do
    read -r ns to_a to_b <<<"$r"
    in_ns "$ns" sysctl -wq net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
    route "$ns" 1 "$to_a" 1 10; route "$ns" 2 "$to_b" 1 10
  done

  cp "$WORK/a.toml" "$WORK/live.toml"
  in_ns $B "$WREN" --config "$WORK/b.toml" --backend kernel --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 &
  "$WREN" --config "$WORK/live.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
  A=$!

  wren_a() { "$WREN" --socket "$WORK/a.sock" "$@" 2>/dev/null || true; }
  bfd_up() { wren_a show bfd | grep -cE " Up .* multi " || true; }
  bgp_up() { wren_a show bgp neighbors | grep -c Established || true; }
  discrs() { wren_a show bfd | awk "NR > 1 && \$2 == \"Up\" { print \$1, \$3 }" | sort; }
  discr() { discrs | awk -v p="$1" "\$1 == p { print \$2 }"; }
  downs() { grep -cE "BFD detection time expired|BFD session state change.*\"Down\"[^\"]*\$" "$WORK/a.log" || true; }
  note() { echo "$1" >>"$WORK/result.txt"; }
  # settle NAME: wait for three sessions of each kind.
  settle() {
    for _ in $(seq 300); do [[ $(bfd_up)$(bgp_up) == 33 ]] && break; sleep 0.1; done
    note "$1=$(bfd_up)$(bgp_up)"
  }
  # forge NAME NETNS SRC DST TTL PEER [PORT] — the session falls or it does not.
  forge() {
    local before; before=$(downs)
    in_ns "$2" python3 "$WORK/forge.py" "$3" "$4" "$5" "$(discr "$6")" "${@:7}"
    sleep 0.3
    note "$1=$(( $(downs) > before ? 1 : 0 ))"
  }

  settle up
  wren_a show bfd | tee "$WORK/up.out"
  wren_a show metrics | grep wren_bfd >"$WORK/metrics.out" || true

  forge ttl4 $B 10.255.1.2 10.255.1.1 254 10.255.1.2
  forge ttl6 $B 2001:db8::2 2001:db8::1 254 2001:db8::2
  forge dst4 $B 10.255.0.2 10.255.1.1 255 10.255.0.2
  forge dst6 $B 2001:db8::2 2001:db8:1::1 255 2001:db8::2
  forge src4 $R1 10.1.0.2 10.255.0.1 255 10.255.0.2
  forge src6 $R1 2001:db8:1::2 2001:db8::1 255 2001:db8::2
  forge port $B 10.255.0.2 10.255.0.1 255 10.255.0.2 3784
  wren_a show bfd | tee "$WORK/forged.out"
  forge control4 $B 10.255.1.2 10.255.1.1 255 10.255.1.2
  forge control6 $B 2001:db8::2 2001:db8::1 255 2001:db8::2
  settle after

  before="$(discrs) $(downs)"
  ip link set a1 down; in_ns $B ip link set b1 down
  sleep 4
  note "reroute=$(bfd_up)$(bgp_up)"
  ip link set a1 up; in_ns $B ip link set b1 up
  # IPv6 addresses do not survive the interface going down.
  ip addr replace 2001:db8:1::1/64 dev a1 nodad
  in_ns $B ip addr replace 2001:db8:2::1/64 dev b1 nodad
  # A link that has just come up does not forward IPv6 for a second or two, and an ARP
  # request that is lost is sent again after a second only. Take the way back into use once
  # it works, as a routing protocol would.
  for to in 2001:db8:1::2 2001:db8:2::2 10.1.0.2 10.2.0.2; do
    ns=$$; from=(${VRF:+-I "$VRF"}); [[ $to == *:2::2 || $to == 10.2.* ]] && ns=$B from=()
    for _ in $(seq 50); do in_ns "$ns" ping -c 1 -W 1 "${from[@]}" "$to" >/dev/null 2>&1 && break; sleep 0.1; done
  done
  first
  sleep 4
  [[ "$(discrs) $(downs)" == "$before" ]] && note kept=1 || note kept=0

  cp "$WORK/a2.toml" "$WORK/live.toml"; kill -HUP $A
  sleep 1
  forge limit $B 10.255.0.2 10.255.0.1 200 10.255.0.2
  [[ "$(discrs) $(downs)" == "$before" ]] && note reload=1 || note reload=0
  forge limit-control $B 10.255.0.2 10.255.0.1 201 10.255.0.2
  settle limited

  cp "$WORK/a3.toml" "$WORK/live.toml"; kill -HUP $A
  sleep 2
  note "removed=$(bfd_up)$(bgp_up)"
  "$WREN" --socket "$WORK/b.sock" show bfd | tee "$WORK/told.out"
  cp "$WORK/a2.toml" "$WORK/live.toml"; kill -HUP $A
  settle again

  t0=$(smoke_now_ms)
  in_ns $R1 ip link set r1b down; in_ns $R2 ip link set r2b down
  ip link set a1 down
  for _ in $(seq 100); do [[ $(bgp_up) == 0 ]] && break; sleep 0.1; done
  note "cut=$(bfd_up)$(bgp_up)"
  echo $(( $(smoke_now_ms) - t0 )) >"$WORK/ms.txt"
  grep -c "multihop BFD without authentication" "$WORK/a.log" >"$WORK/warnings.txt" || true
  kill $B $R1 $R2 2>/dev/null || true
'

echo "=== checks ==="
ok=1
check() { if eval "$2"; then echo "OK: $1"; else echo "FAIL: $1"; ok=0; fi; }
has() { grep -qx "$1" "$WORK/result.txt"; }
check "three multihop sessions and their BGP sessions Up"   "has up=33"
check "each uses its update-source"                         "[[ \$(grep -cE ' multi +no +[0-9]+ +(10.255.0.1|10.255.1.1|2001:db8::1)\$' '$WORK/up.out') == 3 ]]"
check "show bfd has the limits"                             "[[ \$(grep -cE ' multi +no +254 +(10.255.1.1|2001:db8::1)\$' '$WORK/up.out') == 2 ]]"
check "the log warns about the two that are exposed"        "[[ \$(cat '$WORK/warnings.txt') == 2 ]]"
check "the metrics have them"                               "[[ \$(grep -cE '^wren_bfd_session_up.*hops=\"multi\"} 1\$' '$WORK/metrics.out') == 3 ]]"
check "too low a TTL leaves the IPv4 session alone"         "has ttl4=0"
check "too low a Hop Limit leaves the IPv6 session alone"   "has ttl6=0"
check "so does another local address"                       "has dst4=0 && has dst6=0"
check "so does another sender"                              "has src4=0 && has src6=0"
check "so does the port for single-hop"                     "has port=0"
check "show bfd counts them" \
  "grep -q 'discarded multihop packets: 20 below the minimum TTL, 20 to another local address' '$WORK/forged.out'"
check "the same packets without a fault count"              "has control4=1 && has control6=1"
check "the sessions come back after that"                   "has after=33"
check "another way takes over without losing a session"     "has reroute=33"
check "and so does the first one again"                     "has kept=1"
check "a reload sets a limit for the running session"       "has limit=0 && has limit-control=1"
check "and starts none over"                                "has reload=1"
check "without BFD, the BGP session goes on"                "has removed=23"
check "as the peer was told, not left to a timeout"         "grep -qE '^10.255.0.1 +Down .* neighbor-down ' '$WORK/told.out'"
check "all Up before the cut"                               "has limited=33 && has again=33"
check "BGP goes down with BFD ($(cat "$WORK/ms.txt") ms)"    "has cut=00 && [[ \$(cat '$WORK/ms.txt') -lt 5000 ]]"

[[ $ok -eq 1 ]] || { cat "$WORK/result.txt"; echo "--- A ---"; tail -60 "$WORK/a.log"; echo "--- B ---"; tail -20 "$WORK/b.log"; }
[[ $ok -eq 1 ]] && echo "BFD multihop smoke test: OK"
exit $(( ok == 1 ? 0 : 1 ))
