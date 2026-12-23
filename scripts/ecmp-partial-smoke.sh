#!/usr/bin/env bash
# Partial ECMP smoke test — when one path of a multipath route becomes impossible, the
# others stay in use, and the full set returns with it. Self-contained, rootless: runs
# inside throwaway namespaces (`smoke_ns`) and never touches the host.
#
# Topology: R (AS 65000) has one link each to A, B and C, all in AS 65001. The three
# announce 10.99.0.0/24 and 2001:db8:99::/48 over an IPv4 session, and R installs both
# with three next hops (`multipath = 3`). As multihop sessions they do not depend on the
# links and end after the default hold time of 90 s only, so R's RIB holds three paths
# throughout; only the kernel's view changes.
#
# Checks, for both address families:
#   * the interface to B is deleted: the paths via A and C are there within 1 s, and an
#     IPv6 route, which Linux keeps, is never gone in between;
#   * the interface to A follows: C alone remains;
#   * A and B return: so do their paths, within 1 s;
#   * the interface to B goes down, which leaves a dead path in the kernel, and the one
#     to C is deleted: A alone remains, and the others return;
#   * `show routes` says how many of the paths are installed;
#   * a missing path causes no passes while nothing changes.
#
# Usage:  bash scripts/ecmp-partial-smoke.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="$REPO/target/debug/wren"

echo "building wren (debug) ..."
(cd "$REPO" && cargo build -p wren-daemon)

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

for n in 1 2 3; do
  cat >"$WORK/p$n.toml" <<EOF
router-id = "10.0.$n.1"
[bgp]
enabled             = true
local-as            = 65001
network             = ["10.99.0.0/24", "2001:db8:99::/48"]
next-hop6           = "2001:db8:$n::1"
ebgp-require-policy = false
[[bgp.neighbor]]
address   = "10.0.$n.2"
remote-as = 65000
passive   = true
ebgp-multihop = 2
EOF
done
cat >"$WORK/r.toml" <<EOF
router-id = "10.0.1.2"
[bgp]
enabled             = true
local-as            = 65000
multipath           = 3
ebgp-require-policy = false
[[bgp.neighbor]]
address   = "10.0.1.1"
remote-as = 65001
ebgp-multihop = 2
[[bgp.neighbor]]
address   = "10.0.2.1"
remote-as = 65001
ebgp-multihop = 2
[[bgp.neighbor]]
address   = "10.0.3.1"
remote-as = 65001
ebgp-multihop = 2
EOF

cat >"$WORK/inner.sh" <<'EOF'
set -euo pipefail
LIMIT_MS=1000
bad=0
pass() { echo "OK: $*"; }
fail() { echo "FAIL: $*"; bad=1; }
wren() { "$WREN" --socket "$WORK/r.sock" "$@"; }
passes() { grep -c "forwarding-plane pass" "$WORK/r.log" || true; }

paths4() { { ip -4 route show 10.99.0.0/24 proto bgp | grep -o "dev v[123]" | cut -c6 | sort || true; } | tr -d '\n'; }
paths6() { { ip -6 route show 2001:db8:99::/48 proto bgp | grep -o "dev v[123]" | cut -c6 | sort || true; } | tr -d '\n'; }
# paths WHAT SINCE_MS WANT [LIMIT_MS] — both families use exactly the links in WANT.
paths() {
  local limit="${4:-$LIMIT_MS}" fam have took
  for fam in 4 6; do
    for _ in $(seq 1 2000); do
      have=$(paths$fam)
      [[ "$have" == "$3" ]] && break
      sleep 0.01
    done
    took=$(($(smoke_now_ms) - $2))
    if [[ "$have" != "$3" ]]; then fail "$1: IPv$fam uses links '$have', not '$3'"
    elif ((took <= limit)); then pass "$1: IPv$fam uses links $3 after $took ms"
    else fail "$1: IPv$fam uses links $3 only after $took ms (limit $limit)"; fi
  done
}
shown() { # shown WHAT — how `show routes` ends for both prefixes
  local out=""
  for _ in $(seq 1 100); do
    out=$(wren show routes bgp || true)
    [[ $(grep -c -- "$1\$" <<<"$out") == 2 ]] && { pass "show routes: ${1#* metric * }"; return; }
    sleep 0.01
  done
  fail "show routes does not say '$1'"; echo "$out"
}
link() { # link N — create the link to peer N, on both ends
  ip link add name "v$1" type veth peer name "p$1"
  ip link set "p$1" netns "${ns[$1]}"
  ip addr add "10.0.$1.2/24" dev "v$1"; ip addr add "2001:db8:$1::2/64" dev "v$1" nodad
  nsenter -t "${ns[$1]}" -n ip addr add "10.0.$1.1/24" dev "p$1"
  nsenter -t "${ns[$1]}" -n ip addr add "2001:db8:$1::1/64" dev "p$1" nodad
  nsenter -t "${ns[$1]}" -n ip link set "p$1" up
  ip link set "v$1" up
}

ip link set lo up
declare -A ns
for n in 1 2 3; do
  setsid unshare -n -- sleep 300 & ns[$n]=$!
done
sleep 0.5
for n in 1 2 3; do
  link "$n"
  nsenter -t "${ns[$n]}" -n "$WREN" --config "$WORK/p$n.toml" --backend memory --socket "$WORK/p$n.sock" >"$WORK/p$n.log" 2>&1 &
done
NO_COLOR=1 RUST_LOG=info,wren::router=debug \
  "$WREN" --config "$WORK/r.toml" --backend kernel --socket "$WORK/r.sock" >"$WORK/r.log" 2>&1 &
paths "start" "$(smoke_now_ms)" 123 60000
sleep 1

echo "=== the interface to B is deleted ==="
ip -6 monitor route >"$WORK/mon6" & mon=$!
sleep 0.2
( while :; do [[ -n "$(paths6)" ]] || echo gone; done >"$WORK/gap6" ) & gap=$!
t0=$(smoke_now_ms); ip link del v2
paths "B gone" "$t0" 13
sleep 0.5
kill "$gap" "$mon"
if [[ -s "$WORK/gap6" ]]; then fail "the IPv6 route was gone for a moment"; cat "$WORK/mon6"
else pass "the IPv6 route was never gone"; fi
shown "metric [0-9]* installed 2/3 (.*)"
wren show reload | grep -qx "state degraded" || fail "the state is not degraded"
sleep 1.5
p0=$(passes); sleep 5; p1=$(passes)
# The periodic pass may fall into the window once.
if ((p1 - p0 <= 1)); then pass "no passes while nothing changes ($((p1 - p0)) in 5 s)"
else fail "$((p1 - p0)) passes in 5 s with nothing changing"; fi
[[ "$(paths4) $(paths6)" == "13 13" ]] || fail "the remaining paths did not last"

echo "=== the interface to A follows ==="
t0=$(smoke_now_ms); ip link del v1
paths "A gone" "$t0" 3
shown "metric [0-9]* installed 1/3 (.*)"

echo "=== B returns, then A ==="
link 2; t0=$(smoke_now_ms)
paths "B back" "$t0" 23
link 1; t0=$(smoke_now_ms)
paths "A back" "$t0" 123
shown "metric [0-9]*"
for _ in $(seq 1 100); do wren show reload | grep -qx "state converged" && break; sleep 0.01; done
wren show reload | grep -qx "state converged" || fail "the state is not converged"

echo "=== one interface is down, another one is deleted ==="
# Linux keeps the path over an interface that is down and marks it dead. It must not
# stay in the way once the route has to be written again.
ip link set v2 down; sleep 0.5
t0=$(smoke_now_ms); ip link del v3
paths "B down, C gone" "$t0" 1
ip link set v2 up; ip addr add 2001:db8:2::2/64 dev v2 nodad; t0=$(smoke_now_ms)
paths "B up" "$t0" 12
link 3; t0=$(smoke_now_ms)
paths "C back" "$t0" 123

n=$(grep -c "WARN wren::router" "$WORK/r.log" || true)
# Two routes, at most one warning a minute each.
if ((n >= 2 && n <= 4)); then pass "$n warnings"; else fail "$n warnings"; fi
exit "$bad"
EOF

export WREN WORK
rc=0
smoke_ns --timeout 240 bash "$WORK/inner.sh" || rc=$?
if [[ $rc -ne 0 ]]; then echo '--- daemon log ---'; tail -n 100 "$WORK/r.log" || true; exit 1; fi
echo "partial ECMP smoke test: OK"
