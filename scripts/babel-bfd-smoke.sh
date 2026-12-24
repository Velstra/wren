#!/usr/bin/env bash
# Babel with BFD (RFC 5880, 5882): BFD notices a neighbour that falls silent long before
# the missing Hellos do, and its session follows the interface. Rootless.
#
# Two routers on one link, BFD at 200 ms x 3. B is stopped with SIGSTOP: it falls silent,
# and the link stays up. Then A's interface is set down, and at last the link is deleted
# and created again with the same addresses: the session has to be a new one, on the new
# interface, and B is stopped once more to see that it works.
#
# Usage:  bash scripts/babel-bfd-smoke.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="$REPO/target/debug/wren"

if [[ ! -x "$WREN" ]]; then
  echo "building wren (debug) ..."
  (cd "$REPO" && cargo build -p wren-daemon)
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

config() { # config NODE LINK
  cat <<EOF
router-id = "10.0.0.$1"
[bfd]
min-tx = 200
min-rx = 200
detect-mult = 3
[babel]
enabled = true
interfaces = ["lan0", "$2"]
bfd = true
EOF
}
config 1 ab >"$WORK/1.toml"
config 2 ba >"$WORK/2.toml"

INNER="$WORK/inner.sh"
cat >"$INNER" <<'INNER'
set -euo pipefail
NET=10.99.2.0/24
# Without BFD a silent neighbour is given up after 3.5 Hello intervals of 4 s.
LIMIT=3
bad=0
pass() { echo "OK: $*"; }
fail() { echo "FAIL: $*"; bad=1; }
a() { "$WREN" --socket "$WORK/1.sock" "$@"; }
in_b() { nsenter -t "$BPID" -n "$@"; }
index() { ip -o link show ab | cut -d: -f1; }
sessions() { a show bfd | grep -c "^fe80:" || true; }
await() { # await WHAT SECONDS COMMAND...
  local what=$1 limit=$2 t0; shift 2
  t0=$(smoke_now_ms)
  while (($(smoke_now_ms) - t0 <= limit * 1000)); do
    if "$@"; then pass "$what after $(($(smoke_now_ms) - t0)) ms"; return; fi
    sleep 0.05
  done
  fail "$what: not within $limit s"
}
# One session, so none is left over from before, and it is up.
works() {
  ip route show "$NET" | grep -q "dev ab" && [[ $(sessions) == 1 ]] &&
    a show bfd | grep -qE "^$B_ADDR +Up "
}
gone() { ! ip route show "$NET" | grep -q . && [[ $(sessions) == 0 ]]; }
silent() { # silent WHEN — B falls silent and comes back
  kill -STOP "$B"
  await "$1: a silent neighbour is dropped" "$LIMIT" gone
  kill -CONT "$B"
  await "$1: it is back" 30 works
}
setup() { # setup NODE — common settings, in its namespace
  sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.accept_dad=0 \
    net.ipv6.conf.default.accept_dad=0
  ip link set lo up
  ip link add lan0 type dummy
  ip link set lan0 up
  ip addr add "10.99.$1.1/24" dev lan0
}
export -f setup
link() { # the same addresses each time
  ip link add ab address 02:00:00:00:00:01 type veth peer name ba address 02:00:00:00:00:02
  ip link set ba netns "$BPID"
  ip addr add 10.1.2.1/24 dev ab
  in_b ip addr add 10.1.2.2/24 dev ba
  ip link set ab up
  in_b ip link set ba up
}
B_ADDR=fe80::ff:fe00:2

unshare -n -- sleep 300 & BPID=$!
smoke_wait_netns "$BPID"
setup 1
in_b bash -c "setup 2"
link

export NO_COLOR=1 RUST_LOG=${RUST_LOG:-info}
"$WREN" -c "$WORK/1.toml" --backend kernel --socket "$WORK/1.sock" >"$WORK/1.log" 2>&1 &
nsenter -t "$BPID" -n "$WREN" -c "$WORK/2.toml" --backend kernel --socket "$WORK/2.sock" \
  >"$WORK/2.log" 2>&1 & B=$!

await "the route and the session are there" 30 works
silent "at first"
ip link set ab down
await "interface down: route and session are gone" "$LIMIT" gone
ip link set ab up
await "interface up: both are back" 30 works
before=$(index)
ip link del ab
await "interface deleted: route and session are gone" "$LIMIT" gone
link
if [[ $(index) == "$before" ]]; then fail "the same interface index"; fi
await "interface created again: both are back" 30 works
silent "on the new interface"

if ((bad)); then
  a show bfd || true
  a show babel neighbors || true
  ip route
  for node in 1 2; do echo "--- $node"; tail -n 60 "$WORK/$node.log"; done
fi
exit "$bad"
INNER

export WREN WORK
smoke_ns --timeout 200 bash "$INNER" || { echo "Babel BFD smoke test: FAIL"; exit 1; }
echo "Babel BFD smoke test: OK"
