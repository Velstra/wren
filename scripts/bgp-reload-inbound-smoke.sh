#!/usr/bin/env bash
# BGP connections from neighbours that a reload adds or removes. Fully self-contained and
# rootless; bgp-hot-reload-smoke.sh is the counterpart for the neighbours wren dials.
#
# A (AS 65001) is passive: every connection comes from B (AS 65002), which keeps dialling.
# B announces 10.20.0.0/24 and A 10.10.0.0/24.
#
#   phase 1: B is a neighbour with filters that reject everything. The session is up and
#            no route crosses it.
#   phase 2: A is reloaded without B. B is refused: no session and no route, on either
#            side, although B dials all the time.
#   phase 3: A is reloaded with B, now with a password and without filters; B is restarted
#            with the same password. The session comes up and the routes cross it.
#   phase 4: A is reloaded without B and then with B without a password; B is restarted
#            without one. The session comes up again.
#
# Usage:  bash scripts/bgp-reload-inbound-smoke.sh
#   WREN=path   the binary to test (default: the debug build)
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="${WREN:-$REPO/target/debug/wren}"

if [[ ! -x "$WREN" ]]; then
  echo "building wren (debug) ..."
  (cd "$REPO" && cargo build -p wren-daemon)
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cat >"$WORK/none.toml" <<EOT
router-id = "10.0.0.1"
[[filter]]
name    = "nothing"
default = "reject"
[bgp]
enabled             = true
local-as            = 65001
network             = ["10.10.0.0/24"]
ebgp-require-policy = false
EOT
neighbor=$'[[bgp.neighbor]]\naddress   = "10.0.0.2"\nremote-as = 65002\npassive   = true\n'
{ cat "$WORK/none.toml"; printf '%simport = "nothing"\nexport = "nothing"\n' "$neighbor"; } >"$WORK/filtered.toml"
{ cat "$WORK/none.toml"; printf '%spassword = "secret"\n' "$neighbor"; } >"$WORK/password.toml"
{ cat "$WORK/none.toml"; printf '%s' "$neighbor"; } >"$WORK/plain.toml"

cat >"$WORK/b-plain.toml" <<EOT
router-id = "10.0.0.2"
[bgp]
enabled             = true
local-as            = 65002
network             = ["10.20.0.0/24"]
ebgp-require-policy = false
[[bgp.neighbor]]
address   = "10.0.0.1"
remote-as = 65001
EOT
{ cat "$WORK/b-plain.toml"; echo 'password = "secret"'; } >"$WORK/b-password.toml"
cp "$WORK/filtered.toml" "$WORK/a.toml"

export WREN WORK
smoke_ns --timeout 150 bash -c '
  set -e
  ip link set lo up
  setsid unshare -n -- sleep 140 & BNS=$!
  sleep 0.3
  ip link add veth0 type veth peer name veth1
  ip link set veth1 netns $BNS
  ip addr add 10.0.0.1/24 dev veth0; ip link set veth0 up
  nsenter -t $BNS -n ip addr add 10.0.0.2/24 dev veth1
  nsenter -t $BNS -n ip link set veth1 up

  fail() {
    echo "FAIL: $1"
    echo "--- A log ---"; tail -20 "$WORK/a.log"
    echo "--- B log ---"; tail -20 "$WORK/b.log"
    exit 1
  }
  a() { "$WREN" --socket "$WORK/a.sock" "$@"; }
  b() { "$WREN" --socket "$WORK/b.sock" "$@"; }
  start_b() {
    if [[ -n "${BPID:-}" ]]; then kill $BPID; wait $BPID || true; fi
    nsenter -t $BNS -n "$WREN" --config "$WORK/$1" --backend kernel --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 & BPID=$!
  }
  reload_a() { cp "$WORK/$1" "$WORK/a.toml"; kill -HUP $APID; sleep 1; }
  up() { a show bgp neighbors | grep -q "10.0.0.2 AS 65002 Established"; }
  await() { # $1 = what is missing if it does not come, the rest = the command
    local what="$1"; shift
    for _ in $(seq 60); do if "$@"; then return; fi; sleep 0.5; done
    fail "$what"
  }
  routes_cross() {
    a show routes | grep -q "10.20.0.0/24.*proto bgp" && b show routes | grep -q "10.10.0.0/24.*proto bgp"
  }
  no_route() {
    if a show routes | grep -q "10.20.0.0/24"; then fail "$1: A has the route of B"; fi
    if b show routes | grep -q "10.10.0.0/24"; then fail "$1: B has the route of A"; fi
  }

  "$WREN" --config "$WORK/a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 & APID=$!
  start_b b-plain.toml
  await "phase 1: no session" up
  sleep 2
  no_route "phase 1"
  echo "ok: phase 1: a session, and no route through the filters"

  reload_a none.toml
  # B dials every few seconds.
  for _ in $(seq 15); do
    if b show bgp neighbors | grep -q Established; then fail "phase 2: B has a session with A"; fi
    no_route "phase 2"
    sleep 1
  done
  echo "ok: phase 2: a removed neighbour gets no session"

  reload_a password.toml
  start_b b-password.toml
  await "phase 3: no session" up
  await "phase 3: the routes do not arrive" routes_cross
  echo "ok: phase 3: an added neighbour connects, with a password"

  reload_a none.toml
  reload_a plain.toml
  start_b b-plain.toml
  await "phase 4: no session" up
  await "phase 4: the routes do not arrive" routes_cross
  echo "ok: phase 4: and without a password when it is added again"
  kill $APID $BPID $BNS 2>/dev/null || true
'
echo "bgp-reload-inbound smoke test: OK"
