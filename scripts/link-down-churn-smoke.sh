#!/usr/bin/env bash
# Link down smoke test for a host with many containers — the protocols start and notice a
# link failure although other programs create and delete links all the time, so that the kernel
# interrupts every listing of the links and addresses. Self-contained, rootless: runs
# inside a throwaway namespace (`smoke_ns`) and never touches the host.
#
# Checks, with 2000 links and four programs creating and deleting pairs of them:
#   * RIP, OSPFv2, OSPFv3 and IS-IS are running on lan0 within 10 seconds;
#   * they give lan0 up within a second each time that loses its carrier;
#   * the BFD session of the BGP neighbour comes up within 10 seconds;
#   * BGP ends the session over wan0 within a second each time that does;
#   * `show bgp`, which BGP's central task answers, never takes longer than a second;
#   * the log says once, not over and over, that the links cannot be listed.
#
# Usage:  bash scripts/link-down-churn-smoke.sh [LINKS [PROGRAMS]]
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="$REPO/target/debug/wren"

if [[ ! -x "$WREN" ]]; then
  echo "building wren (debug) ..."
  (cd "$REPO" && cargo build -p wren-daemon)
fi

LINKS=${1:-2000}
PROGRAMS=${2:-4}
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

config() { # config AS PEER_AS — on standard output
  printf 'router-id = "10.0.0.%s"\n[bgp]\nenabled = true\nlocal-as = 6500%s\n' "$1" "$1"
  printf 'ebgp-require-policy = false\nnetwork = ["198.51.%s.0/24"]\n' "$1"
  printf '[[bgp.neighbor]]\naddress = "10.1.2.%s"\nremote-as = 6500%s\nbfd = true\n' "$2" "$2"
}
config 1 2 >"$WORK/a.toml"
for p in rip ospf ospf3 isis; do
  printf '[%s]\nenabled = true\ninterfaces = ["lan0"]\n' "$p" >>"$WORK/a.toml"
done
config 2 1 >"$WORK/b.toml"
seq "$LINKS" | sed 's/.*/link add d& type dummy/' >"$WORK/links"

cat >"$WORK/inner.sh" <<'INNER'
set -euo pipefail
bad=0
pass() { echo "OK: $*"; }
fail() { echo "FAIL: $*"; bad=1; }
await() { # await SECONDS COMMAND...
  local limit=$1 t0; shift
  t0=$(smoke_now_ms)
  until "$@"; do
    (($(smoke_now_ms) - t0 < limit * 1000)) || return 1
    sleep 0.02
  done
}
count() { grep -c "$1" "$WORK/a.log" || true; }
each() { # each N MESSAGE... — whether every one of them is in the log at least N times for lan0
  local n=$1 message; shift
  for message in "$@"; do
    if (($(count ": $message interface=lan0") < n)); then missing=$message; return 1; fi
  done
}
given_up() { each "$1" "RIP lets go of the interface" "OSPF lets go of the interface" \
  "OSPFv3 lets go of the interface" "IS-IS lets go of the interface"; }
running() { each "$1" "RIP listening on 224.0.0.9:520" "OSPF up (proto 89)" \
  "OSPFv3 up (proto 89)" "IS-IS listening (802.2 LLC)"; }
in_b() { nsenter -t "$BPID" -n "$@"; }
sessions() { (($(count "BGP session established") >= $1)); }
lost() { (($(count "peer's link went down") >= $1)); }
bfd_up() { "$WREN" --socket "$WORK/a.sock" show bfd 2>/dev/null | grep -q '^10\.1\.2\.2 .* Up '; }
slowest() { # the longest time in ms that `show bgp` took, in the file "slowest"
  local t0 took max=0
  while :; do
    t0=$(smoke_now_ms)
    "$WREN" --socket "$WORK/a.sock" show bgp >/dev/null 2>&1 || true
    took=$(($(smoke_now_ms) - t0))
    if ((took > max)); then max=$took; fi
    echo "$max" >"$WORK/slowest.new"
    mv "$WORK/slowest.new" "$WORK/slowest"
    sleep 0.05
  done
}
churn() { # churn NUMBER
  while :; do
    ip link add "v$1" type veth peer name "w$1"
    ip link set "v$1" up
    ip link del "v$1"
  done
}

ip link set lo up
ip -batch "$WORK/links"
ip link add lan0 type veth peer name lan0p
ip addr add 10.0.2.1/24 dev lan0
ip link set lan0p up
ip link set lan0 up
unshare -n -- sleep 300 & BPID=$!
smoke_wait_netns "$BPID"
ip link add wan0 type veth peer name wan0 netns "$BPID"
ip addr add 10.1.2.1/24 dev wan0
ip link set wan0 up
in_b ip addr add 10.1.2.2/24 dev wan0
in_b ip link set wan0 up
in_b "$WREN" -c "$WORK/b.toml" --backend kernel --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 &
for i in $(seq "$PROGRAMS"); do churn "$i" 2>/dev/null & done
sleep 1

t0=$(smoke_now_ms)
NO_COLOR=1 RUST_LOG=${RUST_LOG:-info} "$WREN" -c "$WORK/a.toml" --backend kernel \
  --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
if await 10 running 1; then pass "all run on lan0 after $(($(smoke_now_ms) - t0)) ms"
else fail "not on lan0: $missing"; fi
for i in 1 2 3; do
  sleep 1
  t0=$(smoke_now_ms)
  ip link set lan0p down
  if await 1 given_up "$i"; then pass "all gave lan0 up after $(($(smoke_now_ms) - t0)) ms"
  else fail "lan0 stays: $missing"; fi
  ip link set lan0p up
  # A link that keeps going down is held back for a few seconds.
  await 15 running $((i + 1)) || fail "not back on lan0: $missing"
done
if await 30 sessions 1; then pass "the BGP session is established"
else fail "no BGP session"; fi
if await 10 bfd_up; then pass "the BFD session is up"
else fail "no BFD session"; fi
sleep 1
echo 0 >"$WORK/slowest"
slowest & SLOWEST=$!
for i in 1 2 3; do
  sleep 1
  losses=$(count "peer's link went down")
  before=$(count "BGP session established")
  t0=$(smoke_now_ms)
  in_b ip link set wan0 down
  if await 1 lost $((losses + 1)); then pass "BGP ended the session after $(($(smoke_now_ms) - t0)) ms"
  else fail "BGP keeps the session"; fi
  in_b ip link set wan0 up
  await 60 sessions $((before + 1)) || fail "the BGP session does not return"
done
kill "$SLOWEST"
if (($(cat "$WORK/slowest") <= 1000)); then pass "show bgp took at most $(cat "$WORK/slowest") ms"
else fail "show bgp took $(cat "$WORK/slowest") ms"; fi
warnings=$(count "links change too often")
if ((warnings <= 1)); then pass "$warnings warning about the listing"
else fail "$warnings warnings about the listing"; fi
if ((bad)); then tail -n 30 "$WORK/a.log" | cut -c1-300; fi
exit "$bad"
INNER

export WREN WORK PROGRAMS
smoke_ns --timeout 240 bash "$WORK/inner.sh" || { echo "link down among changing links smoke test: FAIL"; exit 1; }
echo "link down among changing links smoke test: OK"
