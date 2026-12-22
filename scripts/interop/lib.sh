# shellcheck shell=bash
# Shared harness for the interoperability matrix (scripts/interop-matrix.sh).
#
# Every case script under scripts/interop/ sources this file. A case puts Wren in
# one network namespace and an independent routing implementation (FRR or BIRD) in
# another, joins them with a veth, and checks what Wren actually did with the
# peer's routes: its RIB (`wren show ...`), the Linux FIB in its namespace
# (`ip route`) and real packets forwarded across to a loopback the peer announces.
# A session that is merely Established proves nothing here.
#
# Rootless, like the scripts/*-smoke.sh convergence smokes: the whole case runs
# inside `unshare -Urnm --pid --fork`, i.e. its own user, network, mount and PID
# namespaces. The PID namespace is the cleanup guarantee — when the case's shell
# (PID 1 in there) exits, the kernel kills every daemon, capture and `sleep` it
# started, so nothing outlives a case, not even one killed by a timeout. The mount
# namespace gives FRR the `frr` user it insists on and private /run and /var/lib
# directories without touching the host.
#
# The peers are pinned: FRR, BIRD and tcpdump come from one fixed nixpkgs revision
# (INTEROP_NIXPKGS_REV below) unless WREN_INTEROP_FRR / WREN_INTEROP_BIRD /
# WREN_INTEROP_TCPDUMP name an installation prefix (or binary, for tcpdump) to use
# instead. Whatever is used is recorded in the evidence directory's versions.txt.
#
# Exit status of a case: 0 PASS, 1 FAIL, 77 SKIP (could not run — never a pass),
# 78 N/A (the case does not apply to this peer by design), 79 XFAIL (a known Wren
# interop defect reproduced exactly as documented; see interop_known_fail).

INTEROP_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$INTEROP_LIB_DIR/../.." && pwd)"

# nixos-26.11 as of 2026-12-15. Bumping it is a deliberate change: the versions
# below and in docs/src/interop.md move with it.
INTEROP_NIXPKGS_REV="${INTEROP_NIXPKGS_REV:-93e159b2eb4521db5e8710e175eec9cbbe4043c5}"
INTEROP_FLAKE="github:NixOS/nixpkgs/$INTEROP_NIXPKGS_REV"

EXIT_PASS=0
EXIT_FAIL=1
EXIT_SKIP=77
EXIT_NA=78
EXIT_XFAIL=79

# The link between the two namespaces. Wren's end is in the case's own namespace,
# the peer's end in a child namespace held open by a `sleep`.
WREN_IF=wren0
PEER_IF=peer0

say() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

# ---------------------------------------------------------------------------
# Outside the namespace: locate the pinned tools and the Wren binary.
# ---------------------------------------------------------------------------

# Print the store path of nixpkgs attribute $1 at the pinned revision, building or
# substituting it if needed. Fails (no output) if nix is unavailable.
nix_pinned() {
  command -v nix >/dev/null 2>&1 || return 1
  nix --extra-experimental-features 'nix-command flakes' build --no-link \
    --print-out-paths "$INTEROP_FLAKE#$1" 2>/dev/null | head -n1
}

# Resolve FRR, BIRD and tcpdump once and export them, so the runner pays for it a
# single time and every case it starts inherits the result. An empty value means
# "not available"; the case that needs it then reports SKIP with the reason.
interop_resolve_tools() {
  [[ -n "${INTEROP_TOOLS_RESOLVED:-}" ]] && return 0
  if [[ -z "${WREN_INTEROP_FRR:-}" ]]; then
    WREN_INTEROP_FRR="$(nix_pinned frr || true)"
  fi
  if [[ -z "${WREN_INTEROP_BIRD:-}" ]]; then
    WREN_INTEROP_BIRD="$(nix_pinned "${WREN_INTEROP_BIRD_ATTR:-bird3}" || true)"
  fi
  if [[ -z "${WREN_INTEROP_TCPDUMP:-}" ]]; then
    local t
    t="$(nix_pinned tcpdump || true)"
    if [[ -n "$t" && -x "$t/bin/tcpdump" ]]; then
      WREN_INTEROP_TCPDUMP="$t/bin/tcpdump"
    else
      WREN_INTEROP_TCPDUMP="$(command -v tcpdump || true)"
    fi
  fi
  INTEROP_TOOLS_RESOLVED=1
  export WREN_INTEROP_FRR WREN_INTEROP_BIRD WREN_INTEROP_TCPDUMP INTEROP_TOOLS_RESOLVED
}

# The Wren binary under test: $WREN if set (a CI or release build), else the
# debug build in this checkout, built on demand like the smokes do.
interop_resolve_wren() {
  if [[ -z "${WREN:-}" ]]; then
    WREN="$REPO/target/debug/wren"
    if [[ ! -x "$WREN" ]]; then
      say "building wren (debug) ..."
      (cd "$REPO" && cargo build -p wren-daemon) || return 1
    fi
  fi
  export WREN
}

# Where evidence goes. The runner sets WREN_INTEROP_OUT for the whole matrix; a
# case started by hand gets its own timestamped directory under target/.
interop_out_dir() {
  if [[ -z "${WREN_INTEROP_OUT:-}" ]]; then
    WREN_INTEROP_OUT="$REPO/target/interop/$(date +%Y%m%dT%H%M%S)"
  fi
  mkdir -p "$WREN_INTEROP_OUT"
  WREN_INTEROP_OUT="$(cd "$WREN_INTEROP_OUT" && pwd)"
  export WREN_INTEROP_OUT
}

# Entry point of every case script: `interop_main <case> "$@"`. Outside the
# namespace it validates the peer argument, resolves the tools, and re-executes the
# script inside fresh namespaces; inside, it sets up the case directory and
# returns so the script body runs.
interop_main() {
  CASE="$1"; shift
  PEER="${1:-}"
  case "$PEER" in
    frr|bird) ;;
    *) echo "usage: $0 frr|bird" >&2; exit 2 ;;
  esac
  if [[ -z "${INTEROP_IN_NS:-}" ]]; then
    interop_out_dir
    CASE_DIR="$WREN_INTEROP_OUT/$CASE/$PEER"
    rm -rf "$CASE_DIR"; mkdir -p "$CASE_DIR"
    interop_resolve_wren || { interop_result_file SKIP "the wren binary could not be built"; exit $EXIT_SKIP; }
    interop_resolve_tools
    if ! unshare -Urnm true 2>/dev/null; then
      interop_result_file SKIP "unprivileged user + network + mount namespaces are unavailable"
      exit $EXIT_SKIP
    fi
    # A case that hangs is killed after WREN_INTEROP_CASE_TIMEOUT seconds. unshare
    # ignores SIGTERM while it waits for its child, so it is the SIGKILL that ends
    # it — and with it, through --kill-child and the PID namespace, everything the
    # case started.
    local st limit="${WREN_INTEROP_CASE_TIMEOUT:-300}"
    set +e
    INTEROP_IN_NS=1 CASE_DIR="$CASE_DIR" \
      timeout --kill-after=5 "$limit" \
      unshare -Urnm --pid --fork --kill-child --mount-proc \
      bash "$0" "$PEER" 2>&1 | tee "$CASE_DIR/run.log"
    st=${PIPESTATUS[0]}
    set -e
    if [[ $st -eq 124 || $st -eq 137 ]]; then
      interop_result_file FAIL "timed out after ${limit}s (WREN_INTEROP_CASE_TIMEOUT)"
      st=$EXIT_FAIL
    elif [[ ! -s "$CASE_DIR/result" ]]; then
      interop_result_file FAIL "the case exited ($st) without recording a result"
      st=$EXIT_FAIL
    fi
    exit "$st"
  fi
  CASE_DIR="${CASE_DIR:?}"
  CHECKS="$CASE_DIR/checks.txt"
  : >"$CHECKS"
  INTEROP_FAILED=0
  INTEROP_XFAIL=""
  INTEROP_XFAIL_PROOF=()
  trap interop_on_exit EXIT
  interop_ns_init
}

interop_result_file() {  # <PASS|FAIL|SKIP|N/A|XFAIL> [reason]
  local status="$1"; shift
  if [[ $# -gt 0 ]]; then
    printf '%s\t%s\n' "$status" "$*" >"$CASE_DIR/result"
  else
    printf '%s\n' "$status" >"$CASE_DIR/result"
  fi
}

# ---------------------------------------------------------------------------
# Inside the namespace.
# ---------------------------------------------------------------------------

# Private /run and /var/lib (FRR's state directories, and a short path for every
# control socket — a Unix socket path must fit in 108 bytes, which an evidence
# directory under a deep checkout does not), and an `frr` user/group mapped to the
# only uid this user namespace has, 0.
interop_ns_init() {
  mount --make-rprivate /
  mount -t tmpfs tmpfs /run
  mount -t tmpfs tmpfs /var/lib
  mkdir -p /run/frr /var/lib/frr /run/wren
  if [[ "$PEER" == frr ]]; then mkdir -p "$CASE_DIR/frr"; fi
  cp /etc/passwd "$CASE_DIR/.passwd"; cp /etc/group "$CASE_DIR/.group"
  echo 'frr:x:0:0:FRR:/run/frr:/bin/false' >>"$CASE_DIR/.passwd"
  printf 'frr:x:0:\nfrrvty:x:0:frr\n' >>"$CASE_DIR/.group"
  mount --bind "$CASE_DIR/.passwd" /etc/passwd
  mount --bind "$CASE_DIR/.group" /etc/group
  ip link set lo up
  # Every address and route is the case's own doing: no router advertisements.
  sysctl -qw net.ipv6.conf.all.accept_ra=0 2>/dev/null || true
  sysctl -qw net.ipv6.conf.default.accept_ra=0 2>/dev/null || true
  sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 2>/dev/null || true
  WREN_SOCK=/run/wren/wren.sock
}

# Create a network namespace and put the PID that holds it into variable <name>.
interop_netns() {  # <name>
  unshare -n sleep infinity &
  local pid=$! mine
  mine="$(readlink /proc/self/ns/net)"
  for _ in $(seq 1 50); do
    [[ "$(readlink "/proc/$pid/ns/net" 2>/dev/null)" != "$mine" ]] && break
    sleep 0.05
  done
  printf -v "$1" %s "$pid"
}

# Create the peer's namespace and the veth between it and Wren's. The peer side
# gets `peer0`, Wren's side `wren0`; addressing is left to the case.
interop_topology() {
  interop_netns PEER_PID
  ip link add "$WREN_IF" type veth peer name "$PEER_IF"
  ip link set "$PEER_IF" netns "$PEER_PID"
  ip link set "$WREN_IF" up
  in_peer ip link set lo up
  in_peer ip link set "$PEER_IF" up
  in_peer sysctl -qw net.ipv6.conf.all.accept_ra=0 2>/dev/null || true
  in_peer sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 2>/dev/null || true
}

in_peer() { nsenter -t "$PEER_PID" -n -- "$@"; }

# Static link-local addresses on both ends, so a case can name them in config.
interop_linklocal() {  # <wren-ll> <peer-ll>
  ip -6 addr flush dev "$WREN_IF" scope link
  in_peer ip -6 addr flush dev "$PEER_IF" scope link
  ip -6 addr add "$1/64" dev "$WREN_IF" nodad
  in_peer ip -6 addr add "$2/64" dev "$PEER_IF" nodad
}

# ---------------------------------------------------------------------------
# Wren.
# ---------------------------------------------------------------------------

wren_start() {  # [config]  (default $CASE_DIR/wren.toml)
  local conf="${1:-$CASE_DIR/wren.toml}"
  "$WREN" --config "$conf" --backend kernel --socket "$WREN_SOCK" >>"$CASE_DIR/wren.log" 2>&1 &
  WREN_PID=$!
  wait_until 10 "wren control socket" test -S "$WREN_SOCK"
}

wren_stop() {
  [[ -n "${WREN_PID:-}" ]] || return 0
  kill "$WREN_PID" 2>/dev/null || true
  wait "$WREN_PID" 2>/dev/null || true
  WREN_PID=""
}

wren_cli() { "$WREN" --socket "$WREN_SOCK" "$@" 2>&1; }

# Reload the configuration. Wren refuses while it compares the kernel with its RIB
# ("busy; retry later"), so ask again.
wren_reload() { wait_until 10 "Wren takes the reload" wren_reload_once; }
wren_reload_once() { wren_cli reload >>"$CASE_DIR/wren-reload.txt"; }

# ---------------------------------------------------------------------------
# FRR (zebra + bgpd [+ bfdd]) in the peer namespace.
# ---------------------------------------------------------------------------

FRR_RUN=/run/frr
FRR_NAME=()   # (-N <name>) for a second instance, with FRR_RUN=/run/frr/<name>

frr_bin() { echo "$WREN_INTEROP_FRR/libexec/frr/$1"; }

# Start FRR from the integrated configuration $CASE_DIR/frr/frr.conf: the daemons
# start empty — mgmtd first (since FRR 10 it owns the VRF and interface
# configuration), then zebra (every other daemon learns interfaces and installs
# routes through it), then the rest — and `vtysh -f` applies the file to all of
# them, as `vtysh -b` does at boot.
frr_start() {  # daemons... (mgmtd and zebra are implied)
  touch "$CASE_DIR/frr/vtysh.conf"
  local d
  for d in mgmtd zebra "$@"; do
    frr_daemon "$d" || { say "FRR $d failed to start"; tail -5 "$CASE_DIR/frr/start.log"; return 1; }
    case "$d" in
      mgmtd) wait_until 10 "mgmtd" test -S "$FRR_RUN/mgmtd.vty" ;;
      zebra) wait_until 10 "zebra API socket" test -S "$FRR_RUN/zserv.api" ;;
      *) wait_until 10 "$d" test -S "$FRR_RUN/$d.vty" ;;
    esac
  done
  frr_apply
}

frr_daemon() {  # <daemon> [extra daemon arguments...]
  local d="$1"; shift
  in_peer "$(frr_bin "$d")" -d -u frr -g frr "${FRR_NAME[@]}" "$@" \
    -i "$FRR_RUN/$d.pid" -z "$FRR_RUN/zserv.api" \
    --vty_socket "$FRR_RUN" --log "file:$CASE_DIR/frr/$d.log" --log-level info \
    >>"$CASE_DIR/frr/start.log" 2>&1
}

# (Re)apply frr.conf to every running daemon.
frr_apply() {
  vtysh -f "$CASE_DIR/frr/frr.conf" >>"$CASE_DIR/frr/apply.log" 2>&1 \
    || { say "vtysh -f frr.conf failed"; tail -5 "$CASE_DIR/frr/apply.log"; return 1; }
}

frr_pid() { cat "$FRR_RUN/$1.pid" 2>/dev/null; }

frr_kill() {  # <daemon> [signal]
  local pid
  pid="$(frr_pid "$1")"
  [[ -n "$pid" ]] && kill "-${2:-TERM}" "$pid" 2>/dev/null
  for _ in $(seq 1 40); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  rm -f "$FRR_RUN/$1.pid"
}

# Restart one daemon and give it its configuration back.
frr_restart() {  # <daemon> [extra daemon arguments, e.g. -K for graceful restart]
  frr_daemon "$@"
  wait_until 10 "$1" test -S "$FRR_RUN/$1.vty"
  frr_apply
}

vtysh() {
  "$WREN_INTEROP_FRR/bin/vtysh" --vty_socket "$FRR_RUN" --config_dir "$CASE_DIR/frr" "$@" 2>&1
}

# Run configuration commands on the live FRR: `frr_conf "router bgp 65002" "no network ..."`.
frr_conf() {
  local args=(-c "configure terminal") c
  for c in "$@"; do args+=(-c "$c"); done
  vtysh "${args[@]}"
}

# ---------------------------------------------------------------------------
# BIRD in the peer namespace.
# ---------------------------------------------------------------------------

BIRD_CTL=/run/bird.ctl
BIRD_PIDFILE=/run/bird.pid

bird_start() {  # [extra bird arguments, e.g. -R for graceful-restart recovery]
  in_peer "$WREN_INTEROP_BIRD/bin/bird" "$@" -c "$CASE_DIR/bird.conf" -s "$BIRD_CTL" \
    -P "$BIRD_PIDFILE" >>"$CASE_DIR/bird.start.log" 2>&1 \
    || { say "BIRD failed to start"; cat "$CASE_DIR/bird.start.log"; return 1; }
  wait_until 10 "BIRD control socket" test -S "$BIRD_CTL"
}

bird_kill() {  # [signal]
  local pid
  pid="$(cat "$BIRD_PIDFILE" 2>/dev/null)"
  [[ -n "$pid" ]] && kill "-${1:-TERM}" "$pid" 2>/dev/null
  for _ in $(seq 1 40); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  rm -f "$BIRD_CTL"
}

birdc() { "$WREN_INTEROP_BIRD/bin/birdc" -s "$BIRD_CTL" "$@" 2>&1; }

# ---------------------------------------------------------------------------
# Packet capture: one PCAP per case, taken on Wren's end of the link.
# ---------------------------------------------------------------------------

pcap_start() {  # [interface]
  local ifc="${1:-$WREN_IF}"
  if [[ -z "${WREN_INTEROP_TCPDUMP:-}" || ! -x "$WREN_INTEROP_TCPDUMP" ]]; then
    echo "no tcpdump available (set WREN_INTEROP_TCPDUMP or install nix)" >"$CASE_DIR/capture.skipped"
    return 0
  fi
  "$WREN_INTEROP_TCPDUMP" -i "$ifc" -n -U -s 0 -w "$CASE_DIR/capture.pcap" \
    >"$CASE_DIR/capture.log" 2>&1 &
  PCAP_PID=$!
  if ! wait_until 5 "tcpdump listening" grep -q "listening on" "$CASE_DIR/capture.log"; then
    echo "tcpdump did not start: $(tr '\n' ' ' <"$CASE_DIR/capture.log")" >"$CASE_DIR/capture.skipped"
    PCAP_PID=""
  fi
}

pcap_stop() {
  [[ -n "${PCAP_PID:-}" ]] || return 0
  kill -INT "$PCAP_PID" 2>/dev/null || true
  wait "$PCAP_PID" 2>/dev/null || true
  PCAP_PID=""
}

# ---------------------------------------------------------------------------
# Waiting, checking, evidence.
# ---------------------------------------------------------------------------

# Poll a command until it succeeds or <seconds> pass. Quiet; returns its status.
wait_until() {  # <seconds> <description> <cmd...>
  local secs="$1" what="$2"; shift 2
  local deadline=$(( $(date +%s%N) / 1000000 + secs * 1000 ))
  while :; do
    "$@" >/dev/null 2>&1 && return 0
    (( $(date +%s%N) / 1000000 >= deadline )) && { say "timed out after ${secs}s waiting for: $what"; return 1; }
    sleep 0.25
  done
}

# Record one assertion. `check <id> <description> <cmd...>`: PASS if the command
# succeeds. Every check lands in checks.txt, which is the case's verdict.
check() {
  local id="$1" what="$2"; shift 2
  if "$@" >/dev/null 2>&1; then
    printf 'ok   %-28s %s\n' "$id" "$what" | tee -a "$CHECKS"
  else
    printf 'FAIL %-28s %s\n' "$id" "$what" | tee -a "$CHECKS"
    INTEROP_FAILED=1
  fi
}

# Like check, but waits up to <seconds> for the condition to become true. It counts
# as soon as it was true once: asking again could meet the next change of state.
check_within() {  # <seconds> <id> <description> <cmd...>
  local secs="$1"; shift
  local id="$1" what="$2"; shift 2
  if wait_until "$secs" "$what" "$@"; then check "$id" "$what" true; else check "$id" "$what" false; fi
}

# The inverse — the condition must still be false after <seconds> (an unauthorized
# prefix must not show up, not merely "not yet").
check_never() {  # <seconds> <id> <description> <cmd...>
  local secs="$1"; shift
  local id="$1" what="$2"; shift 2
  if wait_until "$secs" "$what" "$@" >/dev/null 2>&1; then
    printf 'FAIL %-28s %s\n' "$id" "$what" | tee -a "$CHECKS"
    INTEROP_FAILED=1
  else
    printf 'ok   %-28s %s\n' "$id" "$what" | tee -a "$CHECKS"
  fi
}

# Like check_within, but the rest of the case makes no sense without it: on failure
# the case takes a last snapshot and ends with its verdict here. The first broken
# step is then the only one reported, not everything that follows from it.
require_within() {  # <seconds> <id> <description> <cmd...>
  check_within "$@"
  if grep -q "^FAIL $2 " "$CHECKS"; then
    if declare -F igp_snapshot >/dev/null; then igp_snapshot failed; else snapshot failed; fi
    interop_finish
  fi
}

# Declare a known Wren interop defect: if checks fail, and none but the ones named
# here, the case reports XFAIL with <symptom> instead of FAIL. A command after the
# symptom has to succeed as well: it shows that the case failed in the documented way
# and not in another one.
# If every check passes, the case reports FAIL ("unexpectedly passed") so the
# stale declaration gets removed. WREN_INTEROP_STRICT=1 ignores declarations, to
# test a build that is meant to fix the defect.
interop_known_fail() {  # <"check-id [check-id...]"> <symptom> [cmd...]
  [[ -z "${WREN_INTEROP_STRICT:-}" ]] || return 0
  INTEROP_XFAIL="$1"
  INTEROP_XFAIL_SYMPTOM="$2"
  shift 2
  INTEROP_XFAIL_PROOF=("$@")
}

# Grep helpers usable as check commands.
not() { ! "$@"; }
has() { grep -Eq -- "$2" <<<"$1"; }                       # <text> <ERE>
out_has() { local o; o="$("${@:2}")"; grep -Eq -- "$1" <<<"$o"; }  # <ERE> <cmd...>

# Kernel routes in Wren's namespace.
wren_fib_has() { ip -"$1" route show "$2" | grep -q .; }  # <4|6> <prefix>

# Forwarding proof: a ping from Wren's loopback to the peer's. The reply only
# comes back if the peer also routes to Wren's loopback, so a PASS means both
# directions forward over the routes BGP installed.
ping_from() {  # <src> <dst>
  local fam=-4
  [[ "$2" == *:* ]] && fam=-6
  ping "$fam" -c 1 -W 1 -I "$1" "$2" >/dev/null 2>&1
}

# A snapshot of everything both sides know, written to snap-<phase>/.
snapshot() {  # <phase>
  local d="$CASE_DIR/snap-$1"
  mkdir -p "$d"
  wren_cli show bgp neighbors >"$d/wren-show-bgp-neighbors.txt"
  wren_cli show bgp >"$d/wren-show-bgp.txt"
  wren_cli show routes >"$d/wren-show-routes.txt"
  ip -4 route show >"$d/wren-ip-route.txt" 2>&1
  ip -6 route show >"$d/wren-ip6-route.txt" 2>&1
  if [[ "$PEER" == frr ]]; then
    vtysh -c "show bgp summary" >"$d/vtysh-show-bgp-summary.txt"
    vtysh -c "show bgp ipv4 unicast" >"$d/vtysh-show-bgp-ipv4.txt"
    vtysh -c "show bgp ipv6 unicast" >"$d/vtysh-show-bgp-ipv6.txt"
    vtysh -c "show bgp neighbors" >"$d/vtysh-show-bgp-neighbors.txt"
  else
    birdc show protocols all >"$d/birdc-show-protocols-all.txt"
    birdc show route all >"$d/birdc-show-route-all.txt"
  fi
  in_peer ip -4 route show >"$d/peer-ip-route.txt" 2>&1
  in_peer ip -6 route show >"$d/peer-ip6-route.txt" 2>&1
  for f in "${SNAPSHOT_EXTRA[@]}"; do
    "$f" "$d"
  done
}
SNAPSHOT_EXTRA=()

# Mark the case N/A or SKIP and stop.
interop_na() { interop_result_file "N/A" "$*"; INTEROP_DONE=1; exit $EXIT_NA; }
interop_skip() { interop_result_file SKIP "$*"; INTEROP_DONE=1; exit $EXIT_SKIP; }

interop_require_peer() {
  case "$PEER" in
    frr) [[ -n "${WREN_INTEROP_FRR:-}" && -x "$(frr_bin bgpd)" ]] \
           || interop_skip "FRR not available (no nix, and WREN_INTEROP_FRR is unset)" ;;
    bird) [[ -n "${WREN_INTEROP_BIRD:-}" && -x "$WREN_INTEROP_BIRD/bin/bird" ]] \
           || interop_skip "BIRD not available (no nix, and WREN_INTEROP_BIRD is unset)" ;;
  esac
}

# Decide the verdict from checks.txt.
interop_finish() {
  pcap_stop
  local failed_ids
  failed_ids="$(awk '$1 == "FAIL" {print $2}' "$CHECKS" | tr '\n' ' ')"
  if [[ ! -s "$CHECKS" ]]; then
    interop_result_file FAIL "no checks ran"
    INTEROP_DONE=1; exit $EXIT_FAIL
  fi
  if [[ -n "$INTEROP_XFAIL" ]]; then
    local id undeclared=""
    for id in $failed_ids; do
      [[ " $INTEROP_XFAIL " == *" $id "* ]] || undeclared+="$id "
    done
    if [[ -n "$failed_ids" && -z "$undeclared" ]]; then
      if (( ${#INTEROP_XFAIL_PROOF[@]} )) && ! "${INTEROP_XFAIL_PROOF[@]}" >/dev/null 2>&1; then
        interop_result_file FAIL "failed checks: ${failed_ids% }, but not in the documented way ($INTEROP_XFAIL_SYMPTOM)"
        INTEROP_DONE=1; exit $EXIT_FAIL
      fi
      interop_result_file XFAIL "$INTEROP_XFAIL_SYMPTOM"
      INTEROP_DONE=1; exit $EXIT_XFAIL
    elif [[ -z "$failed_ids" ]]; then
      interop_result_file FAIL "known failure '$INTEROP_XFAIL' unexpectedly passed — remove the declaration"
      INTEROP_DONE=1; exit $EXIT_FAIL
    fi
  fi
  if (( INTEROP_FAILED )); then
    interop_result_file FAIL "failed checks: ${failed_ids% }"
    INTEROP_DONE=1; exit $EXIT_FAIL
  fi
  interop_result_file PASS
  INTEROP_DONE=1; exit $EXIT_PASS
}

interop_on_exit() {
  local st=$?
  pcap_stop
  if [[ -z "${INTEROP_DONE:-}" ]]; then
    interop_result_file FAIL "the case aborted (status $st) before reaching a verdict — see run.log"
  fi
}
