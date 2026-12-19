# Wire-decoder fuzzing

Standalone cargo-fuzz workspace for the protocol decoders. It is separate from
the root workspace's stable-Rust tests and is built with the nightly pinned in
[rust-toolchain.toml](rust-toolchain.toml). CI fuzzes every target on every
push and pull request, and for longer every night
([.github/workflows/fuzz.yml](../.github/workflows/fuzz.yml)).

## Targets

[Cargo.toml](Cargo.toml) is the list: every `[[bin]]` there is built, replayed
and fuzzed, and CI fails if a `fuzz_targets/*.rs` has no `[[bin]]`. Keep this
table in step with it (`fuzz/ci.sh targets` warns about a missing row).

| Target | Decoder |
|---|---|
| `babel_packet` | `wren_babel::Packet::decode` |
| `bfd_control` | `wren_bfd::ControlPacket::decode` |
| `bgp_message` | `wren_bgp::message::Message::decode`; the first byte picks 2- or 4-octet ASNs |
| `bgp_rtr` | `wren_bgp::rtr::Pdu::decode` (RPKI-to-Router) |
| `evpn_nlri` | `wren_bgp::evpn` NLRI decode, and re-encode of what decodes |
| `flowspec_nlri` | `wren_bgp::flowspec::FlowSpec::decode`, `decode_nlris` |
| `igmp_wire` | `wren_igmp::wire::Message::decode` |
| `isis_pdu` | `wren_isis::pdu::Pdu::decode` |
| `isis_spb` | `wren_isis::tlv` MT TLVs 143/144/222/229 with the RFC 6329 SPB sub-TLVs; asserts a byte-exact re-encode |
| `link_state` | `wren_bgp::link_state` NLRI and BGP-LS attribute decode |
| `mld_wire` | `wren_igmp::mld::Message::decode` |
| `ospf_packet` | `wren_ospf::packet::Packet::decode` |
| `ospfv3_packet` | `wren_ospfv3::packet::Packet::decode` |
| `pim_wire` | `wren_pim::wire::Message::decode` |
| `sr_policy` | `wren_bgp::sr_policy` NLRI (AFI 1 and 2) and tunnel-encapsulation decode |
| `vpn_nlri` | `wren_bgp::vpn` NLRI and next-hop decode, and re-encode |
| `vrrp_advertisement` | `wren_vrrp::Advertisement::decode`; the first byte picks IPv4 or IPv6 |

## Running it

With rustup, from the repository root:

```sh
rustup toolchain install "$(fuzz/ci.sh toolchain)"
cargo install cargo-fuzz --locked --version 0.13.2

fuzz/ci.sh all 60              # what CI does: build, run every target 60 s, report
fuzz/ci.sh run bgp_message 300 # one target (after a build)
fuzz/ci.sh replay              # only the committed seeds and regressions
```

`fuzz/ci.sh` without arguments lists its commands. Plain cargo-fuzz works as
well; inside `fuzz/` the pinned nightly is picked up on its own:

```sh
cargo +"$(fuzz/ci.sh toolchain)" fuzz run bgp_message -- -max_total_time=60
cargo +"$(fuzz/ci.sh toolchain)" check --manifest-path fuzz/Cargo.toml
```

Inputs and outputs, all under `fuzz/`:

| Path | What | In git |
|---|---|---|
| `corpus/<target>/` | hand-made seeds, including the C1 overlong BGP length case | yes |
| `regressions/<target>/` | reproducers of past crashes | yes |
| `ci-corpus/<target>/` | the corpus fuzzing grows; CI keeps it between runs | no |
| `artifacts/<target>/` | libFuzzer's crash, timeout, OOM and leak reproducers | no |
| `ci-results/` | one result line and the libFuzzer log per target | no |

## In CI

| | push to main, pull request | nightly (03:30 UTC) and manual |
|---|---|---|
| fuzzing per target | 45 s | 15 min (manual: 1 to 30 min) |
| job limit per target | 10 min | 45 min |
| corpus | restored, not saved | restored, merged (`-merge=1`), saved |

The `build fuzz targets` job builds all targets once (ASan, debug assertions and
overflow checks, `-D warnings`) and hands the binaries to one `fuzz <target>`
job per target. Each of those replays the target's committed seeds and
regressions one file at a time, then fuzzes, starting from the newest cached
corpus (cache key `fuzz-corpus-v1-<target>-<run>`). `fuzz report` puts every
target in one table, with runs, exec/s, coverage and corpus size, in the run
summary; it is the check to require.

A run fails if:

- the target list is empty, or a `fuzz_targets/*.rs` is not in `Cargo.toml`;
- a target does not build (each one is named);
- a committed seed or regression input fails;
- fuzzing finds a crash, a hang (one input over 10 s), an OOM (over 2 GB) or a leak;
- a run ends without libFuzzer's `Done N runs in S second(s)`: killed,
  interrupted or never started. A target with no result at all (its job was
  cancelled or timed out) fails the report too.

## When a target fails

The run uploads `fuzz-reproducers-<target>`: the reproducer, a minimized copy
(`minimized-crash-…`, for crashes) and the libFuzzer log. To reproduce:

```sh
fuzz/ci.sh build
fuzz/target/x86_64-unknown-linux-gnu/release/<target> path/to/reproducer
```

Keep the reproducer until the fix lands, then, in the change that fixes the
decoder:

1. commit the (minimized) reproducer as `regressions/<target>/<what-it-is>`,
   named for the bug rather than its hash, so every later run replays it;
2. add a unit test in the decoder's crate that decodes the same bytes, so the
   stable `cargo test` keeps the fix too.

A reproducer committed ahead of its fix turns every fuzz run red.

## Bumping the nightly

Change the date in [rust-toolchain.toml](rust-toolchain.toml) in a commit of its
own and let the pull request's fuzz run prove it. The workflow and `fuzz/ci.sh`
read it from there. cargo-fuzz is pinned in the workflow (`CARGO_FUZZ_VERSION`).
