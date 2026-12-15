# Contributing to Wren

Thanks for your interest in Wren — a small, RFC-correct routing daemon in Rust.
Bug reports, fixes, protocol refinements and documentation are all welcome.

## Licensing of contributions

Wren uses an **open-core split** (see [the License section](README.md#license)):

- `wren-core` is **Apache-2.0**;
- the daemon and every other crate are **GPL-2.0-or-later**.

Contributions are accepted **inbound = outbound**: by submitting a pull request
you agree that your contribution is licensed under the same license as the crate
it touches (Apache-2.0 for `wren-core`, GPL-2.0-or-later for the rest). **No CLA
is required.** A `Signed-off-by` line (`git commit -s`, the
[DCO](https://developercertificate.org/)) is appreciated but not mandatory.

## Before you open a pull request

Wren aims to be RFC-correct and dependency-light. Please make sure:

- `cargo build --workspace` succeeds;
- the declared minimum Rust version still builds it:
  `cargo +1.85 check --workspace --locked --all-targets` (when a dependency
  update needs a newer compiler, raise `rust-version` in `Cargo.toml` and the
  version named here and in the README together);
- `cargo clippy --workspace --all-targets -- -D warnings` is clean;
- `cargo test --workspace` passes (the library tests need no network);
- new behaviour has tests — pure unit tests where possible, and a convergence
  **smoke script** under `scripts/` for anything that needs two routers on the
  wire (see below);
- protocol changes keep the docs in `docs/src/` in sync.

`wren-core` must stay **dependency-free** (pure `std`) so it can be embedded
anywhere. New third-party dependencies belong in the daemon or protocol crates,
not the core.

## Running the convergence smoke tests

The protocol runners are exercised live by the scripts in `scripts/`. They are
**rootless** — each runs inside throwaway user, network, mount and PID namespaces
and never touches your host's interfaces or uplink:

```sh
bash scripts/ospf-show-smoke.sh
bash scripts/bgp-large-community-smoke.sh
# ... etc
```

These are not run in CI (they need `CAP_NET_RAW`), so please run the relevant
ones locally when you touch a protocol runner.

A new smoke sources `scripts/lib/smoke.sh` and runs its topology through
`smoke_ns` rather than a bare `unshare -Urn`: the PID namespace it adds means
every daemon and helper the smoke starts dies with it. `scripts/run-all-tests.sh`
fails any smoke that leaves a process running after it exits.

## Branches and releases

There are no release branches: open pull requests against `main`, and crate
releases (`vA.B.C`) are cut from `main`. Sentinel pins this repository by
commit; the commit each Sentinel release ships carries a signed
`sentinel-vX.Y.Z` tag. The full policy, including when a maintenance branch
would be cut here, is in Sentinel's [branch policy](https://github.com/Velstra/sentinel/blob/main/docs/branches.md). Release
pull requests may come from velstra[bot] ([what it does](https://github.com/Velstra/sentinel/blob/main/docs/bot.md)).
Branches under `release/` are protected and reserved for the maintainer;
name pull request branches `fix/...`, `feat/...`, `chore/...` or `prep/...`.

## Commit style

Conventional, imperative commit subjects (`bgp: add large communities (RFC 8092)`)
are preferred. Keep the `git log` readable — one logical change per commit.

## Reporting security issues

Please do **not** open public issues for security problems — see
[`SECURITY.md`](SECURITY.md).
