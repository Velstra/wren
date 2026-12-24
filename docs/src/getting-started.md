# Build and check Wren {#getting-started}

## Build the daemon {#build--test}

<a id="requirements"></a>

Install Git, a C linker, and stable Rust (1.85 or newer) with Cargo. Use Linux for the kernel backend. All commands below run from the checkout root.

```sh
git clone https://github.com/Velstra/wren.git
cd wren
cargo build --locked -p wren-daemon --bin wren
export PATH="$PWD/target/debug:$PATH"
wren --version
```

The build produces `target/debug/wren`. To evaluate a release, check out its tag before building and use its copy of the example scripts.

## Validate an example {#checking-a-configuration}

```sh
wren check -c examples/wren.toml
```

Look for `examples/wren.toml is valid`, router ID `10.0.0.1` and two resolved static routes. An invalid file exits nonzero. This check reads the configuration without opening protocol sockets or changing routes.

## Inspect a running instance {#running}

Use a fresh working directory and a dedicated socket. This complete configuration has only a static route. Keep terminal A open.

```sh
work=$(mktemp -d)
cd "$work"
cat >router.toml <<'TOML'
router-id = "192.0.2.10"
[[static]]
prefix = "198.51.100.0/24"
via = "192.0.2.1"
TOML
printf 'Lab directory: %s\n' "$PWD"
wren --config router.toml --backend memory --socket "$PWD/wren.sock"
```

In terminal B, add the checkout’s absolute `target/debug` path to `PATH` and enter the printed lab directory:

```sh
wren --socket "$PWD/wren.sock" show routes
```

Look for `198.51.100.0/24` with next hop `192.0.2.1` and protocol `static`. The memory backend keeps the forwarding decision in process. Stop the daemon with Ctrl-C.

## Run a two-router lab {#try-it-without-root}

<a id="two-router-tests"></a>

On Linux, install iproute2 and util-linux. The scripts use unprivileged user/network namespaces and create their own interfaces. Run these from the checkout root:

```sh
bash scripts/bgp-unnumbered-smoke.sh
bash scripts/bgp-hot-reload-smoke.sh
```

The first lab checks an IPv4 route with an IPv6 next hop in the actual kernel table. The second checks which sessions and routes survive adding and removing a peer.

## Run it on a Linux that has routes already {#existing-routes}

With the kernel backend, Wren takes every route with one of these protocol numbers as its own, whoever added it, in every routing table:

| Protocol | Number | `ip route` shows |
| --- | --- | --- |
| Static | 4 | `proto static` |
| Babel | 42 | `proto babel` |
| BGP | 186 | `proto bgp` |
| IS-IS | 187 | `proto isis` |
| OSPF | 188 | `proto ospf` |
| RIP | 189 | `proto rip` |

**When it starts, Wren removes all of them** and then installs its own. That clears what an earlier run left behind, and it also hits routes that Wren never added. While it runs, it removes such a route only for a destination that it has a route for itself.

The usual cases are systemd-networkd and NetworkManager. A `Gateway=` in a `.network` file, or a gateway set by hand in NetworkManager, becomes a default route with `proto static`, so the machine loses its default route when Wren starts. See what would go before the first start; repeat the command with `ip -6`, and with the other names in the table if a routing daemon ran before:

```sh
ip -4 route show table all proto static
```

Then do one of these for each route you need:

- Put it into the Wren configuration as a [static route](protocols/static-connected.md#static-routes).
- Give it another protocol number. In systemd-networkd, write a `[Route]` section instead of the `Gateway=` line under `[Network]`:

  ```ini
  [Route]
  Gateway=192.0.2.1
  Protocol=boot
  ```

  With iproute2, leave `proto static` out of `ip route add`; the route is then `proto boot`.

Routes from DHCP (`proto dhcp`), from router advertisements (`proto ra`) and of the kernel (`proto kernel`) are not touched.

systemd-networkd does the same in the other direction: by default it removes routes that are not in its `.network` files, so Wren's routes can be gone after a restart of systemd-networkd until Wren has put them back. Set `ManageForeignRoutes=no` in the `[Network]` section of `networkd.conf` to stop that.

Do not run a second routing daemon that uses the same numbers, such as FRR with BGP or OSPF, in the same network namespace. Each start of Wren removes its routes.

The log names the first ten routes removed at the start, with table and protocol number, and counts the rest. `RUST_LOG=debug` names all.

## Build a smaller binary {#building-a-subset-cargo-features}

```sh
cargo build --release --locked -p wren-daemon --bin wren --no-default-features
```

Add features such as `--features ospf,isis` when those protocols are required. The [daemon manifest](https://github.com/Velstra/wren/blob/main/crates/wren-daemon/Cargo.toml) lists the default set.

## Logging

Set `RUST_LOG=debug` when starting the daemon to inspect protocol startup. The [monitoring guide](monitoring.md) covers state queries, metrics, and reloads.
