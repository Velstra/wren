# Inspect routes and reload peers {#monitoring}

## Find the layer where a route disappears {#operational-show-commands}

| Question | Command | Expected evidence |
| --- | --- | --- |
| Is my neighbor up? | `wren show bgp neighbors` | Peer AS and state `Established` |
| Did BGP learn the prefix? | `wren show bgp routes` | Prefix and BGP attributes |
| Did the router select it? | `wren show routes` | Winning route, protocol and next hop |
| Did Linux install it? | `ip -4 route show proto bgp` | Kernel route on the expected interface, when using `--backend kernel` |

For a nondefault control socket, specify its path before the subcommand, for example `wren --socket /tmp/lab.sock show routes`.

## Add or remove a BGP peer on reload {#configuration-hot-reload--sighup}

Wren compares the new neighbor set with the running one. Use this procedure for **adding or removing** peers. A change to an existing peer’s policy, timers, or other settings requires separate validation.

```mermaid
sequenceDiagram
  participant Op as Operator
  participant W as wren
  participant P as BGP peers
  Op->>W: SIGHUP
  W->>W: parse and resolve (same as wren check)
  alt rejected
    W-->>Op: log error, keep running config
  else accepted
    W->>P: connect new peers
    W->>P: drop removed peers, withdraw their routes
    Note over W,P: unchanged peers keep session and routes
  end
```

Run the complete three-router lab from a Linux checkout:

```sh
bash scripts/bgp-hot-reload-smoke.sh
```

| Phase | Neighbor B (AS 65002) | Neighbor C (AS 65003) |
| --- | --- | --- |
| Start A with B only | Established; `10.20.0.0/24` learned | Absent |
| Add C and reload | Still Established; route retained | Established; `10.30.0.0/24` learned |
| Remove C and reload | Still Established; route retained | Session removed; its route withdrawn |

On a managed host, check the edited file, then send `SIGHUP` to the daemon that loaded it (its process ID as `WREN_PID`). Inspect the same socket before and after.

```sh
wren check --config /etc/wren/wren.toml
kill -HUP "$WREN_PID"
wren show bgp neighbors
wren show routes
```

A rejected reload leaves the running configuration active. Check the daemon log for parsing or resolution errors. [Complete test and expected conditions](https://github.com/Velstra/wren/blob/main/scripts/bgp-hot-reload-smoke.sh).

## Subscribe to forwarding changes {#streaming-the-forwarding-table--wren-monitor-routes}

```sh
wren monitor routes
```

The initial snapshot ends with `% end-of-dump`. A `+` record installs or replaces a route; a `-` record withdraws a prefix from a table. For example, `- 198.51.100.0/24 table 254` withdraws that prefix from Linux’s main table. Directly connected routes stay with the interface owner.

Routing never waits for a subscriber. A subscriber that falls more than 1024 live events behind is disconnected rather than skipped past: the stream ends with `error: monitor fell behind; reconnect`, and `wren monitor` prints the reason and exits non-zero. Reconnect to start again from a fresh snapshot. `wren monitor flowspec`, `wren monitor evpn` and `wren monitor vpnv4` behave the same way.

## Export FlowSpec decisions {#streaming-filter-rules--wren-monitor-flowspec}

```sh
wren show bgp flowspec
wren monitor flowspec
```

The stream carries `action` and `match` fields plus snapshot and withdrawal events. Downstream consumers apply forwarding policy. Actions include `discard`, `rate-limit:<bytes-per-second>` and `mark:<dscp>`. A `none` token means no recognized action. [FlowSpec integration test](https://github.com/Velstra/wren/blob/main/scripts/bgp-flowspec-smoke.sh).

## Export VPNv4 labels and imports {#streaming-vpnv4--wren-monitor-vpnv4}

```sh
wren show bgp vpnv4
wren show bgp vpnv4 vrf
wren monitor vpnv4
```

`wren monitor vpnv4` is the feed for an MPLS dataplane. Wren selects the VPN routes, and the consumer pushes and pops the labels. The snapshot lists each exporting VRF's label binding, then every route a VRF imports. It ends with `% end-of-dump`; live changes follow.

```text
+ vpnv4 local vrf blue table 100 rd 65000:3 label 16
+ vpnv4 import vrf blue table 100 prefix 10.1.1.0/24 rd 65000:1 label 16 nh 10.0.12.1 rt 65000:100 install no
- vpnv4 import vrf blue table 100 prefix 10.1.1.0/24
% end-of-dump
```

- **`local`:** traffic arriving with `label` belongs to the VRF's `table`. Pop the label and look the packet up there. Local records appear only in the snapshot, because labels come from the configuration.
- **`+ import`:** the VRF reaches `prefix` through the remote PE `nh`. Push `label` and send towards `nh`. `rd` and `rt` say which VPN route was selected. `install yes` means Wren has also installed the prefix in the Linux table without a label (`vpn-install`).
- **`- import`:** the VRF no longer imports anything for `prefix`.

After the record kind, every field is a keyword/value pair, so a consumer can read fields by keyword and ignore ones it does not know. `rt` is a comma-separated list. [VPNv4 integration test](https://github.com/Velstra/wren/blob/main/scripts/bgp-vpnv4-smoke.sh).

## Collect metrics {#prometheus-metrics}

<a id="scraping-it"></a>

```sh
wren show metrics
```

The Unix socket returns Prometheus exposition text. Inspect `wren_bgp_neighbor_up` by neighbor and ASN and `wren_rib_routes` by protocol. For node_exporter’s textfile collector, write a temporary file in its configured directory and rename it into place after a successful read.

## Stream BGP events to a collector {#bmp--streaming-bgp-state-to-a-monitoring-station}

```toml
[bgp.bmp]
station = "192.0.2.50:11019"
```

Add this table to your BGP configuration. Wren connects to that BMP collector and emits peer-up, route-monitoring and peer-down messages. Every connection starts from the current state: a peer-up for each established peer, followed by route-monitoring messages for the routes that peer has sent (the pre-policy Adj-RIB-In), and then live observations. If the collector falls so far behind that Wren's event queue overflows, Wren sends a termination message, reconnects and starts again from the current state, so the collector never keeps a route that was withdrawn in the meantime. [Collector test](https://github.com/Velstra/wren/blob/main/scripts/bgp-bmp-smoke.sh).
