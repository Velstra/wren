# Inspect routes and reload peers {#monitoring}

## Find the layer where a route disappears {#operational-show-commands}

| Question | Command | Expected evidence |
| --- | --- | --- |
| Is my neighbor up? | `wren show bgp neighbors` | Peer AS and state `Established` |
| Did BGP learn the prefix? | `wren show bgp routes` | Prefix and BGP attributes |
| Did the router select it? | `wren show routes` | Winning route, protocol and next hop |
| Did Linux refuse it? | `wren show routes`, `wren show reload` | A line ending in [`pending` or `installed 1/2`](architecture.md#pending-routes) |
| Did Linux install it? | `ip -4 route show proto bgp` | Kernel route on the expected interface, when using `--backend kernel` |

For a nondefault control socket, specify its path before the subcommand, for example `wren --socket /tmp/lab.sock show routes`.

## Add or remove a BGP peer on reload {#configuration-hot-reload--sighup}

Wren compares the new neighbor set with the running one. Use this procedure for **adding or removing** peers. Wren does **not** take over a change to an existing peer (its filters, timers, or other settings, except its [BFD keys](protocols/bfd.md#reload)) or to the rest of `[bgp]`: the old settings stay in force, for new sessions too, until Wren is restarted. The log names what is waiting:

```text
WARN BGP keeps its old settings: the change takes effect when wren is restarted changed="neighbor 10.0.0.2"
```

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

A signal that arrives while Wren starts or writes routes to the kernel is kept. One reload follows, however many signals came, with the file as it is then. `wren reload` fails with `busy` in that moment; run it again.

A rejected reload leaves the running configuration active. Check the daemon log for parsing or resolution errors. For a TOML error it does not have the line, which may hold a key; `wren check` on a terminal shows it. [Complete test and expected conditions](https://github.com/Velstra/wren/blob/main/scripts/bgp-hot-reload-smoke.sh).

## What a reload does to the routes of a protocol {#reload-routes}

| The reload | Protocol | Its routes |
| --- | --- | --- |
| does not change the protocol | keeps running | stay |
| changes a setting | restarts and finds its neighbors again | stay in use until they are learned again; those of Babel are withdrawn and come back after some seconds |
| removes the protocol | ends | are withdrawn at once, from the kernel and from the protocols that pass them on |
| finds it stopped by an error | starts again | come back as they are learned |

When Wren itself stops, the routes stay in the kernel for the next start.

A reload does not clear up everything yet. A restart of Wren does:

- After a changed setting, a route that is not learned again stays.
- BGP takes over added and removed neighbors only. If `[bgp]` is removed, it goes on with its sessions and routes; the log says that a restart is needed.
- The networks of the interfaces of a removed Babel, or of an interface that is not in `[babel]` any more, are still passed on as `connected` routes.

The neighbors of a removed OSPF, OSPFv3 or IS-IS are not told. They send traffic to this router until their dead or hold time has passed.

## A protocol that stopped with an error {#stopped-protocols}

Its routes are withdrawn at once and the other protocols go on. As long as it is down, `wren show reload` has `state degraded` and names it with the error:

```text
state degraded
pending-prefixes 0
detail vrrp stopped: Read-only file system (os error 30); reload or restart wren
```

The log has the same as `engine stopped`. Remove the cause, then run `wren reload`; the file does not have to change. BGP, IGMP, MLD and PIM only start again with Wren. `wren reload` succeeds while a protocol is down, so monitor the state.

The answer of `wren reload` describes the state after the reload. If it starts a protocol, it waits 0.3 seconds for an error. Later errors are only in `wren show reload`.

[Test](https://github.com/Velstra/wren/blob/main/scripts/stopped-protocol-smoke.sh)

## Subscribe to forwarding changes {#streaming-the-forwarding-table--wren-monitor-routes}

```sh
wren monitor routes
```

The initial snapshot ends with `% end-of-dump`. A `+` record installs or replaces a route; a `-` record withdraws a prefix from a table. For example, `- 198.51.100.0/24 table 254` withdraws that prefix from Linux’s main table. Directly connected routes stay with the interface owner.

Routing never waits for a subscriber. A subscriber that falls more than 1024 live events behind is disconnected rather than skipped past: the stream ends with `error: monitor fell behind; reconnect`, and `wren monitor` prints the reason and exits non-zero. Reconnect to start again from a fresh snapshot. `wren monitor flowspec`, `wren monitor evpn`, `wren monitor vpnv4` and [`wren monitor spb`](protocols/spb.md#monitor) behave the same way.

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

## Export EVPN state {#streaming-evpn--wren-monitor-evpn}

```sh
wren show evpn
wren show bgp evpn es
wren monitor evpn
```

`wren monitor evpn` is the feed for a VXLAN or SRv6 forwarding plane. The bridging and routing lines say where to send tenant traffic:

```text
+ evpn vni 10100 mac 02:00:5e:00:01:01 ip 10.100.0.11 vtep 10.0.0.1
- evpn vni 10100 mac 02:00:5e:00:01:01
+ evpn vni 10100 flood 10.0.0.2
- evpn vni 10100 flood 10.0.0.2
+ evpn l3vni 50100 prefix 10.20.0.0/24 vtep 10.0.0.1 router-mac 02:00:5e:00:00:aa
- evpn l3vni 50100 prefix 10.20.0.0/24
```

`ip` and, with SRv6, a trailing `srv6 <sid>` are optional on the `mac` and `flood` lines. The `l3vni` line may also carry `gw` and `srv6`.

Multihoming ([Ethernet Segments](protocols/evpn.md#multihoming)) adds the following line kinds. Each one puts its own keyword right after `evpn`, so a consumer that knows only the `vni` and `l3vni` lines can skip them:

```text
+ evpn es 03:02:00:5e:00:00:01:00:00:01 local name server-a mode all-active vnis 10100,10101 interfaces bond0
+ evpn es 03:02:00:5e:00:00:01:00:00:01 peer 10.0.0.2
- evpn es 03:02:00:5e:00:00:01:00:00:01 peer 10.0.0.2
+ evpn df 03:02:00:5e:00:00:01:00:00:01 vni 10100 pe 10.0.0.1 role df
+ evpn ad 03:02:00:5e:00:00:01:00:00:01 pe 10.0.0.2 mode all-active label 0
- evpn ad 03:02:00:5e:00:00:01:00:00:01 pe 10.0.0.2
+ evpn alias 03:02:00:5e:00:00:01:00:00:01 vni 10100 vteps 10.0.0.1,10.0.0.2 mode all-active
- evpn alias 03:02:00:5e:00:00:01:00:00:01 vni 10100
+ evpn mac-es vni 10100 mac 02:00:5e:00:01:01 esi 03:02:00:5e:00:00:01:00:00:01
- evpn mac-es vni 10100 mac 02:00:5e:00:01:01
```

- **`es … local`:** a segment this router is attached to, from the configuration. `interfaces` is left out when none are configured. It appears only in the snapshot.
- **`es … peer`:** another PE on a local segment, from its Ethernet Segment route. These are the split-horizon peers: BUM traffic that arrives from one of their VTEPs must not be sent back onto the segment.
- **`df`:** the designated forwarder for the segment in that VNI, and whether that is this router (`role df`) or another (`role non-df`). Only the DF floods BUM traffic onto the segment. The line is sent again whenever the result changes.
- **`+ ad`:** a PE reaches the segment, from its per-ES A-D route. `mode` comes from the route's ESI Label community and `label` is the ESI label (0 under VXLAN). **`- ad`** is a mass withdrawal: the PE no longer reaches any MAC on the segment.
- **`+ alias`:** the PEs that reach the segment in the VNI. In `all-active` mode, traffic for a MAC behind the segment may be balanced across them; in `single-active` mode they are backups. **`- alias`:** no PE reaches it.
- **`mac-es`:** the `vni … mac` line with the same MAC sits behind the segment `esi`.

The `vni … mac` lines keep their format for multihomed MACs too. Their `vtep` is where to send the traffic: the advertising PE while it reaches the segment, otherwise the lowest PE left in the alias set. When no PE reaches the segment, the MAC is withdrawn. A consumer that ignores the multihoming lines therefore still follows a mass withdrawal. The fields have the same meaning as in `wren show bgp evpn es`. Wren does not enforce the DF or the split-horizon rule. The forwarding plane does. [EVPN multihoming integration test](https://github.com/Velstra/wren/blob/main/scripts/bgp-evpn-multihoming-smoke.sh).

## Collect metrics {#prometheus-metrics}

<a id="scraping-it"></a>

```sh
wren show metrics
```

The Unix socket returns Prometheus exposition text. Inspect `wren_bgp_neighbor_up` by neighbor and ASN and `wren_rib_routes` by protocol. With BFD in use, `wren_bfd_session_up` has every session with its kind (`hops="single"` or `"multi"`), and `wren_bfd_discarded_packets_total` counts packets that failed the [checks on where they came from](protocols/bfd.md#single-hop). For node_exporter’s textfile collector, write a temporary file in its configured directory and rename it into place after a successful read.

## Stream BGP events to a collector {#bmp--streaming-bgp-state-to-a-monitoring-station}

```toml
[bgp.bmp]
station = "192.0.2.50:11019"
```

Add this table to your BGP configuration. Wren connects to that BMP collector and emits peer-up, route-monitoring and peer-down messages. Every connection starts from the current state: a peer-up for each established peer, followed by route-monitoring messages for the routes that peer has sent (the pre-policy Adj-RIB-In), and then live observations. If the collector falls so far behind that Wren's event queue overflows, Wren sends a termination message, reconnects and starts again from the current state, so the collector never keeps a route that was withdrawn in the meantime. [Collector test](https://github.com/Velstra/wren/blob/main/scripts/bgp-bmp-smoke.sh).
