# How Wren selects a route {#architecture}

## Follow a prefix {#the-central-router-loop}

```mermaid
flowchart LR
  proto[Protocol task] -->|import filter| upd[Route update]
  upd --> rib[Router loop<br/>RIB per table and prefix]
  rib -->|winner changed| chg[Install or removal]
  chg -->|FIB export policy| be{Backend}
  be --> k[kernel: netlink]
  be --> m[memory: in process]
  rib -->|redistribution| proto
  rib --> mon[wren monitor routes]
```

1. A protocol accepts an advertisement and submits a candidate to the route manager.
2. The RIB compares candidates for that table and prefix. When the winner changes, the RIB produces an install or a removal.
3. The selected backend applies the forwarding update. Import and FIB export policy can affect what is retained or installed. Connected networks stay under kernel ownership.

Learned, selected and installed are three views:

```sh
wren show bgp routes
wren show routes
ip -4 route show proto bgp
```

## Keep the kernel in step {#kernel-reconciliation}

Linux removes gateway routes when a link or an address goes away, and refuses them until both are back. Wren follows the kernel's link, address and route changes. When one of them may have removed a route Wren installed, or may allow one the kernel refused, Wren compares the kernel with the RIB and writes what is missing. This covers every protocol, IPv4 and IPv6, and every VRF table:

- A link that returns with its address gets its routes back about 0.1 s later.
- An IPv6 route returns with the address, too. Linux still takes 1–2 s to check a new address for duplicates before it sends from it; if the kernel refuses the route until then, Wren installs it right after.
- A route that someone else deletes or replaces is put back. Change the Wren configuration instead of the kernel table.

A burst of changes is answered once, 50 ms after its last change and at most 250 ms after its first. Up to ten comparisons can follow each other directly; under a constantly flapping link there is then one per second. If notifications are lost, Wren compares everything. Without any notification it still does so every 15 s.

A route the kernel refuses is logged as `route installation pending`, at most once a minute per route and for ten routes per comparison; `pending route installed` marks its return. [Link, address and hand-deletion test](https://github.com/Velstra/wren/blob/main/scripts/fib-reinstall-smoke.sh)

Wren writes in this order, and reads the kernel's routes back after each step:

1. Remove the routes of destinations that are to have none. If one of them stays, nothing is installed until the next comparison.
2. Install what is missing or different. A new gateway replaces the old one in one step, so the destination always has a route.
3. Remove what is left of the old routes, such as one with another metric. An old route also goes when the kernel refuses the new one: it is no longer valid.

Linux reads metric 0 in the removal of an IPv4 route as "any metric". Wren therefore looks for the exact route before it removes one with metric 0. Removals in a row share what was read: for 0.1 s or, with many routes, for about as long as reading them takes. If another program removes Wren's route within that time, Wren can remove a route with the same prefix, protocol and gateway but another metric instead.

### Routes the kernel does not take {#pending-routes}

A gateway can be unreachable for good reasons: no cable, no DHCP address yet, a tunnel that comes up later. Wren starts anyway, installs the routes that are possible, and adds the others as soon as Linux accepts them. An error in the configuration file still prevents the start, as does a kernel table Wren cannot read or may not change.

Linux accepts a multipath route only if all of its paths are possible. If it refuses one, Wren installs the paths that are, and returns to the full set when the missing one is back.

| Where | A route that is missing | A route with some of its paths |
| --- | --- | --- |
| `wren show routes` | line ends with `pending` and the reason | line ends with `installed 2/3` and the reason |
| `wren show reload` | `failed-route <table> <prefix> <protocol>` | the same |
| Log | `route installation pending` | `route installed without all of its paths` |

A static route of which Linux has no path is not passed on: protocols that redistribute static routes announce it once it is installed, and withdraw it when it is lost. A learned route for the same prefix is used in the meantime, and `wren show routes` lists both.

A refused route makes neither a start nor a reload fail, because Wren cannot tell a mistyped gateway from an uplink without a link. The rest of the file takes effect, `wren reload` succeeds, and it prints `state degraded`, `detail applied; 2 routes pending` and the `failed-route` lines. A service manager sees success in both cases, so check `wren show reload` after a start or a reload if something depends on a particular route. A new static route behind a better route for the same prefix is not tried and not named. `show reload` names at most 16 routes, static ones first; `wren show routes static` shows all of them with the reason.

It is a failure if Linux cannot write a static route for a reason that has nothing to do with its gateway or link, such as a lack of memory or a missing permission. The reload then stays `pending` until a retry succeeds, and `wren reload` fails after 30 s.

Every comparison asks Linux again about each static route that is missing. That takes about 20 ms for 1,000 routes with different gateways, and 0.2 s for 10,000.

[Startup and reload test](https://github.com/Velstra/wren/blob/main/scripts/startup-unreachable-smoke.sh), [multipath test](https://github.com/Velstra/wren/blob/main/scripts/ecmp-partial-smoke.sh)

## Interfaces that appear later {#late-interfaces}

An interface named in the configuration does not have to exist when Wren starts, for example a tunnel, a VLAN or a hot-plugged card. `wren check` accepts the file and prints a warning, so a misspelled name still shows. The daemon logs one warning per protocol, starts on all other interfaces, and looks for the missing one every second (VRRP every 100 ms).

| Protocol | Works on an interface as soon as it |
| --- | --- |
| RIP, OSPFv2 | exists and has an IPv4 address |
| RIPng, OSPFv3, BGP neighbor with a link-local address (`fe80::1%wan0`) | has a usable IPv6 link-local address, about 1–2 s after the link comes up |
| VRRP | exists, is up and has an address to send from; until then `show vrrp` lists the virtual router as `initialize` |
| IS-IS, IGMP, MLD, PIM-SM | exists |

If an interface is deleted, the protocol gives it up within a second: RIP, RIPng, OSPFv2, OSPFv3 and IS-IS drop its neighbors and withdraw the routes and networks on it, and BGP ends the sessions that [depend on it](#link-down). If it is created again under the same name, the protocol starts on it again. All but IGMP, MLD and PIM-SM also follow addresses assigned or removed later.

Babel still needs all of its interfaces at startup: if one is missing, it does not run until Wren restarts or a reload changes its section. `wren check` says so in its warning.

[Test for unicast protocols](https://github.com/Velstra/wren/blob/main/scripts/late-interface-smoke.sh), [VRRP](https://github.com/Velstra/wren/blob/main/scripts/late-vrrp-smoke.sh), [multicast](https://github.com/Velstra/wren/blob/main/scripts/late-multicast-smoke.sh)

## Links that go down {#link-down}

Wren listens to the kernel for link changes. As soon as an interface is set down or loses its carrier, the routing protocols stop using it, without waiting for a dead, hold or route timeout:

- RIP, RIPng, OSPFv2, OSPFv3 and IS-IS drop their neighbors on it, withdraw the routes through it and choose other paths; PIM-SM drops its neighbors on it, IGMP and MLD the members.
- BGP ends the sessions of neighbors with a link-local address on it, and of external neighbors that are directly connected. "Directly connected" means that the neighbor is in the subnet of the interface. Sessions with other or internal neighbors, with `ebgp-multihop`, or with a `ttl-security` of more than one hop may use another path and stay up. [`fast-external-failover = false`](protocols/bgp.md#fast-external-failover) turns this off.
- The network of the interface is no longer advertised. This includes interfaces without neighbors, such as passive ones: **an interface without a carrier is not advertised**. A bridge without a port that is up has no carrier either.

A link that is down also ends a graceful restart of the neighbor behind it, and its BFD sessions.

Every drop counts, even one of a few milliseconds: the neighbor sees it as well, and waiting to see whether the link returns would delay the reaction to every real failure.

When the link is back, the protocols start on it at once. A link that goes down again within 30 seconds is held back: for 1 second at first, then twice as long each time, up to 30 seconds. The log says so.

Babel does not take part in this yet and notices the loss by missing Hellos. VRRP checks its interfaces every 100 ms.

[Test](https://github.com/Velstra/wren/blob/main/scripts/link-down-smoke.sh), [with only one end noticing](https://github.com/Velstra/wren/blob/main/scripts/link-down-switch-smoke.sh)

## Compare competing sources {#best-path-selection}

Within a table and prefix, higher administrative preference wins, followed by lower metric. Defaults include Connected 240, Static 200, OSPF 150, IS-IS 145, RIP 120, Babel 115, BGP 100, and Kernel 10. A BGP path first competes with other BGP paths inside the protocol. A configured static administrative `distance` uses the opposite scale: a larger distance makes it a weaker candidate.

## Trace the implementation {#the-crates}

<a id="pure-logic-vs-io"></a>

| Component | Responsibility |
| --- | --- |
| [wren-core](core.md) | Prefixes, next hops, route identity, best-route selection, and the FIB trait |
| [wren-filter](https://github.com/Velstra/wren/tree/main/crates/wren-filter) | Apply rule sets at import and export |
| [wren-daemon](https://github.com/Velstra/wren/tree/main/crates/wren-daemon) | Sockets, timers, control queries, the router loop, and configuration reload |
| [wren-netlink](https://github.com/Velstra/wren/tree/main/crates/wren-netlink) | Encode decisions as Linux kernel route updates; decode the kernel's link, address and route changes |

Other processes can [subscribe to forwarding changes](monitoring.md#streaming-the-forwarding-table--wren-monitor-routes) over the local control socket.
