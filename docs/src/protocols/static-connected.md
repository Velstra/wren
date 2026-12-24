# Static and connected routes {#static--connected-routes}

## Declare a static route {#static-routes}

Use `via` for a gateway, `dev` for an on-link destination, or both to pin a gateway to an interface. A blackhole route has no next hop. This example keeps a fallback route to the documentation prefix.

```toml
router-id = "192.0.2.10"
[[static]]
prefix = "198.51.100.0/24"
via = "192.0.2.1"
distance = 250
```

Save as `fallback.toml` and run `wren check -c fallback.toml`. With the kernel backend, the gateway must resolve through an interface; until it does, the route is [pending](../architecture.md#pending-routes). Check `wren show routes` for the selected path and `ip -4 route show exact 198.51.100.0/24` for the kernel result. A higher administrative distance makes the fallback less preferred.

When the link to the gateway fails, Linux removes the route. Wren installs it again [as soon as the link and its address are back](../architecture.md#kernel-reconciliation).

Wren takes all routes with `proto static` as its own and removes those of other programs when it starts; see [routes that exist already](../getting-started.md#existing-routes).

## Destinations that are never learned {#never-learned}

Wren keeps a route out of its table if a routing protocol (RIP, OSPF, IS-IS, Babel or BGP) learned it and its destination is one of these:

- loopback: `127.0.0.0/8`, `::1`
- multicast: `224.0.0.0/4`, `ff00::/8`
- IPv6 link-local: `fe80::/10`
- IPv4-mapped: `::ffff:0:0/96`
- the unspecified address as a host route: `0.0.0.0/32`, `::/128`

A shorter prefix that merely covers them, like a default route, is not affected. The first such route of each source gives one warning in the log per hour, with the next hop; the rest appear at debug level. At most 64 sources get a warning per hour. `wren show routes` does not list a refused route, but the protocol's own table, such as `wren show rip`, still does. The protocols may still pass such a route on to other routers, so stop it where it comes from.

An EVPN type-5 route to such a destination does not enter an IP-VRF; the log says so at debug level only. FlowSpec rules may name these destinations: they filter traffic and route nothing.

A static route to such a destination is installed as configured.

`169.254.0.0/16` is not on the list, because many tunnels are numbered from it. If your network has no such tunnels, reject it with a [filter](../configuration.md#route-filters--filter-and-import). This also keeps a neighbour from drawing traffic for `169.254.169.254`, the metadata address of many clouds:

```toml
[[filter]]
name = "no-link-local"
default = "accept"
[[filter.rule]]
prefix = ["169.254.0.0/16+"]
action = "reject"

[import]
ospf = "no-link-local"
```

## Interpret connected networks {#connected-direct-networks}

Linux creates a route when it configures a local subnet. Wren can use connected networks for route selection and redistribution. Interface routes stay under kernel ownership; they are omitted from the [forwarding export stream](../monitoring.md#streaming-the-forwarding-table--wren-monitor-routes). Inspect `ip -4 route show proto kernel` to see routes installed by address configuration.

RIP, RIPng, Babel and IS-IS advertise the networks of their own `interfaces` without further configuration. If `lo` is one of them, each of its addresses is advertised as a host route, and no protocol packets are sent on it. `127.0.0.0/8` and `::1` are never advertised. OSPF follows [the same rule](ospf.md#loopback).

### Virtual addresses {#virtual-addresses}

Wren reads the addresses of an interface when a protocol starts, so an address that later moves to another router would stay advertised here. Two rules avoid that, in OSPF as well:

- A `/32` or `/128` address inside another subnet of the same interface is not advertised on its own. The route to the subnet covers it.
- An address that a `[[vrrp]]` section puts on an interface is never advertised, whichever router has it. The exception is the address owner (priority 255), which always has the address. Give each router an address of its own in the subnet, or the subnet is not advertised.

A virtual address of another program, such as keepalived, that is outside all subnets of its interface is advertised like any other `/32`.

### Upgrade from Wren 0.6 or older {#connected-upgrade}

The networks that RIP, RIPng, Babel, IS-IS and `redistribute = ["connected"]` pass on change. Compare the routes on a neighbor before and after the upgrade.

| Address | Before | Now |
| --- | --- | --- |
| `127.0.0.1/8`, `::1/128` | Advertised if `lo` is an interface of the protocol | Never |
| `10.255.1.1/24` on `lo` | `10.255.1.0/24` | `10.255.1.1/32` |
| `10.0.0.100/32` next to `10.0.0.1/24` | `10.0.0.100/32` and `10.0.0.0/24` | `10.0.0.0/24` |
| The virtual address of a `[[vrrp]]` section | Advertised by the router that had it at the start | Never, except by the address owner |

An export filter that matches one of the old prefixes exactly no longer matches. To keep advertising a whole network that is only on `lo`, add a static route for it, for example a blackhole, and redistribute that.
