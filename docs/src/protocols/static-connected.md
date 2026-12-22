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
