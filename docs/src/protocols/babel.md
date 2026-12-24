# Babel neighbor and route inspection {#babel}

Babel uses Hello and IHU messages to measure a neighboring link. Examine receive and total link cost before interpreting the metric of a learned IPv6 prefix.

<a id="what-is-implemented"></a>

## Configure the first router {#configuration}

The two test routers use separate interfaces joined by a veth pair. This is router A.

```toml
router-id = "10.0.0.1"
[babel]
enabled = true
interfaces = ["veth0"]
```

<a id="testing-it"></a>

## Observe the result {#inspecting-it}

```sh
bash scripts/babel-show-smoke.sh
```

On a separate running instance, inspect the same state:

```sh
wren show babel neighbors
wren show babel routes
```

The lab finds a link-local neighbor with numeric `rxcost` and `cost` values, then checks `2001:db8:99::/64` through a link-local next hop.

[Lab source](https://github.com/Velstra/wren/blob/main/scripts/babel-show-smoke.sh).

## Work with other routers {#interoperability}

Wren implements RFC 8966 and is tested against FRR and BIRD, for IPv4 and IPv6. These points matter in a mixed network:

- **IPv4 next hops.** An interface with an IPv4 address announces it as the next hop of IPv4 routes. An interface without one announces them with its IPv6 link-local address (RFC 9229). The neighbor must support that; wren 0.6.0 and earlier do not.
- **Link cost.** Every working link costs 256 unless you [set another cost](#link-cost). FRR and BIRD use other values.
- **Lost routes.** A neighbor is given up when it misses its announced Hello or IHU interval, and a route when it is not announced again within 3.5 update intervals. Enable BFD for faster detection. The [BFD test](https://github.com/Velstra/wren/blob/main/scripts/babel-bfd-smoke.sh) checks this on a link that is also set down, deleted and created again.
- **Unreachable for a moment.** When a prefix is lost, wren discards its packets until every neighbor has acknowledged the retraction, instead of sending them along a default route, where they could loop. FRR and BIRD acknowledge at once. Wren 0.6.0 and earlier do not, so with them it takes 56 seconds. `wren show routes` marks such a prefix `hold-down`. A route of another protocol to the same prefix is used at once.
- **Restarted neighbors.** A router that starts again with a lower sequence number than before is refused at first, because its routes could form a loop. Its routes return after at most three minutes. FRR picks a random number at each start, so this happens after about half of its restarts.
- **Wren after a crash.** On each interface, wren first retracts everything it may have announced before, then announces its routes 0.2 seconds later. Prefixes it no longer has are normally gone within a second instead of after a minute or two. The retraction is sent three times. A neighbor that receives none of them, for example because a switch port between the two does not forward yet, keeps the old routes until they expire and may offer them back until then.

### Set the link cost {#link-cost}

```toml
[babel]
enabled = true
interfaces = ["eth0", "eth1"]

[[babel.interface]]
name = "eth1"
rxcost = 96                       # 1 to 65534, default 256
```

`rxcost` is what it costs to receive on an interface. Wren tells it to the neighbors there, and they use it as the cost of the link towards wren. The cost in the other direction is the neighbor's own setting. Set both ends of a link alike, or traffic can take different paths in each direction. Wren does not measure link quality. An interface with an entry need not be listed in `interfaces` as well.

| Router | Cost of a wired link |
| --- | --- |
| wren | 256 |
| BIRD | 96 |
| FRR with `babel wired` on the interface | 96 |
| FRR without it | 256 or more: FRR takes the link for wireless, and the cost grows with every lost Hello |

In a mixed network, configure `babel wired` on the wired interfaces of FRR and `rxcost = 96` on those of wren. Change all routers together: while some links cost 96 and others 256, traffic prefers the cheaper ones. A changed cost restarts Babel on the router, so traffic over it stops for up to about 10 seconds.

`wren show babel neighbors` shows both values: `rxcost` is wren's own, `cost` is what the neighbor asks for.

### Trust and limits {#limits}

Babel authentication (RFC 8967) is not supported. Run Babel only on links whose neighbors you trust. Limits keep a faulty or hostile neighbor from exhausting the router; wren ignores what goes beyond them and logs a warning:

```toml
[babel]
max-neighbors = 1024              # on all interfaces together
max-routes = 400000               # of all neighbors together, selected or not
max-routes-per-neighbor = 100000
```

The values shown are the defaults. A retracted route counts for another 56 seconds. When the neighbor table is full, a new neighbor takes the place of one that never had a working link in both directions. A host that poses as several neighbors can still use up `max-routes`, so lower `max-routes-per-neighbor` if your network is small. A flood of more than about 250 new addresses per second can still push out an honest neighbor before its link works. Only authentication would prevent either.

These bounds are fixed:

- A neighbor is given up when it is silent for 3.5 of its Hello intervals. Intervals longer than a minute count as a minute, so set the Hello interval of every router to less than 60 seconds. With more than 150 seconds, the link is lost and found again with every Hello; with more than 210 seconds, the neighbor is forgotten in between.
- A link that keeps failing is given up at once each time, but after five recoveries in a row it is used again only once in ten seconds. The same holds for changes of its cost.
- Wren waits for 20,000 acknowledgments of retractions at once and 200 more per second, counted per prefix and neighbor. The lost routes of a single neighbor may take 10,000 of them and 50 more per second. Prefixes beyond that stay unreachable for the full 56 seconds.
- Neighbors that ask for all routes get them four times in a row on an interface, then once in eight seconds. The periodic updates every 16 seconds are not affected.
- The sequence number goes up at most ten times per second on request.

### Upgrade from 0.6.0 or earlier {#upgrade}

Versions up to 0.6.0 do not take back the routes of a neighbor that was restarted, and an upgrade is a restart. Traffic between an upgraded router and an older neighbor therefore fails until the neighbor is upgraded or restarted. Plan one maintenance window for all routers that speak Babel:

1. Look for links between them that have no IPv4 address. On these, an older router learns no IPv4 routes from an upgraded one, not even after a restart. If you carry IPv4, give both ends an address first.
2. Upgrade the routers one after the other, from one end of the network to the other. All of them reach each other again when the last one is upgraded.
3. Compare `wren show babel routes` on each router with what you expect.

<a id="not-yet-implemented"></a>

## Redistribute selected routes {#redistribution-from-the-rib}

The [redistribution lab](https://github.com/Velstra/wren/blob/main/scripts/babel-redistribute-smoke.sh) exercises the export policy. Use the [VRF lab](https://github.com/Velstra/wren/blob/main/scripts/vrf-babel-smoke.sh) when the route belongs in a separate Linux table. The neighbor lab above measures a wired virtual link; use your own topology to evaluate wireless behavior.
