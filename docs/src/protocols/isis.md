# IS-IS on a point-to-point link {#is-is}

IS-IS exchanges link-state information over the interface itself. Identify the router by its unique system ID and inspect adjacency level as well as interface state.

<a id="how-it-differs-from-ospf"></a>

## Configure the first router {#configuration}

This router uses the fixture’s six-byte system ID. Give the peer its own ID and matching level/network type.

```toml
router-id = "10.0.0.1"
[isis]
enabled = true
interfaces = ["veth0"]
system-id = "0000.0000.0001"
network-type = "point-to-point"
hello-interval = 3
```


## Observe the result {#inspecting-it}

```sh
bash scripts/isis-show-smoke.sh
```

On a separate running instance, inspect the same state:

```sh
wren show isis neighbors
wren show isis interfaces
wren show isis database
```

The lab checks that `0000.0000.0002` reaches `Up` at level 1 and that `veth0` is a point-to-point `l1l2` interface.

[Lab source](https://github.com/Velstra/wren/blob/main/scripts/isis-show-smoke.sh).

<a id="redistribution-from-the-rib"></a>
<a id="authentication-iso-10589-98-rfc-5310"></a>
<a id="not-yet-implemented"></a>

## Levels, redistribution, and authentication {#what-is-implemented}

Use the [three-way handshake test](https://github.com/Velstra/wren/blob/main/scripts/isis-threeway-smoke.sh) for point-to-point adjacency and the [L1/L2 leak test](https://github.com/Velstra/wren/blob/main/scripts/isis-l1l2-leak-smoke.sh) for cross-level prefix policy. The [redistribution](https://github.com/Velstra/wren/blob/main/scripts/isis-redistribute-smoke.sh) and [authentication](https://github.com/Velstra/wren/blob/main/scripts/isis-auth-smoke.sh) fixtures include both endpoints.

### Number of prefixes {#fragments}

One LSP has at most 1492 bytes, which is enough for about 180 IPv4 /24 or 100 IPv6 /64 prefixes. A router with more divides its LSP into up to 256 fragments. `wren show isis database` lists each of them; the last two hexadecimal digits of the LSP ID are the number of the fragment. If all fragments are full, Wren leaves out some prefixes and logs an error.

A prefix stays in its fragment, so Wren sends only the fragments that a change affects. Wren announces a single change of the redistributed routes at once. If more changes follow, it announces them together, once per second.

Every IS-IS interface in the network needs an MTU of at least 1495 bytes for an LSP of this size.

### Leak prefixes between the levels {#leaking}

A level-1-2 router advertises the level-1 prefixes of its area in level 2. With `l2-to-l1-leaking = true` it also advertises the level-2 prefixes in its area, marked as coming from above, so that no router sends them up again. It leaks a prefix only while it uses that route itself.

If a prefix is known in several ways, the router takes the first of these, and compares the metric only between equals:

1. a level-1 path inside the area;
2. a level-2 path;
3. a prefix that another router leaked down into the area.

This also holds if the better path has no usable next hop, for example because the neighbour announces no address of that family. This router then has no route to the prefix, because a worse path could lead back through it. If a summary or default route covers the prefix, the packets follow that one, which can lead back as well; without one the prefix is unreachable.

**With FRR in the same area:** FRR (tested with 10.7.1) swaps the last two, and takes the leaked prefix although it has a level-2 path. If an FRR level-1-2 router lies on the level-2 path of a Wren router that leaks, the two send the packets back and forth, and the prefix is unreachable. So leave `l2-to-l1-leaking` off in an area with an FRR level-1-2 router, or turn it on only on Wren routers whose level-2 path does not go through one. FRR itself cannot leak prefixes.

The [withdrawal test](https://github.com/Velstra/wren/blob/main/scripts/isis-leak-withdraw-smoke.sh) covers two routers that leak in both directions.

## Next hops {#next-hops}

The next hop of an IS-IS route is the address the neighbour announces in its Hellos on the link between you, together with the outgoing interface: an IPv4 address on a network you share, and the IPv6 link-local address. The interface addresses in an LSP, such as a loopback, are not used. A neighbour that announces no address of a family gives no routes for that family; for IPv6, the interface needs a link-local address. On a LAN, an IPv4 address outside your networks on the link is not used either; Wren logs one warning per adjacency about it.

A point-to-point link needs no network of its own. Give its interface the router's address (`ip addr add 10.255.0.1/32 dev tun0`), or none: Wren then announces the first `/32` it finds on the interfaces listed under `[isis]`, so list the loopback or dummy that has it. Routes over such a link carry the `onlink` flag, in `wren show routes` as in `ip route`. [Test](https://github.com/Velstra/wren/blob/main/scripts/isis-unnumbered-smoke.sh)

- The neighbour must answer ARP on the link for the address it announces. If `net.ipv4.conf.*.arp_ignore` is 1 there, the address has to be on the link's interface itself; with 2 it never answers. The routes are installed all the same, but no packet gets through.
- A neighbour with Wren 0.6 or older announces nothing on an interface without an IPv4 address, so there are no IPv4 routes over it. Upgrade both ends, or give the link a subnet.
- BFD runs over IPv6 on such a link if both ends have a link-local address there, so that each of several parallel links has a session of its own. Otherwise it runs over IPv4, and the links share one session, which runs over any of them: if that link fails, the neighbour goes down on all links, and if another one fails, only the holding time notices. [Test](https://github.com/Velstra/wren/blob/main/scripts/isis-bfd-unnumbered-smoke.sh)
- Both ends must use the same address family for BFD, or the session never comes up. The adjacency then stays, and only the holding time notices a failure. This happens if one end has a subnet that contains the other's `/32`, and, where the link has IPv6, with Wren 0.6 or older at the other end.

Several links with the same neighbour, or several neighbours at the same distance, give one next hop each. The [next-hop test](https://github.com/Velstra/wren/blob/main/scripts/isis-nexthop-smoke.sh) checks this in the kernel with two parallel links.

## Change of the designated router on a LAN {#dis-change}

On a broadcast network the router with the highest `priority`, then with the highest MAC address, is the designated router (DIS). `wren show isis interfaces` shows it. A better router takes the role over as soon as it is up.

The other routers keep reaching each other while the role moves. The DIS sends a Hello every third of `hello-interval`, at most once per second, and announces a holding time that is just as much shorter. With the default of 10 seconds its failure is noticed after 9 seconds instead of 30. While the role moves, for one holding time at most, routes to the failed DIS itself can still point at the LAN although another path to it exists.

Hellos and LSPs that a neighbour's changes set off are at least one second apart on each interface.

This holds between Wren routers. Traffic to and from an FRR router on the LAN can stop for up to its `lsp-gen-interval`, 30 seconds by default, when it becomes the DIS or loses the role: FRR removes the old LAN at once, but goes on listing it in its own LSP until that interval is over. With `lsp-gen-interval 1` in FRR the interruption took 3 seconds at most in our tests.

[Lab source](https://github.com/Velstra/wren/blob/main/scripts/isis-dis-smoke.sh).

## Default route of a level-1 router {#attached-bit}

A level-1-2 router sets the attached bit in its level-1 LSP while its level 2 reaches a router in another `area`. A router without a level-2 adjacency installs a default route to the nearest router that sets the bit, for each address family that router supports, unless a default route is advertised. A router with a level-2 adjacency never does.

If all routers have the same `area`, Wren does not set the bit. Some other implementations set it for any level-2 adjacency.
