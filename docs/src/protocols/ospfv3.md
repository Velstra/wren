# OSPFv3 over IPv6 {#ospfv3}

OSPFv3 peers over IPv6 link-local addresses. Its router ID is still 32 bits. An IPv4 address on the peering interface is unnecessary.

<a id="what-changed-from-ospfv2"></a>

## Configure the first router {#configuration}

On a point-to-point interface, set a unique router ID on each node and enable the matching interface on its peer.

```toml
router-id = "10.0.0.1"
[ospf3]
enabled = true
interfaces = ["veth0"]
network-type = "point-to-point"
```


## Observe the result {#inspecting-it}

```sh
bash scripts/ospf3-show-smoke.sh
```

On a separate running instance, inspect the same state:

```sh
wren show ospf3 neighbors
wren show ospf3 interfaces
```

On the running lab, the neighbor appears as `10.0.0.2 via fe80:… dev veth0 state Full`. The interface view identifies area `0.0.0.0` and `PtP`.

[Lab source](https://github.com/Velstra/wren/blob/main/scripts/ospf3-show-smoke.sh).

## Advertise a loopback address {#loopback}

Add `lo` to `interfaces` in `[ospf3]`. Each of its global addresses is advertised as a `/128` host prefix with metric 0 and the LA-bit (RFC 5340 §4.4.3.9). A loopback needs no link-local address for this, and Wren sends no OSPFv3 packets on it.

Wren 0.6 and older ignored `lo` here. After the upgrade, an `lo` in another area than the other interfaces makes the router an area border router; put it in their area if that is not intended. See also [the upgrade notes for connected networks](static-connected.md#connected-upgrade). `::1` is never advertised.

## Use the same MTU on both ends {#mtu}

The MTU rules are those of [OSPFv2](ospf.md#mtu), including the warning for a neighbor with a larger MTU and the `mtu-ignore` option, here in `[ospf3]`. Wren uses the IPv6 MTU of the interface: the device MTU, or `net.ipv6.conf.<interface>.mtu` if that is smaller. The field in the packet has 16 bits, so a larger MTU is sent as 65535.

If the MTU of a link is not 1500, a router with this version does not become a neighbor of one with Wren 0.6 or older. Upgrade both ends together, or follow [the steps for OSPFv2](ospf.md#mtu-upgrade), which apply to `[ospf3]` in the same way.

## Authenticate the packets {#authentication}

Set the same key and the same Security Association ID on every router of the link. FRR calls the ID `key-id`, BIRD `id`. There is only one key at a time: when you change it, the adjacencies are down until every router of the link has the new one.

```toml
[ospf3]
auth-type = "hmac-sha256"
auth-key = "a-long-random-key"
auth-sa-id = 1
```

This is the Authentication Trailer of RFC 7166 with HMAC-SHA-256, and it works with FRR and BIRD. Use a key of at most 30 bytes if one of the neighbors runs BIRD: it treats keys of 31 to 62 bytes differently from the RFC.

The sequence numbers work [as for OSPFv2](ospf.md#authentication): Wren keeps the highest one in a file, so that it still rises after a restart.

### Upgrade from Wren 0.6 or older {#authentication-upgrade}

Wren 0.6 and older computes another digest than the RFC requires, so it only works with itself. An old and a new Wren drop each other's packets, and their adjacency stays down until both are upgraded. There is no option for the old digest.

- Upgrade all routers of the link together, or
- remove `auth-type` and `auth-key` from `[ospf3]` on every router of the link, upgrade them one by one, and set both again. The link is not authenticated in the meantime.

Links without OSPFv3 authentication are not affected.

<a id="not-yet-implemented"></a>

## Validate additional requirements {#what-is-implemented}

Use [the OSPFv3/BFD lab](https://github.com/Velstra/wren/blob/main/scripts/ospf3-bfd-smoke.sh) to observe a failed BFD session tear down the adjacency. The [authentication lab](https://github.com/Velstra/wren/blob/main/scripts/ospf3-auth-smoke.sh) shows an authenticated adjacency, and none with different keys.

## Limits {#limits}

Wren neither originates nor uses Inter-Area-Router-LSAs. An external route from an ASBR in another area is therefore only found if its LSA has a forwarding address that the router can reach. This concerns Wren behind any border router, and any router behind Wren as the border router.
