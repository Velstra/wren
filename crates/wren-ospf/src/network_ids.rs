//! Link State IDs for the LSAs that describe a network: types 3, 5 and 7.
//!
//! The Link State ID is the network's address, and the mask is in the body. Two networks
//! with the same address, such as 10.0.0.0/8 and 10.0.0.0/16, would share one LSA, so one
//! of them gets an ID with host bits set (RFC 2328 appendix E). A router is free to choose
//! which: here a network keeps its ID while it is announced, whatever else comes and goes,
//! so that the LSA of one network never changes because of another one.
//!
//! The exceptions are the networks for which only one ID is possible, host routes and the
//! default route. They get it even if another network has to move.

use std::collections::{BTreeMap, BTreeSet};
use std::iter;
use std::net::{IpAddr, Ipv4Addr};

use wren_core::Prefix;

/// The Link State IDs of the LSAs of one type in one area (or the AS).
#[derive(Clone, Debug, Default)]
pub struct NetworkIds {
    ids: BTreeMap<Prefix, Ipv4Addr>,
    networks: BTreeMap<Ipv4Addr, Prefix>,
}

impl NetworkIds {
    /// Give each of `networks` an ID and take back those of all others.
    ///
    /// A network gets none if more specific ones need every address in it. Those cover it
    /// completely then.
    pub fn assign(&mut self, networks: impl IntoIterator<Item = Prefix>) {
        let wanted: BTreeSet<Prefix> = networks.into_iter().filter(Prefix::is_ipv4).collect();
        self.ids.retain(|network, _| wanted.contains(network));
        self.networks.retain(|_, network| wanted.contains(network));
        let mut new: Vec<Prefix> = wanted
            .into_iter()
            .filter(|network| !self.ids.contains_key(network))
            .collect();
        // Of new networks with the same address, the least specific one gets it.
        new.sort_by_key(Prefix::len);
        for network in new {
            self.add(network);
        }
    }

    /// The ID of `network`, if it has one.
    pub fn get(&self, network: &Prefix) -> Option<Ipv4Addr> {
        self.ids.get(network).copied()
    }

    /// Whether `id` belongs to a network.
    pub fn contains(&self, id: Ipv4Addr) -> bool {
        self.networks.contains_key(&id)
    }

    /// All IDs in use.
    pub fn iter(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.networks.keys().copied()
    }

    fn add(&mut self, network: Prefix) {
        // Each network that has to move has a weaker claim than the one it makes room for.
        let mut next = Some(network);
        while let Some(network) = next.take() {
            let free = candidates(network).find(|id| !self.networks.contains_key(id));
            let id = free.or_else(|| {
                candidates(network).find(|id| claim(self.networks[id]) < claim(network))
            });
            let Some(id) = id else {
                return;
            };
            self.ids.insert(network, id);
            next = self.networks.insert(id, network);
            if let Some(moved) = next {
                self.ids.remove(&moved);
            }
        }
    }
}

/// The possible IDs of `network`, the best first: its address, its broadcast address and
/// then the others. The LSA of a default route always has the ID 0.0.0.0 (RFC 2328
/// §12.4.3.1).
fn candidates(network: Prefix) -> impl Iterator<Item = Ipv4Addr> {
    let address = match network.addr() {
        IpAddr::V4(address) => u32::from(address),
        IpAddr::V6(_) => 0,
    };
    let host_bits = match network.len() {
        0 => 0,
        len => u32::MAX.checked_shr(len.into()).unwrap_or(0),
    };
    let others = (1..=host_bits).rev().map(move |host| address | host);
    iter::once(address).chain(others).map(Ipv4Addr::from)
}

/// Who gets an ID that two networks need: the one with fewer to choose from.
fn claim(network: Prefix) -> u8 {
    match network.len() {
        0 => 32,
        len => len,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    /// The IDs after `steps`, each of them the networks that are announced at that time.
    fn ids(steps: &[&[&str]]) -> Vec<(String, String)> {
        let mut ids = NetworkIds::default();
        for networks in steps {
            ids.assign(networks.iter().map(|n| net(n)));
            check(&ids);
        }
        ids.ids
            .iter()
            .map(|(network, id)| (network.to_string(), id.to_string()))
            .collect()
    }

    /// Every ID belongs to one network and lies in it.
    fn check(ids: &NetworkIds) {
        assert_eq!(ids.ids.len(), ids.networks.len());
        for (network, id) in &ids.ids {
            assert_eq!(ids.networks[id], *network);
            assert_eq!(
                Prefix::new(IpAddr::V4(*id), network.len()).unwrap(),
                *network
            );
        }
    }

    fn expect(steps: &[&[&str]], expected: &[(&str, &str)]) {
        let mut found = ids(steps);
        let mut expected: Vec<(String, String)> = expected
            .iter()
            .map(|(n, i)| (n.to_string(), i.to_string()))
            .collect();
        found.sort();
        expected.sort();
        assert_eq!(found, expected, "{steps:?}");
    }

    #[test]
    fn a_network_without_a_conflict_has_its_address() {
        expect(
            &[&["10.0.0.0/8", "10.1.0.0/16", "192.0.2.1/32", "0.0.0.0/0"]],
            &[
                ("0.0.0.0/0", "0.0.0.0"),
                ("10.0.0.0/8", "10.0.0.0"),
                ("10.1.0.0/16", "10.1.0.0"),
                ("192.0.2.1/32", "192.0.2.1"),
            ],
        );
    }

    /// The example of RFC 2328 appendix E, with all networks known at once.
    #[test]
    fn of_new_networks_the_least_specific_has_the_address() {
        expect(
            &[&["10.0.0.0/24", "10.0.0.0/8", "10.0.0.0/16"]],
            &[
                ("10.0.0.0/8", "10.0.0.0"),
                ("10.0.0.0/16", "10.0.255.255"),
                ("10.0.0.0/24", "10.0.0.255"),
            ],
        );
    }

    #[test]
    fn a_network_keeps_its_id_while_others_come_and_go() {
        let (a, b) = ("10.0.0.0/16", "10.0.0.0/8");
        let second = [(a, "10.0.0.0"), (b, "10.255.255.255")];
        expect(&[&[a], &[a, b]], &second);
        expect(&[&[a], &[a, b], &[b]], &second[1..]);
        expect(
            &[&[a], &[a, b], &[b], &[a, b]],
            &[(a, "10.0.0.0"), second[1]],
        );
        expect(&[&[a, b], &[a]], &[(a, "10.0.255.255")]);
    }

    /// Only one ID is possible for them, so another network has to move.
    #[test]
    fn a_host_route_and_the_default_route_get_the_only_id_they_can_have() {
        expect(
            &[&["10.0.0.0/24"], &["10.0.0.0/24", "10.0.0.0/32"]],
            &[("10.0.0.0/24", "10.0.0.255"), ("10.0.0.0/32", "10.0.0.0")],
        );
        let (net16, net24) = ("10.0.0.0/16", "10.0.0.0/24");
        expect(
            &[&[net16, net24], &[net16, net24, "10.0.0.255/32"]],
            &[
                (net16, "10.0.0.0"),
                (net24, "10.0.0.254"),
                ("10.0.0.255/32", "10.0.0.255"),
            ],
        );
        expect(
            &[&["0.0.0.0/1"], &["0.0.0.0/1", "0.0.0.0/0"]],
            &[("0.0.0.0/1", "127.255.255.255"), ("0.0.0.0/0", "0.0.0.0")],
        );
    }

    #[test]
    fn a_network_that_host_routes_cover_completely_has_no_id() {
        expect(
            &[
                &["10.0.0.0/31"],
                &["10.0.0.0/31", "10.0.0.0/32", "10.0.0.1/32"],
            ],
            &[("10.0.0.0/32", "10.0.0.0"), ("10.0.0.1/32", "10.0.0.1")],
        );
    }

    /// All 63 networks in a /27, coming and going: whoever has no ID is covered.
    #[test]
    fn a_network_without_an_id_is_covered_by_more_specific_ones() {
        let all: Vec<Prefix> = (27..=32u8)
            .flat_map(|len| {
                (0..1u8 << (len - 27)).map(move |i| {
                    let host = i.checked_shl(u32::from(32 - len)).unwrap_or(0);
                    Prefix::new(Ipv4Addr::new(10, 0, 0, host).into(), len).unwrap()
                })
            })
            .collect();
        assert_eq!(all.len(), 63);
        let mut ids = NetworkIds::default();
        let mut seed = 1u64;
        for round in 0..2000 {
            let announced: Vec<Prefix> = all
                .iter()
                .filter(|_| {
                    seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    (seed >> 33) % 10 <= round % 10
                })
                .copied()
                .collect();
            ids.assign(announced.iter().copied());
            check(&ids);
            for network in announced.iter().filter(|n| ids.get(n).is_none()) {
                for id in candidates(*network) {
                    assert!(ids.networks[&id].len() > network.len(), "{network}");
                }
            }
        }
    }
}
