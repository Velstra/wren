//! Distribution of a router's link state over LSP fragments (ISO/IEC 10589 §7.3.7).
//!
//! An LSP has to fit in one packet, so a router with more to say sends up to 256 of
//! them, numbered by the last octet of the LSP ID. [`LspPacker`] decides which entry
//! goes into which fragment. An entry stays in its fragment for as long as it exists:
//! a change then affects only the fragments of the entries that changed. If the entries
//! were packed in sequence, a new one would shift all that follow it: on average half of
//! the fragments would change, and an entry could be missing at a neighbour while it moves
//! from one to the next. Only when all fragments are full can an entry lose its place.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::tlv::{encode_all, ExtIpReach, ExtIsReach, Ipv6Reach, Tlv};

/// The largest LSP a router originates, in bytes: every IS-IS link has to carry one of
/// this size (ISO 10589 originatingL1LSPBufferSize, originatingL2LSPBufferSize).
pub const LSP_MAX_LEN: usize = 1492;
/// The fixed header of an LSP: the common header (8), then PDU length, lifetime, LSP ID,
/// sequence number, checksum and flags (19).
pub const LSP_HEADER_LEN: usize = 27;
/// How many fragments an LSP can have.
const MAX_FRAGMENTS: usize = 256;
/// The largest TLV value.
const TLV_MAX: usize = u8::MAX as usize;

/// What a router announces, apart from the TLVs at the start of fragment zero.
#[derive(Clone, Default, Debug)]
pub struct LinkState {
    /// The neighbours (TLV 22).
    pub neighbors: Vec<ExtIsReach>,
    /// The IPv4 interface addresses (TLV 132).
    pub v4_addrs: Vec<Ipv4Addr>,
    /// The IPv6 interface addresses (TLV 232).
    pub v6_addrs: Vec<Ipv6Addr>,
    /// The IPv4 prefixes (TLV 135).
    pub v4_reach: Vec<ExtIpReach>,
    /// The IPv6 prefixes (TLV 236).
    pub v6_reach: Vec<Ipv6Reach>,
}

/// The TLVs of each fragment, by its number.
#[derive(Clone, PartialEq, Eq, Default, Debug)]
pub struct Packed {
    /// The fragments in use. Fragment zero always is.
    pub fragments: BTreeMap<u8, Vec<Tlv>>,
    /// How many entries found no room in any fragment.
    pub left_out: usize,
}

/// What identifies an entry, whatever its metric.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Key {
    Neighbor([u8; 7]),
    V4Addr(Ipv4Addr),
    V6Addr(Ipv6Addr),
    V4Reach(Ipv4Addr, u8),
    V6Reach(Ipv6Addr, u8),
}

/// How many lists [`LinkState`] has.
const LISTS: usize = 5;

impl Key {
    /// Whether it is a neighbour or an address, and not a prefix.
    fn is_link(&self) -> bool {
        self.list() < 3
    }

    /// The number of its list.
    fn list(&self) -> usize {
        match self {
            Key::Neighbor(_) => 0,
            Key::V4Addr(_) => 1,
            Key::V6Addr(_) => 2,
            Key::V4Reach(..) => 3,
            Key::V6Reach(..) => 4,
        }
    }
}

/// The entries of one list in one fragment.
#[derive(Clone, Copy, Default)]
struct ListLen {
    /// Their length in bytes.
    bytes: usize,
    /// The length of the longest one.
    longest: usize,
}

impl ListLen {
    fn with(self, len: usize) -> ListLen {
        ListLen {
            bytes: self.bytes + len,
            longest: self.longest.max(len),
        }
    }

    /// The length of the list with its TLV headers, at most.
    ///
    /// How well the entries fill the TLVs depends on their order. In each TLV but the
    /// last, at most `longest - 1` bytes are unused, or the next entry would be in it.
    fn encoded(self) -> usize {
        let filled = (TLV_MAX + 1).saturating_sub(self.longest).max(1);
        self.bytes + 2 * self.bytes.div_ceil(filled)
    }
}

/// The space used in one fragment.
#[derive(Clone, Copy, Default)]
struct Used {
    head: usize,
    lists: [ListLen; LISTS],
}

impl Used {
    /// Add an entry of `len` bytes to `list` if it fits into `room` bytes.
    fn add(&mut self, list: usize, len: usize, room: usize) -> bool {
        let mut lists = self.lists;
        lists[list] = lists[list].with(len);
        let total = self.head + lists.iter().map(|l| l.encoded()).sum::<usize>();
        let fits = total <= room;
        if fits {
            self.lists = lists;
        }
        fits
    }
}

/// Distributes the entries of one LSP over its fragments, and remembers where each is.
#[derive(Clone, Default, Debug)]
pub struct LspPacker {
    /// The fragment of each entry. The number tells entries with the same key apart,
    /// such as the same neighbour on two links.
    placed: BTreeMap<(Key, u32), u8>,
}

impl LspPacker {
    /// Distribute `state` over fragments with room for `room` bytes of TLVs each. `head`
    /// are the TLVs at the start of fragment zero.
    ///
    /// If all fragments are full, neighbours and addresses go before prefixes, and entries
    /// that are in a fragment before new ones.
    pub fn pack(&mut self, head: &[Tlv], state: &LinkState, room: usize) -> Packed {
        let entries = numbered(entries(state));
        let mut bytes = Vec::new();
        encode_all(head, &mut bytes);
        let links = entries.partition_point(|(key, _)| key.0.is_link());
        let mut placed = self.place(&[&entries], bytes.len(), room);
        if entries[..links]
            .iter()
            .any(|(key, _)| !placed.contains_key(key))
        {
            // Without its neighbours, the router is cut off. They displace prefixes.
            let groups = [&entries[..links], &entries[links..]];
            placed = self.place(&groups, bytes.len(), room);
        }
        self.placed = placed;

        let mut parts: BTreeMap<u8, LinkState> = BTreeMap::new();
        parts.insert(0, LinkState::default());
        let mut fragment = entries.iter().map(|(key, _)| self.placed.get(key).copied());
        let mut left_out = 0;
        // In the order of `entries`.
        macro_rules! share_out {
            ($list:ident) => {
                for entry in &state.$list {
                    match fragment.next().expect("one for each entry") {
                        Some(n) => parts.entry(n).or_default().$list.push(entry.clone()),
                        None => left_out += 1,
                    }
                }
            };
        }
        share_out!(neighbors);
        share_out!(v4_addrs);
        share_out!(v6_addrs);
        share_out!(v4_reach);
        share_out!(v6_reach);

        let fragments = parts
            .into_iter()
            .map(|(n, part)| {
                let mut tlvs = if n == 0 { head.to_vec() } else { Vec::new() };
                tlvs.extend(part.into_tlvs());
                (n, tlvs)
            })
            .collect();
        Packed {
            fragments,
            left_out,
        }
    }

    /// Find a fragment for each entry: for one group after the other, first for those that
    /// have one already and then for the new ones. `head` is the length of the TLVs at the
    /// start of fragment zero.
    fn place(
        &self,
        groups: &[&[((Key, u32), usize)]],
        head: usize,
        room: usize,
    ) -> BTreeMap<(Key, u32), u8> {
        let mut used = vec![Used::default()];
        used[0].head = head;
        let mut placed = BTreeMap::new();
        // Where to start the search for an entry of this list and length. Fragments only
        // fill up, so those before have no room for another one either.
        let mut start: BTreeMap<(usize, usize), usize> = BTreeMap::new();
        for group in groups {
            for (key, len) in *group {
                if let Some(&n) = self.placed.get(key) {
                    let n = usize::from(n);
                    if used.len() <= n {
                        used.resize(n + 1, Used::default());
                    }
                    if used[n].add(key.0.list(), *len, room) {
                        placed.insert(*key, n as u8);
                    }
                }
            }
            for (key, len) in *group {
                if placed.contains_key(key) {
                    continue;
                }
                let n = start.entry((key.0.list(), *len)).or_default();
                while *n < MAX_FRAGMENTS {
                    if used.len() <= *n {
                        used.push(Used::default());
                    }
                    if used[*n].add(key.0.list(), *len, room) {
                        placed.insert(*key, *n as u8);
                        break;
                    }
                    *n += 1;
                }
            }
        }
        placed
    }
}

impl LinkState {
    fn into_tlvs(self) -> Vec<Tlv> {
        let lists = [
            (!self.neighbors.is_empty()).then_some(Tlv::ExtendedIsReachability(self.neighbors)),
            (!self.v4_addrs.is_empty()).then_some(Tlv::Ipv4InterfaceAddresses(self.v4_addrs)),
            (!self.v6_addrs.is_empty()).then_some(Tlv::Ipv6InterfaceAddresses(self.v6_addrs)),
            (!self.v4_reach.is_empty()).then_some(Tlv::ExtendedIpReachability(self.v4_reach)),
            (!self.v6_reach.is_empty()).then_some(Tlv::Ipv6Reachability(self.v6_reach)),
        ];
        lists.into_iter().flatten().flat_map(Tlv::split).collect()
    }
}

/// The key and the encoded length of every entry, list by list.
fn entries(state: &LinkState) -> Vec<(Key, usize)> {
    let sub = |s: &Option<Vec<u8>>| s.as_ref().map_or(0, |s| 1 + s.len());
    let bytes = |bits: u8| usize::from(bits).div_ceil(8);
    let mut out = Vec::new();
    out.extend(
        state
            .neighbors
            .iter()
            .map(|r| (Key::Neighbor(r.neighbor_id), 11 + r.sub_tlvs.len())),
    );
    out.extend(state.v4_addrs.iter().map(|a| (Key::V4Addr(*a), 4)));
    out.extend(state.v6_addrs.iter().map(|a| (Key::V6Addr(*a), 16)));
    out.extend(state.v4_reach.iter().map(|r| {
        let len = 5 + bytes(r.prefix_len) + sub(&r.sub_tlvs);
        (Key::V4Reach(r.prefix, r.prefix_len), len)
    }));
    out.extend(state.v6_reach.iter().map(|r| {
        let len = 6 + bytes(r.prefix_len) + sub(&r.sub_tlvs);
        (Key::V6Reach(r.prefix, r.prefix_len), len)
    }));
    out
}

/// Number the entries that have the same key.
fn numbered(entries: Vec<(Key, usize)>) -> Vec<((Key, u32), usize)> {
    let mut seen: BTreeMap<Key, u32> = BTreeMap::new();
    let number = |(key, len)| {
        let n = seen.entry(key).or_default();
        *n += 1;
        ((key, *n), len)
    };
    entries.into_iter().map(number).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlv::decode_all;
    use crate::AreaAddress;

    const ROOM: usize = LSP_MAX_LEN - LSP_HEADER_LEN;

    fn head() -> Vec<Tlv> {
        vec![Tlv::AreaAddresses(vec![AreaAddress(vec![0x49, 0, 1])])]
    }

    fn v4(i: u32, prefix_len: u8, metric: u32) -> ExtIpReach {
        let mask = u32::MAX
            .checked_shl(32 - u32::from(prefix_len))
            .unwrap_or(0);
        ExtIpReach {
            metric,
            up_down: false,
            prefix_len,
            prefix: Ipv4Addr::from((0x0a00_0000 + i * 256) & mask),
            sub_tlvs: None,
        }
    }

    fn v6(i: u32, prefix_len: u8) -> Ipv6Reach {
        let mask = u128::MAX
            .checked_shl(128 - u32::from(prefix_len))
            .unwrap_or(0);
        Ipv6Reach {
            metric: 10,
            up_down: false,
            external: true,
            prefix_len,
            prefix: Ipv6Addr::from((0x2001_0db8 << 96 | u128::from(i) << 64) & mask),
            sub_tlvs: None,
        }
    }

    fn neighbor(i: u32) -> ExtIsReach {
        let b = i.to_be_bytes();
        ExtIsReach {
            neighbor_id: [2, 0, 0, b[2], b[3], 0, 0],
            metric: 10,
            sub_tlvs: vec![],
        }
    }

    /// `n` entries in each list, with prefixes of many lengths.
    fn state(n: u32) -> LinkState {
        LinkState {
            neighbors: (0..n).map(neighbor).collect(),
            v4_addrs: (0..n).map(Ipv4Addr::from).collect(),
            v6_addrs: (0..n).map(|i| Ipv6Addr::from(u128::from(i))).collect(),
            v4_reach: (0..n).map(|i| v4(i, (i * 7 % 33) as u8, 10)).collect(),
            v6_reach: (0..n).map(|i| v6(i, (i * 37 % 129) as u8)).collect(),
        }
    }

    /// Check each fragment on the wire, and put them together again.
    fn unpack(packed: &Packed, room: usize) -> LinkState {
        let mut all = LinkState::default();
        for (n, tlvs) in &packed.fragments {
            let mut wire = Vec::new();
            encode_all(tlvs, &mut wire);
            assert!(wire.len() <= room, "fragment {n}: {} bytes", wire.len());
            assert_eq!(decode_all(&wire).as_ref(), Some(tlvs), "fragment {n}");
            for t in tlvs.iter().cloned() {
                match t {
                    Tlv::ExtendedIsReachability(l) => all.neighbors.extend(l),
                    Tlv::Ipv4InterfaceAddresses(l) => all.v4_addrs.extend(l),
                    Tlv::Ipv6InterfaceAddresses(l) => all.v6_addrs.extend(l),
                    Tlv::ExtendedIpReachability(l) => all.v4_reach.extend(l),
                    Tlv::Ipv6Reachability(l) => all.v6_reach.extend(l),
                    Tlv::AreaAddresses(_) => assert_eq!(*n, 0),
                    t => panic!("unexpected {t:?}"),
                }
            }
        }
        all
    }

    fn keys(state: &LinkState) -> Vec<Key> {
        let mut keys: Vec<Key> = entries(state).into_iter().map(|(k, _)| k).collect();
        keys.sort();
        keys
    }

    #[test]
    fn every_entry_is_in_one_fragment_and_every_fragment_fits() {
        for room in [ROOM, ROOM - 40, 300] {
            for n in [0, 1, 17, 40, 200, 700] {
                let state = state(n);
                let packed = LspPacker::default().pack(&head(), &state, room);
                let all = unpack(&packed, room);
                assert_eq!(keys(&all).len() + packed.left_out, keys(&state).len());
                if room > 300 {
                    assert_eq!(packed.left_out, 0);
                    assert_eq!(keys(&all), keys(&state));
                }
            }
        }
    }

    #[test]
    fn a_small_router_has_one_fragment_and_a_large_one_fills_them() {
        let packed = LspPacker::default().pack(&head(), &LinkState::default(), ROOM);
        assert_eq!(packed.fragments, BTreeMap::from([(0, head())]));

        // 181 prefixes in 6 TLVs need 1460 of the 1465 bytes.
        let state = LinkState {
            v4_reach: (0..5000).map(|i| v4(i, 24, 10)).collect(),
            ..LinkState::default()
        };
        let packed = LspPacker::default().pack(&head(), &state, ROOM);
        assert_eq!(packed.fragments.len(), 5000_usize.div_ceil(181));
        assert_eq!(packed.left_out, 0);
    }

    #[test]
    fn a_change_affects_only_the_fragments_of_the_entries_that_changed() {
        let mut packer = LspPacker::default();
        let mut state = LinkState {
            v4_reach: (0..2000).map(|i| v4(i * 2, 24, 10)).collect(),
            ..LinkState::default()
        };
        let before = packer.pack(&head(), &state, ROOM);
        let changed = |a: &Packed, b: &Packed| -> Vec<u8> {
            let all = 0..=u8::MAX;
            all.filter(|n| a.fragments.get(n) != b.fragments.get(n))
                .collect()
        };
        // Packed again, all stays the same.
        assert_eq!(changed(&before, &packer.pack(&head(), &state, ROOM)), []);

        // Another metric for one prefix.
        state.v4_reach[1000].metric = 20;
        let metric = packer.pack(&head(), &state, ROOM);
        assert_eq!(changed(&before, &metric).len(), 1);

        // One prefix goes, and a new one with a lower address takes its place.
        let gone = state.v4_reach.remove(1500);
        let removed = packer.pack(&head(), &state, ROOM);
        let of_gone = changed(&metric, &removed);
        assert_eq!(of_gone.len(), 1);
        assert!(!unpack(&removed, ROOM).v4_reach.contains(&gone));
        state.v4_reach.insert(1, v4(1, 24, 10));
        let added = packer.pack(&head(), &state, ROOM);
        assert_eq!(changed(&removed, &added), of_gone);

        // The entries of one fragment go, and so does the fragment.
        let third = match &added.fragments[&3][0] {
            Tlv::ExtendedIpReachability(_) => added.fragments[&3].clone(),
            t => panic!("unexpected {t:?}"),
        };
        let in_third = |r: &ExtIpReach| {
            third
                .iter()
                .any(|t| matches!(t, Tlv::ExtendedIpReachability(l) if l.contains(r)))
        };
        state.v4_reach.retain(|r| !in_third(r));
        let without = packer.pack(&head(), &state, ROOM);
        assert_eq!(changed(&added, &without), [3]);
        assert!(!without.fragments.contains_key(&3));
    }

    #[test]
    fn many_random_changes_keep_every_entry_and_every_limit() {
        let mut packer = LspPacker::default();
        let mut present = BTreeMap::new();
        let mut seed = 1u32;
        for step in 0..3000 {
            // A linear congruential generator is random enough.
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let i = (seed >> 16) % 900;
            if present.remove(&i).is_none() {
                present.insert(i, ((i * 7 % 33) as u8, (i * 37 % 129) as u8));
            }
            if step % 10 != 0 {
                continue;
            }
            let links = present.keys().filter(|i| *i % 5 == 0);
            let state = LinkState {
                neighbors: links.clone().map(|i| neighbor(*i)).collect(),
                v4_addrs: links.map(|i| Ipv4Addr::from(*i)).collect(),
                v4_reach: present.iter().map(|(i, l)| v4(*i, l.0, 10)).collect(),
                v6_reach: present.iter().map(|(i, l)| v6(*i, l.1)).collect(),
                ..LinkState::default()
            };
            let packed = packer.pack(&head(), &state, ROOM);
            assert_eq!(keys(&unpack(&packed, ROOM)), keys(&state), "step {step}");
        }
    }

    #[test]
    fn the_same_neighbour_on_two_links_is_listed_twice() {
        let mut packer = LspPacker::default();
        let state = LinkState {
            neighbors: vec![neighbor(1), neighbor(1)],
            ..LinkState::default()
        };
        let packed = packer.pack(&head(), &state, ROOM);
        assert_eq!(unpack(&packed, ROOM).neighbors, state.neighbors);
    }

    #[test]
    fn what_does_not_fit_in_256_fragments_is_counted() {
        let mut packer = LspPacker::default();
        let mut state = LinkState {
            v4_reach: (0..5000).map(|i| v4(i, 24, 10)).collect(),
            ..LinkState::default()
        };
        let packed = packer.pack(&head(), &state, 100);
        assert_eq!(packed.fragments.len(), 256);
        let kept = unpack(&packed, 100).v4_reach;
        assert_eq!(kept.len() + packed.left_out, 5000);
        assert!(packed.left_out > 0);
        // Those that were in stay in, even if the new ones come first.
        state.v4_reach.insert(0, v4(100_000, 24, 10));
        let again = packer.pack(&head(), &state, 100);
        assert_eq!(unpack(&again, 100).v4_reach, kept);
        // A new neighbour displaces prefixes, but only a few.
        state.neighbors.push(neighbor(1));
        let full = unpack(&packer.pack(&head(), &state, 100), 100);
        assert_eq!(full.neighbors, state.neighbors);
        let gone = kept.iter().filter(|r| !full.v4_reach.contains(r)).count();
        assert!((1..=3).contains(&gone), "{gone} prefixes displaced");
        // As soon as there is room, the others follow.
        state.v4_reach.truncate(3000);
        assert_eq!(packer.pack(&head(), &state, 100).left_out, 0);
    }
}
