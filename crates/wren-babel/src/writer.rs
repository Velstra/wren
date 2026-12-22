//! Packing TLVs into packets. A receiver starts every packet with an empty parser
//! state (RFC 8966 §4.5), so the router-id and next hop that an Update relies on have
//! to be in the same packet, before it.

use std::net::Ipv4Addr;

use crate::tlv::Tlv;
use crate::{RouterId, HEADER_LEN, MAGIC, VERSION};

/// The largest packet we send: what fits the minimum IPv6 MTU of 1280 octets, less
/// the IPv6 and UDP headers.
pub(crate) const MAX_PACKET: usize = 1280 - 48;

/// The router-id and IPv4 next hop an Update is advertised with. Without an IPv4
/// next hop none is written.
#[derive(Clone, Copy)]
pub(crate) struct Context {
    pub router_id: RouterId,
    pub next_hop: Option<Ipv4Addr>,
}

/// Collects TLVs and splits them into packets.
#[derive(Default)]
pub(crate) struct PacketWriter {
    packets: Vec<Vec<u8>>,
    body: Vec<u8>,
    /// The parser state of a receiver at the end of `body`.
    router_id: Option<RouterId>,
    next_hop: Option<Ipv4Addr>,
}

impl PacketWriter {
    /// Add a TLV that needs no context.
    pub fn push(&mut self, tlv: &Tlv) {
        self.append(None, tlv);
    }

    /// Add an Update, and the Router-Id and Next Hop TLVs it needs.
    pub fn push_update(&mut self, context: Context, tlv: &Tlv) {
        self.append(Some(context), tlv);
    }

    fn append(&mut self, context: Option<Context>, tlv: &Tlv) {
        let mut bytes = self.encode(context, tlv);
        if !self.body.is_empty() && HEADER_LEN + self.body.len() + bytes.len() > MAX_PACKET {
            self.cut();
            bytes = self.encode(context, tlv);
        }
        self.body.extend_from_slice(&bytes);
        if let Some(c) = context {
            self.router_id = Some(c.router_id);
            self.next_hop = c.next_hop.or(self.next_hop);
        }
    }

    /// `tlv` with whatever the current packet does not say yet.
    fn encode(&self, context: Option<Context>, tlv: &Tlv) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(c) = context {
            if self.router_id != Some(c.router_id) {
                Tlv::RouterId(c.router_id).encode(&mut out);
            }
            if let Some(ip) = c.next_hop.filter(|ip| self.next_hop != Some(*ip)) {
                Tlv::NextHop(ip.into()).encode(&mut out);
            }
        }
        tlv.encode(&mut out);
        out
    }

    fn cut(&mut self) {
        let body = std::mem::take(&mut self.body);
        let mut packet = vec![MAGIC, VERSION];
        packet.extend_from_slice(&(body.len() as u16).to_be_bytes());
        packet.extend_from_slice(&body);
        self.packets.push(packet);
        self.router_id = None;
        self.next_hop = None;
    }

    /// The packets, none of them empty.
    pub fn finish(mut self) -> Vec<Vec<u8>> {
        if !self.body.is_empty() {
            self.cut();
        }
        self.packets
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Packet;

    #[test]
    fn every_packet_carries_the_context_of_its_updates() {
        let context = Context {
            router_id: [7; 8],
            next_hop: Some(Ipv4Addr::new(10, 0, 0, 1)),
        };
        let mut w = PacketWriter::default();
        for i in 0..200u8 {
            let update = Tlv::Update {
                flags: 0,
                interval: 1600,
                seqno: 1,
                metric: 0,
                prefix: format!("10.1.{i}.0/24").parse().unwrap(),
                v4_via_v6: false,
            };
            w.push_update(context, &update);
        }
        let packets = w.finish();
        assert!(packets.len() > 1);
        let mut updates = 0;
        for p in &packets {
            assert!(p.len() <= MAX_PACKET);
            let body = Packet::decode(p).unwrap().body;
            assert_eq!(body[0], Tlv::RouterId([7; 8]));
            assert_eq!(body[1], Tlv::NextHop("10.0.0.1".parse().unwrap()));
            assert!(body[2..].iter().all(|t| matches!(t, Tlv::Update { .. })));
            updates += body.len() - 2;
        }
        assert_eq!(updates, 200);
    }

    #[test]
    fn nothing_written_is_no_packet() {
        assert!(PacketWriter::default().finish().is_empty());
    }
}
