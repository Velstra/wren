#![no_main]
//! Fuzz `wren_bgp::vpn` — the VPN-IPv4 NLRI decoder (RFC 4364 §4.3.4 with the
//! RFC 8277 label encoding) and the VPN next-hop reader. Re-encodes whatever
//! decodes, as an advertisement and as a withdrawal, so the encoders are fuzzed
//! against decoder-accepted shapes too.
use libfuzzer_sys::fuzz_target;
use wren_bgp::vpn::{
    decode_vpn_next_hop, decode_vpn_nlri, decode_vpn_nlris, encode_vpn_nlri, encode_vpn_withdraw,
};

fuzz_target!(|data: &[u8]| {
    // Decode must never panic or loop on any input.
    if let Some((nlri, _used)) = decode_vpn_nlri(data) {
        let mut buf = Vec::new();
        encode_vpn_nlri(&mut buf, &nlri);
        encode_vpn_withdraw(&mut buf, &nlri);
    }
    let _ = decode_vpn_nlris(data);
    let _ = decode_vpn_next_hop(data);
});
