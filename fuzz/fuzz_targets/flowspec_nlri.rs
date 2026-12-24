#![no_main]
//! Fuzz `wren_bgp::flowspec` — the FlowSpec NLRI decoder (RFC 8955 component
//! types, the 1/2-byte length header, and the numeric/bitmask op lists it
//! walks). A FlowSpec NLRI arrives in an MP_REACH attribute from a peer, so the
//! decoder must never panic or loop on a malformed component stream. It runs for both
//! address families, as an IPv6 prefix is written differently (RFC 8956 §3.1).
use libfuzzer_sys::fuzz_target;
use wren_bgp::flowspec::{decode_nlris, FlowSpec};

const AFI_IPV4: u16 = 1;
const AFI_IPV6: u16 = 2;

fuzz_target!(|data: &[u8]| {
    // Single-NLRI and run-of-NLRIs entry points must never panic on any input.
    for afi in [AFI_IPV4, AFI_IPV6] {
        let _ = FlowSpec::decode(data, afi);
        let _ = decode_nlris(data, afi);
    }
});
