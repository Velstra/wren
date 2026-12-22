//! The Authentication Trailer (RFC 7166) against Hellos captured from FRR 10.7.1
//! and BIRD 3.4.1. They were sent from `fe80::ff:fe00:2` to `ff02::5` with SA ID 1,
//! HMAC-SHA-256 and the first 8, 30, 31, 40 or 64 bytes of [`KEY`].

use std::net::Ipv6Addr;

use wren_ospfv3::hmac::hmac_sha256;
use wren_ospfv3::packet::{Auth, DecodeError, Packet};
use wren_ospfv3::ALL_SPF_ROUTERS;

const SRC: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0xff, 0xfe00, 2);
const KEY: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
/// The fixed part of the trailer and the digest.
const TRAILER_LEN: usize = 16 + 32;
/// The options octets of a Hello: after the common header, the Interface ID and
/// the priority.
const HELLO_OPTIONS: usize = 16 + 5;

const FRR: [(usize, &str); 5] = [
    (
        8,
        "030100240a00000200000000000000000000000301000413000a0028000000000000000000010030000000010000\
         0000000000012733ab4d3c1380983cf0911e5a43d4e10c2f4fc00a439c092a366ba4c89871e3",
    ),
    (
        30,
        "030100240a00000200000000000000000000000301000413000a0028000000000000000000010030000000010000\
         000100000001e64cb810f80fd2dfbb393e68c4cdf3054473453d946c69f27eee089126365b7e",
    ),
    (
        31,
        "030100240a00000200000000000000000000000301000413000a0028000000000000000000010030000000010000\
         0002000000012172be45cd37e58517176b3efdc5ac44bd48cbd148370e138816ff65447d02fd",
    ),
    (
        40,
        "030100240a00000200000000000000000000000301000413000a0028000000000000000000010030000000010000\
         000300000001263bd434749a418fa0290eb9b99d90eb29719bebbf04ce6105669ee9fc675ca3",
    ),
    (
        64,
        "030100240a00000200000000000000000000000301000413000a0028000000000000000000010030000000010000\
         000400000001dd3114686bdc740dc77f1195cc69b71eb2550cdac4e42a3e9f83c94528053ae8",
    ),
];

const BIRD: [(usize, &str); 3] = [
    (
        8,
        "030100240a00000200000000000000000000000301000513000a0028000000000000000000010030000000010000\
         00000000000243d62b0d5c051c9424c284192a98972daaa2367712cafd62c84d70a7b1b8f2cf",
    ),
    (
        30,
        "030100240a00000200000000000000000000000301000513000a0028000000000000000000010030000000010000\
         000000000002d02f8c316ff17cc2a78de7ad2747917d14939cb0f493116b8576440379e5f187",
    ),
    (
        64,
        "030100240a00000200000000000000000000000301000513000a0028000000000000000000010030000000010000\
         000000000002e567f4a2806e7595d2364f851c6606477c38eed76ed337073c2fe5cb42c73d1c",
    ),
];

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn auth(key: &[u8], seq: u64) -> Auth {
    Auth::Hmac {
        sa_id: 1,
        key: key.to_vec(),
        seq,
    }
}

fn decode(bytes: &[u8], key: &[u8]) -> Result<Packet, DecodeError> {
    Packet::decode_auth(bytes, SRC, ALL_SPF_ROUTERS, &auth(key, 0))
}

/// `packet` with a trailer for an 8-byte key, digested here and not by the codec.
fn signed(packet: &[u8]) -> Vec<u8> {
    let mut out = packet.to_vec();
    out.extend_from_slice(&unhex("00010030000000010000000000000007"));
    let mut message = out.clone();
    message.extend_from_slice(&SRC.octets());
    message.extend_from_slice(&unhex("878fe1f3878fe1f3878fe1f3878fe1f3"));
    let key = [&KEY[..8], &[0, 1]].concat();
    out.extend_from_slice(&hmac_sha256(&key, &message));
    out
}

/// FRR's Hello without its trailer.
fn hello() -> Vec<u8> {
    let bytes = unhex(FRR[0].1);
    bytes[..bytes.len() - TRAILER_LEN].to_vec()
}

#[test]
fn hellos_of_frr_and_bird_verify_and_are_reproduced_byte_for_byte() {
    for (len, hex) in FRR.into_iter().chain(BIRD) {
        let bytes = unhex(hex);
        let packet = decode(&bytes, &KEY[..len]).unwrap_or_else(|e| panic!("key of {len}: {e}"));
        assert!(packet.as_hello().is_some());
        let seq = Packet::crypto_seq(&bytes).expect("a sequence number");
        assert_eq!(
            packet.encode_auth(SRC, ALL_SPF_ROUTERS, &auth(&KEY[..len], seq)),
            bytes,
            "key of {len} bytes"
        );
        assert_eq!(decode(&bytes, b"wrong"), Err(DecodeError::BadAuth));
    }
}

#[test]
fn a_link_local_signaling_block_is_skipped_and_authenticated() {
    let mut packet = hello();
    packet[HELLO_OPTIONS + 1] |= 0x02; // the L-bit
    let lls = unhex("00000003000100040000000a"); // checksum 0, three words, one TLV
    packet.extend_from_slice(&lls);
    let bytes = signed(&packet);
    assert!(decode(&bytes, &KEY[..8]).unwrap().as_hello().is_some());
    assert_eq!(Packet::crypto_seq(&bytes), Some(7));

    let mut changed = bytes.clone();
    changed[packet.len() - 1] ^= 1;
    assert_eq!(decode(&changed, &KEY[..8]), Err(DecodeError::BadAuth));

    // A block that claims to be longer than the packet, or shorter than its header.
    for length in [0u8, 0xff] {
        let mut wrong = packet.clone();
        let at = wrong.len() - lls.len() + 3;
        wrong[at] = length;
        assert_eq!(
            decode(&signed(&wrong), &KEY[..8]),
            Err(DecodeError::BadAuth)
        );
        assert_eq!(Packet::crypto_seq(&signed(&wrong)), None);
    }
}

#[test]
fn a_hello_without_the_at_bit_is_dropped() {
    let mut packet = hello();
    assert!(decode(&signed(&packet), &KEY[..8]).is_ok());
    packet[HELLO_OPTIONS + 1] &= !0x04;
    assert_eq!(
        decode(&signed(&packet), &KEY[..8]),
        Err(DecodeError::BadAuth)
    );
}

#[test]
fn a_checksum_the_sender_filled_in_is_digested_but_not_verified() {
    let mut packet = hello();
    packet[12..14].copy_from_slice(&[0xab, 0xcd]);
    let bytes = signed(&packet);
    assert!(decode(&bytes, &KEY[..8]).is_ok());

    let mut changed = bytes;
    changed[12] ^= 1;
    assert_eq!(decode(&changed, &KEY[..8]), Err(DecodeError::BadAuth));
}
