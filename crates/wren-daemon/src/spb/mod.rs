//! # Shortest Path Bridging (IEEE 802.1aq, RFC 6329)
//!
//! SPB runs its own level-1, point-to-point IS-IS instance on the bridge's NNI
//! ports. This module builds what that instance sends:
//!
//! * [`hello`]: the Hello TLVs (NLPID `0xC1`, MT-Port-Cap with the ECT-VID
//!   tuples) and the rules a neighbour's Hello must meet for an adjacency.
//! * [`originate`]: the LSP content (SPB-Inst, SPBM-SI, SPBV-ADDR, SPB-Metric)
//!   split over sub-TLVs, TLVs and fragments, never cut.

// The runner that sends these arrives with the next change.
#[allow(dead_code)]
mod hello;
#[allow(dead_code)]
mod originate;
