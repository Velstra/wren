//! What the log says about an UPDATE with an error (RFC 7606 §6).

use std::fmt::Write as _;

/// A message as it was received, for the log.
pub(super) fn hex(message: &[u8]) -> String {
    message.iter().fold(String::new(), |mut out, octet| {
        let _ = write!(out, "{octet:02x}");
        out
    })
}
