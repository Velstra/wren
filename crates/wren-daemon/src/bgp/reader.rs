//! Reading BGP messages from a session's socket.

use anyhow::{Context as _, Result};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use wren_bgp::message::{AddPath, Message};
use wren_bgp::{HEADER_LEN, MARKER, MAX_MESSAGE_LEN};

/// How much is read from the socket at once: a few dozen full-size messages.
const READ_BUFFER: usize = 64 * 1024;

/// Splits a session's byte stream into BGP messages.
///
/// The session waits for a message in a `select!` next to its timers and its command
/// queue, so a wait is abandoned whenever one of those is ready first — also when half
/// a message has already been taken from the socket. Those bytes stay in `buf`, which
/// outlives the wait: [`Self::next`] is cancel-safe. Losing them would shift every
/// later message, and the session would end on a bad marker.
pub(super) struct MessageReader<R> {
    rd: R,
    /// Received bytes; those before `consumed` belong to messages already returned.
    buf: Vec<u8>,
    consumed: usize,
    /// Where the message returned last begins in `buf`.
    last: usize,
}

impl<R: AsyncRead + Unpin> MessageReader<R> {
    pub(super) fn new(rd: R) -> Self {
        Self {
            rd,
            buf: Vec::with_capacity(READ_BUFFER),
            consumed: 0,
            last: 0,
        }
    }

    /// The octets of the message that [`Self::next`] returned last, or could not decode.
    pub(super) fn last_message(&self) -> &[u8] {
        &self.buf[self.last..self.consumed]
    }

    /// The next message. `four_octet` is the session's negotiated AS_PATH width for
    /// decoding an UPDATE (RFC 6793), `add_path` whether its NLRI carry Path
    /// Identifiers (RFC 7911); both may differ from one call to the next.
    pub(super) async fn next(&mut self, four_octet: bool, add_path: AddPath) -> Result<Message> {
        loop {
            let pending = &self.buf[self.consumed..];
            if let Some(len) = message_len(pending)? {
                let msg = Message::decode(&pending[..len], four_octet, add_path)
                    .context("decoding BGP message");
                self.last = self.consumed;
                self.consumed += len;
                return msg;
            }
            // Only the start of a message is left, if anything: make room behind it.
            self.buf.drain(..self.consumed);
            (self.last, self.consumed) = (0, 0);
            let n = self
                .rd
                .read_buf(&mut self.buf)
                .await
                .context("reading from the BGP peer")?;
            if n == 0 {
                anyhow::bail!("the BGP peer closed the connection");
            }
        }
    }
}

/// The length of the message at the start of `buf`, from its header (RFC 4271 §4.1),
/// or `None` while it has not arrived in full.
fn message_len(buf: &[u8]) -> Result<Option<usize>> {
    if buf.len() < HEADER_LEN {
        return Ok(None);
    }
    if buf[..MARKER.len()] != MARKER {
        anyhow::bail!("bad BGP marker");
    }
    let len = u16::from_be_bytes([buf[16], buf[17]]) as usize;
    if !(HEADER_LEN..=MAX_MESSAGE_LEN).contains(&len) {
        anyhow::bail!("bad BGP length {len}");
    }
    Ok((buf.len() >= len).then_some(len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt as _;
    use wren_bgp::message::Update;

    const NO_ADD_PATH: fn() -> AddPath = || AddPath::ipv4(false);

    fn withdraw(prefix: &str) -> Message {
        Message::Update(Update {
            withdrawn: vec![prefix.parse().unwrap()],
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn an_abandoned_wait_loses_no_bytes() {
        // Each message arrives in two halves, and between them the wait is dropped —
        // what `select!` does when a timer or a command is ready first. Cut inside the
        // header as well as inside the body.
        for cut in [1, HEADER_LEN - 1, HEADER_LEN, HEADER_LEN + 2] {
            let (mut peer, ours) = tokio::io::duplex(1 << 16);
            let mut reader = MessageReader::new(ours);
            for prefix in ["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"] {
                let wire = withdraw(prefix).encode(true, NO_ADD_PATH());
                peer.write_all(&wire[..cut]).await.unwrap();
                let wait = reader.next(true, NO_ADD_PATH());
                assert!(
                    tokio::time::timeout(Duration::from_millis(5), wait)
                        .await
                        .is_err(),
                    "half a message is not a message"
                );
                peer.write_all(&wire[cut..]).await.unwrap();
                let msg = reader.next(true, NO_ADD_PATH()).await.unwrap();
                assert_eq!(msg, withdraw(prefix), "cut after {cut} octets");
            }
        }
    }

    #[tokio::test]
    async fn messages_that_arrive_together_are_returned_one_by_one() {
        let (mut peer, ours) = tokio::io::duplex(1 << 20);
        let mut reader = MessageReader::new(ours);
        // More than one read buffer holds, so messages straddle the refills.
        let count = 3 * READ_BUFFER / 26;
        let prefix = |k: usize| format!("10.{}.{}.0/24", k / 256, k % 256);
        let mut wire = Vec::new();
        for k in 0..count {
            wire.extend(withdraw(&prefix(k)).encode(true, NO_ADD_PATH()));
        }
        tokio::spawn(async move { peer.write_all(&wire).await.unwrap() });
        for k in 0..count {
            let msg = reader.next(true, NO_ADD_PATH()).await.unwrap();
            assert_eq!(msg, withdraw(&prefix(k)));
            assert_eq!(reader.last_message(), msg.encode(true, NO_ADD_PATH()));
        }
        assert!(
            reader.next(true, NO_ADD_PATH()).await.is_err(),
            "the peer closed"
        );
    }

    #[tokio::test]
    async fn a_bad_marker_or_length_ends_the_stream() {
        for (at, value) in [(0, 0), (16, 0xff), (17, 3)] {
            let (mut peer, ours) = tokio::io::duplex(1 << 10);
            let mut wire = Message::Keepalive.encode(true, NO_ADD_PATH());
            wire[at] = value;
            peer.write_all(&wire).await.unwrap();
            let mut reader = MessageReader::new(ours);
            assert!(reader.next(true, NO_ADD_PATH()).await.is_err());
        }
    }
}
