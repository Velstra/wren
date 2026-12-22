//! Writing BGP messages to a session's socket.

use std::collections::VecDeque;
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::io::{AsyncWrite, AsyncWriteExt as _};
use tokio::time::{timeout, timeout_at, Instant};

/// How long a closing session tries to get its NOTIFICATION out. It is a courtesy to
/// the peer: with a peer that has stopped reading there is nothing to wait for.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// The messages a session has yet to put on the wire.
///
/// The session writes in a `select!` next to its timers and its reader, so a write is
/// abandoned whenever one of those is ready first, also in the middle of a message. How
/// far it got is kept here, and the next [`Self::write`] goes on from there: a message
/// that has been started is always finished before another one, because the peer would
/// take the first octets of any other message for the rest of it.
pub(super) struct MessageWriter<W> {
    wr: W,
    /// The message being written; its first `written` octets are out.
    current: Vec<u8>,
    written: usize,
    /// When the peer must have taken `current`.
    deadline: Instant,
    /// KEEPALIVEs and other session messages, which go before any waiting UPDATE.
    urgent: VecDeque<Vec<u8>>,
    updates: VecDeque<Vec<u8>>,
}

impl<W: AsyncWrite + Unpin> MessageWriter<W> {
    pub(super) fn new(wr: W) -> Self {
        Self {
            wr,
            current: Vec::new(),
            written: 0,
            deadline: Instant::now(),
            urgent: VecDeque::new(),
            updates: VecDeque::new(),
        }
    }

    pub(super) fn get_ref(&self) -> &W {
        &self.wr
    }

    /// Queue an encoded UPDATE.
    pub(super) fn push_update(&mut self, message: Vec<u8>) {
        self.updates.push_back(message);
    }

    /// Queue an encoded session message: it waits for the message being written, but
    /// for no UPDATE behind that one. One that is waiting already is not queued again,
    /// so KEEPALIVEs do not pile up in front of a peer that is not reading.
    pub(super) fn push_urgent(&mut self, message: Vec<u8>) {
        if !self.urgent.contains(&message) {
            self.urgent.push_back(message);
        }
    }

    /// Whether everything queued has been written.
    pub(super) fn is_idle(&self) -> bool {
        self.written == self.current.len() && self.urgent.is_empty() && self.updates.is_empty()
    }

    /// Write one message, or the rest of one. Fails once the peer has not taken a
    /// message within `limit` from its start. Cancel-safe.
    pub(super) async fn write(&mut self, limit: Duration) -> Result<()> {
        if self.written == self.current.len() {
            let Some(next) = self.urgent.pop_front().or_else(|| self.updates.pop_front()) else {
                return Ok(());
            };
            self.current = next;
            self.written = 0;
            self.deadline = Instant::now() + limit;
        }
        while self.written < self.current.len() {
            // `write` puts out some octets and says how many, or none if it is dropped.
            let write = self.wr.write(&self.current[self.written..]);
            let n = match timeout_at(self.deadline, write).await {
                Ok(n) => n.context("writing BGP message")?,
                Err(_) => anyhow::bail!("peer has not drained its socket for {limit:?}"),
            };
            if n == 0 {
                anyhow::bail!("the BGP peer's socket takes no more data");
            }
            self.written += n;
        }
        Ok(())
    }

    /// Get the last session messages out, for a moment: the message being written, then
    /// what is urgent. Waiting UPDATEs are dropped, as the session ends.
    pub(super) async fn close(&mut self) {
        self.updates.clear();
        let rest = async { while !self.is_idle() && self.write(CLOSE_TIMEOUT).await.is_ok() {} };
        let _ = timeout(CLOSE_TIMEOUT, rest).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt as _;
    use tokio::time::sleep;

    const LIMIT: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn an_abandoned_write_goes_on_where_it_stopped() {
        // A pipe much smaller than a message, and a write that is dropped every
        // millisecond: the reader must still see every message whole and in order.
        let (ours, mut theirs) = tokio::io::duplex(64);
        let mut writer = MessageWriter::new(ours);
        let messages: Vec<Vec<u8>> = (0..20u8).map(|k| vec![k; 1000]).collect();
        for m in &messages {
            writer.push_update(m.clone());
        }
        let reader = tokio::spawn(async move {
            let mut got = vec![0; 20_000];
            for part in got.chunks_mut(200) {
                theirs.read_exact(part).await.unwrap();
                sleep(Duration::from_millis(1)).await;
            }
            got
        });
        let mut abandoned = 0;
        while !writer.is_idle() {
            tokio::select! {
                r = writer.write(LIMIT) => r.unwrap(),
                () = sleep(Duration::from_millis(1)) => abandoned += 1,
            }
        }
        assert!(abandoned > 20, "the test abandons writes: {abandoned}");
        assert_eq!(reader.await.unwrap(), messages.concat());
    }

    #[tokio::test]
    async fn an_urgent_message_waits_for_one_update_at_most() {
        let (ours, mut theirs) = tokio::io::duplex(10);
        let mut writer = MessageWriter::new(ours);
        for k in [1, 2, 3] {
            writer.push_update(vec![k; 20]);
        }
        // The first UPDATE is half out when a KEEPALIVE falls due, twice.
        let started = timeout(Duration::from_millis(20), writer.write(LIMIT)).await;
        assert!(started.is_err(), "the pipe takes half of it");
        writer.push_urgent(vec![9; 5]);
        writer.push_urgent(vec![9; 5]);
        let reader = tokio::spawn(async move {
            let mut got = vec![0; 65];
            theirs.read_exact(&mut got).await.unwrap();
            got
        });
        while !writer.is_idle() {
            writer.write(LIMIT).await.unwrap();
        }
        let expected = [vec![1; 20], vec![9; 5], vec![2; 20], vec![3; 20]].concat();
        assert_eq!(reader.await.unwrap(), expected);
    }

    #[tokio::test]
    async fn a_message_the_peer_never_takes_fails_at_its_deadline() {
        // The far end of a 64-byte pipe never reads. The limit counts from the start of
        // the message, however often the write is abandoned in between.
        let (ours, _theirs) = tokio::io::duplex(64);
        let mut writer = MessageWriter::new(ours);
        writer.push_update(vec![0; 4096]);
        let limit = Duration::from_millis(200);
        let start = Instant::now();
        let failed = loop {
            tokio::select! {
                r = writer.write(limit) => break r,
                () = sleep(Duration::from_millis(30)) => {}
            }
        };
        assert!(failed.is_err());
        assert!(start.elapsed() >= limit);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn closing_sends_the_notification_but_no_further_update() {
        let (ours, mut theirs) = tokio::io::duplex(1000);
        let mut writer = MessageWriter::new(ours);
        writer.push_update(vec![1; 20]);
        writer.push_urgent(vec![9; 5]);
        writer.close().await;
        drop(writer);
        let mut got = Vec::new();
        theirs.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, vec![9; 5]);

        // A peer that has stopped reading does not hold the session up.
        let (ours, _theirs) = tokio::io::duplex(8);
        let mut writer = MessageWriter::new(ours);
        writer.push_urgent(vec![9; 50]);
        let start = Instant::now();
        writer.close().await;
        assert!(start.elapsed() < 2 * CLOSE_TIMEOUT);
    }
}
