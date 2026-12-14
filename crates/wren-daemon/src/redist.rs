//! # Redistribution relays
//!
//! The router must never wait on a protocol engine: engines send their own updates
//! to the router on a bounded channel, so a router blocked on an engine's full
//! redistribution queue while that engine is blocked on the router's full update
//! queue would deadlock both (#68). Each redistribution target therefore gets a
//! [`Relay`]: the router hands it messages without blocking, and a small task per
//! target forwards them to the engine's bounded queue with backpressure.
//!
//! What the relay holds while the engine is slow is coalesced per prefix: only the
//! latest message for a prefix is kept, in the position the prefix first became
//! pending. Every message carries the absolute desired state of its prefix, so the
//! engine still converges on the router's final view, and the buffer is bounded by
//! the number of distinct prefixes rather than by the number of best-path changes.
//! The key is the prefix alone, not `(table, prefix)`, because that is how engines
//! act on redistribution: a [`Redistribution::Withdraw`] names no table, and every
//! engine keys what it originates by prefix, so the last message for a prefix
//! decides the engine's state whichever table it came from.
//! Per prefix nothing is reordered: a message already handed to the engine always
//! precedes a newer one for the same prefix, and a newer one replaces any older one
//! still waiting.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;
use wren_core::Prefix;

use crate::router::Redistribution;

/// The prefix a redistribution message is about — the key it is coalesced under.
fn prefix_of(message: &Redistribution) -> Prefix {
    match message {
        Redistribution::Announce(route) => route.prefix,
        Redistribution::Withdraw(prefix) => *prefix,
    }
}

/// Messages waiting for an engine: the latest one per prefix, in the order the
/// prefixes became pending.
#[derive(Default)]
struct Pending {
    /// Prefixes with a waiting message, oldest first. Each appears exactly once and
    /// exactly the keys of `latest`.
    order: VecDeque<Prefix>,
    /// The waiting message for each prefix in `order`.
    latest: HashMap<Prefix, Redistribution>,
    /// The engine's queue closed: nothing will be delivered any more.
    closed: bool,
}

impl Pending {
    /// Queue `message`, replacing an older one still waiting for the same prefix.
    fn push(&mut self, message: Redistribution) {
        if self.closed {
            return;
        }
        let prefix = prefix_of(&message);
        if self.latest.insert(prefix, message).is_none() {
            self.order.push_back(prefix);
        }
    }

    /// Take the oldest waiting message.
    fn pop(&mut self) -> Option<Redistribution> {
        let prefix = self.order.pop_front()?;
        self.latest.remove(&prefix)
    }

    /// Stop accepting messages and forget the waiting ones.
    fn close(&mut self) {
        self.closed = true;
        self.order.clear();
        self.latest.clear();
    }
}

/// State shared by a [`Relay`] handle and its forwarding task.
#[derive(Default)]
struct Shared {
    pending: Mutex<Pending>,
    /// Signalled whenever a message is queued.
    queued: Notify,
}

impl Shared {
    fn pending(&self) -> MutexGuard<'_, Pending> {
        // Nothing panics while the lock is held; a poisoned buffer is still valid.
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The router's non-blocking handle on one engine's redistribution queue. Dropping
/// it stops the forwarding task (and drops whatever was still waiting), which is
/// what a removed or replaced target wants: a stopped engine generation is not sent
/// anything more, and a new one is seeded from the RIB.
pub(crate) struct Relay {
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Relay {
    /// Start relaying to the engine queue `tx`. Must be called within a Tokio runtime.
    pub(crate) fn spawn(tx: mpsc::Sender<Redistribution>) -> Self {
        let shared = Arc::new(Shared::default());
        let task = tokio::spawn(forward(shared.clone(), tx));
        Relay { shared, task }
    }

    /// Hand `message` to the engine without waiting for room in its queue.
    pub(crate) fn push(&self, message: Redistribution) {
        self.shared.pending().push(message);
        self.shared.queued.notify_one();
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Deliver waiting messages to the engine one at a time, waiting for room in its
/// queue, until the engine goes away or the relay is dropped.
async fn forward(shared: Arc<Shared>, tx: mpsc::Sender<Redistribution>) {
    loop {
        let next = shared.pending().pop();
        match next {
            Some(message) => {
                if tx.send(message).await.is_err() {
                    shared.pending().close();
                    return;
                }
            }
            // A push between the empty pop and this wait leaves a permit, so the
            // wait returns at once rather than missing the message.
            None => shared.queued.notified().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;
    use wren_core::{NextHop, Protocol, Route};

    fn announce(prefix: &str, metric: u32) -> Redistribution {
        Redistribution::Announce(Route::new(
            prefix.parse().unwrap(),
            Protocol::Static,
            vec![NextHop::via("192.0.2.1".parse().unwrap())],
            metric,
        ))
    }

    impl Relay {
        /// Wait until the forwarding task has taken every waiting message.
        async fn taken(&self) {
            while !self.shared.pending().order.is_empty() {
                tokio::task::yield_now().await;
            }
        }
    }

    fn withdraw(prefix: &str) -> Redistribution {
        Redistribution::Withdraw(prefix.parse().unwrap())
    }

    /// A message as `(prefix, Some(metric))` for an announce, `(prefix, None)` for a
    /// withdraw — comparable in assertions.
    fn summary(message: &Redistribution) -> (String, Option<u32>) {
        match message {
            Redistribution::Announce(route) => (route.prefix.to_string(), Some(route.metric)),
            Redistribution::Withdraw(prefix) => (prefix.to_string(), None),
        }
    }

    #[test]
    fn pending_keeps_the_latest_message_per_prefix_in_first_pending_order() {
        let mut pending = Pending::default();
        pending.push(announce("10.0.0.0/24", 1));
        pending.push(announce("10.1.0.0/24", 1));
        pending.push(withdraw("10.0.0.0/24"));
        pending.push(announce("10.1.0.0/24", 2));
        let drained: Vec<_> = std::iter::from_fn(|| pending.pop())
            .map(|m| summary(&m))
            .collect();
        assert_eq!(
            drained,
            [
                ("10.0.0.0/24".to_string(), None),
                ("10.1.0.0/24".to_string(), Some(2)),
            ]
        );
    }

    #[test]
    fn a_closed_buffer_accepts_nothing() {
        let mut pending = Pending::default();
        pending.push(announce("10.0.0.0/24", 1));
        pending.close();
        pending.push(announce("10.1.0.0/24", 1));
        assert!(pending.pop().is_none());
    }

    #[tokio::test]
    async fn a_withdraw_queued_behind_an_in_flight_announce_arrives_after_it() {
        // One-slot engine queue, already full: the relay takes the next message and
        // waits for room with it in hand.
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(announce("192.0.2.0/24", 9)).await.unwrap();
        let relay = Relay::spawn(tx);
        relay.push(announce("10.0.0.0/24", 1));
        relay.taken().await;
        // Newer messages for the in-flight prefix wait behind it and coalesce.
        relay.push(announce("10.0.0.0/24", 2));
        relay.push(withdraw("10.0.0.0/24"));
        let mut received = Vec::new();
        while let Ok(Some(message)) = timeout(Duration::from_millis(200), rx.recv()).await {
            received.push(summary(&message));
        }
        assert_eq!(
            received,
            [
                ("192.0.2.0/24".to_string(), Some(9)),
                ("10.0.0.0/24".to_string(), Some(1)),
                ("10.0.0.0/24".to_string(), None),
            ]
        );
    }

    #[tokio::test]
    async fn dropping_the_relay_releases_the_engine_queue() {
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(withdraw("192.0.2.0/24")).await.unwrap();
        let relay = Relay::spawn(tx.clone());
        relay.push(withdraw("10.0.0.0/24"));
        relay.taken().await;
        drop(relay);
        drop(tx);
        // The forwarding task was blocked on the full queue; aborting it drops its
        // sender, so the queue closes once its one message is read.
        assert!(rx.recv().await.is_some());
        assert!(timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("the relay's sender is gone")
            .is_none());
    }
}
