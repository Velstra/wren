//! # Monitor subscribers
//!
//! `wren monitor routes|evpn|flowspec` stream a snapshot of a core loop's state, then
//! its live changes, to a control-socket client. The core loops that own that state
//! (the central router, the BGP coordinator) must never wait on such a client (#70):
//! one that connects and stops reading would otherwise stall route installation and
//! redistribution for every engine, or every BGP session.
//!
//! Each subscriber therefore gets a task of its own. The core loop takes the snapshot
//! synchronously, which keeps it consistent because nothing else runs on the loop
//! meanwhile, and hands it to the task, which delivers it to the client with
//! backpressure. Live events are offered to the task's bounded queue with `try_send`.
//!
//! A subscriber whose queue fills has fallen behind. The core loop drops it, after
//! putting [`Feed::FellBehind`] in the queue slot reserved for that, and the client is
//! told so instead of silently missing events: a monitor stream with gaps is worse than
//! a disconnect, because its consumer would go on mirroring a state that no longer
//! exists. The consumer reconnects and gets a fresh snapshot.
//!
//! A stream whose items vary much in size (`monitor spb` queues one computation's
//! changes as one item) can also bound its backlog by weight: see
//! [`Subscriber::spawn_weighted`]. Crossing that bound counts as falling behind in
//! the same way, so the stream's framing never changes.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::sync::mpsc;
use tracing::warn;

/// Why a monitor stream ended when its subscriber fell behind, as the control socket
/// reports it to the client.
pub(crate) const FELL_BEHIND: &str = "monitor fell behind; reconnect";

/// One item of a monitor stream.
#[derive(Debug, Clone, PartialEq)]
pub enum Feed<E> {
    /// A snapshot or live event.
    Event(E),
    /// The subscriber did not keep up and was dropped: the stream ends here, and a
    /// consumer must reconnect to get a complete view again.
    FellBehind,
}

/// A bound on the total weight of the live events waiting for one subscriber.
struct Budget<E> {
    /// The weight queued and not yet handed to the client.
    pending: Arc<AtomicUsize>,
    max: usize,
    weight: fn(&E) -> usize,
}

impl<E> Clone for Budget<E> {
    fn clone(&self) -> Self {
        Budget {
            pending: self.pending.clone(),
            max: self.max,
            weight: self.weight,
        }
    }
}

/// A core loop's handle on one monitor subscriber.
pub(crate) struct Subscriber<E> {
    /// The subscriber task's queue of live events. Its last slot is kept free for
    /// [`Feed::FellBehind`].
    live: mpsc::Sender<Feed<E>>,
    budget: Option<Budget<E>>,
}

impl<E: Clone + Send + 'static> Subscriber<E> {
    /// Start serving a subscriber: `snapshot` (ending in its end-of-dump marker) first,
    /// then whatever live events are offered, to `client`. At most `cap` live events
    /// wait for the client before it counts as fallen behind. Must be called within a
    /// Tokio runtime.
    pub(crate) fn spawn(snapshot: Vec<E>, client: mpsc::Sender<Feed<E>>, cap: usize) -> Self {
        let (live, queue) = mpsc::channel(cap + 1);
        tokio::spawn(serve(snapshot, queue, client, None));
        Subscriber { live, budget: None }
    }

    /// As [`Self::spawn`], and the live events waiting (queued, or in the
    /// subscriber task's hands) may also weigh at most `max_weight` together, by
    /// `weight`. An event offered while nothing waits is always taken, however
    /// heavy, so a client that keeps up is never dropped for one large event.
    #[cfg_attr(not(feature = "spb"), allow(dead_code))]
    pub(crate) fn spawn_weighted(
        snapshot: Vec<E>,
        client: mpsc::Sender<Feed<E>>,
        cap: usize,
        max_weight: usize,
        weight: fn(&E) -> usize,
    ) -> Self {
        let (live, queue) = mpsc::channel(cap + 1);
        let budget = Budget {
            pending: Arc::new(AtomicUsize::new(0)),
            max: max_weight,
            weight,
        };
        tokio::spawn(serve(snapshot, queue, client, Some(budget.clone())));
        Subscriber {
            live,
            budget: Some(budget),
        }
    }

    /// Offer a live event without waiting. `false` means the subscriber is gone: its
    /// client disconnected, or it fell behind and has been told so.
    fn offer(&self, event: &E) -> bool {
        let weight = self.budget.as_ref().map_or(0, |b| (b.weight)(event));
        let within_budget = self.budget.as_ref().is_none_or(|b| {
            let pending = b.pending.load(Ordering::Acquire);
            pending == 0 || pending.saturating_add(weight) <= b.max
        });
        if within_budget && self.live.capacity() > 1 {
            if let Some(b) = &self.budget {
                b.pending.fetch_add(weight, Ordering::AcqRel);
            }
            let sent = self.live.try_send(Feed::Event(event.clone())).is_ok();
            if !sent {
                if let Some(b) = &self.budget {
                    b.pending.fetch_sub(weight, Ordering::AcqRel);
                }
            }
            return sent;
        }
        // Only the core loop sends on this queue, so the reserved slot is still free
        // unless the subscriber task is already gone.
        if self.live.try_send(Feed::FellBehind).is_ok() {
            warn!("a monitor client fell behind; disconnecting it");
        }
        false
    }
}

#[cfg(test)]
impl<E> Subscriber<E> {
    /// A subscriber whose live queue is `live` itself, with no task in between, so a
    /// test can read synchronously what the core loop offered.
    pub(crate) fn direct(live: mpsc::Sender<Feed<E>>) -> Self {
        Subscriber { live, budget: None }
    }
}

/// Offer a live event to every subscriber, dropping those that are gone.
pub(crate) fn fanout<E: Clone + Send + 'static>(subscribers: &mut Vec<Subscriber<E>>, event: E) {
    subscribers.retain(|subscriber| subscriber.offer(&event));
}

/// Deliver the snapshot, then the live events, to the client, waiting for it as long
/// as it takes. Ends when the client goes away, after telling it that it fell behind,
/// or when the core loop drops the subscriber.
async fn serve<E>(
    snapshot: Vec<E>,
    mut queue: mpsc::Receiver<Feed<E>>,
    client: mpsc::Sender<Feed<E>>,
    budget: Option<Budget<E>>,
) {
    for event in snapshot {
        if client.send(Feed::Event(event)).await.is_err() {
            return;
        }
    }
    loop {
        let item = tokio::select! {
            item = queue.recv() => item,
            // Release the queue of a client that left while the stream was quiet.
            () = client.closed() => return,
        };
        let Some(item) = item else { return };
        let last = matches!(item, Feed::FellBehind);
        let weight = match (&item, &budget) {
            (Feed::Event(e), Some(b)) => (b.weight)(e),
            _ => 0,
        };
        if client.send(item).await.is_err() || last {
            return;
        }
        if let Some(b) = &budget {
            b.pending.fetch_sub(weight, Ordering::AcqRel);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    async fn next(client: &mut mpsc::Receiver<Feed<u32>>) -> Option<Feed<u32>> {
        timeout(Duration::from_secs(1), client.recv())
            .await
            .expect("the subscriber task delivers")
    }

    #[tokio::test]
    async fn the_snapshot_precedes_live_events_and_is_never_truncated() {
        let (client, mut stream) = mpsc::channel(1);
        let mut subscribers = vec![Subscriber::spawn((0..10).collect(), client, 4)];
        fanout(&mut subscribers, 10);
        for expected in 0..=10 {
            assert_eq!(next(&mut stream).await, Some(Feed::Event(expected)));
        }
        assert_eq!(subscribers.len(), 1);
    }

    #[tokio::test]
    async fn a_subscriber_that_falls_behind_is_dropped_and_told_after_what_it_got() {
        let (client, mut stream) = mpsc::channel(1);
        let mut subscribers = vec![Subscriber::spawn(vec![0], client, 2)];
        // The client reads nothing: one event waits in the client's queue, one in the
        // subscriber task's hands and at most two in its queue, so these overflow.
        for event in 1..=10 {
            fanout(&mut subscribers, event);
        }
        assert!(subscribers.is_empty(), "the subscriber was dropped");
        let mut received = Vec::new();
        while let Some(item) = next(&mut stream).await {
            received.push(item);
        }
        let (last, events) = received
            .split_last()
            .expect("the stream ended with a reason");
        assert_eq!(*last, Feed::FellBehind);
        // What did arrive is a gap-free prefix of the stream.
        let expected: Vec<_> = (0..events.len() as u32).map(Feed::Event).collect();
        assert_eq!(events, expected);
    }

    fn weight(e: &u32) -> usize {
        *e as usize
    }

    #[tokio::test]
    async fn a_heavy_backlog_counts_as_falling_behind() {
        let (client, mut stream) = mpsc::channel(1);
        let mut subscribers = vec![Subscriber::spawn_weighted(
            Vec::new(),
            client,
            100,
            100,
            weight,
        )];
        // Not reading: the first event fills the client's queue, the second waits
        // in the subscriber task's hands, the third would take the backlog to 120.
        for event in [60, 60, 60] {
            fanout(&mut subscribers, event);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(subscribers.is_empty(), "dropped by weight, not by count");
        assert_eq!(next(&mut stream).await, Some(Feed::Event(60)));
        assert_eq!(next(&mut stream).await, Some(Feed::Event(60)));
        assert_eq!(next(&mut stream).await, Some(Feed::FellBehind));
    }

    #[tokio::test]
    async fn one_heavy_event_never_drops_a_client_that_keeps_up() {
        let (client, mut stream) = mpsc::channel(1);
        let mut subscribers = vec![Subscriber::spawn_weighted(
            Vec::new(),
            client,
            100,
            100,
            weight,
        )];
        for _ in 0..5 {
            fanout(&mut subscribers, 1000);
            assert_eq!(next(&mut stream).await, Some(Feed::Event(1000)));
            // Let the subscriber task settle the weight after the hand-over.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(subscribers.len(), 1);
    }

    #[tokio::test]
    async fn a_departed_client_is_pruned_even_while_the_stream_is_quiet() {
        let (client, stream) = mpsc::channel(1);
        let mut subscribers = vec![Subscriber::spawn(Vec::new(), client, 4)];
        drop(stream);
        timeout(Duration::from_secs(1), subscribers[0].live.closed())
            .await
            .expect("the subscriber task lets go of its queue");
        fanout(&mut subscribers, 1);
        assert!(subscribers.is_empty());
    }
}
