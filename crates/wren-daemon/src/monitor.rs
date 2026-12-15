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

/// A core loop's handle on one monitor subscriber.
pub(crate) struct Subscriber<E> {
    /// The subscriber task's queue of live events. Its last slot is kept free for
    /// [`Feed::FellBehind`].
    live: mpsc::Sender<Feed<E>>,
}

impl<E: Clone + Send + 'static> Subscriber<E> {
    /// Start serving a subscriber: `snapshot` (ending in its end-of-dump marker) first,
    /// then whatever live events are offered, to `client`. At most `cap` live events
    /// wait for the client before it counts as fallen behind. Must be called within a
    /// Tokio runtime.
    pub(crate) fn spawn(snapshot: Vec<E>, client: mpsc::Sender<Feed<E>>, cap: usize) -> Self {
        let (live, queue) = mpsc::channel(cap + 1);
        tokio::spawn(serve(snapshot, queue, client));
        Subscriber { live }
    }

    /// Offer a live event without waiting. `false` means the subscriber is gone: its
    /// client disconnected, or it fell behind and has been told so.
    fn offer(&self, event: &E) -> bool {
        if self.live.capacity() > 1 {
            return self.live.try_send(Feed::Event(event.clone())).is_ok();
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
        Subscriber { live }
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
        if client.send(item).await.is_err() || last {
            return;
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
