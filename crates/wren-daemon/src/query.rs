//! The generic control-socket query request shared by every protocol task.
//!
//! Each protocol exposes a small `Query` enum (what `show <proto> …` can ask) and
//! owns an `mpsc::Receiver<QueryRequest<ItsQuery>>`; it answers by sending rendered
//! text on the request's `respond` channel. The control socket builds these requests
//! through [`OwnedQuery`] so its send/await/fallback logic lives once (in
//! `control::ask`/`ask_opt`) instead of a near-identical helper per protocol.

use tokio::sync::{mpsc, oneshot, watch};

/// A typed query paired with the oneshot channel the owning task answers it on.
pub struct QueryRequest<Q> {
    /// What is being asked.
    pub query: Q,
    /// Where to send the rendered text answer.
    pub respond: oneshot::Sender<String>,
}

/// Lets the control socket's generic `ask`/`ask_opt` build any protocol's request
/// from a query and a responder without naming the concrete type. Implemented once,
/// generically, for [`QueryRequest<Q>`] — so a new `show` consumer needs no plumbing
/// here, only its own `Query` enum and an `mpsc::Receiver<QueryRequest<ItsQuery>>`.
pub trait OwnedQuery: Send + 'static {
    /// The query enum this request carries.
    type Query: Send;
    /// Build the request from a query and the responder the task replies on.
    fn build(query: Self::Query, respond: oneshot::Sender<String>) -> Self;
}

impl<Q: Send + 'static> OwnedQuery for QueryRequest<Q> {
    type Query = Q;
    fn build(query: Q, respond: oneshot::Sender<String>) -> Self {
        QueryRequest { query, respond }
    }
}

/// Where a protocol's control-socket queries currently go: the query sender of the
/// running engine generation, or `None` while the protocol is stopped. The reload
/// supervisor swaps it as generations start and stop (see [`open`]); a [`broker`]
/// reads it per request.
pub type QueryRoute<Q> = watch::Sender<Option<mpsc::Sender<QueryRequest<Q>>>>;

/// What a [`broker`] answers when it cannot hand a query to a running generation.
#[cfg_attr(
    not(any(
        feature = "ospf",
        feature = "ospf3",
        feature = "rip",
        feature = "babel",
        feature = "isis",
        feature = "vrrp"
    )),
    allow(dead_code)
)]
pub struct Unrouted {
    /// The protocol is not running (disabled, or its configuration failed to resolve).
    pub stopped: String,
    /// The generation the query was routed to ended before taking it: a reload is
    /// replacing it (asking again reaches the next one), or the engine stopped on an
    /// error.
    pub unavailable: String,
}

impl Unrouted {
    /// The replies for a protocol shown to the operator as `name`, worded as the
    /// control socket words them for a protocol it cannot reach.
    #[cfg_attr(
        not(any(
            feature = "ospf",
            feature = "ospf3",
            feature = "rip",
            feature = "babel",
            feature = "isis"
        )),
        allow(dead_code)
    )]
    pub fn protocol(name: &str) -> Self {
        Unrouted {
            stopped: format!("{name} is not enabled\n"),
            unavailable: format!("error: {name} unavailable\n"),
        }
    }
}

/// A stable query sender for the control socket in front of a protocol whose engine
/// the reload supervisor may stop, start or replace. Each request is forwarded to the
/// generation the returned [`QueryRoute`] names at that moment, so `show <proto>`
/// always reaches the running generation, and a stopped protocol answers
/// [`Unrouted::stopped`] instead of hanging on a channel nobody reads.
#[cfg_attr(
    not(any(
        feature = "ospf",
        feature = "ospf3",
        feature = "rip",
        feature = "babel",
        feature = "isis",
        feature = "vrrp"
    )),
    allow(dead_code)
)]
pub fn broker<Q: Send + 'static>(
    capacity: usize,
    unrouted: Unrouted,
) -> (mpsc::Sender<QueryRequest<Q>>, QueryRoute<Q>) {
    let (sender, mut input) = mpsc::channel::<QueryRequest<Q>>(capacity);
    let (route, current) = watch::channel::<Option<mpsc::Sender<QueryRequest<Q>>>>(None);
    tokio::spawn(async move {
        while let Some(request) = input.recv().await {
            let target = current.borrow().clone();
            match target {
                Some(target) => {
                    if let Err(error) = target.send(request).await {
                        let _ = error.0.respond.send(unrouted.unavailable.clone());
                    }
                }
                None => {
                    let _ = request.respond.send(unrouted.stopped.clone());
                }
            }
        }
    });
    (sender, route)
}

/// Open the query channel of a starting engine generation and route `route` to it.
/// Park the returned guard with the generation: when the supervisor stops that
/// generation, dropping the guard routes queries away from it again.
#[cfg_attr(
    not(any(
        feature = "ospf",
        feature = "ospf3",
        feature = "rip",
        feature = "babel",
        feature = "isis",
        feature = "vrrp"
    )),
    allow(dead_code)
)]
pub fn open<Q: Send + 'static>(
    route: &QueryRoute<Q>,
    capacity: usize,
) -> (mpsc::Receiver<QueryRequest<Q>>, crate::reload::Parked) {
    let (tx, rx) = mpsc::channel(capacity);
    (rx, crate::reload::publish(route, tx))
}
