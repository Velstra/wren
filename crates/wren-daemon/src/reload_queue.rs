//! When a reload is admitted.
//!
//! The router takes no new configuration while it writes routes to the kernel. `wren
//! reload` is told so and can ask again. A signal has nobody to tell: it is remembered and
//! the reload follows when the router is done.

use std::path::PathBuf;

use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tracing::{info, warn};

use crate::router::{ReloadStatus, RouterReload};
use crate::{begin_reload, ReloadBaseline, ReloadedConfig};

/// The reloads of the running daemon.
pub struct ReloadQueue {
    config_path: PathBuf,
    baseline: ReloadBaseline,
    router: mpsc::Sender<RouterReload>,
    status: watch::Sender<ReloadStatus>,
    /// The generation the router is working on. The protocols follow it once it is adopted.
    adopting: Option<(u64, ReloadedConfig)>,
    /// Whether a signal is waiting for the router. One reload is enough for any number of
    /// them: it reads the file when it starts.
    is_waiting: bool,
}

impl ReloadQueue {
    pub fn new(
        config_path: PathBuf,
        baseline: ReloadBaseline,
        router: mpsc::Sender<RouterReload>,
        status: watch::Sender<ReloadStatus>,
    ) -> Self {
        ReloadQueue {
            config_path,
            baseline,
            router,
            status,
            adopting: None,
            is_waiting: false,
        }
    }

    /// A SIGHUP: reload now, or as soon as the router can.
    pub fn on_hangup(&mut self) {
        if !self.is_busy() {
            info!("SIGHUP received; reloading configuration");
            self.reload_for_signal();
        } else if !self.is_waiting {
            info!("SIGHUP received; reloading configuration when the routing pass is done");
            self.is_waiting = true;
        }
    }

    /// `wren reload`: reload now or not at all.
    pub fn on_request(&mut self) -> ReloadStatus {
        let is_busy = self.is_busy();
        let (receipt, accepted) = begin_reload(
            &self.config_path,
            &self.baseline,
            &self.router,
            &self.status,
        );
        // The file was read after the signal, so the signal has what it asked for.
        self.is_waiting &= is_busy;
        if accepted.is_some() {
            self.adopting = accepted;
        }
        receipt
    }

    /// The router has published a new status. Returns the configuration that the protocols
    /// are to follow now, if there is one. [`Self::on_followed`] has to be called then.
    pub fn on_progress(&mut self) -> Option<ReloadedConfig> {
        let progress = self.status.borrow().clone();
        let is_adopted = |(generation, _): &mut (u64, ReloadedConfig)| {
            progress.is_adopted() && *generation == progress.generation
        };
        let adopted = self.adopting.take_if(is_adopted);
        if adopted.is_none() {
            self.serve_waiting();
        }
        adopted.map(|(_, config)| config)
    }

    /// The protocols follow the configuration from [`Self::on_progress`], which ends that
    /// reload, and a waiting one can begin. `has_started` tells whether any were started.
    pub fn on_followed(&mut self, has_started: bool) {
        self.status.send_modify(|status| {
            status.followed = status.generation;
            if has_started {
                status.started_at = Some(Instant::now());
            }
        });
        self.serve_waiting();
    }

    fn serve_waiting(&mut self) {
        if self.is_waiting && !self.is_busy() {
            info!("the routing pass is done; reloading configuration");
            self.reload_for_signal();
        }
    }

    fn is_busy(&self) -> bool {
        self.status.borrow().in_flight
    }

    fn reload_for_signal(&mut self) {
        let receipt = self.on_request();
        if receipt.state == "rejected" {
            warn!(generation = receipt.generation, reason = ?receipt.detail,
                "SIGHUP routing reload rejected; running generation unchanged");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::{self, RedistTargets, RouteUpdate};
    use std::time::Duration;
    use wren_core::{MemoryFib, NextHop, Prefix, Protocol, Rib, Route};

    /// A queue for a configuration file of its own, and what the router gets from it.
    struct Bench {
        queue: ReloadQueue,
        file: PathBuf,
        router: mpsc::Receiver<RouterReload>,
        status: watch::Sender<ReloadStatus>,
    }

    impl Drop for Bench {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.file);
        }
    }

    fn bench(name: &str) -> Bench {
        let file = std::env::temp_dir().join(format!("wren-{name}-{}.toml", std::process::id()));
        let (tx, router) = mpsc::channel(1);
        let status = watch::Sender::new(ReloadStatus::startup());
        let baseline = ReloadBaseline::new(
            &wren_config::Config::default(),
            &Default::default(),
            &Default::default(),
        );
        let queue = ReloadQueue::new(file.clone(), baseline, tx, status.clone());
        let bench = Bench {
            queue,
            file,
            router,
            status,
        };
        bench.configure("198.51.100.0/24");
        bench
    }

    impl Bench {
        fn configure(&self, prefix: &str) {
            let config = format!("[[static]]\nprefix = \"{prefix}\"\nblackhole = true\n");
            std::fs::write(&self.file, config).unwrap();
        }

        fn set_busy(&self, is_busy: bool) {
            self.status.send_modify(|status| status.in_flight = is_busy);
        }

        /// The prefixes of the reload the router got, if it got one.
        fn admitted(&mut self) -> Option<Vec<Prefix>> {
            let reload = self.router.try_recv().ok()?;
            Some(reload.statics.iter().map(|route| route.prefix).collect())
        }

        /// The router is done with the generation it got.
        fn finish(&self) {
            self.status.send_modify(|status| {
                status.state = "converged";
                status.in_flight = false;
            });
        }
    }

    fn prefixes(prefix: &str) -> Option<Vec<Prefix>> {
        Some(vec![prefix.parse().unwrap()])
    }

    #[test]
    fn a_signal_during_a_pass_is_kept_and_reads_the_newest_file() {
        let mut b = bench("kept");
        b.set_busy(true);
        b.queue.on_hangup();
        b.configure("192.0.2.0/24");
        b.queue.on_hangup();
        assert!(b.queue.on_progress().is_none());
        assert_eq!(b.admitted(), None, "still busy");
        b.configure("203.0.113.0/24");

        b.set_busy(false);
        assert!(b.queue.on_progress().is_none(), "not adopted yet");
        assert_eq!(b.admitted(), prefixes("203.0.113.0/24"));
        b.finish();
        assert!(b.queue.on_progress().is_some(), "the protocols follow");
        b.queue.on_followed(false);
        assert!(b.queue.on_progress().is_none());
        assert_eq!(b.admitted(), None, "two signals, one reload");
    }

    /// The pass that a signal waits for can be that of another reload. The protocols follow
    /// that one first.
    #[test]
    fn a_signal_during_a_reload_starts_another_one() {
        let mut b = bench("second");
        b.queue.on_hangup();
        assert_eq!(b.admitted(), prefixes("198.51.100.0/24"));
        b.configure("192.0.2.0/24");
        b.queue.on_hangup();
        assert_eq!(b.admitted(), None);
        b.finish();
        let first = b.queue.on_progress().expect("the first is adopted");
        assert_eq!(first.statics[0].prefix, "198.51.100.0/24".parse().unwrap());
        assert_eq!(b.admitted(), None, "the protocols come first");
        assert!(!b.status.borrow().is_done());
        b.queue.on_followed(true);
        assert_eq!(b.admitted(), prefixes("192.0.2.0/24"));
        let status = b.status.borrow();
        assert_eq!(status.generation, 2);
        // Whoever waits for the first one still gets to know.
        let first = status.of(1).unwrap();
        assert!(first.is_done() && first.started_at.is_some());
    }

    /// A bad file is refused once, not after every pass, and the next signal works again.
    #[test]
    fn a_signal_for_a_bad_file_does_not_wait_for_ever() {
        let mut b = bench("bad");
        b.set_busy(true);
        b.queue.on_hangup();
        std::fs::write(&b.file, "[[static]]\nprefix = 1\n").unwrap();
        b.set_busy(false);
        assert!(b.queue.on_progress().is_none());
        b.configure("192.0.2.0/24");
        assert!(b.queue.on_progress().is_none());
        assert_eq!(b.admitted(), None);
        b.queue.on_hangup();
        assert_eq!(b.admitted(), prefixes("192.0.2.0/24"));
    }

    /// `wren reload` is still refused during a pass, which leaves a waiting signal alone.
    /// One that is admitted has read the file for both.
    #[test]
    fn a_request_is_refused_during_a_pass_and_serves_a_waiting_signal_after_it() {
        let mut b = bench("request");
        b.set_busy(true);
        assert_eq!(b.queue.on_request().state, "rejected");
        b.set_busy(false);
        assert!(b.queue.on_progress().is_none());
        assert_eq!(b.admitted(), None, "a refused request is not remembered");

        b.set_busy(true);
        b.queue.on_hangup();
        assert_eq!(b.queue.on_request().state, "rejected");
        b.set_busy(false);
        assert_eq!(b.queue.on_request().state, "pending");
        assert_eq!(b.admitted(), prefixes("198.51.100.0/24"));
        b.finish();
        assert!(b.queue.on_progress().is_some());
        assert_eq!(b.admitted(), None);
    }

    /// Protocols can keep the router busy with one pass after the other. A waiting signal
    /// gets its turn between two of them, not when they fall silent.
    #[tokio::test]
    async fn a_stream_of_updates_does_not_keep_a_signal_waiting() {
        const UPDATES: u16 = 20_000;
        let mut b = bench("stream");
        let fib = crate::fib::spawn(Box::new(MemoryFib::default()));
        let (updates, updates_rx) = mpsc::channel(UPDATES.into());
        for n in 0..UPDATES {
            let [high, low] = n.to_be_bytes();
            let prefix = format!("10.{high}.{low}.0/24").parse().unwrap();
            let gateway = NextHop::via("192.0.2.1".parse().unwrap());
            let route = Route::new(prefix, Protocol::Bgp, vec![gateway], 0);
            updates.try_send(RouteUpdate::Announce(route)).unwrap();
        }
        let (_queries, queries_rx) = mpsc::channel(1);
        let (_subscribe, subscribe_rx) = mpsc::channel(1);
        let (_kernel, kernel_rx) = mpsc::channel(1);
        let mut rib = Rib::new();
        let (imports, exports) = Default::default();
        let mut progress = b.status.subscribe();
        let router = router::run(
            &mut rib,
            &fib,
            updates_rx,
            &imports,
            None,
            watch::channel(RedistTargets::new()).1,
            &[],
            queries_rx,
            subscribe_rx,
            Default::default(),
            std::mem::replace(&mut b.router, mpsc::channel(1).1),
            b.status.clone(),
            &exports,
            kernel_rx,
        );
        tokio::pin!(router);
        let mut has_signalled = false;
        let adopted = async {
            loop {
                // As in `main`.
                tokio::select! {
                    biased;
                    Ok(()) = progress.changed() => {
                        if !has_signalled && progress.borrow().in_flight {
                            has_signalled = true;
                            b.queue.on_hangup();
                        }
                        if b.queue.on_progress().is_some() {
                            break;
                        }
                    }
                    _ = &mut router => unreachable!("its senders are alive"),
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(20), adopted)
            .await
            .unwrap();
        let left = updates.max_capacity() - updates.capacity();
        assert!(left > usize::from(UPDATES) / 2, "only {left} updates left");
    }
}
