//! # Routes the kernel takes only in part, or not at all for now
//!
//! The kernel accepts a multipath route as a whole or not at all: one path whose link
//! is gone and it refuses the others with it. [`install`] then finds out which paths
//! are usable and installs those, in one write that no working path is missing from.
//! What it learns about a next hop holds for every route through it, so within one
//! pass ([`PathStates`]) a dead link costs a few requests, not a few per route.

use std::collections::{BTreeSet, HashMap, HashSet};

use wren_core::{FibChange, FibError, FibErrorKind, NextHop, Route};
use wren_netlink::same_kernel_route;

use crate::fib::FibHandle;

/// Which of the paths of `want` `have` consists of, by position, if it is the same
/// route with fewer paths. `None` if it differs in anything else, or has them all.
pub fn installed_paths(want: &Route, have: &Route) -> Option<BTreeSet<usize>> {
    let without_paths = |route: &Route| Route {
        nexthops: Vec::new(),
        ..route.clone()
    };
    if have.nexthops.is_empty()
        || have.nexthops.len() >= want.nexthops.len()
        || !same_kernel_route(&without_paths(want), &without_paths(have))
    {
        return None;
    }
    let single = have.nexthops.len() == 1;
    have.nexthops
        .iter()
        .try_fold(BTreeSet::new(), |mut found, have| {
            let position = want.nexthops.iter().enumerate().position(|(i, want)| {
                !found.contains(&i)
                    && want.gateway == have.gateway
                    && (want.iface.is_none() || want.iface == have.iface)
                    && want.onlink == have.onlink
                    // The kernel keeps no weight for a single path.
                    && (single || want.weight.clamp(1, 256) == have.weight)
            })?;
            found.insert(position);
            Some(found)
        })
}

/// A next hop as the kernel judges it: by table, address family, gateway and interface.
type Path = (u32, bool, NextHop);

fn path(route: &Route, hop: &NextHop) -> Path {
    let hop = NextHop {
        weight: 1,
        ..hop.clone()
    };
    (route.table, route.prefix.addr().is_ipv6(), hop)
}

/// What one pass has learned about next hops. A pass is short and follows every change
/// of a link or an address, so nothing has to be forgotten between passes.
#[derive(Debug, Default)]
pub struct PathStates {
    usable: HashSet<Path>,
    unreachable: HashMap<Path, FibError>,
}

impl PathStates {
    /// Why `route` cannot be installed as a whole, if that is known.
    fn obstacle(&self, route: &Route) -> Option<FibError> {
        if self.unreachable.is_empty() {
            return None;
        }
        let known = |hop| self.unreachable.get(&path(route, hop));
        route.nexthops.iter().find_map(known).cloned()
    }

    fn learn(&mut self, path: Path, answer: &Result<(), FibError>) {
        match answer {
            Ok(()) => {
                self.usable.insert(path);
            }
            Err(error) if error.kind == FibErrorKind::Unreachable => {
                self.unreachable.insert(path, error.clone());
            }
            // About this route, not about the next hop.
            Err(_) => {}
        }
    }

    fn forget(&mut self, route: &Route) {
        for hop in &route.nexthops {
            let path = path(route, hop);
            self.usable.remove(&path);
            self.unreachable.remove(&path);
        }
    }
}

/// How much of a route the kernel has now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Installed {
    All,
    /// Only the usable paths, for this reason.
    Partly(FibError),
    /// Nothing more than before, for this reason.
    Unchanged(FibError),
}

/// Install `route`, or as many of its paths as the kernel takes. `have` is what it
/// holds for the prefix now.
///
/// If the request failed instead of being refused, nothing is known about the paths,
/// and the route is left alone.
pub async fn install(
    fib: &FibHandle,
    route: &Route,
    have: Option<&Route>,
    paths: &mut PathStates,
) -> Installed {
    let refusal = match paths.obstacle(route) {
        Some(known) => known,
        None => match fib.apply(FibChange::Install(route.clone())).await {
            Ok(()) => return Installed::All,
            Err(error) if error.kind == FibErrorKind::Failed => return Installed::Unchanged(error),
            Err(error) => {
                paths.forget(route);
                error
            }
        },
    };
    if let [only] = route.nexthops.as_slice() {
        paths.learn(path(route, only), &Err(refusal.clone()));
    }
    if route.nexthops.len() < 2 {
        return Installed::Unchanged(refusal);
    }
    let usable = match usable_paths(fib, route, paths).await {
        Ok(usable) => usable,
        Err(error) => return Installed::Unchanged(error),
    };
    if usable.is_empty() {
        return Installed::Unchanged(refusal);
    }
    if have.and_then(|have| installed_paths(route, have)).as_ref() == Some(&usable) {
        return Installed::Partly(refusal);
    }
    let part = with_paths(route, &usable);
    match fib.apply(FibChange::Install(part)).await {
        Ok(()) if usable.len() == route.nexthops.len() => Installed::All,
        Ok(()) => Installed::Partly(refusal),
        Err(error) => {
            paths.forget(route);
            Installed::Unchanged(error)
        }
    }
}

fn with_paths(route: &Route, paths: &BTreeSet<usize>) -> Route {
    Route {
        nexthops: paths.iter().map(|i| route.nexthops[*i].clone()).collect(),
        ..route.clone()
    }
}

/// Why the kernel takes no path of `route`; `None` if it takes one. Asking changes nothing
/// about what is installed for the prefix, and at most adds the path it takes.
pub async fn refusal(fib: &FibHandle, route: &Route, paths: &mut PathStates) -> Option<FibError> {
    let mut refusal = None;
    for (i, hop) in route.nexthops.iter().enumerate() {
        let path = path(route, hop);
        if let Some(known) = paths.unreachable.get(&path) {
            refusal = Some(known.clone());
            continue;
        }
        let answer = fib.accepts(with_paths(route, &BTreeSet::from([i]))).await;
        paths.learn(path, &answer);
        refusal = Some(answer.err()?);
    }
    refusal
}

/// Which paths of `route` the kernel would take one by one. Asking changes nothing
/// about a route that is installed.
async fn usable_paths(
    fib: &FibHandle,
    route: &Route,
    paths: &mut PathStates,
) -> Result<BTreeSet<usize>, FibError> {
    let mut usable = BTreeSet::new();
    for (i, hop) in route.nexthops.iter().enumerate() {
        let path = path(route, hop);
        if paths.unreachable.contains_key(&path) {
            continue;
        }
        if !paths.usable.contains(&path) {
            let answer = fib.accepts(with_paths(route, &BTreeSet::from([i]))).await;
            paths.learn(path, &answer);
            match answer {
                Ok(()) => {}
                Err(error) if error.kind == FibErrorKind::Failed => return Err(error),
                Err(_) => continue,
            }
        }
        usable.insert(i);
    }
    Ok(usable)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use wren_core::{Fib, Protocol};

    fn hop(n: u8, iface: Option<&str>, weight: u16) -> NextHop {
        NextHop {
            gateway: Some([192, 0, 2, n].into()),
            iface: iface.map(Into::into),
            weight,
            onlink: false,
        }
    }

    fn route(nexthops: Vec<NextHop>) -> Route {
        Route::new("10.99.0.0/24".parse().unwrap(), Protocol::Bgp, nexthops, 10)
    }

    #[test]
    fn a_route_with_fewer_paths_is_recognised_as_part_of_the_wanted_one() {
        let want = route(vec![hop(1, None, 1), hop(2, None, 5), hop(3, None, 1)]);
        let part = |nexthops| installed_paths(&want, &route(nexthops));
        // The kernel names the interface, and drops the weight of a single path.
        assert_eq!(part(vec![hop(2, Some("v2"), 1)]), Some(BTreeSet::from([1])));
        assert_eq!(
            part(vec![hop(3, Some("v3"), 1), hop(1, Some("v1"), 1)]),
            Some(BTreeSet::from([0, 2]))
        );
        assert_eq!(part(want.nexthops.clone()), None, "that is all of it");
        assert_eq!(part(Vec::new()), None, "a blackhole is no part of it");
        assert_eq!(part(vec![hop(4, None, 1)]), None, "a foreign gateway");
        assert_eq!(
            part(vec![hop(1, None, 1), hop(2, None, 1)]),
            None,
            "another weight"
        );
        assert_eq!(
            part(vec![hop(1, None, 1), hop(1, None, 1)]),
            None,
            "one path twice"
        );
        let mut other = route(vec![hop(1, None, 1)]);
        other.metric = 11;
        assert_eq!(installed_paths(&want, &other), None, "another metric");

        let pinned = route(vec![hop(1, Some("v1"), 1), hop(2, Some("v2"), 1)]);
        let elsewhere = route(vec![hop(1, Some("v9"), 1)]);
        assert_eq!(installed_paths(&pinned, &elsewhere), None);
    }

    /// Refuses a route with a path over one of the `dead` gateways, and records what
    /// it is asked and what it takes.
    #[derive(Clone, Default)]
    struct Picky(Arc<Mutex<Kernel>>);

    #[derive(Default)]
    struct Kernel {
        dead: Vec<u8>,
        /// The request, counted from 0, that fails for lack of memory.
        fails_at: Option<usize>,
        requests: usize,
        written: Vec<Vec<NextHop>>,
    }

    impl Kernel {
        fn judge(&mut self, route: &Route) -> Result<(), FibError> {
            let request = self.requests;
            self.requests += 1;
            if self.fails_at == Some(request) {
                return Err(FibError::new("no memory"));
            }
            let dead = |hop: &NextHop| self.dead.iter().any(|n| *hop == self::hop(*n, None, 1));
            if route.nexthops.iter().any(dead) {
                return Err(FibError::new("no").of_kind(FibErrorKind::Unreachable));
            }
            Ok(())
        }
    }

    impl Fib for Picky {
        fn apply(&mut self, change: &FibChange) -> Result<(), FibError> {
            let FibChange::Install(route) = change else {
                unreachable!("nothing is removed")
            };
            let mut kernel = self.0.lock().unwrap();
            kernel.judge(route)?;
            kernel.written.push(route.nexthops.clone());
            Ok(())
        }

        fn accepts(&mut self, route: &Route) -> Result<(), FibError> {
            self.0.lock().unwrap().judge(route)
        }
    }

    fn paths(numbers: &[u8]) -> Vec<NextHop> {
        numbers.iter().map(|n| hop(*n, None, 1)).collect()
    }

    #[tokio::test]
    async fn no_write_lacks_a_path_that_works() {
        // (dead, in use before, what is written)
        type Case = (&'static [u8], &'static [u8], &'static [u8]);
        let cases: [Case; 7] = [
            (&[4], &[], &[1, 2, 3]),
            (&[4], &[1, 2, 3], &[]),
            // 4 was in use and died, 1 is possible again: 2 and 3 stay throughout.
            (&[4], &[2, 3, 4], &[1, 2, 3]),
            (&[1, 4], &[4], &[2, 3]),
            (&[2, 3, 4], &[1, 4], &[1]),
            (&[1, 2, 3, 4], &[1], &[]),
            (&[], &[2], &[1, 2, 3, 4]),
        ];
        for (dead, in_use, written) in cases {
            let kernel = Picky::default();
            kernel.0.lock().unwrap().dead = dead.to_vec();
            let fib = crate::fib::spawn(Box::new(kernel.clone()));
            let (want, have) = (route(paths(&[1, 2, 3, 4])), route(paths(in_use)));
            install(&fib, &want, Some(&have), &mut PathStates::default()).await;
            let expected = match written {
                [] => vec![],
                written => vec![paths(written)],
            };
            assert_eq!(
                kernel.0.lock().unwrap().written,
                expected,
                "{dead:?} {in_use:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_request_that_fails_does_not_reduce_the_route() {
        // All paths at once, each of the three, those that are usable.
        for request in 0..5 {
            let kernel = Picky::default();
            {
                let mut kernel = kernel.0.lock().unwrap();
                (kernel.dead, kernel.fails_at) = (vec![3], Some(request));
            }
            let fib = crate::fib::spawn(Box::new(kernel.clone()));
            let want = route(paths(&[1, 2, 3]));
            let outcome = install(&fib, &want, None, &mut PathStates::default()).await;
            assert_eq!(outcome, Installed::Unchanged(FibError::new("no memory")));
            assert!(kernel.0.lock().unwrap().written.is_empty());
        }
    }

    #[tokio::test]
    async fn a_dead_link_is_found_out_once_and_not_once_per_route() {
        let kernel = Picky::default();
        kernel.0.lock().unwrap().dead = vec![2];
        let fib = crate::fib::spawn(Box::new(kernel.clone()));
        let mut states = PathStates::default();
        let have = route(paths(&[1]));
        for prefix in 0..100 {
            let prefix = format!("10.{prefix}.0.0/16").parse().unwrap();
            let want = Route {
                prefix,
                ..route(paths(&[1, 2]))
            };
            let have = Route {
                prefix,
                ..have.clone()
            };
            let outcome = install(&fib, &want, Some(&have), &mut states).await;
            assert!(matches!(outcome, Installed::Partly(_)));
            let single = Route {
                prefix,
                ..route(paths(&[2]))
            };
            let outcome = install(&fib, &single, None, &mut states).await;
            assert!(matches!(outcome, Installed::Unchanged(_)));
        }
        // All paths of the first route, then each of its two.
        assert_eq!(kernel.0.lock().unwrap().requests, 3);
    }
}
