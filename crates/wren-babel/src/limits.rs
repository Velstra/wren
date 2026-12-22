//! How much a speaker remembers. Without authentication anybody on a link can play any
//! number of neighbours, and announce any number of routes.

/// The sizes of the tables. What goes beyond them is ignored, except that a new
/// neighbour takes the place of one the link was never usable to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    /// The most neighbours, on all interfaces together.
    pub neighbours: usize,
    /// The most routes, of all neighbours together. A retracted route counts until it is
    /// forgotten, here and below, and there may be twice as many sources (§3.2.5).
    pub routes: usize,
    /// The most routes of one neighbour.
    pub routes_per_neighbour: usize,
}

impl Default for Limits {
    /// Far more than a Babel network has.
    fn default() -> Self {
        Limits {
            neighbours: 1024,
            routes: 400_000,
            routes_per_neighbour: 100_000,
        }
    }
}

/// One of the [`Limits`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Limit {
    /// [`Limits::neighbours`].
    Neighbours,
    /// [`Limits::routes`].
    Routes,
    /// [`Limits::routes_per_neighbour`].
    RoutesPerNeighbour,
}
