//! The cryptographic sequence numbers OSPFv2 and OSPFv3 send.
//!
//! A receiver drops an authenticated packet whose number is below the last one it
//! accepted (RFC 2328 §D.3, RFC 7166 §4.1), and OSPFv3 and some OSPFv2
//! implementations drop an equal one too. So the number rises with every packet, and
//! it starts from the clock to be above the numbers from before a restart. The clock
//! alone is not enough for that: it may have been set back, and a burst of packets
//! runs ahead of it. A [`SeqStore`] therefore keeps the highest number in a file.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::OnceLock;

use tracing::warn;

/// How many numbers are written to the file ahead of their use, so that it is not
/// written for every packet. A crash skips at most this many.
const RESERVE: u64 = 256;

/// The directory of the files, see [`set_dir`].
static DIR: OnceLock<PathBuf> = OnceLock::new();

/// Keep the files in the state directory a service manager passed on, or else next to
/// the control socket.
pub(crate) fn set_dir(control_socket: &Path) {
    // systemd separates several directories with colons.
    let state = std::env::var("STATE_DIRECTORY").unwrap_or_default();
    let dir = match state.split(':').next() {
        Some(first) if !first.is_empty() => PathBuf::from(first),
        _ => control_socket
            .parent()
            .unwrap_or(Path::new("."))
            .to_path_buf(),
    };
    let _ = DIR.set(dir);
}

/// The clock in seconds, 0 if it is before 1970.
pub(crate) fn clock_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The numbers of one protocol instance, for all its interfaces.
///
/// The atomics only serve methods that take `&self`; one task uses a store.
#[derive(Debug, Default)]
pub(crate) struct SeqStore {
    /// `None`: nothing is kept.
    path: Option<PathBuf>,
    /// The highest number that may have been used before this start.
    floor: u64,
    /// The highest number used, and the one in the file.
    used: AtomicU64,
    reserved: AtomicU64,
    warned: AtomicBool,
}

impl SeqStore {
    /// The numbers kept as `name`, for example `ospf-auth-seq-10.0.0.1`, for a protocol
    /// whose largest one is `max`. Without a call to [`set_dir`] nothing is kept.
    pub(crate) fn open(name: &str, max: u64) -> Self {
        DIR.get().map_or_else(Self::default, |dir| {
            let _ = std::fs::create_dir_all(dir);
            Self::at(dir.join(name), max)
        })
    }

    fn at(path: PathBuf, max: u64) -> Self {
        let floor = match std::fs::read_to_string(&path) {
            Ok(text) => match text.trim().parse() {
                // The clock gets into the last sixteenth in the year 2097. A number there
                // is damaged, and would leave none for the packets to come.
                Ok(seq) if seq <= max - max / 16 => seq,
                _ => {
                    warn!(file = %path.display(), "no usable OSPF authentication sequence number in the file, starting from the clock");
                    0
                }
            },
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    warn!(file = %path.display(), error = %e, "reading the OSPF authentication sequence number, starting from the clock");
                }
                0
            }
        };
        SeqStore {
            path: Some(path),
            floor,
            used: AtomicU64::new(floor),
            reserved: AtomicU64::new(floor),
            warned: AtomicBool::new(false),
        }
    }

    /// The number of the next packet: `clock` if that is above every number used
    /// before, or else one more than `last`, the counter this packet belongs to. At
    /// `max` it stays there, it never wraps.
    pub(crate) fn next(&self, last: &AtomicU64, clock: u64, max: u64) -> u64 {
        let above = last.load(Relaxed).max(self.floor).saturating_add(1);
        let seq = clock.max(above).min(max);
        last.store(seq, Relaxed);
        self.used.fetch_max(seq, Relaxed);
        if seq > self.reserved.load(Relaxed) {
            self.keep(seq.saturating_add(RESERVE));
        }
        seq
    }

    /// The highest number used so far.
    #[cfg(any(feature = "ospf", test))]
    pub(crate) fn used(&self) -> u64 {
        self.used.load(Relaxed)
    }

    /// Write `seq` to the file.
    fn keep(&self, seq: u64) {
        let Some(path) = &self.path else {
            return;
        };
        self.reserved.store(seq, Relaxed);
        if let Err(e) = write(path, seq) {
            if !self.warned.swap(true, Relaxed) {
                warn!(file = %path.display(), error = %e, "keeping the OSPF authentication sequence number; after a restart it starts from the clock alone");
            }
        }
    }
}

impl Drop for SeqStore {
    /// Give back what was reserved and not used.
    fn drop(&mut self) {
        let used = *self.used.get_mut();
        if used != *self.reserved.get_mut() {
            self.keep(used);
        }
    }
}

/// The name a new version of the file at `path` is written under. The end of the name is
/// kept, it is a part of the router ID.
fn new_file(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".new");
    name.into()
}

/// Replace the file at `path`, so that it holds the old or the new number at any time,
/// also after a power failure.
/// The new file is created exclusively, which does not follow a link planted there.
fn write(path: &Path, seq: u64) -> io::Result<()> {
    let new = new_file(path);
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = std::fs::File::create_new(&new)?;
    writeln!(file, "{seq}")?;
    file.sync_all()?;
    std::fs::rename(&new, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: u64 = u32::MAX as u64;

    /// A file name of its own for every test.
    struct TempFile(PathBuf);

    impl TempFile {
        fn new(test: &str) -> Self {
            let name = format!("wren-auth-seq-{}-{test}.1", std::process::id());
            TempFile(std::env::temp_dir().join(name))
        }

        fn store(&self) -> SeqStore {
            SeqStore::at(self.0.clone(), MAX)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn numbers_rise_with_every_packet_and_return_to_the_clock() {
        let store = SeqStore::default();
        let last = AtomicU64::new(0);
        let burst: Vec<u64> = (0..5).map(|_| store.next(&last, 1000, MAX)).collect();
        assert_eq!(burst, [1000, 1001, 1002, 1003, 1004]);
        // The clock catches up with the burst, and later is set back.
        assert_eq!(store.next(&last, 1002, MAX), 1005);
        assert_eq!(store.next(&last, 2000, MAX), 2000);
        assert_eq!(store.next(&last, 10, MAX), 2001);
        // Another interface has its own counter.
        assert_eq!(store.next(&AtomicU64::new(0), 2000, MAX), 2000);
    }

    /// Its neighbours may remember the numbers of an interface that is opened again.
    #[test]
    fn a_new_counter_can_go_on_where_the_last_one_ended() {
        let store = SeqStore::default();
        let old = AtomicU64::new(0);
        for _ in 0..3 {
            store.next(&old, 100, MAX);
        }
        let new = AtomicU64::new(store.used());
        assert_eq!(store.next(&new, 100, MAX), 103);
    }

    #[test]
    fn the_largest_number_does_not_wrap() {
        let store = SeqStore::default();
        let last = AtomicU64::new(MAX - 1);
        assert_eq!(store.next(&last, 1000, MAX), MAX);
        assert_eq!(store.next(&last, 1000, MAX), MAX);
        let last = AtomicU64::new(u64::MAX);
        assert_eq!(store.next(&last, 1000, u64::MAX), u64::MAX);
    }

    #[test]
    fn numbers_stay_above_those_before_a_restart_with_the_clock_set_back() {
        let file = TempFile::new("restart");
        let store = file.store();
        let last = AtomicU64::new(0);
        assert_eq!(store.next(&last, 5000, MAX), 5000);
        assert_eq!(store.next(&last, 5000, MAX), 5001);
        drop(store);
        // Every interface starts above all of them.
        let store = file.store();
        assert_eq!(store.next(&AtomicU64::new(0), 100, MAX), 5002);
        assert_eq!(store.next(&AtomicU64::new(0), 100, MAX), 5002);
        assert_eq!(store.next(&AtomicU64::new(0), 9000, MAX), 9000);
    }

    #[test]
    fn numbers_stay_above_those_before_a_crash() {
        let file = TempFile::new("crash");
        let store = file.store();
        let last = AtomicU64::new(0);
        for _ in 0..3 * RESERVE {
            store.next(&last, 5000, MAX);
        }
        let used = last.load(Relaxed);
        std::mem::forget(store);
        let first = file.store().next(&AtomicU64::new(0), 100, MAX);
        assert!(first > used && first <= used + RESERVE + 1, "{first}");
    }

    #[test]
    fn an_unusable_file_leaves_the_clock() {
        let file = TempFile::new("garbage");
        std::fs::write(&file.0, "not a number").unwrap();
        assert_eq!(file.store().next(&AtomicU64::new(0), 100, MAX), 100);

        let store = SeqStore::at(PathBuf::from("/nonexistent/wren/seq"), MAX);
        let last = AtomicU64::new(0);
        assert_eq!(store.next(&last, 100, MAX), 100);
        assert_eq!(store.next(&last, 100, MAX), 101);
    }

    #[test]
    fn a_number_close_to_the_largest_is_taken_for_garbage() {
        let file = TempFile::new("largest");
        for stored in [MAX - 1000, MAX, MAX + 256, u64::MAX] {
            std::fs::write(&file.0, stored.to_string()).unwrap();
            let next = file.store().next(&AtomicU64::new(0), 100, MAX);
            assert_eq!(next, 100, "{stored}");
        }
        // The clock is far below that until the end of the century.
        std::fs::write(&file.0, "4000000000").unwrap();
        let next = file.store().next(&AtomicU64::new(0), 100, MAX);
        assert_eq!(next, 4_000_000_001);
    }

    #[test]
    fn the_new_files_of_two_routers_are_separate() {
        let new = |name: &str| new_file(Path::new(name));
        assert_ne!(new("seq-10.0.0.1"), new("seq-10.0.0.2"));
        assert_eq!(new("/run/seq-10.0.0.1"), Path::new("/run/seq-10.0.0.1.new"));
    }

    #[test]
    fn a_link_at_the_new_file_is_not_followed() {
        let file = TempFile::new("link");
        let target = TempFile::new("target");
        std::fs::write(&target.0, "untouched").unwrap();
        std::os::unix::fs::symlink(&target.0, file.0.with_extension("1.new")).unwrap();
        file.store().next(&AtomicU64::new(0), 100, MAX);
        assert_eq!(std::fs::read_to_string(&target.0).unwrap(), "untouched");
        assert_eq!(std::fs::read_to_string(&file.0).unwrap(), "100\n");
    }
}
