//! Compiled profiles: finding and stamping the run marker, the process-wide
//! cache and each cage's proxy table.
//!
//! A profile is compiled with the placeholder [`RUN_MARKER`] where the run's
//! marker belongs. The compiled bytes hold it as plain text, so writing a
//! marker of the same length over it gives exactly the bytes a compile with
//! that marker gives (tested on every release CI runs, and confirmed by the
//! kernel in every child that carries one). One compile so serves every run
//! of a policy, and nothing in it is particular to this process.
//!
//! Two layers keep compiles off the spawn path and memory bounded:
//!
//! - the process-wide cache holds at most [`CACHE_ENTRIES`] profiles a new
//!   cage can reuse (all but a proxied cage's), keyed by SHA-256 over the
//!   profile text and its parameters, least recently used out; behind it,
//!   when the caller names a directory, is [`super::store`];
//! - a cage with a proxy holds the profiles of its listener slots, whose
//!   ports are compiled in; a retired slot's profile is removed, and the
//!   table goes with the cage and its last run.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use procage_policy::RUN_MARKER;
use sha2::{Digest, Sha256};

/// How many profiles the process-wide cache keeps.
pub(crate) const CACHE_ENTRIES: usize = 32;

/// Profiles compiled in this process.
static COMPILES: AtomicUsize = AtomicUsize::new(0);
/// Compiled profiles alive in this process (a run's stamped copy is none).
static LIVE: AtomicUsize = AtomicUsize::new(0);

/// One compiled profile.
#[derive(Debug)]
pub(crate) struct Bytecode {
    bytes: Arc<[u8]>,
    /// Where the marker placeholder is.
    marks: Vec<usize>,
}

impl Bytecode {
    /// Wraps the output of one compile.
    pub(crate) fn compiled(bytes: Vec<u8>) -> Arc<Bytecode> {
        COMPILES.fetch_add(1, Ordering::Relaxed);
        Bytecode::loaded(bytes)
    }

    /// Wraps a profile compiled before, by another process.
    pub(crate) fn loaded(bytes: Vec<u8>) -> Arc<Bytecode> {
        LIVE.fetch_add(1, Ordering::Relaxed);
        let marker = RUN_MARKER.as_bytes();
        let mut marks = Vec::new();
        let mut at = 0;
        while let Some(rest) = bytes.get(at..)
            && let Some(n) = rest.windows(marker.len()).position(|w| w == marker)
        {
            marks.push(at + n);
            at += n + marker.len();
        }
        Arc::new(Bytecode {
            bytes: bytes.into(),
            marks,
        })
    }

    /// Whether the profile has a place for a run's marker.
    pub(crate) fn has_marks(&self) -> bool {
        !self.marks.is_empty()
    }

    /// The compiled bytes, with the placeholder.
    pub(crate) fn bytes(&self) -> &Arc<[u8]> {
        &self.bytes
    }

    /// A copy with `marker` (of the placeholder's length) in its places.
    pub(crate) fn stamped(&self, marker: &str) -> Arc<[u8]> {
        let marker = marker.as_bytes();
        assert_eq!(marker.len(), RUN_MARKER.len(), "a marker's length is fixed");
        let mut bytes = self.bytes.to_vec();
        for &at in &self.marks {
            bytes[at..at + marker.len()].copy_from_slice(marker);
        }
        bytes.into()
    }
}

impl Drop for Bytecode {
    fn drop(&mut self) {
        LIVE.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Profiles compiled in this process so far.
pub(crate) fn compiles() -> usize {
    COMPILES.load(Ordering::Relaxed)
}

/// Compiled profiles alive now.
pub(crate) fn live() -> usize {
    LIVE.load(Ordering::Relaxed)
}

/// The cache key of `profile` compiled with `params`: SHA-256 over the
/// length-prefixed text and every parameter's name and value, so no two
/// different inputs share an encoding.
pub(crate) fn digest(profile: &str, params: &[(String, String)]) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut field = |bytes: &[u8]| {
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(bytes);
    };
    field(profile.as_bytes());
    field(&(params.len() as u64).to_le_bytes());
    for (name, value) in params {
        field(name.as_bytes());
        field(value.as_bytes());
    }
    h.finalize().into()
}

/// A least-recently-used list of at most `capacity` profiles, most recent
/// first. With 32 fixed-size keys a linear search is the fastest map.
#[derive(Debug)]
pub(crate) struct Lru {
    capacity: usize,
    entries: Vec<([u8; 32], Arc<Bytecode>)>,
}

impl Lru {
    pub(crate) const fn new(capacity: usize) -> Lru {
        Lru {
            capacity,
            entries: Vec::new(),
        }
    }

    /// The profile under `key`, which becomes the most recent.
    pub(crate) fn get(&mut self, key: &[u8; 32]) -> Option<Arc<Bytecode>> {
        let at = self.entries.iter().position(|(k, _)| k == key)?;
        let entry = self.entries.remove(at);
        let bytecode = entry.1.clone();
        self.entries.insert(0, entry);
        Some(bytecode)
    }

    /// Puts `bytecode` under `key` as the most recent; the least recent
    /// goes when the list is full.
    pub(crate) fn put(&mut self, key: [u8; 32], bytecode: Arc<Bytecode>) {
        self.entries.retain(|(k, _)| *k != key);
        self.entries.insert(0, (key, bytecode));
        self.entries.truncate(self.capacity);
    }

    /// Forgets every profile.
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// The process-wide cache.
pub(crate) fn cache() -> MutexGuard<'static, Lru> {
    static CACHE: Mutex<Lru> = Mutex::new(Lru::new(CACHE_ENTRIES));
    CACHE.lock().unwrap_or_else(|e| e.into_inner())
}

/// A cage's profiles per proxy slot after the first, shared by the cage's
/// clones and its runs.
#[derive(Debug, Default)]
pub(crate) struct Table {
    profiles: Mutex<BTreeMap<u32, Arc<Bytecode>>>,
}

impl Table {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<u32, Arc<Bytecode>>> {
        self.profiles.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The profile for proxy slot `slot`, or the one `compile` makes, which
    /// is kept.
    pub(crate) fn get_or_compile<E>(
        &self,
        slot: u32,
        compile: impl FnOnce() -> Result<Arc<Bytecode>, E>,
    ) -> Result<Arc<Bytecode>, E> {
        if let Some(found) = self.lock().get(&slot) {
            return Ok(found.clone());
        }
        // Compiled outside the lock: other runs of the cage go on.
        let bytecode = compile()?;
        Ok(self.lock().entry(slot).or_insert(bytecode).clone())
    }

    /// Drops the profile of proxy slot `slot`, which was retired.
    #[cfg(any(test, feature = "proxy"))]
    pub(crate) fn retire(&self, slot: u32) {
        self.lock().remove(&slot);
    }

    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn shifted_boundaries_give_different_keys() {
        assert_ne!(
            digest("x", &p(&[("ab", "c")])),
            digest("x", &p(&[("a", "bc")]))
        );
        assert_ne!(
            digest("x", &p(&[("a", "b")])),
            digest("x", &p(&[("a", "c")]))
        );
        assert_ne!(digest("xa", &p(&[])), digest("x", &p(&[("a", "")])));
        assert_ne!(digest("", &p(&[])), digest("", &p(&[("", "")])));
        assert_eq!(
            digest("x", &p(&[("a", "b")])),
            digest("x", &p(&[("a", "b")]))
        );
    }

    #[test]
    fn the_cache_keeps_the_most_recent() {
        let mut lru = Lru::new(CACHE_ENTRIES);
        let key = |i: u32| digest(&i.to_string(), &[]);
        let before = live();
        for i in 0..10_000 {
            lru.put(key(i), Bytecode::compiled(vec![0; 4]));
            assert!(lru.len() <= CACHE_ENTRIES);
        }
        assert_eq!(lru.len(), CACHE_ENTRIES);
        // The oldest survivor becomes the most recent on a hit, so the
        // next insert evicts the one after it.
        let oldest = key(10_000 - CACHE_ENTRIES as u32);
        assert!(lru.get(&oldest).is_some());
        lru.put(key(20_000), Bytecode::compiled(vec![0; 4]));
        assert!(lru.get(&oldest).is_some());
        assert!(lru.get(&key(10_000 - CACHE_ENTRIES as u32 + 1)).is_none());
        drop(lru);
        // Other tests compile meanwhile; what this one made is gone.
        assert!(live() <= before + 1, "{} > {before}", live());
    }

    #[test]
    fn a_table_drops_retired_slots() {
        let table = Table::default();
        let compile = || Ok::<_, ()>(Bytecode::compiled(vec![1]));
        table.get_or_compile(1, compile).unwrap();
        table.get_or_compile(2, compile).unwrap();
        assert_eq!(table.len(), 2);
        // A hit does not compile.
        table.get_or_compile(1, || Err(())).unwrap();
        table.retire(2);
        assert_eq!(table.len(), 1);
    }

    /// The fact everything here rests on: a compiled profile with a marker
    /// stamped in is the profile compiled with that marker, byte for byte.
    #[test]
    fn stamping_gives_what_compiling_gives() {
        use procage_policy::{AbsPath, LowerOptions, Plan, Policy, Target, lower, presets};
        let lib = super::super::libsandbox().unwrap();
        let mut empty = Policy::default();
        empty.process.fork = true;
        let mut minimal = presets::minimal();
        minimal.process.fork = true;
        let work = AbsPath::new("/private/tmp/work").unwrap();
        for policy in [empty, minimal, presets::agent_workspace(&work)] {
            for reporting in [false, true] {
                let mut options = LowerOptions::default();
                if reporting {
                    options = options.with_violations();
                }
                let Ok(Plan::Seatbelt(plan)) = lower(&policy, Target::MacOs, &options) else {
                    panic!("lowers");
                };
                let template = Bytecode::loaded(lib.compile(&plan.profile, &plan.params).unwrap());
                assert!(template.has_marks());
                for digits in ["0123456789abcdef0123456789abcdef", &"f".repeat(32)] {
                    let marker = format!("{}{digits}", procage_policy::RUN_PREFIX);
                    let text = plan.profile.replace(RUN_MARKER, &marker);
                    let compiled = lib.compile(&text, &plan.params).unwrap();
                    assert!(
                        template.stamped(&marker)[..] == compiled[..],
                        "reporting {reporting}: stamping differs from compiling"
                    );
                }
            }
        }
    }
}
