//! Compiled profiles: the process-wide cache and each cage's slot table.
//!
//! Two layers keep compiles off the spawn path and memory bounded:
//!
//! - each cage holds the profiles of its own (run-marker slot, proxy slot)
//!   pairs, found by integer key, never by the profile text; a retired
//!   run-marker slot's profiles are removed, and the table goes with the
//!   cage and its last run;
//! - the process-wide cache holds at most [`CACHE_ENTRIES`] profiles a new
//!   cage can reuse (the one a cage is made with, without a proxy), keyed
//!   by SHA-256 over the profile text and its parameters, least recently
//!   used out.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use sha2::{Digest, Sha256};

/// How many profiles the process-wide cache keeps.
pub(crate) const CACHE_ENTRIES: usize = 32;

/// Profiles compiled in this process.
static COMPILES: AtomicUsize = AtomicUsize::new(0);
/// Compiled profiles alive in this process.
static LIVE: AtomicUsize = AtomicUsize::new(0);

/// One compiled profile.
#[derive(Debug)]
pub(crate) struct Bytecode(Box<[u8]>);

impl Bytecode {
    /// Wraps the output of one compile.
    pub(crate) fn compiled(bytes: Vec<u8>) -> Arc<Bytecode> {
        COMPILES.fetch_add(1, Ordering::Relaxed);
        LIVE.fetch_add(1, Ordering::Relaxed);
        Arc::new(Bytecode(bytes.into_boxed_slice()))
    }
}

impl std::ops::Deref for Bytecode {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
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

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// The process-wide cache.
pub(crate) fn cache() -> MutexGuard<'static, Lru> {
    static CACHE: Mutex<Lru> = Mutex::new(Lru::new(CACHE_ENTRIES));
    CACHE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Stands for "no slot" in a slot key.
pub(crate) const NO_SLOT: u32 = u32::MAX;

/// A cage's profiles per (run-marker slot, proxy slot), shared by the
/// cage's clones and its runs.
#[derive(Debug, Default)]
pub(crate) struct Table {
    profiles: Mutex<BTreeMap<(u32, u32), Arc<Bytecode>>>,
}

impl Table {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<(u32, u32), Arc<Bytecode>>> {
        self.profiles.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The profile for `key`, or the one `compile` makes, which is kept.
    /// Entries of retired run-marker slots go when one is added.
    pub(crate) fn get_or_compile<E>(
        &self,
        key: (u32, u32),
        retired: impl Fn(u32) -> bool,
        compile: impl FnOnce() -> Result<Arc<Bytecode>, E>,
    ) -> Result<Arc<Bytecode>, E> {
        if let Some(found) = self.lock().get(&key) {
            return Ok(found.clone());
        }
        // Compiled outside the lock: other runs of the cage go on.
        let bytecode = compile()?;
        let mut profiles = self.lock();
        profiles.retain(|&(run, _), _| run == NO_SLOT || !retired(run));
        Ok(profiles.entry(key).or_insert(bytecode).clone())
    }

    /// Drops the profiles of run-marker slot `run`, which was retired.
    pub(crate) fn retire_run(&self, run: u32) {
        self.lock().retain(|&(r, _), _| r != run);
    }

    /// Drops the profiles of proxy slot `proxy`, which was retired.
    #[cfg(any(test, feature = "proxy"))]
    pub(crate) fn retire_proxy(&self, proxy: u32) {
        self.lock().retain(|&(_, p), _| p != proxy);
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
        table.get_or_compile((1, 0), |_| false, compile).unwrap();
        table.get_or_compile((2, 0), |_| false, compile).unwrap();
        table.get_or_compile((2, 1), |_| false, compile).unwrap();
        assert_eq!(table.len(), 3);
        // A hit does not compile.
        table.get_or_compile((1, 0), |_| false, || Err(())).unwrap();
        table.retire_run(2);
        assert_eq!(table.len(), 1);
        // Slot 1 retired elsewhere: gone with the next insert.
        table.get_or_compile((3, 0), |s| s == 1, compile).unwrap();
        assert_eq!(table.len(), 1);
        table.retire_proxy(0);
        assert_eq!(table.len(), 0);
    }
}
