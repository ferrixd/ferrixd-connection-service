//! Rate limits. The addresses they count are kept in memory only, and for a
//! day at most.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, PoisonError};

/// So many entries at most: beyond, unknown callers are refused.
const MAX_ENTRIES: usize = 100_000;

#[derive(Debug)]
pub struct Limiter<K> {
    max: u32,
    window: i64,
    counts: Mutex<HashMap<K, (i64, u32)>>,
}

impl<K: Hash + Eq> Limiter<K> {
    /// At most `max` per `window` seconds.
    #[must_use]
    pub fn new(max: u32, window: i64) -> Self {
        Self {
            max,
            window,
            counts: Mutex::new(HashMap::new()),
        }
    }

    /// Count one use, unless there were too many.
    pub fn allow(&self, key: K, now: i64) -> bool {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if counts.len() >= MAX_ENTRIES && !counts.contains_key(&key) {
            counts.retain(|_, (since, _)| now - *since < self.window);
            if counts.len() >= MAX_ENTRIES {
                return false;
            }
        }
        let (since, count) = counts.entry(key).or_insert((now, 0));
        if now - *since >= self.window {
            (*since, *count) = (now, 0);
        }
        *count = count.saturating_add(1);
        *count <= self.max
    }

    /// Forget everybody whose window is over.
    pub fn purge(&self, now: i64) {
        self.counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, (since, _)| now - *since < self.window);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.counts.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_per_window_and_forgets() {
        let limiter = Limiter::new(2, 60);
        assert!(limiter.allow("a", 0) && limiter.allow("a", 1));
        assert!(!limiter.allow("a", 59));
        assert!(limiter.allow("b", 59));
        assert!(limiter.allow("a", 60));
        limiter.purge(119);
        assert_eq!(limiter.len(), 1);
        limiter.purge(120);
        assert_eq!(limiter.len(), 0);
    }
}
