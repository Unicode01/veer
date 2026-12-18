//! A sorted map whose copies share what they have in common: short runs of
//! entries, each behind an `Arc`. A transaction works on a copy while
//! readers have the committed one, so a write must not cost a copy of the
//! whole table: it costs one run and the list of runs.

use std::sync::Arc;

/// The most entries a run has; one that grows past it becomes two.
const RUN: usize = 64;

#[derive(Debug, Clone)]
pub struct Map<K, V> {
    /// In order, none empty.
    runs: Vec<Arc<Vec<(K, V)>>>,
}

impl<K, V> Default for Map<K, V> {
    fn default() -> Map<K, V> {
        Map { runs: Vec::new() }
    }
}

impl<K: Ord + Clone, V: Clone> Map<K, V> {
    pub fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    /// The run `key` is in, or belongs in.
    fn run(&self, key: &K) -> usize {
        self.runs.partition_point(|run| run[0].0 <= *key).saturating_sub(1)
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        let run = self.runs.get(self.run(key))?;
        run.binary_search_by(|(k, _)| k.cmp(key)).ok().map(|at| &run[at].1)
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        let at = self.run(&key);
        let Some(run) = self.runs.get_mut(at) else {
            self.runs.push(Arc::new(vec![(key, value)]));
            return None;
        };
        let run = Arc::make_mut(run);
        match run.binary_search_by(|(k, _)| k.cmp(&key)) {
            Ok(i) => Some(std::mem::replace(&mut run[i].1, value)),
            Err(i) => {
                run.insert(i, (key, value));
                if run.len() > RUN {
                    // Rows come with rising numbers: a run that is only
                    // added to at its end stays full.
                    let tail = run.split_off(if i == RUN { RUN } else { RUN / 2 });
                    self.runs.insert(at + 1, Arc::new(tail));
                }
                None
            }
        }
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let at = self.run(key);
        let i = self.runs.get(at)?.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        if self.runs[at].len() == 1 {
            return Some(self.runs.remove(at)[0].1.clone());
        }
        let run = Arc::make_mut(&mut self.runs[at]);
        let value = run.remove(i).1;
        // Two short neighbours become one again.
        let left = if at > 0 { at - 1 } else { at };
        if left + 1 < self.runs.len() && self.runs[left].len() + self.runs[left + 1].len() <= RUN / 2 {
            let tail = self.runs.remove(left + 1);
            Arc::make_mut(&mut self.runs[left]).extend(tail.iter().cloned());
        }
        Some(value)
    }

    pub fn last(&self) -> Option<&(K, V)> {
        self.runs.last()?.last()
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &(K, V)> {
        self.runs.iter().flat_map(|run| run.iter())
    }

    /// The entries up to and with `last`.
    pub fn up_to(&self, last: &K) -> impl DoubleEndedIterator<Item = &(K, V)> {
        let runs = self.runs.partition_point(|run| run[0].0 <= *last);
        let (whole, part) = match self.runs[..runs].split_last() {
            Some((part, whole)) => (whole, &part[..part.partition_point(|(key, _)| key <= last)]),
            None => (&[][..], &[][..]),
        };
        whole.iter().flat_map(|run| run.iter()).chain(part.iter())
    }

    /// The entries from `first` on.
    pub fn from(&self, first: &K) -> impl Iterator<Item = &(K, V)> {
        let at = self.run(first);
        let skip = self.runs.get(at).map_or(0, |run| run.partition_point(|(key, _)| key < first));
        self.runs.iter().skip(at).flat_map(|run| run.iter()).skip(skip)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn same(map: &Map<i64, i64>, other: &BTreeMap<i64, i64>) {
        assert!(map.iter().map(|(k, v)| (k, v)).eq(other.iter()));
        assert!(map.iter().rev().map(|(k, v)| (k, v)).eq(other.iter().rev()));
        assert_eq!(map.is_empty(), other.is_empty());
        assert_eq!(map.last().map(|(k, v)| (k, v)), other.last_key_value());
        assert!(map.runs.iter().all(|run| !run.is_empty() && run.len() <= RUN));
    }

    #[test]
    fn it_is_a_sorted_map() {
        let mut map = Map::default();
        let mut other = BTreeMap::new();
        let mut x = 88_172_645_463_325_252u64;
        let mut copies = Vec::new();
        for step in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            // Grows, then empties.
            let key = (x >> 20) as i64 % 700;
            if x % 100 < if step < 10_000 { 70 } else { 30 } {
                assert_eq!(map.insert(key, step), other.insert(key, step));
            } else {
                assert_eq!(map.remove(&key), other.remove(&key));
            }
            assert_eq!(map.get(&key), other.get(&key));
            if step % 500 == 0 {
                same(&map, &other);
                for bound in [-1, 0, key, 350, 699, 1000] {
                    assert!(map.up_to(&bound).map(|(k, v)| (k, v)).eq(other.range(..=bound)), "up to {bound}");
                    assert!(map.up_to(&bound).rev().map(|(k, v)| (k, v)).eq(other.range(..=bound).rev()), "back from {bound}");
                    assert!(map.from(&bound).map(|(k, v)| (k, v)).eq(other.range(bound..)), "from {bound}");
                }
                copies.push((map.clone(), other.clone()));
            }
        }
        for key in 0..700 {
            map.remove(&key);
            other.remove(&key);
        }
        same(&map, &other);
        // What was written since is not in the copies.
        copies.iter().for_each(|(map, other)| same(map, other));
    }

    #[test]
    fn a_write_copies_one_run() {
        let mut map = Map::default();
        (0..1000).for_each(|i| drop(map.insert(i, i)));
        assert_eq!(map.runs.len(), 1000usize.div_ceil(RUN), "rising keys fill their runs");
        let copy = map.clone();
        map.insert(500, 0);
        let shared = map.runs.iter().zip(&copy.runs).filter(|(a, b)| Arc::ptr_eq(a, b)).count();
        assert_eq!(shared, map.runs.len() - 1);
    }
}
