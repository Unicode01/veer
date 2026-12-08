//! Go slices and maps that keep the nil/empty distinction encoding/json
//! shows (`null` vs `[]`/`{}`).

use std::borrow::{Borrow, Cow};
use std::collections::btree_map;
use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};

use super::decode::{unmarshal_map_entries, unmarshal_slice, DecodeState, Kind, SliceOutcome, Unmarshal};
use super::encode::{marshal_map, EncodeState, Marshal, MapKey};
use super::error::Result;

/// A Go slice `[]T`: `None` is nil (`null`), `Some(vec)` is a non-nil
/// slice (`[]` when empty). `GoSlice<u8>` is `[]byte` (base64).
///
/// Go idioms: `var s []T` / `nil` -> [`GoSlice::nil`]; `[]T{}` /
/// `make([]T, 0)` -> [`GoSlice::new`]; `append(s, x)` -> [`GoSlice::push`]
/// (a nil slice becomes non-nil); appending nothing keeps nil.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GoSlice<T>(pub Option<Vec<T>>);

impl<T> Default for GoSlice<T> {
    fn default() -> Self {
        GoSlice(None)
    }
}

impl<T> GoSlice<T> {
    /// A nil slice.
    pub const fn nil() -> Self {
        GoSlice(None)
    }

    /// An empty, non-nil slice.
    pub fn new() -> Self {
        GoSlice(Some(Vec::new()))
    }

    /// A non-nil slice holding `v` (even when empty).
    pub fn from_vec(v: Vec<T>) -> Self {
        GoSlice(Some(v))
    }

    /// What Go's `var s []T; for ... { s = append(s, x) }` leaves: nil when
    /// `v` is empty.
    pub fn appended(v: Vec<T>) -> Self {
        if v.is_empty() {
            GoSlice(None)
        } else {
            GoSlice(Some(v))
        }
    }

    pub fn is_nil(&self) -> bool {
        self.0.is_none()
    }

    /// `append(s, x)`.
    pub fn push(&mut self, x: T) {
        self.0.get_or_insert_with(Vec::new).push(x);
    }

    /// `append(s, xs...)`: a nil slice stays nil when nothing is appended.
    pub fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        let mut iter = iter.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        self.0.get_or_insert_with(Vec::new).extend(iter);
    }

    /// The backing vector, making the slice non-nil.
    pub fn as_vec_mut(&mut self) -> &mut Vec<T> {
        self.0.get_or_insert_with(Vec::new)
    }

    /// The elements (an empty vector for nil).
    pub fn into_vec(self) -> Vec<T> {
        self.0.unwrap_or_default()
    }

    pub fn as_slice(&self) -> &[T] {
        self.0.as_deref().unwrap_or(&[])
    }

    /// `s = s[:n]` (keeps nil-ness).
    pub fn truncate(&mut self, n: usize) {
        if let Some(v) = &mut self.0 {
            v.truncate(n);
        }
    }

    /// Removes elements not matching `f` (keeps nil-ness).
    pub fn retain<F: FnMut(&T) -> bool>(&mut self, f: F) {
        if let Some(v) = &mut self.0 {
            v.retain(f);
        }
    }
}

impl<T> Deref for GoSlice<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        self.0.as_deref().unwrap_or(&[])
    }
}

impl<T> DerefMut for GoSlice<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        match &mut self.0 {
            Some(v) => v.as_mut_slice(),
            None => &mut [],
        }
    }
}

impl<T> From<Vec<T>> for GoSlice<T> {
    fn from(v: Vec<T>) -> Self {
        GoSlice(Some(v))
    }
}

impl<T> From<GoSlice<T>> for Vec<T> {
    fn from(v: GoSlice<T>) -> Self {
        v.into_vec()
    }
}

impl<T> FromIterator<T> for GoSlice<T> {
    /// Collects into a non-nil slice.
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        GoSlice(Some(iter.into_iter().collect()))
    }
}

impl<T> IntoIterator for GoSlice<T> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;
    fn into_iter(self) -> Self::IntoIter {
        self.into_vec().into_iter()
    }
}

impl<'a, T> IntoIterator for &'a GoSlice<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

impl<'a, T> IntoIterator for &'a mut GoSlice<T> {
    type Item = &'a mut T;
    type IntoIter = std::slice::IterMut<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.deref_mut().iter_mut()
    }
}

impl<T: Marshal> Marshal for GoSlice<T> {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        match &self.0 {
            None => {
                e.write_raw(b"null");
                Ok(())
            }
            Some(v) => T::marshal_slice(v, e),
        }
    }
    fn is_empty_value(&self) -> bool {
        self.as_slice().is_empty()
    }
    fn is_zero_value(&self) -> bool {
        self.0.is_none()
    }
}

impl<T: Unmarshal + Default> Unmarshal for GoSlice<T> {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
        let was_nil = self.0.is_none();
        let mut v = self.0.take().unwrap_or_default();
        let outcome = unmarshal_slice(&mut v, d, Self::go_type_name);
        match outcome {
            Ok(SliceOutcome::Nil) => self.0 = None,
            Ok(SliceOutcome::Set) => self.0 = Some(v),
            Ok(SliceOutcome::Unchanged) | Err(_) => self.0 = if was_nil && v.is_empty() { None } else { Some(v) },
        }
        outcome.map(|_| ())
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Owned(format!("[]{}", T::go_type_name()))
    }
}

/// A Go map `map[K]V`: nil (`null`) or non-nil (`{}` when empty). Reads go
/// through `Deref` to the `BTreeMap`; writes through the methods below,
/// which follow Go (insert makes a nil map non-nil, remove keeps it nil).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GoMap<K: Ord, V> {
    map: BTreeMap<K, V>,
    nil: bool,
}

impl<K: Ord, V> Default for GoMap<K, V> {
    fn default() -> Self {
        GoMap { map: BTreeMap::new(), nil: true }
    }
}

impl<K: Ord, V> GoMap<K, V> {
    /// A nil map.
    pub fn nil() -> Self {
        Self::default()
    }

    /// An empty, non-nil map (`make(map[K]V)`).
    pub fn new() -> Self {
        GoMap { map: BTreeMap::new(), nil: false }
    }

    pub fn is_nil(&self) -> bool {
        self.nil
    }

    /// `m[k] = v`.
    pub fn insert(&mut self, k: K, v: V) -> Option<V> {
        self.nil = false;
        self.map.insert(k, v)
    }

    /// `delete(m, k)`.
    pub fn remove<Q: ?Sized + Ord>(&mut self, k: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        self.map.remove(k)
    }

    pub fn get_mut<Q: ?Sized + Ord>(&mut self, k: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        self.map.get_mut(k)
    }

    /// Entry API; makes the map non-nil.
    pub fn entry(&mut self, k: K) -> btree_map::Entry<'_, K, V> {
        self.nil = false;
        self.map.entry(k)
    }

    /// `clear(m)` (keeps nil-ness).
    pub fn clear(&mut self) {
        self.map.clear();
    }

    pub fn retain<F: FnMut(&K, &mut V) -> bool>(&mut self, f: F) {
        self.map.retain(f);
    }

    pub fn iter_mut(&mut self) -> btree_map::IterMut<'_, K, V> {
        self.map.iter_mut()
    }

    pub fn values_mut(&mut self) -> btree_map::ValuesMut<'_, K, V> {
        self.map.values_mut()
    }

    /// The backing map, making the map non-nil.
    pub fn as_map_mut(&mut self) -> &mut BTreeMap<K, V> {
        self.nil = false;
        &mut self.map
    }

    pub fn into_map(self) -> BTreeMap<K, V> {
        self.map
    }
}

impl<K: Ord, V> Deref for GoMap<K, V> {
    type Target = BTreeMap<K, V>;
    fn deref(&self) -> &BTreeMap<K, V> {
        &self.map
    }
}

impl<K: Ord, V> From<BTreeMap<K, V>> for GoMap<K, V> {
    /// A non-nil map.
    fn from(map: BTreeMap<K, V>) -> Self {
        GoMap { map, nil: false }
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for GoMap<K, V> {
    /// Collects into a non-nil map.
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        GoMap { map: iter.into_iter().collect(), nil: false }
    }
}

impl<K: Ord, V> IntoIterator for GoMap<K, V> {
    type Item = (K, V);
    type IntoIter = btree_map::IntoIter<K, V>;
    fn into_iter(self) -> Self::IntoIter {
        self.map.into_iter()
    }
}

impl<'a, K: Ord, V> IntoIterator for &'a GoMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = btree_map::Iter<'a, K, V>;
    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

impl<K: Ord + MapKey, V: Marshal> Marshal for GoMap<K, V> {
    fn marshal_json(&self, e: &mut EncodeState) -> Result<()> {
        if self.nil {
            e.write_raw(b"null");
            return Ok(());
        }
        marshal_map(self.map.iter(), self.map.len(), e)
    }
    fn is_empty_value(&self) -> bool {
        self.map.is_empty()
    }
    fn is_zero_value(&self) -> bool {
        self.nil
    }
}

impl<K: Ord + MapKey, V: Unmarshal + Default> Unmarshal for GoMap<K, V> {
    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> Result<()> {
        match d.peek() {
            Kind::Null => {
                d.literal();
                self.map.clear();
                self.nil = true;
                Ok(())
            }
            Kind::Object => {
                self.nil = false;
                let map = &mut self.map;
                unmarshal_map_entries(d, |k, v| {
                    map.insert(k, v);
                })
            }
            k => {
                d.mismatch(k, Self::go_type_name);
                Ok(())
            }
        }
    }
    fn go_type_name() -> Cow<'static, str> {
        Cow::Owned(format!("map[{}]{}", K::key_type_name(), V::go_type_name()))
    }
}
