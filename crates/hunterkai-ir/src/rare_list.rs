//! A list for the fields that hold nothing nearly everywhere.

use std::fmt;
use std::ops::{Deref, DerefMut};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A list that is nearly always empty and takes a third of the room of a `Vec` when it is. It
/// reads like a slice, and is written in JSON like any list.
// A pointer to a list is what makes it small.
#[allow(clippy::box_collection)]
#[derive(Clone)]
pub struct RareList<T>(Option<Box<Vec<T>>>);

impl<T> RareList<T> {
    pub fn is_empty(&self) -> bool {
        self.deref().is_empty()
    }

    pub fn push(&mut self, item: T) {
        self.0.get_or_insert_default().push(item);
    }

    /// Keep the first `len` items.
    pub fn truncate(&mut self, len: usize) {
        if let Some(items) = &mut self.0 {
            items.truncate(len);
        }
    }
}

impl<T> Default for RareList<T> {
    fn default() -> RareList<T> {
        RareList(None)
    }
}

impl<T> Deref for RareList<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        self.0.as_ref().map_or(&[], |items| items.as_slice())
    }
}

impl<T> DerefMut for RareList<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        self.0
            .as_mut()
            .map_or(&mut [], |items| items.as_mut_slice())
    }
}

impl<T> From<Vec<T>> for RareList<T> {
    fn from(items: Vec<T>) -> RareList<T> {
        RareList((!items.is_empty()).then(|| Box::new(items)))
    }
}

impl<T> FromIterator<T> for RareList<T> {
    fn from_iter<I: IntoIterator<Item = T>>(items: I) -> RareList<T> {
        Vec::from_iter(items).into()
    }
}

impl<'a, T> IntoIterator for &'a RareList<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

    fn into_iter(self) -> std::slice::Iter<'a, T> {
        self.iter()
    }
}

impl<T: PartialEq> PartialEq for RareList<T> {
    fn eq(&self, other: &RareList<T>) -> bool {
        **self == **other
    }
}

impl<T: Eq> Eq for RareList<T> {}

impl<T: fmt::Debug> fmt::Debug for RareList<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (**self).fmt(f)
    }
}

impl<T: Serialize> Serialize for RareList<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (**self).serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for RareList<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<RareList<T>, D::Error> {
        Vec::deserialize(deserializer).map(RareList::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rare_list_reads_like_a_list() {
        assert_eq!(size_of::<RareList<u32>>(), size_of::<usize>());
        let mut list = RareList::default();
        assert!(list.is_empty() && list.iter().next().is_none());
        list.truncate(1);
        list.push(3);
        list.push(5);
        list.push(8);
        assert_eq!(list[..], [3, 5, 8]);
        assert_eq!((&list).into_iter().sum::<i32>(), 16);
        if let Some(last) = list.last_mut() {
            *last = 7;
        }
        list.truncate(2);
        assert_eq!(list, RareList::from(vec![3, 5]));
        assert_eq!(format!("{list:?}"), "[3, 5]");
        // One that became empty equals one that always was.
        list.truncate(0);
        assert_eq!(list, RareList::default());
        assert_eq!(list, RareList::from(vec![]));
    }

    #[test]
    fn a_rare_list_is_a_list_in_json() {
        for items in [vec![], vec![1, 2]] {
            let list = RareList::from(items.clone());
            let json = serde_json::to_string(&list).expect("serialise");
            assert_eq!(json, serde_json::to_string(&items).expect("serialise"));
            let read: RareList<i32> = serde_json::from_str(&json).expect("read");
            assert_eq!(read, list);
        }
    }
}
