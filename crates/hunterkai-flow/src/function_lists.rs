//! A list for every function of the program, for tables where few functions have anything in
//! theirs: a function without a list takes four bytes.

use std::ops::{Index, IndexMut};

/// One list per function, empty until something is put into it.
#[derive(Clone, Debug, Default)]
pub(crate) struct FunctionLists<T> {
    /// Per function: the place of its list in `lists`, or [`NO_LIST`].
    place: Vec<u32>,
    lists: Vec<Vec<T>>,
    /// The list of every function that has none.
    empty: Vec<T>,
}

const NO_LIST: u32 = u32::MAX;

impl<T> FunctionLists<T> {
    /// An empty list for each of `functions` functions.
    pub fn new(functions: usize) -> FunctionLists<T> {
        FunctionLists {
            place: vec![NO_LIST; functions],
            lists: Vec::new(),
            empty: Vec::new(),
        }
    }

    /// The list of function `f`; `None` for a function the program does not have.
    pub fn get(&self, f: usize) -> Option<&Vec<T>> {
        let &place = self.place.get(f)?;
        Some(self.lists.get(place as usize).unwrap_or(&self.empty))
    }

    /// The list of function `f`, to put something into it; `None` for a function the program
    /// does not have.
    pub fn get_mut(&mut self, f: usize) -> Option<&mut Vec<T>> {
        let place = self.place.get_mut(f)?;
        if *place == NO_LIST {
            *place = self.lists.len() as u32;
            self.lists.push(Vec::new());
        }
        self.lists.get_mut(*place as usize)
    }

    /// The list of every function, in function order.
    pub fn iter(&self) -> impl Iterator<Item = &Vec<T>> {
        self.place
            .iter()
            .map(|&p| self.lists.get(p as usize).unwrap_or(&self.empty))
    }

    /// The lists something was put into, in no particular order.
    pub fn filled_mut(&mut self) -> impl Iterator<Item = &mut Vec<T>> {
        self.lists.iter_mut()
    }

    /// Empty every list.
    pub fn clear(&mut self) {
        self.place.fill(NO_LIST);
        self.lists = Vec::new();
    }
}

impl<T> Index<usize> for FunctionLists<T> {
    type Output = Vec<T>;

    fn index(&self, f: usize) -> &Vec<T> {
        self.lists
            .get(self.place[f] as usize)
            .unwrap_or(&self.empty)
    }
}

impl<T> IndexMut<usize> for FunctionLists<T> {
    fn index_mut(&mut self, f: usize) -> &mut Vec<T> {
        assert!(f < self.place.len(), "a function of the program");
        self.get_mut(f).expect("a function of the program")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn functions_without_a_list_read_as_empty() {
        let mut t: FunctionLists<u32> = FunctionLists::new(5);
        t[3].push(7);
        t.get_mut(1).expect("function 1").extend([9, 8]);
        t[3].push(6);
        assert!(t.get_mut(5).is_none());
        assert!(t.get(5).is_none());
        assert_eq!(t.get(0), Some(&Vec::new()));
        assert_eq!((&t[1], &t[2], &t[3]), (&vec![9, 8], &vec![], &vec![7, 6]));
        for list in t.filled_mut() {
            list.sort_unstable();
        }
        let all: Vec<Vec<u32>> = t.iter().cloned().collect();
        assert_eq!(all, [vec![], vec![8, 9], vec![], vec![6, 7], vec![]]);
        assert_eq!(t.lists.len(), 2);
        t.clear();
        assert!(t.iter().all(Vec::is_empty));
        assert_eq!(t.iter().count(), 5);
    }
}
