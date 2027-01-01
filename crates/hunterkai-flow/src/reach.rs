//! Which modules of a scan are related through imports, for method calls resolved by name only.
//!
//! A call `x.save(data)` on a receiver of unknown type may run the `save` method of any class
//! whose instances can reach it. An instance reaches a call only through code: a module that
//! creates or receives the instance calls into the module of the call (it imports it, directly
//! or through other modules), or the module of the call calls into a module that hands the
//! instance back (the call's module imports that one). Two modules are **related** when one
//! reaches the other along import edges.
//!
//! The import graph is condensed into its strongly connected components (modules that import
//! each other in a cycle reach each other), and each component gets the set of components it
//! reaches, as a bitset, filled in reverse topological order. Bitsets take components² bits, so
//! above [`MAX_COMPONENTS`] components the sets are not built and two modules are related when
//! they lie in the same weakly connected part of the import graph instead: coarser, never
//! stricter.

use crate::summary::sccs;

/// Most import components the reach bitsets are built for (32 MiB of bitsets at the bound).
pub(crate) const MAX_COMPONENTS: usize = 1 << 14;

/// Modules related through imports.
pub(crate) struct Reach {
    /// Module -> strongly connected component.
    comp: Vec<u32>,
    /// Words per bitset.
    words: usize,
    /// Per component, the components it reaches (itself included); empty above
    /// [`MAX_COMPONENTS`].
    fwd: Vec<u64>,
    /// Module -> weakly connected part, used when `fwd` is not built.
    part: Vec<u32>,
}

impl Reach {
    /// True when there were more than [`MAX_COMPONENTS`] components, so that two modules are
    /// related when they are in one connected part of the import graph.
    pub fn by_parts(&self) -> bool {
        self.words == 0
    }

    /// The reach of every module, from each module's imported modules (indices below
    /// `imports.len()`; others are ignored).
    pub fn build(imports: &[Vec<u32>]) -> Reach {
        let n = imports.len();
        let succ: Vec<Vec<u32>> = imports
            .iter()
            .map(|ts| ts.iter().copied().filter(|&t| (t as usize) < n).collect())
            .collect();
        let comps = sccs(n, &succ);
        let mut comp = vec![0u32; n];
        for (ci, members) in comps.iter().enumerate() {
            for &m in members {
                comp[m as usize] = ci as u32;
            }
        }
        if comps.len() > MAX_COMPONENTS {
            return Reach {
                comp,
                words: 0,
                fwd: Vec::new(),
                part: weak_parts(n, &succ),
            };
        }
        let words = comps.len().div_ceil(64).max(1);
        let mut fwd = vec![0u64; comps.len() * words];
        // Components come importees first, so every successor's set is complete when read.
        for (ci, members) in comps.iter().enumerate() {
            let base = ci * words;
            fwd[base + ci / 64] |= 1 << (ci % 64);
            for &m in members {
                for &t in &succ[m as usize] {
                    let tc = comp[t as usize] as usize;
                    if tc == ci {
                        continue;
                    }
                    let tb = tc * words;
                    for w in 0..words {
                        fwd[base + w] |= fwd[tb + w];
                    }
                }
            }
        }
        Reach {
            comp,
            words,
            fwd,
            part: Vec::new(),
        }
    }

    /// True when module `a` reaches module `b` through imports or `b` reaches `a` (a module is
    /// related to itself). Modules unknown to the graph are related to nothing but themselves.
    pub fn related(&self, a: u32, b: u32) -> bool {
        if a == b {
            return true;
        }
        let (Some(&ca), Some(&cb)) = (self.comp.get(a as usize), self.comp.get(b as usize)) else {
            return false;
        };
        if ca == cb {
            return true;
        }
        if self.fwd.is_empty() {
            return self.part.get(a as usize) == self.part.get(b as usize);
        }
        self.reaches(ca, cb) || self.reaches(cb, ca)
    }

    fn reaches(&self, from: u32, to: u32) -> bool {
        let at = from as usize * self.words + to as usize / 64;
        self.fwd
            .get(at)
            .is_some_and(|w| w & (1 << (to as usize % 64)) != 0)
    }
}

/// Weakly connected parts of the import graph (union-find; each part named by its smallest
/// module): the modules one import connects, directly or through others, in either direction.
pub(crate) fn weak_parts(n: usize, succ: &[Vec<u32>]) -> Vec<u32> {
    let mut parent: Vec<u32> = (0..n as u32).collect();
    fn find(parent: &mut [u32], mut x: u32) -> u32 {
        while parent[x as usize] != x {
            let p = parent[x as usize];
            parent[x as usize] = parent[p as usize];
            x = p;
        }
        x
    }
    for (m, ts) in succ.iter().enumerate() {
        for &t in ts {
            let (a, b) = (find(&mut parent, m as u32), find(&mut parent, t));
            if a != b {
                let (lo, hi) = if a < b { (a, b) } else { (b, a) };
                parent[hi as usize] = lo;
            }
        }
    }
    (0..n as u32).map(|m| find(&mut parent, m)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modules_are_related_along_imports_in_either_direction() {
        // 0 -> 1 -> 2, 3 -> 1, 4 alone, 5 <-> 6 (a cycle) -> 2.
        let imports = vec![
            vec![1],
            vec![2],
            vec![],
            vec![1],
            vec![],
            vec![6, 2],
            vec![5],
        ];
        let r = Reach::build(&imports);
        assert!(!r.by_parts());
        assert!(r.related(0, 2) && r.related(2, 0));
        assert!(r.related(3, 2) && r.related(1, 3));
        // Siblings that only share an import are not related.
        assert!(!r.related(0, 3));
        assert!(!r.related(4, 0) && r.related(4, 4));
        assert!(r.related(5, 6) && r.related(6, 2) && !r.related(6, 0));
        // Out of range: related to nothing.
        assert!(!r.related(0, 99));
    }

    #[test]
    fn weak_parts_join_both_directions() {
        let succ = vec![vec![1], vec![], vec![1], vec![]];
        let p = weak_parts(4, &succ);
        assert_eq!(p[0], p[2]);
        assert_ne!(p[0], p[3]);
    }

    #[test]
    fn many_components_fall_back_to_weak_parts() {
        // A chain longer than the bitset bound: every module is related to every other one.
        let n = MAX_COMPONENTS + 2;
        let imports: Vec<Vec<u32>> = (0..n)
            .map(|i| {
                if i + 1 < n {
                    vec![i as u32 + 1]
                } else {
                    vec![]
                }
            })
            .collect();
        let r = Reach::build(&imports);
        assert!(r.fwd.is_empty() && r.by_parts());
        assert!(r.related(0, n as u32 - 1));
        assert!(r.related(n as u32 - 1, 0));
    }
}
