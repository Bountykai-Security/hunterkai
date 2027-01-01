//! Which tests a place of the code stands behind.
//!
//! The table of a file ([`Decisions`]) lists the code that runs only on one outcome of a test.
//! The ranges of that code are nested or disjoint, as the syntax is, so the rows around a place
//! are one chain and are found without looking at the others.

use std::cmp::Reverse;
use std::rc::Rc;

use hunterkai_core::Span;
use hunterkai_core::decisions::{Decisions, Place, Return, Test, Way};
use rustc_hash::FxHashMap;

use super::{Condition, Decider, What};
use crate::bounds::Bound;

/// Most tests around one place that are asked, the nearest first.
pub(crate) const MAX_TESTS_AROUND: usize = 256;

const NONE: u32 = u32::MAX;

pub(super) fn place(span: &Span) -> Place {
    Place(span.start_byte, span.end_byte)
}

/// Ranges that are nested or disjoint, with what each stands for.
#[derive(Default)]
struct Nested {
    /// Sorted by start, the outer of two ranges first.
    ranges: Vec<(Place, u32)>,
    /// Per range: the innermost range around it.
    around: Vec<u32>,
}

impl Nested {
    fn new(mut ranges: Vec<(Place, u32)>) -> Nested {
        ranges.sort_by_key(|(p, i)| (p.0, Reverse(p.1), *i));
        let mut around = Vec::with_capacity(ranges.len());
        let mut open: Vec<u32> = Vec::new();
        for (i, (range, _)) in ranges.iter().enumerate() {
            while let Some(&o) = open.last() {
                if ranges.get(o as usize).is_some_and(|(r, _)| r.holds(*range)) {
                    break;
                }
                open.pop();
            }
            around.push(open.last().copied().unwrap_or(NONE));
            open.push(i as u32);
        }
        Nested { ranges, around }
    }

    /// What the ranges that hold `at` and lie in `within` stand for, the innermost first, and
    /// whether there are more than the bound allows.
    fn holding(&self, at: Place, within: Place) -> (Vec<u32>, bool) {
        let mut out = Vec::new();
        let after = self.ranges.partition_point(|(r, _)| r.0 <= at.0);
        let mut cur = after.checked_sub(1).map_or(NONE, |i| i as u32);
        // The range before `at` may lie deep inside others that end before it.
        for _ in 0..8 * MAX_TESTS_AROUND {
            let Some((range, what)) = self.ranges.get(cur as usize) else {
                return (out, false);
            };
            if range.holds(at) {
                if !within.holds(*range) {
                    return (out, false);
                }
                if out.len() >= MAX_TESTS_AROUND {
                    return (out, true);
                }
                out.push(*what);
            }
            cur = self.around.get(cur as usize).copied().unwrap_or(NONE);
        }
        (out, true)
    }
}

/// The values a function returns, in the order of the first `return` of each, with the places
/// of its statements. No places when they cannot be told (a generator, code the lowering left
/// out).
#[derive(Default)]
pub(super) struct Returned {
    pub values: Vec<u32>,
    places: FxHashMap<u32, Vec<Place>>,
}

impl Returned {
    pub fn places(&self, value: u32) -> &[Place] {
        self.places.get(&value).map_or(&[], Vec::as_slice)
    }
}

/// The table of one file, indexed by place.
pub(super) struct FileTests<'d> {
    pub table: &'d Decisions,
    reached: Nested,
    after_calls: Nested,
    merges: FxHashMap<Place, u32>,
    choices: FxHashMap<Place, u32>,
}

impl<'d> FileTests<'d> {
    /// None for a table whose tests are not in order: every part comes before its test, so that
    /// reading a test ends.
    pub fn new(table: &'d Decisions) -> Option<FileTests<'d>> {
        let ordered = table.tests.iter().enumerate().all(|(i, t)| match t {
            Test::Not(part) => (*part as usize) < i,
            Test::All(parts) | Test::Any(parts) => parts.iter().all(|p| (*p as usize) < i),
            _ => true,
        });
        if !ordered {
            return None;
        }
        let numbered = |n: usize| u32::try_from(n).unwrap_or(NONE);
        let rows = table.reached.iter().enumerate();
        let calls = table.statements.iter().enumerate();
        Some(FileTests {
            table,
            reached: Nested::new(rows.map(|(i, r)| (r.code, numbered(i))).collect()),
            after_calls: Nested::new(
                calls
                    .flat_map(|(i, s)| s.after.iter().map(move |p| (*p, numbered(i))))
                    .collect(),
            ),
            merges: table
                .merges
                .iter()
                .enumerate()
                .map(|(i, m)| (m.at, numbered(i)))
                .collect(),
            choices: table
                .choices
                .iter()
                .enumerate()
                .map(|(i, c)| (c.at, numbered(i)))
                .collect(),
        })
    }
}

impl FileTests<'_> {
    /// True for the range of a function that never runs past its last statement.
    pub fn is_closed(&self, function: Place) -> bool {
        self.table.closed.binary_search(&function).is_ok()
    }
}

impl<'s> Decider<'_, '_, 's> {
    /// The conditions the code at `at` of function `g` stands behind, inside that function.
    /// `hoisted` leaves out the statements before it: the code may run before they do.
    pub(super) fn conditions_at(&mut self, g: u32, at: Place, hoisted: bool) -> Vec<u32> {
        let Some(file) = self.file_of(g) else {
            return Vec::new();
        };
        let within = self.body_of(g);
        let (rows, cut) = file.reached.holding(at, within);
        let (calls, calls_cut) = if hoisted {
            (Vec::new(), false)
        } else {
            file.after_calls.holding(at, within)
        };
        if cut || calls_cut {
            self.w.env.hits.note(Bound::TestsAround, g);
        }
        let mut out = Vec::new();
        for row in rows {
            let Some(r) = file.table.reached.get(row as usize) else {
                continue;
            };
            let holds = match r.way {
                Way::Branch => true,
                Way::Left | Way::Raised => !hoisted,
                Way::Called(call) => !hoisted && self.never_returns(g, call),
            };
            if holds {
                out.push(self.condition(Condition {
                    g,
                    code: r.code,
                    what: What::Test {
                        test: r.test,
                        wanted: r.wanted,
                    },
                }));
            }
        }
        for statement in calls {
            out.push(self.condition(Condition {
                g,
                code: at,
                what: What::Call { statement },
            }));
        }
        out
    }

    /// The conditions under which control comes to the end of the body of function `g`: what
    /// every `if` and call statement of the body says that lets the code after it run. None
    /// when the body ends with a call that never comes back.
    pub(super) fn conditions_at_end(&mut self, g: u32) -> Option<Vec<u32>> {
        let Some(file) = self.file_of(g) else {
            return Some(Vec::new());
        };
        let body = self.body_of(g);
        let mut out = Vec::new();
        let rows = &file.table.reached;
        for r in rows
            .iter()
            .skip(rows.partition_point(|r| r.code.0 < body.0))
        {
            if r.code.0 > body.1 {
                break;
            }
            if !r.body || !self.is_own(g, r.code) {
                continue;
            }
            if out.len() >= MAX_TESTS_AROUND {
                self.w.env.hits.note(Bound::TestsAround, g);
                break;
            }
            let holds = match r.way {
                Way::Branch => false,
                Way::Left | Way::Raised => true,
                Way::Called(call) => self.never_returns(g, call),
            };
            if holds {
                out.push(self.condition(Condition {
                    g,
                    code: r.code,
                    what: What::Test {
                        test: r.test,
                        wanted: r.wanted,
                    },
                }));
            }
        }
        let calls = &file.table.statements;
        let first = calls.partition_point(|s| s.call.at.0 < body.0);
        for (i, s) in calls.iter().enumerate().skip(first) {
            if s.call.at.0 > body.1 {
                break;
            }
            if !s.body || !self.is_own(g, s.call.at) {
                continue;
            }
            if self.never_returns(g, s.call.at) {
                return None;
            }
            if out.len() >= 2 * MAX_TESTS_AROUND {
                self.w.env.hits.note(Bound::TestsAround, g);
                break;
            }
            out.push(self.condition(Condition {
                g,
                code: s.call.at,
                what: What::Call {
                    statement: u32::try_from(i).unwrap_or(NONE),
                },
            }));
        }
        Some(out)
    }

    /// The conditions under which the value merged at `at` is input `input` of `inputs`, when
    /// `at` is an `if` statement whose branches can be told apart by the merge's inputs.
    pub(super) fn arm_conditions(
        &mut self,
        g: u32,
        at: Place,
        input: usize,
        inputs: usize,
    ) -> Option<Vec<u32>> {
        let file = self.file_of(g)?;
        let merge = file
            .table
            .merges
            .get(*file.merges.get(&at)? as usize)
            .filter(|_| self.body_of(g).holds(at))?;
        // The merge has one input per distinct value, in the order of the branches that reach
        // its end. Fewer inputs than such branches: which branch an input is from is unknown.
        let ends: Vec<usize> = (0..merge.leaves.len())
            .filter(|i| merge.leaves.get(*i) == Some(&false))
            .collect();
        if ends.len() != inputs {
            return Some(Vec::new());
        }
        let arm = *ends.get(input)?;
        let mut out = Vec::new();
        for (i, &test) in merge.tests.iter().enumerate().take(arm + 1) {
            out.push(self.condition(Condition {
                g,
                code: at,
                what: What::Test {
                    test,
                    wanted: i == arm,
                },
            }));
        }
        Some(out)
    }

    /// The place of operand `input` of the choice at `at`, when the choice lists as many
    /// operands as the value has inputs.
    pub(super) fn operand_at(
        &mut self,
        g: u32,
        at: Place,
        input: usize,
        inputs: usize,
    ) -> Option<Place> {
        let file = self.file_of(g)?;
        let choice = file.table.choices.get(*file.choices.get(&at)? as usize)?;
        (choice.operands.len() == inputs)
            .then(|| choice.operands.get(input).copied())
            .flatten()
    }

    /// What function `g` returns and where. One value may stand in thousands of statements.
    pub(super) fn returned(&mut self, g: u32) -> Rc<Returned> {
        if let Some(known) = self.returned.get(&g) {
            return Rc::clone(known);
        }
        let prog = self.w.env.prog;
        let func = prog.func(g);
        let places = self.return_places(g);
        let told = !func.is_generator && places.len() == func.returns.len();
        let mut out = Returned::default();
        for (i, value) in func.returns.iter().enumerate() {
            let Some(node) = prog.node(g, *value) else {
                continue;
            };
            let at = out.places.entry(node).or_insert_with(|| {
                out.values.push(node);
                Vec::new()
            });
            at.extend(places.get(i).filter(|_| told).map(|p| p.at));
        }
        let out = Rc::new(out);
        self.returned.insert(g, Rc::clone(&out));
        out
    }

    /// May function `g` come back without a value?
    pub(super) fn may_give_nothing(&mut self, g: u32) -> bool {
        let Some(file) = self.file_of(g) else {
            return true;
        };
        let body = self.body_of(g);
        let bare = &file.table.bare_returns;
        let mut inside = bare
            .iter()
            .skip(bare.partition_point(|p| p.0 < body.0))
            .take_while(|p| p.0 < body.1);
        // Those of many functions defined in it are not told from its own.
        !file.is_closed(body)
            || inside
                .by_ref()
                .take(MAX_TESTS_AROUND)
                .any(|p| self.is_own(g, *p))
            || inside.next().is_some()
    }

    /// Where function `g` returns a value, in source order. The table lists the places of a
    /// whole file; each belongs to the innermost function around it.
    pub(super) fn return_places(&mut self, g: u32) -> Rc<Vec<Return>> {
        let prog = self.w.env.prog;
        let m = prog.fn_module(g);
        if !self.returns.contains_key(&g)
            && let Some(file) = self.file_of(g)
        {
            let functions: Vec<(Place, u32)> = (0..prog.module(m).functions.len() as u32)
                .filter_map(|f| prog.gfn(m, f))
                .map(|f| (self.body_of(f), f))
                .collect();
            let mut per: FxHashMap<u32, Vec<Return>> =
                functions.iter().map(|(_, f)| (*f, Vec::new())).collect();
            let functions = Nested::new(functions);
            for &r in &file.table.returns {
                let (around, _) = functions.holding(r.at, Place(0, u32::MAX));
                if let Some(places) = around.first().and_then(|f| per.get_mut(f)) {
                    places.push(r);
                }
            }
            for (f, places) in per {
                self.returns.insert(f, Rc::new(places));
            }
        }
        self.returns.get(&g).cloned().unwrap_or_default()
    }

    /// Does this place of the code belong to function `g` itself, and to none defined in it?
    pub(super) fn is_own(&mut self, g: u32, at: Place) -> bool {
        let prog = self.w.env.prog;
        let m = prog.fn_module(g);
        if !self.nested.contains_key(&g) {
            let mut inside: FxHashMap<u32, Vec<Place>> = FxHashMap::default();
            for (f, func) in prog.module(m).functions.iter().enumerate() {
                let Some(f) = prog.gfn(m, f as u32) else {
                    continue;
                };
                inside.entry(f).or_default();
                if let Some(outer) = func.parent.and_then(|p| prog.gfn(m, p)) {
                    inside.entry(outer).or_default().push(self.body_of(f));
                }
            }
            for (f, mut places) in inside {
                places.sort_unstable();
                self.nested.insert(f, Rc::new(places));
            }
        }
        let Some(inside) = self.nested.get(&g) else {
            return false;
        };
        let before = inside.partition_point(|p| p.0 <= at.0);
        // Two functions of one function never overlap.
        self.body_of(g).holds(at)
            && !before
                .checked_sub(1)
                .and_then(|i| inside.get(i))
                .is_some_and(|p| p.holds(at))
    }

    /// The source range of a function; the module's own body is the whole file.
    pub(super) fn body_of(&self, g: u32) -> Place {
        let prog = self.w.env.prog;
        let func = prog.func(g);
        if func.kind == hunterkai_ir::FunctionKind::Module {
            Place(0, u32::MAX)
        } else {
            place(&func.span)
        }
    }

    /// The table of the file function `g` stands in.
    pub(super) fn file_of(&mut self, g: u32) -> Option<Rc<FileTests<'s>>> {
        let m = self.w.env.prog.fn_module(g);
        let path = self.w.env.prog.module(m).path.as_str();
        let table = self.tables.get(path).copied();
        let file = self.files.entry(m).or_insert_with(|| {
            if table.is_some_and(|t| t.cut) {
                self.w.env.hits.note(Bound::TestsOfFile, m);
            }
            table.and_then(FileTests::new).map(Rc::new)
        });
        file.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ranges_around_a_place_come_innermost_first() {
        let all = Place(0, u32::MAX);
        let n = Nested::new(vec![
            (Place(0, 100), 0),
            (Place(10, 40), 1),
            (Place(20, 30), 2),
            (Place(50, 100), 3),
            (Place(60, 100), 4),
        ]);
        assert_eq!(n.holding(Place(22, 25), all), (vec![2, 1, 0], false));
        assert_eq!(n.holding(Place(32, 35), all), (vec![1, 0], false));
        assert_eq!(n.holding(Place(70, 80), all), (vec![4, 3, 0], false));
        assert_eq!(n.holding(Place(45, 48), all), (vec![0], false));
        assert_eq!(
            n.holding(Place(70, 80), Place(50, 100)),
            (vec![4, 3], false)
        );
        assert_eq!(n.holding(Place(120, 130), all), (vec![], false));
    }

    #[test]
    fn a_place_behind_too_many_tests_asks_the_nearest() {
        let n = Nested::new((0..10_000).map(|i| (Place(i, 20_000), i)).collect());
        let (rows, cut) = n.holding(Place(15_000, 15_001), Place(0, u32::MAX));
        assert!(cut);
        assert_eq!(rows.len(), MAX_TESTS_AROUND);
        assert_eq!(rows.first(), Some(&9_999));
    }
}
