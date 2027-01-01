//! The checks of the address that the code makes before a request. A finding names them, and they
//! hold nothing: whether such a check is complete is not judged here.
//!
//! Named are the tests the request stands behind, in the function of the request and in the one
//! where the data enters, when they look at the requested address, its host, or an answer about
//! either (`is_private(gethostbyname(host))`), and calls of functions of the scan that raise on
//! such a test. A test of another part of the address, of its length or of its type is none.

use hunterkai_core::decisions::{Site, Way};
use hunterkai_specs::ArgRef;

use super::origins::Part;
use super::*;

/// Most checks named for one finding: those nearest to the request.
pub(super) const MAX_NAMED_CHECKS: usize = 2;

impl<'s> Decider<'_, '_, 's> {
    /// The checks of the address that the request of `flow` stands behind, with their places:
    /// "is_inside(url) (app/feeds.py:12)". `sets` holds the conditions of the way to the data.
    pub(super) fn checks_of_address(&mut self, flow: &Flow<'_>, sets: &[u32]) -> Option<String> {
        if flow.class != VulnClass::Ssrf {
            return None;
        }
        let (g, at) = flow.sink;
        let mut conditions = self.conditions_at(g, at, false);
        for set in sets {
            conditions.extend(self.sets.get(*set as usize).iter().flat_map(|s| s.iter()));
        }
        let way = self.way_of_address(flow.witness);
        let mut addresses: FxHashMap<u32, Rc<Vec<u32>>> = FxHashMap::default();
        // A test in a loop holds nothing behind the loop, and its `raise` keeps the request back.
        let raising = self.raising_tests(g, at.0);
        let raise: FxHashSet<u32> = raising.iter().map(|t| t.0).collect();
        let passed = self.branches_around(g, at, &raise);
        for (test, place) in raising {
            // The request is also reached without a test that stands in another branch.
            let around = self.branches_around(g, place, &raise);
            if !around.is_subset(&passed) {
                continue;
            }
            conditions.push(self.condition(Condition {
                g,
                code: at,
                what: What::Test {
                    test,
                    wanted: false,
                },
            }));
        }
        let mut found: Vec<(bool, u32, u32, String)> = Vec::new();
        for id in conditions {
            let Some(c) = self.conditions.get(id as usize).copied() else {
                continue;
            };
            let known = addresses.get(&c.g).cloned();
            let address = known.unwrap_or_else(|| {
                let all = Rc::new(self.addresses_in(c.g, &way));
                addresses.insert(c.g, Rc::clone(&all));
                all
            });
            let Some(table) = self.file_of(c.g).map(|f| f.table) else {
                continue;
            };
            let sites: Vec<&'s Site> = match c.what {
                What::Test { test, .. } => self.sites_that_ask(c.g, test, &address),
                What::Call { statement } => table
                    .statements
                    .get(statement as usize)
                    .map(|s| &s.call)
                    .filter(|s| self.raises_on(c.g, s.at, &address))
                    .into_iter()
                    .collect(),
            };
            let path = &self.w.env.prog.module(self.w.env.prog.fn_module(c.g)).path;
            found.extend(sites.into_iter().map(|s| {
                let words = format!("{} ({path}:{})", s.text, s.line);
                (c.g != g, s.at.0, s.at.1, words)
            }));
        }
        // Those in the function of the request first, the last one before it first.
        found.sort_by(|a, b| (a.0, b.1, b.2, &a.3).cmp(&(b.0, a.1, a.2, &b.3)));
        found.dedup();
        found.truncate(MAX_NAMED_CHECKS);
        let words: Vec<String> = found.into_iter().map(|f| f.3).collect();
        (!words.is_empty()).then(|| words.join(" and "))
    }

    /// The values of a witness that are the requested address or a text it is built of, the last
    /// one first: back to where it is taken out of something else. What it is taken out of (an
    /// object with more fields, an answer) is not the address.
    fn way_of_address(&mut self, witness: &[u32]) -> Vec<u32> {
        let prog = self.w.env.prog;
        let mut out = Vec::new();
        for &node in witness.iter().rev() {
            if !self.spend(1) {
                break;
            }
            out.push(node);
            let ends = match prog.value(node).map(|v| &v.kind) {
                Some(
                    ValueKind::Field { .. }
                    | ValueKind::Index { .. }
                    | ValueKind::Unpack { .. }
                    | ValueKind::Iter { .. },
                )
                | None => true,
                Some(ValueKind::Call { .. }) => self.call_of(node).is_none_or(|gc| {
                    let same = [Says::SameText, Says::TidiedText];
                    !self.runs_project_code(gc)
                        && !self.says(gc).is_some_and(|r| same.contains(&r.says))
                }),
                Some(_) => false,
            };
            if ends {
                break;
            }
        }
        out
    }

    /// Does the call run functions of the scan, and does the engine know which?
    fn runs_project_code(&self, gc: u32) -> bool {
        let info = self.w.calls.get(gc as usize);
        info.is_some_and(|i| !i.targets.is_empty() && !i.name_based)
    }

    /// The values of function `g` that hold the requested address: those of its way, and what
    /// they were made of.
    fn addresses_in(&mut self, g: u32, way: &[u32]) -> Vec<u32> {
        let prog = self.w.env.prog;
        let mut out: Vec<u32> = Vec::new();
        for &node in way {
            if prog.value_fn.get(node as usize) == Some(&g) {
                let made_of = self.origins_of(node);
                let whole = made_of
                    .iter()
                    .filter(|o| o.part == Part::Whole && !o.answer);
                out.extend(whole.map(|o| o.node));
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The parts of a test that ask something about one of the values `address`.
    fn sites_that_ask(&mut self, g: u32, test: u32, address: &[u32]) -> Vec<&'s Site> {
        let Some(table) = self.file_of(g).map(|f| f.table) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut open = vec![test];
        while let Some(t) = open.pop() {
            if !self.spend(1) {
                break;
            }
            let (site, asks) = match table.tests.get(t as usize) {
                Some(Test::Not(part)) => {
                    open.push(*part);
                    continue;
                }
                Some(Test::All(parts) | Test::Any(parts)) => {
                    open.extend(parts);
                    continue;
                }
                Some(Test::Answer(s)) => (s, self.answer_is_about(g, s, address)),
                Some(Test::Number(_, _, s)) => {
                    let asked = self.compared_with_text(g, s.at);
                    (s, asked.is_some_and(|v| self.any_holds(&v, address, false)))
                }
                Some(Test::Compare(_, s)) => {
                    let sides = self.sides_of(g, s.at);
                    (s, self.any_holds(&sides, address, false))
                }
                _ => continue,
            };
            if asks {
                out.push(site);
            }
        }
        out
    }

    /// Is the answer that is tested here one about the address, and not the address itself, a
    /// part of it, or something found with it that the code goes on to use?
    fn answer_is_about(&mut self, g: u32, site: &Site, address: &[u32]) -> bool {
        if let Some(values) = self.compared_with_text(g, site.at) {
            return self.any_holds(&values, address, false);
        }
        let tested = self.values_at(g, site.part.unwrap_or(site.at));
        let used = self.used_in(g);
        let only_tested: Vec<u32> = tested.into_iter().filter(|n| !used.contains(n)).collect();
        // What a function of the scan answers is about the address when it gets the address.
        let mut calls = only_tested.iter().filter_map(|v| self.call_of(*v));
        match calls.find(|gc| self.runs_project_code(*gc)) {
            Some(gc) => !self.gets_address(gc, address).is_empty(),
            None => self.any_holds(&only_tested, address, true),
        }
    }

    /// What the call at `at` compares, when it is one that compares texts or looks for one in
    /// another.
    fn compared_with_text(&mut self, g: u32, at: Place) -> Option<Vec<u32>> {
        let calls = self.values_at(g, at);
        let gc = calls.into_iter().find_map(|v| self.call_of(v))?;
        let row = self.says(gc)?;
        let compares = matches!(
            row.says,
            Says::Prefix
                | Says::Suffix
                | Says::Contains
                | Says::Pattern
                | Says::NamePattern
                | Says::Position
                | Says::Count
        );
        if !compares {
            return None;
        }
        let mut values = self.operands(gc, row.value.as_ref());
        if let Some(against) = &row.against {
            values.extend(self.operands(gc, Some(against)));
        }
        Some(values)
    }

    /// Both sides of the comparison at `at`.
    fn sides_of(&mut self, g: u32, at: Place) -> Vec<u32> {
        let prog = self.w.env.prog;
        let mut out = Vec::new();
        for node in self.values_at(g, at) {
            if let Some(ValueKind::Op {
                op: OpKind::Compare,
                operands,
            }) = prog.value(node).map(|v| &v.kind)
            {
                out.extend(operands.iter().filter_map(|v| prog.node(g, *v)));
            }
        }
        out
    }

    /// Was one of `values` made of the address or of its host, or is it what a library says about
    /// either (`ip_address(gethostbyname(host))`, `found.some(is_private)`)? `answer`: only what
    /// is said about them counts.
    fn any_holds(&mut self, values: &[u32], address: &[u32], answer: bool) -> bool {
        // With each value: does the address itself count? Not as the tested value, but where a
        // library is asked about it.
        let mut open: Vec<(u32, bool)> = values.iter().map(|&v| (v, !answer)).collect();
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        while let Some((v, counts)) = open.pop() {
            if !seen.insert(v) {
                continue;
            }
            // What a request brings, or a function of the scan finds with the address
            // (`token = login(url)`, `"error" in token`), is another thing than the address.
            let made_of = self.origins_of(v);
            let mut calls = made_of.iter().filter_map(|o| self.call_of(o.node));
            let found_with_it =
                calls.any(|gc| self.sinks.contains(&gc) || !answer && self.runs_project_code(gc));
            let holds = address.iter().any(|&a| {
                self.spend(1)
                    && self.origin_in(v, a).is_some_and(|o| {
                        matches!(o.part, Part::Whole | Part::Host)
                            && if o.answer { !found_with_it } else { counts }
                    })
            });
            if holds {
                return true;
            }
            for o in made_of.iter() {
                let Some(gc) = self.call_of(o.node) else {
                    continue;
                };
                let Some(row) = self.says(gc).filter(|r| r.says == Says::Nothing) else {
                    continue;
                };
                // What is asked of its elements is asked of what a collection was made of.
                if counts || o.answer || row.value.as_ref().is_some_and(ArgRef::is_receiver) {
                    let gets = self.operands(gc, row.value.as_ref());
                    open.extend(gets.into_iter().map(|n| (n, true)));
                }
            }
        }
        false
    }

    /// The functions of the scan that the call runs with the address, each with where it gets it.
    fn gets_address(&mut self, gc: u32, address: &[u32]) -> Vec<(u32, u16)> {
        let calls = self.w.calls;
        let info = calls.get(gc as usize).filter(|i| !i.name_based);
        let mut out = Vec::new();
        for t in info.into_iter().flat_map(|i| &i.targets) {
            for &(given, port) in &t.ports {
                if self.any_holds(&[given], address, false) {
                    out.push((t.func, port));
                }
            }
        }
        out
    }

    /// Does a function of the scan that the call at `at` runs raise on a test of the address?
    fn raises_on(&mut self, g: u32, at: Place, address: &[u32]) -> bool {
        let calls = self.values_at(g, at);
        let Some(gc) = calls.into_iter().find_map(|v| self.call_of(v)) else {
            return false;
        };
        let functions = self.gets_address(gc, address);
        functions.into_iter().any(|(f, port)| {
            let gets = port_nodes_of(self.w, f, port);
            self.raises_in(f, &gets)
        })
    }

    /// Does the code of function `f` raise, or call something that never returns, on a test of
    /// one of the values `address`?
    fn raises_in(&mut self, f: u32, address: &[u32]) -> bool {
        let tests = self.raising_tests(f, self.body_of(f).1);
        tests
            .into_iter()
            .any(|(t, _)| !self.sites_that_ask(f, t, address).is_empty())
    }

    /// The tests that the code at `at` of function `g` stands behind, with the outcomes it needs,
    /// without those of `raise`: nothing behind a test that raises is reached around it.
    fn branches_around(
        &mut self,
        g: u32,
        at: Place,
        raise: &FxHashSet<u32>,
    ) -> FxHashSet<(u32, bool)> {
        let conditions = self.conditions_at(g, at, false);
        let what = conditions
            .into_iter()
            .filter_map(|id| self.conditions.get(id as usize).map(|c| c.what));
        what.filter_map(|w| match w {
            What::Test { test, wanted } => Some((test, wanted)),
            What::Call { .. } => None,
        })
        .filter(|(test, _)| !raise.contains(test))
        .collect()
    }

    /// The tests in function `f` that raise, or call something that never returns, on one of
    /// their outcomes, of the code before `until`, each with the code it leads to otherwise.
    fn raising_tests(&mut self, f: u32, until: u32) -> Vec<(u32, Place)> {
        let Some(table) = self.file_of(f).map(|file| file.table) else {
            return Vec::new();
        };
        let body = self.body_of(f);
        let first = table.reached.partition_point(|r| r.code.0 < body.0);
        let mut out = Vec::new();
        for r in table.reached.iter().skip(first) {
            if r.code.0 > until || !self.spend(1) {
                break;
            }
            let raises = match r.way {
                Way::Raised => true,
                Way::Called(call) => self.never_returns(f, call),
                Way::Branch | Way::Left => false,
            };
            if raises && self.is_own(f, r.code) {
                out.push((r.test, r.code));
            }
        }
        out
    }
}
