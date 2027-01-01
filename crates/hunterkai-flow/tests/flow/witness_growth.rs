//! The witness stage on a source that reaches a large part of a program through calls
//! HunterKai cannot resolve.
//!
//! The synthetic program below has a shape that could make the stage grow with the number of
//! sinks times the length of a chain: one source value is read by many sinks, and the same value
//! also flows through a long chain of unresolved library calls, each result compared with a
//! constant. A sink whose witness does not run through the chain must not pay for it: a chop
//! walks back from its sink first, inside the functions its witness runs through, and then
//! forward from the source only through what it met, and a witness of strict edges is not judged
//! by values reached only through unresolved calls. The budget is handed out in fair shares, so
//! costly sinks do not use up what the others need, and a sink left without a witness is listed.

use hunterkai_core::{EdgeTier, VulnClass};
use hunterkai_flow::testkit::{ModuleBuilder, specs};
use hunterkai_flow::{FlowOptions, FlowResult, WorkBounds, analyze};
use hunterkai_ir::{Module, OpKind};

use crate::common::*;

/// How a sink of [`growth_program`] receives the shared source value.
#[derive(Clone, Copy)]
enum Feed {
    /// Directly: a witness of strict edges.
    Direct,
    /// Through one unresolved call: a witness with an unknown edge.
    Unresolved,
    /// Through a module-level object every value of the chain is stored into: the witness
    /// runs through the chain, and the chop of the sink holds all of it.
    SharedObject,
}

/// `const query = location.hash` at module level, a chain of `chain` unresolved calls
/// `v = helpers.mixN(v)` that starts from `helpers.copy(query)`, each result compared with a
/// constant and stored into `state.latest`, then one function per sink, in the order given,
/// that passes the value to `sqldb.query` as its feed says.
fn growth_program(chain: usize, sinks: &[(Feed, usize)]) -> Vec<Module> {
    let mut m = ModuleBuilder::js("src/dashboard.js");
    let query = {
        let mut b = m.body();
        let loc = b.global("location");
        b.field(loc, "hash")
    };
    m.bind_value("query", query);
    let state = {
        let mut b = m.body();
        let state = b.obj(&[]);
        let lib = b.global("helpers");
        let mut v = b.method(lib, "copy", &[query]);
        for i in 0..chain {
            let lib = b.global("helpers");
            let r = b.method(lib, &format!("mix{}", i % 7), &[v]);
            let k = b.str("k");
            b.op(OpKind::Compare, &[r, k]);
            b.store_field(state, "latest", r);
            v = r;
        }
        state
    };
    m.bind_value("state", state);
    let mut j = 0usize;
    for &(feed, count) in sinks {
        for _ in 0..count {
            let f = m.func(&format!("panel{j}"), &[]);
            j += 1;
            let mut b = m.f(f);
            let arg = match feed {
                Feed::Direct => b.global("query"),
                Feed::Unresolved => {
                    let q = b.global("query");
                    let lib = b.global("helpers");
                    b.method(lib, "wrap", &[q])
                }
                Feed::SharedObject => {
                    let s = b.global("state");
                    b.field(s, "latest")
                }
            };
            let db = b.global("sqldb");
            b.method(db, "query", &[arg]);
        }
    }
    vec![m.build()]
}

fn run_with(modules: &[Module], bounds: WorkBounds) -> FlowResult {
    let opts = FlowOptions {
        bounds,
        ..FlowOptions::default()
    };
    analyze(modules, &js_specs(), &opts)
}

fn json(r: &FlowResult) -> String {
    serde_json::to_string(r).expect("a flow result serializes")
}

fn hits(r: &FlowResult, stage: &str, bound: &str) -> u64 {
    r.capped
        .iter()
        .find(|c| c.stage == stage && c.bound == bound)
        .map_or(0, |c| c.hits)
}

#[test]
fn sinks_of_one_source_stay_linear_in_the_program() {
    let (chain, sinks) = (600, 600);
    for feed in [Feed::Direct, Feed::Unresolved] {
        let r = run_with(
            &growth_program(chain, &[(feed, sinks)]),
            WorkBounds::default(),
        );
        assert!(!r.is_capped(), "{:?}", r.capped);
        let found = of_class(&r, VulnClass::SqlInjection);
        assert_eq!(found.len(), sinks, "one finding per sink");
        // Linear in the program, not sinks times chain.
        let size = (chain + sinks) as u64;
        assert!(
            r.counters.witness_steps < 40 * size,
            "{} witness steps for {chain} chained calls and {sinks} sinks",
            r.counters.witness_steps
        );
        for c in &found {
            assert!(!c.capped);
            match feed {
                Feed::Direct => {
                    // A strict witness is not judged by values reached through unresolved
                    // calls: the comparisons along the chain are not on its chop.
                    assert_eq!(c.edge_tier, EdgeTier::Strict);
                    assert!(c.guards_on_chop.is_empty(), "{:?}", c.guards_on_chop);
                }
                _ => assert_eq!(c.edge_tier, EdgeTier::Unknown),
            }
        }
    }
}

#[test]
fn a_tight_budget_is_shared_fairly_and_every_cut_is_counted() {
    // Sinks whose searches walk the whole chain come first, then many cheap ones.
    let (costly, cheap) = (40usize, 400usize);
    let modules = growth_program(200, &[(Feed::SharedObject, costly), (Feed::Direct, cheap)]);
    let is_cheap = |c: &hunterkai_flow::FlowCandidate| {
        let symbol = c.sink.symbol.as_deref().unwrap_or_default();
        symbol
            .rsplit("panel")
            .next()
            .and_then(|n| n.parse::<usize>().ok())
            .is_some_and(|n| n >= costly)
    };
    let roomy = run_with(&modules, WorkBounds::default());
    assert!(!roomy.is_capped(), "{:?}", roomy.capped);
    assert_eq!(
        of_class(&roomy, VulnClass::SqlInjection).len(),
        costly + cheap
    );
    let needed = roomy.counters.witness_steps;
    // Three times what the stage needs: the first fair shares are too small for the costly
    // groups and chops, but they run again with doubling shares from what the cheap ones left.
    // A cut attempt wastes less than the share that finally suffices, at most twice the work
    // itself, so nothing is lost or counted.
    let ample = run_with(
        &modules,
        WorkBounds {
            max_witness_total_steps: 3 * needed,
            ..WorkBounds::default()
        },
    );
    assert_eq!(
        of_class(&ample, VulnClass::SqlInjection).len(),
        costly + cheap
    );
    assert!(ample.counters.witness_steps <= 3 * needed);
    assert!(!ample.is_capped(), "{:?}", ample.capped);
    // Less than the stage needs: the cheap sinks are never starved by the costly ones before
    // them, and every costly sink left without its finding is counted.
    let total = needed / 2;
    let r = run_with(
        &modules,
        WorkBounds {
            max_witness_total_steps: total,
            ..WorkBounds::default()
        },
    );
    assert!(
        r.counters.witness_steps <= total,
        "{}",
        r.counters.witness_steps
    );
    let found = of_class(&r, VulnClass::SqlInjection);
    assert_eq!(found.iter().filter(|c| is_cheap(c)).count(), cheap);
    let costly_found = found.len() - cheap;
    let cuts = hits(&r, "witness", "max_witness_total_steps") as usize;
    assert!(cuts > 0, "{:?}", r.capped);
    assert!(
        costly_found + cuts >= costly,
        "{costly_found} found, {cuts} cuts"
    );
}

#[test]
fn a_chop_walk_cut_by_its_bound_is_counted_and_flagged() {
    let modules = growth_program(300, &[(Feed::SharedObject, 50)]);
    let bounds = WorkBounds {
        max_chop_nodes: 40,
        ..WorkBounds::default()
    };
    let r = run_with(&modules, bounds);
    let found = of_class(&r, VulnClass::SqlInjection);
    assert_eq!(found.len(), 50, "a cut chop still gives its finding");
    assert!(hits(&r, "chop", "max_chop_nodes") > 0, "{:?}", r.capped);
    assert!(found.iter().all(|c| c.capped));
}

#[test]
fn a_spent_budget_drops_groups_and_counts_them() {
    let modules = growth_program(50, &[(Feed::Direct, 20)]);
    let bounds = WorkBounds {
        max_witness_total_steps: 0,
        ..WorkBounds::default()
    };
    let r = run_with(&modules, bounds);
    assert!(r.candidates.is_empty());
    assert_eq!(hits(&r, "witness", "max_witness_total_steps"), 20);
    // Every sink left without a witness is listed, once, in path and position order.
    assert_eq!(r.unwitnessed.len(), 20, "{:?}", r.unwitnessed);
    assert!(r.unwitnessed.iter().all(|u| u.reason == "capped"
        && u.class == VulnClass::SqlInjection
        && u.location.path == "src/dashboard.js"));
    let starts: Vec<u32> = r
        .unwitnessed
        .iter()
        .map(|u| u.location.span.start_byte)
        .collect();
    assert!(starts.windows(2).all(|w| w[0] < w[1]), "{starts:?}");
    // With room, every sink has its witness and none is listed.
    let roomy = run_with(&modules, WorkBounds::default());
    assert!(roomy.unwitnessed.is_empty(), "{:?}", roomy.unwitnessed);
}

#[test]
fn a_tight_budget_lists_exactly_the_sinks_left_without_a_finding() {
    // Costly sinks first, then cheap ones, with half the budget the stage needs: each sink
    // either has its finding or is listed, never both, never neither.
    let (costly, cheap) = (40usize, 400usize);
    let modules = growth_program(200, &[(Feed::SharedObject, costly), (Feed::Direct, cheap)]);
    let needed = run_with(&modules, WorkBounds::default())
        .counters
        .witness_steps;
    let r = run_with(
        &modules,
        WorkBounds {
            max_witness_total_steps: needed / 2,
            ..WorkBounds::default()
        },
    );
    let found: std::collections::BTreeSet<u32> = of_class(&r, VulnClass::SqlInjection)
        .iter()
        .map(|c| c.sink.span.start_byte)
        .collect();
    let listed: std::collections::BTreeSet<u32> = r
        .unwitnessed
        .iter()
        .map(|u| u.location.span.start_byte)
        .collect();
    assert!(found.is_disjoint(&listed));
    assert_eq!(found.len() + listed.len(), costly + cheap);
    assert!(!listed.is_empty());
    assert!(r.unwitnessed.iter().all(|u| u.reason == "capped"));
}

#[test]
fn a_search_longer_than_its_first_bound_gets_its_witness_from_the_budget() {
    // Every search walks the whole chain, far past what `max_witness_steps` lets a group's
    // first search take. While the scan's budget lasts, the groups are searched again with
    // doubling steps, so no sink ends without its finding because of its own bound.
    let sinks = 5usize;
    let modules = growth_program(150, &[(Feed::SharedObject, sinks)]);
    let first = 16;
    let r = run_with(
        &modules,
        WorkBounds {
            max_witness_steps: first,
            ..WorkBounds::default()
        },
    );
    let found = of_class(&r, VulnClass::SqlInjection);
    assert_eq!(found.len(), sinks, "{:?}", r.unwitnessed);
    assert!(r.unwitnessed.is_empty(), "{:?}", r.unwitnessed);
    assert!(found.iter().all(|c| !c.capped));
    assert!(r.counters.witness_steps > first * sinks as u64);
    assert_eq!(
        json(&r),
        json(&run_with(
            &modules,
            WorkBounds {
                max_witness_steps: first,
                ..WorkBounds::default()
            },
        ))
    );
    // Only the budget ends a group's search: with no more than the first searches take, every
    // sink is listed, and the cuts are counted under the budget.
    let r = run_with(
        &modules,
        WorkBounds {
            max_witness_steps: first,
            max_witness_total_steps: first * sinks as u64,
            ..WorkBounds::default()
        },
    );
    assert!(r.candidates.is_empty());
    assert_eq!(r.unwitnessed.len(), sinks, "{:?}", r.unwitnessed);
    assert!(r.unwitnessed.iter().all(|u| u.reason == "capped"));
    assert_eq!(hits(&r, "witness", "max_witness_total_steps"), sinks as u64);
    assert_eq!(hits(&r, "witness", "max_witness_steps"), 0);
}

#[test]
fn shared_walks_and_cuts_are_deterministic() {
    let tight = |total: u64| WorkBounds {
        max_witness_total_steps: total,
        ..WorkBounds::default()
    };
    for (sinks, bounds) in [
        (vec![(Feed::Direct, 200)], WorkBounds::default()),
        (vec![(Feed::Unresolved, 200)], WorkBounds::default()),
        (
            vec![(Feed::SharedObject, 30), (Feed::Direct, 200)],
            tight(40_000),
        ),
    ] {
        let modules = growth_program(150, &sinks);
        let first = json(&run_with(&modules, bounds.clone()));
        let second = json(&run_with(&modules, bounds));
        assert_eq!(first, second);
    }
}

/// Two source atoms where one reads a field of the other's value: every path from the outer
/// source (`feed.next()`) to a sink passes the inner one (`feed.next().body`).
const NESTED_SOURCES: &str = r#"
pack: t-nested-sources
family: js
version: 1
sources:
  - id: t.feed.next
    path: feed.next()
  - id: t.feed.body
    path: feed.next().body
"#;

#[test]
fn a_source_behind_another_source_does_not_keep_a_search_going() {
    // `const body = feed.next().body`, a long chain of unresolved calls from it, and one sink
    // that receives either the body or the end of the chain.
    let chain = 20_000usize;
    let mut m = ModuleBuilder::js("src/reader.js");
    let f = m.func("read", &[]);
    {
        let mut b = m.f(f);
        let feed = b.global("feed");
        let next = b.method(feed, "next", &[]);
        let body = b.field(next, "body");
        let mut v = body;
        for i in 0..chain {
            let lib = b.global("helpers");
            v = b.method(lib, &format!("mix{}", i % 7), &[v]);
        }
        let either = b.select(&[body, v]);
        let db = b.global("sqldb");
        b.method(db, "query", &[either]);
    }
    let r = analyze(
        &[m.build()],
        &specs(&[JS_PACK, NESTED_SOURCES]),
        &FlowOptions::default(),
    );
    assert!(!r.is_capped(), "{:?}", r.capped);
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.source_atoms, vec!["t.feed.body".to_string()]);
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    // A search stops at the first source on a path, so the outer source is never found
    // through the inner one. Counted as reachable, it would keep the search walking the whole
    // chain of unresolved calls; the search ends with the inner source's witness.
    assert!(
        r.counters.witness_steps < (chain / 4) as u64,
        "{} witness steps",
        r.counters.witness_steps
    );
}

#[test]
fn a_chop_stays_inside_the_functions_its_witness_runs_through() {
    // `q` reaches the sink directly and through `other`, which checks its parameter before
    // returning it; `main` checks `q` too.
    let mut m = ModuleBuilder::js("src/report.js");
    let other = m.func("other", &["v"]);
    {
        let mut b = m.f(other);
        let v = b.param(0);
        let k = b.str("draft");
        b.op(OpKind::Compare, &[v, k]);
        b.ret(v);
    }
    let main = m.func("main", &[]);
    {
        let mut b = m.f(main);
        let loc = b.global("location");
        let q = b.field(loc, "hash");
        let k = b.str("#all");
        b.op(OpKind::Compare, &[q, k]);
        let o = b.global("other");
        let checked = b.call(o, &[q]);
        let both = b.concat(&[
            hunterkai_flow::testkit::val(q),
            hunterkai_flow::testkit::val(checked),
        ]);
        let db = b.global("sqldb");
        b.method(db, "query", &[both]);
    }
    let r = run_with(&[m.build()], WorkBounds::default());
    let c = only(&r, VulnClass::SqlInjection);
    assert_eq!(c.edge_tier, EdgeTier::Strict);
    // The witness goes straight from `q` to the sink: the check in `main` is on its chop, the
    // check in `other` guards only the other path and is not listed.
    assert_eq!(
        c.guards_on_chop,
        vec!["comparison in src/report:main".to_string()]
    );
}
