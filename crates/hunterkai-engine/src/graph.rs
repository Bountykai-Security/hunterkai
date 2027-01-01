//! The graph a run keeps for graph queries (`graph.json`): what `expand`, `callers` and `guards`
//! read beyond the findings and the evidence.
//!
//! * **Call graph.** The calls between the scan's own functions that the flow analysis resolved
//!   (direct, constructor and callback calls, with their edge tier), the functions they connect,
//!   every function that encloses a witness step or a check site, and the handler registrations
//!   route rules found. Function ids are the positions in [`RunGraph::functions`] plus one.
//! * **Per flow finding** (the findings with a slice, in display-id order): how many steps the
//!   whole witness has (a record lists at most the first and the last 24), the function of each
//!   listed step, and the located sites of each guard node's check.
//!
//! Repository text is kept as the records keep it: paths raw, names and route strings with known
//! secret formats masked; every query escapes what it renders. The file is written through
//! `hunterkai-ledger` (atomically, with a MAC) before `scan.json`, and is deterministic: the same
//! tree gives the same bytes.

use std::collections::BTreeMap;

use hunterkai_core::EdgeTier;
use hunterkai_core::Span;
use hunterkai_core::record::{Finding, Location};
use hunterkai_flow::{CallVia, FlowResult};
use hunterkai_ledger::RunDir;
use hunterkai_misuse::mask_known_secrets;
use serde::{Deserialize, Serialize};

use crate::evidence::FlowEvidence;
use crate::records::{guard_description, listed_steps};

/// File name of the graph inside a run directory.
pub const GRAPH_FILE: &str = "graph.json";

/// Format version of [`RunGraph`].
pub const GRAPH_VERSION: u32 = 1;

/// Largest `graph.json` read.
const GRAPH_LIMIT: u64 = 512 * 1024 * 1024;

/// Check sites kept per guard node; further sites are counted.
pub const MAX_SITES_PER_GUARD: usize = 8;

/// Characters of one route string kept.
const MAX_ROUTE_CHARS: usize = 256;

/// A place in a file of the scan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    /// Index into [`RunGraph::files`].
    pub file: u32,
    pub start_byte: u32,
    pub end_byte: u32,
    /// 1-based; 0 when unknown.
    pub line: u32,
    /// 1-based; 0 when unknown.
    pub col: u32,
}

/// A function of the scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphFunction {
    /// Qualified name, secrets masked (repository data).
    pub name: String,
    /// The definition.
    pub place: Place,
}

/// One call from a function of the scan to a function of the scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphCall {
    /// Index into [`RunGraph::functions`] of the caller.
    pub caller: u32,
    /// Index into [`RunGraph::functions`] of the callee.
    pub callee: u32,
    /// The call site.
    pub place: Place,
    pub edge: EdgeTier,
    pub via: CallVia,
    /// Found only by method name on a receiver of unknown type.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub name_based: bool,
}

/// A handler registration a route rule found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphRoute {
    /// Index into [`RunGraph::functions`] of the handler.
    pub function: u32,
    /// The callback or decorator rule (a spec atom id).
    pub rule: String,
    /// The registration call or decorator.
    pub place: Place,
    /// The route when it is a string constant: repository data, secrets masked, capped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
}

/// A located check of a guard node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphCheck {
    pub place: Place,
    /// Index into [`RunGraph::functions`] of the enclosing function, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<u32>,
}

/// What the queries need about one flow finding beyond its record and slice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphFinding {
    /// Display id.
    pub id: String,
    /// Steps of the whole witness; the record lists all of them, or the first and the last 24.
    pub witness_steps: u32,
    /// The function of each listed witness step (index into [`RunGraph::functions`]).
    pub step_functions: Vec<Option<u32>>,
    /// Distinct checks on the chop that could be guards (the record lists at most 32, each a
    /// guard node).
    pub guards_total: u32,
    /// The check sites of each guard node, in the order of the finding's guard nodes.
    pub guard_sites: Vec<Vec<GraphCheck>>,
    /// Check sites not kept: beyond [`MAX_SITES_PER_GUARD`] for a guard, of a guard the record
    /// does not list, or beyond the flow analysis's own bound.
    pub guard_sites_omitted: u32,
}

/// The graph of one run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunGraph {
    pub version: u32,
    /// Repository paths, sorted; every [`Place::file`] indexes into it.
    pub files: Vec<String>,
    /// Functions, by path, definition and name. Function id = index + 1.
    pub functions: Vec<GraphFunction>,
    /// Calls, sorted by callee, then call site, then caller.
    pub calls: Vec<GraphCall>,
    /// Calls the flow analysis left out of its call graph at its bound.
    pub calls_omitted: u64,
    /// Handler registrations, sorted by handler, then place.
    pub routes: Vec<GraphRoute>,
    /// One entry per flow finding with a slice, in display-id order.
    pub findings: Vec<GraphFinding>,
}

impl RunGraph {
    /// The repository path of a place.
    pub fn path(&self, p: &Place) -> &str {
        self.files.get(p.file as usize).map_or("", String::as_str)
    }

    /// A function by index.
    pub fn function(&self, index: u32) -> Option<&GraphFunction> {
        self.functions.get(index as usize)
    }

    /// The graph facts of a flow finding by display id.
    pub fn finding(&self, id: &str) -> Option<&GraphFinding> {
        self.findings.iter().find(|f| f.id == id)
    }

    /// The calls into a function, in call-site order.
    pub fn callers_of(&self, callee: u32) -> &[GraphCall] {
        let start = self.calls.partition_point(|c| c.callee < callee);
        let end = self.calls.partition_point(|c| c.callee <= callee);
        self.calls.get(start..end).unwrap_or(&[])
    }

    /// The registrations of a function as a handler.
    pub fn routes_of(&self, function: u32) -> &[GraphRoute] {
        let start = self.routes.partition_point(|r| r.function < function);
        let end = self.routes.partition_point(|r| r.function <= function);
        self.routes.get(start..end).unwrap_or(&[])
    }
}

/// Paths and their indices while a graph is built.
#[derive(Default)]
struct Files {
    index: BTreeMap<String, u32>,
}

impl Files {
    fn add(&mut self, path: &str) {
        if !self.index.contains_key(path) {
            self.index.insert(path.to_string(), 0);
        }
    }

    /// Number the paths in sorted order; returns them.
    fn finish(&mut self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.index.len());
        for (i, (path, n)) in self.index.iter_mut().enumerate() {
            *n = u32::try_from(i).unwrap_or(u32::MAX);
            out.push(path.clone());
        }
        out
    }

    fn place(&self, path: &str, span: &Span) -> Place {
        Place {
            file: self.index.get(path).copied().unwrap_or(0),
            start_byte: span.start_byte,
            end_byte: span.end_byte,
            line: span.start_line,
            col: span.start_col,
        }
    }
}

/// Build the graph of a run. `origins` gives, for each finding, the index of the flow candidate
/// it came from; `flows` is the evidence of the flow findings, in display-id order.
pub fn build(
    findings: &[Finding],
    origins: &[Option<usize>],
    flow: Option<&FlowResult>,
    flows: &[FlowEvidence],
) -> RunGraph {
    let Some(flow) = flow else {
        return RunGraph {
            version: GRAPH_VERSION,
            ..RunGraph::default()
        };
    };
    let cg = &flow.call_graph;
    let mut files = Files::default();
    for f in &cg.functions {
        files.add(&f.path);
    }
    for r in &flow.routes {
        files.add(&r.location.path);
    }
    for checks in &flow.chop_checks {
        for s in &checks.sites {
            files.add(&s.location.path);
        }
    }
    let file_list = files.finish();

    // Functions keep the flow's order (path, definition, name).
    let functions: Vec<GraphFunction> = cg
        .functions
        .iter()
        .map(|f| GraphFunction {
            name: mask_known_secrets(&f.qualname),
            place: files.place(&f.path, &f.span),
        })
        .collect();
    let mut by_place: BTreeMap<(&str, &str), u32> = BTreeMap::new();
    let mut by_name: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
    for (i, f) in cg.functions.iter().enumerate() {
        let i = u32::try_from(i).unwrap_or(u32::MAX);
        by_place
            .entry((f.path.as_str(), f.qualname.as_str()))
            .or_insert(i);
        by_name.entry(f.qualname.as_str()).or_default().push(i);
    }
    let function_of = |loc: &Location| -> Option<u32> {
        let symbol = loc.symbol.as_deref()?;
        by_place.get(&(loc.path.as_str(), symbol)).copied()
    };

    let mut calls: Vec<GraphCall> = cg
        .calls
        .iter()
        .filter_map(|c| {
            let caller = cg.functions.get(c.caller as usize)?;
            Some(GraphCall {
                caller: c.caller,
                callee: c.callee,
                place: files.place(&caller.path, &c.span),
                edge: c.edge,
                via: c.via,
                name_based: c.name_based,
            })
        })
        .collect();
    calls.sort_by(|a, b| {
        (a.callee, a.place.file, a.place.start_byte, a.caller, a.via).cmp(&(
            b.callee,
            b.place.file,
            b.place.start_byte,
            b.caller,
            b.via,
        ))
    });
    calls.dedup();

    let mut routes: Vec<GraphRoute> = Vec::new();
    for r in &flow.routes {
        for &function in by_name
            .get(r.handler.as_str())
            .map_or(&[][..], Vec::as_slice)
        {
            routes.push(GraphRoute {
                function,
                rule: r.rule.clone(),
                place: files.place(&r.location.path, &r.location.span),
                route: r.route.as_deref().map(|s| {
                    mask_known_secrets(&s.chars().take(MAX_ROUTE_CHARS).collect::<String>())
                }),
            });
        }
    }
    routes.sort_by(|a, b| {
        (a.function, a.place.file, a.place.start_byte, &a.rule).cmp(&(
            b.function,
            b.place.file,
            b.place.start_byte,
            &b.rule,
        ))
    });
    routes.dedup();

    let mut graph_findings: Vec<GraphFinding> = Vec::with_capacity(flows.len());
    let mut evidence = flows.iter().peekable();
    for (f, origin) in findings.iter().zip(origins) {
        if evidence.peek().is_none_or(|e| e.id != f.id) {
            continue;
        }
        evidence.next();
        let Some(ci) = *origin else { continue };
        let (Some(c), checks) = (flow.candidates.get(ci), flow.chop_checks.get(ci)) else {
            continue;
        };
        let step_functions = listed_steps(c.witness.len())
            .map(|i| c.witness.get(i).and_then(|s| function_of(&s.location)))
            .collect();
        let mut guard_sites: Vec<Vec<GraphCheck>> = vec![Vec::new(); f.guards_on_chop.len()];
        let mut omitted: u64 = checks.map_or(0, |c| u64::from(c.omitted));
        for site in checks.map_or(&[][..], |c| c.sites.as_slice()) {
            let description = guard_description(&site.description);
            let slot = f
                .guards_on_chop
                .iter()
                .position(|g| *g == description)
                .and_then(|j| guard_sites.get_mut(j));
            match slot {
                Some(list) if list.len() < MAX_SITES_PER_GUARD => list.push(GraphCheck {
                    place: files.place(&site.location.path, &site.location.span),
                    function: function_of(&site.location),
                }),
                _ => omitted += 1,
            }
        }
        let guards_total = {
            let mut g: Vec<String> = c
                .guards_on_chop
                .iter()
                .map(|g| guard_description(g))
                .collect();
            g.sort();
            g.dedup();
            g.len() + c.unlisted_guard_count()
        };
        graph_findings.push(GraphFinding {
            id: f.id.clone(),
            witness_steps: u32::try_from(c.witness.len()).unwrap_or(u32::MAX),
            step_functions,
            guards_total: u32::try_from(guards_total).unwrap_or(u32::MAX),
            guard_sites,
            guard_sites_omitted: u32::try_from(omitted).unwrap_or(u32::MAX),
        });
    }

    RunGraph {
        version: GRAPH_VERSION,
        files: file_list,
        functions,
        calls,
        calls_omitted: cg.calls_omitted,
        routes,
        findings: graph_findings,
    }
}

/// Why a run's graph could not be used.
#[derive(Debug)]
pub enum GraphError {
    /// The run has no graph (an engine that did not keep one recorded it).
    Missing,
    /// The graph could not be read or verified.
    Damaged(String),
}

/// Read and verify a run's graph.
pub fn load(run: &RunDir) -> Result<RunGraph, GraphError> {
    let bytes = run
        .read_file(GRAPH_FILE, GRAPH_LIMIT)
        .map_err(|e| GraphError::Damaged(e.to_string()))?
        .ok_or(GraphError::Missing)?;
    let graph: RunGraph = serde_json::from_slice(&bytes)
        .map_err(|e| GraphError::Damaged(format!("{GRAPH_FILE}: {e}")))?;
    if graph.version != GRAPH_VERSION {
        return Err(GraphError::Damaged(format!(
            "{GRAPH_FILE} has format version {}, this engine reads {GRAPH_VERSION}",
            graph.version
        )));
    }
    Ok(graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph() -> RunGraph {
        let place = |file: u32, start: u32| Place {
            file,
            start_byte: start,
            end_byte: start + 4,
            line: start / 10,
            col: 1,
        };
        let call = |caller: u32, callee: u32, start: u32| GraphCall {
            caller,
            callee,
            place: place(0, start),
            edge: EdgeTier::Strict,
            via: CallVia::Direct,
            name_based: false,
        };
        RunGraph {
            version: GRAPH_VERSION,
            files: vec!["a.py".into()],
            functions: (0..4)
                .map(|i| GraphFunction {
                    name: format!("a.f{i}"),
                    place: place(0, i * 100),
                })
                .collect(),
            calls: vec![call(0, 1, 10), call(2, 1, 20), call(3, 2, 30)],
            calls_omitted: 0,
            routes: vec![GraphRoute {
                function: 3,
                rule: "py.route".into(),
                place: place(0, 5),
                route: Some("/x".into()),
            }],
            findings: vec![],
        }
    }

    #[test]
    fn callers_and_routes_are_found_by_function() {
        let g = graph();
        let callers: Vec<u32> = g.callers_of(1).iter().map(|c| c.caller).collect();
        assert_eq!(callers, vec![0, 2]);
        assert_eq!(g.callers_of(2).len(), 1);
        assert!(g.callers_of(0).is_empty());
        assert!(g.callers_of(u32::MAX).is_empty());
        assert_eq!(g.routes_of(3).len(), 1);
        assert!(g.routes_of(1).is_empty());
        assert_eq!(g.path(&g.functions[0].place), "a.py");
        assert_eq!(
            g.path(&Place {
                file: 9,
                ..Place::default()
            }),
            ""
        );
    }

    #[test]
    fn a_run_without_flow_has_an_empty_graph() {
        let g = build(&[], &[], None, &[]);
        assert_eq!(g.version, GRAPH_VERSION);
        assert!(g.functions.is_empty() && g.findings.is_empty());
    }

    #[test]
    fn graphs_round_trip_through_json() {
        let g = graph();
        let bytes = serde_json::to_vec(&g).unwrap_or_default();
        let back: RunGraph = serde_json::from_slice(&bytes).unwrap_or_default();
        assert_eq!(back, g);
    }
}
