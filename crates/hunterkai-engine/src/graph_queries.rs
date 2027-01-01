//! The graph queries over a finished scan: `expand`, `callers`, `guards` and `list_validated`
//! (`docs/rpc.md`, sections 3.11 to 3.14).
//!
//! A query reads only what the run keeps: the findings with the tiers the engine now records, the
//! evidence behind slices, the judgements and the graph of [`crate::graph`]. None re-reads the
//! repository, and none changes anything. Results carry ids, counts, engine-written labels and
//! repository data (paths, names, route strings: raw, with known secret formats masked) plus a
//! `text` the engine renders: plain lines, every repository string escaped with
//! [`term_inline`], cut at `max_chars`. Every list is bounded and says what it leaves out.
//!
//! Node ids are the slice node ids of `slice` (numbered across the whole scan); function ids are
//! positions in the graph's function table plus one. An id that does not exist in the scan is an
//! `unknown_node` error.
//!
//! **Guards and dominance.** This version records no control flow, so no query ever says that a
//! check dominates a node. `guards` lists the checks the scan found on the chop (values on the
//! path that reach a comparison, a negation or a call whose result is compared) with their sites
//! and an exact positional fact about each: whether it lies, in source order, before a witness
//! step at or before the node in that step's function.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use hunterkai_core::record::{Finding, Location, StepKind};
use hunterkai_core::{ClaimType, EdgeTier, Tier};
use hunterkai_flow::CallVia;
use hunterkai_misuse::mask_known_secrets;
use hunterkai_report::escape::term_inline;
use serde_json::{Map, Value, json};

use crate::evidence::{self, FlowEvidence, JudgeKind, NodeRole};
use crate::graph::{GraphFinding, Place, RunGraph};
use crate::records::MAX_WITNESS_STEPS;
use crate::rpc::RpcError;
use crate::runs::LoadedRun;

/// Default `max_chars` of a query's text.
pub const DEFAULT_TEXT_CHARS: usize = 8_000;
/// Largest `max_chars` of a query's text.
pub const MAX_TEXT_CHARS: usize = 64_000;
/// Default page of `callers`.
pub const DEFAULT_CALLERS: usize = 50;
/// Largest page of `callers`.
pub const MAX_CALLERS: usize = 200;
/// Default page of `list_validated`.
pub const DEFAULT_VALIDATED: usize = 50;
/// Largest page of `list_validated`.
pub const MAX_VALIDATED: usize = 1000;
/// Error code of `unknown_node`.
pub const UNKNOWN_NODE: i64 = -32008;

/// Nodes of other witnesses at the same code site that `expand` lists.
const MAX_SAME_SITE: usize = 32;
/// Witness nodes named per call site in `callers`.
const MAX_CALL_NODES: usize = 8;
/// Route registrations `callers` lists.
const MAX_ROUTES: usize = 32;
/// Characters of one repository value in a text.
const VALUE_CHARS: usize = 200;

/// No node (or function) with this id in the scan.
pub fn unknown_node(what: &str, id: u64) -> RpcError {
    RpcError {
        code: UNKNOWN_NODE,
        kind: "unknown_node",
        message: format!("no {what} {id} in this scan"),
    }
}

/// A repository value for a text: secrets masked, unsafe characters escaped, length capped.
fn esc(s: &str) -> String {
    term_inline(&mask_known_secrets(s), VALUE_CHARS)
}

/// A finding's tier as users read it ([`Tier::label_with`]): a candidate a model judged without
/// confirming it is never "not yet judged". "Confirmed" never renders in this version.
fn tier_text(f: &Finding) -> &'static str {
    if f.tier.renderable() {
        f.tier.label_with(f.blocking_cause)
    } else {
        "withheld"
    }
}

fn role_name(role: NodeRole) -> &'static str {
    match role {
        NodeRole::Source => "source",
        NodeRole::Step => "step",
        NodeRole::Sink => "sink",
        NodeRole::Guard => "guard",
        NodeRole::Sanitizer => "sanitizer",
    }
}

fn edge_name(e: EdgeTier) -> &'static str {
    match e {
        EdgeTier::Strict => "strict",
        EdgeTier::Wide => "wide",
        EdgeTier::Weak => "weak",
        EdgeTier::Unknown => "unknown",
    }
}

fn via_name(v: CallVia) -> &'static str {
    match v {
        CallVia::Direct => "direct",
        CallVia::Constructor => "constructor",
        CallVia::Callback => "callback",
    }
}

fn is_step(role: NodeRole) -> bool {
    matches!(role, NodeRole::Source | NodeRole::Step | NodeRole::Sink)
}

/// Cut a rendered text at `max_chars` characters.
fn finish_text(text: &str, max_chars: usize) -> (String, bool) {
    evidence::cut_chars(text, max_chars.min(MAX_TEXT_CHARS))
}

/// A location as JSON: path (secrets masked), line and column.
fn location_json(path: &str, line: u32, col: u32) -> Value {
    json!({"path": mask_known_secrets(path), "line": line, "col": col})
}

fn place_json(graph: &RunGraph, p: &Place) -> Value {
    location_json(graph.path(p), p.line, p.col)
}

/// `path:line:col` for a text.
fn at(path: &str, line: u32, col: u32) -> String {
    let mut s = esc(path);
    if line > 0 {
        let _ = write!(s, ":{line}");
        if col > 0 {
            let _ = write!(s, ":{col}");
        }
    }
    s
}

fn place_text(graph: &RunGraph, p: &Place) -> String {
    at(graph.path(p), p.line, p.col)
}

/// `name (function N)` for a text.
fn function_text(graph: &RunGraph, index: u32) -> String {
    match graph.function(index) {
        Some(f) => format!("{} (function {})", esc(&f.name), u64::from(index) + 1),
        None => format!("function {}", u64::from(index) + 1),
    }
}

/// One slice node of the run, resolved to its finding and position.
struct NodeAt<'r> {
    node: u32,
    evidence: &'r FlowEvidence,
    /// The finding, with the tier the engine now records.
    finding: &'r Finding,
    graph: Option<&'r GraphFinding>,
    role: NodeRole,
    label: &'r str,
    /// Position among the listed witness steps (witness step nodes only).
    step: Option<usize>,
    /// Position among the guard nodes (guard nodes only).
    guard: Option<usize>,
}

/// Number of step nodes of a slice: they come first.
fn step_count(ev: &FlowEvidence) -> usize {
    ev.nodes.iter().take_while(|n| is_step(n.role)).count()
}

impl<'r> NodeAt<'r> {
    /// The listed step's index in the whole witness (0-based): the record lists the first and
    /// the last [`MAX_WITNESS_STEPS`]` / 2` steps of a longer witness.
    fn witness_index(&self, listed: usize) -> usize {
        let total = self.witness_steps();
        let shown = self.finding.witness.len();
        if total > shown && listed >= MAX_WITNESS_STEPS / 2 {
            listed + (total - shown)
        } else {
            listed
        }
    }

    fn witness_steps(&self) -> usize {
        self.graph.map_or(self.finding.witness.len(), |g| {
            (g.witness_steps as usize).max(self.finding.witness.len())
        })
    }

    /// Steps left out of the record between listed steps `a` and `a + 1`.
    fn gap_after(&self, listed: usize) -> usize {
        let total = self.witness_steps();
        let shown = self.finding.witness.len();
        if total > shown && listed + 1 == MAX_WITNESS_STEPS / 2 {
            total - shown
        } else {
            0
        }
    }

    fn step_location(&self, listed: usize) -> Option<&'r Location> {
        self.finding.witness.get(listed).map(|s| &s.location)
    }

    fn step_kind(&self, listed: usize) -> Option<StepKind> {
        self.finding.witness.get(listed).map(|s| s.kind)
    }

    fn step_function(&self, listed: usize) -> Option<u32> {
        self.graph
            .and_then(|g| g.step_functions.get(listed).copied().flatten())
    }

    /// The node id of a listed step.
    fn step_node(&self, listed: usize) -> Option<u32> {
        self.evidence
            .nodes
            .get(listed)
            .filter(|n| is_step(n.role))
            .map(|n| n.node)
    }
}

/// Resolve a node id of the scan.
fn locate<'r>(
    run: &'r LoadedRun,
    findings: &'r [Finding],
    graph: &'r RunGraph,
    node: u32,
) -> Result<NodeAt<'r>, RpcError> {
    if node == 0 || node > run.evidence.nodes {
        return Err(unknown_node("node", u64::from(node)));
    }
    let ev = run
        .evidence
        .flows
        .iter()
        .find(|f| {
            f.nodes.first().is_some_and(|n| n.node <= node)
                && f.nodes.last().is_some_and(|n| node <= n.node)
        })
        .ok_or_else(|| unknown_node("node", u64::from(node)))?;
    let pos = ev
        .nodes
        .iter()
        .position(|n| n.node == node)
        .ok_or_else(|| unknown_node("node", u64::from(node)))?;
    let finding = run
        .find(&ev.id)
        .and_then(|i| findings.get(i))
        .ok_or_else(|| RpcError::internal("a slice names a finding the run does not have"))?;
    let slice_node = ev
        .nodes
        .get(pos)
        .ok_or_else(|| unknown_node("node", u64::from(node)))?;
    let steps = step_count(ev);
    let step = (pos < steps).then_some(pos);
    let guard = (slice_node.role == NodeRole::Guard).then(|| {
        pos.saturating_sub(
            ev.nodes
                .iter()
                .position(|n| n.role == NodeRole::Guard)
                .unwrap_or(pos),
        )
    });
    Ok(NodeAt {
        node,
        evidence: ev,
        finding,
        graph: graph.finding(&ev.id),
        role: slice_node.role,
        label: &slice_node.label,
        step,
        guard,
    })
}

/// The JSON summary of a node.
fn node_json(at_node: &NodeAt<'_>) -> Value {
    let mut m = Map::new();
    m.insert("node".into(), json!(at_node.node));
    m.insert("finding".into(), json!(at_node.finding.id));
    m.insert("role".into(), json!(role_name(at_node.role)));
    m.insert("label".into(), json!(at_node.label));
    if let Some(listed) = at_node.step {
        m.insert("step".into(), json!(at_node.witness_index(listed) + 1));
        m.insert("steps".into(), json!(at_node.witness_steps()));
        if let Some(loc) = at_node.step_location(listed) {
            m.insert(
                "location".into(),
                location_json(&loc.path, loc.span.start_line, loc.span.start_col),
            );
            if let Some(sym) = loc.symbol.as_deref() {
                m.insert("symbol".into(), json!(mask_known_secrets(sym)));
            }
        }
        if let Some(f) = at_node.step_function(listed) {
            m.insert("function".into(), json!(u64::from(f) + 1));
        }
    }
    Value::Object(m)
}

/// One line describing a listed step: `node N (role): label` and its place.
fn step_text(graph: &RunGraph, n: &NodeAt<'_>, listed: usize) -> String {
    let node = n.step_node(listed).unwrap_or_default();
    let label = n
        .evidence
        .nodes
        .get(listed)
        .map_or("", |s| s.label.as_str());
    let role = n
        .evidence
        .nodes
        .get(listed)
        .map_or("step", |s| role_name(s.role));
    let mut s = format!("node {node} ({role}): {}", esc(label));
    if let Some(loc) = n.step_location(listed) {
        let _ = write!(
            s,
            "\n    at {}",
            at(&loc.path, loc.span.start_line, loc.span.start_col)
        );
        match n.step_function(listed) {
            Some(f) => {
                let _ = write!(s, " in {}", function_text(graph, f));
            }
            None => {
                if let Some(sym) = loc.symbol.as_deref() {
                    let _ = write!(s, " in {}", esc(sym));
                }
            }
        }
    }
    s
}

/// A neighbour on the node's own witness, as JSON.
fn listed_json(n: &NodeAt<'_>, listed: usize) -> Option<Value> {
    let ev_node = n.evidence.nodes.get(listed).filter(|s| is_step(s.role))?;
    let neighbour = NodeAt {
        node: ev_node.node,
        evidence: n.evidence,
        finding: n.finding,
        graph: n.graph,
        role: ev_node.role,
        label: &ev_node.label,
        step: Some(listed),
        guard: None,
    };
    Some(node_json(&neighbour))
}

/// `expand`: a node with its neighbours in the recorded flow graph.
pub fn expand(
    run: &LoadedRun,
    graph: &RunGraph,
    node: u32,
    max_chars: usize,
) -> Result<Value, RpcError> {
    let findings = run.findings();
    let n = locate(run, &findings, graph, node)?;
    let f = n.finding;
    let mut out = Map::new();
    out.insert("scan_id".into(), json!(run.scan_id));
    out.insert("node".into(), node_json(&n));
    out.insert("class".into(), json!(f.class));
    out.insert("tier".into(), json!(f.tier));
    let mut text = String::new();
    let _ = write!(
        text,
        "node {} of {} ({}, {}): ",
        n.node,
        esc(&f.id),
        f.class.id(),
        tier_text(f)
    );
    match n.step {
        Some(listed) => {
            let _ = writeln!(
                text,
                "witness step {} of {}",
                n.witness_index(listed) + 1,
                n.witness_steps()
            );
            let _ = writeln!(text, "  {}", step_text(graph, &n, listed));
            // Previous and next on its own witness, and the steps the record leaves out.
            let shown = f.witness.len();
            let omitted_before = if listed > 0 {
                n.gap_after(listed - 1)
            } else {
                0
            };
            let omitted_after = n.gap_after(listed);
            if listed > 0 && omitted_before == 0 {
                if let Some(v) = listed_json(&n, listed - 1) {
                    out.insert("previous".into(), v);
                }
                let _ = writeln!(
                    text,
                    "previous on the witness: {}",
                    step_text(graph, &n, listed - 1)
                );
            } else if omitted_before > 0 {
                out.insert("omitted_before".into(), json!(omitted_before));
                let _ = writeln!(
                    text,
                    "previous on the witness: {omitted_before} steps the record does not list"
                );
            } else {
                let _ = writeln!(text, "previous on the witness: none (this is the source)");
            }
            if listed + 1 < shown && omitted_after == 0 {
                if let Some(v) = listed_json(&n, listed + 1) {
                    out.insert("next".into(), v);
                }
                let _ = writeln!(
                    text,
                    "next on the witness: {}",
                    step_text(graph, &n, listed + 1)
                );
            } else if omitted_after > 0 {
                out.insert("omitted_after".into(), json!(omitted_after));
                let _ = writeln!(
                    text,
                    "next on the witness: {omitted_after} steps the record does not list"
                );
            } else {
                let _ = writeln!(text, "next on the witness: none (this is the sink)");
            }
            same_site(run, &findings, graph, &n, listed, &mut out, &mut text);
        }
        None => {
            let _ = writeln!(text, "{} node", role_name(n.role));
            let _ = writeln!(text, "  {}", esc(n.label));
            let _ = writeln!(
                text,
                "  a {} node lies on the chop of the witness {}, not on the witness itself",
                role_name(n.role),
                esc(&n.evidence.witness)
            );
            if let (Some(j), Some(g)) = (n.guard, n.graph) {
                let sites = g.guard_sites.get(j).map_or(&[][..], Vec::as_slice);
                let listed: Vec<Value> = sites
                    .iter()
                    .map(|s| {
                        let mut v = json!({"location": place_json(graph, &s.place)});
                        if let Some(f) = s.function {
                            v["function"] = json!(u64::from(f) + 1);
                        }
                        v
                    })
                    .collect();
                out.insert("sites".into(), Value::Array(listed));
                for s in sites {
                    let _ = write!(text, "  check at {}", place_text(graph, &s.place));
                    if let Some(f) = s.function {
                        let _ = write!(text, " in {}", function_text(graph, f));
                    }
                    text.push('\n');
                }
            }
        }
    }
    let _ = writeln!(
        text,
        "Use guards with node {} for the checks on this chop, callers with a function id for \
         its callers.",
        n.node
    );
    let (text, truncated) = finish_text(&text, max_chars);
    out.insert("text".into(), json!(text));
    out.insert("truncated".into(), json!(truncated));
    Ok(Value::Object(out))
}

/// The nodes of other witnesses at the node's code site, into `expand`'s result.
fn same_site(
    run: &LoadedRun,
    findings: &[Finding],
    graph: &RunGraph,
    n: &NodeAt<'_>,
    listed: usize,
    out: &mut Map<String, Value>,
    text: &mut String,
) {
    let Some(here) = n.step_location(listed) else {
        return;
    };
    let key = (here.path.as_str(), here.span.start_byte, here.span.end_byte);
    let mut matches: Vec<Value> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    let mut total = 0usize;
    for ev in &run.evidence.flows {
        let Some(other) = run.find(&ev.id).and_then(|i| findings.get(i)) else {
            continue;
        };
        let steps = step_count(ev);
        for (q, s) in other.witness.iter().enumerate().take(steps) {
            if (
                s.location.path.as_str(),
                s.location.span.start_byte,
                s.location.span.end_byte,
            ) != key
            {
                continue;
            }
            let Some(slice_node) = ev.nodes.get(q) else {
                continue;
            };
            if slice_node.node == n.node {
                continue;
            }
            total += 1;
            if matches.len() >= MAX_SAME_SITE {
                continue;
            }
            let peer = NodeAt {
                node: slice_node.node,
                evidence: ev,
                finding: other,
                graph: graph.finding(&ev.id),
                role: slice_node.role,
                label: &slice_node.label,
                step: Some(q),
                guard: None,
            };
            let mut v = json!({
                "node": peer.node,
                "finding": other.id,
                "role": role_name(peer.role),
                "step": peer.witness_index(q) + 1,
                "steps": peer.witness_steps(),
            });
            let mut line = format!(
                "  node {} of {} ({}, step {} of {})",
                peer.node,
                esc(&other.id),
                other.class.id(),
                peer.witness_index(q) + 1,
                peer.witness_steps()
            );
            if q > 0
                && peer.gap_after(q - 1) == 0
                && let Some(prev) = peer.step_node(q - 1)
            {
                v["previous"] = json!(prev);
                let _ = write!(line, ": previous node {prev}");
            }
            if q + 1 < steps
                && peer.gap_after(q) == 0
                && let Some(next) = peer.step_node(q + 1)
            {
                v["next"] = json!(next);
                let _ = write!(line, ", next node {next}");
            }
            matches.push(v);
            lines.push(line);
        }
    }
    out.insert("same_site".into(), Value::Array(matches));
    out.insert("same_site_total".into(), json!(total));
    if total == 0 {
        let _ = writeln!(text, "the same code site is on no other recorded witness");
    } else {
        let _ = writeln!(text, "the same code site on other witnesses ({total}):");
        for l in &lines {
            let _ = writeln!(text, "{l}");
        }
        if total > lines.len() {
            let _ = writeln!(text, "  and {} more", total - lines.len());
        }
    }
}

/// Whose callers `callers` lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallersOf {
    /// The function enclosing a witness step node.
    Node(u32),
    /// A function id of the graph.
    Function(u32),
}

/// Witness step nodes by file: (start byte, end byte, node, display id), for call sites.
fn step_nodes_by_file<'r>(
    run: &'r LoadedRun,
    findings: &'r [Finding],
) -> BTreeMap<&'r str, Vec<(u32, u32, u32, &'r str)>> {
    let mut by_file: BTreeMap<&str, Vec<(u32, u32, u32, &str)>> = BTreeMap::new();
    for ev in &run.evidence.flows {
        let Some(f) = run.find(&ev.id).and_then(|i| findings.get(i)) else {
            continue;
        };
        let steps = step_count(ev);
        for (s, n) in f.witness.iter().zip(&ev.nodes).take(steps) {
            by_file.entry(s.location.path.as_str()).or_default().push((
                s.location.span.start_byte,
                s.location.span.end_byte,
                n.node,
                f.id.as_str(),
            ));
        }
    }
    for v in by_file.values_mut() {
        v.sort_unstable();
    }
    by_file
}

/// A witness entering a function: (step node in the caller, parameter step node in the callee,
/// display id of the finding).
type Entry<'r> = (u32, u32, &'r str);

/// Where recorded witnesses enter a function from another one through a call, for each
/// (caller, callee) pair of function indices.
fn witness_entries<'r>(
    run: &'r LoadedRun,
    findings: &'r [Finding],
    graph: &'r RunGraph,
) -> BTreeMap<(u32, u32), Vec<Entry<'r>>> {
    let mut out: BTreeMap<(u32, u32), Vec<Entry<'r>>> = BTreeMap::new();
    for ev in &run.evidence.flows {
        let (Some(f), Some(g)) = (
            run.find(&ev.id).and_then(|i| findings.get(i)),
            graph.finding(&ev.id),
        ) else {
            continue;
        };
        let steps = step_count(ev).min(f.witness.len());
        let gap = (g.witness_steps as usize > f.witness.len()).then_some(MAX_WITNESS_STEPS / 2);
        for i in 1..steps {
            if gap == Some(i) || f.witness.get(i).map(|s| s.kind) != Some(StepKind::Param) {
                continue;
            }
            let from = g.step_functions.get(i - 1).copied().flatten();
            let to = g.step_functions.get(i).copied().flatten();
            if let (Some(from), Some(to), Some(a), Some(b)) =
                (from, to, ev.nodes.get(i - 1), ev.nodes.get(i))
                && from != to
            {
                out.entry((from, to))
                    .or_default()
                    .push((a.node, b.node, f.id.as_str()));
            }
        }
    }
    out
}

/// `callers`: the calls into a function of the scan, and its registrations as a handler.
pub fn callers(
    run: &LoadedRun,
    graph: &RunGraph,
    of: CallersOf,
    offset: usize,
    limit: usize,
    max_chars: usize,
) -> Result<Value, RpcError> {
    let findings = run.findings();
    let index = match of {
        CallersOf::Function(id) => {
            if id == 0 || id as usize > graph.functions.len() {
                return Err(unknown_node("function", u64::from(id)));
            }
            id - 1
        }
        CallersOf::Node(node) => {
            let n = locate(run, &findings, graph, node)?;
            let listed = n.step.ok_or_else(|| {
                RpcError::not_applicable(
                    "callers takes a witness step node (source, step or sink) or a function id; \
                     this is a guard or sanitizer node",
                )
            })?;
            n.step_function(listed).ok_or_else(|| {
                RpcError::not_applicable(
                    "the function of this node is not in the scan's call graph",
                )
            })?
        }
    };
    let function = graph
        .function(index)
        .ok_or_else(|| unknown_node("function", u64::from(index) + 1))?;
    let calls = graph.callers_of(index);
    let total = calls.len();
    let page: Vec<_> = calls.iter().skip(offset).take(limit).collect();
    let nodes_by_file = step_nodes_by_file(run, &findings);
    let entries = witness_entries(run, &findings, graph);
    let mut listed: Vec<Value> = Vec::with_capacity(page.len());
    let mut text = String::new();
    let _ = writeln!(
        text,
        "callers of {}, defined at {}: {total} call{} in the scan",
        function_text(graph, index),
        place_text(graph, &function.place),
        if total == 1 { "" } else { "s" }
    );
    for c in &page {
        let caller_name = graph.function(c.caller).map_or("", |f| f.name.as_str());
        let path = graph.path(&c.place);
        let nodes: Vec<(u32, &str)> = nodes_by_file
            .get(path)
            .map(|v| {
                v.iter()
                    .filter(|(s, e, _, _)| *s >= c.place.start_byte && *e <= c.place.end_byte)
                    .map(|(_, _, n, id)| (*n, *id))
                    .take(MAX_CALL_NODES)
                    .collect()
            })
            .unwrap_or_default();
        let entered: &[Entry<'_>] = entries
            .get(&(c.caller, index))
            .map_or(&[][..], Vec::as_slice);
        let entered = &entered[..entered.len().min(MAX_CALL_NODES)];
        let mut v = json!({
            "function": u64::from(c.caller) + 1,
            "name": caller_name,
            "location": place_json(graph, &c.place),
            "edge": c.edge,
            "via": via_name(c.via),
            "nodes": nodes.iter().map(|(n, _)| *n).collect::<Vec<u32>>(),
            "witness_entries": entered
                .iter()
                .map(|(from, to, id)| json!({"finding": id, "from": from, "to": to}))
                .collect::<Vec<Value>>(),
        });
        if c.name_based {
            v["name_based"] = json!(true);
        }
        listed.push(v);
        let _ = write!(
            text,
            "  {} in {}: {} call, edge {}",
            place_text(graph, &c.place),
            function_text(graph, c.caller),
            via_name(c.via),
            edge_name(c.edge)
        );
        if c.name_based {
            text.push_str(", found by method name only");
        }
        if !nodes.is_empty() {
            let named: Vec<String> = nodes
                .iter()
                .map(|(n, id)| format!("node {n} of {}", esc(id)))
                .collect();
            let _ = write!(text, "; witness steps here: {}", named.join(", "));
        }
        if !entered.is_empty() {
            let named: Vec<String> = entered
                .iter()
                .map(|(from, to, id)| format!("{} node {from} to node {to}", esc(id)))
                .collect();
            let _ = write!(
                text,
                "; witnesses entering the callee from this function: {}",
                named.join(", ")
            );
        }
        text.push('\n');
    }
    if total > offset + page.len() {
        let _ = writeln!(
            text,
            "  and {} more (ask with offset {})",
            total - offset - page.len(),
            offset + page.len()
        );
    }
    let routes = graph.routes_of(index);
    let route_values: Vec<Value> = routes
        .iter()
        .take(MAX_ROUTES)
        .map(|r| {
            let mut v = json!({"rule": r.rule, "location": place_json(graph, &r.place)});
            if let Some(route) = &r.route {
                v["route"] = json!(route);
            }
            v
        })
        .collect();
    for r in routes.iter().take(MAX_ROUTES) {
        let _ = write!(
            text,
            "  registered as a handler at {} by rule {}",
            place_text(graph, &r.place),
            esc(&r.rule)
        );
        if let Some(route) = &r.route {
            let _ = write!(text, " (route {})", esc(route));
        }
        text.push('\n');
    }
    if total == 0 && routes.is_empty() {
        let _ = writeln!(
            text,
            "  no function of the scan calls it and no route rule registers it; library code \
             and dynamic calls are not part of the graph"
        );
    }
    if graph.calls_omitted > 0 {
        let _ = writeln!(
            text,
            "  the scan's call graph reached its bound and left out {} calls; callers may be \
             missing",
            graph.calls_omitted
        );
    }
    let (text, truncated) = finish_text(&text, max_chars);
    Ok(json!({
        "scan_id": run.scan_id,
        "function": {
            "function": u64::from(index) + 1,
            "name": function.name,
            "location": place_json(graph, &function.place),
        },
        "total": total,
        "offset": offset,
        "callers": listed,
        "routes": route_values,
        "routes_total": routes.len(),
        "calls_omitted": graph.calls_omitted,
        "text": text,
        "truncated": truncated,
    }))
}

/// Where a check site lies relative to the witness up to a node. Every variant is a fact of
/// source order, never of control flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Position {
    /// Before, in source order, a listed witness step at or before the node, in that step's
    /// function.
    BeforeStep(usize),
    /// Before every call from a step's function into the function of the next step, when the
    /// witness enters that function's parameter (the call that carries the data on).
    BeforeCall(usize, Place),
    /// In the function of a witness step at or before the node, after the witness's points there.
    InStepFunction(usize),
    /// Neither.
    Elsewhere,
}

impl Position {
    fn name(self) -> &'static str {
        match self {
            Position::BeforeStep(_) => "before-step",
            Position::BeforeCall(..) => "before-call",
            Position::InStepFunction(_) => "in-step-function",
            Position::Elsewhere => "elsewhere",
        }
    }
}

/// The earliest call from `caller` to `callee`, in source order.
fn earliest_call(graph: &RunGraph, caller: u32, callee: u32) -> Option<Place> {
    graph
        .callers_of(callee)
        .iter()
        .filter(|c| c.caller == caller)
        .map(|c| c.place)
        .min_by_key(|p| p.start_byte)
}

/// The position of a check site relative to the listed witness steps `0..=upto`.
fn position(
    graph: &RunGraph,
    n: &NodeAt<'_>,
    function: Option<u32>,
    start: u32,
    upto: usize,
) -> Position {
    let Some(function) = function else {
        return Position::Elsewhere;
    };
    let gap = (n.witness_steps() > n.finding.witness.len()).then_some(MAX_WITNESS_STEPS / 2 - 1);
    let mut same = None;
    for i in (0..=upto).rev() {
        if n.step_function(i) != Some(function) {
            continue;
        }
        if n.step_location(i)
            .is_some_and(|l| start < l.span.start_byte)
        {
            return Position::BeforeStep(i);
        }
        // The witness leaves this function for the next step's parameter through a call: a
        // check before every such call precedes the data's way on.
        if i < upto
            && gap != Some(i)
            && n.step_kind(i + 1) == Some(StepKind::Param)
            && let Some(next) = n.step_function(i + 1)
            && next != function
            && let Some(call) = earliest_call(graph, function, next)
            && start < call.start_byte
        {
            return Position::BeforeCall(i, call);
        }
        same.get_or_insert(i);
    }
    same.map_or(Position::Elsewhere, Position::InStepFunction)
}

/// `guards`: the checks on the chop of a node's witness that could guard the node.
pub fn guards(
    run: &LoadedRun,
    graph: &RunGraph,
    node: u32,
    max_chars: usize,
) -> Result<Value, RpcError> {
    let findings = run.findings();
    let n = locate(run, &findings, graph, node)?;
    let f = n.finding;
    let ev = n.evidence;
    let steps = step_count(ev);
    let upto = n.step.unwrap_or(steps.saturating_sub(1));
    let total = n.graph.map_or(f.guards_on_chop.len(), |g| {
        (g.guards_total as usize).max(f.guards_on_chop.len())
    });
    let mut text = String::new();
    let _ = writeln!(
        text,
        "checks on the chop of {} (witness {}) that could guard node {}: {total}",
        esc(&f.id),
        esc(&ev.witness),
        n.node
    );
    let _ = writeln!(
        text,
        "  This version records no control flow: it never proves that a check dominates the \
         node. Each check is a comparison, negation or compared call on a value of the path."
    );
    let mut listed: Vec<Value> = Vec::new();
    let guard_nodes: Vec<_> = ev
        .nodes
        .iter()
        .filter(|g| g.role == NodeRole::Guard)
        .collect();
    let mut before = 0usize;
    for (j, g) in guard_nodes.iter().enumerate() {
        let description = f.guards_on_chop.get(j).map_or("", String::as_str);
        let sites = n
            .graph
            .and_then(|gf| gf.guard_sites.get(j))
            .map_or(&[][..], Vec::as_slice);
        let mut site_values: Vec<Value> = Vec::new();
        let _ = writeln!(text, "  node {}: {}", g.node, esc(description));
        if sites.is_empty() {
            let _ = writeln!(text, "    no located site");
        }
        for s in sites {
            let pos = position(graph, &n, s.function, s.place.start_byte, upto);
            let mut v = json!({
                "location": place_json(graph, &s.place),
                "position": pos.name(),
            });
            if let Some(func) = s.function {
                v["function"] = json!(u64::from(func) + 1);
            }
            let _ = write!(text, "    at {}", place_text(graph, &s.place));
            if let Some(func) = s.function {
                let _ = write!(text, " in {}", function_text(graph, func));
            }
            match pos {
                Position::BeforeStep(i) => {
                    let step_node = n.step_node(i).unwrap_or_default();
                    v["step_node"] = json!(step_node);
                    before += 1;
                    let _ = write!(
                        text,
                        ": before witness step node {step_node} in its function"
                    );
                }
                Position::BeforeCall(i, call) => {
                    let step_node = n.step_node(i).unwrap_or_default();
                    let next_node = n.step_node(i + 1).unwrap_or_default();
                    v["step_node"] = json!(step_node);
                    v["call"] = place_json(graph, &call);
                    before += 1;
                    let _ = write!(
                        text,
                        ": before the call at {} that carries the witness from node {step_node} \
                         to node {next_node}",
                        place_text(graph, &call)
                    );
                }
                Position::InStepFunction(i) => {
                    let step_node = n.step_node(i).unwrap_or_default();
                    v["step_node"] = json!(step_node);
                    let _ = write!(
                        text,
                        ": in the function of witness step node {step_node}, after the \
                         witness's points there"
                    );
                }
                Position::Elsewhere => {
                    text.push_str(": not in a function the witness passes before this node");
                }
            }
            text.push('\n');
            site_values.push(v);
        }
        listed.push(json!({
            "node": g.node,
            "description": mask_known_secrets(description),
            "label": g.label,
            "sites": site_values,
        }));
    }
    if total > guard_nodes.len() {
        let _ = writeln!(
            text,
            "  and {} more checks the record does not list",
            total - guard_nodes.len()
        );
    }
    let omitted = n.graph.map_or(0, |g| g.guard_sites_omitted);
    if omitted > 0 {
        let _ = writeln!(text, "  {omitted} further check sites are not located");
    }
    let sanitizers: Vec<Value> = ev
        .nodes
        .iter()
        .filter(|s| s.role == NodeRole::Sanitizer)
        .map(|s| json!({"node": s.node, "label": s.label}))
        .collect();
    let _ = writeln!(
        text,
        "sanitizers on the chop: {}",
        if f.sanitizers_on_chop.is_empty() {
            "none".to_string()
        } else {
            f.sanitizers_on_chop
                .iter()
                .map(|s| esc(s))
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    let complete = f.region_complete && ev.incomplete_regions == 0;
    if !complete {
        let _ = writeln!(
            text,
            "part of the chop was not fully analysed: checks there are not listed"
        );
    }
    let unguarded = if total == 0 && complete {
        "an `unguarded` atom citing this witness verifies: the chop holds no check"
    } else {
        "an `unguarded` atom citing this witness does not verify: it needs a fully analysed chop \
         without any check"
    };
    let _ = writeln!(text, "{unguarded}");
    let (text, truncated) = finish_text(&text, max_chars);
    Ok(json!({
        "scan_id": run.scan_id,
        "node": n.node,
        "finding": f.id,
        "witness": ev.witness,
        "dominance": "unproven",
        "total": total,
        "guards": listed,
        "checks_before_node": before,
        "sites_omitted": omitted,
        "sanitizers": sanitizers,
        "region_complete": complete,
        "text": text,
        "truncated": truncated,
    }))
}

/// `list_validated`: the findings whose tier the engine raised after re-checking a judge's
/// claim atoms (Validated for a BYOK judge, agent-observed for an agent host).
pub fn list_validated(
    run: &LoadedRun,
    offset: usize,
    limit: usize,
    max_chars: usize,
) -> Result<Value, RpcError> {
    let findings = run.findings();
    let raised: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.claim_type == ClaimType::Flow)
        .filter(|f| matches!(f.tier, Tier::Validated | Tier::AgentObserved))
        .collect();
    let total = raised.len();
    let validated = raised.iter().filter(|f| f.tier == Tier::Validated).count();
    let mut text = String::new();
    let _ = writeln!(
        text,
        "findings the engine raised after re-checking claim atoms: {total} ({validated} \
         Validated by a BYOK judge, {} agent-observed by an agent host)",
        total - validated
    );
    let mut listed: Vec<Value> = Vec::new();
    for f in raised.iter().skip(offset).take(limit) {
        let hunter = run
            .judgements
            .findings
            .get(&f.id)
            .and_then(|j| j.hunter.as_ref());
        let mut v = json!({
            "id": f.id,
            "occurrence_id": f.occurrence_id,
            "class": f.class,
            "title": f.title,
            "tier": f.tier,
            "location": location_json(&f.location.path, f.location.span.start_line, f.location.span.start_col),
        });
        let _ = write!(
            text,
            "  {}  {}  {}  at {}",
            esc(&f.id),
            tier_text(f),
            esc(&f.title),
            at(
                &f.location.path,
                f.location.span.start_line,
                f.location.span.start_col
            )
        );
        if let Some(h) = hunter {
            let mut judge = json!({"kind": h.judge.kind, "role": h.judge.role});
            for (key, value) in [
                ("provider", &h.judge.provider),
                ("model", &h.judge.model),
                ("prompt", &h.judge.prompt),
            ] {
                if let Some(s) = value {
                    judge[key] = json!(mask_known_secrets(s));
                }
            }
            let verified = h.checks.iter().filter(|c| c.verified).count();
            v["judge"] = judge;
            v["atoms"] = json!(h.atoms.len());
            v["verified"] = json!(verified);
            v["received_at"] = json!(h.received_at);
            let who = match h.judge.kind {
                JudgeKind::Byok => "a BYOK judge",
                JudgeKind::Agent => "an agent host",
            };
            let _ = write!(
                text,
                "; {verified} of {} atoms verified, submitted by {who} at {}",
                h.atoms.len(),
                esc(&h.received_at)
            );
            if let Some(model) = &h.judge.model {
                let _ = write!(text, " (model {})", esc(model));
            }
        }
        text.push('\n');
        listed.push(v);
    }
    if total > offset + listed.len() {
        let _ = writeln!(
            text,
            "  and {} more (ask with offset {})",
            total - offset - listed.len(),
            offset + listed.len()
        );
    }
    if total == 0 {
        let _ = writeln!(
            text,
            "  none yet: a finding is raised only when every load-bearing claim atom of a \
             hunter verifies"
        );
    }
    let (text, truncated) = finish_text(&text, max_chars);
    Ok(json!({
        "scan_id": run.scan_id,
        "total": total,
        "offset": offset,
        "findings": listed,
        "text": text,
        "truncated": truncated,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_nodes_have_their_own_kind() {
        let e = unknown_node("node", 99);
        assert_eq!((e.code, e.kind), (UNKNOWN_NODE, "unknown_node"));
        assert_eq!(e.message, "no node 99 in this scan");
    }

    #[test]
    fn places_escape_repository_text() {
        let s = at("app/\u{1b}[31mx\u{202e}.py", 3, 7);
        assert!(!s.contains('\u{1b}') && !s.contains('\u{202e}'), "{s}");
        assert!(s.ends_with(":3:7"));
        assert_eq!(at("a.py", 0, 0), "a.py");
    }

    #[test]
    fn texts_are_cut_at_the_largest_size() {
        let long = "x".repeat(MAX_TEXT_CHARS + 10);
        let (t, cut) = finish_text(&long, usize::MAX);
        assert!(cut);
        assert_eq!(t.chars().count(), MAX_TEXT_CHARS);
        let (t, cut) = finish_text("short", 3);
        assert_eq!((t.as_str(), cut), ("sho", true));
    }
}
