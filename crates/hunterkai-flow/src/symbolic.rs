//! Symbolic path values: a file-system path as a base and the segments after it.
//!
//! An upload is dangerous when it lands under a directory the server serves, so the sinks of
//! uploads ask where a path points. A path value is evaluated to a [`SymPath`]: a [`Base`] (the
//! working directory, the file-system root, the repository's root through a module's own
//! directory, or a value a served-root rule names) followed by segments. A segment is literal
//! text, or text with values in it (`${id}-${name}`): the values are kept as nodes, so a sink
//! can ask whether the last segment ends in tainted data.
//!
//! Evaluation follows string literals, text built in place, the path builders of the spec packs
//! (calls such as `path.join`, `os.path.join` and `os.path.dirname`, methods such as pathlib's
//! `joinpath`, properties such as `Path.parent`, and operators such as pathlib's `/`), the
//! values the path-base rules name (`__dirname`, `process.cwd()`, `__file__`), module-level
//! names and branch merges. Each merge input is an alternative of its own, so a path built on
//! one branch is still seen. A parameter is each value the calls of its function pass it (the
//! calls resolved to the function, not those matched by a method name only), each an
//! alternative too; a parameter of a function nothing in the scan calls (a route handler) has
//! no known value. Anything else, an unmodelled call for one, has no known base: a path that
//! starts there is never under a served root. Every evaluation runs under a step budget
//! ([`MAX_PATH_STEPS`]); one that runs out reports nothing and is counted.
//!
//! A value joined onto a path (`join(dir, name)`) is evaluated as a path of its own, and its
//! alternatives are joined. When some alternative of it has no known path (one caller passes a
//! literal name, another the client's file name; `name or "upload.bin"`), the value itself is
//! kept as one more alternative, a segment that ends in that value: evaluating the known
//! alternatives never hides the unknown ones. A parameter of a function that a call not
//! followed here also reaches (matched by a method name only, a large fan-out, a library
//! calling it back) may hold values no followed call passes, so it counts as such a value too.

use hunterkai_core::{EdgeTier, LangFamily};
use hunterkai_ir::{Const, OpKind, StrPart, ValueKind};
use hunterkai_specs::{CallbackResult, PathBaseKind, PathBuilderRule, PathForm, PathOp};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::bind::Static;
use crate::bounds::Bound;
use crate::calls::{CallInfo, port_of};
use crate::facts::NodeFacts;
use crate::resolve::{Env, Tables};
use crate::rules::{callback_funcs, positional_arg};
use crate::sinks::{MAX_TEXT_NESTING, TextBudget, const_str_within};

/// Most alternatives one value evaluates to.
pub(crate) const MAX_ALTERNATIVES: usize = 8;

/// Most evaluation steps spent on the paths of one sink or served root.
pub(crate) const MAX_PATH_STEPS: u32 = 512;

/// Deepest nesting of values followed by one evaluation.
const MAX_PATH_DEPTH: u32 = 16;

/// Most segments a path keeps (deeper paths are not followed).
const MAX_SEGMENTS: usize = 64;

/// Why a path was not extended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PathCut {
    /// The path would climb above a base whose parent is not known or past a segment with
    /// values, or continue a base with no segment of its own: no path is known.
    Unknown,
    /// The path would hold more than [`MAX_SEGMENTS`] segments: it is left out at the bound.
    TooDeep,
}

/// The calls into each function of the scan.
#[derive(Default)]
struct Callers {
    /// (caller value node, callee port) for every argument of a call resolved to the function.
    args: FxHashMap<u32, Vec<(u32, u16)>>,
    /// Functions that a call not followed here also reaches (matched by a method name only, a
    /// large fan-out, or a library calling it back): their parameters may hold values no
    /// followed call passes.
    partial: FxHashSet<u32>,
}

/// Where a symbolic path starts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Base {
    /// The process's working directory: where relative paths resolve.
    WorkingDirectory,
    /// The file-system root: an absolute path written as text.
    Absolute,
    /// The root of the scanned repository: a module's own directory (`__dirname`) is a path
    /// below it.
    Repository,
    /// A value a served-root rule names as a served directory (its rule id).
    Served(String),
}

/// One piece of a segment.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Piece {
    Lit(String),
    /// Text from a value (its node).
    Val(u32),
}

/// A path: a base, then segments, each a sequence of pieces.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SymPath {
    pub base: Base,
    pub segs: Vec<Vec<Piece>>,
    /// Path-base and path-builder rules the evaluation used, sorted.
    pub rules: Vec<String>,
}

impl SymPath {
    pub fn new(base: Base) -> SymPath {
        SymPath {
            base,
            segs: Vec::new(),
            rules: Vec::new(),
        }
    }

    pub fn with_rule(mut self, id: &str) -> SymPath {
        if let Err(i) = self.rules.binary_search_by(|r| r.as_str().cmp(id)) {
            self.rules.insert(i, id.to_string());
        }
        self
    }

    /// The segment's text when every piece of it is literal.
    pub fn literal(seg: &[Piece]) -> Option<String> {
        let mut out = String::new();
        for p in seg {
            match p {
                Piece::Lit(s) => out.push_str(s),
                Piece::Val(_) => return None,
            }
        }
        Some(out)
    }

    /// Append literal segments (`a/b/../c`), resolving `.` and `..`. `None` when the path
    /// would climb above a base whose parent is not known, or past a segment with values.
    pub fn push_literal_path(self, text: &str) -> Option<SymPath> {
        self.try_push_literal_path(text).ok()
    }

    /// [`SymPath::push_literal_path`], saying why no path is given.
    pub fn try_push_literal_path(mut self, text: &str) -> Result<SymPath, PathCut> {
        for part in text.split('/') {
            self = self.push_segment(vec![Piece::Lit(part.to_string())])?;
        }
        Ok(self)
    }

    fn push_segment(mut self, seg: Vec<Piece>) -> Result<SymPath, PathCut> {
        match SymPath::literal(&seg).as_deref() {
            Some("") | Some(".") => Ok(self),
            Some("..") => match self.segs.last() {
                Some(last) if SymPath::literal(last).is_some_and(|l| l != "..") => {
                    self.segs.pop();
                    Ok(self)
                }
                Some(_) => Err(PathCut::Unknown),
                None if self.base == Base::Absolute => Ok(self),
                None => Err(PathCut::Unknown),
            },
            _ if self.segs.len() >= MAX_SEGMENTS => Err(PathCut::TooDeep),
            _ => {
                self.segs.push(seg);
                Ok(self)
            }
        }
    }

    /// Append text pieces: literal text splits into segments at `/`; values continue the
    /// segment they are in.
    pub fn push_text(mut self, items: &[Piece]) -> Result<SymPath, PathCut> {
        let mut cur: Vec<Piece> = Vec::new();
        for it in items {
            match it {
                Piece::Val(v) => cur.push(Piece::Val(*v)),
                Piece::Lit(text) => {
                    let mut parts = text.split('/');
                    if let Some(first) = parts.next()
                        && !first.is_empty()
                    {
                        cur.push(Piece::Lit(first.to_string()));
                    }
                    for part in parts {
                        self = self.push_segment(std::mem::take(&mut cur))?;
                        if !part.is_empty() {
                            cur.push(Piece::Lit(part.to_string()));
                        }
                    }
                }
            }
        }
        if !cur.is_empty() {
            self = self.push_segment(cur)?;
        }
        Ok(self)
    }

    fn pop(mut self) -> Option<SymPath> {
        match self.segs.pop() {
            Some(_) => Some(self),
            None if self.base == Base::Absolute => Some(self),
            None => None,
        }
    }

    /// Append text pieces that follow this path's text directly (`${dir}-old/${name}`): text up
    /// to the first `/` continues the last segment (`public` becomes `public-old`), a `/` starts
    /// a new one. A base with no segment of its own cannot be continued (the text would change
    /// a directory whose name is not known), so that gives no path.
    pub fn continue_text(mut self, items: &[Piece]) -> Result<SymPath, PathCut> {
        let continues = match items.first() {
            None => return Ok(self),
            Some(Piece::Lit(s)) => !s.starts_with('/'),
            Some(Piece::Val(_)) => true,
        };
        if !continues {
            return self.push_text(items);
        }
        let last = self.segs.pop().ok_or(PathCut::Unknown)?;
        let mut merged: Vec<Piece> = last;
        merged.extend(items.iter().cloned());
        self.push_text(&merged)
    }

    /// This path with the segments and rules of `other` appended.
    pub fn join(mut self, other: &SymPath) -> Result<SymPath, PathCut> {
        for seg in &other.segs {
            self = self.push_segment(seg.clone())?;
        }
        for r in &other.rules {
            self = self.with_rule(r);
        }
        Ok(self)
    }
}

/// The path alternatives of a value, and whether it may also be something with no known path.
#[derive(Debug, Default)]
struct Alts {
    paths: Vec<SymPath>,
    /// Some alternative of the value has no known path, or was left out at a bound. Always
    /// true when `paths` is empty.
    open: bool,
}

impl Alts {
    /// A value with no known path.
    fn unknown() -> Alts {
        Alts {
            paths: Vec::new(),
            open: true,
        }
    }

    /// Paths of a value with no other alternative (open when there are none).
    fn known(paths: Vec<SymPath>) -> Alts {
        let open = paths.is_empty();
        Alts { paths, open }
    }

    /// Paths, open when `open` holds or there are none.
    fn with(paths: Vec<SymPath>, open: bool) -> Alts {
        let open = open || paths.is_empty();
        Alts { paths, open }
    }
}

/// Evaluates path values, with a step budget.
pub(crate) struct PathEval<'e, 's, 'a> {
    pub env: &'e Env<'s, 'a>,
    pub t: &'e Tables,
    pub st: &'e Static,
    pub facts: &'e NodeFacts,
    pub calls: &'e [CallInfo<'s>],
    steps: u32,
    /// The budget ran out during an evaluation.
    pub exhausted: bool,
    /// The value being evaluated ([`PathEval::paths`]), which the bounds the evaluation
    /// reaches are noted against.
    root: u32,
    /// The calls into each function, built when a parameter is first evaluated.
    callers: Option<Callers>,
}

impl<'e, 's, 'a> PathEval<'e, 's, 'a> {
    pub fn new(
        env: &'e Env<'s, 'a>,
        t: &'e Tables,
        st: &'e Static,
        facts: &'e NodeFacts,
        calls: &'e [CallInfo<'s>],
    ) -> Self {
        PathEval {
            env,
            t,
            st,
            facts,
            calls,
            steps: 0,
            exhausted: false,
            root: 0,
            callers: None,
        }
    }

    /// The path a push gave, noting [`MAX_SEGMENTS`] against the value being evaluated when
    /// the path was left out for its depth.
    pub fn kept(&self, pushed: Result<SymPath, PathCut>) -> Option<SymPath> {
        match pushed {
            Ok(p) => Some(p),
            Err(PathCut::TooDeep) => {
                self.env.hits.note(Bound::PathSegments, self.root);
                None
            }
            Err(PathCut::Unknown) => None,
        }
    }

    /// Start a new budget (one per sink or served root).
    pub fn reset(&mut self) {
        self.steps = 0;
    }

    fn step(&mut self) -> bool {
        if self.steps >= MAX_PATH_STEPS {
            self.exhausted = true;
            return false;
        }
        self.steps += 1;
        true
    }

    fn fam(&self, n: u32) -> Option<LangFamily> {
        let g = *self.env.prog.value_fn.get(n as usize)?;
        self.env.prog.family_of_fn(g)
    }

    /// The repository path of the module a value is in.
    fn module_path(&self, n: u32) -> Option<&'a str> {
        let prog = self.env.prog;
        let g = *prog.value_fn.get(n as usize)?;
        Some(prog.module(prog.fn_module(g)).path.as_str())
    }

    /// A base path for a path-base kind, as seen from the module of node `n`.
    pub fn base_path(&self, kind: PathBaseKind, n: u32) -> Option<SymPath> {
        match kind {
            PathBaseKind::WorkingDirectory => Some(SymPath::new(Base::WorkingDirectory)),
            PathBaseKind::ModuleFile => self
                .kept(SymPath::new(Base::Repository).try_push_literal_path(self.module_path(n)?)),
            PathBaseKind::ModuleDirectory => self
                .kept(SymPath::new(Base::Repository).try_push_literal_path(self.module_path(n)?))?
                .pop(),
            PathBaseKind::Separator => None,
        }
    }

    /// The path alternatives of a value; empty when none is known.
    pub fn paths(&mut self, n: u32) -> Vec<SymPath> {
        self.root = n;
        let mut out = self.paths_at(n, 0).paths;
        out.sort();
        out.dedup();
        if out.len() > MAX_ALTERNATIVES {
            self.env.hits.note(Bound::PathAlternatives, n);
            out.truncate(MAX_ALTERNATIVES);
        }
        out
    }

    fn paths_at(&mut self, n: u32, depth: u32) -> Alts {
        if depth > MAX_PATH_DEPTH {
            self.env.hits.note(Bound::PathDepth, self.root);
            return Alts::unknown();
        }
        if !self.step() {
            return Alts::unknown();
        }
        let prog = self.env.prog;
        // A module-level name: every value bound to it.
        if let Some(slot) = self.t.node_slot(n) {
            let srcs = self
                .t
                .slots
                .static_sources
                .get(slot as usize)
                .cloned()
                .unwrap_or_default();
            return self.union(srcs.iter().copied(), depth);
        }
        if let Some(p) = self.known_base(n) {
            return Alts::known(vec![p]);
        }
        let Some(v) = prog.value(n) else {
            return Alts::unknown();
        };
        let Some(&g) = prog.value_fn.get(n as usize) else {
            return Alts::unknown();
        };
        match &v.kind {
            ValueKind::Const {
                value: Const::Str(_),
            }
            | ValueKind::Concat { .. } => self.text_paths(n, depth),
            ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                let nodes: Vec<u32> = inputs.iter().filter_map(|&i| prog.node(g, i)).collect();
                self.union(nodes.into_iter(), depth)
            }
            ValueKind::Await { value } | ValueKind::Checked { value, .. } => {
                match prog.node(g, *value) {
                    Some(x) => self.paths_at(x, depth + 1),
                    None => Alts::unknown(),
                }
            }
            ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
                let nodes: Vec<u32> = self
                    .st
                    .res
                    .get(&n)
                    .map(|r| r.nodes.to_vec())
                    .unwrap_or_default();
                self.union(nodes.into_iter(), depth)
            }
            ValueKind::Call { call } => match prog.gcall(g, *call) {
                Some(gc) => self.call_paths(gc, depth),
                None => Alts::unknown(),
            },
            ValueKind::Field { base, .. } => match self.property_rule(n) {
                Some(rule) => {
                    let base = prog.node(g, *base);
                    self.property_paths(base, rule, depth)
                }
                None => Alts::unknown(),
            },
            ValueKind::Op {
                op: OpKind::Arith,
                operands,
            } if operands.len() == 2 => match self.operator_rule(n, depth) {
                Some(rule) => {
                    let parts: Vec<u32> =
                        operands.iter().filter_map(|&o| prog.node(g, o)).collect();
                    self.built_paths(&parts, rule, depth)
                }
                None => Alts::unknown(),
            },
            ValueKind::Param { .. } => {
                let (args, all) = self.param_args(g, n);
                let mut out = self.union(args.into_iter(), depth);
                out.open |= !all;
                out
            }
            _ => Alts::unknown(),
        }
    }

    /// Every alternative of each value, without repeats. Open when one of them is, when none
    /// gives a path, or when alternatives are left out past [`MAX_ALTERNATIVES`].
    fn union(&mut self, nodes: impl Iterator<Item = u32>, depth: u32) -> Alts {
        let mut out = Alts::default();
        for x in nodes {
            let sub = self.paths_at(x, depth + 1);
            out.open |= sub.open;
            for p in sub.paths {
                if out.paths.len() >= MAX_ALTERNATIVES {
                    self.env.hits.note(Bound::PathAlternatives, self.root);
                    out.open = true;
                    return out;
                }
                if !out.paths.contains(&p) {
                    out.paths.push(p);
                }
            }
        }
        out.open |= out.paths.is_empty();
        out
    }

    /// The path a path-base or served-root value rule names for this value.
    fn known_base(&self, n: u32) -> Option<SymPath> {
        let fam = self.fam(n)?;
        let facts = self.facts.get(n as usize)?;
        for &p in &facts.paths {
            let path = self.t.paths.get(p);
            if let Some(r) = self.env.specs.path_base(fam, path)
                && let Some(sp) = self.base_path(r.base, n)
            {
                return Some(sp.with_rule(&r.id));
            }
            if let Some(r) = self.env.specs.served_root_values(fam, path).first() {
                return Some(SymPath::new(Base::Served(r.id.clone())));
            }
        }
        None
    }

    /// The text pieces of a string value: literals, constants and the values built into it,
    /// within one [`TextBudget`].
    pub fn text_items(&mut self, n: u32) -> Vec<Piece> {
        let mut out = Vec::new();
        let mut budget = TextBudget::of_path();
        self.flatten(n, 0, &mut budget, &mut out);
        budget.note(self.env, n);
        out
    }

    fn flatten(&mut self, n: u32, depth: u32, budget: &mut TextBudget, out: &mut Vec<Piece>) {
        let prog = self.env.prog;
        if depth < MAX_TEXT_NESTING
            && let Some(ValueKind::Concat { parts }) = prog.value(n).map(|v| &v.kind)
            && let Some(&g) = prog.value_fn.get(n as usize)
            && budget.open(parts)
        {
            for p in parts {
                match p {
                    StrPart::Lit { text } => out.push(Piece::Lit(text.to_string())),
                    StrPart::Val { value } => {
                        if let Some(x) = prog.node(g, *value) {
                            self.flatten(x, depth + 1, budget, out);
                        }
                    }
                }
            }
            return;
        }
        match const_str_within(self.env, self.t, self.st, n, 0, budget) {
            Some(c) => out.push(Piece::Lit(c)),
            None => {
                if depth >= MAX_TEXT_NESTING
                    && let Some(ValueKind::Concat { .. }) = prog.value(n).map(|v| &v.kind)
                {
                    self.env.hits.note(Bound::PathTextNesting, n);
                }
                out.push(Piece::Val(n));
            }
        }
    }

    /// A string value as a path: text that starts with a value continues that value's path
    /// (text right after it continues its last segment, see [`SymPath::continue_text`]); other
    /// text is absolute (`/srv/...`) or relative to the working directory.
    fn text_paths(&mut self, n: u32, depth: u32) -> Alts {
        let items = self.text_items(n);
        match items.first() {
            Some(Piece::Val(v)) => {
                let v = *v;
                let rest = &items[1..];
                let sub = self.paths_at(v, depth + 1);
                let total = sub.paths.len();
                let out: Vec<SymPath> = sub
                    .paths
                    .into_iter()
                    .filter_map(|p| self.kept(p.continue_text(rest)))
                    .collect();
                let open = sub.open || out.len() < total;
                Alts::with(out, open)
            }
            Some(Piece::Lit(s)) => {
                let base = if s.starts_with('/') {
                    Base::Absolute
                } else {
                    Base::WorkingDirectory
                };
                let pushed = SymPath::new(base).push_text(&items);
                Alts::known(self.kept(pushed).into_iter().collect())
            }
            None => Alts::unknown(),
        }
    }

    /// A call: a path builder of the spec packs over its positional arguments (after its
    /// receiver, for a method).
    fn call_paths(&mut self, gc: u32, depth: u32) -> Alts {
        let prog = self.env.prog;
        let g = prog.call_fn[gc as usize];
        let Some(fam) = prog.family_of_fn(g) else {
            return Alts::unknown();
        };
        let Some(info) = self.calls.get(gc as usize) else {
            return Alts::unknown();
        };
        let rule = info
            .callee_paths
            .iter()
            .find_map(|&p| self.env.specs.path_builder(fam, self.t.paths.get(p)));
        let Some(rule) = rule else {
            return Alts::unknown();
        };
        let call = prog.call(gc);
        if call.args.iter().any(|a| a.spread.is_some()) {
            return Alts::unknown();
        }
        let mut parts: Vec<u32> = Vec::new();
        if rule.form == PathForm::Method {
            match call.receiver.and_then(|r| prog.node(g, r)) {
                Some(r) => parts.push(r),
                None => return Alts::unknown(),
            }
        }
        parts.extend(
            (0..)
                .map_while(|i| positional_arg(call, i))
                .filter_map(|v| prog.node(g, v)),
        );
        self.built_paths(&parts, rule, depth)
    }

    /// A path builder's result from its parts: the first part's paths, then the rule's
    /// operation with the rest. Open when the first part is: a value joined onto it ends each
    /// path either way, so only an unknown start leaves a path out.
    fn built_paths(&mut self, parts: &[u32], rule: &PathBuilderRule, depth: u32) -> Alts {
        let Some((&first, rest)) = parts.split_first() else {
            return Alts::unknown();
        };
        let start = self.paths_at(first, depth + 1);
        let mut open = start.open;
        let mut acc: Vec<SymPath> = start.paths;
        match rule.op {
            PathOp::Dirname => {
                let total = acc.len();
                acc = acc.into_iter().filter_map(SymPath::pop).collect();
                open |= acc.len() < total;
            }
            PathOp::Normalize => {}
            PathOp::Join | PathOp::Resolve => {
                for &a in rest {
                    acc = self.join_arg(acc, a, rule.op, depth);
                    if acc.is_empty() {
                        break;
                    }
                }
            }
        }
        let paths = acc.into_iter().map(|p| p.with_rule(&rule.id)).collect();
        Alts::with(paths, open)
    }

    /// A property read a `property` path builder names (`base.parent`): its rule. The rule's
    /// paths are matched against the property's path built from each path of the value it is
    /// read on, so a property a type rule turns into a type of its own (`Path.parent` is a
    /// `Path`) is still recognised.
    fn property_rule(&self, n: u32) -> Option<&'s PathBuilderRule> {
        let prog = self.env.prog;
        let fam = self.fam(n)?;
        let g = *prog.value_fn.get(n as usize)?;
        let ValueKind::Field { base, name } = &prog.value(n)?.kind else {
            return None;
        };
        let specs = self.env.specs;
        let own = self
            .facts
            .get(n as usize)
            .into_iter()
            .flat_map(|f| &f.paths);
        if let Some(rule) = own
            .into_iter()
            .find_map(|&p| specs.path_property(fam, self.t.paths.get(p)))
        {
            return Some(rule);
        }
        let b = prog.node(g, *base)?;
        self.facts.get(b as usize)?.paths.iter().find_map(|&p| {
            let path = format!("{}.{name}", self.t.paths.get(p));
            specs.path_property(fam, &path)
        })
    }

    /// The paths of a property a path builder models: its operation on the value it is read on.
    fn property_paths(&mut self, base: Option<u32>, rule: &PathBuilderRule, depth: u32) -> Alts {
        match base {
            Some(b) => self.built_paths(&[b], rule, depth),
            None => Alts::unknown(),
        }
    }

    /// The `operator` path builder an arithmetic operator is, when one of its operands holds a
    /// value of that rule's paths or is such an operator itself (`base / "static" / name`),
    /// looking through module-level names, branch merges and awaits.
    fn operator_rule(&mut self, n: u32, depth: u32) -> Option<&'s PathBuilderRule> {
        let prog = self.env.prog;
        let fam = self.fam(n)?;
        let g = *prog.value_fn.get(n as usize)?;
        let Some(ValueKind::Op {
            op: OpKind::Arith,
            operands,
        }) = prog.value(n).map(|v| &v.kind)
        else {
            return None;
        };
        let mut stack: Vec<(u32, u32)> = operands
            .iter()
            .filter_map(|&o| prog.node(g, o))
            .map(|o| (o, depth))
            .collect();
        let mut seen: Vec<u32> = Vec::new();
        while let Some((x, d)) = stack.pop() {
            if d > MAX_PATH_DEPTH {
                self.env.hits.note(Bound::PathDepth, self.root);
                return None;
            }
            if seen.contains(&x) || !self.step() {
                return None;
            }
            seen.push(x);
            if let Some(facts) = self.facts.get(x as usize)
                && let Some(rule) = facts
                    .paths
                    .iter()
                    .find_map(|&p| self.env.specs.path_operator(fam, self.t.paths.get(p)))
            {
                return Some(rule);
            }
            if let Some(slot) = self.t.node_slot(x) {
                if let Some(srcs) = self.t.slots.static_sources.get(slot as usize) {
                    stack.extend(srcs.iter().map(|&s| (s, d + 1)));
                }
                continue;
            }
            let Some(&xg) = prog.value_fn.get(x as usize) else {
                continue;
            };
            let local = |v: u32| prog.node(xg, v);
            match prog.value(x).map(|v| &v.kind) {
                Some(ValueKind::Op {
                    op: OpKind::Arith,
                    operands,
                })
                | Some(ValueKind::Phi { inputs: operands })
                | Some(ValueKind::Select { inputs: operands }) => {
                    stack.extend(
                        operands
                            .iter()
                            .filter_map(|&o| local(o))
                            .map(|o| (o, d + 1)),
                    );
                }
                Some(ValueKind::Await { value }) | Some(ValueKind::Checked { value, .. }) => {
                    stack.extend(local(*value).map(|o| (o, d + 1)))
                }
                Some(
                    ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. },
                ) => {
                    if let Some(r) = self.st.res.get(&x) {
                        stack.extend(r.nodes.iter().map(|&o| (o, d + 1)));
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// The values the calls of function `g` pass to its parameter node `p`: only calls resolved
    /// to the function (strict or wide edges), not those matched by a method name alone. The
    /// flag is false when the parameter may also hold other values: a call not followed here
    /// reaches the function too, or values were left out past [`MAX_ALTERNATIVES`].
    fn param_args(&mut self, g: u32, p: u32) -> (Vec<u32>, bool) {
        let Some(port) = port_of(self.env, self.st, g, p) else {
            return (Vec::new(), false);
        };
        let callers = self.callers.get_or_insert_with(|| {
            let mut c = Callers::default();
            for info in self.calls {
                let followed =
                    !info.name_based && matches!(info.tier, EdgeTier::Strict | EdgeTier::Wide);
                for t in &info.targets {
                    if followed {
                        c.args
                            .entry(t.func)
                            .or_default()
                            .extend(t.ports.iter().copied());
                    } else {
                        c.partial.insert(t.func);
                    }
                }
                c.partial
                    .extend(info.rule_callbacks.iter().map(|cb| cb.func));
            }
            for list in c.args.values_mut() {
                list.sort_unstable();
                list.dedup();
            }
            c
        });
        let mut out: Vec<u32> = callers
            .args
            .get(&g)
            .into_iter()
            .flatten()
            .filter(|&&(_, q)| q == port)
            .map(|&(node, _)| node)
            .collect();
        let all = out.len() <= MAX_ALTERNATIVES && !callers.partial.contains(&g);
        if out.len() > MAX_ALTERNATIVES {
            self.env.hits.note(Bound::PathAlternatives, self.root);
            out.truncate(MAX_ALTERNATIVES);
        }
        (out, all)
    }

    /// The values a function value hands to a callback it receives (see [`CallbackResult`]):
    /// argument `arg` of each call, in a function the value may hold, to that function's
    /// parameter `param`.
    pub fn callback_results(&mut self, n: u32, cb: CallbackResult) -> Vec<u32> {
        let prog = self.env.prog;
        let mut out: Vec<u32> = Vec::new();
        for f in callback_funcs(self.env, self.facts, n) {
            if !self.step() {
                break;
            }
            let func = prog.func(f);
            let Some(param) = func.params.get(cb.param as usize) else {
                continue;
            };
            for call in &func.calls {
                if call.callee != param.value {
                    continue;
                }
                if let Some(a) = positional_arg(call, cb.arg).and_then(|v| prog.node(f, v)) {
                    out.push(a);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        if out.len() > MAX_ALTERNATIVES {
            self.env.hits.note(Bound::PathAlternatives, n);
            out.truncate(MAX_ALTERNATIVES);
        }
        out
    }

    /// Join one more argument onto every alternative. An argument that is not literal text is
    /// evaluated as a path, and each of its alternatives joined; when some alternative of it
    /// has no known path (it is open), its text is joined as well, so the path may end in the
    /// argument's value.
    fn join_arg(&mut self, acc: Vec<SymPath>, a: u32, op: PathOp, depth: u32) -> Vec<SymPath> {
        let items = self.text_items(a);
        let literal: Option<String> = SymPath::literal(&items);
        let arg = if literal.is_some() {
            Alts::default()
        } else {
            self.paths_at(a, depth + 1)
        };
        let mut out: Vec<SymPath> = Vec::new();
        for p in acc {
            if out.len() >= MAX_ALTERNATIVES {
                self.env.hits.note(Bound::PathAlternatives, self.root);
                break;
            }
            if let Some(text) = &literal {
                let pushed = if op == PathOp::Resolve && text.starts_with('/') {
                    SymPath::new(Base::Absolute).try_push_literal_path(text)
                } else {
                    p.try_push_literal_path(text)
                };
                out.extend(self.kept(pushed));
                continue;
            }
            for q in &arg.paths {
                let joined = match (&q.base, op) {
                    (Base::WorkingDirectory, _) => p.clone().join(q),
                    (_, PathOp::Resolve) => Ok(q.clone()),
                    (Base::Absolute, _) => p.clone().join(q),
                    _ => p.clone().push_text(&items),
                };
                out.extend(self.kept(joined));
            }
            if arg.open {
                out.extend(self.kept(p.push_text(&items)));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lit(s: &str) -> Piece {
        Piece::Lit(s.to_string())
    }

    fn segs(p: &SymPath) -> Vec<String> {
        p.segs
            .iter()
            .map(|s| SymPath::literal(s).unwrap_or_else(|| "<value>".into()))
            .collect()
    }

    #[test]
    fn literal_paths_resolve_dot_segments() {
        let p = SymPath::new(Base::Repository)
            .push_literal_path("services/media.js")
            .and_then(SymPath::pop)
            .and_then(|p| p.push_literal_path("../public/./media/"))
            .unwrap();
        assert_eq!(segs(&p), ["public", "media"]);
        // Above the repository root or the working directory is not known.
        assert!(
            SymPath::new(Base::Repository)
                .push_literal_path("..")
                .is_none()
        );
        assert!(
            SymPath::new(Base::WorkingDirectory)
                .push_literal_path("../x")
                .is_none()
        );
        // `/..` is `/`.
        let p = SymPath::new(Base::Absolute)
            .push_literal_path("../srv")
            .unwrap();
        assert_eq!(segs(&p), ["srv"]);
    }

    #[test]
    fn values_stay_inside_their_segment() {
        let p = SymPath::new(Base::WorkingDirectory)
            .push_text(&[lit("uploads/"), Piece::Val(7), lit("-"), Piece::Val(8)])
            .unwrap();
        assert_eq!(segs(&p), ["uploads", "<value>"]);
        assert_eq!(p.segs[1], vec![Piece::Val(7), lit("-"), Piece::Val(8)]);
        // `..` after a segment with a value is not resolved.
        assert!(p.push_literal_path("..").is_none());
    }

    #[test]
    fn text_right_after_a_path_continues_its_last_segment() {
        let public = SymPath::new(Base::Repository)
            .push_literal_path("app/public")
            .unwrap();
        // `${dir}-old/${name}` is beside the directory, not inside it.
        let beside = public
            .clone()
            .continue_text(&[lit("-old/"), Piece::Val(9)])
            .unwrap();
        assert_eq!(segs(&beside), ["app", "public-old", "<value>"]);
        // `${dir}${name}` makes the name part of the directory's own segment.
        let glued = public.clone().continue_text(&[Piece::Val(9)]).unwrap();
        assert_eq!(segs(&glued), ["app", "<value>"]);
        assert_eq!(glued.segs[1], vec![lit("public"), Piece::Val(9)]);
        // `${dir}/${name}` is inside it.
        let inside = public
            .clone()
            .continue_text(&[lit("/"), Piece::Val(9)])
            .unwrap();
        assert_eq!(segs(&inside), ["app", "public", "<value>"]);
        // Nothing after the path keeps it; a base without segments cannot be continued.
        assert_eq!(public.clone().continue_text(&[]), Ok(public));
        assert!(
            SymPath::new(Base::WorkingDirectory)
                .continue_text(&[lit("-old/x")])
                .is_err()
        );
    }

    #[test]
    fn paths_are_bounded() {
        let deep = "a/".repeat(MAX_SEGMENTS + 1);
        assert!(
            SymPath::new(Base::Absolute)
                .push_literal_path(&deep)
                .is_none()
        );
        // The depth bound is told apart from a path that is not known.
        assert_eq!(
            SymPath::new(Base::Absolute).try_push_literal_path(&deep),
            Err(PathCut::TooDeep)
        );
        assert_eq!(
            SymPath::new(Base::Repository).try_push_literal_path(".."),
            Err(PathCut::Unknown)
        );
    }
}
