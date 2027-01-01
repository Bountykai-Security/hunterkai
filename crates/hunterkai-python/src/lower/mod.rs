//! The lowering walk: state shared by statements, expressions and definitions.
//!
//! The walk is recursive over the syntax tree with an explicit nesting counter
//! ([`MAX_NESTING`]); deeper code is reported as a partial range instead of being lowered, so
//! hostile input cannot exhaust the stack. Long chains that the grammar nests (attribute and
//! call chains, `+` chains, boolean chains, chained assignments, `del` targets, parentheses
//! around constant keys) are walked iteratively.
//!
//! # Stack use
//!
//! Each nesting level costs a bounded amount of stack: at most about 4 KiB in an unoptimised
//! build and about 2.2 KiB in an optimised one, so the whole walk needs well under 1 MiB. The
//! functions on the recursive path keep that cost down, because in an unoptimised build every
//! local of a function occupies its own stack slot for the whole call:
//!
//! * dispatch returns the function that lowers a node kind instead of calling it, so no frame
//!   on the recursive path holds the temporaries of every kind;
//! * work that does not recurse (planning a call's arguments, parsing a string template,
//!   collecting a `try` statement's clauses, creating a function object) runs in separate
//!   functions that return before the recursion;
//! * no closure recurses: iterator adapters around a recursive call would add several frames
//!   to every level.
//!
//! The hostile-input tests nest every recursive construct past the limit on a stack of at most
//! 1 MiB.

mod checks;
mod expr;
mod field_stores;
mod finish;
mod func;
mod narrowing;
mod stmt;
mod string_building;
mod target;

use std::cell::Cell;
use std::collections::BTreeMap;

use hunterkai_core::{ByteRange, Lang, Span};
use hunterkai_ir::{
    Capture, CaptureId, Class, Function, FunctionKind, Import, LoweringBound, Module, StoreTarget,
    TypeAnn, Unsupported, ValueId, ValueKind,
};
use hunterkai_parse::Node;
use hunterkai_parse::Parsed;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::annotation::Cut;
use crate::builder::{FnBuilder, Site, SiteTarget};
use crate::env::{Interner, Slot, Sym};
use crate::names::{is_package_init, module_name_for};
use crate::scope::{Ctx, Scope, Walker};
use crate::text::{TEXT_CAP, normal_name, normalize_expr};

/// Maximum nesting of statements, expressions, targets and patterns the lowerer descends into.
/// Deeper code becomes an `Unknown` value and a partial range. Real code stays far below this
/// (CPython itself rejects more than 100 indentation levels or 200 nested brackets); the bound
/// keeps the recursion's stack use small on every platform (see the module docs).
pub(crate) const MAX_NESTING: u32 = 200;

/// How an assignment target binds names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BindMode {
    /// Ordinary assignment: scope rules apply (`global`, `nonlocal`, binding sites).
    Normal,
    /// A comprehension variable: bound only inside the comprehension (listed in the builder's
    /// active comprehension variables until the comprehension ends).
    Comprehension,
}

/// Function qualified names, made unique with a `#n` suffix.
#[derive(Default)]
struct Qualnames {
    used: FxHashSet<String>,
    next: FxHashMap<String, u32>,
}

impl Qualnames {
    fn unique(&mut self, base: String) -> String {
        if self.used.insert(base.clone()) {
            return base;
        }
        let n = self.next.entry(base.clone()).or_insert(1);
        loop {
            *n += 1;
            let candidate = format!("{base}#{n}");
            if self.used.insert(candidate.clone()) {
                return candidate;
            }
        }
    }
}

/// `parent.name`, or `name` when the parent's qualified name is empty.
fn child_qual(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}.{name}")
    }
}

pub(crate) struct Lowerer<'s> {
    src: &'s [u8],
    path: String,
    module_name: String,
    is_package: bool,
    names: Interner,
    imports: Vec<Import>,
    classes: Vec<Class>,
    functions: Vec<Function>,
    unsupported: Vec<Unsupported>,
    /// ERROR and MISSING ranges from the parser (sorted, merged).
    error_ranges: Vec<ByteRange>,
    /// Depth-limit cut-offs from the parser (sorted, merged).
    cutoffs: Vec<ByteRange>,
    /// Ranges the lowerer itself did not lower (its own nesting cut-offs, broken statements).
    own_partial: Vec<ByteRange>,
    /// The function being lowered (boxed: builders move on every definition, and the
    /// recursion's stack frames must stay small).
    cur: Box<FnBuilder>,
    /// Its enclosing functions, outermost (the module body) first.
    outer: Vec<FnBuilder>,
    depth: u32,
    func_quals: Qualnames,
    class_quals: Qualnames,
    bindings: Vec<hunterkai_ir::Binding>,
    /// What the module copied out of values already lowered (see [`string_building`]).
    copies: string_building::CopyBudget,
    /// Module-level names bound exactly once at module level and declared `global` by no
    /// function: their module-level value is the value every function reads (see
    /// [`narrowing`]).
    constant_names: FxHashSet<Sym>,
    /// The work bounds of lowering reached so far, each with its places
    /// ([`Module::bound_hits`]).
    bound_hits: BTreeMap<LoweringBound, u64>,
    /// Syntax nodes the search for replaced field stores may still visit (see
    /// [`field_stores`]).
    field_walk_left: u32,
    /// See [`Module::respelled_names`].
    respelled_names: Cell<bool>,
}

/// Lower a parsed Python file.
pub(crate) fn lower_module(parsed: &Parsed, src: &[u8], path: &str) -> Module {
    let module_name = module_name_for(path);
    let root = parsed.root();
    let mut func_quals = Qualnames::default();
    let body = Function {
        name: "<module>".into(),
        qualname: func_quals.unique(module_name.clone()).into(),
        kind: FunctionKind::Module,
        span: hunterkai_parse::span(&root),
        ..Default::default()
    };
    let mut lw = Lowerer {
        src,
        is_package: is_package_init(path),
        path: path.to_string(),
        module_name,
        names: Interner::default(),
        imports: Vec::new(),
        classes: Vec::new(),
        functions: vec![Function::default()],
        unsupported: Vec::new(),
        error_ranges: parsed.error_ranges.clone(),
        cutoffs: parsed.depth_cutoffs.clone(),
        own_partial: Vec::new(),
        cur: Box::new(FnBuilder::new(0, body, Scope::default())),
        outer: Vec::new(),
        depth: 0,
        func_quals,
        class_quals: Qualnames::default(),
        bindings: Vec::new(),
        copies: string_building::CopyBudget::default(),
        constant_names: FxHashSet::default(),
        bound_hits: BTreeMap::new(),
        field_walk_left: hunterkai_ir::field_stores::MAX_WALK_NODES,
        respelled_names: Cell::new(!crate::encoding::reads_as_written(src)),
    };
    let stmts = crate::scope::named_children(root);
    lw.constant_names = lw.single_module_bindings(root, &stmts);
    let mut scope = lw.scope_of(None, &stmts);
    // `global` declares nothing at module level (and `nonlocal` is invalid there).
    scope.globals.clear();
    scope.nonlocals.clear();
    lw.cur.scope = scope;
    lw.stmts(&stmts);
    lw.finish_module();
    lw.into_module()
}

impl<'s> Lowerer<'s> {
    fn into_module(self) -> Module {
        let mut partial: Vec<ByteRange> = self
            .error_ranges
            .iter()
            .chain(&self.cutoffs)
            .chain(&self.own_partial)
            .copied()
            .collect();
        partial.sort();
        let mut merged: Vec<ByteRange> = Vec::with_capacity(partial.len());
        for r in partial {
            match merged.last_mut() {
                Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
                _ => merged.push(r),
            }
        }
        Module {
            path: self.path,
            lang: Some(Lang::Python),
            module_name: self.module_name,
            imports: self.imports,
            exports: Vec::new(),
            bindings: self.bindings,
            classes: self.classes,
            functions: self.functions,
            partial_ranges: merged,
            unsupported: self.unsupported,
            dynamic_imports: Vec::new(),
            bound_hits: self.bound_hits,
            respelled_names: self.respelled_names.get(),
            type_only_imports: Vec::new(),
            type_only_exports: Vec::new(),
        }
    }

    /// Note that `bound` was reached at one more place of the module.
    fn note_bound(&mut self, bound: LoweringBound) {
        let n = self.bound_hits.entry(bound).or_insert(0);
        *n = n.saturating_add(1);
    }

    /// The annotation written at `node`, with a bound it reached noted.
    fn type_ann(&mut self, node: Node<'_>) -> TypeAnn {
        let cut = Cut::default();
        let mut ann = crate::annotation::type_ann(&self.text(node), &cut);
        for name in ann.name.iter_mut().chain(&mut ann.metadata) {
            if let Some(normal) = normal_name(name) {
                self.respelled_names.set(true);
                *name = normal.into();
            }
        }
        if cut.get() {
            self.note_bound(LoweringBound::TypeAnnotation);
        }
        ann
    }

    /// True when a value written at `node` is a type, `Annotated[...]` (see
    /// [`crate::annotation::is_annotated_type`]).
    fn is_annotated_type(&mut self, node: Node<'_>) -> bool {
        let cut = Cut::default();
        let is_type = crate::annotation::is_annotated_type(&self.text(node), &cut);
        if cut.get() {
            self.note_bound(LoweringBound::TypeAnnotation);
        }
        is_type
    }

    // ----- source text -----

    /// The text of a node. A name is the one Python takes it for ([`normal_name`]).
    fn text(&self, node: Node<'_>) -> String {
        let text = hunterkai_parse::text(&node, self.src).into_owned();
        if node.kind() == "identifier" {
            self.name(text)
        } else {
            text
        }
    }

    /// The name that Python takes the written `name` for; the module is marked when it is another
    /// one.
    fn name(&self, name: String) -> String {
        let Some(normal) = normal_name(&name) else {
            return name;
        };
        self.respelled_names.set(true);
        normal
    }

    /// Whitespace-normalised, capped text of an expression (call and decorator texts).
    fn expr_text(&self, node: Node<'_>) -> String {
        normalize_expr(self.src, node.start_byte(), node.end_byte(), TEXT_CAP)
    }

    /// `a.b.c` from a `dotted_name`, ignoring whitespace and comments inside it.
    fn dotted(&self, node: Node<'_>) -> String {
        if node.kind() != "dotted_name" {
            return self.text(node);
        }
        crate::scope::named_children(node)
            .into_iter()
            .map(|id| self.text(id))
            .collect::<Vec<_>>()
            .join(".")
    }

    // ----- partial input -----

    fn in_ranges(ranges: &[ByteRange], node: Node<'_>) -> bool {
        let (start, end) = (node.start_byte() as u32, node.end_byte() as u32);
        let idx = ranges.partition_point(|r| r.start <= start);
        idx > 0
            && ranges
                .get(idx - 1)
                .is_some_and(|r| end <= r.end && start < r.end)
    }

    /// True for nodes the lowerer must not lower: syntax errors, missing nodes, and anything
    /// inside an error range or a parser depth cut-off.
    fn is_skipped(&self, node: Node<'_>) -> bool {
        node.is_error()
            || node.is_missing()
            || Self::in_ranges(&self.error_ranges, node)
            || Self::in_ranges(&self.cutoffs, node)
    }

    /// Record that a whole node was not lowered.
    fn partial(&mut self, node: Node<'_>) {
        self.own_partial.push(ByteRange {
            start: node.start_byte() as u32,
            end: (node.end_byte() as u32).max(node.start_byte() as u32 + 1),
        });
    }

    /// An `Unknown` value for an unmodelled construct, listed in `Module::unsupported`.
    fn unknown(&mut self, node: Node<'_>, what: &str, kind: &str) -> ValueId {
        let span = hunterkai_parse::span(&node);
        self.unsupported.push(Unsupported {
            kind: kind.into(),
            span,
        });
        self.cur
            .value(ValueKind::Unknown { what: what.into() }, span)
    }

    /// Note an unmodelled construct that produces no value.
    fn unsupported(&mut self, node: Node<'_>) {
        self.unsupported.push(Unsupported {
            kind: node.kind().into(),
            span: hunterkai_parse::span(&node),
        });
    }

    /// The value of a node the lowerer cannot lower (syntax error, cut-off, too deep).
    fn unlowered(&mut self, node: Node<'_>) -> ValueId {
        if node.is_missing() {
            return self.unknown(node, "missing syntax", "MISSING");
        }
        if node.is_error() || Self::in_ranges(&self.error_ranges, node) {
            return self.unknown(node, "syntax error", "ERROR");
        }
        if !Self::in_ranges(&self.cutoffs, node) {
            // The lowerer's own nesting limit.
            self.partial(node);
        }
        self.unknown(node, "nesting limit", node.kind())
    }

    // ----- scopes -----

    fn scope_of(&mut self, params: Option<Node<'_>>, body: &[Node<'_>]) -> Scope {
        let (errors, cutoffs) = (&self.error_ranges, &self.cutoffs);
        let skip = |n: &Node<'_>| {
            n.is_error()
                || n.is_missing()
                || Self::in_ranges(errors, *n)
                || Self::in_ranges(cutoffs, *n)
        };
        let mut w = Walker {
            src: self.src,
            names: &mut self.names,
            skip: &skip,
        };
        w.scope(params, body)
    }

    /// Names the module body binds exactly once and no `global` statement declares.
    fn single_module_bindings(&mut self, root: Node<'_>, stmts: &[Node<'_>]) -> FxHashSet<Sym> {
        let declared = narrowing::global_declarations(root, self.src);
        let (errors, cutoffs) = (&self.error_ranges, &self.cutoffs);
        let skip = |n: &Node<'_>| {
            n.is_error()
                || n.is_missing()
                || Self::in_ranges(errors, *n)
                || Self::in_ranges(cutoffs, *n)
        };
        let mut w = Walker {
            src: self.src,
            names: &mut self.names,
            skip: &skip,
        };
        let roots: Vec<(Node<'_>, Ctx)> = stmts.iter().map(|&n| (n, Ctx::Code)).collect();
        let counts = w.bound_counts(&roots);
        counts
            .into_iter()
            .filter(|&(sym, n)| n == 1 && !declared.contains(self.names.name(sym)))
            .map(|(sym, _)| sym)
            .collect()
    }

    /// Local names a loop writes (its target, condition and body), for the header slots.
    fn loop_names(&mut self, roots: &[(Node<'_>, Ctx)]) -> Vec<Sym> {
        let (errors, cutoffs) = (&self.error_ranges, &self.cutoffs);
        let skip = |n: &Node<'_>| {
            n.is_error()
                || n.is_missing()
                || Self::in_ranges(errors, *n)
                || Self::in_ranges(cutoffs, *n)
        };
        let mut w = Walker {
            src: self.src,
            names: &mut self.names,
            skip: &skip,
        };
        let mut names = w.bound_names(roots);
        let scope = &self.cur.scope;
        names.retain(|n| !scope.globals.contains(n) && !scope.nonlocals.contains(n));
        names
    }

    fn intern(&mut self, name: &str) -> Sym {
        self.names.intern(name)
    }

    // ----- function stack -----

    fn alloc_function(&mut self) -> u32 {
        self.functions.push(Function::default());
        (self.functions.len() - 1) as u32
    }

    fn push_builder(&mut self, b: Box<FnBuilder>) {
        let parent = std::mem::replace(&mut self.cur, b);
        self.outer.push(*parent);
    }

    fn pop_builder(&mut self) -> Option<Box<FnBuilder>> {
        let parent = self.outer.pop()?;
        Some(std::mem::replace(&mut self.cur, Box::new(parent)))
    }

    /// Resolve the builder's deferred captures and store its function.
    fn store_function(&mut self, b: Box<FnBuilder>) {
        let mut b = *b;
        for (fid, cid, sym) in std::mem::take(&mut b.deferred) {
            let value = b.env.get(sym).and_then(|s| b.slot_value(sym, s));
            if let Some(v) = value
                && let Some(c) = self
                    .functions
                    .get_mut(fid as usize)
                    .and_then(|f| f.captures.get_mut(cid as usize))
            {
                c.outer = Some((b.fid, v));
            }
        }
        let fid = b.fid as usize;
        if let Some(slot) = self.functions.get_mut(fid) {
            *slot = b.func;
        }
    }

    fn finish_module(&mut self) {
        let bindings = finish::module_bindings(&self.cur, &self.names);
        self.bindings = bindings;
        let module = std::mem::replace(
            &mut self.cur,
            Box::new(FnBuilder::new(0, Function::default(), Scope::default())),
        );
        self.store_function(module);
    }

    // ----- names -----

    fn global(&mut self, name: &str, span: Span) -> ValueId {
        self.cur
            .value(ValueKind::Global { name: name.into() }, span)
    }

    /// The value of a name read at `span`, following Python's scope rules.
    fn read_name(&mut self, name: &str, span: Span) -> ValueId {
        let sym = self.intern(name);
        let kind = self.cur.func.kind;
        if self.cur.class_comp && !self.cur.comp_vars.contains(&sym) {
            // A comprehension in a class body is its own scope, and class scopes are not
            // visible from nested scopes: only the comprehension's variables are local.
            return self.free_name(sym, name, span);
        }
        if kind != FunctionKind::Module && self.cur.scope.globals.contains(&sym) {
            return self.global(name, span);
        }
        if self.cur.scope.nonlocals.contains(&sym) {
            return self.capture_value(sym, span);
        }
        if let Some(slot) = self.cur.env.get(sym)
            && let Some(v) = self.cur.slot_value(sym, slot)
        {
            return v;
        }
        match kind {
            // Module-level names not bound here are builtins, star imports or names assigned
            // from functions through `global`.
            FunctionKind::Module => self.global(name, span),
            // A class body looks up a name it binds itself (but not yet here) as a global,
            // and any other name in the enclosing scopes, like Python's name lookup.
            FunctionKind::ClassBody if self.cur.scope.locals.contains(&sym) => {
                self.global(name, span)
            }
            FunctionKind::ClassBody => self.free_name(sym, name, span),
            // A local read before any path bound it fails at run time; the lowerer still emits
            // a `Global` so the binder can resolve the name.
            _ if self.cur.scope.locals.contains(&sym) => self.global(name, span),
            _ => self.free_name(sym, name, span),
        }
    }

    fn free_name(&mut self, sym: Sym, name: &str, span: Span) -> ValueId {
        if self.find_owner(sym).is_some() {
            self.capture_value(sym, span)
        } else {
            self.global(name, span)
        }
    }

    /// The nearest enclosing function (not a class body or the module) that binds `sym`, or
    /// the nearest enclosing body with an active comprehension that binds it (comprehensions
    /// are lowered inline, so their variables live in the enclosing body).
    fn find_owner(&self, sym: Sym) -> Option<usize> {
        for i in (0..self.outer.len()).rev() {
            let b = self.outer.get(i)?;
            if b.comp_vars.contains(&sym) {
                return Some(i);
            }
            match b.func.kind {
                FunctionKind::ClassBody => continue,
                FunctionKind::Module => return None,
                _ => {}
            }
            if b.scope.globals.contains(&sym) {
                return None;
            }
            if b.scope.nonlocals.contains(&sym) {
                continue;
            }
            if b.scope.locals.contains(&sym) {
                return Some(i);
            }
        }
        None
    }

    /// The capture index of a free variable, created on first use with the enclosing
    /// function's value current at the closure's creation.
    fn capture_id(&mut self, sym: Sym) -> CaptureId {
        if let Some(&id) = self.cur.capture_ids.get(&sym) {
            return id;
        }
        let id = self.cur.func.captures.len() as CaptureId;
        let cur_fid = self.cur.fid;
        let mut outer = None;
        if let Some(i) = self.find_owner(sym)
            && let Some(owner) = self.outer.get_mut(i)
        {
            match owner.env.get(sym).and_then(|s| owner.slot_value(sym, s)) {
                Some(v) => outer = Some((owner.fid, v)),
                None => owner.deferred.push((cur_fid, id, sym)),
            }
        }
        let name = self.names.name(sym).to_owned();
        self.cur.func.captures.push(Capture {
            name: name.into(),
            outer,
            is_set_once: false,
        });
        self.cur.capture_ids.insert(sym, id);
        id
    }

    fn capture_value(&mut self, sym: Sym, span: Span) -> ValueId {
        let capture = self.capture_id(sym);
        self.cur.value(ValueKind::Capture { capture }, span)
    }

    /// Bind a name to a value at a binding site, following Python's scope rules: names
    /// declared `global` become global stores, `nonlocal` names capture stores, and anything
    /// else a local SSA binding (with a binding site in module and class bodies).
    fn bind_name(
        &mut self,
        sym: Sym,
        value: ValueId,
        span: Span,
        site: SiteTarget,
        annotation: Option<&TypeAnn>,
    ) {
        let kind = self.cur.func.kind;
        if kind != FunctionKind::Module && self.cur.scope.globals.contains(&sym) {
            let name = self.names.name(sym).to_owned();
            self.cur.store(
                StoreTarget::Global { name: name.into() },
                value,
                false,
                span,
            );
            return;
        }
        if self.cur.scope.nonlocals.contains(&sym) {
            let capture = self.capture_id(sym);
            self.cur
                .store(StoreTarget::Capture { capture }, value, false, span);
            return;
        }
        self.cur.write(sym, Some(Slot::Val(value)));
        if matches!(kind, FunctionKind::Module | FunctionKind::ClassBody) {
            self.cur.sites.push(Site {
                name: sym,
                value: Some(value),
                target: site,
                span,
                annotation: annotation.cloned(),
            });
        }
    }

    /// The constant string (or bytes) a value holds, if it is one.
    fn const_str(&self, v: ValueId) -> Option<String> {
        match self.cur.kind_of(v)? {
            ValueKind::Const {
                value: hunterkai_ir::Const::Str(s) | hunterkai_ir::Const::Bytes(s),
            } => Some(s.to_string()),
            _ => None,
        }
    }

    /// True when the name resolves to a builtin here (not bound in any enclosing scope).
    fn is_builtin(&mut self, name: &str) -> bool {
        let sym = self.intern(name);
        let b = &self.cur;
        if b.env.get(sym).is_some()
            || b.scope.nonlocals.contains(&sym)
            || (b.func.kind != FunctionKind::Module
                && b.func.kind != FunctionKind::ClassBody
                && b.scope.locals.contains(&sym))
        {
            return false;
        }
        if b.scope.globals.contains(&sym) {
            return true;
        }
        self.find_owner(sym).is_none()
    }
}
