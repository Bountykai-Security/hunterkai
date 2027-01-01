//! A per-unit index built in one iterative walk of the syntax tree, only when a rule needs it:
//!
//! * **imports**: local name to API path (`from hashlib import md5` binds `md5` to
//!   `hashlib.md5`; `const jwt = require("jsonwebtoken")` binds `jwt` to `jsonwebtoken`);
//! * **aliases**: simple single-binding assignments whose value resolves through an import
//!   (`s = requests.Session()` makes `s.get` read `requests.Session().get`). A name assigned
//!   two different values is not an alias;
//! * **definitions**: functions and classes with their names, for enclosing symbols and scope
//!   predicates;
//! * **slots**: the value positions of assignments, keys, keyword arguments, default parameters
//!   and `return` statements, with the names those values are bound to. They give a match its
//!   context: `token = random.random()` binds a random value to `token`.
//!
//! Slots and definitions are stored in pre-order with parent links, so the innermost one around a
//! byte range is found with a binary search and a short walk up the parents.

use std::collections::{BTreeSet, HashMap, HashSet};

use hunterkai_core::Lang;
use hunterkai_parse::Node;

use crate::names::{MAX_NAME, normalize_name};
use crate::nodes::{KindSet, NodeList, of_kinds};
use crate::reading::{self, Limit};
use crate::syntax::{
    self, Resolver, Via, is_py, module_specifier, name_of, string_literal, target_names, text,
};

/// Deepest node visited; deeper subtrees are cut off (they are also partial ranges).
pub(crate) const MAX_WALK_DEPTH: usize = 4096;
/// Most parent links followed when looking for an enclosing range.
const MAX_PARENT_STEPS: usize = 4096;
/// Most calls recorded for file-level call predicates.
pub(crate) const MAX_CALLS: usize = 200_000;

/// What a definition is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DefKind {
    Function,
    Class,
}

/// A function or class.
#[derive(Clone, Debug)]
pub(crate) struct Def {
    pub start: usize,
    pub end: usize,
    pub kind: DefKind,
    /// Its own name, then names it is bound to (`const make = () => ...`).
    pub names: Vec<String>,
    pub parent: Option<usize>,
    /// Plain identifiers it returns (`return token`).
    pub returns: Vec<String>,
}

/// What kind of value position a slot is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SlotKind {
    /// Assignment, declaration, key, keyword argument or default value.
    Bind,
    /// A returned value.
    Return,
}

/// A value position and the names its value is bound to.
#[derive(Clone, Debug)]
pub(crate) struct Slot {
    pub start: usize,
    pub end: usize,
    pub kind: SlotKind,
    pub names: Vec<String>,
    pub parent: Option<usize>,
    /// The innermost definition around the value.
    pub owner: Option<usize>,
    /// The target when it is a plain identifier (to follow `x = ...; return x`).
    pub plain_target: Option<String>,
}

trait Ranged {
    fn start(&self) -> usize;
    fn end(&self) -> usize;
    fn parent(&self) -> Option<usize>;
}

impl Ranged for Def {
    fn start(&self) -> usize {
        self.start
    }
    fn end(&self) -> usize {
        self.end
    }
    fn parent(&self) -> Option<usize> {
        self.parent
    }
}

impl Ranged for Slot {
    fn start(&self) -> usize {
        self.start
    }
    fn end(&self) -> usize {
        self.end
    }
    fn parent(&self) -> Option<usize> {
        self.parent
    }
}

/// The innermost item whose range contains `start..end`.
fn innermost<T: Ranged>(items: &[T], start: usize, end: usize) -> Option<usize> {
    let i = items.partition_point(|x| x.start() <= start);
    let mut cur = i.checked_sub(1);
    let mut steps = 0;
    while let Some(k) = cur {
        let it = items.get(k)?;
        if it.start() <= start && end <= it.end() {
            return Some(k);
        }
        steps += 1;
        if steps > MAX_PARENT_STEPS {
            return None;
        }
        cur = it.parent();
    }
    None
}

/// The index of one code unit.
#[derive(Debug, Default)]
pub(crate) struct UnitIndex {
    pub imports: HashMap<String, String>,
    /// Every imported module (and `module.member` for member imports), sorted.
    pub modules: Vec<String>,
    pub aliases: HashMap<String, String>,
    pub defs: Vec<Def>,
    pub slots: Vec<Slot>,
}

/// The nodes [`Builder::visit`] reads for what they are.
static INDEXED: KindSet = KindSet::new(|kind| {
    matches!(
        kind,
        "import_statement"
            | "import_from_statement"
            | "decorated_definition"
            | "function_definition"
            | "class_definition"
            | "lambda"
            | "return_statement"
            | "call_expression"
            | "function_declaration"
            | "generator_function_declaration"
            | "function_expression"
            | "generator_function"
            | "function"
            | "arrow_function"
            | "method_definition"
            | "class_declaration"
            | "class"
            | "abstract_class_declaration"
    )
});

/// The nodes that hold a value position ([`Builder::slot_info`]).
static VALUE_HOLDERS: KindSet = KindSet::new(|kind| {
    matches!(
        kind,
        "assignment"
            | "augmented_assignment"
            | "assignment_expression"
            | "augmented_assignment_expression"
            | "assignment_pattern"
            | "named_expression"
            | "keyword_argument"
            | "default_parameter"
            | "typed_default_parameter"
            | "variable_declarator"
            | "pair"
            | "field_definition"
            | "public_field_definition"
            | "required_parameter"
            | "optional_parameter"
            | "return_statement"
            | "lambda"
            | "arrow_function"
    )
});

impl UnitIndex {
    /// The index of a unit: from its list of nodes, or by a walk when there is none.
    pub(crate) fn build(
        root: Node<'_>,
        nodes: Option<&NodeList>,
        src: &[u8],
        lang: Lang,
    ) -> UnitIndex {
        let mut b = Builder {
            src,
            lang,
            py: is_py(lang),
            idx: UnitIndex::default(),
            modules: BTreeSet::new(),
            def_stack: Vec::new(),
            slot_stack: Vec::new(),
            alias_candidates: Vec::new(),
        };
        if let Some(nodes) = nodes {
            let (indexed, holders) = (INDEXED.of(lang), VALUE_HOLDERS.of(lang));
            for at in 0..nodes.len() {
                let parent = nodes.parent(at);
                let is_value = parent.is_some_and(|p| holders.holds(nodes.kind(p)));
                if (is_value || indexed.holds(nodes.kind(at)))
                    && let Some(node) = nodes.node(at)
                {
                    let parent = parent.and_then(|p| nodes.node(p));
                    b.visit(node, parent, nodes.field_name(at));
                }
            }
            return b.finish();
        }
        let mut cursor = root.walk();
        let mut ancestors: Vec<Node<'_>> = Vec::new();
        loop {
            let node = cursor.node();
            let field = cursor.field_name();
            b.visit(node, ancestors.last().copied(), field);
            if ancestors.len() >= MAX_WALK_DEPTH {
                if node.child_count() > 0 {
                    reading::note(Limit::WalkDepth);
                }
            } else if cursor.goto_first_child() {
                ancestors.push(node);
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return b.finish();
                }
                ancestors.pop();
            }
        }
    }

    pub(crate) fn resolver(&self) -> Resolver<'_> {
        Resolver {
            imports: &self.imports,
            aliases: &self.aliases,
        }
    }

    /// The innermost definition around a byte range.
    pub(crate) fn def_at(&self, start: usize, end: usize) -> Option<usize> {
        innermost(&self.defs, start, end)
    }

    /// The names the value at `start..end` is bound to: the innermost slot around it, when no
    /// function boundary lies between them, plus the function's names when the value is
    /// returned (directly, or through a local the function returns).
    pub(crate) fn context_names(&self, start: usize, end: usize) -> Vec<String> {
        self.context(start, end).0
    }

    /// [`UnitIndex::context_names`], with the function the value is returned from, if any.
    pub(crate) fn context(&self, start: usize, end: usize) -> (Vec<String>, Option<&Def>) {
        let d = self.def_at(start, end);
        let Some(si) = innermost(&self.slots, start, end) else {
            return (Vec::new(), None);
        };
        let Some(slot) = self.slots.get(si) else {
            return (Vec::new(), None);
        };
        if slot.owner != d {
            return (Vec::new(), None);
        }
        let mut names = slot.names.clone();
        let mut returned_by = None;
        if let Some(def) = slot.owner.and_then(|o| self.defs.get(o)) {
            let returned = match slot.kind {
                SlotKind::Return => true,
                SlotKind::Bind => slot
                    .plain_target
                    .as_ref()
                    .is_some_and(|t| def.returns.contains(t)),
            };
            if returned {
                names.extend(def.names.iter().cloned());
                returned_by = (def.kind == DefKind::Function).then_some(def);
            }
        }
        (names, returned_by)
    }

    /// The names of every value position around `start..end`, innermost first: the keys,
    /// keyword names and assignment targets the value is nested in, across function bodies.
    pub(crate) fn enclosing_names(&self, start: usize, end: usize) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = innermost(&self.slots, start, end);
        let mut steps = 0;
        while let Some(i) = cur {
            let Some(slot) = self.slots.get(i) else { break };
            out.extend(slot.names.iter().cloned());
            steps += 1;
            if steps > MAX_PARENT_STEPS || out.len() > 256 {
                break;
            }
            cur = slot.parent;
        }
        out
    }

    /// Names of the innermost enclosing definition of a kind (any kind when `kind` is None).
    pub(crate) fn scope_names(
        &self,
        start: usize,
        end: usize,
        kind: Option<DefKind>,
    ) -> Vec<String> {
        let mut cur = self.def_at(start, end);
        let mut steps = 0;
        while let Some(i) = cur {
            let Some(def) = self.defs.get(i) else { break };
            if kind.is_none_or(|k| k == def.kind) {
                return def.names.clone();
            }
            steps += 1;
            if steps > MAX_PARENT_STEPS {
                break;
            }
            cur = def.parent;
        }
        Vec::new()
    }

    /// The qualified name of the enclosing definitions (`Class.method`), if any is named.
    pub(crate) fn symbol(&self, start: usize, end: usize) -> Option<String> {
        let mut parts = Vec::new();
        let mut cur = self.def_at(start, end);
        while let Some(i) = cur {
            let Some(def) = self.defs.get(i) else { break };
            if let Some(n) = def.names.first() {
                parts.push(n.clone());
            }
            if parts.len() >= 8 {
                break;
            }
            cur = def.parent;
        }
        if parts.is_empty() {
            return None;
        }
        parts.reverse();
        let mut s = parts.join(".");
        if s.len() > 200 {
            let cut = (0..=200)
                .rev()
                .find(|&i| s.is_char_boundary(i))
                .unwrap_or(0);
            s.truncate(cut);
        }
        Some(s)
    }
}

/// Resolved paths of every call in a unit, for file-level call predicates.
pub(crate) fn call_paths(
    root: Node<'_>,
    nodes: Option<&NodeList>,
    src: &[u8],
    lang: Lang,
    idx: &UnitIndex,
) -> Vec<String> {
    let resolver = idx.resolver();
    let mut out = BTreeSet::new();
    each_call(root, nodes, |call| {
        let callee = call
            .child_by_field_name("function")
            .or_else(|| call.child_by_field_name("constructor"));
        if let Some(r) = callee.and_then(|c| resolver.resolve_node(c, src, lang)) {
            out.insert(r.path);
        }
    });
    out.into_iter().collect()
}

/// The calls of a unit, by name, in source order.
#[derive(Debug, Default)]
pub(crate) struct CallIndex<'t> {
    /// All of them.
    pub all: Vec<Node<'t>>,
    /// By the last name of the callee, as written (`connect` of `client.connect(...)`).
    pub to: HashMap<String, Vec<Node<'t>>>,
    /// By the names they take as text, normalised: `getenv("NAME")`, `set("name", value)`,
    /// `add_argument("-n", "--name")`, `option("--name/--no-name")`. A JavaScript option
    /// written `--no-name` also declares `name`.
    pub naming: HashMap<String, Vec<Node<'t>>>,
}

impl<'t> CallIndex<'t> {
    pub(crate) fn build(
        root: Node<'t>,
        nodes: Option<&'t NodeList>,
        src: &[u8],
        lang: Lang,
    ) -> CallIndex<'t> {
        let mut out = CallIndex::default();
        each_call(root, nodes, |call| {
            out.all.push(call);
            let callee = call
                .child_by_field_name("function")
                .or_else(|| call.child_by_field_name("constructor"))
                .and_then(|c| match c.kind() {
                    "super" => Some("super".to_string()),
                    _ => name_of(c, src, lang),
                });
            if let Some(name) = callee {
                out.to.entry(name).or_default().push(call);
            }
            for name in names_taken(call, src, lang) {
                out.naming.entry(name).or_default().push(call);
            }
        });
        out
    }
}

/// The names a call takes as text, normalised, sorted and without duplicates.
fn names_taken(call: Node<'_>, src: &[u8], lang: Lang) -> Vec<String> {
    let Some(args) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut names: Vec<String> = Vec::new();
    for a in syntax::named_children(args) {
        let word = if a.kind() == "keyword_argument" {
            // `dest="name"` names the option a declaration sets.
            if name_of(a, src, lang).as_deref() != Some("dest") {
                continue;
            }
            a.child_by_field_name("value")
        } else {
            Some(a)
        };
        let Some(word) = word.and_then(|w| string_literal(w, src, lang)) else {
            continue;
        };
        for part in word.value.split([',', ' ', '|', '/']) {
            let name = part.trim_start_matches('-');
            if name.is_empty() || name.len() > MAX_NAME {
                continue;
            }
            names.push(normalize_name(name));
            if !is_py(lang)
                && let Some(positive) = part.strip_prefix("--no-")
            {
                names.push(normalize_name(positive));
            }
        }
    }
    names.retain(|n| !n.is_empty());
    names.sort();
    names.dedup();
    names
}

fn is_call(kind: &str) -> bool {
    matches!(kind, "call" | "call_expression" | "new_expression")
}

static CALLS: KindSet = KindSet::new(is_call);

/// Visit every call of a unit in source order, up to the depth and number that are read.
fn each_call<'t>(root: Node<'t>, nodes: Option<&'t NodeList>, mut visit: impl FnMut(Node<'t>)) {
    if let Some(nodes) = nodes {
        // A unit with a list is not nested as deep as is read.
        let mut calls = of_kinds(nodes, &CALLS).filter_map(|at| nodes.node(at));
        calls.by_ref().take(MAX_CALLS).for_each(visit);
        if calls.next().is_some() {
            reading::note(Limit::Calls);
        }
        return;
    }
    let mut cursor = root.walk();
    let mut depth = 0usize;
    let mut seen = 0usize;
    loop {
        let node = cursor.node();
        if is_call(node.kind()) {
            seen += 1;
            if seen > MAX_CALLS {
                reading::note(Limit::Calls);
                return;
            }
            visit(node);
        }
        if depth >= MAX_WALK_DEPTH {
            if node.child_count() > 0 {
                reading::note(Limit::WalkDepth);
            }
        } else if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return;
            }
            depth = depth.saturating_sub(1);
        }
    }
}

struct Builder<'s, 't> {
    src: &'s [u8],
    lang: Lang,
    py: bool,
    idx: UnitIndex,
    modules: BTreeSet<String>,
    def_stack: Vec<usize>,
    slot_stack: Vec<usize>,
    alias_candidates: Vec<AliasCandidate<'t>>,
}

enum AliasCandidate<'t> {
    /// `key = value`.
    Plain(String, Node<'t>),
    /// `const { a, b: c } = value`: (local, member) pairs.
    Destructure(Vec<(String, String)>, Node<'t>),
}

impl<'t> Builder<'_, 't> {
    fn visit(&mut self, node: Node<'t>, parent: Option<Node<'t>>, field: Option<&str>) {
        if let Some(p) = parent {
            self.maybe_slot(node, p, field);
        }
        let kind = node.kind();
        if self.py {
            match kind {
                "import_statement" => self.py_import(node),
                "import_from_statement" => self.py_from_import(node),
                "decorated_definition" => {
                    if let Some(def) = node.child_by_field_name("definition") {
                        let k = if def.kind() == "class_definition" {
                            DefKind::Class
                        } else {
                            DefKind::Function
                        };
                        let names = self.own_name(def).into_iter().collect();
                        self.add_def(node, k, names);
                    }
                }
                "function_definition" | "class_definition" => {
                    if parent.is_none_or(|p| p.kind() != "decorated_definition") {
                        let k = if kind == "class_definition" {
                            DefKind::Class
                        } else {
                            DefKind::Function
                        };
                        let names = self.own_name(node).into_iter().collect();
                        self.add_def(node, k, names);
                    }
                }
                "lambda" => {
                    let names = self.binding_names(node, parent, field);
                    self.add_def(node, DefKind::Function, names);
                }
                "return_statement" => self.note_return(node),
                _ => {}
            }
        } else {
            match kind {
                "import_statement" => self.js_import(node),
                "call_expression" => {
                    let is_require = node.child_by_field_name("function").is_some_and(|f| {
                        f.kind() == "identifier" && text(f, self.src) == "require"
                    });
                    if is_require && let Some(m) = syntax::require_specifier(node, self.src) {
                        self.modules.insert(m);
                    }
                }
                "function_declaration"
                | "generator_function_declaration"
                | "function_expression"
                | "generator_function"
                | "function"
                | "arrow_function"
                | "method_definition" => {
                    let mut names: Vec<String> = self.own_name(node).into_iter().collect();
                    names.extend(self.binding_names(node, parent, field));
                    self.add_def(node, DefKind::Function, names);
                }
                "class_declaration" | "class" | "abstract_class_declaration" => {
                    let mut names: Vec<String> = self.own_name(node).into_iter().collect();
                    names.extend(self.binding_names(node, parent, field));
                    self.add_def(node, DefKind::Class, names);
                }
                "return_statement" => self.note_return(node),
                _ => {}
            }
        }
    }

    fn own_name(&self, node: Node<'_>) -> Option<String> {
        let n = node.child_by_field_name("name")?;
        name_of(n, self.src, self.lang)
    }

    /// Names an anonymous function or class is bound to, from its position.
    fn binding_names(
        &self,
        node: Node<'_>,
        parent: Option<Node<'_>>,
        field: Option<&str>,
    ) -> Vec<String> {
        parent
            .and_then(|p| self.slot_info(node, p, field))
            .map(|(_, names, _)| names)
            .unwrap_or_default()
    }

    /// Is `node` (child `field` of `parent`) a value position? Its kind, names and plain target.
    fn slot_info(
        &self,
        node: Node<'_>,
        parent: Node<'_>,
        field: Option<&str>,
    ) -> Option<(SlotKind, Vec<String>, Option<String>)> {
        let src = self.src;
        let lang = self.lang;
        let target = |f: &str| parent.child_by_field_name(f);
        let plain = |t: Node<'_>| (t.kind() == "identifier").then(|| text(t, src).into_owned());
        let bind = |t: Node<'_>| Some((SlotKind::Bind, target_names(t, src, lang), plain(t)));
        match (parent.kind(), field) {
            ("assignment" | "augmented_assignment", Some("right"))
            | ("assignment_expression" | "augmented_assignment_expression", Some("right"))
            | ("assignment_pattern", Some("right")) => bind(target("left")?),
            ("named_expression", Some("value")) => bind(target("name")?),
            ("keyword_argument", Some("value"))
            | ("default_parameter" | "typed_default_parameter", Some("value"))
            | ("variable_declarator", Some("value")) => bind(target("name")?),
            ("pair", Some("value")) => Some((
                SlotKind::Bind,
                name_of(target("key")?, src, lang).into_iter().collect(),
                None,
            )),
            ("field_definition", Some("value")) => bind(target("property")?),
            ("public_field_definition", Some("value")) => bind(target("name")?),
            // TypeScript parameters with a default value.
            ("required_parameter" | "optional_parameter", Some("value")) => {
                bind(target("pattern")?)
            }
            ("return_statement", None) if node.is_named() && node.kind() != "comment" => {
                Some((SlotKind::Return, Vec::new(), None))
            }
            ("lambda", Some("body")) => Some((SlotKind::Return, Vec::new(), None)),
            ("arrow_function", Some("body")) if node.kind() != "statement_block" => {
                Some((SlotKind::Return, Vec::new(), None))
            }
            _ => None,
        }
    }

    fn maybe_slot(&mut self, node: Node<'t>, parent: Node<'t>, field: Option<&str>) {
        let Some((kind, names, plain_target)) = self.slot_info(node, parent, field) else {
            return;
        };
        if kind == SlotKind::Bind {
            self.alias_candidate(node, parent);
        }
        let (start, end) = (node.start_byte(), node.end_byte());
        while let Some(&top) = self.slot_stack.last() {
            if self.idx.slots.get(top).is_some_and(|s| s.end <= start) {
                self.slot_stack.pop();
            } else {
                break;
            }
        }
        let owner = self.current_def(start);
        let parent_slot = self.slot_stack.last().copied();
        self.idx.slots.push(Slot {
            start,
            end,
            kind,
            names,
            parent: parent_slot,
            owner,
            plain_target,
        });
        self.slot_stack.push(self.idx.slots.len() - 1);
    }

    fn current_def(&mut self, pos: usize) -> Option<usize> {
        while let Some(&top) = self.def_stack.last() {
            if self.idx.defs.get(top).is_some_and(|d| d.end <= pos) {
                self.def_stack.pop();
            } else {
                break;
            }
        }
        self.def_stack.last().copied()
    }

    fn add_def(&mut self, node: Node<'_>, kind: DefKind, mut names: Vec<String>) {
        let mut seen = HashSet::new();
        names.retain(|n| !n.is_empty() && seen.insert(n.clone()));
        let (start, end) = (node.start_byte(), node.end_byte());
        let parent = self.current_def(start);
        self.idx.defs.push(Def {
            start,
            end,
            kind,
            names,
            parent,
            returns: Vec::new(),
        });
        self.def_stack.push(self.idx.defs.len() - 1);
    }

    fn note_return(&mut self, node: Node<'_>) {
        let mut cursor = node.walk();
        let value = node
            .named_children(&mut cursor)
            .find(|c| c.kind() != "comment");
        let Some(v) = value else { return };
        if v.kind() != "identifier" {
            return;
        }
        let name = text(v, self.src).into_owned();
        if let Some(d) = self.current_def(node.start_byte())
            && let Some(def) = self.idx.defs.get_mut(d)
            && def.returns.len() < 32
            && !def.returns.contains(&name)
        {
            def.returns.push(name);
        }
    }

    /// Record `target = value` as a possible alias.
    fn alias_candidate(&mut self, value: Node<'t>, parent: Node<'t>) {
        let target = match parent.kind() {
            "assignment" | "assignment_expression" => parent.child_by_field_name("left"),
            "variable_declarator" => parent.child_by_field_name("name"),
            _ => None,
        };
        let Some(target) = target else { return };
        if target.kind() == "object_pattern" {
            let mut pairs = Vec::new();
            for p in syntax::named_children(target) {
                match p.kind() {
                    "shorthand_property_identifier_pattern" => {
                        let n = text(p, self.src).into_owned();
                        pairs.push((n.clone(), n));
                    }
                    "pair_pattern" => {
                        let key = p
                            .child_by_field_name("key")
                            .and_then(|k| name_of(k, self.src, self.lang));
                        let val = p.child_by_field_name("value");
                        if let (Some(k), Some(v)) = (key, val)
                            && v.kind() == "identifier"
                        {
                            pairs.push((text(v, self.src).into_owned(), k));
                        }
                    }
                    _ => {}
                }
            }
            if !pairs.is_empty() {
                self.alias_candidates
                    .push(AliasCandidate::Destructure(pairs, value));
            }
            return;
        }
        if let Some(ch) = syntax::chain(target, self.src, self.lang)
            && !ch.module_root
            && ch.elems.iter().all(|e| !e.contains('('))
        {
            self.alias_candidates
                .push(AliasCandidate::Plain(ch.elems.join("."), value));
        }
    }

    fn py_import(&mut self, node: Node<'_>) {
        let mut cursor = node.walk();
        let names: Vec<Node<'_>> = node.children_by_field_name("name", &mut cursor).collect();
        for n in names {
            match n.kind() {
                "dotted_name" => {
                    let full = text(n, self.src).into_owned();
                    let root = full.split('.').next().unwrap_or(&full).to_string();
                    self.modules.insert(full);
                    self.bind_import(root.clone(), root);
                }
                "aliased_import" => {
                    let full = n
                        .child_by_field_name("name")
                        .map(|x| text(x, self.src).into_owned());
                    let alias = n
                        .child_by_field_name("alias")
                        .map(|x| text(x, self.src).into_owned());
                    if let (Some(full), Some(alias)) = (full, alias) {
                        self.modules.insert(full.clone());
                        self.bind_import(alias, full);
                    }
                }
                _ => {}
            }
        }
    }

    fn py_from_import(&mut self, node: Node<'_>) {
        let Some(module) = node
            .child_by_field_name("module_name")
            .map(|m| text(m, self.src).into_owned())
        else {
            return;
        };
        self.modules.insert(module.clone());
        let mut cursor = node.walk();
        let names: Vec<Node<'_>> = node.children_by_field_name("name", &mut cursor).collect();
        for n in names {
            let (member, local) = match n.kind() {
                "dotted_name" => {
                    let t = text(n, self.src).into_owned();
                    (t.clone(), t)
                }
                "aliased_import" => {
                    let member = n
                        .child_by_field_name("name")
                        .map(|x| text(x, self.src).into_owned());
                    let alias = n
                        .child_by_field_name("alias")
                        .map(|x| text(x, self.src).into_owned());
                    match (member, alias) {
                        (Some(m), Some(a)) => (m, a),
                        _ => continue,
                    }
                }
                _ => continue,
            };
            let path = format!("{module}.{member}");
            self.modules.insert(path.clone());
            self.bind_import(local, path);
        }
    }

    fn js_import(&mut self, node: Node<'_>) {
        let source = node
            .child_by_field_name("source")
            .and_then(|s| string_literal(s, self.src, self.lang))
            .map(|s| module_specifier(&s.value));
        for child in syntax::named_children(node) {
            match child.kind() {
                "import_clause" => {
                    let Some(module) = source.clone() else {
                        continue;
                    };
                    for part in syntax::named_children(child) {
                        match part.kind() {
                            "identifier" => {
                                self.bind_import(text(part, self.src).into_owned(), module.clone())
                            }
                            "namespace_import" => {
                                if let Some(id) = syntax::named_children(part).first() {
                                    self.bind_import(
                                        text(*id, self.src).into_owned(),
                                        module.clone(),
                                    );
                                }
                            }
                            "named_imports" => {
                                for spec in syntax::named_children(part) {
                                    self.js_import_specifier(spec, &module);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "import_require_clause" => {
                    let local = syntax::named_children(child)
                        .into_iter()
                        .find(|c| c.kind() == "identifier")
                        .map(|c| text(c, self.src).into_owned());
                    let module = child
                        .child_by_field_name("source")
                        .and_then(|s| string_literal(s, self.src, self.lang))
                        .map(|s| module_specifier(&s.value));
                    if let (Some(l), Some(m)) = (local, module) {
                        self.modules.insert(m.clone());
                        self.bind_import(l, m);
                    }
                }
                _ => {}
            }
        }
        if let Some(m) = source {
            self.modules.insert(m);
        }
    }

    fn js_import_specifier(&mut self, spec: Node<'_>, module: &str) {
        if spec.kind() != "import_specifier" {
            return;
        }
        let name_node = spec.child_by_field_name("name");
        let member = name_node.and_then(|n| match n.kind() {
            "identifier" => Some(text(n, self.src).into_owned()),
            "string" => string_literal(n, self.src, self.lang).map(|s| s.value),
            _ => Some("default".to_string()),
        });
        let alias = spec
            .child_by_field_name("alias")
            .map(|a| text(a, self.src).into_owned());
        let Some(local) = alias.clone().or_else(|| member.clone()) else {
            return;
        };
        let path = match member.as_deref() {
            None | Some("default") => module.to_string(),
            Some(m) => format!("{module}.{m}"),
        };
        self.bind_import(local, path);
    }

    fn bind_import(&mut self, local: String, path: String) {
        if local.is_empty() || path.is_empty() {
            return;
        }
        self.idx.imports.entry(local).or_insert(path);
    }

    fn finish(mut self) -> UnitIndex {
        let mut aliases: HashMap<String, String> = HashMap::new();
        let mut conflicts: HashSet<String> = HashSet::new();
        let candidates = std::mem::take(&mut self.alias_candidates);
        for cand in &candidates {
            let (value, entries): (Node<'_>, Vec<(String, Option<String>)>) = match cand {
                AliasCandidate::Plain(key, value) => (*value, vec![(key.clone(), None)]),
                AliasCandidate::Destructure(pairs, value) => (
                    *value,
                    pairs
                        .iter()
                        .map(|(local, member)| (local.clone(), Some(member.clone())))
                        .collect(),
                ),
            };
            let resolved = {
                let r = Resolver {
                    imports: &self.idx.imports,
                    aliases: &aliases,
                };
                r.resolve_node(value, self.src, self.lang)
                    .filter(|r| r.via != Via::Global)
            };
            for (key, member) in entries {
                if conflicts.contains(&key) {
                    continue;
                }
                let path = resolved.as_ref().map(|r| match &member {
                    Some(m) => format!("{}.{m}", r.path),
                    None => r.path.clone(),
                });
                match (path, aliases.get(&key)) {
                    (Some(p), None) => {
                        aliases.insert(key, p);
                    }
                    (Some(p), Some(old)) if *old == p => {}
                    _ => {
                        aliases.remove(&key);
                        conflicts.insert(key);
                    }
                }
            }
        }
        self.idx.aliases = aliases;
        self.idx.modules = self.modules.into_iter().collect();
        self.idx
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index(lang: Lang, src: &str) -> (hunterkai_parse::Parsed, UnitIndex) {
        let p = hunterkai_parse::parse(lang, src.as_bytes(), 512).unwrap();
        let idx = UnitIndex::build(p.root(), None, src.as_bytes(), lang);
        (p, idx)
    }

    fn offset(src: &str, needle: &str) -> std::ops::Range<usize> {
        let s = src.find(needle).unwrap();
        s..s + needle.len()
    }

    #[test]
    fn python_imports_and_aliases() {
        let src = "import hashlib as h, os.path\nfrom Crypto.Cipher import AES as A\nfrom . import local\nimport requests\ns = requests.Session()\nx = foo()\nx = bar()\n";
        let (_p, idx) = index(Lang::Python, src);
        assert_eq!(idx.imports.get("h").unwrap(), "hashlib");
        assert_eq!(idx.imports.get("os").unwrap(), "os");
        assert_eq!(idx.imports.get("A").unwrap(), "Crypto.Cipher.AES");
        assert_eq!(idx.aliases.get("s").unwrap(), "requests.Session()");
        assert!(!idx.aliases.contains_key("x"));
        assert!(idx.modules.contains(&"Crypto.Cipher".to_string()));
        assert!(idx.modules.contains(&"os.path".to_string()));
    }

    #[test]
    fn js_imports_and_destructuring() {
        let src = "import jwt, { verify as v } from 'jsonwebtoken';\nimport * as c from 'node:crypto';\nconst { createHash, randomBytes: rb } = require('crypto');\nconst session = require('express-session');\nconst app = express();\n";
        let (_p, idx) = index(Lang::JavaScript, src);
        assert_eq!(idx.imports.get("jwt").unwrap(), "jsonwebtoken");
        assert_eq!(idx.imports.get("v").unwrap(), "jsonwebtoken.verify");
        assert_eq!(idx.imports.get("c").unwrap(), "crypto");
        assert_eq!(idx.aliases.get("createHash").unwrap(), "crypto.createHash");
        assert_eq!(idx.aliases.get("rb").unwrap(), "crypto.randomBytes");
        assert_eq!(idx.aliases.get("session").unwrap(), "express-session");
        assert!(!idx.aliases.contains_key("app"));
        assert!(idx.modules.contains(&"express-session".to_string()));
    }

    #[test]
    fn context_follows_assignments_and_returns() {
        let src = "def make_token():\n    t = ''.join(random.choice(c) for _ in range(8))\n    return t\n\ndef other():\n    delay = random.random()\n    log(random.random())\n    return 1\n\nopts = {'nonce': random.random()}\nf(seed=random.random())\n";
        let (_p, idx) = index(Lang::Python, src);
        let r = offset(src, "random.choice(c)");
        let names = idx.context_names(r.start, r.end);
        assert!(names.contains(&"t".to_string()));
        assert!(names.contains(&"make_token".to_string()), "{names:?}");
        let r = offset(src, "random.random()");
        assert_eq!(idx.context_names(r.start, r.end), vec!["delay".to_string()]);
        let pos = src.find("log(random").unwrap() + 4;
        assert!(idx.context_names(pos, pos + 15).is_empty());
        let pos = src.find("'nonce': ").unwrap() + 9;
        assert_eq!(idx.context_names(pos, pos + 15), vec!["nonce".to_string()]);
        let pos = src.find("seed=").unwrap() + 5;
        assert_eq!(idx.context_names(pos, pos + 15), vec!["seed".to_string()]);
    }

    #[test]
    fn context_names_the_returning_function() {
        let src = "def make():\n    t = rnd()\n    return t\n\ndef other():\n    x = rnd2()\n    return 1\n";
        let (_p, idx) = index(Lang::Python, src);
        let r = offset(src, "rnd()");
        let (names, def) = idx.context(r.start, r.end);
        assert_eq!(names, vec!["t".to_string(), "make".to_string()]);
        assert_eq!(def.map(|d| d.names.clone()), Some(vec!["make".to_string()]));
        let r = offset(src, "rnd2()");
        let (names, def) = idx.context(r.start, r.end);
        assert_eq!(names, vec!["x".to_string()]);
        assert!(def.is_none());
    }

    #[test]
    fn function_boundaries_block_outer_bindings() {
        let src = "const makeToken = function () { log(Math.random()); };\nconst token2 = () => Math.random();\n";
        let (_p, idx) = index(Lang::JavaScript, src);
        let r = offset(src, "Math.random()");
        assert!(idx.context_names(r.start, r.end).is_empty());
        let s = src.rfind("Math.random()").unwrap();
        assert_eq!(idx.context_names(s, s + 13), vec!["token2".to_string()]);
    }

    #[test]
    fn symbols_are_qualified() {
        let src = "class Config:\n    def secret(self):\n        return 1\n";
        let (_p, idx) = index(Lang::Python, src);
        let r = offset(src, "return 1");
        assert_eq!(idx.symbol(r.start, r.end).unwrap(), "Config.secret");
        assert_eq!(
            idx.scope_names(r.start, r.end, Some(DefKind::Class)),
            vec!["Config".to_string()]
        );
        assert!(idx.symbol(0, 1).is_some());
        let (_p, idx) = index(Lang::Python, "x = 1\n");
        assert!(idx.symbol(0, 1).is_none());
    }

    #[test]
    fn decorators_belong_to_their_function() {
        let src = "@csrf_exempt\ndef view(request):\n    pass\n";
        let (_p, idx) = index(Lang::Python, src);
        assert_eq!(idx.symbol(1, 5).unwrap(), "view");
    }

    #[test]
    fn enclosing_names_walk_outward() {
        let src = "schema = Field(examples=[{\"username\": \"u\", \"password\": \"pw-123456\"}])\n";
        let (_p, idx) = index(Lang::Python, src);
        let r = offset(src, "\"pw-123456\"");
        assert_eq!(
            idx.enclosing_names(r.start, r.end),
            vec!["password", "examples", "schema"]
        );
        let src = "const s = { examples: [{ password: \"pw-123456\" }] };\n";
        let (_p, idx) = index(Lang::JavaScript, src);
        let r = offset(src, "\"pw-123456\"");
        assert_eq!(
            idx.enclosing_names(r.start, r.end),
            vec!["password", "examples", "s"]
        );
        assert!(idx.enclosing_names(0, 1).is_empty());
    }

    #[test]
    fn deep_nesting_is_bounded() {
        let nested = |n: usize| format!("x = {}1{}\n", "(".repeat(n), ")".repeat(n));
        let walk_was_cut = || {
            let rows = reading::take();
            rows.iter().any(|r| r.bound.starts_with("code nested"))
        };
        reading::start();
        let (p, idx) = index(Lang::Python, &nested(6000));
        assert!(idx.slots.len() <= 2);
        assert!(walk_was_cut(), "the index stops at the depth limit");
        let src = nested(6000);
        call_paths(p.root(), None, src.as_bytes(), Lang::Python, &idx);
        assert!(walk_was_cut(), "so does the list of calls");
        let (p, idx) = index(Lang::Python, &nested(4000));
        call_paths(p.root(), None, nested(4000).as_bytes(), Lang::Python, &idx);
        assert!(!walk_was_cut());
    }

    #[test]
    fn calls_past_the_limit_are_not_listed() {
        let calls = |n: usize| format!("{}last()\n", "f()\n".repeat(n));
        let paths = |src: &str| {
            let (p, idx) = index(Lang::Python, src);
            reading::start();
            let paths = call_paths(p.root(), None, src.as_bytes(), Lang::Python, &idx);
            (paths, reading::take().len())
        };
        assert_eq!(
            paths(&calls(MAX_CALLS - 1)),
            (vec!["f".to_string(), "last".to_string()], 0)
        );
        assert_eq!(paths(&calls(MAX_CALLS)), (vec!["f".to_string()], 1));
    }
}
