//! Per-file and per-unit evaluation state. Indexes are built lazily, at most once, and only when
//! a rule match needs them.

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashMap;
use std::ops::Range;
use std::rc::Rc;

use hunterkai_core::{ByteRange, Lang};
use hunterkai_parse::{Node, Parsed};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::bindings::Parameter;
use crate::development::{Machines, ModuleSigns};
use crate::index::{self, CallIndex, DefKind, SlotKind, UnitIndex};
use crate::labels::CallWords;
use crate::names::normalize_name;
use crate::nodes::NodeList;
use crate::predicates::Paths;
use crate::settings::{CaughtErrors, Checks, Condition, SettingAnswer};
use crate::syntax::{Resolved, named_children};
use crate::tables::Tables;
use crate::tokens::{Failure, Origin, TokenUse};
use crate::value_uses::{MAX_UNIT_WORK, NameIndex};

/// Most resolved paths remembered per unit; beyond it, paths are computed again each time.
const MAX_MEMO: usize = 1 << 20;

/// One parsed code unit of the file being checked.
pub(crate) struct UnitContext<'a> {
    pub parsed: &'a Parsed,
    pub src: &'a [u8],
    /// Every node of the unit, unless it is too large or nested too deep for that.
    nodes: Option<&'a NodeList>,
    index: OnceCell<UnitIndex>,
    calls: OnceCell<Vec<String>>,
    /// API paths already resolved, by node id: many rules test the same callee.
    resolved: RefCell<FxHashMap<usize, Option<Rc<Resolved>>>>,
    /// Where each name occurs, for the value-use predicates.
    names: OnceCell<NameIndex<'a>>,
    /// Parents already looked up, by node id, in a unit without a list of its nodes. Tree-sitter
    /// finds a parent by walking down from the root, and several predicates ask for the same ones.
    parents: RefCell<FxHashMap<usize, Option<Node<'a>>>>,
    /// Work the value-use predicates of this unit may still spend, all questions together.
    pub value_work: Cell<usize>,
    /// The value positions bound to each name, and the calls by name, for the setting
    /// predicates.
    slots: OnceCell<HashMap<String, Vec<Range<usize>>>>,
    call_index: OnceCell<CallIndex<'a>>,
    /// The functions under each of their normalised names, each with the name as written.
    functions: OnceCell<HashMap<String, Vec<(String, Node<'a>)>>>,
    /// What holds after the `if` statements of a block that leave it, by the block's node id:
    /// every place in the block asks for them.
    block_exits: RefCell<FxHashMap<usize, Rc<Vec<Condition<'a>>>>>,
    /// The calls that verify or sign a token, by the address of the library's entry in the
    /// catalog.
    token_calls: RefCell<FxHashMap<usize, Rc<TokenCalls<'a>>>>,
    /// The places that may refuse a text in place of a setting, by the address of the rule's
    /// question.
    refusing_checks: RefCell<FxHashMap<usize, Rc<Checks<'a>>>>,
    /// What the code shows about the token of a decoding call, by the address of the library and
    /// the call's node id: a rule asks for it once for each of its contexts.
    token_uses: Memo<TokenUse>,
    token_origins: Memo<Option<Origin>>,
    /// The fields that the parameters of a class's constructor declare, by the class's node id.
    declared_fields: RefCell<FxHashMap<usize, DeclaredFields<'a>>>,
    /// The entries of an object literal or a block of constants, by the node's id.
    tables: RefCell<FxHashMap<usize, Rc<Tables>>>,
    /// Which names the unit compares with a value.
    pub compared: RefCell<Compared>,
    /// The `if` statements of the module itself.
    module_checks: OnceCell<Vec<Node<'a>>>,
    /// What the module says about the settings in it.
    development_signs: OnceCell<ModuleSigns>,
    /// The addresses of other machines beside each other, by the node id of what holds them.
    machines: RefCell<FxHashMap<usize, Rc<Machines>>>,
    /// The words that the calls give their named arguments.
    argument_words: OnceCell<CallWords<'a>>,
    /// The names that stand where errors are caught.
    caught_errors: OnceCell<CaughtErrors<'a>>,
    /// Do all values of a dictionary have the form that a pattern describes?
    alike: Memo<bool>,
}

/// The answers about the names that a unit compares, by the address of the question's pattern and
/// the name, and the places read for them.
#[derive(Default)]
pub(crate) struct Compared {
    pub answers: FxHashMap<(usize, String), bool>,
    pub places: usize,
}

type DeclaredFields<'a> = Rc<HashMap<String, Parameter<'a>>>;

/// Answers to questions about a node of a unit and one of a rule file's tables, by the address
/// of the table and the node id. None for one that a work bound cut off.
type Memo<T> = RefCell<FxHashMap<(usize, usize), Option<T>>>;

/// The calls of one unit that verify or sign a token of one library.
#[derive(Default)]
pub(crate) struct TokenCalls<'a> {
    /// Those that verify one, in source order, each with the number of the library's entry it
    /// satisfies.
    pub verifying: Vec<(Node<'a>, usize)>,
    /// Those that sign one, by node id.
    pub signing: FxHashSet<usize>,
    /// A work bound decided whether some call verifies.
    pub bounded: bool,
    /// What becomes of a failure of these calls, by node id, as far as it was asked for.
    pub failures: RefCell<FxHashMap<usize, Failure>>,
}

impl<'a> UnitContext<'a> {
    pub(crate) fn new(parsed: &'a Parsed, src: &'a [u8]) -> UnitContext<'a> {
        UnitContext {
            parsed,
            src,
            nodes: parsed.nodes(),
            index: OnceCell::new(),
            calls: OnceCell::new(),
            resolved: RefCell::new(FxHashMap::default()),
            names: OnceCell::new(),
            parents: RefCell::new(FxHashMap::default()),
            value_work: Cell::new(MAX_UNIT_WORK),
            slots: OnceCell::new(),
            call_index: OnceCell::new(),
            functions: OnceCell::new(),
            block_exits: RefCell::new(FxHashMap::default()),
            token_calls: RefCell::new(FxHashMap::default()),
            refusing_checks: RefCell::new(FxHashMap::default()),
            token_uses: RefCell::new(FxHashMap::default()),
            token_origins: RefCell::new(FxHashMap::default()),
            declared_fields: RefCell::new(FxHashMap::default()),
            tables: RefCell::new(FxHashMap::default()),
            compared: RefCell::new(Compared::default()),
            module_checks: OnceCell::new(),
            development_signs: OnceCell::new(),
            machines: RefCell::new(FxHashMap::default()),
            argument_words: OnceCell::new(),
            caught_errors: OnceCell::new(),
            alike: Memo::default(),
        }
    }

    /// The same for a unit whose readers walk its tree.
    #[cfg(test)]
    pub(crate) fn without_nodes(parsed: &'a Parsed, src: &'a [u8]) -> UnitContext<'a> {
        UnitContext {
            nodes: None,
            ..UnitContext::new(parsed, src)
        }
    }

    pub(crate) fn lang(&self) -> Lang {
        self.parsed.lang
    }

    /// Every node of this unit as a list, or `None` when the readers of the tree walk it.
    pub(crate) fn nodes(&self) -> Option<&'a NodeList> {
        self.nodes
    }

    /// Build the indexes that tell where names stand and what is called, so that the limits
    /// reached on the way are noted now and not for the first question that needs them.
    pub(crate) fn build_indexes(&self) {
        self.index();
        self.call_index();
    }

    /// Imports, aliases, definitions and slots of this unit.
    pub(crate) fn index(&self) -> &UnitIndex {
        self.index.get_or_init(|| {
            UnitIndex::build(self.parsed.root(), self.nodes(), self.src, self.lang())
        })
    }

    /// Resolved paths of every call in this unit.
    pub(crate) fn calls(&self) -> &[String] {
        self.calls.get_or_init(|| {
            let (root, nodes) = (self.parsed.root(), self.nodes());
            index::call_paths(root, nodes, self.src, self.lang(), self.index())
        })
    }

    /// Where each name of this unit occurs (built on first use).
    pub(crate) fn names(&self) -> &NameIndex<'a> {
        self.names
            .get_or_init(|| NameIndex::build(self.parsed.root(), self.nodes(), self.src))
    }

    /// Where a value is bound to `name` (normalised): the ranges of the values assigned to it,
    /// or given under it as a key, a keyword argument or a default, in source order.
    pub(crate) fn slots_named(&self, name: &str) -> &[Range<usize>] {
        let slots = self.slots.get_or_init(|| {
            let mut out: HashMap<String, Vec<Range<usize>>> = HashMap::new();
            for slot in &self.index().slots {
                if slot.kind == SlotKind::Bind {
                    for n in &slot.names {
                        let ranges = out.entry(normalize_name(n)).or_default();
                        ranges.push(slot.start..slot.end);
                    }
                }
            }
            out
        });
        slots.get(name).map(Vec::as_slice).unwrap_or_default()
    }

    /// The functions, methods and accessors of this unit called `name` (normalised), in source
    /// order, each with the name as written.
    pub(crate) fn functions_named(&self, name: &str) -> &[(String, Node<'a>)] {
        let functions = self.functions.get_or_init(|| {
            let root = self.parsed.root();
            let mut out: HashMap<String, Vec<(String, Node<'a>)>> = HashMap::new();
            let defs = self.index().defs.iter();
            for def in defs.filter(|d| d.kind == DefKind::Function) {
                let Some(node) = root.named_descendant_for_byte_range(def.start, def.end) else {
                    continue;
                };
                let function = node.child_by_field_name("definition").unwrap_or(node);
                for name in &def.names {
                    let under = out.entry(normalize_name(name)).or_default();
                    under.push((name.clone(), function));
                }
            }
            out
        });
        functions.get(name).map(Vec::as_slice).unwrap_or_default()
    }

    pub(crate) fn call_index(&self) -> &CallIndex<'a> {
        self.call_index.get_or_init(|| {
            CallIndex::build(self.parsed.root(), self.nodes(), self.src, self.lang())
        })
    }

    /// The calls that take `name` (normalised) as text.
    pub(crate) fn calls_naming(&self, name: &str) -> &[Node<'a>] {
        let calls = self.call_index().naming.get(name);
        calls.map(Vec::as_slice).unwrap_or_default()
    }

    /// The calls whose callee's last name is `name`, as written.
    pub(crate) fn calls_to(&self, name: &str) -> &[Node<'a>] {
        let calls = self.call_index().to.get(name);
        calls.map(Vec::as_slice).unwrap_or_default()
    }

    /// The calls that begin in a range of the source and end in it, in source order.
    pub(crate) fn calls_within(&self, start: usize, end: usize) -> Vec<Node<'a>> {
        let all = &self.call_index().all;
        let first = all.partition_point(|c| c.start_byte() < start);
        let after = all.get(first..).unwrap_or_default().iter();
        after
            .take_while(|c| c.start_byte() < end)
            .filter(|c| c.end_byte() <= end)
            .copied()
            .collect()
    }

    /// The calls that verify or sign a token of the library at the address `library`, worked out
    /// by `find` the first time.
    pub(crate) fn token_calls(
        &self,
        library: usize,
        find: impl FnOnce(&[Node<'a>]) -> TokenCalls<'a>,
    ) -> Rc<TokenCalls<'a>> {
        if let Some(found) = self.token_calls.borrow().get(&library) {
            return Rc::clone(found);
        }
        let found = Rc::new(find(&self.call_index().all));
        self.token_calls
            .borrow_mut()
            .insert(library, Rc::clone(&found));
        found
    }

    /// The places that may refuse a text in place of a setting, as the question at the address
    /// `question` names them, looked for by `find` the first time.
    pub(crate) fn refusing_checks(
        &self,
        question: usize,
        find: impl FnOnce() -> Checks<'a>,
    ) -> Rc<Checks<'a>> {
        if let Some(found) = self.refusing_checks.borrow().get(&question) {
            return Rc::clone(found);
        }
        let found = Rc::new(find());
        self.refusing_checks
            .borrow_mut()
            .insert(question, Rc::clone(&found));
        found
    }

    /// What the code shows about the token that the call at `node` decodes with the library at
    /// the address `library`, worked out by `find` the first time.
    pub(crate) fn token_use(
        &self,
        library: usize,
        node: Node<'a>,
        find: impl FnOnce() -> Option<TokenUse>,
    ) -> Option<TokenUse> {
        remembered(&self.token_uses, (library, node.id()), find)
    }

    /// Where that token comes from, in the same way.
    pub(crate) fn token_origin(
        &self,
        library: usize,
        node: Node<'a>,
        find: impl FnOnce() -> Option<Option<Origin>>,
    ) -> Option<Option<Origin>> {
        remembered(&self.token_origins, (library, node.id()), find)
    }

    /// The conditions the `if` statements of a block leave behind, in source order, worked out
    /// by `read` the first time.
    pub(crate) fn block_exits(
        &self,
        block: usize,
        read: impl FnOnce() -> Vec<Condition<'a>>,
    ) -> Rc<Vec<Condition<'a>>> {
        if let Some(exits) = self.block_exits.borrow().get(&block) {
            return Rc::clone(exits);
        }
        let exits = Rc::new(read());
        self.block_exits
            .borrow_mut()
            .insert(block, Rc::clone(&exits));
        exits
    }

    /// The fields that the parameters of a class's constructor declare, read by `read` the first
    /// time. None when that was too much work for the question that asked.
    pub(crate) fn declared_fields(
        &self,
        class: usize,
        read: impl FnOnce() -> Option<HashMap<String, Parameter<'a>>>,
    ) -> Option<DeclaredFields<'a>> {
        if let Some(fields) = self.declared_fields.borrow().get(&class) {
            return Some(Rc::clone(fields));
        }
        let fields = Rc::new(read()?);
        self.declared_fields
            .borrow_mut()
            .insert(class, Rc::clone(&fields));
        Some(fields)
    }

    /// The entries of the object or block with the id `node`, read by `read` the first time.
    pub(crate) fn tables(&self, node: usize, read: impl FnOnce() -> Tables) -> Rc<Tables> {
        if let Some(tables) = self.tables.borrow().get(&node) {
            return Rc::clone(tables);
        }
        let tables = Rc::new(read());
        self.tables.borrow_mut().insert(node, Rc::clone(&tables));
        tables
    }

    /// The `if` statements that stand in the module itself, in no other statement.
    pub(crate) fn module_checks(&self) -> &[Node<'a>] {
        self.module_checks.get_or_init(|| {
            let mut statements = named_children(self.parsed.root());
            statements.retain(|s| s.kind() == "if_statement");
            statements
        })
    }

    /// What the module says about the settings in it, worked out by `find` the first time.
    pub(crate) fn development_signs(&self, find: impl FnOnce() -> ModuleSigns) -> &ModuleSigns {
        self.development_signs.get_or_init(find)
    }

    /// The words that the calls of the unit give their named arguments, read by `find` the first
    /// time.
    pub(crate) fn argument_words(&self, find: impl FnOnce() -> CallWords<'a>) -> &CallWords<'a> {
        self.argument_words.get_or_init(find)
    }

    /// Whether all values of the dictionary `node` have the form that the pattern at the address
    /// `form` describes, worked out by `find` the first time.
    pub(crate) fn values_alike(
        &self,
        form: usize,
        node: Node<'a>,
        find: impl FnOnce() -> bool,
    ) -> bool {
        remembered(&self.alike, (form, node.id()), || Some(find())).unwrap_or(false)
    }

    /// The names of the unit that stand where errors are caught, read the first time. `exits` are
    /// the functions, as written, that end a program, the same for every question.
    pub(crate) fn caught_errors(&self, exits: &[String]) -> &CaughtErrors<'a> {
        self.caught_errors
            .get_or_init(|| CaughtErrors::of(self, exits))
    }

    /// The addresses of other machines that the node `holder` holds, worked out by `find` the
    /// first time.
    pub(crate) fn machines_in(
        &self,
        holder: usize,
        find: impl FnOnce() -> Machines,
    ) -> Rc<Machines> {
        if let Some(found) = self.machines.borrow().get(&holder) {
            return Rc::clone(found);
        }
        let found = Rc::new(find());
        self.machines.borrow_mut().insert(holder, Rc::clone(&found));
        found
    }

    /// The parent of a node of this unit (memoised).
    pub(crate) fn parent(&self, node: Node<'a>) -> Option<Node<'a>> {
        if self.parsed.nodes().is_some() {
            return node.parent();
        }
        if let Some(p) = self.parents.borrow().get(&node.id()) {
            return *p;
        }
        let p = node.parent();
        let mut memo = self.parents.borrow_mut();
        if memo.len() < MAX_MEMO {
            memo.insert(node.id(), p);
        }
        p
    }

    /// The API path of an expression of this unit, through imports and aliases (memoised).
    pub(crate) fn resolve(&self, node: Node<'_>) -> Option<Rc<Resolved>> {
        if let Some(r) = self.resolved.borrow().get(&node.id()) {
            return r.clone();
        }
        let r = self
            .index()
            .resolver()
            .resolve_node(node, self.src, self.lang())
            .map(Rc::new);
        let mut memo = self.resolved.borrow_mut();
        if memo.len() < MAX_MEMO {
            memo.insert(node.id(), r.clone());
        }
        r
    }

    /// True when `start..end` touches a range the parser could not parse or cut off for depth.
    pub(crate) fn in_partial_region(&self, start: usize, end: usize) -> bool {
        let end = end.max(start + 1);
        overlaps_any(&self.parsed.error_ranges, start, end)
            || overlaps_any(&self.parsed.depth_cutoffs, start, end)
    }
}

fn remembered<T: Copy>(
    memo: &Memo<T>,
    key: (usize, usize),
    find: impl FnOnce() -> Option<T>,
) -> Option<T> {
    if let Some(known) = memo.borrow().get(&key) {
        return *known;
    }
    let found = find();
    memo.borrow_mut().insert(key, found);
    found
}

/// Does any of `ranges` overlap `start..end`? The ranges are sorted and merged (as
/// `hunterkai_parse` produces them), so the first range ending after `start` is the only candidate.
fn overlaps_any(ranges: &[ByteRange], start: usize, end: usize) -> bool {
    let i = ranges.partition_point(|r| (r.end as usize) <= start);
    ranges.get(i).is_some_and(|r| (r.start as usize) < end)
}

/// The file being checked.
pub(crate) struct FileContext<'a> {
    pub bytes: &'a [u8],
    pub units: Vec<UnitContext<'a>>,
    /// What other files give the settings this one reads.
    pub answers: &'a [SettingAnswer],
    /// The path of the file. Repository text.
    pub path: &'a str,
}

impl FileContext<'_> {
    /// Does any unit import a module matching one of the patterns?
    pub(crate) fn imports_any(&self, pats: &Paths) -> bool {
        self.units
            .iter()
            .any(|u| u.index().modules.iter().any(|m| pats.matches(m)))
    }

    /// Does any unit call something whose path matches one of the patterns?
    pub(crate) fn calls_any(&self, pats: &Paths) -> bool {
        self.units
            .iter()
            .any(|u| u.calls().iter().any(|c| pats.matches(c)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(start: u32, end: u32) -> ByteRange {
        ByteRange { start, end }
    }

    #[test]
    fn overlap_search() {
        let ranges = [r(10, 20), r(30, 40), r(50, 60)];
        assert!(!overlaps_any(&ranges, 0, 10));
        assert!(overlaps_any(&ranges, 0, 11));
        assert!(overlaps_any(&ranges, 19, 25));
        assert!(!overlaps_any(&ranges, 20, 30));
        assert!(overlaps_any(&ranges, 35, 36));
        assert!(overlaps_any(&ranges, 0, 100));
        assert!(!overlaps_any(&ranges, 60, 70));
        assert!(!overlaps_any(&[], 0, 100));
    }
}
