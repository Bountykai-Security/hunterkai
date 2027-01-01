//! The syntax tree of a unit as a list, and the nodes and cursors that read it.
//!
//! Every step through a tree-sitter tree is a call into C that looks at the hidden nodes between
//! the visible ones, adds up positions and asks the grammar's tables for names. The lowerers and
//! the misuse rules take many such steps for every node. So the tree is walked once after the
//! parse, and [`NodeList`] keeps its visible nodes in the order of that walk, each with its kind,
//! its field, its range, its parent and the place after its subtree. The next child, the parent or
//! the child in a field are then a few reads away.
//!
//! [`Node`] and [`TreeCursor`] have the methods of tree-sitter's types of the same names, with the
//! same results. They read the list; where a list cannot tell what tree-sitter would say, they ask
//! the tree:
//!
//! * for the fields of some nodes tree-sitter gives a comment or a node further down, so the tree
//!   is asked for all fields of such a node when the list is made ([`OddField`]);
//! * a unit with a node that has no text (one the parser made up to go on, for one) has no list,
//!   because tree-sitter passes over such nodes when it looks for parents and siblings;
//! * nor has a unit with more nodes than [`MAX_NODES`] or nested deeper than [`MAX_DEPTH`], so
//!   the list does not raise the memory that a file can make a worker use.
//!
//! The nodes of a unit all read its list or all read its tree.

use std::hash::{Hash, Hasher};
use std::ops::Range;
use std::sync::OnceLock;

use hunterkai_core::Lang;
use tree_sitter::{Language, Point, Tree};

#[cfg(test)]
mod tests;

/// Most nodes of a unit with a list (a bundle of half a megabyte, or thirty thousand lines of
/// code). The list then takes 16 MB; the trees of larger files take far more than that.
pub const MAX_NODES: usize = 1 << 19;
/// Deepest nesting of a unit with a list.
pub const MAX_DEPTH: usize = 2048;

/// The place of a node in the list.
pub type Place = u32;

/// What the list says of one node.
#[derive(Clone, Copy, Debug)]
struct Entry {
    /// tree-sitter's id of the node.
    id: usize,
    start: u32,
    end: u32,
    /// The line the node starts in.
    row: u32,
    /// The place of the parent; the root is its own.
    parent: Place,
    /// The place after the node's subtree.
    after: Place,
    kind: u16,
    /// The field of the parent that the node stands in, 0 for none, with the flags below.
    field: u16,
}

/// The node can stand anywhere, as a comment can, and so has no field.
const EXTRA: u16 = 1 << 15;
/// The node is a named one, not a token that the grammar writes as text.
const NAMED: u16 = 1 << 14;
/// The code of the node did not all parse.
const HAS_ERROR: u16 = 1 << 13;
/// The tree was asked for the fields of the node ([`OddField`]).
const ASKED: u16 = 1 << 12;
/// A child of the node stands in a field.
const HAS_FIELDS: u16 = 1 << 11;
const FLAGS: u16 = EXTRA | NAMED | HAS_ERROR | ASKED | HAS_FIELDS;

/// Children of one node that are read for a question before the tree is asked, which does not
/// look at every child of a long list.
const MOST_READ: usize = 64;

/// The kind of a node for code that did not parse.
const ERROR_KIND: u16 = u16::MAX;

/// What stands past the end of a list.
const NOTHING: Entry = Entry {
    id: 0,
    start: 0,
    end: 0,
    row: 0,
    parent: 0,
    after: Place::MAX,
    kind: 0,
    field: 0,
};

/// What tree-sitter gives for a field of a node when that is not the first child listed in the
/// field. The grammar can give a field to a hidden node, and then its first child has it, a comment
/// too. It can also show a hidden rule under the name of another one, and then the fields inside
/// it are those of the node around it as well.
///
/// Code that did not parse has no fields of its own, but the nodes in it can stand in some.
///
/// So the tree is asked for the fields of a node with a comment among its children, or with a node
/// whose kind is not that of its rule, and of one for code that did not parse.
#[derive(Clone, Copy, Debug)]
struct OddField {
    /// The node, and the field.
    of: (Place, u16),
    node: Option<Place>,
}

/// The names of a grammar's node kinds and fields.
struct Names {
    kinds: Vec<&'static str>,
    fields: Vec<&'static str>,
    /// The fields whose names have a length, by that length.
    by_length: Vec<Vec<(&'static str, u16)>>,
}

impl Names {
    fn of(lang: Lang) -> &'static Names {
        static PYTHON: OnceLock<(Language, OnceLock<Names>)> = OnceLock::new();
        static JAVASCRIPT: OnceLock<(Language, OnceLock<Names>)> = OnceLock::new();
        static TYPESCRIPT: OnceLock<(Language, OnceLock<Names>)> = OnceLock::new();
        static TSX: OnceLock<(Language, OnceLock<Names>)> = OnceLock::new();
        let grammar = match lang {
            Lang::Python => &PYTHON,
            Lang::JavaScript => &JAVASCRIPT,
            Lang::TypeScript => &TYPESCRIPT,
            Lang::Tsx => &TSX,
        };
        let (language, names) = grammar.get_or_init(|| (crate::language(lang), OnceLock::new()));
        names.get_or_init(|| Names::read(language))
    }

    fn read(language: &'static Language) -> Names {
        let numbers = |count: usize| 0..u16::try_from(count).unwrap_or(u16::MAX);
        let kinds = numbers(language.node_kind_count());
        // Field 0 is none.
        let fields: Vec<&'static str> = numbers(language.field_count() + 1)
            .map(|id| language.field_name_for_id(id).unwrap_or_default())
            .collect();
        let mut by_length: Vec<Vec<(&'static str, u16)>> = Vec::new();
        for (id, name) in (0u16..).zip(&fields).skip(1) {
            if by_length.len() <= name.len() {
                by_length.resize(name.len() + 1, Vec::new());
            }
            if let Some(same) = by_length.get_mut(name.len()) {
                same.push((name, id));
            }
        }
        Names {
            kinds: kinds
                .map(|id| language.node_kind_for_id(id).unwrap_or_default())
                .collect(),
            fields,
            by_length,
        }
    }

    fn kind(&self, id: u16) -> &'static str {
        match self.kinds.get(usize::from(id)) {
            Some(name) => name,
            None if id == ERROR_KIND => "ERROR",
            None => "",
        }
    }

    fn field(&self, id: u16) -> Option<&'static str> {
        (id != 0).then(|| self.fields.get(usize::from(id)).copied())?
    }

    /// The number of a field.
    fn field_id(&self, name: &str) -> Option<u16> {
        let same = self.by_length.get(name.len())?;
        same.iter().find(|(n, _)| *n == name).map(|(_, id)| *id)
    }
}

/// Every visible node of one unit, in the order a walk of the tree meets them.
pub struct NodeList {
    lang: Lang,
    tree: Tree,
    names: &'static Names,
    entries: Vec<Entry>,
    /// Sorted by node and field.
    odd_fields: Vec<OddField>,
    /// Where the lines of the unit start, from the one it starts in.
    lines: Vec<u32>,
    /// The number of that line.
    first_row: u32,
}

/// The tree of a unit, with the list of its nodes when it has one.
pub(crate) enum Syntax {
    Listed(NodeList),
    Tree(Tree),
}

impl Syntax {
    /// The tree of the code between the two points of `unit`, listed where it can be.
    pub(crate) fn of(
        tree: Tree,
        lang: Lang,
        source: &[u8],
        unit: Range<usize>,
        at: Point,
    ) -> Syntax {
        let names = Names::of(lang);
        let Some(Listed {
            entries,
            odd_fields,
            lines,
            first_row,
        }) = Listed::of(&tree, names, source, unit, at)
        else {
            return Syntax::Tree(tree);
        };
        Syntax::Listed(NodeList {
            lang,
            tree,
            names,
            entries,
            odd_fields,
            lines,
            first_row,
        })
    }

    /// A tree without a list: for one so small that a list does not pay.
    pub(crate) fn unlisted(tree: Tree) -> Syntax {
        Syntax::Tree(tree)
    }

    pub(crate) fn root(&self) -> Node<'_> {
        Node(match self {
            Syntax::Listed(list) => Of::List(list, 0),
            Syntax::Tree(tree) => Of::Tree(tree.root_node()),
        })
    }

    pub(crate) fn tree(&self) -> &Tree {
        match self {
            Syntax::Listed(list) => &list.tree,
            Syntax::Tree(tree) => tree,
        }
    }

    pub(crate) fn list(&self) -> Option<&NodeList> {
        match self {
            Syntax::Listed(list) => Some(list),
            Syntax::Tree(_) => None,
        }
    }

    /// The node that tree-sitter gave for this tree.
    pub(crate) fn node<'t>(&'t self, node: tree_sitter::Node<'t>) -> Option<Node<'t>> {
        match self {
            Syntax::Listed(list) => list.found(Some(node)),
            Syntax::Tree(_) => Some(Node(Of::Tree(node))),
        }
    }
}

/// What a list of nodes is made of.
struct Listed {
    entries: Vec<Entry>,
    odd_fields: Vec<OddField>,
    lines: Vec<u32>,
    first_row: u32,
}

impl Listed {
    /// The nodes of a tree, or `None` for a tree that has no list. `at` is the point where `unit`
    /// starts.
    fn of(
        tree: &Tree,
        names: &Names,
        source: &[u8],
        unit: Range<usize>,
        at: Point,
    ) -> Option<Listed> {
        let root = tree.root_node();
        let count = root.descendant_count();
        if count > MAX_NODES || u32::try_from(source.len()).is_err() {
            return None;
        }
        let first_line = u32::try_from(unit.start.checked_sub(at.column)?).ok()?;
        let mut lines = vec![first_line];
        for (i, byte) in source.get(unit.clone())?.iter().enumerate() {
            if *byte == b'\n' {
                lines.push(u32::try_from(unit.start + i + 1).ok()?);
            }
        }
        let has_error = root.has_error();
        let mut entries: Vec<Entry> = Vec::with_capacity(count);
        let mut odd_fields: Vec<OddField> = Vec::new();
        let mut parents: Vec<Place> = Vec::new();
        let mut last_start = 0;
        let mut cursor = root.walk();
        loop {
            let node = cursor.node();
            let place = Place::try_from(entries.len()).ok()?;
            let (start, end) = (node.start_byte(), node.end_byte());
            let point = node.start_position();
            // Every byte counts for one column, and only a line feed ends a line.
            let line = lines.get(point.row.checked_sub(at.row)?)?;
            let is_empty = end <= start && place != 0;
            let in_line = start.checked_sub(point.column) == Some(*line as usize);
            if is_empty || start < last_start || !in_line {
                return None;
            }
            last_start = start;
            let mut field = match cursor.field_id() {
                Some(field) if field.get() & FLAGS == 0 => field.get(),
                Some(_) => return None,
                None if node.is_extra() => EXTRA,
                None => 0,
            };
            let parent = parents.last().copied().unwrap_or(0);
            if field != 0
                && let Some(parent) = entries.get_mut(parent as usize)
            {
                parent.field |= if field == EXTRA { ASKED } else { HAS_FIELDS };
            }
            if node.is_named() {
                field |= NAMED;
            }
            if has_error && node.has_error() {
                field |= HAS_ERROR;
            }
            if node.kind_id() == ERROR_KIND {
                field |= ASKED;
            }
            entries.push(Entry {
                id: node.id(),
                start: u32::try_from(start).ok()?,
                end: u32::try_from(end).ok()?,
                row: u32::try_from(point.row).ok()?,
                parent,
                after: place + 1,
                kind: node.kind_id(),
                field,
            });
            if cursor.goto_first_child() {
                if parents.len() >= MAX_DEPTH {
                    return None;
                }
                if node.grammar_id() != node.kind_id()
                    && let Some(parent) = entries.get_mut(parent as usize)
                {
                    parent.field |= ASKED;
                }
                parents.push(place);
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    odd_fields.sort_unstable_by_key(|odd| odd.of);
                    return Some(Listed {
                        entries,
                        odd_fields,
                        lines,
                        first_row: u32::try_from(at.row).ok()?,
                    });
                }
                let after = Place::try_from(entries.len()).ok()?;
                let left = parents.pop()?;
                let entry = entries.get_mut(left as usize)?;
                entry.after = after;
                if entry.field & ASKED != 0 {
                    find_odd_fields(cursor.node(), left, names, &entries, &mut odd_fields)?;
                }
            }
        }
    }
}

/// Ask the tree for every field of the node at `at`, which is `node` in the tree, and keep the
/// answers that the list does not give.
fn find_odd_fields(
    node: tree_sitter::Node<'_>,
    at: Place,
    names: &Names,
    entries: &[Entry],
    out: &mut Vec<OddField>,
) -> Option<()> {
    let children = || {
        let end = entries.get(at as usize).map_or(0, |e| e.after);
        let mut next = at + 1;
        std::iter::from_fn(move || {
            let entry = (next < end).then(|| entries.get(next as usize))??;
            let child = next;
            next = entry.after;
            Some((child, entry))
        })
    };
    // The first child in each field.
    let mut listed: Vec<(u16, Place)> = Vec::new();
    for (child, entry) in children() {
        let field = entry.field & !FLAGS;
        if field != 0 && !listed.iter().any(|(f, _)| *f == field) {
            listed.push((field, child));
        }
    }
    for field in (1..names.fields.len()).filter_map(|id| u16::try_from(id).ok()) {
        let told = match node.child_by_field_id(field) {
            Some(told) => Some(place_of(entries, told)?),
            None => None,
        };
        let first = listed.iter().find(|(f, _)| *f == field).map(|(_, c)| *c);
        if told != first {
            out.push(OddField {
                of: (at, field),
                node: told,
            });
        }
    }
    Some(())
}

/// The place of one of tree-sitter's nodes.
fn place_of(entries: &[Entry], node: tree_sitter::Node<'_>) -> Option<Place> {
    let start = u32::try_from(node.start_byte()).ok()?;
    let from = entries.partition_point(|e| e.start < start);
    // Only a node and those around it start at one byte.
    let same_start = entries.get(from..)?.iter();
    let mut same_start = same_start.take_while(|e| e.start == start);
    let at = from + same_start.position(|e| e.id == node.id())?;
    Place::try_from(at).ok()
}

impl NodeList {
    fn entry(&self, at: Place) -> &Entry {
        self.entries.get(at as usize).unwrap_or(&NOTHING)
    }

    pub fn lang(&self) -> Lang {
        self.lang
    }

    /// How many nodes there are.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> Place {
        // No longer than MAX_NODES.
        Place::try_from(self.entries.len()).unwrap_or(Place::MAX)
    }

    /// The node at `at`, `None` past the end.
    pub fn node(&self, at: Place) -> Option<Node<'_>> {
        (at < self.len()).then_some(Node(Of::List(self, at)))
    }

    /// The kind of a node, 0 (the end of the input, which no node of a tree is) past the end.
    pub fn kind(&self, at: Place) -> u16 {
        self.entry(at).kind
    }

    /// The field a node stands in, 0 for none.
    pub fn field(&self, at: Place) -> u16 {
        self.entry(at).field & !FLAGS
    }

    /// The name of that field.
    pub fn field_name(&self, at: Place) -> Option<&'static str> {
        self.names.field(self.field(at))
    }

    /// Can the node stand anywhere, as a comment can?
    pub fn is_extra(&self, at: Place) -> bool {
        self.entry(at).field & EXTRA != 0
    }

    /// Does the node stand for code that did not parse?
    pub fn is_error(&self, at: Place) -> bool {
        self.kind(at) == ERROR_KIND
    }

    /// Is the node a named one, not a token that the grammar writes as text?
    pub fn is_named(&self, at: Place) -> bool {
        self.entry(at).field & NAMED != 0
    }

    /// The parent of a node, `None` for the root.
    pub fn parent(&self, at: Place) -> Option<Place> {
        (at != 0 && at < self.len()).then(|| self.entry(at).parent)
    }

    /// The place after a node's subtree.
    pub fn end(&self, at: Place) -> Place {
        self.entry(at).after
    }

    /// The children of `at` from the place `from` on, which is that of a child or the end.
    pub fn children_from(&self, at: Place, from: Place) -> impl Iterator<Item = Place> + '_ {
        let end = self.end(at).min(self.len());
        let mut next = from;
        std::iter::from_fn(move || {
            (next < end).then(|| {
                let child = next;
                next = self.end(child);
                child
            })
        })
    }

    fn children(&self, at: Place) -> impl Iterator<Item = Place> + '_ {
        self.children_from(at, at.saturating_add(1))
    }

    /// tree-sitter's node.
    pub fn in_tree(&self, at: Place) -> tree_sitter::Node<'_> {
        if at == 0 {
            return self.tree.root_node();
        }
        // The cursor counts the visible nodes as the list does.
        let mut cursor = self.tree.walk();
        cursor.goto_descendant(at as usize);
        cursor.node()
    }

    fn found(&self, node: Option<tree_sitter::Node<'_>>) -> Option<Node<'_>> {
        Some(Node(Of::List(self, place_of(&self.entries, node?)?)))
    }

    fn child_in_field(&self, at: Place, field: u16) -> Option<Node<'_>> {
        let flags = self.entry(at).field;
        if flags & ASKED != 0
            && let Ok(i) = self
                .odd_fields
                .binary_search_by_key(&(at, field), |odd| odd.of)
        {
            let node = self.odd_fields.get(i)?.node?;
            return Some(Node(Of::List(self, node)));
        }
        if flags & HAS_FIELDS == 0 {
            return None;
        }
        for child in self.children(at).take(MOST_READ) {
            if self.field(child) == field {
                return Some(Node(Of::List(self, child)));
            }
        }
        self.children(at).nth(MOST_READ)?;
        self.found(self.in_tree(at).child_by_field_id(field))
    }

    /// How many children a node has, all or the named ones.
    fn count(&self, at: Place, named: bool) -> usize {
        let mut children = self.children(at);
        let read = children.by_ref().take(MOST_READ);
        let few = read.filter(|&c| !named || self.is_named(c)).count();
        if children.next().is_none() {
            return few;
        }
        let node = self.in_tree(at);
        if named {
            node.named_child_count()
        } else {
            node.child_count() as usize
        }
    }

    /// The child of the same parent before a node.
    fn before(&self, at: Place) -> Option<Place> {
        let parent = self.parent(at)?;
        // The node listed before is the parent, or the last one in the child before.
        let mut before = at.checked_sub(1)?;
        if before == parent {
            return None;
        }
        while self.entry(before).parent != parent {
            before = self.entry(before).parent;
        }
        Some(before)
    }

    fn point(&self, byte: u32) -> Point {
        let line = self.lines.partition_point(|start| *start <= byte).max(1) - 1;
        self.point_in(line, byte)
    }

    fn point_in(&self, line: usize, byte: u32) -> Point {
        let start = self.lines.get(line).copied().unwrap_or(0);
        Point {
            row: self.first_row as usize + line,
            column: byte.saturating_sub(start) as usize,
        }
    }
}

/// A node of a unit's syntax tree.
#[derive(Clone, Copy)]
pub struct Node<'t>(Of<'t>);

#[derive(Clone, Copy)]
enum Of<'t> {
    List(&'t NodeList, Place),
    Tree(tree_sitter::Node<'t>),
}

impl<'t> Node<'t> {
    /// A number that no other node of the tree has.
    pub fn id(&self) -> usize {
        match self.0 {
            Of::List(list, at) => list.entry(at).id,
            Of::Tree(node) => node.id(),
        }
    }

    /// The number of the node's kind.
    pub fn kind_id(&self) -> u16 {
        match self.0 {
            Of::List(list, at) => list.kind(at),
            Of::Tree(node) => node.kind_id(),
        }
    }

    /// The name of the node's kind.
    pub fn kind(&self) -> &'t str {
        match self.0 {
            Of::List(list, at) => list.names.kind(list.kind(at)),
            Of::Tree(node) => node.kind(),
        }
    }

    /// Is the node a named one, not a token that the grammar writes as text?
    pub fn is_named(&self) -> bool {
        match self.0 {
            Of::List(list, at) => list.is_named(at),
            Of::Tree(node) => node.is_named(),
        }
    }

    /// Can the node stand anywhere, as a comment can?
    pub fn is_extra(&self) -> bool {
        match self.0 {
            Of::List(list, at) => list.is_extra(at),
            Of::Tree(node) => node.is_extra(),
        }
    }

    /// Did some of the node's code not parse?
    pub fn has_error(&self) -> bool {
        match self.0 {
            Of::List(list, at) => list.entry(at).field & HAS_ERROR != 0,
            Of::Tree(node) => node.has_error(),
        }
    }

    /// Does the node stand for code that did not parse?
    pub fn is_error(&self) -> bool {
        match self.0 {
            Of::List(list, at) => list.is_error(at),
            Of::Tree(node) => node.is_error(),
        }
    }

    /// Did the parser make the node up to go on?
    pub fn is_missing(&self) -> bool {
        match self.0 {
            // Such a node has no text.
            Of::List(..) => false,
            Of::Tree(node) => node.is_missing(),
        }
    }

    pub fn start_byte(&self) -> usize {
        match self.0 {
            Of::List(list, at) => list.entry(at).start as usize,
            Of::Tree(node) => node.start_byte(),
        }
    }

    pub fn end_byte(&self) -> usize {
        match self.0 {
            Of::List(list, at) => list.entry(at).end as usize,
            Of::Tree(node) => node.end_byte(),
        }
    }

    pub fn byte_range(&self) -> Range<usize> {
        self.start_byte()..self.end_byte()
    }

    /// The line and the column where the node starts, both from 0, the column in bytes.
    pub fn start_position(&self) -> Point {
        match self.0 {
            Of::List(list, at) => {
                let entry = list.entry(at);
                let line = entry.row.saturating_sub(list.first_row);
                list.point_in(line as usize, entry.start)
            }
            Of::Tree(node) => node.start_position(),
        }
    }

    /// The line and the column where the node ends, both from 0, the column in bytes.
    pub fn end_position(&self) -> Point {
        match self.0 {
            Of::List(list, at) => {
                let entry = list.entry(at);
                let line = entry.row.saturating_sub(list.first_row) as usize;
                // Most nodes end in the line they start in.
                match list.lines.get(line + 1) {
                    Some(next) if *next <= entry.end => list.point(entry.end),
                    _ => list.point_in(line, entry.end),
                }
            }
            Of::Tree(node) => node.end_position(),
        }
    }

    /// The child of this number, from 0.
    pub fn child(&self, i: u32) -> Option<Node<'t>> {
        match self.0 {
            Of::List(list, at) => {
                let child = list.children(at).nth(i as usize)?;
                Some(Node(Of::List(list, child)))
            }
            Of::Tree(node) => node.child(i).map(|n| Node(Of::Tree(n))),
        }
    }

    pub fn child_count(&self) -> usize {
        match self.0 {
            Of::List(list, at) => list.count(at, false),
            Of::Tree(node) => node.child_count() as usize,
        }
    }

    /// The named child of this number, from 0.
    pub fn named_child(&self, i: u32) -> Option<Node<'t>> {
        match self.0 {
            Of::List(list, at) => {
                let mut named = list.children(at).filter(|&c| list.is_named(c));
                Some(Node(Of::List(list, named.nth(i as usize)?)))
            }
            Of::Tree(node) => node.named_child(i).map(|n| Node(Of::Tree(n))),
        }
    }

    pub fn named_child_count(&self) -> usize {
        match self.0 {
            Of::List(list, at) => list.count(at, true),
            Of::Tree(node) => node.named_child_count(),
        }
    }

    /// The first child in a field.
    pub fn child_by_field_name(&self, field: &str) -> Option<Node<'t>> {
        match self.0 {
            Of::List(list, at) => list.child_in_field(at, list.names.field_id(field)?),
            Of::Tree(node) => node.child_by_field_name(field).map(|n| Node(Of::Tree(n))),
        }
    }

    /// The children, read with `cursor`.
    pub fn children<'c>(
        &self,
        cursor: &'c mut TreeCursor<'t>,
    ) -> impl Iterator<Item = Node<'t>> + 'c {
        cursor.reset(*self);
        let mut more = cursor.goto_first_child();
        std::iter::from_fn(move || {
            more.then(|| {
                let child = cursor.node();
                more = cursor.goto_next_sibling();
                child
            })
        })
    }

    /// The named children, read with `cursor`.
    pub fn named_children<'c>(
        &self,
        cursor: &'c mut TreeCursor<'t>,
    ) -> impl Iterator<Item = Node<'t>> + 'c {
        self.children(cursor).filter(Node::is_named)
    }

    /// The children in a field, read with `cursor`.
    pub fn children_by_field_name<'c>(
        &self,
        field: &str,
        cursor: &'c mut TreeCursor<'t>,
    ) -> impl Iterator<Item = Node<'t>> + 'c {
        cursor.reset(*self);
        let field = match self.0 {
            Of::List(list, _) => list.names.field_id(field),
            Of::Tree(node) => node.language().field_id_for_name(field).map(|id| id.get()),
        };
        let mut more = field.is_some() && cursor.goto_first_child();
        std::iter::from_fn(move || {
            while more {
                let found = (cursor.field_id() == field).then(|| cursor.node());
                more = cursor.goto_next_sibling();
                if found.is_some() {
                    return found;
                }
            }
            None
        })
    }

    pub fn parent(&self) -> Option<Node<'t>> {
        match self.0 {
            Of::List(list, at) => list.parent(at).map(|up| Node(Of::List(list, up))),
            Of::Tree(node) => node.parent().map(|n| Node(Of::Tree(n))),
        }
    }

    /// The named child of the same parent before this one.
    pub fn prev_named_sibling(&self) -> Option<Node<'t>> {
        match self.0 {
            Of::List(list, at) => {
                let mut before = std::iter::successors(list.before(at), |&b| list.before(b));
                let named = before.find(|&b| list.is_named(b))?;
                Some(Node(Of::List(list, named)))
            }
            Of::Tree(node) => node.prev_named_sibling().map(|n| Node(Of::Tree(n))),
        }
    }

    /// The smallest node inside this one that holds a range of bytes.
    pub fn descendant_for_byte_range(&self, start: usize, end: usize) -> Option<Node<'t>> {
        match self.0 {
            Of::List(list, at) => {
                list.found(list.in_tree(at).descendant_for_byte_range(start, end))
            }
            Of::Tree(node) => {
                let found = node.descendant_for_byte_range(start, end);
                found.map(|n| Node(Of::Tree(n)))
            }
        }
    }

    /// The smallest named node inside this one that holds a range of bytes.
    pub fn named_descendant_for_byte_range(&self, start: usize, end: usize) -> Option<Node<'t>> {
        match self.0 {
            Of::List(list, at) => {
                list.found(list.in_tree(at).named_descendant_for_byte_range(start, end))
            }
            Of::Tree(node) => {
                let found = node.named_descendant_for_byte_range(start, end);
                found.map(|n| Node(Of::Tree(n)))
            }
        }
    }

    /// A cursor that starts at this node and stays inside it.
    pub fn walk(&self) -> TreeCursor<'t> {
        TreeCursor(match self.0 {
            Of::List(list, at) => Walk::List { list, top: at, at },
            Of::Tree(node) => Walk::Tree(node.walk()),
        })
    }
}

impl PartialEq for Node<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.id() == other.id()
    }
}

impl Eq for Node<'_> {}

impl Hash for Node<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id().hash(state);
    }
}

impl std::fmt::Debug for Node<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (start, end) = (self.start_position(), self.end_position());
        write!(f, "{{Node {} {start} - {end}}}", self.kind())
    }
}

/// Walks the nodes below one node.
pub struct TreeCursor<'t>(Walk<'t>);

enum Walk<'t> {
    List {
        list: &'t NodeList,
        /// The node the cursor started at.
        top: Place,
        at: Place,
    },
    Tree(tree_sitter::TreeCursor<'t>),
}

impl<'t> TreeCursor<'t> {
    pub fn node(&self) -> Node<'t> {
        Node(match &self.0 {
            Walk::List { list, at, .. } => Of::List(list, *at),
            Walk::Tree(cursor) => Of::Tree(cursor.node()),
        })
    }

    /// The number of the field the node stands in. The node the cursor started at has none.
    pub fn field_id(&self) -> Option<u16> {
        match &self.0 {
            Walk::List { list, top, at } => {
                let field = if at == top { 0 } else { list.field(*at) };
                (field != 0).then_some(field)
            }
            Walk::Tree(cursor) => cursor.field_id().map(|id| id.get()),
        }
    }

    /// The name of that field.
    pub fn field_name(&self) -> Option<&'t str> {
        match &self.0 {
            Walk::List { list, .. } => list.names.field(self.field_id()?),
            Walk::Tree(cursor) => cursor.field_name(),
        }
    }

    pub fn goto_first_child(&mut self) -> bool {
        match &mut self.0 {
            Walk::List { list, at, .. } => {
                let has_children = list.end(*at) > *at + 1;
                *at += u32::from(has_children);
                has_children
            }
            Walk::Tree(cursor) => cursor.goto_first_child(),
        }
    }

    pub fn goto_next_sibling(&mut self) -> bool {
        match &mut self.0 {
            Walk::List { list, top, at } => {
                let entry = list.entry(*at);
                let has_next = at != top && entry.after < list.end(entry.parent);
                if has_next {
                    *at = entry.after;
                }
                has_next
            }
            Walk::Tree(cursor) => cursor.goto_next_sibling(),
        }
    }

    /// False at the node the cursor started at.
    pub fn goto_parent(&mut self) -> bool {
        match &mut self.0 {
            Walk::List { list, top, at } => {
                let is_below = at != top;
                if is_below {
                    *at = list.entry(*at).parent;
                }
                is_below
            }
            Walk::Tree(cursor) => cursor.goto_parent(),
        }
    }

    /// Start again at `node`.
    pub fn reset(&mut self, node: Node<'t>) {
        match (&mut self.0, node.0) {
            (Walk::Tree(cursor), Of::Tree(node)) => cursor.reset(node),
            (walk, _) => *walk = node.walk().0,
        }
    }
}
