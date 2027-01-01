//! Matching the code rules' patterns over a unit's [`NodeList`].
//!
//! The rules write their patterns as tree-sitter queries. tree-sitter's own cursor runs any query,
//! at a cost for every node of the tree and every pattern that waits there. The rules use a small
//! part of the query language: nodes with their kinds, fields, first children (`.`) and captures,
//! a choice of kinds that have nothing below them, and tests on a capture's text. For that part,
//! [`Patterns`] finds the same matches in the same order from the list alone: most nodes start no
//! pattern, which their kind tells.
//!
//! Where the two could differ, [`Patterns::matches`] gives none, and the caller runs tree-sitter's
//! cursor:
//!
//! * a unit without a list;
//! * a comment that tree-sitter takes for the node of a field ([`Fields`]);
//! * a second node that fits a part of a pattern whose captures cannot tell the two apart, of
//!   which tree-sitter drops one, or that stands in a choice of kinds with parts after it, which
//!   tree-sitter orders by kind;
//! * code nested so deep that tree-sitter's cursor could run out of states and give up on some
//!   (then its limit has a capped row), and more matches or work than is done here for one unit.
//!
//! A pattern written in any other way has no such form ([`Patterns::read`] gives none), and then
//! the grammar's rules all run on the cursor.

use hunterkai_core::Lang;
use regex::bytes::Regex;
use rustc_hash::FxHashMap;
use tree_sitter::{Language, Query, QueryCursor, StreamingIterator};

use crate::nodes::{NodeList, Place};

#[cfg(test)]
mod tests;

/// Most matches kept for one unit.
const MAX_MATCHES: usize = 1 << 17;
/// Most nodes a pattern names.
const MAX_STEPS: usize = 32;
/// Most looks at a node for each node of a unit. Patterns look at a node once from each of the
/// few nodes above it that they start at.
const MAX_LOOKS_PER_NODE: usize = 64;
/// How many of these looks one node costs that tree-sitter's cursor reads ([`Fields`]).
const LOOKS_OF_THE_CURSOR: usize = 32;

/// Which nodes fit a step.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Fits {
    /// `(_)`: any named node.
    Named,
    /// Nodes of these kinds.
    Kinds(Vec<u16>),
}

/// One node of a pattern.
#[derive(Clone, Debug)]
struct Step {
    fits: Fits,
    /// The field it stands in, 0 for any place.
    field: u16,
    /// A `.` stands before it: no named node may stand between it and the one before.
    immediate: bool,
    /// The step of its parent, and of the sibling before it. The root's parent is itself.
    parent: usize,
    before: Option<usize>,
    /// Parts of the pattern follow after this node's subtree.
    has_more_after: bool,
    /// This node or one below it is captured.
    holds_capture: bool,
    captures: Vec<usize>,
}

impl Step {
    /// How many states tree-sitter's cursor keeps for one state that waits for this step: one for
    /// each kind, and as many again while they are copied.
    fn states(&self) -> usize {
        match &self.fits {
            Fits::Named => 2,
            Fits::Kinds(kinds) => 2 * kinds.len(),
        }
    }

    /// Can a second node fit this step for the same start, each with its own matches?
    fn takes_a_second_node(&self) -> bool {
        if self.has_more_after {
            // The first state still waits when the second comes, and the captures tell them apart.
            !self.captures.is_empty()
                && !matches!(&self.fits, Fits::Kinds(kinds) if kinds.len() > 1)
        } else {
            self.holds_capture
        }
    }
}

/// A test on the text of a capture.
#[derive(Clone, Debug)]
enum TextTest {
    Is(usize, String),
    Matches(usize, Regex),
}

/// One pattern, its nodes in the order a walk of the tree meets them.
#[derive(Clone, Debug)]
struct Pattern {
    steps: Vec<Step>,
    tests: Vec<TextTest>,
}

/// The patterns of a grammar.
#[derive(Debug, Default)]
pub(crate) struct Patterns {
    list: Vec<Pattern>,
    /// The names of the captures, by number.
    names: Vec<String>,
    /// The patterns that start at a node of a kind, in their order.
    by_kind: FxHashMap<u16, Vec<usize>>,
    /// Which kinds start one, by number: most start none.
    starts: Vec<bool>,
    fields: Option<Fields>,
}

/// Which children tree-sitter's cursor takes for the nodes of a field.
///
/// A grammar can give a field to a hidden node, one that the tree does not show. The cursor then
/// takes a comment inside the hidden node for the field's node, and looks no further after the
/// first of several nodes in it, neither of which the list tells. So where a pattern asks for a
/// field among children with a comment, or with several nodes in the field, the cursor is asked,
/// with a query for the field alone.
#[derive(Debug)]
struct Fields {
    /// One pattern for each field that the patterns ask for: `(_ field: _ @node)`.
    query: Query,
    /// The field of each.
    fields: Vec<u16>,
}

impl Fields {
    fn of(language: &Language, patterns: &[Pattern]) -> Option<Fields> {
        let mut fields: Vec<u16> = Vec::new();
        let steps = patterns.iter().flat_map(|p| &p.steps);
        for field in steps.map(|s| s.field).filter(|f| *f != 0) {
            if !fields.contains(&field) {
                fields.push(field);
            }
        }
        let mut text = String::new();
        for &field in &fields {
            let name = language.field_name_for_id(field)?;
            text.push_str(&format!("(_ {name}: _ @node)\n"));
        }
        let query = Query::new(language, &text).ok()?;
        (query.pattern_count() == fields.len()).then_some(Fields { query, fields })
    }

    /// Are the children of `parent` that the cursor takes for the nodes of `field` those the list
    /// has in that field?
    fn are_as_listed(&self, nodes: &NodeList, src: &[u8], parent: Place, field: u16) -> bool {
        let children = nodes.children_from(parent, parent + 1);
        let mut listed = children.filter(|&c| nodes.field(c) == field);
        let mut cursor = QueryCursor::new();
        cursor.set_max_start_depth(Some(0));
        let mut taken = cursor.matches(&self.query, nodes.in_tree(parent), src);
        while let Some(m) = taken.next() {
            if self.fields.get(m.pattern_index) != Some(&field) {
                continue;
            }
            let taken = m.captures().first().map(|c| c.node);
            let as_listed = taken
                .zip(listed.next())
                .is_some_and(|(taken, at)| nodes.node(at).is_some_and(|n| n.id() == taken.id()));
            if !as_listed {
                return false;
            }
        }
        listed.next().is_none()
    }
}

/// The matches of a unit, in the order tree-sitter's cursor gives them.
#[derive(Debug, Default)]
pub(crate) struct Matches {
    found: Vec<Match>,
    captures: Vec<(usize, Place)>,
}

/// One match: the order it comes in, and where its captures stand.
#[derive(Clone, Copy, Debug)]
struct Match {
    /// The node that completes it.
    last: Place,
    /// How deep the node is that it starts at.
    depth: u32,
    pattern: usize,
    from: usize,
    to: usize,
}

impl Matches {
    /// Each match: its pattern, and its captures by number, in the pattern's order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (usize, &[(usize, Place)])> {
        self.found.iter().map(|m| {
            let captures = self.captures.get(m.from..m.to).unwrap_or_default();
            (m.pattern, captures)
        })
    }
}

/// The unit is one for tree-sitter's cursor.
struct NotHere;

impl Patterns {
    /// Read the patterns of a grammar. `None` when one is written in a way this reader does not
    /// know.
    pub(crate) fn read(lang: Lang, texts: &[String]) -> Option<Patterns> {
        let language = hunterkai_parse::language(lang);
        let mut out = Patterns {
            starts: vec![false; language.node_kind_count()],
            ..Patterns::default()
        };
        for text in texts {
            let mut reader = Reader {
                text: text.as_bytes(),
                at: 0,
                language: &language,
                names: &mut out.names,
                steps: Vec::new(),
                tests: Vec::new(),
            };
            let pattern = reader.pattern()?;
            let index = out.list.len();
            let Fits::Kinds(kinds) = &pattern.steps.first()?.fits else {
                return None;
            };
            for &kind in kinds {
                *out.starts.get_mut(usize::from(kind))? = true;
                out.by_kind.entry(kind).or_default().push(index);
            }
            out.list.push(pattern);
        }
        out.fields = Some(Fields::of(&language, &out.list)?);
        Some(out)
    }

    /// The name of a capture.
    pub(crate) fn name(&self, capture: usize) -> &str {
        self.names.get(capture).map_or("", String::as_str)
    }

    /// Does the pattern of this number have a capture of this name?
    pub(crate) fn captures(&self, pattern: usize, name: &str) -> bool {
        let steps = self.list.get(pattern).map(|p| p.steps.as_slice());
        let mut captures = steps.unwrap_or_default().iter().flat_map(|s| &s.captures);
        captures.any(|&c| self.name(c) == name)
    }

    /// The matches in a unit of the patterns that `wanted` holds. `None` when tree-sitter's cursor
    /// has to tell: it keeps `most_states` states at once.
    pub(crate) fn matches(
        &self,
        nodes: &NodeList,
        src: &[u8],
        most_states: usize,
        wanted: &[bool],
    ) -> Option<Matches> {
        // What the patterns that end at one node may hold besides those that wait.
        let most_states = most_states.checked_sub(4 * self.list.len())?;
        let mut run = Run {
            patterns: self,
            nodes,
            src,
            wanted,
            out: Matches::default(),
            at: Vec::with_capacity(MAX_STEPS),
            states: 0,
            most_states,
            looks_left: MAX_LOOKS_PER_NODE.saturating_mul(nodes.len() as usize),
        };
        // The nodes around the one that is read: the place after each, and the states up to it.
        let mut around: Vec<(Place, usize)> = Vec::new();
        for at in 0..nodes.len() {
            while around.last().is_some_and(|(end, _)| *end <= at) {
                around.pop();
            }
            let mut states = around.last().map_or(0, |(_, states)| *states);
            let kind = nodes.kind(at);
            if self.starts.get(usize::from(kind)) == Some(&true) {
                run.states = states;
                let depth = u32::try_from(around.len()).ok()?;
                for &pattern in self.by_kind.get(&kind).into_iter().flatten() {
                    // One that is not wanted is followed all the same: its states count too.
                    run.start(pattern, at, depth).ok()?;
                }
                states = run.states;
            }
            around.push((nodes.end(at), states));
        }
        let mut out = run.out;
        // Matches complete in the order of their last nodes. Those that one node completes come by
        // where they start, from the outside in, then by pattern.
        out.found.sort_by_key(|m| (m.last, m.depth, m.pattern));
        Some(out)
    }
}

/// Matching the patterns of one unit.
struct Run<'r> {
    patterns: &'r Patterns,
    nodes: &'r NodeList,
    src: &'r [u8],
    /// The patterns whose matches are kept, by number.
    wanted: &'r [bool],
    out: Matches,
    /// The node of each step up to the one that is looked for.
    at: Vec<Place>,
    /// The states tree-sitter's cursor can hold here, and how many it may.
    states: usize,
    most_states: usize,
    /// How many more nodes may be looked at.
    looks_left: usize,
}

impl Run<'_> {
    /// Find the matches of a pattern that start at a node.
    fn start(&mut self, pattern: usize, root: Place, depth: u32) -> Result<(), NotHere> {
        let Some(p) = self.patterns.list.get(pattern) else {
            return Ok(());
        };
        self.at.clear();
        self.at.push(root);
        self.follow(p, pattern, depth)
    }

    /// Find the nodes of the steps that have none yet.
    fn follow(&mut self, p: &Pattern, pattern: usize, depth: u32) -> Result<(), NotHere> {
        let next = self.at.len();
        let Some(step) = p.steps.get(next) else {
            return self.complete(p, pattern, depth);
        };
        let nodes = self.nodes;
        let Some(&parent) = self.at.get(step.parent) else {
            return Ok(());
        };
        let from = match step.before.and_then(|b| self.at.get(b)) {
            Some(&before) => nodes.end(before),
            None => parent + 1,
        };
        self.states += step.states();
        if self.states > self.most_states {
            return Err(NotHere);
        }
        let mut found = false;
        // Nodes in the field that is asked for.
        let mut in_field = 0usize;
        let mut asked = false;
        for child in nodes.children_from(parent, from) {
            self.look(1)?;
            if step.field != 0 {
                let is_extra = nodes.is_extra(child);
                in_field += usize::from(nodes.field(child) == step.field);
                if (is_extra || in_field > 1) && !asked {
                    asked = true;
                    self.ask_for_field(parent, step.field)?;
                }
            }
            if self.fits(step, child) {
                if found && !step.takes_a_second_node() {
                    return Err(NotHere);
                }
                found = true;
                self.at.push(child);
                self.follow(p, pattern, depth)?;
                self.at.truncate(next);
            }
            if step.immediate && nodes.is_named(child) {
                break;
            }
        }
        Ok(())
    }

    /// Does the node at `child` fit a step?
    fn fits(&self, step: &Step, child: Place) -> bool {
        let kind_fits = match &step.fits {
            // The cursor lets `_` stand for no code that did not parse.
            Fits::Named => self.nodes.is_named(child) && !self.nodes.is_error(child),
            Fits::Kinds(kinds) => kinds.contains(&self.nodes.kind(child)),
        };
        kind_fits && (step.field == 0 || self.nodes.field(child) == step.field)
    }

    /// Count `n` looks at a node.
    fn look(&mut self, n: usize) -> Result<(), NotHere> {
        self.looks_left = self.looks_left.checked_sub(n).ok_or(NotHere)?;
        Ok(())
    }

    /// Give up unless the cursor takes the same children of `parent` for the nodes of `field` as
    /// the list.
    fn ask_for_field(&mut self, parent: Place, field: u16) -> Result<(), NotHere> {
        let children = self.nodes.children_from(parent, parent + 1).count();
        self.look(children.saturating_mul(LOOKS_OF_THE_CURSOR))?;
        let fields = self.patterns.fields.as_ref().ok_or(NotHere)?;
        if fields.are_as_listed(self.nodes, self.src, parent, field) {
            Ok(())
        } else {
            Err(NotHere)
        }
    }

    /// Every step has its node: test the texts and keep the match.
    fn complete(&mut self, p: &Pattern, pattern: usize, depth: u32) -> Result<(), NotHere> {
        if self.wanted.get(pattern) != Some(&true) {
            return Ok(());
        }
        let from = self.out.captures.len();
        for (step, &at) in p.steps.iter().zip(&self.at) {
            self.out
                .captures
                .extend(step.captures.iter().map(|&name| (name, at)));
        }
        let captures = self.out.captures.get(from..).unwrap_or_default();
        let text_of = |name: usize| {
            let node = captures
                .iter()
                .find(|(n, _)| *n == name)
                .and_then(|&(_, at)| self.nodes.node(at));
            node.and_then(|n| self.src.get(n.byte_range()))
                .unwrap_or_default()
        };
        let holds = p.tests.iter().all(|test| match test {
            TextTest::Is(name, text) => text_of(*name) == text.as_bytes(),
            TextTest::Matches(name, regex) => regex.is_match(text_of(*name)),
        });
        if !holds {
            self.out.captures.truncate(from);
            return Ok(());
        }
        if self.out.found.len() >= MAX_MATCHES {
            return Err(NotHere);
        }
        self.out.found.push(Match {
            last: self.at.last().copied().unwrap_or(0),
            depth,
            pattern,
            from,
            to: self.out.captures.len(),
        });
        Ok(())
    }
}

/// Reads the text of one pattern.
struct Reader<'p> {
    text: &'p [u8],
    at: usize,
    language: &'p Language,
    names: &'p mut Vec<String>,
    steps: Vec<Step>,
    tests: Vec<TextTest>,
}

impl Reader<'_> {
    /// The whole pattern.
    fn pattern(&mut self) -> Option<Pattern> {
        self.node(0, None, 0, false)?;
        self.space();
        if self.at != self.text.len() {
            return None;
        }
        let (mut steps, tests) = (
            std::mem::take(&mut self.steps),
            std::mem::take(&mut self.tests),
        );
        let last = steps.len().checked_sub(1)?;
        for i in 0..steps.len() {
            let several = matches!(&steps.get(i)?.fits, Fits::Kinds(kinds) if kinds.len() > 1);
            // The step is on the way to the last one unless another step follows its subtree.
            let on_the_way = is_above(&steps, i, last);
            let holds_capture = (i..steps.len()).any(|j| {
                is_above(&steps, i, j) && steps.get(j).is_some_and(|s| !s.captures.is_empty())
            });
            // Without a capture, the state that found a node looks the same to the cursor as the
            // one that waits for another, and it puts the match off.
            if !holds_capture && on_the_way && (several || i != last) {
                return None;
            }
            let step = steps.get_mut(i)?;
            step.has_more_after = !on_the_way;
            step.holds_capture = holds_capture;
        }
        // Each test reads a capture of this pattern, and one node has it.
        let captured = |name: usize| {
            steps
                .iter()
                .map(|s| s.captures.iter().filter(|&&c| c == name).count())
                .sum::<usize>()
                == 1
        };
        for test in &tests {
            let (TextTest::Is(name, _) | TextTest::Matches(name, _)) = test;
            if !captured(*name) {
                return None;
            }
        }
        Some(Pattern { steps, tests })
    }

    fn space(&mut self) {
        while self.text.get(self.at).is_some_and(u8::is_ascii_whitespace) {
            self.at += 1;
        }
    }

    /// The next byte that is no space, left unread.
    fn peek(&mut self) -> Option<u8> {
        self.space();
        self.text.get(self.at).copied()
    }

    /// Read `byte` if it is next.
    fn take(&mut self, byte: u8) -> bool {
        let next = self.peek() == Some(byte);
        if next {
            self.at += 1;
        }
        next
    }

    /// A name: of a kind, a field, a capture or a test.
    fn word(&mut self) -> Option<&str> {
        let from = self.at;
        let in_word = |b: &u8| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'.');
        while self.text.get(self.at).is_some_and(in_word) {
            self.at += 1;
        }
        let word = std::str::from_utf8(self.text.get(from..self.at)?).ok()?;
        (!word.is_empty()).then_some(word)
    }

    /// The names after a node, each with its `@`.
    fn captures(&mut self) -> Option<Vec<usize>> {
        let mut out = Vec::new();
        while self.take(b'@') {
            let name = self.word()?.to_string();
            out.push(self.capture(name));
        }
        // `+`, `*` and `?` repeat the node.
        (!matches!(self.peek(), Some(b'+' | b'*' | b'?'))).then_some(out)
    }

    fn capture(&mut self, name: String) -> usize {
        match self.names.iter().position(|n| *n == name) {
            Some(known) => known,
            None => {
                self.names.push(name);
                self.names.len() - 1
            }
        }
    }

    /// The kind that is next: a name in parentheses, with the closing one left unread, or the
    /// text of a token in quotes. `None` for a group of kinds.
    fn kind(&mut self) -> Option<u16> {
        let language = self.language;
        let id = if self.peek() == Some(b'"') {
            language.id_for_node_kind(&self.string()?, false)
        } else if self.take(b'(') {
            self.space();
            let name = self.word()?;
            if matches!(name, "ERROR" | "MISSING") {
                return None;
            }
            let id = language.id_for_node_kind(name, true);
            if !language.node_kind_is_named(id) {
                return None;
            }
            id
        } else {
            return None;
        };
        (id != 0 && usize::from(id) < language.node_kind_count()).then_some(id)
    }

    /// A node in parentheses, or a choice of kinds in brackets, with what is below it.
    fn node(
        &mut self,
        parent: usize,
        before: Option<usize>,
        field: u16,
        immediate: bool,
    ) -> Option<usize> {
        let index = self.steps.len();
        if index >= MAX_STEPS {
            return None;
        }
        let mut step = Step {
            fits: Fits::Named,
            field,
            immediate,
            parent,
            before,
            has_more_after: false,
            holds_capture: false,
            captures: Vec::new(),
        };
        if self.take(b'[') {
            let mut kinds = Vec::new();
            while !self.take(b']') {
                let named = self.peek() == Some(b'(');
                kinds.push(self.kind()?);
                if named && !self.take(b')') {
                    return None;
                }
            }
            if kinds.is_empty() {
                return None;
            }
            step.fits = Fits::Kinds(kinds);
            self.steps.push(step);
        } else {
            let from = self.at;
            let any = self.take(b'(') && {
                self.space();
                self.word()? == "_"
            };
            if !any {
                self.at = from;
                if self.peek() != Some(b'(') {
                    return None;
                }
                step.fits = Fits::Kinds(vec![self.kind()?]);
            }
            self.steps.push(step);
            self.below(index)?;
        }
        let captures = self.captures()?;
        self.steps.get_mut(index)?.captures = captures;
        Some(index)
    }

    /// The children and tests inside a node's parentheses, up to the closing one.
    fn below(&mut self, parent: usize) -> Option<()> {
        let mut before = None;
        let mut immediate = false;
        loop {
            match self.peek()? {
                b')' => {
                    self.at += 1;
                    // `. )` asks for the last child.
                    return (!immediate).then_some(());
                }
                b'.' => {
                    self.at += 1;
                    immediate = true;
                }
                b'(' if self.test()? => {}
                b'(' | b'[' => {
                    before = Some(self.node(parent, before, 0, immediate)?);
                    immediate = false;
                }
                _ => {
                    let name = self.word()?.to_string();
                    if !self.take(b':') {
                        return None;
                    }
                    let field = self.language.field_id_for_name(&name)?.get();
                    before = Some(self.node(parent, before, field, immediate)?);
                    immediate = false;
                }
            }
        }
    }

    /// Read a test (`(#eq? @name "text")`) if one is next.
    fn test(&mut self) -> Option<bool> {
        let from = self.at;
        self.take(b'(');
        if !self.take(b'#') {
            self.at = from;
            return Some(false);
        }
        let kind = self.word()?.to_string();
        if !self.take(b'?') || !self.take(b'@') {
            return None;
        }
        let name = self.word()?.to_string();
        let name = self.capture(name);
        let text = self.string()?;
        if !self.take(b')') {
            return None;
        }
        self.tests.push(match kind.as_str() {
            "eq" => TextTest::Is(name, text),
            "match" => TextTest::Matches(name, Regex::new(&text).ok()?),
            _ => return None,
        });
        Some(true)
    }

    /// A text in double quotes.
    fn string(&mut self) -> Option<String> {
        if !self.take(b'"') {
            return None;
        }
        let mut out = Vec::new();
        loop {
            let byte = *self.text.get(self.at)?;
            self.at += 1;
            match byte {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let escaped = *self.text.get(self.at)?;
                    self.at += 1;
                    out.push(match escaped {
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'0' => 0,
                        other => other,
                    });
                }
                other => out.push(other),
            }
        }
    }
}

/// Is the step `above` the step `of` or one of those around it?
fn is_above(steps: &[Step], above: usize, of: usize) -> bool {
    let mut at = of;
    while at > above {
        let Some(step) = steps.get(at) else {
            return false;
        };
        at = step.parent;
    }
    at == above
}
