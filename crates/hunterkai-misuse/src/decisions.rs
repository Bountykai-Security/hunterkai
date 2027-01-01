//! The tests that decide whether the code of a file goes on, written down for the flow analysis
//! ([`hunterkai_core::decisions`]), which has no syntax tree.
//!
//! One walk over a unit gathers the places where its code splits, comes together or leaves, and
//! what every name is bound to. The branches of an `if`, and which of them leave, are read by the
//! module the setting rules read them with (`settings::conditions`).
//!
//! The table says only what the syntax says. A test is taken apart into the comparisons, calls
//! and looked-up entries it is made of; a name that holds the outcome of a check
//! (`ok = check(x)`, `const { error } = check(x)`) stands for it. A test that has no such part
//! (`if (verbose)`, `if name is None`) is left out, so most `if` statements cost nothing.
//!
//! Parts, names followed and nesting are bounded per test, and the number of tests per file. What
//! one look at the syntax costs is not: a file can bind a name under any number of loops, or write
//! any number of comments between the parts of a statement, and make the walk look there again and
//! again. So the walk over a file has a limit in time too ([`READ_LIMIT`]). A file past a bound
//! says so in its table.
//!
//! Every file of a scan is walked for it, so the walk passes over what cannot matter: an
//! expression whose text holds no sign of an operator, a function or a binding ([`Signs`]).

use std::cmp::Reverse;
use std::ops::Range;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use hunterkai_core::Lang;
use hunterkai_core::decisions::{
    Choice, Comparison, Decisions, Merge, Place, Reached, Return, Site, Statement, Test, Way,
};
use hunterkai_parse::{Node, Parsed};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::SecretSpan;
use crate::settings::conditions::{arms, else_body, is_block, last_statement, leaves};
use crate::syntax::{
    Lit, first_named, is_py, literal, named_children, unwrap_awaited, unwrap_expr,
};
use crate::text::MAX_SNIPPET;
use crate::value_uses::{bound_value, is_function, may_bind, names_member};

/// Most tests and parts of tests in the table of one file.
const MAX_TESTS: usize = 1 << 15;
/// How long the walk over one file may take, all its units together. An ordinary file takes a
/// small part of a second, however large it is.
const READ_LIMIT: Duration = Duration::from_secs(5);
/// Nodes the walk passes before it looks at the time again.
const NODES_BETWEEN_LOOKS: usize = 256;
/// Deepest nesting read in one test: operators in operators, and names that stand for tests.
const MAX_TEST_DEPTH: usize = 12;
/// Most tests in one another: a name may stand for a test that holds other names.
const MAX_TEST_HEIGHT: u8 = 24;
/// Most operands read of one `and` or `or`.
const MAX_OPERANDS: usize = 32;
/// Most steps from a part of an answer to the call that gave it.
const MAX_ANSWER_STEPS: usize = 8;
/// Longest text of a check, in characters.
const MAX_SITE_TEXT: usize = 100;
/// Most syntax nodes looked at for the text of one check.
const MAX_TEXT_NODES: usize = 1024;
/// Longest contents of a string that stand in the text of a check, in bytes.
const MAX_SHOWN_STRING: usize = 7;

/// The table of one file, unless it tells nothing ([`Decisions::is_empty`]): `units` are its
/// parsed units, `bytes` the bytes they were parsed from and `secrets` the ranges the misuse
/// rules reported for the same bytes ([`crate::MisuseReport::secrets`]).
pub fn decisions_of(
    path: &str,
    units: &[Parsed],
    bytes: &[u8],
    secrets: &[SecretSpan],
) -> Option<Decisions> {
    decisions_within(READ_LIMIT, path, units, bytes, secrets)
}

/// [`decisions_of`] with this limit in time.
fn decisions_within(
    limit: Duration,
    path: &str,
    units: &[Parsed],
    bytes: &[u8],
    secrets: &[SecretSpan],
) -> Option<Decisions> {
    let clock = Clock {
        began: Instant::now(),
        limit,
    };
    let mut table = Decisions {
        path: path.to_owned(),
        ..Decisions::default()
    };
    let mut secrets: Vec<&SecretSpan> = secrets.iter().collect();
    secrets.sort_by_key(|s| (s.range.start, s.range.end));
    let longest_secret = secrets
        .iter()
        .map(|s| s.range.end.saturating_sub(s.range.start) as usize)
        .max()
        .unwrap_or(0);
    for unit in units {
        let mut reader = Reader {
            lang: unit.lang,
            src: bytes,
            secrets: &secrets,
            longest_secret,
            whole: unit.depth_cutoffs.is_empty(),
            scopes: Vec::new(),
            outside: FxHashSet::default(),
            bound: Vec::new(),
            loops: Vec::new(),
            meanings: FxHashMap::default(),
            named: FxHashMap::default(),
            ends: FxHashMap::default(),
            can_check: vec![false; table.tests.len()],
            heights: vec![0; table.tests.len()],
            unnamed: false,
            clock,
            table: &mut table,
        };
        let Some(sites) = reader.gather(unit.root()) else {
            // Without all names of the unit no test of it can be read, and the loops and the
            // functions found so far are not all it has.
            return Some(Decisions {
                path: path.to_owned(),
                cut: true,
                ..Decisions::default()
            });
        };
        for site in &sites {
            reader.write(site);
        }
    }
    table
        .reached
        .sort_by_key(|r| (r.code.0, Reverse(r.code.1), r.test));
    table.closed.sort_unstable();
    (!table.is_empty()).then_some(table)
}

fn place(range: Range<usize>) -> Place {
    let cut = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    Place(cut(range.start), cut(range.end))
}

/// The time the walk over one file takes.
#[derive(Clone, Copy)]
struct Clock {
    began: Instant,
    limit: Duration,
}

impl Clock {
    fn is_over(&self) -> bool {
        self.began.elapsed() >= self.limit
    }
}

/// A place where the code splits, leaves or gives something back.
struct Split<'t> {
    node: Node<'t>,
    scope: usize,
    /// It is an operand of a node of its own kind.
    nested: bool,
    /// The statement list the node stands in, and whether that is the body of a function.
    block: Option<(Node<'t>, bool)>,
    /// For a call in the body of a `try` whose handlers all leave: that statement and the
    /// statement list it stands in.
    guarded: Option<(Node<'t>, Node<'t>)>,
}

/// A call, and what a test reads of its answer.
struct Answer<'t> {
    call: Node<'t>,
    /// See [`Site::part`].
    part: Option<Place>,
    /// It reads a part of the answer, also one that a pattern takes out of it.
    is_part: bool,
    awaited: bool,
}

/// One place a name is bound.
struct Bound<'t> {
    at: usize,
    /// What it is given, when that can be read.
    value: Option<Node<'t>>,
    /// It takes a part of the value (destructuring, a loop).
    part: bool,
    /// Code behind the binding in this range runs only after it ([`sure_within`]).
    within: Range<usize>,
    /// The innermost loop around the binding in its function, by its number in
    /// [`Reader::loops`].
    turn: Option<usize>,
    /// The binding declares the name in this function.
    declares: bool,
}

/// A loop.
struct Loop {
    /// Where the part starts that runs again in every turn.
    from: usize,
    /// The next loop around it in the same function.
    outer: Option<usize>,
}

/// What a name stands for.
#[derive(Clone, Copy)]
struct Meaning<'t> {
    /// The value it is given, without parentheses and the like.
    value: Node<'t>,
    /// The code waits for that value (`await`) before the name gets it.
    awaited: bool,
    /// The value is a test of its own: no constant, and not another name or a member.
    is_test: bool,
}

/// The names of one function.
#[derive(Default)]
struct Scope<'t> {
    names: FxHashMap<&'t [u8], Vec<Bound<'t>>>,
}

struct Reader<'t, 'a> {
    lang: Lang,
    src: &'t [u8],
    /// The detected secrets, in the order they begin.
    secrets: &'a [&'a SecretSpan],
    longest_secret: usize,
    /// No part of the unit was cut off, so the IR holds every operand.
    whole: bool,
    scopes: Vec<Scope<'t>>,
    /// Names a nested function assigns: what they hold depends on when it runs.
    outside: FxHashSet<&'t [u8]>,
    /// Where names are bound, in source order.
    bound: Vec<usize>,
    loops: Vec<Loop>,
    /// What names stand for, by the node id of the value: it is looked at once however many tests
    /// use the name, because it may be a list or a text of any length.
    meanings: FxHashMap<usize, Meaning<'t>>,
    /// The tests of values that names stand for, by the value's node id and [`Reader::unnamed`]:
    /// a value is read once however many tests use its name.
    named: FxHashMap<(usize, bool), u32>,
    /// Where the last statement of a statement list ends, by the list's node id.
    ends: FxHashMap<usize, usize>,
    /// Per test of the table: some part of it may be a check.
    can_check: Vec<bool>,
    /// Per test of the table: how many tests stand in one another in it, itself included.
    heights: Vec<u8>,
    /// The checks read now are named nowhere, so their text is left out.
    unnamed: bool,
    clock: Clock,
    table: &'a mut Decisions,
}

/// What the walk does at a node, by the number of the node's kind. The walk visits every node of
/// a file, and a number is read much faster than a name.
struct Kinds {
    flags: Vec<u8>,
    /// The numbers of the fields a bound name sits in ([`may_bind`]).
    fields: Vec<u16>,
}

impl Kinds {
    /// A name.
    const NAME: u8 = 1;
    /// A node [`split`] reads.
    const SPLIT: u8 = 1 << 1;
    const FUNCTION: u8 = 1 << 2;
    /// A destructuring pattern, whose field the names in it need ([`field_in`]).
    const PATTERN: u8 = 1 << 3;
    /// Any name right inside is bound ([`may_bind`]).
    const BINDS: u8 = 1 << 4;
    const LOOP: u8 = 1 << 5;
    /// An expression that matters only when something in it does ([`Signs`]).
    const PLAIN: u8 = 1 << 6;
    /// A comment, a pattern or a string, which holds code only when something is interpolated.
    const TEXT: u8 = 1 << 7;

    /// The kinds of the grammar of `lang`.
    fn of(lang: Lang) -> &'static Kinds {
        static KNOWN: [OnceLock<Kinds>; 4] = [const { OnceLock::new() }; 4];
        let known = match lang {
            Lang::Python => &KNOWN[0],
            Lang::JavaScript => &KNOWN[1],
            Lang::TypeScript => &KNOWN[2],
            Lang::Tsx => &KNOWN[3],
        };
        known.get_or_init(|| Kinds::read(lang))
    }

    fn read(lang: Lang) -> Kinds {
        let language = hunterkai_parse::language(lang);
        let flags = |kind: &str| {
            let mut flags = match kind {
                "identifier" | "shorthand_property_identifier_pattern" => Kinds::NAME,
                "if_statement"
                | "conditional_expression"
                | "ternary_expression"
                | "boolean_operator"
                | "binary_expression"
                | "return_statement"
                | "lambda"
                | "arrow_function"
                | "expression_statement" => Kinds::SPLIT,
                "pattern_list" | "tuple_pattern" | "list_pattern" | "array_pattern"
                | "object_pattern" | "pair_pattern" => Kinds::PATTERN,
                "comment" | "regex" | "string" => Kinds::TEXT,
                _ => 0,
            };
            if is_plain_expression(kind) {
                flags |= Kinds::PLAIN;
            }
            if is_function(kind) {
                flags |= Kinds::FUNCTION;
            }
            if is_loop_kind(kind) {
                flags |= Kinds::LOOP;
            }
            if may_bind(kind, None) {
                flags |= Kinds::BINDS;
            }
            flags
        };
        let count = |n: usize| u16::try_from(n).unwrap_or(u16::MAX);
        Kinds {
            flags: (0..count(language.node_kind_count()))
                .map(|id| language.node_kind_for_id(id).map_or(0, flags))
                .collect(),
            fields: (1..=count(language.field_count()))
                .filter(|id| may_bind("", language.field_name_for_id(*id)))
                .collect(),
        }
    }

    /// The flags of a node; none for a syntax error.
    fn at(&self, node: Node<'_>) -> u8 {
        self.flags
            .get(usize::from(node.kind_id()))
            .copied()
            .unwrap_or(0)
    }
}

/// Expressions in which no name is bound and nothing splits by itself.
fn is_plain_expression(kind: &str) -> bool {
    matches!(
        kind,
        // Python
        "argument_list"
            | "attribute"
            | "await"
            | "binary_operator"
            | "call"
            | "comparison_operator"
            | "concatenated_string"
            | "dictionary"
            | "expression_list"
            | "keyword_argument"
            | "list"
            | "not_operator"
            | "set"
            | "subscript"
            | "tuple"
            | "unary_operator"
            // JavaScript
            | "arguments"
            | "array"
            | "await_expression"
            | "binary_expression"
            | "call_expression"
            | "member_expression"
            | "new_expression"
            | "object"
            | "subscript_expression"
            | "template_string"
            | "unary_expression"
            // both
            | "pair"
            | "parenthesized_expression"
    )
}

/// The signs in the text of a unit that an expression around them may bind a name, split, or
/// hold a function or a loop. Some stand in strings and comments, or mean something else; there
/// the walk looks at nodes that do not matter. None is missing: an expression without any holds
/// none of these.
struct Signs<'t> {
    src: &'t [u8],
    python: bool,
    /// Where the first one stands at or after the last place asked for.
    next: usize,
}

impl Signs<'_> {
    /// Does one stand in this code? The code is asked for in the order it begins in.
    fn within(&mut self, code: Range<usize>) -> bool {
        if self.next < code.start {
            self.next = if self.python {
                self.python_from(code.start)
            } else {
                self.javascript_from(code.start)
            };
        }
        self.next < code.end
    }

    /// May the string that starts here hold code? In JavaScript only a template may, which is a
    /// kind of its own; in Python the letters before the quotes say so.
    fn interpolates(&self, string: usize) -> bool {
        self.python
            && self
                .src
                .get(string..)
                .unwrap_or_default()
                .iter()
                .take_while(|b| b.is_ascii_alphabetic())
                .any(|b| matches!(b, b'f' | b'F' | b't' | b'T'))
    }

    /// `if`, `and`, `or`, `lambda`, the `for` of a comprehension, `as` and `:=`.
    fn python_from(&self, from: usize) -> usize {
        const WORDS: [&[u8]; 6] = [b"if", b"or", b"as", b"for", b"and", b"lambda"];
        let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        let mut at = from;
        while let Some(&b) = self.src.get(at) {
            if !word(b) {
                if b == b':' && self.src.get(at + 1) == Some(&b'=') {
                    return at;
                }
                at += 1;
                continue;
            }
            let rest = self.src.get(at..).unwrap_or_default();
            let length = rest.iter().take_while(|b| word(**b)).count();
            let text = rest.get(..length).unwrap_or_default();
            // A number may end where the word begins: `1if x else 2`.
            let found = if b.is_ascii_digit() {
                WORDS.iter().any(|w| text.ends_with(w))
            } else {
                WORDS.contains(&text)
            };
            if found {
                return at;
            }
            at += length;
        }
        usize::MAX
    }

    /// An assignment or an arrow, `&&`, `||`, the `?` of a conditional, the body of a function or
    /// a class, an element or a type in angle brackets, and a comment to the end of the line.
    fn javascript_from(&self, from: usize) -> usize {
        let byte = |at: usize| self.src.get(at).copied().unwrap_or_default();
        let rest = self.src.get(from..).unwrap_or_default().iter();
        for (at, b) in rest.enumerate().map(|(i, b)| (from + i, *b)) {
            let before = |steps: usize| at.checked_sub(steps).map_or(0, byte);
            let found = match b {
                // Not `==`, `!=`, `<=` and `>=`, but `<<=` and `>>=`.
                b'=' => {
                    byte(at + 1) != b'='
                        && match before(1) {
                            b'=' | b'!' => false,
                            sign @ (b'<' | b'>') => before(2) == sign,
                            _ => true,
                        }
                }
                b'&' | b'|' => byte(at + 1) == b,
                // Not `??` and `a?.b`, but `a?.5:1`.
                b'?' => match byte(at + 1) {
                    b'?' => false,
                    b'.' => byte(at + 2).is_ascii_digit(),
                    _ => before(1) != b'?',
                },
                // An object stands behind one of these signs, and a body never does.
                b'{' => {
                    let code = self.src.get(..at).unwrap_or_default().iter();
                    let last = code.rev().find(|b| !b.is_ascii_whitespace());
                    !matches!(last, Some(b'(' | b',' | b':' | b'[' | b'$'))
                }
                b'<' => !matches!(byte(at + 1), b' ' | b'=' | b'<' | b'0'..=b'9'),
                // The comment before a body may end with one of those signs: `//` and `-->`.
                b'/' => byte(at + 1) == b'/',
                b'-' => byte(at + 1) == b'-' && byte(at + 2) == b'>',
                _ => false,
            };
            if found {
                return at;
            }
        }
        usize::MAX
    }
}

/// The operator of a node that joins two conditions.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Join {
    And,
    Or,
}

fn join_of(node: Node<'_>) -> Option<Join> {
    if !matches!(node.kind(), "boolean_operator" | "binary_expression") {
        return None;
    }
    match node.child_by_field_name("operator")?.kind() {
        "and" | "&&" => Some(Join::And),
        "or" | "||" => Some(Join::Or),
        _ => None,
    }
}

/// What a constant operand of a comparison is.
enum Constant {
    /// `None`, `null`, `undefined`, `false`, an empty text or collection.
    Nothing,
    True,
    Integer(i64),
    /// Any other text.
    Text,
}

/// The place of a value among the operands of an operator (see [`Test::Data`]).
type Operand = Option<(Place, u32)>;

impl<'t> Reader<'t, '_> {
    // ----- the walk ----------------------------------------------------------------------

    /// Walk the unit once: the places the table is about, and the names. None when the time is
    /// over before the end.
    fn gather(&mut self, root: Node<'t>) -> Option<Vec<Split<'t>>> {
        let mut out = Vec::new();
        let mut cursor = root.walk();
        // The current node's ancestors, each with the field it sits in; the functions and, per
        // function, the loops among them.
        let mut ancestors: Vec<(Node<'t>, Option<&'t str>)> = Vec::new();
        let kinds = Kinds::of(self.lang);
        let mut signs = Signs {
            src: self.src,
            python: is_py(self.lang),
            next: 0,
        };
        let mut flags_above: Vec<u8> = Vec::new();
        // Per ancestor: what `sure_within` answers for it, once a name below it was read.
        let mut within_above: Vec<Option<Range<usize>>> = Vec::new();
        self.scopes.push(Scope::default());
        let mut functions: Vec<usize> = vec![0];
        let mut turns: Vec<Option<usize>> = vec![None];
        let mut guards: FxHashMap<usize, bool> = FxHashMap::default();
        let mut passed = 0usize;
        loop {
            passed += 1;
            if passed.is_multiple_of(NODES_BETWEEN_LOOKS) && self.clock.is_over() {
                return None;
            }
            let node = cursor.node();
            let scope = functions.last().copied().unwrap_or_default();
            let flags = kinds.at(node);
            let bound = flags & Kinds::NAME != 0
                && (flags_above.last().is_some_and(|f| f & Kinds::BINDS != 0)
                    || cursor.field_id().is_some_and(|f| kinds.fields.contains(&f)));
            if bound {
                let turn = turns.last().copied().flatten();
                let field = cursor.field_name();
                self.name(node, field, &ancestors, &mut within_above, scope, turn);
            }
            if flags & Kinds::SPLIT != 0 {
                out.extend(split(node, &ancestors, scope, &mut guards));
            }
            if flags & Kinds::FUNCTION != 0
                && node
                    .child_by_field_name("body")
                    .is_some_and(|b| !is_block(b) || !runs_out(b, 0))
            {
                self.table.closed.push(place(node.byte_range()));
            }
            // Under a syntax error may stand what the grammar allows nowhere.
            let passed_over = flags & (Kinds::PLAIN | Kinds::TEXT) != 0
                && (flags & Kinds::TEXT != 0 && !signs.interpolates(node.start_byte())
                    || !signs.within(node.byte_range()))
                && !node.has_error();
            if !passed_over && cursor.goto_first_child() {
                let field = (flags & Kinds::PATTERN != 0)
                    .then(|| field_in(ancestors.last().map(|(a, _)| *a), node))
                    .flatten();
                ancestors.push((node, field));
                flags_above.push(flags);
                within_above.push(None);
                if flags & Kinds::LOOP != 0 {
                    let outer = turns.last().copied().flatten();
                    turns.push(Some(self.loops.len()));
                    let from = repeated_from(node);
                    self.table.loops.push(place(from..node.end_byte()));
                    self.loops.push(Loop { from, outer });
                }
                if flags & Kinds::FUNCTION != 0 {
                    functions.push(self.scopes.len());
                    self.scopes.push(Scope::default());
                    turns.push(None);
                }
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                let (Some(_), Some(left)) = (ancestors.pop(), flags_above.pop()) else {
                    self.names_of_others();
                    return Some(out);
                };
                within_above.pop();
                cursor.goto_parent();
                if left & Kinds::LOOP != 0 {
                    turns.pop();
                }
                if left & Kinds::FUNCTION != 0 {
                    functions.pop();
                    turns.pop();
                }
            }
        }
    }

    /// Note what the name `node` is bound to, at a place that may bind it.
    fn name(
        &mut self,
        node: Node<'t>,
        field: Option<&'t str>,
        ancestors: &[(Node<'t>, Option<&'t str>)],
        within_above: &mut [Option<Range<usize>>],
        scope: usize,
        turn: Option<usize>,
    ) {
        let Some((parent, _)) = ancestors.last() else {
            return;
        };
        let kind = parent.kind();
        if names_member(Some(kind), field)
            || matches!(
                kind,
                "binary_expression" | "boolean_operator" | "binary_operator"
            )
        {
            return;
        }
        let Some(name) = self.src.get(node.byte_range()) else {
            return;
        };
        if matches!(kind, "global_statement" | "nonlocal_statement") {
            self.outside.insert(name);
        }
        let plain = matches!(
            kind,
            "variable_declarator" | "assignment" | "assignment_expression" | "named_expression"
        );
        let value = if matches!(
            kind,
            "augmented_assignment" | "augmented_assignment_expression"
        ) {
            None
        } else {
            bound_value(ancestors.iter().rev().copied(), field).flatten()
        };
        self.bound.push(node.start_byte());
        // What a name without a value holds is unknown wherever it is read.
        let within = value.map_or(0..0, |_| sure_within(node, ancestors, within_above));
        if let Some(scope) = self.scopes.get_mut(scope) {
            scope.names.entry(name).or_default().push(Bound {
                at: node.start_byte(),
                value,
                part: !plain,
                within,
                turn,
                declares: !matches!(
                    kind,
                    "assignment_expression" | "augmented_assignment_expression"
                ),
            });
        }
    }

    /// The names a JavaScript function assigns and does not declare belong to a function around
    /// it.
    fn names_of_others(&mut self) {
        if is_py(self.lang) {
            return;
        }
        for scope in self.scopes.iter().skip(1) {
            for (name, bound) in &scope.names {
                if !bound.iter().any(|b| b.declares) {
                    self.outside.insert(name);
                }
            }
        }
    }

    /// What the name `node` holds where it is read: the last binding before it, when every way
    /// to the read passes that binding and none passes another one after it.
    fn bound_to(&self, node: Node<'t>, scope: usize) -> Option<&Bound<'t>> {
        let at = node.start_byte();
        let name = self.src.get(node.byte_range())?;
        if self.outside.contains(name) {
            return None;
        }
        let bound = self.scopes.get(scope)?.names.get(name)?;
        let before = bound.partition_point(|b| b.at < at);
        // In `ok = ok and check(x)` the name on the right is not bound by this statement.
        let (i, last) = bound
            .iter()
            .enumerate()
            .take(before)
            .rev()
            .take(4)
            .find(|(_, b)| {
                !b.value
                    .is_some_and(|v| v.start_byte() <= at && at < v.end_byte())
            })?;
        let earlier_turn = bound
            .get(i + 1..)?
            .iter()
            .take(before - i)
            .any(|b| self.runs_again_before(b.turn, last.at, at));
        (last.within.contains(&at) && !earlier_turn).then_some(last)
    }

    /// What a name stands for that is given `value`.
    fn meaning_of(&mut self, value: Node<'t>) -> Meaning<'t> {
        if let Some(known) = self.meanings.get(&value.id()) {
            return *known;
        }
        let (read, awaited) = unwrap_awaited(value);
        let meaning = Meaning {
            value: read,
            awaited,
            is_test: !matches!(
                read.kind(),
                "identifier" | "attribute" | "member_expression"
            ) && self.constant(read).is_none(),
        };
        self.meanings.insert(value.id(), meaning);
        meaning
    }

    /// Does a loop around the read at `at`, one the binding at `bound` stands before, hold what
    /// stands in the loop `turn`? Then that has run in the turn before.
    fn runs_again_before(&self, turn: Option<usize>, bound: usize, at: usize) -> bool {
        let mut turn = turn.and_then(|t| self.loops.get(t));
        while let Some(around) = turn {
            if bound < around.from && around.from <= at {
                return true;
            }
            turn = around.outer.and_then(|t| self.loops.get(t));
        }
        false
    }

    // ----- the rows ----------------------------------------------------------------------

    /// Does the table take no more tests, or is the time over?
    fn full(&self) -> bool {
        self.table.tests.len() >= MAX_TESTS || self.clock.is_over()
    }

    fn write(&mut self, split: &Split<'t>) {
        let node = split.node;
        match node.kind() {
            "if_statement" => self.if_statement(split),
            "conditional_expression" | "ternary_expression" => self.conditional(split),
            "boolean_operator" | "binary_expression" => self.operator(split),
            "return_statement" => {
                let at = place(node.byte_range());
                let mut cursor = node.walk();
                let values = node.named_children(&mut cursor);
                let mut values = values.filter(|v| v.kind() != "comment");
                match (values.next(), values.next()) {
                    (None, _) => self.table.bare_returns.push(at),
                    (Some(value), None) => self.returned(at, value, split.scope),
                    // Only a syntax error puts more into it.
                    _ => {
                        let test = self.other();
                        self.table.returns.push(Return { at, test });
                    }
                }
            }
            "lambda" | "arrow_function" => {
                let body = node.child_by_field_name("body").unwrap_or(node);
                self.returned(place(body.byte_range()), body, split.scope);
            }
            _ => self.statement(split),
        }
    }

    /// The function gives back `value` at `at`.
    fn returned(&mut self, at: Place, value: Node<'t>, scope: usize) {
        self.unnamed = true;
        let test = self.test(value, None, scope, 0);
        self.unnamed = false;
        let test = if self.may_check(test) { test } else { 0 };
        self.table.returns.push(Return { at, test });
    }

    fn row(&mut self, code: Range<usize>, test: u32, wanted: bool, way: Way, body: bool) {
        // Nothing after the `if` of a function's body: what counts is that the function ends. In a
        // loop, that it may raise.
        let ends = way == Way::Raised || body && way != Way::Branch;
        if (code.start < code.end || ends) && self.may_check(test) {
            self.table.reached.push(Reached {
                code: place(code),
                test,
                wanted,
                way,
                body,
            });
        }
    }

    /// The statements after `from` in its statement list `block`, if there are any.
    fn after(&mut self, from: Node<'t>, block: Node<'t>) -> Option<Range<usize>> {
        let end = *self.ends.entry(block.id()).or_insert_with(|| {
            named_children(block)
                .last()
                .map_or(block.start_byte(), Node::end_byte)
        });
        (from.end_byte() < end).then(|| from.end_byte()..end)
    }

    fn may_check(&self, test: u32) -> bool {
        self.can_check.get(test as usize).copied().unwrap_or(false)
    }

    fn if_statement(&mut self, split: &Split<'t>) {
        let node = split.node;
        let (arms, otherwise, complete) = arms(node);
        let mut tests: Vec<u32> = Vec::with_capacity(arms.len());
        for (i, arm) in arms.iter().enumerate() {
            let test = self.test(arm.written, None, split.scope, 0);
            tests.push(test);
            self.row(arm.body.byte_range(), test, true, Way::Branch, false);
            if i + 1 < arms.len() || otherwise.is_some() {
                let rest = arm.body.end_byte()..node.end_byte();
                self.row(rest, test, false, Way::Branch, false);
            }
        }
        // A test of a value makes a merge in the IR too, of the value with and without what the
        // test says about it.
        let tested = tests.iter().any(|t| self.may_check(*t));
        let merges = complete && (tested || self.binds_in(node));
        if !merges && !tested {
            return;
        }
        let ways: Vec<Option<Way>> = arms.iter().map(|a| way_out(a.body)).collect();
        let other = otherwise.and_then(else_body).and_then(way_out);
        if merges {
            let ends = ways.iter().chain(std::iter::once(&other));
            self.table.merges.push(Merge {
                at: place(node.byte_range()),
                tests: tests.clone(),
                leaves: ends.map(|w| w.as_ref().is_some_and(is_sure)).collect(),
            });
        }
        let (Some((block, body)), true) = (split.block, tested) else {
            return;
        };
        let end = node.end_byte();
        let rest = match self.after(node, block) {
            Some(rest) => rest,
            None if body || ways.iter().chain([&other]).any(|w| *w == Some(Way::Raised)) => {
                end..end
            }
            None => return,
        };
        // What holds after the statement: the tests of the first branches, as far as they leave,
        // came out false; or the only one came out true, because the `else` leaves.
        let two_ways = arms.len() == 1 && otherwise.is_some();
        let gone = ways.iter().take_while(|w| w.as_ref().is_some_and(is_sure));
        match (gone.count(), &other) {
            (0, Some(way)) if two_ways && is_sure(way) => {
                self.leave(&tests, std::slice::from_ref(&other), true, rest, body);
            }
            // A branch may end with a call that never comes back. Which calls do not is known
            // where calls are resolved, so both readings of an `if` with an `else` are written
            // down.
            (0, _) => {
                self.leave(&tests, &ways, false, rest.clone(), body);
                if two_ways {
                    self.leave(&tests, std::slice::from_ref(&other), true, rest, body);
                }
            }
            (sure, _) => {
                let ways = ways.get(..sure).unwrap_or_default();
                self.leave(&tests, ways, false, rest, body);
            }
        }
    }

    /// Is a name bound in the code of `node`?
    fn binds_in(&self, node: Node<'t>) -> bool {
        let before = |at: usize| self.bound.partition_point(|b| *b < at);
        before(node.end_byte()) > before(node.start_byte())
    }

    /// The rows of the code after an `if` statement: each test came out as `wanted`, because
    /// the code of the other outcome leaves on this way.
    fn leave(
        &mut self,
        tests: &[u32],
        ways: &[Option<Way>],
        wanted: bool,
        rest: Range<usize>,
        body: bool,
    ) {
        for (test, way) in tests.iter().zip(ways) {
            let Some(way) = *way else {
                return;
            };
            self.row(rest.clone(), *test, wanted, way, body);
            // What the later branches say holds only when this call never comes back.
            if matches!(way, Way::Called(_)) {
                return;
            }
        }
    }

    /// `a if test else b`, `test ? a : b`.
    fn conditional(&mut self, split: &Split<'t>) {
        let node = split.node;
        let (test, then, other) = if is_py(self.lang) {
            match named_children(node).as_slice() {
                [then, test, other] => (*test, *then, *other),
                _ => return,
            }
        } else {
            let field = |name| node.child_by_field_name(name);
            match (
                field("condition"),
                field("consequence"),
                field("alternative"),
            ) {
                (Some(test), Some(then), Some(other)) => (test, then, other),
                _ => return,
            }
        };
        let read = self.test(test, None, split.scope, 0);
        if !self.may_check(read) {
            return;
        }
        self.row(then.byte_range(), read, true, Way::Branch, false);
        self.row(other.byte_range(), read, false, Way::Branch, false);
        self.table.choices.push(Choice {
            at: place(node.byte_range()),
            operands: vec![place(then.byte_range()), place(other.byte_range())],
        });
    }

    /// `a and b`, `a || b`: the right operand runs only on one outcome of the left one.
    fn operator(&mut self, split: &Split<'t>) {
        let node = split.node;
        let field = |name| node.child_by_field_name(name);
        let (Some(join), Some(left), Some(right)) = (join_of(node), field("left"), field("right"))
        else {
            return;
        };
        let test = self.test(left, None, split.scope, 0);
        let wanted = join == Join::And;
        self.row(right.byte_range(), test, wanted, Way::Branch, false);
        if !self.may_check(test) {
            return;
        }
        let operands = if is_py(self.lang) {
            // The IR lists all operands of nested `and` and `or` in one value, that of the
            // outermost.
            if split.nested { Vec::new() } else { flat(node) }
        } else {
            vec![place(left.byte_range()), place(right.byte_range())]
        };
        if !operands.is_empty() {
            self.table.choices.push(Choice {
                at: place(node.byte_range()),
                operands,
            });
        }
    }

    /// A call whose result nobody uses.
    fn statement(&mut self, split: &Split<'t>) {
        let (Some(inner), Some((block, body))) = (first_named(split.node), split.block) else {
            return;
        };
        let call = unwrap_expr(inner);
        if !is_call(call) || !self.gets_data(call) {
            return;
        }
        let mut after = Vec::new();
        for (from, block) in [Some((split.node, block)), split.guarded]
            .into_iter()
            .flatten()
        {
            after.extend(self.after(from, block).map(place));
        }
        if body && after.is_empty() {
            let end = split.node.end_byte();
            after.push(place(end..end));
        }
        if after.is_empty() {
            return;
        }
        if self.full() {
            self.table.cut = true;
        } else {
            let call = self.site(call);
            self.table.statements.push(Statement {
                call,
                after,
                awaited: matches!(inner.kind(), "await" | "await_expression"),
                body,
            });
        }
    }

    /// Does this call get anything but constants?
    fn gets_data(&self, call: Node<'t>) -> bool {
        let Some(arguments) = call.child_by_field_name("arguments") else {
            return false;
        };
        // A long list may hold anything.
        if arguments.named_child_count() > MAX_OPERANDS {
            return true;
        }
        let mut cursor = arguments.walk();
        arguments
            .named_children(&mut cursor)
            .any(|a| a.kind() != "comment" && literal(a, self.src, self.lang).is_none())
    }

    // ----- tests -------------------------------------------------------------------------

    fn add(&mut self, test: Test) -> u32 {
        let useful = match &test {
            Test::Other | Test::Data(..) => false,
            Test::Not(part) => self.may_check(*part),
            Test::All(parts) | Test::Any(parts) => parts.iter().any(|p| self.may_check(*p)),
            Test::Answer(_) | Test::Number(..) | Test::Compare(..) => true,
        };
        let parts: &[u32] = match &test {
            Test::Not(part) => std::slice::from_ref(part),
            Test::All(parts) | Test::Any(parts) => parts,
            _ => &[],
        };
        let inside = parts.iter().filter_map(|p| self.heights.get(*p as usize));
        let height = inside.max().map_or(1, |h| h.saturating_add(1));
        if self.full() || height > MAX_TEST_HEIGHT {
            self.table.cut = true;
            return self.other();
        }
        let at = self.table.tests.len();
        self.table.tests.push(test);
        self.can_check.push(useful);
        self.heights.push(height);
        u32::try_from(at).unwrap_or(u32::MAX)
    }

    /// The first test of a table is always the one nothing can be read from.
    fn other(&mut self) -> u32 {
        if self.table.tests.is_empty() {
            self.table.tests.push(Test::Other);
            self.can_check.push(false);
            self.heights.push(1);
        }
        0
    }

    fn negated(&mut self, test: u32, negate: bool) -> u32 {
        if negate && test != 0 {
            self.add(Test::Not(test))
        } else {
            test
        }
    }

    fn data(&mut self, held: Operand) -> u32 {
        match held {
            Some((at, operand)) if self.whole => self.add(Test::Data(at, operand)),
            _ => self.other(),
        }
    }

    /// Read a test. `held` says where the IR holds the value when it is a plain name.
    fn test(&mut self, node: Node<'t>, held: Operand, scope: usize, depth: usize) -> u32 {
        self.other();
        let (node, awaited) = unwrap_awaited(node);
        if depth > MAX_TEST_DEPTH || self.full() {
            self.table.cut = true;
            return self.other();
        }
        if join_of(node).is_some() {
            // `await (a(x) && b(x))` waits for the last operand it comes to, and for no other.
            return if awaited {
                self.other()
            } else {
                self.join(node, None, scope, depth).0
            };
        }
        let own = place(node.byte_range());
        match node.kind() {
            "not_operator" => match node.child_by_field_name("argument") {
                Some(inner) => {
                    let test = self.test(inner, Some((own, 0)), scope, depth + 1);
                    self.negated(test, true)
                }
                None => self.other(),
            },
            "unary_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "!") =>
            {
                match node.child_by_field_name("argument") {
                    Some(inner) => {
                        let test = self.test(inner, Some((own, 0)), scope, depth + 1);
                        self.negated(test, true)
                    }
                    None => self.other(),
                }
            }
            "comparison_operator" | "binary_expression" => self.comparison(node, scope, depth),
            "named_expression" => match node.child_by_field_name("value") {
                Some(value) => self.test(value, held, scope, depth + 1),
                None => self.other(),
            },
            _ => self.truth(node, held, awaited, scope, depth),
        }
    }

    /// The test of a value that has a name, when the code waits for that value before it tests it.
    fn waited_for(&mut self, test: u32) -> u32 {
        match self.table.tests.get(test as usize) {
            // Of an answer a part was read of, the part is waited for.
            Some(Test::Answer(site)) if !site.awaited && site.part.is_none() => {
                let site = Site {
                    awaited: true,
                    ..site.clone()
                };
                self.add(Test::Answer(site))
            }
            Some(Test::All(_) | Test::Any(_)) => self.other(),
            _ => test,
        }
    }

    /// Read `a and b and c`, along the left side, so a long chain does not nest. `first` is the
    /// place and the number of the first operand in a Python value that lists the operands of
    /// all nested operators. Returns the number of operands too.
    fn join(&mut self, node: Node<'t>, first: Operand, scope: usize, depth: usize) -> (u32, u32) {
        let py = is_py(self.lang);
        let join = join_of(node);
        // The operands, last first, each with the operator it belongs to and its side.
        let mut parts: Vec<(Node<'t>, Node<'t>, u32)> = Vec::new();
        let mut cur = node;
        let mut cut = false;
        loop {
            let (Some(left), Some(right)) = (
                cur.child_by_field_name("left"),
                cur.child_by_field_name("right"),
            ) else {
                return (self.other(), 0);
            };
            parts.push((right, cur, 1));
            if parts.len() >= MAX_OPERANDS {
                cut = true;
                break;
            }
            if join_of(left) == join {
                cur = left;
            } else {
                parts.push((left, cur, 0));
                break;
            }
        }
        parts.reverse();
        let (outer, base) = first.unwrap_or((place(node.byte_range()), 0));
        let mut count = 0u32;
        let mut tests = Vec::with_capacity(parts.len() + 1);
        if cut {
            self.table.cut = true;
            tests.push(self.other());
        }
        for (part, holder, side) in parts {
            let held = if cut {
                None
            } else if py {
                Some((outer, base + count))
            } else {
                Some((place(holder.byte_range()), side))
            };
            // Parentheses end a run of operands.
            let (test, n) = if py && join_of(part).is_some() && depth < MAX_TEST_DEPTH {
                self.join(part, held, scope, depth + 1)
            } else {
                (self.test(part, held, scope, depth + 1), 1)
            };
            count += n;
            // The same name twice asks the same.
            if !tests.contains(&test) {
                tests.push(test);
            }
        }
        let test = match join {
            Some(Join::And) => Test::All(tests),
            _ => Test::Any(tests),
        };
        (self.add(test), count)
    }

    fn constant(&self, node: Node<'t>) -> Option<Constant> {
        match literal(node, self.src, self.lang) {
            Some(Lit::Null | Lit::Bool(false)) => return Some(Constant::Nothing),
            Some(Lit::Bool(true)) => return Some(Constant::True),
            Some(Lit::Int(n)) => return Some(Constant::Integer(n)),
            Some(Lit::Str(s)) if s.is_empty() => return Some(Constant::Nothing),
            Some(Lit::Str(_)) => return Some(Constant::Text),
            None => {}
        }
        let node = unwrap_expr(node);
        let empty = matches!(
            node.kind(),
            "list" | "tuple" | "dictionary" | "array" | "object"
        ) && named_children(node).is_empty();
        empty.then_some(Constant::Nothing)
    }

    fn comparison(&mut self, node: Node<'t>, scope: usize, depth: usize) -> u32 {
        let Some((operator, left, right)) = compared(node) else {
            return self.other();
        };
        let own = place(node.byte_range());
        let equal = operator == Comparison::Equal;
        let equality = matches!(operator, Comparison::Equal | Comparison::NotEqual);
        let member = matches!(operator, Comparison::Member | Comparison::NotMember);
        match (self.constant(left), self.constant(right)) {
            (Some(_), Some(_)) => self.other(),
            // A comparison with nothing or with a boolean asks for the truth of the other side.
            (None, Some(Constant::Nothing)) if equality => {
                let test = self.test(left, Some((own, 0)), scope, depth + 1);
                let test = self.there(test, right);
                self.negated(test, equal)
            }
            (Some(Constant::Nothing), None) if equality => {
                let test = self.test(right, Some((own, 1)), scope, depth + 1);
                let test = self.there(test, left);
                self.negated(test, equal)
            }
            (None, Some(Constant::True)) if equality => {
                let test = self.test(left, Some((own, 0)), scope, depth + 1);
                self.negated(test, !equal)
            }
            (Some(Constant::True), None) if equality => {
                let test = self.test(right, Some((own, 1)), scope, depth + 1);
                self.negated(test, !equal)
            }
            (Some(Constant::Nothing | Constant::True), _)
            | (_, Some(Constant::Nothing | Constant::True)) => self.other(),
            (None, Some(Constant::Integer(n))) if !member => {
                self.number(node, left, operator, n, scope)
            }
            (Some(Constant::Integer(n)), None) if !member => {
                self.number(node, right, mirrored(operator), n, scope)
            }
            // What type a value has says nothing about what it holds, unless it is a number.
            _ if self.asks_type(left, right) || self.asks_type(right, left) => self.other(),
            // Nor does whether it is the same object as another one: two equal texts may be two.
            _ if asks_identity(node) => self.other(),
            _ if equality || member => {
                let site = self.site(node);
                self.add(Test::Compare(operator, site))
            }
            _ => self.other(),
        }
    }

    /// A call's answer compared with `None`, `null` or `undefined`: `False` is an answer.
    fn there(&mut self, test: u32, constant: Node<'t>) -> u32 {
        if literal(constant, self.src, self.lang) != Some(Lit::Null) {
            return test;
        }
        match self.table.tests.get(test as usize) {
            Some(Test::Answer(site)) => {
                let site = Site {
                    there: true,
                    ..site.clone()
                };
                self.add(Test::Answer(site))
            }
            _ => test,
        }
    }

    /// `typeof value` compared with the name of a type that is no number.
    fn asks_type(&self, value: Node<'t>, name: Node<'t>) -> bool {
        let value = unwrap_expr(value);
        value.kind() == "unary_expression"
            && value
                .child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "typeof")
            && !matches!(
                literal(name, self.src, self.lang),
                Some(Lit::Str(t)) if t == "number" || t == "bigint"
            )
    }

    /// The test a Python `any(test for x in xs)` or `all(...)` makes of every element.
    fn of_every(&self, call: Node<'t>) -> Option<Node<'t>> {
        let function = call.child_by_field_name("function")?;
        let name = self.src.get(function.byte_range())?;
        let elements = call.child_by_field_name("arguments")?;
        (is_py(self.lang)
            && function.kind() == "identifier"
            && matches!(name, b"any" | b"all")
            && elements.kind() == "generator_expression")
            .then(|| elements.child_by_field_name("body"))?
    }

    /// `value` compared with an integer.
    fn number(
        &mut self,
        node: Node<'t>,
        value: Node<'t>,
        operator: Comparison,
        n: i64,
        scope: usize,
    ) -> u32 {
        if let Some(answer) = self.answer_of(value, scope) {
            let site = Site {
                awaited: answer.awaited,
                ..self.site(answer.call)
            };
            return self.add(Test::Number(operator, n, site));
        }
        if matches!(operator, Comparison::Equal | Comparison::NotEqual) {
            let site = self.site(node);
            return self.add(Test::Compare(operator, site));
        }
        self.other()
    }

    /// The call whose answer `node` is, or is a part of.
    fn answer_of(&mut self, node: Node<'t>, scope: usize) -> Option<Answer<'t>> {
        let (mut cur, mut awaited) = unwrap_awaited(node);
        let mut part = None;
        let mut taken = false;
        for _ in 0..MAX_ANSWER_STEPS {
            (cur, awaited) = match cur.kind() {
                kind if is_call_kind(kind) => {
                    return Some(Answer {
                        call: cur,
                        part,
                        is_part: taken || part.is_some(),
                        awaited,
                    });
                }
                "attribute" | "member_expression" | "subscript_expression" => {
                    part.get_or_insert(place(cur.byte_range()));
                    unwrap_awaited(cur.child_by_field_name("object")?)
                }
                "subscript" => {
                    part.get_or_insert(place(cur.byte_range()));
                    unwrap_awaited(cur.child_by_field_name("value")?)
                }
                "identifier" => {
                    let bound = self.bound_to(cur, scope)?;
                    let is_part = bound.part;
                    taken |= is_part;
                    let value = bound.value?;
                    let meaning = self.meaning_of(value);
                    (meaning.value, meaning.awaited || awaited && !is_part)
                }
                _ => return None,
            };
        }
        self.table.cut = true;
        None
    }

    /// The truth of a value that is no operator, `awaited` when the code waits for it.
    fn truth(
        &mut self,
        node: Node<'t>,
        held: Operand,
        awaited: bool,
        scope: usize,
        depth: usize,
    ) -> u32 {
        if node.kind() == "identifier"
            && let Some(bound) = self.bound_to(node, scope)
            && !bound.part
            && let Some(value) = bound.value
            && self.meaning_of(value).is_test
        {
            let read_as = (value.id(), self.unnamed);
            let known = self.named.get(&read_as).copied();
            let test = known.unwrap_or_else(|| self.test(value, held, scope, depth + 1));
            // Data is given by its place in the operator around the name.
            if known.is_none()
                && !matches!(self.table.tests.get(test as usize), Some(Test::Data(..)))
            {
                self.named.insert(read_as, test);
            }
            return if awaited { self.waited_for(test) } else { test };
        }
        if let Some(answer) = self.answer_of(node, scope) {
            let call = answer.call;
            if let Some(test) = self.of_every(call) {
                return self.test(test, None, scope, depth + 1);
            }
            // A call that gets nothing says nothing about a value.
            let alone = call
                .child_by_field_name("function")
                .is_none_or(|f| f.kind() == "identifier");
            if alone && !self.gets_data(call) {
                return self.other();
            }
            let site = Site {
                part: answer.part,
                awaited: answer.awaited || awaited && !answer.is_part,
                ..self.site(call)
            };
            return self.add(Test::Answer(site));
        }
        if self.is_lookup(node) {
            let site = self.site(node);
            return self.add(Test::Answer(site));
        }
        match node.kind() {
            "identifier"
            | "attribute"
            | "member_expression"
            | "subscript"
            | "subscript_expression" => self.data(held),
            _ => self.other(),
        }
    }

    /// `table[key]` with a computed key.
    fn is_lookup(&self, node: Node<'t>) -> bool {
        let key = match node.kind() {
            "subscript" => node.child_by_field_name("subscript"),
            "subscript_expression" => node.child_by_field_name("index"),
            _ => None,
        };
        key.is_some_and(|k| k.kind() != "slice" && literal(k, self.src, self.lang).is_none())
    }

    fn site(&self, node: Node<'t>) -> Site {
        let span = hunterkai_parse::span(&node);
        Site {
            at: Place(span.start_byte, span.end_byte),
            line: span.start_line,
            text: if self.unnamed {
                String::new()
            } else {
                self.text(node)
            },
            part: None,
            awaited: false,
            there: false,
        }
    }

    /// The text of a check on one line, cut when it is long. The contents of longer strings are
    /// left out: the names and the place are enough to find a check, and what stands in a string
    /// can be a key. Detected secrets in the rest are masked.
    fn text(&self, node: Node<'t>) -> String {
        // Most calls hold no string, and the text ends after the first characters.
        let near = node.start_byte()..node.end_byte().min(node.start_byte() + MAX_SNIPPET + 1);
        let near = self.src.get(near).unwrap_or_default();
        let (left_out, read) = if near.iter().any(|b| matches!(b, b'"' | b'\'' | b'`')) {
            long_strings(node, self.src)
        } else {
            (Vec::new(), node.end_byte())
        };
        let mut line = Line::default();
        let mut from = node.start_byte();
        for contents in left_out {
            if contents.start >= from {
                self.quote(from..contents.start, &mut line);
                line.push("...");
                from = contents.end;
            }
        }
        self.quote(from..read.max(from), &mut line);
        if read < node.end_byte() {
            line.cut();
        }
        line.text
    }

    /// Add code to the text of a check, with the detected secrets in it masked.
    fn quote(&self, code: Range<usize>, line: &mut Line) {
        if line.full {
            return;
        }
        // Only the secrets that begin near enough to reach into the code are looked at.
        let near = self
            .secrets
            .partition_point(|s| s.range.start as usize + self.longest_secret <= code.start);
        let secrets: Vec<SecretSpan> = self
            .secrets
            .iter()
            .skip(near)
            .take_while(|s| (s.range.start as usize) < code.end)
            .filter(|s| code.start < s.range.end as usize)
            .map(|s| (*s).clone())
            .collect();
        let long = code.len() > MAX_SNIPPET;
        line.push(&crate::site_text(self.src, code, &secrets));
        if long {
            line.cut();
        }
    }
}

/// Text on one line that is cut when it gets long.
#[derive(Default)]
struct Line {
    text: String,
    written: usize,
    /// White space was read since the last character.
    space: bool,
    /// Nothing more is taken.
    full: bool,
}

impl Line {
    fn push(&mut self, text: &str) {
        for c in text.chars() {
            if self.full {
                return;
            }
            if c.is_whitespace() {
                self.space = self.written > 0;
                continue;
            }
            if std::mem::take(&mut self.space) {
                self.put(' ');
            }
            self.put(c);
        }
    }

    fn put(&mut self, c: char) {
        if self.written >= MAX_SITE_TEXT {
            self.cut();
        }
        if !self.full {
            self.text.push(c);
            self.written += 1;
        }
    }

    fn cut(&mut self) {
        if !self.full {
            self.text.push_str("...");
            self.full = true;
        }
    }
}

/// The contents of the longer strings in the code of `node`, in order, without what is
/// interpolated into them; and where the reading stopped, which is near the beginning of `node`
/// when it holds much code.
fn long_strings(node: Node<'_>, src: &[u8]) -> (Vec<Range<usize>>, usize) {
    let mut out = Vec::new();
    let mut read = node.start_byte();
    let mut cursor = node.walk();
    'nodes: for _ in 0..MAX_TEXT_NODES {
        let here = cursor.node();
        read = here.start_byte();
        if matches!(here.kind(), "string" | "template_string") {
            contents_of(here, src, &mut out);
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                read = node.end_byte();
                break 'nodes;
            }
        }
    }
    // A string interpolated into another one was found after what follows it there.
    out.sort_by_key(|contents| contents.start);
    (out, read)
}

/// Add the contents of one string, unless it is short or names the scheme of an address.
fn contents_of(string: Node<'_>, src: &[u8], out: &mut Vec<Range<usize>>) {
    let text = src.get(string.byte_range()).unwrap_or_default();
    // Letters may stand before the quotes of a Python string, and there may be three.
    let letters = text.iter().take_while(|b| b.is_ascii_alphabetic()).count();
    let quote = text.get(letters).copied().unwrap_or_default();
    let run = |quotes: usize| {
        text.len() >= letters + 2 * quotes
            && text.iter().skip(letters).take(quotes).all(|b| *b == quote)
            && text.iter().rev().take(quotes).all(|b| *b == quote)
    };
    let quotes = [3, 1].into_iter().find(|n| run(*n)).unwrap_or(0);
    let mut from = string.start_byte() + letters + quotes;
    let end = string.end_byte() - quotes;
    let mut runs = Vec::new();
    let mut cursor = string.walk();
    for part in string
        .named_children(&mut cursor)
        .take(MAX_TEXT_NODES)
        .filter(|p| matches!(p.kind(), "interpolation" | "template_substitution"))
    {
        runs.push(from..part.start_byte().max(from));
        from = part.end_byte();
    }
    runs.push(from..end.max(from));
    let length: usize = runs.iter().map(ExactSizeIterator::len).sum();
    let scheme = runs.len() == 1 && src.get(from..end).is_some_and(|t| t.ends_with(b"://"));
    if length > MAX_SHOWN_STRING && !scheme {
        out.extend(runs.into_iter().filter(|r| !r.is_empty()));
    }
}

/// The code that runs only after what stands at `node` has run, as far as the syntax says: the
/// rest of the statement list its statement stands in, or a part of that statement when it runs
/// on some ways only (a branch without braces, the right side of an operator, one turn of a
/// loop). The range begins with that code, so a place in it comes after `node` when it stands
/// behind it.
///
/// The answer for `node` holds for every ancestor on the way to that code too, and `known` keeps
/// it for them. So the names of `a = b = c = x`, which stand in one another's assignments, do not
/// each climb the whole way.
fn sure_within<'t>(
    node: Node<'t>,
    ancestors: &[(Node<'t>, Option<&'t str>)],
    known: &mut [Option<Range<usize>>],
) -> Range<usize> {
    let mut child = node;
    // How many ancestors stand above `child`.
    let mut above = ancestors.len();
    let within = loop {
        let Some((parent, _)) = above.checked_sub(1).and_then(|i| ancestors.get(i)) else {
            break child.byte_range();
        };
        let at = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|c| c.id() == child.id())
        };
        let goes_on = match parent.kind() {
            "expression_statement"
            | "assignment"
            | "assignment_expression"
            | "variable_declarator"
            | "variable_declaration"
            | "lexical_declaration"
            | "export_statement"
            | "named_expression"
            | "parenthesized_expression"
            | "sequence_expression"
            | "comparison_operator"
            | "not_operator"
            | "unary_expression"
            | "await"
            | "await_expression"
            | "call"
            | "argument_list"
            | "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "array_pattern"
            | "object_pattern"
            | "pair_pattern" => true,
            "boolean_operator" | "binary_expression" => at("left"),
            "if_statement" | "while_statement" => at("condition"),
            "for_statement" => at("initializer"),
            _ => false,
        };
        if !goes_on {
            // The name of a loop holds an element in its body, and a test comes before what
            // it decides about.
            let whole = is_block(*parent)
                || matches!(parent.kind(), "switch_case" | "switch_default")
                || matches!(parent.kind(), "for_statement" | "for_in_statement") && at("left")
                || parent.kind() == "elif_clause" && at("condition");
            break if whole { *parent } else { child }.byte_range();
        }
        above -= 1;
        if let Some(Some(within)) = known.get(above) {
            break within.clone();
        }
        child = *parent;
    };
    for answer in known.iter_mut().skip(above) {
        *answer = Some(within.clone());
    }
    within
}

fn is_loop_kind(kind: &str) -> bool {
    matches!(
        kind,
        "for_statement"
            | "for_in_statement"
            | "while_statement"
            | "do_statement"
            | "list_comprehension"
            | "set_comprehension"
            | "dictionary_comprehension"
            | "generator_expression"
    )
}

/// Where the part of a loop starts that runs in every turn.
fn repeated_from(turns: Node<'_>) -> usize {
    turns
        .child_by_field_name("initializer")
        .map_or(turns.start_byte(), |first| first.end_byte())
}

/// The field the destructuring pattern `child` sits in; a name inside it may need it.
fn field_in(parent: Option<Node<'_>>, child: Node<'_>) -> Option<&'static str> {
    let parent = parent?;
    ["left", "name", "pattern", "parameter"]
        .into_iter()
        .find(|f| {
            parent
                .child_by_field_name(f)
                .is_some_and(|c| c.id() == child.id())
        })
}

/// The table entry a node may give rise to. `guards` keeps, by node id, whether the handlers of
/// a `try` statement all leave: its body may hold any number of calls.
fn split<'t>(
    node: Node<'t>,
    ancestors: &[(Node<'t>, Option<&'t str>)],
    scope: usize,
    guards: &mut FxHashMap<usize, bool>,
) -> Option<Split<'t>> {
    let above = |n: usize| {
        ancestors
            .len()
            .checked_sub(n)
            .and_then(|i| ancestors.get(i))
            .map(|(a, _)| *a)
    };
    let parent = above(1);
    let mut guarded = None;
    match node.kind() {
        // The `if` of an `else if` belongs to the statement around it.
        "if_statement" if parent.is_some_and(|p| p.kind() == "else_clause") => return None,
        "binary_expression" if join_of(node).is_none() => return None,
        "arrow_function"
            if node
                .child_by_field_name("body")
                .is_none_or(|b| b.kind() == "statement_block") =>
        {
            return None;
        }
        "expression_statement" => {
            if !is_call(unwrap_expr(first_named(node)?)) {
                return None;
            }
            if let (Some(body), Some(attempt), Some(block)) = (parent, above(2), above(3))
                && attempt.kind() == "try_statement"
                && is_block(block)
                && attempt
                    .child_by_field_name("body")
                    .is_some_and(|b| b.id() == body.id())
                && *guards
                    .entry(attempt.id())
                    .or_insert_with(|| handlers_leave(attempt))
            {
                guarded = Some((attempt, block));
            }
        }
        _ => {}
    }
    let block = parent
        .filter(|p| is_block(*p))
        .map(|p| (p, above(2).is_some_and(|f| is_function(f.kind()))));
    Some(Split {
        node,
        scope,
        nested: parent.is_some_and(|p| p.kind() == node.kind()),
        block,
        guarded,
    })
}

/// Do all handlers of this `try` statement leave, so that the code after it runs only when its
/// body came to its end? A `finally` clause does not change that.
fn handlers_leave(attempt: Node<'_>) -> bool {
    let mut handlers = 0usize;
    for clause in named_children(attempt) {
        let body = match clause.kind() {
            "except_clause" | "except_group_clause" => named_children(clause).pop(),
            "catch_clause" => clause.child_by_field_name("body"),
            _ => continue,
        };
        if !body.is_some_and(leaves) {
            return false;
        }
        handlers += 1;
    }
    handlers > 0
}

/// Can control come to the end of this block? Also true when that is not known.
fn runs_out(block: Node<'_>, depth: usize) -> bool {
    let Some(last) = last_statement(block) else {
        return true;
    };
    if depth > MAX_TEST_DEPTH {
        return true;
    }
    match last.kind() {
        "if_statement" => {
            let (arms, otherwise, complete) = arms(last);
            !complete
                || otherwise
                    .and_then(else_body)
                    .is_none_or(|b| runs_out(b, depth + 1))
                || arms.iter().any(|a| runs_out(a.body, depth + 1))
        }
        // A context manager may swallow the exception a body ends with (`suppress`).
        "with_statement" => true,
        "try_statement" => {
            let mut body = last
                .child_by_field_name("body")
                .is_none_or(|b| runs_out(b, depth + 1));
            for clause in named_children(last) {
                match clause.kind() {
                    "else_clause" => {
                        body = body && else_body(clause).is_none_or(|b| runs_out(b, depth + 1));
                    }
                    "except_clause" | "except_group_clause" | "catch_clause" => {
                        let handler = clause
                            .child_by_field_name("body")
                            .or_else(|| named_children(clause).pop());
                        if handler.is_none_or(|b| runs_out(b, depth + 1)) {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
            body
        }
        _ => !leaves(last),
    }
}

/// How control leaves a block at the end of `node`, if it does.
fn way_out(node: Node<'_>) -> Option<Way> {
    let last = last_statement(node)?;
    match last.kind() {
        "return_statement" | "continue_statement" | "break_statement" => Some(Way::Left),
        "raise_statement" | "throw_statement" => Some(Way::Raised),
        "expression_statement" => {
            let call = unwrap_expr(first_named(last)?);
            is_call(call).then(|| Way::Called(place(call.byte_range())))
        }
        _ => None,
    }
}

/// Does control surely leave on this way? Whether a call comes back is not known here.
fn is_sure(way: &Way) -> bool {
    matches!(way, Way::Left | Way::Raised)
}

fn is_call_kind(kind: &str) -> bool {
    matches!(kind, "call" | "call_expression")
}

fn is_call(node: Node<'_>) -> bool {
    is_call_kind(node.kind())
}

/// The operands of a Python value that joins conditions, in order, through nested operators.
fn flat(node: Node<'_>) -> Vec<Place> {
    let mut out = Vec::new();
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if out.len() >= MAX_OPERANDS {
            return Vec::new();
        }
        if n.kind() == "boolean_operator" {
            stack.extend(n.child_by_field_name("right"));
            stack.extend(n.child_by_field_name("left"));
        } else {
            out.push(place(n.byte_range()));
        }
    }
    out
}

/// The operator and the two operands of a comparison.
pub(crate) fn compared(node: Node<'_>) -> Option<(Comparison, Node<'_>, Node<'_>)> {
    let (operator, left, right) = if node.kind() == "comparison_operator" {
        let mut cursor = node.walk();
        let mut operators = node.children_by_field_name("operators", &mut cursor);
        let operator = operators.next()?.kind();
        match named_children(node).as_slice() {
            // `a < b < c` is no comparison of two operands.
            [left, right] => (operator, *left, *right),
            _ => return None,
        }
    } else {
        (
            node.child_by_field_name("operator")?.kind(),
            node.child_by_field_name("left")?,
            node.child_by_field_name("right")?,
        )
    };
    let comparison = match operator {
        "==" | "===" | "is" => Comparison::Equal,
        "!=" | "!==" | "<>" | "is not" => Comparison::NotEqual,
        "in" => Comparison::Member,
        "not in" => Comparison::NotMember,
        "<" => Comparison::Less,
        "<=" => Comparison::LessEqual,
        ">" => Comparison::Greater,
        ">=" => Comparison::GreaterEqual,
        _ => return None,
    };
    Some((comparison, left, right))
}

/// Python's `a is b` and `a is not b`.
fn asks_identity(comparison: Node<'_>) -> bool {
    let mut cursor = comparison.walk();
    let mut operators = comparison.children_by_field_name("operators", &mut cursor);
    operators.any(|o| matches!(o.kind(), "is" | "is not"))
}

/// The comparison with its operands exchanged.
fn mirrored(operator: Comparison) -> Comparison {
    match operator {
        Comparison::Less => Comparison::Greater,
        Comparison::LessEqual => Comparison::GreaterEqual,
        Comparison::Greater => Comparison::Less,
        Comparison::GreaterEqual => Comparison::LessEqual,
        other => other,
    }
}

#[cfg(test)]
mod tests;
