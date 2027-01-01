//! Type annotations: the text as written and the main type name with wrappers removed.
//!
//! The name is computed from the annotation text with a small parser for Python type
//! expressions, so string annotations (`"Session"`, `Optional["models.User"]`) work the same as
//! plain ones. Rules, all standard typing semantics:
//!
//! * transparent wrappers give their first argument: `Optional[X]`, `Annotated[X, ...]`,
//!   `Final[X]`, `ClassVar[X]`, `Required[X]`, `NotRequired[X]`, `ReadOnly[X]`, `Type[X]`;
//! * homogeneous collections give their element type: `List[X]`, `Sequence[X]`, `Set[X]`,
//!   `Iterable[X]`, `Tuple[X, ...]` and similar, so a parameter typed `List[UploadFile]` is
//!   resolved like its elements;
//! * a union with exactly one member besides `None` gives that member (`X | None`,
//!   `Union[X, None]`); other unions have no single name;
//! * any other subscripted type gives its base (`Dict[str, int]` -> `Dict`,
//!   `Request[Any]` -> `Request`);
//! * the name is a dotted path in the source's own names (`db.Session`); the binder resolves its
//!   first segment through imports. Wrapper names match on their last segment, so
//!   `typing.Optional[X]` and `t.Optional[X]` behave like `Optional[X]`.
//!
//! The items after the type in `Annotated[X, ...]` are its metadata. Names and calls among them
//! are kept as [`TypeAnn::metadata`] (`Depends(get_db)` -> `Depends()`), also when the
//! `Annotated` is wrapped in `Optional[...]` or `... | None`; frameworks read them as they read
//! a parameter's default value.

use std::cell::Cell;

use hunterkai_ir::{Text, TypeAnn};

use crate::text::{TEXT_CAP, cap};

/// Set when reading an annotation reached one of the bounds below: its name, or metadata of it,
/// is missing.
pub(crate) type Cut = Cell<bool>;

/// Annotations longer than this are not parsed for a name.
const MAX_PARSE_BYTES: usize = 4096;
/// Nesting limit of the type-expression parser (also bounds nested string annotations).
const MAX_DEPTH: u32 = 32;

const TRANSPARENT: &[&str] = &[
    "Optional",
    "Annotated",
    "Final",
    "ClassVar",
    "Required",
    "NotRequired",
    "ReadOnly",
    "Type",
    "type",
];

const ELEMENT_WRAPPERS: &[&str] = &[
    "List",
    "list",
    "Sequence",
    "MutableSequence",
    "Iterable",
    "Iterator",
    "Collection",
    "Set",
    "set",
    "FrozenSet",
    "frozenset",
    "AbstractSet",
    "MutableSet",
    "Deque",
    "deque",
    "AsyncIterable",
    "AsyncIterator",
    "Generator",
    "AsyncGenerator",
];

/// Most `Annotated` metadata items kept per annotation.
const MAX_METADATA: usize = 8;

/// Build a [`TypeAnn`] from the annotation's source text, setting `cut` when it reached a bound.
pub(crate) fn type_ann(text: &str, cut: &Cut) -> TypeAnn {
    let ty = parse(text, 0, cut);
    TypeAnn {
        text: cap(text.trim(), TEXT_CAP).into(),
        name: ty.as_ref().and_then(|t| resolve(t, 0, cut)).map(Text::from),
        metadata: ty
            .as_ref()
            .map(|t| annotated_metadata(t, 0, cut))
            .unwrap_or_default()
            .into_iter()
            .map(Text::from)
            .collect(),
    }
}

/// True when the text is an `Annotated[...]` type expression (`typing.Annotated[...]`, `t.Annotated[...]`
/// included): a value with this text is a type, not data. Sets `cut` when a bound kept it from
/// being read.
pub(crate) fn is_annotated_type(text: &str, cut: &Cut) -> bool {
    let Some(ty) = parse(text, 0, cut) else {
        return false;
    };
    matches!(unquoted(&ty), Ty::Name(n, args) if last_segment(n) == "Annotated" && !args.is_empty())
}

/// The metadata items of the `Annotated[T, ...]` an annotation is or wraps (`Optional[...]`,
/// `X | None`): names as written and calls with `()` appended, at most [`MAX_METADATA`].
fn annotated_metadata(ty: &Ty, depth: u32, cut: &Cut) -> Vec<String> {
    if depth > MAX_DEPTH {
        cut.set(true);
        return Vec::new();
    }
    match ty {
        Ty::Name(name, args) => {
            let last = last_segment(name);
            if last == "Annotated" {
                let mut items: Vec<String> = args
                    .iter()
                    .skip(1)
                    .filter_map(|a| match a {
                        Ty::Call(n) if is_name(n) => Some(cap(&format!("{n}()"), TEXT_CAP)),
                        Ty::Name(n, inner) if inner.is_empty() && is_name(n) => {
                            Some(cap(n, TEXT_CAP))
                        }
                        // Strings, numbers and displays are literals, not markers.
                        _ => None,
                    })
                    .take(MAX_METADATA + 1)
                    .collect();
                if items.len() > MAX_METADATA {
                    cut.set(true);
                    items.truncate(MAX_METADATA);
                }
                return items;
            }
            if TRANSPARENT.contains(&last) {
                return args
                    .first()
                    .map(|a| annotated_metadata(a, depth + 1, cut))
                    .unwrap_or_default();
            }
            if last == "Union" {
                return single_member(args)
                    .map(|m| annotated_metadata(m, depth + 1, cut))
                    .unwrap_or_default();
            }
            Vec::new()
        }
        Ty::Union(members) => single_member(members)
            .map(|m| annotated_metadata(m, depth + 1, cut))
            .unwrap_or_default(),
        Ty::Quoted(inner) => annotated_metadata(inner, depth + 1, cut),
        Ty::None | Ty::Call(_) | Ty::Other => Vec::new(),
    }
}

/// The only member of a union besides `None`, if there is exactly one.
fn single_member(members: &[Ty]) -> Option<&Ty> {
    let mut real = members.iter().filter(|m| **m != Ty::None);
    let one = real.next()?;
    real.next().is_none().then_some(one)
}

/// True when the annotation is `ClassVar[...]` (a class attribute, not an instance field). Its
/// text was read once already, for its name, which noted the bounds it reaches.
pub(crate) fn is_class_var(text: &str) -> bool {
    let Some(ty) = parse(text, 0, &Cut::default()) else {
        return false;
    };
    matches!(unquoted(&ty), Ty::Name(n, _) if last_segment(n) == "ClassVar")
}

/// A type with the quotes of a string annotation removed (`"Session"` -> `Session`).
fn unquoted(ty: &Ty) -> &Ty {
    let mut cur = ty;
    for _ in 0..MAX_DEPTH {
        match cur {
            Ty::Quoted(inner) => cur = inner,
            _ => break,
        }
    }
    cur
}

/// True for a dotted name that can be a Python name (not a number).
fn is_name(n: &str) -> bool {
    n.chars()
        .next()
        .is_some_and(|c| c == '_' || c.is_alphabetic() || !c.is_ascii())
}

#[derive(Clone, Debug, PartialEq)]
enum Ty {
    /// A dotted name with optional subscript arguments.
    Name(String, Vec<Ty>),
    None,
    /// `X | Y`.
    Union(Vec<Ty>),
    /// A call of a dotted name (`Depends(get_db)`): no type name, but `Annotated` metadata.
    Call(String),
    /// A string: a forward reference as a type, a literal as `Annotated` metadata.
    Quoted(Box<Ty>),
    /// Something without a type name: literals, lists, `...`.
    Other,
}

fn parse(text: &str, depth: u32, cut: &Cut) -> Option<Ty> {
    if text.len() > MAX_PARSE_BYTES || depth > MAX_DEPTH {
        cut.set(true);
        return None;
    }
    let toks = tokenize(text)?;
    let mut p = Parser {
        toks: &toks,
        pos: 0,
        depth,
        cut,
    };
    let ty = p.union()?;
    if p.pos != toks.len() {
        return None;
    }
    Some(ty)
}

fn resolve(ty: &Ty, depth: u32, cut: &Cut) -> Option<String> {
    if depth > MAX_DEPTH {
        cut.set(true);
        return None;
    }
    match ty {
        Ty::None | Ty::Call(_) | Ty::Other => None,
        Ty::Quoted(inner) => resolve(inner, depth + 1, cut),
        Ty::Union(members) => union_member(members, depth, cut),
        Ty::Name(name, args) => {
            let last = last_segment(name);
            if args.is_empty() {
                return Some(name.clone());
            }
            if TRANSPARENT.contains(&last) || ELEMENT_WRAPPERS.contains(&last) {
                return args.first().and_then(|a| resolve(a, depth + 1, cut));
            }
            if last == "Union" {
                return union_member(args, depth, cut);
            }
            if last == "Tuple" || last == "tuple" {
                // `Tuple[X, ...]` is homogeneous; so is a tuple whose members all agree.
                let names: Vec<Option<String>> = args
                    .iter()
                    .filter(|a| !matches!(a, Ty::Other))
                    .map(|a| resolve(a, depth + 1, cut))
                    .collect();
                if let Some(Some(first)) = names.first()
                    && names.iter().all(|n| n.as_ref() == Some(first))
                {
                    return Some(first.clone());
                }
            }
            Some(name.clone())
        }
    }
}

fn union_member(members: &[Ty], depth: u32, cut: &Cut) -> Option<String> {
    let real: Vec<&Ty> = members.iter().filter(|m| **m != Ty::None).collect();
    match real.as_slice() {
        [one] => resolve(one, depth + 1, cut),
        _ => None,
    }
}

fn last_segment(name: &str) -> &str {
    name.rsplit('.').next().unwrap_or(name)
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Dot,
    Comma,
    Pipe,
    Open(char),
    Close(char),
    Other,
}

fn tokenize(text: &str) -> Option<Vec<Tok>> {
    let mut toks = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\r' | '\n' | '\\' | '\x0c' => {}
            '#' => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        break;
                    }
                }
            }
            '.' => {
                if chars.peek() == Some(&'.') {
                    while chars.peek() == Some(&'.') {
                        chars.next();
                    }
                    toks.push(Tok::Other);
                } else {
                    toks.push(Tok::Dot);
                }
            }
            ',' => toks.push(Tok::Comma),
            '|' => toks.push(Tok::Pipe),
            '[' | '(' | '{' => toks.push(Tok::Open(c)),
            ']' | ')' | '}' => toks.push(Tok::Close(c)),
            '"' | '\'' => {
                let triple = {
                    let mut look = chars.clone();
                    look.next() == Some(c) && look.next() == Some(c)
                };
                if triple {
                    chars.next();
                    chars.next();
                }
                let mut s = String::new();
                loop {
                    let n = chars.next()?;
                    if n == '\\' {
                        s.push(chars.next()?);
                        continue;
                    }
                    if n == c {
                        if !triple {
                            break;
                        }
                        let mut look = chars.clone();
                        if look.next() == Some(c) && look.next() == Some(c) {
                            chars.next();
                            chars.next();
                            break;
                        }
                    }
                    s.push(n);
                }
                toks.push(Tok::Str(s));
            }
            c if c == '_' || c.is_alphanumeric() || !c.is_ascii() => {
                let mut s = String::from(c);
                while let Some(&n) = chars.peek() {
                    if n == '_' || n.is_alphanumeric() || !n.is_ascii() {
                        s.push(n);
                        chars.next();
                    } else {
                        break;
                    }
                }
                // String prefixes (`r"..."`, `b'...'`) are literal annotations, not names.
                let is_prefix = s.len() <= 2
                    && s.chars()
                        .all(|ch| matches!(ch.to_ascii_lowercase(), 'r' | 'b' | 'u'))
                    && matches!(chars.peek(), Some('"' | '\''));
                if !is_prefix {
                    toks.push(Tok::Ident(s));
                }
            }
            _ => toks.push(Tok::Other),
        }
    }
    Some(toks)
}

struct Parser<'a> {
    toks: &'a [Tok],
    pos: usize,
    depth: u32,
    cut: &'a Cut,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn union(&mut self) -> Option<Ty> {
        let first = self.atom()?;
        if self.peek() != Some(&Tok::Pipe) {
            return Some(first);
        }
        let mut members = vec![first];
        while self.peek() == Some(&Tok::Pipe) {
            self.pos += 1;
            members.push(self.atom()?);
        }
        Some(Ty::Union(members))
    }

    fn atom(&mut self) -> Option<Ty> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            self.cut.set(true);
            return None;
        }
        let ty = match self.peek()?.clone() {
            Tok::Ident(first) => {
                self.pos += 1;
                let mut name = first;
                while self.peek() == Some(&Tok::Dot) {
                    match self.toks.get(self.pos + 1) {
                        Some(Tok::Ident(seg)) => {
                            name.push('.');
                            name.push_str(seg);
                            self.pos += 2;
                        }
                        _ => return None,
                    }
                }
                if name == "None" {
                    Ty::None
                } else if self.peek() == Some(&Tok::Open('[')) {
                    self.pos += 1;
                    let args = self.args(']')?;
                    Ty::Name(name, args)
                } else if self.peek() == Some(&Tok::Open('(')) {
                    // A call in an annotation (`Depends(...)`): no type name; its arguments
                    // are skipped.
                    self.pos += 1;
                    self.skip_group(')')?;
                    Ty::Call(name)
                } else {
                    Ty::Name(name, Vec::new())
                }
            }
            Tok::Str(s) => {
                self.pos += 1;
                Ty::Quoted(Box::new(
                    parse(&s, self.depth + 1, self.cut).unwrap_or(Ty::Other),
                ))
            }
            Tok::Open(open) => {
                self.pos += 1;
                let close = match open {
                    '[' => ']',
                    '(' => ')',
                    _ => '}',
                };
                if open == '(' {
                    // A parenthesised type: `(X | None)`.
                    let inner = self.union()?;
                    if self.peek() != Some(&Tok::Close(')')) {
                        self.skip_group(close)?;
                        Ty::Other
                    } else {
                        self.pos += 1;
                        inner
                    }
                } else {
                    self.skip_group(close)?;
                    Ty::Other
                }
            }
            Tok::Other => {
                self.pos += 1;
                Ty::Other
            }
            Tok::Dot | Tok::Comma | Tok::Pipe | Tok::Close(_) => return None,
        };
        self.depth -= 1;
        Some(ty)
    }

    /// Comma-separated arguments up to `close` (already past the opening bracket).
    fn args(&mut self, close: char) -> Option<Vec<Ty>> {
        let mut args = Vec::new();
        loop {
            if self.peek() == Some(&Tok::Close(close)) {
                self.pos += 1;
                return Some(args);
            }
            args.push(self.union()?);
            match self.peek()? {
                Tok::Comma => self.pos += 1,
                Tok::Close(c) if *c == close => {}
                _ => return None,
            }
        }
    }

    /// Skip tokens up to the matching `close` (already past the opening bracket).
    fn skip_group(&mut self, close: char) -> Option<()> {
        let mut stack = vec![close];
        while let Some(tok) = self.toks.get(self.pos) {
            self.pos += 1;
            match tok {
                Tok::Open(o) => {
                    if stack.len() > MAX_DEPTH as usize {
                        self.cut.set(true);
                        return None;
                    }
                    stack.push(match o {
                        '[' => ']',
                        '(' => ')',
                        _ => '}',
                    });
                }
                Tok::Close(c) => {
                    if stack.pop() != Some(*c) {
                        return None;
                    }
                    if stack.is_empty() {
                        return Some(());
                    }
                }
                _ => {}
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The annotation `s` writes, and whether it reached a bound.
    fn read(s: &str) -> (TypeAnn, bool) {
        let cut = Cut::default();
        let ann = super::type_ann(s, &cut);
        (ann, cut.get())
    }

    fn type_ann(s: &str) -> TypeAnn {
        read(s).0
    }

    fn name(s: &str) -> Option<Text> {
        type_ann(s).name
    }

    #[test]
    fn an_annotation_past_a_bound_says_so() {
        let nested = |n: usize| format!("{}Session{}", "Optional[".repeat(n), "]".repeat(n));
        let (shallow, cut) = read(&nested(20));
        assert_eq!((shallow.name.as_deref(), cut), (Some("Session"), false));
        let (deep, cut) = read(&nested(MAX_DEPTH as usize + 1));
        assert_eq!((deep.name, cut), (None, true));
        let long = format!("Literal[{}]", "'a', ".repeat(MAX_PARSE_BYTES / 5));
        assert!(read(&long).1);
        let marked = |n: usize| format!("Annotated[str{}]", ", Depends(a)".repeat(n));
        assert!(!read(&marked(MAX_METADATA)).1);
        let (many, cut) = read(&marked(MAX_METADATA + 1));
        assert_eq!((many.metadata.len(), cut), (MAX_METADATA, true));
        // Text that is no type reaches no bound.
        assert_eq!(read("Optional["), (type_ann("Optional["), false));
    }

    #[test]
    fn plain_and_dotted_names() {
        assert_eq!(name("Session").as_deref(), Some("Session"));
        assert_eq!(name("db.Session").as_deref(), Some("db.Session"));
        assert_eq!(
            name(" sqlalchemy.orm.Session ").as_deref(),
            Some("sqlalchemy.orm.Session")
        );
        assert_eq!(name("None"), None);
    }

    #[test]
    fn strips_wrappers() {
        assert_eq!(name("Optional[Session]").as_deref(), Some("Session"));
        assert_eq!(
            name("typing.Optional[db.Session]").as_deref(),
            Some("db.Session")
        );
        assert_eq!(name("Union[Session, None]").as_deref(), Some("Session"));
        assert_eq!(name("Session | None").as_deref(), Some("Session"));
        assert_eq!(name("None | Session").as_deref(), Some("Session"));
        assert_eq!(
            name("Annotated[Session, Depends(get_db)]").as_deref(),
            Some("Session")
        );
        assert_eq!(
            name("Annotated[str, Query(max_length=5)]").as_deref(),
            Some("str")
        );
        assert_eq!(name("List[UploadFile]").as_deref(), Some("UploadFile"));
        assert_eq!(name("list[Optional[User]]").as_deref(), Some("User"));
        assert_eq!(name("Tuple[int, ...]").as_deref(), Some("int"));
        assert_eq!(name("tuple[int, str]").as_deref(), Some("tuple"));
        assert_eq!(name("ClassVar[int]").as_deref(), Some("int"));
        assert_eq!(name("Dict[str, Any]").as_deref(), Some("Dict"));
        assert_eq!(name("Request[Any]").as_deref(), Some("Request"));
    }

    #[test]
    fn ambiguous_unions_have_no_name() {
        assert_eq!(name("int | str"), None);
        assert_eq!(name("Union[int, str]"), None);
        assert_eq!(name("Optional[int | str]"), None);
    }

    #[test]
    fn string_annotations() {
        assert_eq!(name("\"Session\"").as_deref(), Some("Session"));
        assert_eq!(name("'models.User'").as_deref(), Some("models.User"));
        assert_eq!(
            name("Optional['models.User']").as_deref(),
            Some("models.User")
        );
        assert_eq!(name("\"Optional[\\\"User\\\"]\"").as_deref(), Some("User"));
        assert_eq!(name("Literal['a', 'b']").as_deref(), Some("Literal"));
    }

    #[test]
    fn malformed_and_hostile_text() {
        assert_eq!(name(""), None);
        assert_eq!(name("Optional["), None);
        assert_eq!(name("a b"), None);
        assert_eq!(name("[int, str]"), None);
        assert_eq!(name("'unterminated"), None);
        assert_eq!(name("Depends(get_db)"), None);
        let deep = format!("{}int{}", "List[".repeat(500), "]".repeat(500));
        assert_eq!(name(&deep), None);
        let nested_str = format!("{}int{}", "'".repeat(200), "'".repeat(200));
        let _ = name(&nested_str);
        assert_eq!(name(&"x".repeat(10_000)), None);
        assert_eq!(name("(Session | None)").as_deref(), Some("Session"));
        assert_eq!(
            name("Optional[\n    Session,  # the db\n]").as_deref(),
            Some("Session")
        );
    }

    #[test]
    fn class_var_detection() {
        assert!(is_class_var("ClassVar[int]"));
        assert!(is_class_var("typing.ClassVar[Dict[str, int]]"));
        assert!(is_class_var("ClassVar"));
        assert!(!is_class_var("int"));
        assert!(!is_class_var("Optional[ClassVar]"));
    }

    #[test]
    fn annotated_metadata_keeps_names_and_calls() {
        let meta = |s: &str| type_ann(s).metadata;
        assert_eq!(
            meta("Annotated[Session, Depends(get_db)]"),
            vec!["Depends()"]
        );
        assert_eq!(
            meta("typing.Annotated[str, fastapi.Query(max_length=5), Strict, 3, 'doc']"),
            vec!["fastapi.Query()", "Strict"]
        );
        assert_eq!(
            meta("Optional[Annotated[User, Security(current_user, scopes=['me'])]]"),
            vec!["Security()"]
        );
        assert_eq!(meta("Annotated[int, Path()] | None"), vec!["Path()"]);
        assert_eq!(meta("\"Annotated[Db, Depends()]\""), vec!["Depends()"]);
        assert!(meta("Session").is_empty());
        assert!(meta("Depends(get_db)").is_empty());
        assert!(meta("Annotated[int | str, Query()] | bytes").is_empty());
        assert_eq!(
            type_ann("Annotated[Session, Depends(get_db)]")
                .name
                .as_deref(),
            Some("Session")
        );
    }

    #[test]
    fn annotated_metadata_is_bounded() {
        let many = format!("Annotated[int, {}]", vec!["M()"; 100].join(", "));
        assert_eq!(type_ann(&many).metadata.len(), MAX_METADATA);
        let long = format!("Annotated[int, {}()]", "a".repeat(5000));
        assert!(type_ann(&long).metadata.iter().all(|m| m.len() <= TEXT_CAP));
        let deep = format!(
            "{}Annotated[int, Depends()]{}",
            "Optional[".repeat(100),
            "]".repeat(100)
        );
        assert!(type_ann(&deep).metadata.is_empty());
    }

    #[test]
    fn annotated_type_expressions() {
        assert!(is_annotated_type(
            "Annotated[Session, Depends(get_db)]",
            &Cut::default()
        ));
        assert!(is_annotated_type(
            "typing.Annotated[int, Path()]",
            &Cut::default()
        ));
        assert!(!is_annotated_type("Annotated", &Cut::default()));
        assert!(!is_annotated_type("items[0]", &Cut::default()));
        assert!(!is_annotated_type("Optional[Session]", &Cut::default()));
    }

    #[test]
    fn type_ann_caps_text() {
        let long = format!("Optional[{}]", "A".repeat(500));
        let t = type_ann(&long);
        assert!(t.text.len() <= TEXT_CAP);
        assert_eq!(t.name.as_deref(), Some("A".repeat(500).as_str()));
    }
}
