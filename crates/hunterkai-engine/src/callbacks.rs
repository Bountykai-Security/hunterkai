//! What tells the functions of a file apart that have no name of their own.
//!
//! A program that registers its handlers as callbacks (`app.get("/run", adminOnly, (req, res) =>
//! ...)`) has many functions of one name: the lowerer calls each of them `app.get` and adds a
//! counter, which only says where the function stands in the file. Occurrence ids and cone
//! signatures leave that counter out ([`hunterkai_core::occurrence::stable_symbol`]), so they
//! need something else to tell the handler of one route from the handler of another. This module
//! reads it from the expression the function is written in:
//!
//! * the calls it is an argument of, from the innermost to the outermost, each with the calls
//!   its receiver chain makes (`app.route("/run").post(...)`), down to the nearest one that is
//!   passed a string;
//! * the object, array, dictionary, list or tuple literals it is an entry of
//!   (`{ method: "POST", url: "/run", handler: (req, res) => ... }`).
//!
//! [`CallbackIdentity::id`] holds what names the function there: the first other argument of each
//! call (a string before a name: `"/run"`), the strings of an object literal, the first string of
//! an array. It enters occurrence ids. [`CallbackIdentity::evidence`] holds everything else
//! written there too (`adminOnly`, `requireRole("admin")`). It enters cone signatures, so a review
//! record lapses when a check in front of a handler is removed. The checks in front of a handler
//! with a name of its own come from the route inventory ([`crate::program_facts`]).
//!
//! Other functions written inside the same expression never enter either, only that there is one
//! among the arguments of a call. A literal says nothing beyond the innermost one that says
//! something: in a table of routes, the other routes are not about this one. A function nested in
//! another one carries the identity of the functions around it too. A function that is written in
//! neither a call nor a literal (a declaration, `const run = ...`) is known by its name alone, and
//! the attributes of an element (JSX) say nothing.
//!
//! Everything is read from the lowered module, so layout, comments and line ends change nothing, and
//! only digests leave this module: string constants are repository text and may hold secrets. A
//! function of the file is named without its module, and a relative import by the last name of its
//! path (`./auth` for `../lib/auth`), so that a renamed or moved file changes nothing either.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use hunterkai_core::Span;
use hunterkai_core::hash::hash_fields;
use hunterkai_core::occurrence::stable_symbol;
use hunterkai_core::record::Location;
use hunterkai_flow::FlowCandidate;
use hunterkai_ir::{
    Call, CallKind, Const, ContainerKind, Entry, EntryKey, FuncId, Function, Module, StrPart,
    ValueId, ValueKind,
};
use hunterkai_misuse::{SecretSpan, mask_known_secrets};

use crate::records::without_module;

/// Most calls and literals around one function that are read, and most calls of one receiver
/// chain. What lies further out only tells fewer functions apart.
const MAX_HOLDERS: usize = 16;

/// Most values one function's surroundings are described with.
const MAX_VALUES: usize = 512;

/// Deepest nesting of values described.
const MAX_DEPTH: usize = 8;

/// Most bytes of one string constant read; its length is read too, up to [`MAX_LENGTH`].
const MAX_TEXT_BYTES: usize = 512;

/// The length from which on string constants are equally long, so that a very long one next to many
/// functions costs little.
const MAX_LENGTH: usize = 16 * 1024;

/// What stands for another function written among the arguments of a call.
const OTHER_FUNCTION: &str = "<function>";

/// What tells one function without a name of its own from the others of its file, as digests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallbackIdentity {
    /// What names the function where it is written; `None` when nothing does.
    pub id: Option<String>,
    /// All that is written next to the function; `None` when nothing is.
    pub evidence: Option<String>,
}

/// The identities of the functions that enclose the witness steps and the other sources of a scan's
/// flow candidates.
#[derive(Clone, Debug, Default)]
pub struct Callbacks {
    /// By path and qualified name; functions known by their names alone are left out.
    by_path: BTreeMap<String, BTreeMap<String, CallbackIdentity>>,
}

impl Callbacks {
    /// Read the identities of the functions the witnesses of `candidates` pass through, and of
    /// those their other sources lie in.
    /// `secrets` are the detected secret ranges per path.
    pub fn of_candidates(
        candidates: &[FlowCandidate],
        modules: &[Module],
        secrets: &BTreeMap<String, Vec<SecretSpan>>,
    ) -> Callbacks {
        let mut wanted: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for c in candidates {
            let steps = c.witness.iter().map(|s| &s.location);
            for l in steps.chain([&c.sink]).chain(&c.other_sources) {
                if let Some(symbol) = &l.symbol {
                    wanted.entry(&l.path).or_default().insert(symbol);
                }
            }
        }
        let mut by_path = BTreeMap::new();
        for module in modules {
            let Some(names) = wanted.get(module.path.as_str()) else {
                continue;
            };
            let mut reader = Reader {
                module,
                secrets: secrets.get(&module.path).map_or(&[], Vec::as_slice),
                holders: HashMap::new(),
                done: HashMap::new(),
            };
            let mut found = BTreeMap::new();
            for (i, f) in module.functions.iter().enumerate() {
                let Ok(id) = FuncId::try_from(i) else { break };
                if names.contains(f.qualname.as_str()) {
                    let identity = reader.identity(id);
                    if identity != CallbackIdentity::default() {
                        found.insert(f.qualname.to_string(), identity);
                    }
                }
            }
            if !found.is_empty() {
                by_path.insert(module.path.clone(), found);
            }
        }
        Callbacks { by_path }
    }

    /// The identity of the function that encloses `location`; `None` when its name is all there is.
    pub fn at(&self, location: &Location) -> Option<&CallbackIdentity> {
        self.by_path
            .get(&location.path)?
            .get(location.symbol.as_ref()?)
    }
}

/// The expression a value is written in.
#[derive(Clone, Copy, Debug)]
enum Holder {
    /// An argument of this call of the function.
    Call(usize),
    /// An entry of this container literal.
    Entry { container: ValueId, index: usize },
}

/// What one function's surroundings say.
#[derive(Default)]
struct Surroundings {
    id: Vec<String>,
    evidence: Vec<String>,
}

/// Reads the identities of the functions of one module.
struct Reader<'a> {
    module: &'a Module,
    secrets: &'a [SecretSpan],
    /// Per function read, where its values are written.
    holders: HashMap<FuncId, HashMap<ValueId, Holder>>,
    done: HashMap<FuncId, CallbackIdentity>,
}

impl Reader<'_> {
    /// The identity of a function: its own surroundings, after those of the functions around it.
    fn identity(&mut self, func: FuncId) -> CallbackIdentity {
        let mut chain: Vec<FuncId> = Vec::new();
        let mut identity = CallbackIdentity::default();
        let mut at = Some(func);
        while let Some(id) = at {
            if let Some(known) = self.done.get(&id) {
                identity = known.clone();
                break;
            }
            if chain.len() >= self.module.functions.len() {
                break;
            }
            chain.push(id);
            at = self.module.function(id).and_then(|f| f.parent);
        }
        for id in chain.into_iter().rev() {
            let own = self.surroundings(id);
            identity = CallbackIdentity {
                id: within(identity.id, "callback-id", &own.id),
                evidence: within(identity.evidence, "callback-evidence", &own.evidence),
            };
            self.done.insert(id, identity.clone());
        }
        identity
    }

    fn surroundings(&mut self, func: FuncId) -> Surroundings {
        let mut out = Surroundings::default();
        let module = self.module;
        let Some((mut value, parent)) = module
            .function(func)
            .and_then(|f| Some((f.def_value?, f.parent?)))
        else {
            return out;
        };
        let Some(f) = module.function(parent) else {
            return out;
        };
        let holders = self.holders.entry(parent).or_insert_with(|| holders_of(f));
        let mut d = Describer {
            module,
            secrets: self.secrets,
            f,
            left: MAX_VALUES,
        };
        let mut literal_spoke = false;
        for level in 0..MAX_HOLDERS {
            match holders.get(&value) {
                Some(&Holder::Call(call)) => {
                    let Some(call) = f.calls.get(call) else { break };
                    d.call(call, value, &mut out);
                    value = call.result;
                }
                Some(&Holder::Entry { container, index }) if !literal_spoke => {
                    let Some(ValueKind::Container { entries, .. }) =
                        f.value(container).map(|v| &v.kind)
                    else {
                        break;
                    };
                    let before = out.evidence.len();
                    // The key of the function itself is part of its name already.
                    if level > 0
                        && let Some(EntryKey::Name { name }) =
                            entries.get(index).and_then(|e| e.key.as_ref())
                    {
                        let key = format!("key {}", clean(name));
                        out.id.push(key.clone());
                        out.evidence.push(key);
                    }
                    d.literal(container, index, &mut out);
                    literal_spoke = out.evidence.len() > before;
                    value = container;
                }
                _ => break,
            }
        }
        out
    }
}

/// `outer` and what a function's own surroundings say (`parts`) as one digest.
fn within(outer: Option<String>, tag: &str, parts: &[String]) -> Option<String> {
    if parts.is_empty() {
        return outer;
    }
    let mut fields: Vec<&str> = vec![tag, outer.as_deref().unwrap_or("")];
    fields.extend(parts.iter().map(String::as_str));
    Some(hash_fields(&fields).to_hex()[..24].to_string())
}

/// For each value of `f` that is written inside a call as an argument, or inside a container
/// literal as an entry, that call or literal. A value that only a name brings there (a variable)
/// is written elsewhere, so it has none.
fn holders_of(f: &Function) -> HashMap<ValueId, Holder> {
    let span_of = |v: ValueId| f.value(v).map(|x| x.span());
    let mut out = HashMap::new();
    // An element's attributes are an object literal the lowerer makes.
    let mut attributes: HashSet<ValueId> = HashSet::new();
    for (i, call) in f.calls.iter().enumerate() {
        match call.kind {
            CallKind::Jsx => attributes.extend(call.args.iter().map(|a| a.value)),
            CallKind::Decorator => {}
            CallKind::Plain | CallKind::New | CallKind::TaggedTemplate => {
                for a in &call.args {
                    if span_of(a.value).is_some_and(|s| call.span.contains(&s)) {
                        out.entry(a.value).or_insert(Holder::Call(i));
                    }
                }
            }
        }
    }
    for (i, v) in f.values.iter().enumerate() {
        let (Ok(container), ValueKind::Container { entries, .. }) = (ValueId::try_from(i), &v.kind)
        else {
            continue;
        };
        if attributes.contains(&container) {
            continue;
        }
        for (index, e) in entries.iter().enumerate() {
            if span_of(e.value).is_some_and(|s| v.span().contains(&s)) {
                out.entry(e.value)
                    .or_insert(Holder::Entry { container, index });
            }
        }
    }
    out
}

/// What an argument says about the function next to it.
enum Naming {
    /// Text the code fixes, at least in part.
    Text(String),
    /// A name.
    Name(String),
}

/// Writes values of one function as short descriptions.
struct Describer<'a> {
    module: &'a Module,
    secrets: &'a [SecretSpan],
    f: &'a Function,
    /// Values that may still be described.
    left: usize,
}

impl<'a> Describer<'a> {
    /// Add what `call`, which is passed the function in its argument `held`, says.
    fn call(&mut self, call: &Call, held: ValueId, out: &mut Surroundings) {
        let written = call.span;
        let mut text: Option<String> = None;
        let mut name: Option<String> = None;
        let mut at = Some(call);
        for _ in 0..MAX_HOLDERS {
            let Some(c) = at else { break };
            let mut first = true;
            for a in c.args.iter().filter(|a| a.value != held) {
                if self.left == 0 {
                    break;
                }
                if self.is_inline_function(a.value, &written) {
                    self.left -= 1;
                    out.evidence.push(OTHER_FUNCTION.to_string());
                    continue;
                }
                if std::mem::take(&mut first) {
                    match self.naming(a.value) {
                        Some(Naming::Text(t)) => text = Some(t),
                        Some(Naming::Name(n)) if name.is_none() => name = Some(n),
                        _ => {}
                    }
                }
                let described = self.argument(a.value, &written, 0);
                out.evidence.push(match &a.keyword {
                    Some(k) => format!("{}={described}", clean(k)),
                    None => described,
                });
            }
            if text.is_some() {
                break;
            }
            at = self.receiver_call(c, &written);
        }
        out.id.extend(text.or(name));
    }

    /// The call whose result is the receiver of `call`, or a field of it, when it is written in
    /// the same expression (`app.route("/run")` of `app.route("/run").post(...)`).
    fn receiver_call(&self, call: &Call, written: &Span) -> Option<&'a Call> {
        let mut at = call.receiver?;
        for _ in 0..MAX_HOLDERS {
            let v = self.f.value(at)?;
            match &v.kind {
                ValueKind::Call { call } if written.contains(&v.span()) => {
                    return self.f.call(*call);
                }
                ValueKind::Field { base, .. } => at = *base,
                _ => return None,
            }
        }
        None
    }

    /// Add what the container literal `container`, whose entry `held` holds the function, says.
    /// An entry that holds another function says nothing.
    fn literal(&mut self, container: ValueId, held: usize, out: &mut Surroundings) {
        let Some(v) = self.f.value(container) else {
            return;
        };
        let ValueKind::Container { container, entries } = &v.kind else {
            return;
        };
        let keyed = matches!(container, ContainerKind::Object | ContainerKind::Dict);
        let (mut id, mut evidence) = (Vec::new(), Vec::new());
        for (i, e) in entries.iter().enumerate().filter(|(i, _)| *i != held) {
            if self.left == 0 {
                break;
            }
            let Some(described) = self.entry(e, &v.span(), 0) else {
                continue;
            };
            let names = if keyed {
                matches!(e.key, Some(EntryKey::Name { .. })) && self.is_string(e.value)
            } else {
                i == 0 && matches!(self.naming(e.value), Some(Naming::Text(_)))
            };
            if names {
                id.push(described.clone());
            }
            evidence.push(described);
        }
        if keyed {
            // The order of an object's entries says nothing.
            id.sort_unstable();
            evidence.sort_unstable();
        }
        out.id.extend(id);
        out.evidence.extend(evidence);
    }

    /// How a call's first argument names the function next to it, when it does.
    fn naming(&mut self, v: ValueId) -> Option<Naming> {
        let value = self.f.value(v)?;
        // Nothing of a value written elsewhere is read but its name or its text.
        let nowhere = Span::default();
        match &value.kind {
            ValueKind::Const {
                value: Const::Str(_) | Const::Regex { .. },
            } => Some(Naming::Text(self.argument(v, &nowhere, 0))),
            ValueKind::Concat { parts } => {
                let fixed = parts
                    .iter()
                    .any(|p| matches!(p, StrPart::Lit { text } if !text.is_empty()));
                fixed.then(|| Naming::Text(self.argument(v, &nowhere, 0)))
            }
            ValueKind::Param { .. }
            | ValueKind::Global { .. }
            | ValueKind::Capture { .. }
            | ValueKind::Import { .. }
            | ValueKind::Func { .. }
            | ValueKind::Class { .. }
            | ValueKind::Field { .. } => Some(Naming::Name(self.argument(v, &nowhere, 0))),
            _ => None,
        }
    }

    fn is_string(&self, v: ValueId) -> bool {
        matches!(
            self.f.value(v).map(|x| &x.kind),
            Some(ValueKind::Const {
                value: Const::Str(_)
            })
        )
    }

    /// True for a function written inside `written`.
    fn is_inline_function(&self, v: ValueId, written: &Span) -> bool {
        self.f.value(v).is_some_and(|x| {
            matches!(x.kind, ValueKind::Func { .. }) && written.contains(&x.span())
        })
    }

    /// [`Describer::describe`], with [`OTHER_FUNCTION`] for a value that holds a function.
    fn argument(&mut self, v: ValueId, written: &Span, depth: usize) -> String {
        self.describe(v, written, depth)
            .unwrap_or_else(|| OTHER_FUNCTION.to_string())
    }

    /// An entry of a container literal; `None` when it holds a function written there.
    fn entry(&mut self, e: &Entry, written: &Span, depth: usize) -> Option<String> {
        let value = self.describe(e.value, written, depth)?;
        Some(match &e.key {
            None => value,
            Some(EntryKey::Name { name }) => format!("{}={value}", clean(name)),
            Some(EntryKey::Computed { value: key }) => {
                format!("[{}]={value}", self.argument(*key, written, depth))
            }
            Some(EntryKey::Spread) => format!("...{value}"),
        })
    }

    /// A short description of a value. Calls and literals are described with what is in them
    /// only when they are written inside `written`; one a variable brings is its callee's name
    /// or its kind. `None` for a function written inside `written`, and for a literal that holds
    /// one.
    fn describe(&mut self, v: ValueId, written: &Span, depth: usize) -> Option<String> {
        if self.left == 0 || depth > MAX_DEPTH {
            return Some("...".to_string());
        }
        self.left -= 1;
        let (f, module) = (self.f, self.module);
        let Some(value) = f.value(v) else {
            return Some("?".to_string());
        };
        let here = written.contains(&value.span());
        let next = depth + 1;
        Some(match &value.kind {
            ValueKind::Const { value: c } => self.constant(c, &value.span()),
            ValueKind::Concat { parts } => {
                let mut out = String::new();
                for part in parts {
                    if self.left == 0 {
                        break;
                    }
                    match part {
                        StrPart::Lit { text } => {
                            self.left -= 1;
                            out.push_str(&self.text(text, &value.span()));
                        }
                        StrPart::Val { value } => {
                            out.push_str("${");
                            out.push_str(&self.argument(*value, written, next));
                            out.push('}');
                        }
                    }
                }
                out
            }
            ValueKind::Param { param } => f
                .params
                .get(*param as usize)
                .map_or_else(|| "?".to_string(), |p| clean(&p.name)),
            ValueKind::Global { name } => clean(name),
            ValueKind::Capture { capture } => f
                .captures
                .get(*capture as usize)
                .map_or_else(|| "?".to_string(), |c| clean(&c.name)),
            ValueKind::Import { import } => module.import(*import).map_or_else(
                || "?".to_string(),
                |i| {
                    let from = clean(&imported_name(&i.module));
                    match &i.member {
                        Some(member) => format!("{from}:{}", clean(member)),
                        None => from,
                    }
                },
            ),
            ValueKind::Func { .. } if here => return None,
            ValueKind::Func { func } => module.function(*func).map_or_else(
                || "?".to_string(),
                |f| {
                    let name = without_module(&f.qualname, &module.module_name);
                    stable_symbol(&mask_known_secrets(name))
                },
            ),
            ValueKind::Class { class } => module
                .class(*class)
                .map_or_else(|| "?".to_string(), |c| clean(&c.name)),
            ValueKind::This => "this".to_string(),
            ValueKind::Super => "super".to_string(),
            ValueKind::Field { base, name } => {
                format!("{}.{}", self.argument(*base, written, next), clean(name))
            }
            ValueKind::Index { base, key } => format!(
                "{}[{}]",
                self.argument(*base, written, next),
                self.argument(*key, written, next)
            ),
            ValueKind::Call { call } => {
                let Some(call) = f.call(*call) else {
                    return Some("?".to_string());
                };
                let mut out = self.argument(call.callee, written, next);
                out.push('(');
                if here {
                    for a in &call.args {
                        if self.left == 0 {
                            break;
                        }
                        if let Some(k) = &a.keyword {
                            out.push_str(&clean(k));
                            out.push('=');
                        }
                        out.push_str(&self.argument(a.value, written, next));
                        out.push(',');
                    }
                }
                out.push(')');
                out
            }
            ValueKind::Container { container, entries } => {
                let mut out = format!("{container:?}");
                if here {
                    out.push('(');
                    for e in entries {
                        if self.left == 0 {
                            break;
                        }
                        out.push_str(&self.entry(e, written, next)?);
                        out.push(',');
                    }
                    out.push(')');
                }
                out
            }
            ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                self.either(inputs, written, next)
            }
            ValueKind::Op { op, operands } => {
                format!("{op:?}({})", self.either(operands, written, next))
            }
            ValueKind::Await { value }
            | ValueKind::Spread { value }
            | ValueKind::Checked { value, .. } => self.argument(*value, written, next),
            ValueKind::Iter { iterable } => {
                format!("{}[]", self.argument(*iterable, written, next))
            }
            ValueKind::Unpack { base, index } => {
                format!("{}[{index}]", self.argument(*base, written, next))
            }
            ValueKind::Unknown { .. } => "?".to_string(),
        })
    }

    fn either(&mut self, values: &[ValueId], written: &Span, depth: usize) -> String {
        let mut out = String::new();
        for &v in values {
            if self.left == 0 {
                break;
            }
            out.push_str(&self.argument(v, written, depth));
            out.push('|');
        }
        out
    }

    fn constant(&self, c: &Const, span: &Span) -> String {
        match c {
            Const::Str(s) | Const::Bytes(s) => format!("\"{}\"", self.text(s, span)),
            Const::Num(n) => clean(n),
            Const::Bool(b) => b.to_string(),
            Const::Null => "null".to_string(),
            Const::Undefined => "undefined".to_string(),
            Const::Regex(regex) => {
                format!(
                    "/{}/{}",
                    self.text(&regex.pattern, span),
                    clean(&regex.flags)
                )
            }
        }
    }

    /// The text of a constant written at `span`; nothing of it when it holds a detected secret.
    fn text(&self, s: &str, span: &Span) -> String {
        let bytes = span.bytes();
        // The ranges are sorted and disjoint: the first that ends after the start can overlap.
        let i = self.secrets.partition_point(|x| x.range.end <= bytes.start);
        if self
            .secrets
            .get(i)
            .is_some_and(|x| x.range.overlaps(&bytes))
        {
            return "<secret>".to_string();
        }
        clean(s)
    }
}

/// The module an import names. Where a relative path leads depends on the file it is written in, so
/// it is known by its last name: `./auth` for `../lib/auth`.
fn imported_name(module: &str) -> Cow<'_, str> {
    if !module.starts_with('.') {
        return Cow::Borrowed(module);
    }
    let mut names = module.rsplit('/');
    let last = names.find(|n| !matches!(*n, "" | "." | ".."));
    Cow::Owned(format!("./{}", last.unwrap_or_default()))
}

/// Repository text in a description: cut to [`MAX_TEXT_BYTES`], with its length when it is
/// longer, and with known secret formats masked. A line of a string over several lines ends with
/// `\n`, as both languages read it, whatever the line ends of the file are.
fn clean(s: &str) -> String {
    let mut head = String::with_capacity(s.len().min(MAX_TEXT_BYTES));
    let mut length = 0;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        let c = match c {
            '\r' if chars.peek() == Some(&'\n') => continue,
            '\r' => '\n',
            c => c,
        };
        length += c.len_utf8();
        if length >= MAX_LENGTH {
            break;
        }
        if length <= MAX_TEXT_BYTES {
            head.push(c);
        }
    }
    let head = mask_known_secrets(&head);
    if length <= MAX_TEXT_BYTES {
        return head;
    }
    format!("{head}...{}", length.min(MAX_LENGTH))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use hunterkai_core::Lang;

    /// The identity of each function of `source` (a JavaScript file) whose name holds `name`,
    /// in source order.
    fn identities(source: &str, name: &str) -> Vec<CallbackIdentity> {
        read(&javascript(source), name, &[])
    }

    fn javascript(source: &str) -> Module {
        let parsed = hunterkai_parse::parse(Lang::JavaScript, source.as_bytes(), 200).unwrap();
        hunterkai_javascript::lower(&[parsed], source.as_bytes(), "server.js")
    }

    fn read(module: &Module, name: &str, secrets: &[SecretSpan]) -> Vec<CallbackIdentity> {
        let mut reader = Reader {
            module,
            secrets,
            holders: HashMap::new(),
            done: HashMap::new(),
        };
        let ids: Vec<FuncId> = (0..)
            .zip(&module.functions)
            .filter(|(_, f)| {
                let local = f.qualname.split_once(':');
                local.is_some_and(|(_, local)| local.contains(name))
            })
            .map(|(i, _)| i)
            .collect();
        assert!(
            !ids.is_empty(),
            "{:?}",
            module
                .functions
                .iter()
                .map(|f| &f.qualname)
                .collect::<Vec<_>>()
        );
        ids.into_iter().map(|i| reader.identity(i)).collect()
    }

    fn one(source: &str, name: &str) -> CallbackIdentity {
        let found = identities(source, name);
        assert_eq!(found.len(), 1, "{source}");
        found.into_iter().next().unwrap()
    }

    #[test]
    fn a_route_handler_is_named_by_its_path_and_signed_with_its_checks() {
        let admin = one("app.get('/admin', adminOnly, (q, r) => run(q));", "app.get");
        let open = one("app.get('/admin', (q, r) => run(q));", "app.get");
        let other = one("app.get('/run', adminOnly, (q, r) => run(q));", "app.get");
        assert!(admin.id.is_some() && admin.evidence.is_some());
        assert_eq!(admin.id, open.id);
        assert_ne!(admin.evidence, open.evidence);
        assert_ne!(admin.id, other.id);
        // Layout, comments and the handler's own code change nothing.
        let moved = one(
            "app.get(\n  // the admin page\n  '/admin',\n  adminOnly,\n  (q, r) => stop(q),\n);",
            "app.get",
        );
        assert_eq!(moved, admin);
        // A wrapper around the handler, and a check that a call or an array makes.
        let wrapped = one(
            "app.get('/admin', adminOnly, wrap((q, r) => run(q)));",
            "wrap",
        );
        assert_eq!(wrapped.id, admin.id);
        let role = |role: &str| {
            let source = format!("app.get('/admin', [need('{role}'), (q, r) => run(q)]);");
            identities(&source, "").pop().unwrap()
        };
        assert_eq!(role("admin").id, admin.id);
        assert_eq!(role("admin").id, role("user").id);
        assert_ne!(role("admin").evidence, role("user").evidence);
    }

    #[test]
    fn a_renamed_or_moved_file_changes_nothing_next_to_a_function() {
        let in_file = |source: &str, path: &str| {
            let parsed = hunterkai_parse::parse(Lang::JavaScript, source.as_bytes(), 200).unwrap();
            let module = hunterkai_javascript::lower(&[parsed], source.as_bytes(), path);
            read(&module, "app.get", &[]).pop().unwrap()
        };
        let own = "function staff(q, r, next) { next(); }\n\
                   app.get('/a', staff, need(staff), (q, r) => run(q));";
        assert_eq!(in_file(own, "server.js"), in_file(own, "web/pages.js"));
        let imported = |from: &str| {
            let source = format!(
                "const {{ staff }} = require('{from}');\n\
                 app.get('/a', staff, (q, r) => run(q));"
            );
            in_file(&source, "server.js")
        };
        let moved = ["../auth", "../../auth", "./lib/auth"];
        for from in moved {
            assert_eq!(imported("./auth"), imported(from), "{from}");
        }
        // A check from somewhere else, and another check of the file.
        for from in ["./guards", "auth", "lib/auth", "..", "./auth/open"] {
            let (one, other) = (imported("./auth"), imported(from));
            assert_eq!(one.id, other.id);
            assert_ne!(one.evidence, other.evidence, "{from}");
        }
        assert_eq!(imported("."), imported("../"));
        let open = own.replace("staff", "open");
        assert_ne!(in_file(own, "server.js"), in_file(&open, "server.js"));
    }

    #[test]
    fn the_line_ends_of_the_file_change_no_text_next_to_a_function() {
        for (text, name) in [
            (
                "add(`Pings a host.\nReturns nothing.`, (q) => run(q));",
                "add",
            ),
            (
                "add({ about: `One.\n\nTwo.`, path: '/a', run: (q) => run(q) });",
                "run",
            ),
        ] {
            let unix = one(text, name);
            assert!(unix.evidence.is_some());
            for line_end in ["\r\n", "\r"] {
                let other = text.replace('\n', line_end);
                assert_eq!(one(&other, name), unix, "{other:?}");
            }
            assert_ne!(one(&text.replace('\n', " "), name), unix);
        }
        // Where the text is cut, and how long it is.
        for lines in [40, 60, 3_000] {
            let unix = "twelve bytes\n".repeat(lines);
            assert_eq!(clean(&unix), clean(&unix.replace('\n', "\r\n")));
        }
        let long = |n: usize| clean(&"a".repeat(n));
        assert_eq!(long(MAX_TEXT_BYTES), "a".repeat(MAX_TEXT_BYTES));
        assert_ne!(long(MAX_TEXT_BYTES + 1), long(MAX_TEXT_BYTES + 2));
        assert_eq!(long(MAX_LENGTH), long(MAX_LENGTH + 1));
    }

    #[test]
    fn a_receiver_chain_is_read_down_to_the_nearest_string() {
        let routes = |path: &str, check: &str| {
            let source = format!(
                "app.route('{path}'){check}.get((q, r) => run(q)).post((q, r) => stop(q));"
            );
            [one(&source, "get"), one(&source, "post")]
        };
        let [get, post] = routes("/a", ".all(auth)");
        assert!(get.id.is_some());
        assert_eq!(get.id, post.id);
        let [open, _] = routes("/a", "");
        assert_eq!(open.id, get.id);
        assert_ne!(open.evidence, get.evidence);
        let [other, _] = routes("/b", ".all(auth)");
        assert_ne!(other.id, get.id);
        // What stands before the nearest string is about another function.
        let command = |before: &str| {
            let source = format!("cli{before}.command('b').action((q) => run(q));");
            one(&source, "action")
        };
        assert_eq!(command(""), command(".command('a').action(list)"));
    }

    #[test]
    fn an_object_literal_names_its_handler_with_its_strings() {
        let route = |url: &str, check: &str| {
            let source = format!(
                "server.route({{ method: 'POST', url: '{url}', {check}handler: (q, r) => run(q) }});"
            );
            one(&source, "handler")
        };
        let admin = route("/admin", "preHandler: adminOnly, ");
        assert_eq!(admin.id, route("/admin", "").id);
        assert_ne!(admin.evidence, route("/admin", "").evidence);
        assert_ne!(admin.id, route("/run", "preHandler: adminOnly, ").id);
        // In a table of routes, the others say nothing about this one.
        let row = |url: &str| format!("{{ url: '{url}', handler: (q, r) => run(q) }}");
        let two = identities(&format!("add([{}, {}]);", row("/a"), row("/b")), "handler");
        let three = identities(
            &format!("add([{}, {}, {}]);", row("/c"), row("/a"), row("/b")),
            "handler",
        );
        assert_eq!(two.len(), 2);
        assert_ne!(two[0], two[1]);
        assert_eq!(two[..], three[1..]);
    }

    #[test]
    fn a_nested_function_carries_what_is_around_it() {
        let nested = |path: &str| {
            let source = format!("app.get('{path}', (q, r) => {{ load().then((x) => run(x)); }});");
            identities(&source, "app.get").pop().unwrap()
        };
        assert!(nested("/a").id.is_some());
        assert_ne!(nested("/a").id, nested("/b").id);
    }

    #[test]
    fn a_function_with_nothing_next_to_it_has_no_identity() {
        for (source, name) in [
            ("function run(q) { stop(q); }", "run"),
            ("const run = (q) => stop(q);", "run"),
            ("app.use((q, r) => stop(q));", "app.use"),
            (
                "const page = <a title='x' onClick={(e) => stop(e)} />;",
                "onClick",
            ),
        ] {
            assert_eq!(one(source, name), CallbackIdentity::default(), "{source}");
        }
        // A handler that a name brings is known by that name.
        let named = "const run = (q, r) => stop(q);\napp.get('/a', run);";
        assert_eq!(one(named, "run"), CallbackIdentity::default());
    }

    #[test]
    fn a_detected_secret_next_to_a_function_is_left_out() {
        let source = |secret: &str| format!("connect('{secret}', (q) => run(q));");
        let secret = |text: &str| {
            let module = javascript(&source(text));
            let range = hunterkai_core::ByteRange { start: 9, end: 13 };
            let masked = hunterkai_core::record::MaskedSecret::new(text);
            read(&module, "connect", &[SecretSpan { range, masked }])
        };
        assert_eq!(secret("abcd"), secret("wxyz"));
        assert_ne!(
            identities(&source("abcd"), "connect"),
            identities(&source("wxyz"), "connect")
        );
    }

    #[test]
    fn hostile_nesting_and_size_stay_bounded() {
        let deep = format!("{}(q) => run(q){};", "wrap(".repeat(60), ")".repeat(60));
        identities(&deep, "");
        let table: String = (0..3000).map(|i| format!("(q) => run(q, {i}), ")).collect();
        identities(&format!("add([{table}]);"), "");
        // Other functions among the arguments of a call count as values too.
        let module = javascript(&format!("add({table});"));
        let mut reader = Reader {
            module: &module,
            secrets: &[],
            holders: HashMap::new(),
            done: HashMap::new(),
        };
        let own = reader.surroundings(module.functions.len() as FuncId - 1);
        assert_eq!(own.evidence.len(), MAX_VALUES);
        let long = format!("app.get('{}', (q) => run(q));", "é".repeat(5000));
        assert!(one(&long, "app.get").id.is_some());
    }
}
