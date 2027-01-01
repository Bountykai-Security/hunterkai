//! The parts of a URL, for the host positions of request-forgery and redirect sinks.
//!
//! Only the scheme and the authority (the host, with its port and user information) choose where
//! a URL leads. `sinks` decides where taint lands in a sink value; this module holds what it
//! needs to know about a URL's text for that:
//!
//! * [`UrlText`]: the text of a URL up to some place in it, read from its start. It says whether
//!   the authority has ended by there, so that whatever comes next is in the path, query or
//!   fragment.
//! * [`ends_host`]: whether every text a value may be ends the authority, for the text after it:
//!   a base URL a helper returns, a URL a loop appends parameters to.
//! * [`join_landing`]: where taint lands in the result of a call a URL-join row of the spec
//!   packs names (`new URL(input, base)`, `url.toString()`), from where it lands in the
//!   reference and the base. [`url_start`] says whether a reference is an absolute URL, which
//!   ignores its base. A reference may also be the parts of a URL one by one
//!   (`urlunsplit((scheme, netloc, path, query, fragment))`, see [`GivenParts`]).
//! * **URL values**: the objects a URL-value row names (`new URL(...)`, `urlsplit(...)`), whose
//!   fields and methods each hold a part of the URL. [`later_part_stores`] tells a field
//!   stored into one that stays after the authority (`url.pathname = path`) from one that may
//!   choose the host, [`change_landing`] places what a method that returns a changed URL is
//!   given (`parsed._replace(query=query)`), and [`field_landing`] what is read back from one
//!   (`url.href`, `url.origin`). [`own_url_landing`] places the address of the page or the
//!   request itself, which leads nowhere else.

use std::borrow::Cow;

use hunterkai_ir::{Call, Const, ContainerKind, EntryKey, OpKind, ValueId, ValueKind};
use hunterkai_specs::urls::{UrlChange, UrlPart, UrlValueRule};
use hunterkai_specs::{ArgRef, UrlJoinArg, UrlJoinRule};
use smallvec::SmallVec;

use crate::call_results::only_returns;
use crate::facts::{SlotKey, entries_read_by};
use crate::filled_texts::filled_texts;
use crate::graph::{Edge, EdgeKind};
use crate::operator_values::is_of_operator;
use crate::resolve::Env;
use crate::sinks::{
    Bound, Frame, Item, Landing, LandingWalk, OpenMerge, Taint, after_scheme, bound, calls_of,
    direct_targets, host_written, in_scheme, landing_at, run_fixes_host, starts_authority_or_path,
    tainted_here,
};

/// The characters that end the authority of a URL.
const DELIMITERS: [char; 3] = ['/', '?', '#'];

/// Whether the authority of a URL has ended by some place in its text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum HostEnd {
    /// It may not have: what comes next may be in the scheme or the host.
    #[default]
    Open,
    /// It has, unless the value before a slash is empty or only a scheme: a base URL or a host
    /// that the code or whoever runs the program decides ([`Base::OfOperator`]), and one slash come
    /// before (`f"{base}/{item}"`). What comes next may be in the host in that case only.
    Slashed,
    /// It has not, but constant text has begun it, after a scheme and a slash or after the
    /// slashes the URL starts with: what comes next may be in the host, until the next `/`, `?`
    /// or `#`.
    Begun,
    /// It has, if a value the analysis cannot read is a base URL
    /// ([`crate::bounds::Bound::AssumedBaseUrlPrefix`]).
    Assumed,
    /// It has.
    Closed,
}

impl HostEnd {
    /// Whether what comes next is in the path, the query or the fragment.
    pub fn ended(self) -> bool {
        matches!(self, HostEnd::Assumed | HostEnd::Closed)
    }

    /// The end that holds for both of two texts. An authority that has begun in one of them and
    /// has ended in the other on an assumption is open, so that no end leaves the assumption out.
    fn and(self, other: HostEnd) -> HostEnd {
        match (self, other) {
            (HostEnd::Closed, end) | (end, HostEnd::Closed) => end,
            (one, two) if one == two => one,
            _ => HostEnd::Open,
        }
    }
}

/// What a value that comes before a slash is to a URL ([`base_of`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Base {
    /// No base URL and no host, or nothing depends on it.
    #[default]
    No,
    /// It may be one, and the program does not show who chose it: somebody may have saved it (a
    /// row of the database, a session).
    OfAnyone,
    /// It may be one, and the code or whoever runs the program decides it ([`is_of_operator`]).
    OfOperator,
}

/// What the text before the first value of a URL says about the values after it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Lead {
    /// Nothing: a value may hold the scheme, or a whole base URL.
    #[default]
    Open,
    /// It names a scheme and a slash after its colon ([`starts_authority_or_path`]), so no value
    /// holds the scheme.
    Scheme,
    /// It starts with a slash: a path, or two slashes and a host.
    Slash,
    /// The URL is known to name no host before its path: only a scheme and slashes, or nothing.
    NoHost,
}

impl Lead {
    fn of(text: &str) -> Lead {
        if text.starts_with(['/', '\\']) {
            Lead::Slash
        } else if starts_authority_or_path(text) {
            Lead::Scheme
        } else {
            Lead::Open
        }
    }
}

/// The text of a URL up to some place in it: the literal text since the last value, whether a
/// value comes before that text, and whether the authority has ended (see [`run_fixes_host`]
/// for the grammar). Once it has ended, it stays ended for all later text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UrlText {
    /// Literal text since the last value, or since the start of the URL; none of the text in
    /// which the authority has begun.
    run: String,
    after_value: bool,
    /// A value before may be a base URL, or the host after a scheme ([`base_of`]).
    after_base: bool,
    /// One of those may be somebody else's than the operator's ([`Base::OfAnyone`]): a slash after
    /// it does not say who chooses the host.
    after_open_base: bool,
    lead: Lead,
    end: HostEnd,
    /// The URL is made of the value looked into, and is not that value itself
    /// ([`UrlText::within`]).
    within: bool,
}

impl UrlText {
    /// The text of a URL that names no host, up to its path: nothing, or a scheme and the
    /// slashes after it. A path that starts with slashes may name a host there.
    fn without_host() -> UrlText {
        UrlText {
            after_value: true,
            lead: Lead::NoHost,
            within: true,
            ..UrlText::default()
        }
    }

    /// The same text, before a value the URL is made of: more text comes with it, or a URL
    /// object, another form of the URL or a name holds it. A call there is read only when it can
    /// give nothing but what its functions return ([`only_returns`]).
    pub fn within(&self) -> UrlText {
        UrlText {
            within: true,
            ..self.clone()
        }
    }

    /// Whether the value looked into is only what the URL is made of.
    pub fn is_within(&self) -> bool {
        self.within
    }

    /// True at the start of the URL, with nothing before.
    pub fn is_start(&self) -> bool {
        !self.after_value && self.run.is_empty() && self.end == HostEnd::Open
    }

    /// The steps of a walk it takes to copy or compare the text.
    pub fn steps(&self) -> usize {
        self.run.len() / 64
    }

    /// Literal text comes next.
    pub fn push(&mut self, text: &str) {
        if !self.end.ended() {
            self.run.push_str(&as_parsed(text, self.is_start()));
        }
    }

    /// A value comes next: whether the text before it ended the authority. Text after a value
    /// the analysis cannot read ends it only if that value is a base URL whose authority the
    /// text closes, and not an opaque scheme such as `javascript:`, whose own text would follow.
    /// One that has begun ends at the next delimiter, whatever the values since then hold. Asked
    /// again at the same place, as for a text in the value, the answer is the same.
    pub fn reach_value(&mut self) -> HostEnd {
        if !self.after_value {
            self.lead = Lead::of(&self.run);
        }
        let end = match self.end {
            HostEnd::Open | HostEnd::Slashed if run_fixes_host(&self.run, self.after_value) => {
                if self.after_value && self.lead == Lead::Open {
                    HostEnd::Assumed
                } else {
                    HostEnd::Closed
                }
            }
            HostEnd::Open | HostEnd::Slashed if matches!(self.lead, Lead::Scheme | Lead::Slash) => {
                self.behind_scheme()
            }
            HostEnd::Begun if self.run.contains(DELIMITERS) => HostEnd::Closed,
            end => end,
        };
        let slashed = self.end == HostEnd::Slashed
            || (self.after_base
                && !self.after_open_base
                && self.lead != Lead::NoHost
                && starts_with_one_slash(&self.run));
        self.end = match end {
            HostEnd::Open if slashed => HostEnd::Slashed,
            end => end,
        };
        if self.end == HostEnd::Begun {
            // The slashes before the authority do not end it.
            self.run.clear();
        }
        self.end
    }

    /// Whether the authority has ended by the end of the literal text, in a URL whose scheme, if
    /// it names one, is behind. The slashes the text starts with may all come before the
    /// authority, as when the value before them is empty. Anything after them is in it, or
    /// behind it.
    fn behind_scheme(&self) -> HostEnd {
        let text = if self.after_value {
            &self.run
        } else {
            self.run
                .trim_start_matches(in_scheme)
                .trim_start_matches(':')
        };
        let text = text.trim_start_matches(['/', '\\']);
        if text.is_empty() {
            HostEnd::Open
        } else if text.contains(DELIMITERS) {
            HostEnd::Closed
        } else {
            HostEnd::Begun
        }
    }

    /// The value that [`UrlText::reach_value`] was asked about is behind; `end` says whether the
    /// authority has ended by the end of it, and `base` whether it may be a base URL, and whose
    /// ([`base_of`]). One that had begun before it has begun after it.
    pub fn leave_value(&mut self, end: HostEnd, base: Base) {
        if end != HostEnd::Open {
            self.end = end;
        }
        self.run.clear();
        self.after_value = true;
        self.after_base |= base != Base::No;
        self.after_open_base |= base == Base::OfAnyone;
    }

    /// What the value that comes next is to the URL: its authority after a scheme and two
    /// slashes, or else its beginning, for all the text before it says.
    fn next_is(&self) -> StartOf {
        if self.lead == Lead::Scheme || self.run.ends_with("//") {
            StartOf::Authority
        } else {
            StartOf::Url
        }
    }

    /// Whether a value that starts with the delimiter of `part` (a path with `/`, a query with
    /// `?`, a fragment with `#`) comes after the authority here. A path right after a value does
    /// if that value is a base URL or a host ([`UrlText::after_base`]): a path may itself start
    /// with two slashes, so at the start of a URL, or after a slash, a scheme or a value that may
    /// be empty, it may still name a host.
    fn before_part(&self, part: UrlPart) -> HostEnd {
        let mut text = self.clone();
        text.push(match part {
            UrlPart::Path => "/",
            UrlPart::Query => "?",
            UrlPart::Fragment => "#",
            // Not text that such a character starts.
            UrlPart::Url
            | UrlPart::Origin
            | UrlPart::Scheme
            | UrlPart::Authority
            | UrlPart::QueryParameters => return HostEnd::Open,
        });
        match text.reach_value() {
            HostEnd::Open | HostEnd::Slashed
                if part == UrlPart::Path
                    && self.after_base
                    && self.run.is_empty()
                    && matches!(self.lead, Lead::Open | Lead::Scheme) =>
            {
                HostEnd::Assumed
            }
            end => end,
        }
    }
}

/// Whether literal text starts with a slash and not with two, after which a host may follow. A
/// backslash counts as a slash.
fn starts_with_one_slash(text: &str) -> bool {
    let after = text.strip_prefix('/');
    after.is_some_and(|after| !after.starts_with(['/', '\\']))
}

/// Literal text of a URL as URL parsers read it: without the tabs and line breaks in it, and, at
/// the start of the URL, without the spaces and control characters that browsers and Node.js drop
/// there. `"/\t/"` and `" //"` are two slashes, and a host follows.
fn as_parsed(text: &str, starts: bool) -> Cow<'_, str> {
    const DROPPED: [char; 3] = ['\t', '\n', '\r'];
    let text = if starts {
        text.trim_start_matches(|c| c <= ' ')
    } else {
        text
    };
    if text.contains(DROPPED) {
        Cow::Owned(text.replace(DROPPED, ""))
    } else {
        Cow::Borrowed(text)
    }
}

/// The literal text and the values of a value at a URL position, in order: string building
/// ([`flatten`]), or the operands of `base + path` of two values, which the lowerers keep as an
/// arithmetic operator when neither is known to be text. `None` for a value that is not built
/// from text in its own function, and for any other operator: what Python's `%` puts into a
/// format it cannot read stands anywhere in it. A call or a `%` that fills in a text of the
/// program ([`filled_texts`]) builds text too, when that is the same text on every way. The walk
/// counts the steps ([`LandingWalk::take_apart`]).
pub(crate) fn text_items(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    n: u32,
    frames: &[Frame<'_>],
    walk: &mut LandingWalk<'_>,
) -> Option<Vec<Item>> {
    let prog = env.prog;
    let mut items = Vec::new();
    match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Op {
            op: OpKind::Arith,
            operands,
        }) if prog.is_sum(n) => {
            let g = *prog.value_fn.get(n as usize)?;
            for &o in operands {
                walk.take_apart(env, tn, prog.node(g, o)?, frames, &mut items);
            }
        }
        _ => {
            walk.take_apart(env, tn, n, frames, &mut items);
            if matches!(items.as_slice(), [Item::Val(v)] if *v == n) {
                let mut filled = filled_texts(env, tn, n, walk)?;
                let text = filled.each.pop();
                return text.filter(|_| filled.each.is_empty() && !filled.or_empty);
            }
        }
    }
    Some(items)
}

/// True for a string-building value that [`flatten`] left as one value, past its bounds: its
/// text is not looked into again.
pub(crate) fn left_whole(env: &Env<'_, '_>, n: u32) -> bool {
    matches!(
        env.prog.value(n).map(|v| &v.kind),
        Some(ValueKind::Concat { .. })
    )
}

/// Whether every text value `n` may be, coming after `before` in a URL, ends the URL's
/// authority, so that whatever follows the value is in the path, query or fragment: text and
/// constants by the URL grammar; a branch merge when each of its inputs does; the result of a
/// call of functions of the scan when each value they return does, with their parameters taking
/// what the call passes them, unless the call may give nothing at all
/// ([`hunterkai_ir::Function::may_return_nothing`], [`hunterkai_ir::Function::optional`]): `None`
/// or `undefined` is text that ends nothing; a name of a module or of an enclosing function when
/// each value bound to it does. Anything else may end anywhere. The authority has begun by the
/// end of the value when it has, or has ended, in every such text.
pub(crate) fn ends_host<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    n: u32,
    before: &UrlText,
    depth: u32,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> HostEnd {
    let prog = env.prog;
    if !walk.step(env, depth, before.steps()) {
        return HostEnd::Open;
    }
    // A module-level name or a captured variable that closures assign: every value it is given.
    let t = walk.t;
    if let Some(slot) = t.node_slot(n) {
        let sources = t.slots.static_sources.get(slot as usize);
        let sources = sources.map_or(&[][..], |s| s.as_slice());
        return every(env, tn, sources, before, depth, &[], walk);
    }
    let Some(&g) = prog.value_fn.get(n as usize) else {
        return HostEnd::Open;
    };
    if let Some((top, outer)) = frames.split_last() {
        match bound(env, tn, top, n) {
            Bound::Free => {}
            Bound::Gathered => return HostEnd::Open,
            Bound::Args(args) => return every(env, tn, &args, before, depth, outer, walk),
        }
    }
    if prog.is_optional(n) {
        return HostEnd::Open;
    }
    match known_text(env, tn, n, walk) {
        Some(KnownText::Absolute) if before.is_start() => return HostEnd::Closed,
        Some(KnownText::Origin) if before.is_start() => return HostEnd::Begun,
        // A path is never empty, so what follows it is in the path too.
        Some(KnownText::Part(UrlPart::Path)) => return before.before_part(UrlPart::Path),
        _ => {}
    }
    if let Some(items) = text_items(env, tn, n, frames, walk) {
        let mut text = before.clone();
        for (i, it) in items.iter().enumerate() {
            match it {
                Item::Lit(s) => text.push(s),
                Item::Val(v) => {
                    let mut end = text.reach_value();
                    if !end.ended() && !left_whole(env, *v) {
                        end = ends_host(env, tn, *v, &text, depth + 1, frames, walk);
                    }
                    if end.ended() {
                        return end;
                    }
                    let next = items.get(i + 1);
                    let base = base_of(env, tn, *v, &text, end, next, frames, walk);
                    text.leave_value(end, base);
                }
            }
        }
        return text.reach_value();
    }
    match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Phi { inputs }) | Some(ValueKind::Select { inputs }) => {
            // In a loop, each pass continues the text of the pass before it, so the authority
            // has ended after every pass once it has on the ways into the loop and within a
            // pass.
            match OpenMerge::enter(&walk.ending, n, before, frames) {
                Some(m) => walk.ending.push(m),
                None => return HostEnd::Closed,
            }
            walk.spend(inputs.len());
            let mut nodes: SmallVec<[u32; 4]> =
                inputs.iter().filter_map(|&i| prog.node(g, i)).collect();
            let end = if nodes.len() == inputs.len() {
                nodes.sort_unstable();
                nodes.dedup();
                every(env, tn, &nodes, before, depth, frames, walk)
            } else {
                HostEnd::Open
            };
            walk.ending.pop();
            end
        }
        Some(ValueKind::Await { value }) | Some(ValueKind::Checked { value, .. }) => {
            match prog.node(g, *value) {
                Some(x) => ends_host(env, tn, x, before, depth + 1, frames, walk),
                None => HostEnd::Open,
            }
        }
        Some(ValueKind::Global { .. })
        | Some(ValueKind::Import { .. })
        | Some(ValueKind::Capture { .. }) => match tn.st.res.get(&n) {
            Some(r) if r.facts.ents.is_empty() => {
                every(env, tn, &r.nodes, before, depth, &[], walk)
            }
            _ => HostEnd::Open,
        },
        Some(ValueKind::Call { call }) => {
            let Some(gc) = prog.gcall(g, *call) else {
                return HostEnd::Open;
            };
            walk.spend(prog.call(gc).args.len());
            let location = location(env, tn, n, walk);
            if let Some(location) = location.filter(|_| before.is_start()) {
                // The URL with another path, or the one the location holds.
                return match url_start(env, tn, location, StartOf::Url, depth + 1, frames, walk) {
                    Some(UrlStart::Relative | UrlStart::Empty) => HostEnd::Closed,
                    Some(UrlStart::Absolute | UrlStart::Host) => {
                        ends_host(env, tn, location, before, depth + 1, frames, walk)
                    }
                    _ => HostEnd::Open,
                };
            }
            if let Some(join) = url_join(env, tn, gc, walk) {
                // A URL handed on in another form ends its authority where it did.
                return match join.base {
                    None if join.rule.base.is_none() => {
                        ends_host(env, tn, join.reference, before, depth + 1, frames, walk)
                    }
                    _ => HostEnd::Open,
                };
            }
            let Some(targets) = direct_targets(tn, gc) else {
                return HostEnd::Open;
            };
            if may_give_nothing(env, targets) || !only_returns(env, tn, gc, walk) {
                return HostEnd::Open;
            }
            let mut end = HostEnd::Closed;
            for tg in targets {
                let mut inner: Vec<Frame<'c>> = frames.to_vec();
                inner.push(Frame::of(tg, gc));
                let returned = returned_values(env, tg.func, walk);
                end = end.and(every(env, tn, &returned, before, depth, &inner, walk));
                if end == HostEnd::Open {
                    break;
                }
            }
            end
        }
        _ => HostEnd::Open,
    }
}

/// Whether value `v`, which comes after `text` in a URL and leaves the authority as `end`, may be
/// a base URL, or the host after a scheme, so that a path right after it is behind the host
/// ([`UrlText::before_part`]), and whose it is. A value the analysis cannot read is taken for one:
/// a setting, what a library gives. One that may be empty, a path or only a scheme is none: after
/// `lang === "de" ? "/de" : ""` a path may start the URL and name another host
/// (`//evil.example`). Asked only where a value or a slash comes `next`; to other text and to the
/// end it makes no difference.
#[allow(clippy::too_many_arguments)]
pub(crate) fn base_of<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    v: u32,
    text: &UrlText,
    end: HostEnd,
    next: Option<&Item>,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> Base {
    let matters = match next {
        Some(Item::Val(_)) => true,
        Some(Item::Lit(text)) => starts_with_one_slash(text),
        None => false,
    };
    if end != HostEnd::Open || !matters || left_whole(env, v) {
        return Base::No;
    }
    // Questions of their own, each with the whole depth for its answer.
    match url_start(env, tn, v, text.next_is(), 0, frames, walk) {
        Some(UrlStart::Relative | UrlStart::Empty | UrlStart::NoHost) => Base::No,
        _ if text.after_open_base => Base::OfAnyone,
        _ if is_of_operator(env, tn, v, frames, walk) => Base::OfOperator,
        _ => Base::OfAnyone,
    }
}

/// Whether a call of the functions `targets` may give `None` or `undefined`, which none of the
/// values they return is.
fn may_give_nothing(env: &Env<'_, '_>, targets: &[crate::calls::CallTarget]) -> bool {
    let mut functions = targets.iter().map(|tg| env.prog.func(tg.func));
    functions.any(|f| f.may_return_nothing)
}

/// The values function `f` returns. A call may give nothing as well ([`may_give_nothing`]).
pub(crate) fn returned_values(
    env: &Env<'_, '_>,
    f: u32,
    walk: &mut LandingWalk<'_>,
) -> SmallVec<[u32; 4]> {
    let returns = &env.prog.func(f).returns;
    walk.spend(returns.len());
    returns
        .iter()
        .filter_map(|&r| env.prog.node(f, r))
        .collect()
}

/// [`ends_host`] for a value that may be any of `nodes`: the weakest answer of all of them, and
/// open when there are none.
fn every<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    nodes: &[u32],
    before: &UrlText,
    depth: u32,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> HostEnd {
    if nodes.is_empty() {
        return HostEnd::Open;
    }
    let mut end = HostEnd::Closed;
    for &x in nodes {
        end = end.and(ends_host(env, tn, x, before, depth + 1, frames, walk));
        if end == HostEnd::Open {
            break;
        }
    }
    end
}

/// How the text of a URL starts: whether it names the host the URL leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UrlStart {
    /// With a scheme and a host (`https://api.example.com/v1`).
    Absolute,
    /// With two slashes and a host (`//cdn.example.com/x`): the scheme comes from a base.
    Host,
    /// With neither: a path, a query or a fragment.
    Relative,
    /// With nothing: it is empty.
    Empty,
    /// With a scheme or two slashes, but no host after them (`https:`, `mailto:help`).
    NoHost,
    /// Not known.
    Unknown,
}

/// What a value is to a URL when it is asked how the URL starts ([`url_start`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StartOf {
    /// Its text.
    Url,
    /// The first of its text, with more after it.
    Beginning,
    /// The authority it is given as a part of its own: none when that is empty or `None`.
    Authority,
}

impl StartOf {
    /// How the URL starts when the value begins with the literal `text`; `complete` when that is
    /// all of the value.
    fn literal(self, text: &str, complete: bool) -> UrlStart {
        match self {
            StartOf::Url => UrlStart::of(text, complete),
            StartOf::Beginning => UrlStart::of(text, false),
            StartOf::Authority if text.is_empty() => UrlStart::Empty,
            StartOf::Authority if starts_with_host(text) => UrlStart::Host,
            StartOf::Authority => UrlStart::NoHost,
        }
    }

    /// How the URL starts when the value is `None` or `undefined`. Calls that build a URL take
    /// that for text, for nothing or for an error.
    fn nothing(self) -> UrlStart {
        match self {
            StartOf::Authority => UrlStart::Empty,
            StartOf::Url | StartOf::Beginning => UrlStart::Unknown,
        }
    }
}

/// Whether `text`, where the authority of a URL begins, holds one: it does not when the
/// authority ends right there.
fn starts_with_host(text: &str) -> bool {
    let first = text.chars().next();
    first.is_some_and(|c| !matches!(c, '/' | '\\' | '?' | '#'))
}

impl UrlStart {
    /// The start of a URL that begins with the literal `text`; `complete` when that is all of
    /// it, so that nothing can still turn it into another URL.
    fn of(text: &str, complete: bool) -> UrlStart {
        let text = &*as_parsed(text, true);
        // A host this text does not name may still follow it, unless nothing does.
        let open = if complete {
            UrlStart::NoHost
        } else {
            UrlStart::Unknown
        };
        // What comes after the slashes is a host or ends the authority, unless it is empty.
        let authority = |rest: &str, named: UrlStart| match rest {
            "" => open,
            _ if starts_with_host(rest) => named,
            _ => UrlStart::NoHost,
        };
        let slash = |c: Option<char>| matches!(c, Some('/' | '\\'));
        if let Some(rest) = after_scheme(text) {
            return authority(rest, UrlStart::Absolute);
        }
        let mut chars = text.chars();
        let (first, second) = (chars.next(), chars.next());
        match first {
            None if complete => UrlStart::Empty,
            None => open,
            Some('?' | '#') => UrlStart::Relative,
            Some(_) if slash(first) => match second {
                None if !complete => open,
                _ if !slash(second) => UrlStart::Relative,
                _ => authority(chars.as_str(), UrlStart::Host),
            },
            // A relative path, unless this is a scheme and its colon, or may become one.
            Some(c) => match text.find(|c| !in_scheme(c)) {
                Some(i) if c.is_ascii_alphabetic() && text[i..].starts_with(':') => open,
                None if !complete => open,
                _ => UrlStart::Relative,
            },
        }
    }

    /// The start that holds for a URL that may start in either way: one that names no host wins.
    fn or(self, other: UrlStart) -> UrlStart {
        match (self, other) {
            (a, b) if a == b => a,
            (UrlStart::Relative, _) | (_, UrlStart::Relative) => UrlStart::Relative,
            (UrlStart::NoHost, _) | (_, UrlStart::NoHost) => UrlStart::NoHost,
            (UrlStart::Empty, _) | (_, UrlStart::Empty) => UrlStart::Empty,
            _ => UrlStart::Unknown,
        }
    }
}

/// How a URL starts, from value `n`: its text, the first of its text or its authority (`of`), at
/// the calls `frames` follow. The same values are followed as for [`ends_host`], and the default
/// of a parameter that is given no argument. Past the bounds of the walk the URL may name no
/// host, so that taint after it counts as a whole value. `None` for a value that is being looked
/// into: a loop came back to it, and its other values say how it starts.
pub(crate) fn url_start<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    n: u32,
    of: StartOf,
    depth: u32,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> Option<UrlStart> {
    let open = (n, of, calls_of(frames));
    if walk.starting.contains(&open) {
        return None;
    }
    if !walk.step(env, depth, 0) {
        return Some(UrlStart::NoHost);
    }
    walk.starting.push(open);
    let start = value_start(env, tn, n, of, depth, frames, walk);
    walk.starting.pop();
    let nothing = env.prog.is_optional(n).then(|| of.nothing());
    start.into_iter().chain(nothing).reduce(UrlStart::or)
}

/// [`url_start`] by what the value is.
fn value_start<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    n: u32,
    of: StartOf,
    depth: u32,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> Option<UrlStart> {
    let prog = env.prog;
    let unknown = Some(UrlStart::Unknown);
    let either = |nodes: &[u32], frames: &[Frame<'c>], walk: &mut LandingWalk<'_>| {
        if nodes.is_empty() {
            return unknown;
        }
        let starts = nodes
            .iter()
            .filter_map(|&x| url_start(env, tn, x, of, depth + 1, frames, walk));
        starts.reduce(UrlStart::or)
    };
    // A host's name that is `None` until it is set.
    let named = |nodes: &[u32], walk: &mut LandingWalk<'_>| {
        let unset = of == StartOf::Authority && nodes.len() > 1;
        let set: SmallVec<[u32; 4]> = nodes
            .iter()
            .copied()
            .filter(|&x| !(unset && is_none(env, x)))
            .collect();
        either(&set, &[], walk)
    };
    let t = walk.t;
    if let Some(slot) = t.node_slot(n) {
        let sources = t.slots.static_sources.get(slot as usize);
        return named(sources.map_or(&[][..], |s| s.as_slice()), walk);
    }
    let Some(&g) = prog.value_fn.get(n as usize) else {
        return unknown;
    };
    if let Some((top, outer)) = frames.split_last() {
        match bound(env, tn, top, n) {
            Bound::Free => {}
            Bound::Gathered => return unknown,
            Bound::Args(args) if args.is_empty() => {
                let default: SmallVec<[u32; 1]> = default_of(env, g, n).into_iter().collect();
                return either(&default, &[], walk);
            }
            Bound::Args(args) => return either(&args, outer, walk),
        }
    }
    if of == StartOf::Authority {
        if is_none(env, n) {
            return Some(UrlStart::Empty);
        }
    } else if let Some(KnownText::Absolute | KnownText::Origin) = known_text(env, tn, n, walk) {
        return Some(UrlStart::Absolute);
    }
    if let Some(items) = text_items(env, tn, n, frames, walk) {
        let mut text = String::new();
        for (i, it) in items.iter().enumerate() {
            match it {
                Item::Lit(s) => text.push_str(s),
                // Text that starts with a value starts as the value does, when that is decided
                // before what follows the value.
                Item::Val(v) if text.is_empty() => {
                    let last = i + 1 == items.len();
                    let of = match of {
                        StartOf::Url if !last => StartOf::Beginning,
                        of => of,
                    };
                    return match url_start(env, tn, *v, of, depth + 1, frames, walk) {
                        Some(UrlStart::Empty) if !last => unknown,
                        start => start,
                    };
                }
                Item::Val(_) => return Some(of.literal(&text, false)),
            }
        }
        return Some(of.literal(&text, true));
    }
    match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Phi { inputs }) | Some(ValueKind::Select { inputs }) => {
            // This is also how code replaces what is empty (`host or DEFAULT`, `if not host:
            // host = DEFAULT`), so not every empty value is one the merge may be.
            let input = |x| match url_start(env, tn, x, of, depth + 1, frames, walk) {
                Some(UrlStart::Empty) if !stays_empty(env, tn, x, frames, walk) => unknown,
                start => start,
            };
            let nodes = inputs.iter().filter_map(|&i| prog.node(g, i));
            nodes.filter_map(input).reduce(UrlStart::or)
        }
        // A parameter at no call in particular: callers that are not in the scan may pass
        // anything.
        Some(ValueKind::Param { .. }) => {
            walk.spend(tn.graph.in_degree(n));
            let given: SmallVec<[u32; 4]> = given(tn, n).collect();
            let start = either(&given, &[], walk);
            start.map(|s| s.or(UrlStart::Unknown)).or(unknown)
        }
        Some(ValueKind::Await { value }) | Some(ValueKind::Checked { value, .. }) => {
            let node: SmallVec<[u32; 1]> = prog.node(g, *value).into_iter().collect();
            either(&node, frames, walk)
        }
        Some(ValueKind::Global { .. })
        | Some(ValueKind::Import { .. })
        | Some(ValueKind::Capture { .. }) => match tn.st.res.get(&n) {
            Some(r) if r.facts.ents.is_empty() => named(&r.nodes, walk),
            _ => unknown,
        },
        // What the program writes there. There may be nothing under that name, or something the
        // analysis does not see.
        Some(
            ValueKind::Field { base, .. }
            | ValueKind::Index { base, .. }
            | ValueKind::Iter { iterable: base },
        ) if of != StartOf::Authority => {
            match url_part(env, tn, n, walk) {
                Some(UrlPart::Scheme) if of == StartOf::Url => return Some(UrlStart::NoHost),
                Some(UrlPart::Path | UrlPart::Query | UrlPart::Fragment) => {
                    return Some(UrlStart::Relative);
                }
                Some(_) => return unknown,
                None => {}
            }
            let Some(base) = prog.node(g, *base) else {
                return unknown;
            };
            let mut written: Vec<Written> = Vec::new();
            if !written_values(env, tn, n, base, depth + 1, walk, &mut written) {
                return Some(UrlStart::NoHost);
            }
            let mut start = UrlStart::Unknown;
            for w in written {
                let frames = if w.here { frames } else { &[] };
                start = url_start(env, tn, w.value, of, depth + 1, frames, walk)
                    .map_or(start, |s| start.or(s));
            }
            Some(start)
        }
        // Read from a URL that names no host, an authority is empty. From one that does, a part
        // of it (the port, the user) may still be.
        Some(ValueKind::Field { .. }) if of == StartOf::Authority => {
            let Some(url) = authority_of(env, tn, n, walk) else {
                return unknown;
            };
            match url_start(env, tn, url, StartOf::Url, depth + 1, frames, walk)? {
                UrlStart::Empty | UrlStart::Relative | UrlStart::NoHost => Some(UrlStart::NoHost),
                _ => unknown,
            }
        }
        // `scheme, host = ("https", HOST) if external else ("", "")`.
        Some(ValueKind::Unpack { base, index }) => {
            let lists = match prog
                .node(g, *base)
                .and_then(|b| prog.value(b))
                .map(|v| &v.kind)
            {
                Some(ValueKind::Phi { inputs }) | Some(ValueKind::Select { inputs }) => {
                    inputs.as_slice()
                }
                _ => std::slice::from_ref(base),
            };
            walk.spend(lists.len());
            let elements: Option<SmallVec<[u32; 4]>> = lists
                .iter()
                .map(|&list| element(env, g, list, *index, walk))
                .collect();
            elements.map_or(unknown, |e| either(&e, frames, walk))
        }
        Some(ValueKind::Call { call }) => {
            let Some(gc) = prog.gcall(g, *call) else {
                return unknown;
            };
            walk.spend(prog.call(gc).args.len());
            let location = location(env, tn, n, walk);
            if let Some(location) = location.filter(|_| of != StartOf::Authority) {
                // Absolute whatever the location is, unless that is a scheme without a host.
                return match url_start(env, tn, location, StartOf::Url, depth + 1, frames, walk)? {
                    UrlStart::NoHost | UrlStart::Unknown => unknown,
                    _ => Some(UrlStart::Absolute),
                };
            }
            if let Some(join) = url_join(env, tn, gc, walk) {
                let start = url_start(env, tn, join.reference, of, depth + 1, frames, walk)?;
                return match (start, join.base) {
                    (UrlStart::Empty | UrlStart::Relative | UrlStart::Host, Some(base)) => {
                        match (
                            start,
                            url_start(env, tn, base, of, depth + 1, frames, walk)?,
                        ) {
                            (_, UrlStart::Absolute) => Some(UrlStart::Absolute),
                            (UrlStart::Host, _) | (_, UrlStart::Empty) => Some(start),
                            (_, s) => Some(s),
                        }
                    }
                    _ => Some(start),
                };
            }
            if let Some(change) = url_change(env, tn, gc, walk) {
                return change.start(env, tn, depth, frames, walk);
            }
            let Some(targets) = direct_targets(tn, gc) else {
                return unknown;
            };
            let nothing = may_give_nothing(env, targets).then(|| of.nothing());
            let or_else = (!only_returns(env, tn, gc, walk)).then_some(UrlStart::Unknown);
            let starts = targets.iter().filter_map(|tg| {
                let mut inner: Vec<Frame<'c>> = frames.to_vec();
                inner.push(Frame::of(tg, gc));
                let returned = returned_values(env, tg.func, walk);
                either(&returned, &inner, walk)
            });
            starts.chain(nothing).chain(or_else).reduce(UrlStart::or)
        }
        _ => unknown,
    }
}

/// The arguments of all calls of the scan that parameter `n` takes, and its default.
pub(crate) fn given<'t>(tn: &'t Taint<'_>, n: u32) -> impl Iterator<Item = u32> + 't {
    let edges = tn.graph.in_edges(n).map(|(_, e)| e);
    edges
        .filter(|e| {
            matches!(
                e.kind,
                EdgeKind::Arg { .. } | EdgeKind::CallbackArg { .. } | EdgeKind::Local(_)
            )
        })
        .map(|e| e.src)
}

/// A value the program writes where another one reads it.
pub(crate) struct Written {
    pub value: u32,
    /// It is of the call that reads it, whose parameters are what that call is given.
    pub here: bool,
}

/// Add to `out` what value `n`, a field or an element read from value `base`, may be as far as
/// the program writes it out: the entries of the literals `base` may be ([`literals`]), those
/// under the name that is read or all of them when a key that is not constant chooses, and what
/// is stored into that field. False when a bound of the walk ended it.
pub(crate) fn written_values(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    n: u32,
    base: u32,
    depth: u32,
    walk: &mut LandingWalk<'_>,
    out: &mut Vec<Written>,
) -> bool {
    let prog = env.prog;
    let name = match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Field { name, .. }) => Some(name.as_str()),
        _ => None,
    };
    let mut held: Vec<Written> = Vec::new();
    if !walk.step(env, depth, tn.graph.in_degree(n))
        || !literals(env, tn, base, depth + 1, walk, &mut held)
    {
        return false;
    }
    for l in held {
        let (Some(ValueKind::Container { container, entries }), Some(&g)) = (
            prog.value(l.value).map(|v| &v.kind),
            prog.value_fn.get(l.value as usize),
        ) else {
            continue;
        };
        walk.spend(entries.len());
        let read: SmallVec<[usize; 2]> = match name {
            Some(name) => entries_read_by(*container, entries, name),
            None => (0..entries.len()).collect(),
        };
        let values = read
            .into_iter()
            .filter_map(|i| entries.get(i))
            .filter(|e| !matches!(e.key, Some(EntryKey::Spread)))
            .filter_map(|e| prog.node(g, e.value));
        out.extend(values.map(|value| Written {
            value,
            here: l.here,
        }));
    }
    for (_, load) in tn.graph.in_edges(n) {
        if load.kind == EdgeKind::Load {
            walk.spend(tn.graph.in_degree(load.src));
            let stores = tn.graph.in_edges(load.src).map(|(_, e)| e);
            out.extend(
                stores
                    .filter(|e| e.kind == EdgeKind::Store)
                    .map(|e| Written {
                        value: e.src,
                        here: false,
                    }),
            );
        }
    }
    true
}

/// Add to `out` the list, table and object literals that value `n` may be: by itself, by a name of
/// a module or of an enclosing function, on a branch, as an argument, or as an entry of another
/// one (`settings.prefixes`). False when a bound of the walk ended it.
fn literals(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    n: u32,
    depth: u32,
    walk: &mut LandingWalk<'_>,
    out: &mut Vec<Written>,
) -> bool {
    let prog = env.prog;
    let mut open = vec![Written {
        value: n,
        here: true,
    }];
    let mut seen: SmallVec<[u32; 8]> = SmallVec::new();
    let t = walk.t;
    while let Some(w) = open.pop() {
        if seen.contains(&w.value) {
            continue;
        }
        if !walk.step(env, depth, seen.len()) {
            return false;
        }
        seen.push(w.value);
        if let Some(slot) = t.node_slot(w.value) {
            let sources = t.slots.static_sources.get(slot as usize);
            let sources = sources.map_or(&[][..], |s| s.as_slice());
            walk.spend(sources.len());
            open.extend(sources.iter().map(|&value| Written { value, here: false }));
            continue;
        }
        let (Some(kind), Some(&g)) = (
            prog.value(w.value).map(|v| &v.kind),
            prog.value_fn.get(w.value as usize),
        ) else {
            continue;
        };
        let same = |v: ValueId, open: &mut Vec<Written>| {
            open.extend(prog.node(g, v).map(|value| Written {
                value,
                here: w.here,
            }));
        };
        match kind {
            ValueKind::Container { .. } => out.push(w),
            ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                inputs.iter().for_each(|&i| same(i, &mut open));
            }
            ValueKind::Await { value } | ValueKind::Checked { value, .. } => {
                same(*value, &mut open);
            }
            ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
                let nodes = tn.st.res.get(&w.value).map(|r| r.nodes.as_slice());
                open.extend(
                    nodes
                        .unwrap_or_default()
                        .iter()
                        .map(|&value| Written { value, here: false }),
                );
            }
            ValueKind::Param { .. } => {
                walk.spend(tn.graph.in_degree(w.value));
                open.extend(given(tn, w.value).map(|value| Written { value, here: false }));
            }
            ValueKind::Field { base, .. }
            | ValueKind::Index { base, .. }
            | ValueKind::Iter { iterable: base } => {
                let Some(base) = prog.node(g, *base) else {
                    continue;
                };
                let from = open.len();
                if !written_values(env, tn, w.value, base, depth + 1, walk, &mut open) {
                    return false;
                }
                if !w.here {
                    open.iter_mut().skip(from).for_each(|e| e.here = false);
                }
            }
            _ => {}
        }
    }
    true
}

/// Whether value `n` is `None`, `null` or `undefined`.
fn is_none(env: &Env<'_, '_>, n: u32) -> bool {
    matches!(
        env.prog.value(n).map(|v| &v.kind),
        Some(ValueKind::Const {
            value: Const::Null | Const::Undefined,
        })
    )
}

/// The default value of parameter `n` of function `f`.
pub(crate) fn default_of(env: &Env<'_, '_>, f: u32, n: u32) -> Option<u32> {
    let prog = env.prog;
    let mut params = prog.func(f).params.iter();
    let param = params.find(|p| prog.node(f, p.value) == Some(n))?;
    prog.param_default_node(f, param)
}

/// Whether empty value `n` stays one of the values of the merge it is an input of: it is written
/// there (literal text or `None`), it is a merge itself, which has answered this for its own
/// inputs, or it is a URL object, which counts as given even when its text is empty.
fn stays_empty(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    n: u32,
    frames: &[Frame<'_>],
    walk: &mut LandingWalk<'_>,
) -> bool {
    let merge = matches!(
        env.prog.value(n).map(|v| &v.kind),
        Some(ValueKind::Phi { .. } | ValueKind::Select { .. })
    );
    merge
        || is_none(env, n)
        || url_value(env, tn, n, walk).is_some()
        || text_items(env, tn, n, frames, walk)
            .is_some_and(|items| items.iter().all(|it| matches!(it, Item::Lit(_))))
}

/// The element at `index` of the list or tuple literal that value `list` of function `g` is.
fn element(
    env: &Env<'_, '_>,
    g: u32,
    list: ValueId,
    index: u32,
    walk: &mut LandingWalk<'_>,
) -> Option<u32> {
    let prog = env.prog;
    let ValueKind::Container { entries, .. } = &prog.value(prog.node(g, list)?)?.kind else {
        return None;
    };
    walk.spend(entries.len());
    let plain = entries.iter().all(|e| e.key.is_none());
    prog.node(g, entries.get(index as usize).filter(|_| plain)?.value)
}

/// A call a URL-join row names, with the values of its reference and its base.
pub(crate) struct UrlJoin<'s> {
    rule: &'s UrlJoinRule,
    reference: u32,
    base: Option<u32>,
}

/// The URL join call `gc` is, when it can only be that: every known path of the callee is named
/// by the same row, the call runs no function of the scan, its reference is one plain argument
/// (or the receiver), and no spread argument moves the others.
pub(crate) fn url_join<'s>(
    env: &Env<'s, '_>,
    tn: &Taint<'_>,
    gc: u32,
    walk: &LandingWalk<'_>,
) -> Option<UrlJoin<'s>> {
    let prog = env.prog;
    let g = *prog.call_fn.get(gc as usize)?;
    let fam = prog.family_of_fn(g)?;
    let info = tn.calls.get(gc as usize)?;
    if !info.targets.is_empty() {
        return None;
    }
    let mut rule: Option<&UrlJoinRule> = None;
    for &p in &info.callee_paths {
        let path = walk.t.paths.get(p);
        match (env.specs.url_join(fam, path), rule) {
            (Some(r), None) => rule = Some(r),
            (Some(r), Some(first)) if r.id == first.id => {}
            // A Python name nothing binds has two spellings: `links` and `builtins.links`.
            (None, _) if path.starts_with("builtins.") => {}
            // A path of unknown origin (`?.geturl`) names no other function.
            (None, _) if walk.t.paths.is_unknown_rooted(p) => {}
            _ => return None,
        }
    }
    let rule = rule?;
    let call = prog.call(gc);
    if call.args.iter().any(|a| a.spread.is_some()) {
        return None;
    }
    Some(UrlJoin {
        rule,
        reference: join_arg(env, call, g, &rule.reference)?,
        base: rule.base.as_ref().and_then(|a| join_arg(env, call, g, a)),
    })
}

/// Where the taint lands in the result of a call a URL-join row names (`urljoin(base, url)`,
/// `new URL(input, base)`): where it lands in the reference read as a URL of its own, and
/// where it lands in the base (see [`hunterkai_specs::UrlJoinRule`]). A relative reference
/// (`"v1/items/" + id`, `"/items/" + id`, `"?q=" + q`) keeps the base's scheme and host, and
/// read as a URL of its own its tainted parts are in the path too; an absolute or two-slash
/// reference names the host it holds either way, and an absolute one ignores the base
/// altogether. The result of a row without a base is its reference, here or inside other text,
/// or the URL put together from the elements of a list or tuple ([`element_parts`]).
///
/// `None` when no row names the call ([`url_join`]) or when the taint may also come from
/// anything else: another argument or the receiver; nor for a join inside other text, since a
/// URL of its own does not go on from the text before it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn join_landing<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    gc: u32,
    bit: u64,
    depth: u32,
    before: &UrlText,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> Option<Landing> {
    let prog = env.prog;
    let join = url_join(env, tn, gc, walk)?;
    let other_form;
    let before = if join.rule.base.is_none() {
        other_form = before.within();
        &other_form
    } else if before.is_start() {
        before
    } else {
        return None;
    };
    let g = *prog.call_fn.get(gc as usize)?;
    let call = prog.call(gc);
    let receiver = call.receiver.and_then(|r| prog.node(g, r));
    let others: SmallVec<[u32; 4]> = call
        .args
        .iter()
        .filter_map(|a| prog.node(g, a.value))
        .chain(receiver)
        .filter(|&x| x != join.reference && Some(x) != join.base)
        .collect();
    if others
        .iter()
        .any(|&x| tainted_here(env, tn, frames, x, bit))
    {
        return None;
    }
    let mut l = Landing::default();
    let found = walk.found();
    if tainted_here(env, tn, frames, join.reference, bit) {
        l = landing_at(
            env,
            tn,
            join.reference,
            bit,
            depth + 1,
            before,
            frames,
            walk,
        );
        if l.list || l.fields {
            // The text of a list is known from the parts its elements hold, and only then.
            let list = Landing {
                list: true,
                ..Landing::default()
            };
            walk.forget(found);
            return (l == list)
                .then(|| element_parts(env, &join))??
                .landing(env, tn, bit, depth, before, frames, walk);
        }
        // Behind a base, a reference that starts with a slash is a normal one, so the value
        // before the slash may well be empty, and two slashes name another host.
        l.host |= l.slashed && join.base.is_some();
    }
    if let Some(base) = join.base
        && tainted_here(env, tn, frames, base, bit)
    {
        let ignored = url_start(
            env,
            tn,
            join.reference,
            StartOf::Url,
            depth + 1,
            frames,
            walk,
        ) == Some(UrlStart::Absolute);
        l = l.union(if ignored {
            Landing {
                left_out: true,
                ..Landing::default()
            }
        } else {
            landing_at(env, tn, base, bit, depth + 1, before, frames, walk)
        });
    }
    (l != Landing::default()).then_some(l)
}

/// The value of an argument a URL-join row names at a call: the receiver, or the keyword
/// argument of its name, or else the plain argument at its position.
pub(crate) fn join_arg(env: &Env<'_, '_>, call: &Call, g: u32, a: &UrlJoinArg) -> Option<u32> {
    let position = match &a.arg {
        ArgRef::Pos(i) => *i,
        ArgRef::Name(_) if a.arg.is_receiver() => {
            return call.receiver.and_then(|r| env.prog.node(g, r));
        }
        ArgRef::Name(_) => return None,
    };
    let mut pos = 0u32;
    let mut at_position = None;
    for x in &call.args {
        match &x.keyword {
            Some(k) if a.keyword.as_deref() == Some(k.as_str()) => {
                return env.prog.node(g, x.value);
            }
            Some(_) => {}
            None => {
                if pos == position {
                    at_position = env.prog.node(g, x.value);
                }
                pos = pos.saturating_add(1);
            }
        }
    }
    at_position
}

/// The URL-value row that names an API path value `n` may have.
pub(crate) fn url_value<'s>(
    env: &Env<'s, '_>,
    tn: &Taint<'_>,
    n: u32,
    walk: &LandingWalk<'_>,
) -> Option<&'s UrlValueRule> {
    let fam = env.prog.family_of_fn(*env.prog.value_fn.get(n as usize)?)?;
    tn.facts
        .get(n as usize)?
        .paths
        .iter()
        .find_map(|&p| env.specs.url_value(fam, walk.t.paths.get(p)))
}

/// The location that call `n` resolves against the URL it gives, when a URL-value row says it
/// takes one ([`UrlValueRule::location`]) and it is given.
fn location(env: &Env<'_, '_>, tn: &Taint<'_>, n: u32, walk: &LandingWalk<'_>) -> Option<u32> {
    given_location(env, n, only_url_value(env, tn, n, walk)?)
}

/// The location given to call `n`, which row `rule` names. A written `None` is none.
fn given_location(env: &Env<'_, '_>, n: u32, rule: &UrlValueRule) -> Option<u32> {
    let location = rule.location.as_ref()?;
    let ValueKind::Call { call } = env.prog.value(n)?.kind else {
        return None;
    };
    let g = *env.prog.value_fn.get(n as usize)?;
    let given = join_arg(env, env.prog.func(g).call(call)?, g, location)?;
    let none = ValueKind::Const { value: Const::Null };
    (env.prog.value(given)?.kind != none).then_some(given)
}

/// Whether the text of value `n`, which row `rule` names, is an absolute URL whose host a slash
/// ends, whatever the value holds. What a location says otherwise is asked apart.
fn is_absolute(env: &Env<'_, '_>, n: u32, rule: &UrlValueRule) -> bool {
    rule.absolute && given_location(env, n, rule).is_none()
}

/// What is known of the text of a value a URL-value row names, whatever it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KnownText {
    /// An absolute URL, whose host a slash ends: a URL object, or its `href`.
    Absolute,
    /// A scheme and a host with nothing after them: its `origin`.
    Origin,
    /// A path, a query or a fragment with the character that starts it: its `pathname`,
    /// `search` or `hash`.
    Part(UrlPart),
}

/// What is known of the text of value `n`, when it can only be a value a URL-value row names:
/// the result of a call or a field read whose every API path is one of the row's, a parameter
/// annotated with one, or a field of such a value.
pub(crate) fn known_text(
    env: &Env<'_, '_>,
    tn: &Taint<'_>,
    n: u32,
    walk: &LandingWalk<'_>,
) -> Option<KnownText> {
    if let Some(rule) = only_url_value(env, tn, n, walk) {
        return is_absolute(env, n, rule).then_some(KnownText::Absolute);
    }
    let prog = env.prog;
    let Some(ValueKind::Field { base, name }) = prog.value(n).map(|v| &v.kind) else {
        return None;
    };
    let object = prog.node(*prog.value_fn.get(n as usize)?, *base)?;
    let rule = only_url_value(env, tn, object, walk)?;
    match *rule.parts.get(name.as_str())? {
        UrlPart::Url if is_absolute(env, object, rule) => Some(KnownText::Absolute),
        UrlPart::Origin if is_absolute(env, object, rule) => Some(KnownText::Origin),
        part @ (UrlPart::Path | UrlPart::Query | UrlPart::Fragment) if rule.delimited => {
            Some(KnownText::Part(part))
        }
        _ => None,
    }
}

/// The URL-value row that names every known API path of value `n`, for a value that is what
/// those paths say: the result of a library call, a field read, a name no module of the scan
/// binds, or a parameter whose annotation names it. A merge, and what a function of the scan
/// returns, has the paths of those of its values that have any, so neither is one.
fn only_url_value<'s>(
    env: &Env<'s, '_>,
    tn: &Taint<'_>,
    n: u32,
    walk: &LandingWalk<'_>,
) -> Option<&'s UrlValueRule> {
    let prog = env.prog;
    let g = *prog.value_fn.get(n as usize)?;
    let fam = prog.family_of_fn(g)?;
    let facts = match prog.value(n).map(|v| &v.kind) {
        Some(ValueKind::Call { call }) => {
            let info = tn.calls.get(prog.gcall(g, *call)? as usize)?;
            info.targets
                .is_empty()
                .then(|| tn.facts.get(n as usize))??
        }
        Some(ValueKind::Field { .. }) => tn.facts.get(n as usize)?,
        Some(ValueKind::Global { .. }) if tn.st.res.get(&n)?.nodes.is_empty() => {
            tn.facts.get(n as usize)?
        }
        Some(ValueKind::Param { .. }) => tn.st.ann.get(&n)?,
        _ => return None,
    };
    let mut rule: Option<&UrlValueRule> = None;
    for &p in &facts.paths {
        if walk.t.paths.is_unknown_rooted(p) {
            continue;
        }
        let named = env.specs.url_value(fam, walk.t.paths.get(p))?;
        if rule.is_some_and(|r| r.id != named.id) {
            return None;
        }
        rule = Some(named);
    }
    rule
}

/// The values that carry the class and are stored into a field of URL object `n`, one that row
/// `rule` names, holding its path, query or fragment, one for each store. In a URL that may have
/// no host, a path may start the URL, so a store of one is not among them.
pub(crate) fn later_part_stores(
    rule: &UrlValueRule,
    tn: &Taint<'_>,
    n: u32,
    bit: u64,
    walk: &LandingWalk<'_>,
) -> Vec<u32> {
    rule.parts
        .iter()
        .filter(|(_, part)| part.after_authority() && (rule.absolute || **part != UrlPart::Path))
        .filter_map(|(field, _)| walk.t.names.lookup(field))
        .filter_map(|name| walk.t.slots.get(&SlotKey::Local { base: n, name }))
        .flat_map(|slot| tn.graph.in_edges(walk.t.slot_node(slot)))
        .filter(|(_, e)| e.kind == EdgeKind::Store && (tn.mask)(e.src) & e.keep & bit != 0)
        .map(|(_, e)| e.src)
        .collect()
}

/// True when a URL-value row says that the URL value `n` is, is the site's own for the class.
fn is_own(env: &Env<'_, '_>, tn: &Taint<'_>, n: u32, walk: &LandingWalk<'_>) -> bool {
    only_url_value(env, tn, n, walk).is_some_and(|r| r.own.contains(&walk.class))
}

/// Where the taint lands in value `n` when it is the address of the page or the request itself
/// (`location.href`, `request.url`), which a browser follows to the site it is on: after its
/// host. `None` when no row says so for the class, when the taint is not the address's own (it
/// was given to the call, assigned to the field, or may be in the host that the object the
/// address is read from was given, [`host_written`]), or inside other text, where the address
/// starts nothing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn own_url_landing<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    n: u32,
    bit: u64,
    depth: u32,
    before: &UrlText,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> Option<Landing> {
    if !before.is_start() || (tn.seeds)(n) & bit == 0 {
        return None;
    }
    let prog = env.prog;
    let g = *prog.value_fn.get(n as usize)?;
    // The object the address is read from or asked of, and the row that names it as the URL.
    let (from, url, own) = match prog.value(n).map(|v| &v.kind)? {
        ValueKind::Field { base, name } => {
            let object = prog.node(g, *base)?;
            let url = url_value(env, tn, object, walk)
                .filter(|r| r.parts.get(name.as_str()) == Some(&UrlPart::Url));
            let own = is_own(env, tn, n, walk) || (url.is_some() && is_own(env, tn, object, walk));
            (Some(object), url, own)
        }
        ValueKind::Call { call } => {
            let call = prog.func(g).call(*call)?;
            // A location given to the call may be another address altogether.
            let given = call
                .args
                .iter()
                .filter_map(|a| prog.node(g, a.value))
                .any(|x| (tn.mask)(x) & bit != 0);
            (
                call.receiver.and_then(|r| prog.node(g, r)),
                None,
                !given && is_own(env, tn, n, walk),
            )
        }
        _ => return None,
    };
    let clean = |e: &Edge| (tn.mask)(e.src) & e.keep & bit == 0 || e.kind.summary_only();
    let only_own = own
        && tn.graph.in_edges(n).all(|(_, e)| {
            if clean(&e) {
                return true;
            }
            walk.spend(tn.graph.in_degree(e.src));
            // Other fields stored into that object are not the address, and the address stored
            // back is what it was. Those of a URL are looked at below.
            (Some(e.src) == from && tn.whole_mask(e.src) & bit == 0)
                || (e.kind == EdgeKind::Load
                    && tn
                        .graph
                        .in_edges(e.src)
                        .all(|(_, s)| clean(&s) || s.src == n))
        });
    if !only_own {
        return None;
    }
    if let (Some(object), Some(rule)) = (from, url.filter(|r| !r.immutable))
        && host_written(env, tn, object, rule, bit, depth + 1, frames, walk)
    {
        return None;
    }
    Some(Landing::PATH)
}

/// Where the taint lands in field `name` read from value `object` as value `n`, when a URL-value
/// row says which part of a URL the field holds: the whole URL's text lands where the object
/// does; an origin, scheme or host carries nothing of an object whose taint is only in later
/// parts; a path, query or fragment that comes with the character that starts it is in its part
/// after a host. `None` when no row says so, when the taint arrives another way than through the
/// object, or when it may choose the host.
#[allow(clippy::too_many_arguments)]
pub(crate) fn field_landing<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    n: u32,
    object: u32,
    name: &str,
    bit: u64,
    depth: u32,
    before: &UrlText,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> Option<Landing> {
    let rule = url_value(env, tn, object, walk)?;
    let part = *rule.parts.get(name)?;
    let through_object = tn.graph.in_edges(n).all(|(_, e)| {
        (tn.mask)(e.src) & e.keep & bit == 0
            || e.kind.summary_only()
            || e.kind == EdgeKind::Load
            || unchecked(env, e.src) == unchecked(env, object)
    });
    if !through_object {
        return None;
    }
    // The object's own taint, read as a URL of its own.
    let of_object = |before: &UrlText, walk: &mut LandingWalk<'_>| {
        let before = before.within();
        tainted_here(env, tn, frames, object, bit)
            .then(|| landing_at(env, tn, object, bit, depth + 1, &before, frames, walk))
    };
    let source = (tn.seeds)(n) & bit != 0;
    match part {
        _ if source && !part.after_authority() => None,
        UrlPart::Url => of_object(before, walk),
        UrlPart::Origin | UrlPart::Scheme | UrlPart::Authority => {
            let l = of_object(&UrlText::default(), walk)?;
            (!l.open()).then_some(Landing {
                left_out: true,
                ..Landing::default()
            })
        }
        UrlPart::Path | UrlPart::Query | UrlPart::QueryParameters | UrlPart::Fragment => {
            if known_text(env, tn, n, walk) != Some(KnownText::Part(part)) {
                return None;
            }
            // The path of a URL whose scheme the taint chooses need not start with a slash
            // (`x:evil.example`).
            let scheme_chosen = part == UrlPart::Path
                && of_object(&UrlText::default(), walk).is_some_and(Landing::open);
            let end = before.before_part(part);
            if scheme_chosen || !end.ended() {
                return None;
            }
            if end == HostEnd::Assumed {
                walk.assume(env);
            }
            Some(Landing::PATH)
        }
    }
}

/// The value behind the checks a value passed.
fn unchecked(env: &Env<'_, '_>, n: u32) -> u32 {
    let prog = env.prog;
    let mut n = n;
    while let (Some(ValueKind::Checked { value, .. }), Some(&g)) = (
        prog.value(n).map(|v| &v.kind),
        prog.value_fn.get(n as usize),
    ) {
        // A checked value comes after the value it holds, so the walk ends.
        match prog.node(g, *value) {
            Some(x) if x < n => n = x,
            _ => break,
        }
    }
    n
}

/// The part of a URL that value `n` holds, when it is a field read from a value a URL-value row
/// names (`url.protocol`).
fn url_part(env: &Env<'_, '_>, tn: &Taint<'_>, n: u32, walk: &LandingWalk<'_>) -> Option<UrlPart> {
    let Some(ValueKind::Field { base, name }) = env.prog.value(n).map(|v| &v.kind) else {
        return None;
    };
    let g = *env.prog.value_fn.get(n as usize)?;
    let url = unchecked(env, env.prog.node(g, *base)?);
    url_value(env, tn, url, walk)?
        .parts
        .get(name.as_str())
        .copied()
}

/// The URL value whose authority, or a part of it, value `n` is read from (`site.netloc`).
fn authority_of(env: &Env<'_, '_>, tn: &Taint<'_>, n: u32, walk: &LandingWalk<'_>) -> Option<u32> {
    let Some(ValueKind::Field { base, name }) = env.prog.value(n).map(|v| &v.kind) else {
        return None;
    };
    let g = *env.prog.value_fn.get(n as usize)?;
    let url = unchecked(env, env.prog.node(g, *base)?);
    let part = url_value(env, tn, url, walk)?.parts.get(name.as_str())?;
    (*part == UrlPart::Authority).then_some(url)
}

/// The parts of a URL one call puts together, with the value each is given (`None`: a part that
/// is not known): the arguments of a method that returns a changed URL, or the elements of a
/// list or tuple a URL-join row names.
struct GivenParts<'s> {
    parts: SmallVec<[(Option<UrlPart>, u32); 6]>,
    /// The list or tuple that holds them, if one does.
    held_by: Option<u32>,
    /// The URL whose other parts stay as they are; none when the call is given every part.
    changed: Option<(&'s UrlValueRule, u32)>,
}

impl GivenParts<'_> {
    /// How the URL starts, for a path in it: with the authority it is given, or else as the URL
    /// that is changed does (see [`url_start`]).
    fn start<'c>(
        &self,
        env: &Env<'_, '_>,
        tn: &Taint<'c>,
        depth: u32,
        frames: &[Frame<'c>],
        walk: &mut LandingWalk<'_>,
    ) -> Option<UrlStart> {
        let mut start = None;
        for &(part, x) in &self.parts {
            match part {
                Some(UrlPart::Authority) => {
                    let of = StartOf::Authority;
                    start = Some(match url_start(env, tn, x, of, depth + 1, frames, walk)? {
                        UrlStart::Empty => UrlStart::Relative,
                        start => start,
                    });
                }
                Some(UrlPart::Url | UrlPart::Origin) | None => return Some(UrlStart::Unknown),
                Some(_) => {}
            }
        }
        match (start, self.changed) {
            (Some(start), _) => Some(start),
            (None, Some((rule, url))) if is_absolute(env, url, rule) => Some(UrlStart::Absolute),
            (None, Some((_, url))) => {
                url_start(env, tn, url, StartOf::Url, depth + 1, frames, walk)
            }
            (None, None) => Some(UrlStart::Unknown),
        }
    }

    /// Where the taint lands in the URL: where it lands in the one that is changed, in the path,
    /// query or fragment it is given for, and anywhere in it when it is given for another part.
    /// The path of a URL that names no host starts the URL, and may name one: a path it is given
    /// lands there by its own text (`"/items/" + id` keeps it in the path). `None` when it is a
    /// path the URL had before it lost its host.
    #[allow(clippy::too_many_arguments)]
    fn landing<'c>(
        &self,
        env: &Env<'_, '_>,
        tn: &Taint<'c>,
        bit: u64,
        depth: u32,
        before: &UrlText,
        frames: &[Frame<'c>],
        walk: &mut LandingWalk<'_>,
    ) -> Option<Landing> {
        if !before.is_start() {
            return None;
        }
        let mut l = Landing::default();
        if let Some((_, url)) = self.changed
            && tainted_here(env, tn, frames, url, bit)
        {
            let before = before.within();
            l = landing_at(env, tn, url, bit, depth + 1, &before, frames, walk);
        }
        // A path the URL had is placed by the host it had; one it is given by the host it has
        // now.
        let keeps_host = self
            .parts
            .iter()
            .all(|(part, _)| part.is_some_and(UrlPart::after_authority));
        let had_path = l.path && !keeps_host;
        let mut paths: SmallVec<[u32; 2]> = SmallVec::new();
        for &(part, x) in &self.parts {
            if !tainted_here(env, tn, frames, x, bit) {
                continue;
            }
            match part.filter(|p| p.after_authority()) {
                Some(part) => {
                    if part == UrlPart::Path {
                        paths.push(x);
                    }
                    l = l.union(Landing::PATH);
                }
                None => {
                    walk.choose_part(x, self.held_by, frames.len());
                    l = l.union(Landing::WHOLE);
                }
            }
        }
        if had_path || !paths.is_empty() {
            // How the URL starts is a question of its own, with the whole depth for its answer.
            match self.start(env, tn, 0, frames, walk) {
                Some(UrlStart::Absolute | UrlStart::Host) => {}
                Some(UrlStart::Relative | UrlStart::Empty | UrlStart::NoHost) => {
                    if had_path {
                        return None;
                    }
                    let start = UrlText::without_host();
                    for x in paths {
                        l = l.union(landing_at(env, tn, x, bit, depth + 1, &start, frames, walk));
                    }
                }
                Some(UrlStart::Unknown) | None => walk.assume(env),
            }
        }
        (l != Landing::default()).then_some(l)
    }
}

/// The parts a list or tuple literal given as the reference of a join holds, when the row says
/// which element is which and the literal has just those, none of them a spread.
fn element_parts(env: &Env<'_, '_>, join: &UrlJoin<'_>) -> Option<GivenParts<'static>> {
    let prog = env.prog;
    let n = unchecked(env, join.reference);
    let g = *prog.value_fn.get(n as usize)?;
    let Some(ValueKind::Container {
        container: ContainerKind::List | ContainerKind::Tuple | ContainerKind::Array,
        entries,
    }) = prog.value(n).map(|v| &v.kind)
    else {
        return None;
    };
    let elements = &join.rule.elements;
    if entries.len() != elements.len() || entries.iter().any(|e| e.key.is_some()) {
        return None;
    }
    let parts = elements
        .iter()
        .zip(entries)
        .map(|(part, e)| Some((Some(*part), prog.node(g, e.value)?)))
        .collect::<Option<_>>()?;
    Some(GivenParts {
        parts,
        held_by: Some(n),
        changed: None,
    })
}

/// The call of a method that returns a changed URL that call `gc` is, when a URL-value row names
/// the method for the value it is called on and it runs no function of the scan.
fn url_change<'s>(
    env: &Env<'s, '_>,
    tn: &Taint<'_>,
    gc: u32,
    walk: &LandingWalk<'_>,
) -> Option<GivenParts<'s>> {
    let prog = env.prog;
    let g = *prog.call_fn.get(gc as usize)?;
    if !tn.calls.get(gc as usize)?.targets.is_empty() {
        return None;
    }
    let call = prog.call(gc);
    let url = prog.node(g, call.receiver?)?;
    let rule = url_value(env, tn, url, walk)?;
    let change = *rule.changes.get(call.method.as_deref()?)?;
    let mut parts: SmallVec<[(Option<UrlPart>, u32); 6]> = SmallVec::new();
    for a in &call.args {
        let part = match (a.spread, change) {
            (Some(_), _) => None,
            (None, UrlChange::Named) => a
                .keyword
                .as_deref()
                .and_then(|k| rule.parts.get(k).copied()),
            (None, change) => change.part(),
        };
        parts.push((part, prog.node(g, a.value)?));
    }
    Some(GivenParts {
        parts,
        held_by: None,
        changed: Some((rule, url)),
    })
}

/// Where the taint lands in the result of call `gc` of a method a URL-value row says returns
/// the URL it is called on with some parts changed (`parsed._replace(query=query)`), see
/// [`GivenParts::landing`]. `None` when no row names the method, or when the taint may choose
/// the host.
#[allow(clippy::too_many_arguments)]
pub(crate) fn change_landing<'c>(
    env: &Env<'_, '_>,
    tn: &Taint<'c>,
    gc: u32,
    bit: u64,
    depth: u32,
    before: &UrlText,
    frames: &[Frame<'c>],
    walk: &mut LandingWalk<'_>,
) -> Option<Landing> {
    url_change(env, tn, gc, walk)?.landing(env, tn, bit, depth, before, frames, walk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_text_says_how_a_url_starts() {
        use UrlStart::{Absolute, Empty, Host, NoHost, Relative, Unknown};
        for (text, complete, start) in [
            ("https://api.example.com/v1", true, Absolute),
            ("https://api.", false, Absolute),
            ("HTTP://h", false, Absolute),
            // The host may still come from what follows.
            ("https://", false, Unknown),
            ("https:///x", true, NoHost),
            // The authority ends before it names one.
            ("https:///", false, NoHost),
            ("//?q=", false, NoHost),
            ("//cdn.example.com/x", true, Host),
            ("/\\cdn.example.com", true, Host),
            // URL parsers drop tabs and line breaks, and what comes before the first character.
            ("/\t/cdn.example.com", true, Host),
            (" \n//cdn.example.com", true, Host),
            ("/ /cdn.example.com", true, Relative),
            ("ht\ntps://api.example.com/v1", true, Absolute),
            ("//", false, Unknown),
            ("/items/", false, Relative),
            ("/", true, Relative),
            ("/", false, Unknown),
            ("?q=", false, Relative),
            ("#top", false, Relative),
            ("items/", false, Relative),
            ("items", true, Relative),
            // It may still be the scheme of another URL.
            ("items", false, Unknown),
            ("https:", false, Unknown),
            // A colon after what no scheme holds ends none.
            ("&next=https://api.example.com/", false, Relative),
            ("127.0.0.1:8080/", false, Relative),
            ("items of:", true, Relative),
            ("mailto:help@example.com", true, NoHost),
            ("https:", true, NoHost),
            ("//", true, NoHost),
            ("", true, Empty),
            ("", false, Unknown),
        ] {
            assert_eq!(UrlStart::of(text, complete), start, "{text:?} {complete}");
        }
        assert_eq!(Absolute.or(Absolute), Absolute);
        assert_eq!(Absolute.or(Relative), Relative);
        assert_eq!(Absolute.or(Unknown), Unknown);
        assert_eq!(Unknown.or(NoHost), NoHost);
        assert_eq!(Empty.or(Host), Empty);
        for (text, start) in [
            ("", Empty),
            ("www.example.com", Host),
            ("/", NoHost),
            ("?", NoHost),
        ] {
            assert_eq!(StartOf::Authority.literal(text, true), start, "{text:?}");
        }
        assert_eq!(StartOf::Beginning.literal("", true), Unknown);
        assert_eq!(StartOf::Beginning.literal("?q=", true), Relative);
    }

    #[test]
    fn the_authority_ends_where_the_url_grammar_ends_it_and_stays_ended() {
        let mut text = UrlText::default();
        assert!(text.is_start());
        text.push("https://api.example.com");
        assert_eq!(text.reach_value(), HostEnd::Begun);
        text.leave_value(HostEnd::Open, Base::OfOperator);
        assert!(!text.is_start());
        // After a value, a delimiter ends it; the text before the value names a scheme.
        text.push("/items/");
        assert_eq!(text.reach_value(), HostEnd::Closed);
        text.leave_value(HostEnd::Closed, Base::No);
        text.push("@evil.example");
        assert_eq!(text.reach_value(), HostEnd::Closed);
        // Tabs, line breaks and the spaces before a URL are no part of it: two slashes are left.
        for (run, end) in [
            ("/\t/", HostEnd::Open),
            ("\r\n //", HostEnd::Open),
            (" /items/", HostEnd::Closed),
            ("/ /", HostEnd::Closed),
        ] {
            let mut text = UrlText::default();
            text.push(run);
            assert_eq!(text.reach_value(), end, "{run:?}");
        }
        // After a value the analysis cannot read, that rests on the value being a base URL.
        let mut text = UrlText::default();
        assert_eq!(text.reach_value(), HostEnd::Open);
        text.leave_value(HostEnd::Open, Base::OfOperator);
        text.push("/items/");
        assert_eq!(text.reach_value(), HostEnd::Assumed);
    }

    #[test]
    fn a_path_is_behind_the_host_only_after_a_base_url() {
        use Base::{No, OfAnyone, OfOperator};
        use HostEnd::{Assumed, Closed, Open, Slashed};
        for (before, base, path, query) in [
            ("", OfOperator, Assumed, Assumed),
            ("https://", OfOperator, Assumed, Closed),
            ("", OfAnyone, Assumed, Assumed),
            ("https://", OfAnyone, Assumed, Closed),
            // Empty, a path or a scheme: the path may start with two slashes and name a host.
            ("", No, Open, Assumed),
            ("https://", No, Open, Closed),
            // It may, if the value is empty.
            ("/", OfOperator, Slashed, Closed),
            ("/", OfAnyone, Open, Closed),
        ] {
            let mut text = UrlText::default();
            text.push(before);
            assert_eq!(text.reach_value(), Open);
            text.leave_value(Open, base);
            assert_eq!(text.before_part(UrlPart::Path), path, "{before:?} {base:?}");
            assert_eq!(
                text.before_part(UrlPart::Query),
                query,
                "{before:?} {base:?}"
            );
            // One base URL is enough, whatever comes after it.
            text.leave_value(Open, No);
            assert_eq!(text.before_part(UrlPart::Path), path, "{before:?} {base:?}");
        }
    }

    #[test]
    fn a_slash_says_who_chooses_the_host_only_after_addresses_of_the_operator() {
        use Base::{No, OfAnyone, OfOperator};
        use HostEnd::{Closed, Open, Slashed};
        for (before, values, end) in [
            ("", &[OfOperator][..], Slashed),
            ("", &[OfAnyone], Open),
            ("https://", &[OfAnyone], Open),
            // Each of them may name the host, or a part of it.
            ("https://", &[OfOperator, OfOperator], Slashed),
            ("https://", &[OfOperator, OfAnyone], Open),
            ("https://", &[OfAnyone, OfOperator], Open),
            ("https://", &[OfAnyone, No], Open),
            ("", &[No, OfOperator], Slashed),
            // The text of the code names the host.
            ("https://api.example.com/", &[OfAnyone], Closed),
        ] {
            let mut text = UrlText::default();
            text.push(before);
            for &base in values {
                text.reach_value();
                text.leave_value(Open, base);
            }
            text.push("/");
            assert_eq!(text.reach_value(), end, "{before:?} {values:?}");
            // What comes behind the slash does not choose the host any more, whoever gives it.
            text.leave_value(Open, OfAnyone);
            text.push("/");
            assert_eq!(text.reach_value(), end, "{before:?} {values:?}");
        }
    }

    #[test]
    fn a_slash_ends_an_authority_that_constant_text_has_begun() {
        use HostEnd::{Assumed, Begun, Closed, Open, Slashed};
        // Each text has a value the analysis cannot read at every `{}`; the ends are those at
        // each value and at the end of the text.
        let urls: [(&str, &[HostEnd]); 20] = [
            ("http://localhost:{}/", &[Begun, Closed]),
            ("https://api.{}{}/", &[Begun, Begun, Closed]),
            ("https://{}:{}/", &[Open, Begun, Closed]),
            ("https://{}:8080/", &[Open, Closed]),
            ("https://{}@{}/", &[Open, Begun, Closed]),
            ("//{}.example.com{}?", &[Open, Begun, Closed]),
            ("/{}.html{}/", &[Open, Begun, Closed]),
            // Only slashes come before the last one, if the values are empty.
            ("https://{}/{}/", &[Open, Slashed, Slashed]),
            ("https:/{}/", &[Open, Slashed]),
            ("//{}/", &[Open, Slashed]),
            ("/{}/", &[Open, Slashed]),
            ("{}/{}{}/", &[Open, Slashed, Slashed, Slashed]),
            ("{}/items{}", &[Open, Slashed, Slashed]),
            ("{}/{}/items/{}", &[Open, Slashed, Assumed, Assumed]),
            // A host may begin after two slashes, and what is no slash leaves the value open.
            ("{}//{}", &[Open, Open, Open]),
            ("{}/\\{}", &[Open, Open, Open]),
            ("{}.{}/", &[Open, Open, Slashed]),
            // A value may hold the scheme or a part of it.
            ("https{}://", &[Open, Open]),
            ("{}api{}/", &[Open, Open, Slashed]),
            ("{}:{}/", &[Open, Open, Slashed]),
        ];
        let ends = |mut text: UrlText, url: &str| {
            let mut ends = Vec::new();
            for (i, run) in url.split("{}").enumerate() {
                if i > 0 {
                    text.leave_value(Open, Base::OfOperator);
                }
                text.push(run);
                let end = text.reach_value();
                assert_eq!(text.reach_value(), end, "{url}");
                ends.push(end);
            }
            ends
        };
        for (url, expected) in urls {
            assert_eq!(ends(UrlText::default(), url), expected, "{url}");
        }
        // The path of a URL that names no host may hold a whole URL.
        for (path, expected) in [
            ("{}://", [Open, Open]),
            ("/{}/", [Open, Open]),
            ("{}/items/", [Open, Closed]),
        ] {
            assert_eq!(ends(UrlText::without_host(), path), expected, "{path}");
        }
    }

    #[test]
    fn two_texts_end_the_authority_as_surely_as_the_weaker_one() {
        use HostEnd::{Assumed, Begun, Closed, Open, Slashed};
        for (a, b, both) in [
            (Closed, Closed, Closed),
            (Closed, Assumed, Assumed),
            (Closed, Begun, Begun),
            (Assumed, Assumed, Assumed),
            (Begun, Begun, Begun),
            (Begun, Assumed, Open),
            (Begun, Open, Open),
            (Assumed, Open, Open),
            (Open, Closed, Open),
            (Slashed, Slashed, Slashed),
            (Slashed, Closed, Slashed),
            (Slashed, Assumed, Open),
            (Slashed, Begun, Open),
            (Slashed, Open, Open),
        ] {
            assert_eq!(a.and(b), both);
            assert_eq!(b.and(a), both);
        }
    }
}
