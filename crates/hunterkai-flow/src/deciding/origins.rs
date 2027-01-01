//! What a tested value comes from, inside its function.
//!
//! `urlparse(url).hostname not in HOSTS` tests the host of `url`; `path.lower()` in a test is
//! about `path`. From the tested value this module goes back through the operators and calls
//! that make a value of another one, and notes what part of it the test sees. It stops at a
//! value that says nothing about the content of what it was made of (`len(x)`), and where
//! several values come together: a test of one of two values is no test of the other.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::rc::Rc;

use hunterkai_core::{LangFamily, VulnClass};
use hunterkai_ir::{CallKind, Const, ContainerKind, OpKind, StrPart, ValueId, ValueKind};
use hunterkai_specs::value_checks::{Says, ValueCheck};
use hunterkai_specs::{ArgRef, PathBuilderRule, PathOp};
use rustc_hash::FxHashSet;

use super::Decider;
use super::rewrites::Writes;
use super::votes::MAX_CHECK_DEPTH;
use crate::bounds::Bound;
use crate::rules::args_for_ref;
use crate::url_parts::join_arg;
use crate::witness::port_nodes_of;

/// Most values gone back to from one tested value.
pub(crate) const MAX_ORIGINS: usize = 64;
/// What is read of one value to learn what a test says: the nesting of its reads, names and
/// operators. Of a collection or a call, eight entries or arguments for each level; of the
/// classes one is built on, one for each.
pub(crate) const MAX_READING: u32 = 8;

/// Which part of a value a test sees.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) enum Part {
    #[default]
    Whole,
    /// The host of a URL.
    Host,
    /// The directory a path lies in.
    Directory,
    /// What a path has in common with a directory, as both are written.
    Written,
    /// The extension of a file name.
    Extension,
    /// The scheme of a URL.
    Scheme,
    /// Any other field, element or piece.
    Other,
}

/// One value a tested value was made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Origin {
    pub node: u32,
    pub part: Part,
    /// Other text was put around it before the test.
    pub joined: bool,
    /// It was resolved as a path before the test, so no `..` is left in what the test sees.
    pub normal: bool,
    /// It was resolved behind a directory: the test sees where that path leads.
    pub placed: bool,
    /// Its text was changed before the test (`replace`, a decoder): the test sees a copy, and
    /// what the copy lacks may still be in the value.
    pub rewritten: bool,
    /// The test sees what a function answers about it.
    pub answer: bool,
    /// The test sees no more of it than the last part of a path.
    pub last_part: bool,
    /// A function on the way may give nothing instead of it.
    pub or_nothing: bool,
    /// The code waits for it (`await`) before anything is made of it.
    pub awaited: bool,
}

impl Origin {
    fn itself(node: u32) -> Origin {
        Origin {
            node,
            part: Part::Whole,
            joined: false,
            normal: false,
            placed: false,
            rewritten: false,
            answer: false,
            last_part: false,
            or_nothing: false,
            awaited: false,
        }
    }

    /// Does the test see all of the value's text, as it is?
    pub fn is_whole(&self) -> bool {
        self.part == Part::Whole
            && !(self.joined || self.rewritten || self.answer || self.last_part || self.or_nothing)
    }

    /// What the test sees of a value when `self` is what it sees of something a function made of
    /// it, and `inside` what the function made of it.
    pub fn of_made(&self, inside: Origin) -> Origin {
        if inside.answer {
            return inside;
        }
        Origin {
            node: inside.node,
            part: match (self.part, inside.part) {
                (Part::Whole, part) | (part, Part::Whole) => part,
                _ => Part::Other,
            },
            joined: self.joined || inside.joined && !self.normal,
            normal: self.normal || inside.normal,
            placed: self.placed || inside.placed || inside.joined && self.normal,
            rewritten: self.rewritten || inside.rewritten,
            answer: self.answer,
            last_part: self.last_part || inside.last_part && self.is_whole(),
            or_nothing: self.or_nothing || inside.or_nothing,
            awaited: false,
        }
    }

    /// The part the test sees of a value when `self` is what it sees of this part of it: a
    /// piece of a host is no host, and `dirname(path).split("/")[0]` is not the directory.
    fn narrowed(&self, part: Part) -> Part {
        if self.part == Part::Other {
            Part::Other
        } else {
            part
        }
    }
}

fn part_of(says: Says) -> Option<Part> {
    match says {
        Says::Host => Some(Part::Host),
        Says::Scheme => Some(Part::Scheme),
        Says::Extension => Some(Part::Extension),
        Says::Directory | Says::RelativePath => Some(Part::Directory),
        Says::WrittenDirectory => Some(Part::Written),
        _ => None,
    }
}

impl<'s> Decider<'_, '_, 's> {
    fn family(&self, g: u32) -> Option<LangFamily> {
        self.w.env.prog.family_of_fn(g)
    }

    /// What the spec data says about a call, by its callee path, or by the method's name when
    /// the receiver is unknown. A call that runs functions of the scan is theirs to explain,
    /// unless they were found only by the method's name.
    pub(super) fn says(&self, gc: u32) -> Option<&'s ValueCheck> {
        let prog = self.w.env.prog;
        let info = self.w.calls.get(gc as usize)?;
        if !info.targets.is_empty() && !info.name_based {
            return None;
        }
        let family = self.family(*prog.call_fn.get(gc as usize)?)?;
        let specs = self.w.env.specs;
        info.callee_paths
            .iter()
            .find_map(|&p| specs.value_check(family, self.w.t.paths.get(p)))
            .or_else(|| {
                let method = prog.call(gc).method.as_deref()?;
                specs.value_check(family, &format!("?.{method}"))
            })
    }

    /// What a library calls the object `node` is, by the call that made it: `pathlib.Path` for
    /// `Path(name)`, `BASE / name` and `path.parent.resolve()`.
    fn kind_of_object(&self, node: u32, depth: u32) -> Option<Cow<'s, str>> {
        if self.read_enough(node, depth) {
            return None;
        }
        let (prog, specs) = (self.w.env.prog, self.w.env.specs);
        let g = *prog.value_fn.get(node as usize)?;
        let family = self.family(g)?;
        let named = |path: String| match specs.type_of(family, &path) {
            Some(kind) => Cow::Borrowed(kind),
            None => Cow::Owned(path),
        };
        match &prog.value(node)?.kind {
            ValueKind::Call { call } => {
                let gc = prog.gcall(g, *call)?;
                if let Some(path) = self.known_paths(gc).next() {
                    return Some(named(format!("{path}()")));
                }
                let call = prog.call(gc);
                let object = prog.node(g, call.receiver?)?;
                let kind = self.kind_of_object(object, depth + 1)?;
                Some(named(format!("{kind}.{}()", call.method.as_deref()?)))
            }
            // Only a path is put together with `/`.
            ValueKind::Op {
                op: OpKind::Arith,
                operands,
            } => operands
                .iter()
                .take(2)
                .filter_map(|o| self.kind_of_object(prog.node(g, *o)?, depth + 1))
                .find(|kind| specs.path_operator(family, kind).is_some()),
            ValueKind::Field { base, name } => {
                let kind = self.kind_of_object(prog.node(g, *base)?, depth + 1)?;
                Some(named(format!("{kind}.{name}")))
            }
            ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. } => {
                self.kind_of_object(self.settled(node, depth)?, depth + 1)
            }
            _ => None,
        }
    }

    /// Does this read give the last part of a path (`Path(name).name`)? Other objects have a
    /// `name` as well.
    fn is_last_part(&self, g: u32, base: ValueId, name: &str) -> bool {
        let object = self.w.env.prog.node(g, base);
        object
            .and_then(|n| self.kind_of_object(n, 0))
            .zip(self.family(g))
            .and_then(|(kind, f)| self.w.env.specs.value_check(f, &format!("{kind}.{name}")))
            .is_some_and(|r| r.says == Says::FileName)
    }

    /// What the spec data says about a property, by its name.
    pub(super) fn says_property(&self, g: u32, name: &str) -> Option<&'s ValueCheck> {
        self.w
            .env
            .specs
            .value_check(self.family(g)?, &format!("?.{name}"))
    }

    /// The paths a call is known by, without those of a method of an unknown object.
    fn known_paths(&self, gc: u32) -> impl Iterator<Item = &str> {
        let info = self.w.calls.get(gc as usize);
        let paths = info.into_iter().flat_map(|i| &i.callee_paths);
        paths
            .filter(|&&p| !self.w.t.paths.is_unknown_rooted(p))
            .map(|&p| self.w.t.paths.get(p))
    }

    /// Is this a question to the user who is signed in (`current_user.can("run", host)`,
    /// `request.user.has_perm("tools.run", host)`)? The user is an object of the project, or of
    /// a library that asks the project, and which method runs is a guess by its name. The spec
    /// data names the user (`principals` rows).
    pub(super) fn asks_the_user(&self, gc: u32) -> bool {
        let prog = self.w.env.prog;
        let family = prog.call_fn.get(gc as usize).and_then(|&g| self.family(g));
        family.is_some_and(|family| {
            self.known_paths(gc)
                .filter_map(|path| path.rsplit_once('.'))
                .any(|(user, _)| !self.w.env.specs.principals(family, user).is_empty())
        })
    }

    pub(super) fn path_builder(&self, gc: u32) -> Option<&'s PathBuilderRule> {
        let (prog, specs) = (self.w.env.prog, self.w.env.specs);
        let g = *prog.call_fn.get(gc as usize)?;
        let family = self.family(g)?;
        let mut known = self.known_paths(gc).peekable();
        if known.peek().is_some() {
            return known.find_map(|p| specs.path_builder(family, p));
        }
        // A method of what an operator makes: `(BASE / name).resolve()`.
        let call = prog.call(gc);
        let kind = self.kind_of_object(prog.node(g, call.receiver?)?, 0)?;
        specs.path_builder(family, &format!("{kind}.{}", call.method.as_deref()?))
    }

    /// The reference and the base of a call that joins URLs.
    pub(super) fn url_join(&self, gc: u32) -> Option<(u32, Option<u32>)> {
        let env = self.w.env;
        let g = *env.prog.call_fn.get(gc as usize)?;
        let family = self.family(g)?;
        let info = self.w.calls.get(gc as usize)?;
        let rule = info
            .callee_paths
            .iter()
            .find_map(|&p| env.specs.url_join(family, self.w.t.paths.get(p)))?;
        let call = env.prog.call(gc);
        let reference = join_arg(env, call, g, &rule.reference)?;
        let base = rule.base.as_ref().and_then(|b| join_arg(env, call, g, b));
        Some((reference, base))
    }

    /// The values an operand reference of a `value_checks` row names at a call.
    pub(super) fn operands(&self, gc: u32, r: Option<&ArgRef>) -> Vec<u32> {
        let prog = self.w.env.prog;
        let Some(&g) = prog.call_fn.get(gc as usize) else {
            return Vec::new();
        };
        args_for_ref(prog.call(gc), r.unwrap_or(&ArgRef::Pos(0)))
            .into_iter()
            .filter_map(|v| prog.node(g, v))
            .collect()
    }

    /// The call a value is the result of.
    pub(super) fn call_of(&self, node: u32) -> Option<u32> {
        let prog = self.w.env.prog;
        match prog.value(node)?.kind {
            ValueKind::Call { call } => prog.gcall(*prog.value_fn.get(node as usize)?, call),
            _ => None,
        }
    }

    /// The values `node` was made of, itself first.
    pub(super) fn origins_of(&mut self, node: u32) -> Rc<Vec<Origin>> {
        if let Some(known) = self.origins.get(&node) {
            return Rc::clone(known);
        }
        let mut out: Vec<Origin> = Vec::new();
        let mut seen: FxHashSet<Origin> = FxHashSet::default();
        let mut queue: VecDeque<Origin> = VecDeque::from([Origin::itself(node)]);
        while let Some(o) = queue.pop_front() {
            if !seen.insert(o) {
                continue;
            }
            if out.len() >= MAX_ORIGINS {
                self.w.env.hits.note(Bound::TestedValue, node);
                break;
            }
            out.push(Origin {
                awaited: false,
                ..o
            });
            self.made_of(o, &mut queue);
        }
        let out = Rc::new(out);
        self.origins.insert(node, Rc::clone(&out));
        out
    }

    /// Is this the host the request itself was sent to (`urlparse(request.host_url).netloc`,
    /// `req.headers.host`), and nothing else of the request?
    pub(super) fn is_own_host(&mut self, node: u32, bit: u64) -> bool {
        let mut node = node;
        for _ in 0..MAX_READING {
            if self.reads_own_host(node) {
                return true;
            }
            let mut made_of = VecDeque::new();
            self.made_of(Origin::itself(node), &mut made_of);
            let mut request = made_of
                .iter()
                .filter(|o| self.w.masks.all(o.node) & bit != 0);
            match (request.next(), request.next()) {
                (Some(only), None) => node = only.node,
                _ => return false,
            }
        }
        false
    }

    /// Does this read of a request give the host it was sent to? By the path of the source
    /// (`flask.request.host`), or that of what a header is read from and the header's name.
    fn reads_own_host(&self, node: u32) -> bool {
        let prog = self.w.env.prog;
        let (Some(&g), Some(v)) = (prog.value_fn.get(node as usize), prog.value(node)) else {
            return false;
        };
        let Some(family) = self.family(g) else {
            return false;
        };
        let says = |path: &str| {
            let row = self.w.env.specs.value_check(family, path);
            row.is_some_and(|r| r.says == Says::OwnHost)
        };
        let paths = |n: u32| {
            let facts = self.sources.get(&n).into_iter().flatten();
            facts
                .filter_map(|i| self.w.sources.get(*i)?.path)
                .map(|p| self.w.t.paths.get(p))
        };
        if paths(node).any(says) {
            return true;
        }
        let text = |value: u32| match &prog.value(prog.node(g, value)?)?.kind {
            ValueKind::Const {
                value: Const::Str(s),
            } => Some(s.as_str()),
            _ => None,
        };
        let (holders, name) = match &v.kind {
            ValueKind::Field { base, name } => ([prog.node(g, *base), None], Some(name.as_str())),
            ValueKind::Index { base, key } => ([prog.node(g, *base), None], text(*key)),
            // `req.get("host")`, `request.headers.get("Host")`
            ValueKind::Call { .. } => {
                let Some(call) = self.call_of(node).map(|gc| prog.call(gc)) else {
                    return false;
                };
                let receiver = call.receiver.and_then(|r| prog.node(g, r));
                let name = call.args.first().and_then(|a| text(a.value));
                ([Some(node), receiver], name)
            }
            _ => return false,
        };
        let Some(name) = name.filter(|n| n.len() <= 16).map(str::to_ascii_lowercase) else {
            return false;
        };
        holders
            .into_iter()
            .flatten()
            .any(|h| paths(h).any(|p| says(&format!("{p}.{name}"))))
    }

    /// How the tested value `tested` was made of `z`, or of the same thing read again.
    pub(super) fn origin_in(&mut self, tested: u32, z: u32) -> Option<Origin> {
        let origins = self.origins_of(tested);
        if let Some(itself) = origins.iter().find(|o| o.node == z) {
            return Some(*itself);
        }
        let g = *self.w.env.prog.value_fn.get(z as usize)?;
        let writes = self.writes_of(g);
        let again = origins
            .iter()
            .find(|o| self.reads_the_same(o.node, z, &writes))
            .copied()?;
        (!self.changed_between(again.node, z)).then_some(again)
    }

    /// One step back from `o`.
    fn made_of(&mut self, o: Origin, out: &mut VecDeque<Origin>) {
        let prog = self.w.env.prog;
        let (Some(&g), Some(v)) = (prog.value_fn.get(o.node as usize), prog.value(o.node)) else {
            return;
        };
        let push = |value: u32, o: Origin, out: &mut VecDeque<Origin>| {
            if let Some(node) = prog.node(g, value) {
                out.push_back(Origin { node, ..o });
            }
        };
        // Only the value right behind an `await` is waited for.
        let awaited = o.awaited;
        let o = Origin {
            awaited: false,
            ..o
        };
        // Text around a path that was resolved afterwards is part of what was resolved.
        let joined = Origin {
            joined: o.joined || !o.normal,
            placed: o.placed || o.normal,
            ..o
        };
        match &v.kind {
            ValueKind::Field { base, name }
                if name == "0"
                    && let Some(host) = self.without_port(g, *base) =>
            {
                push(host, o, out);
            }
            ValueKind::Field { base, name } if self.is_last_part(g, *base, name) => push(
                *base,
                Origin {
                    rewritten: true,
                    last_part: o.last_part || o.is_whole(),
                    ..o
                },
                out,
            ),
            ValueKind::Field { base, name } => match self.says_property(g, name).map(|r| r.says) {
                Some(Says::Nothing | Says::Size) => {}
                Some(Says::SameText) => push(*base, o, out),
                says => push(
                    *base,
                    Origin {
                        part: match says.and_then(part_of).unwrap_or(Part::Other) {
                            part @ (Part::Host | Part::Directory) => o.narrowed(part),
                            part => part,
                        },
                        ..o
                    },
                    out,
                ),
            },
            ValueKind::Index { base, key } => {
                push(
                    *base,
                    Origin {
                        part: Part::Other,
                        ..o
                    },
                    out,
                );
                push(*key, Self::answered(o), out);
            }
            ValueKind::Unpack { base, .. } | ValueKind::Iter { iterable: base } => push(
                *base,
                Origin {
                    part: Part::Other,
                    ..o
                },
                out,
            ),
            ValueKind::Spread { value } => push(*value, o, out),
            ValueKind::Checked { value, .. } => push(*value, Origin { awaited, ..o }, out),
            ValueKind::Await { value } => push(*value, Origin { awaited: true, ..o }, out),
            ValueKind::Concat { parts } => {
                for p in parts {
                    if let StrPart::Val { value } = p {
                        push(*value, joined, out);
                    }
                }
            }
            ValueKind::Container {
                container:
                    ContainerKind::Tuple
                    | ContainerKind::List
                    | ContainerKind::Array
                    | ContainerKind::Set,
                entries,
            } => {
                if entries.len() > MAX_ORIGINS {
                    self.w.env.hits.note(Bound::TestedValue, o.node);
                }
                for e in entries.iter().take(MAX_ORIGINS) {
                    if e.key.is_none() {
                        push(e.value, o, out);
                    }
                }
            }
            // `x or ""`: the test is about `x`. Of two values it may be about the other one.
            ValueKind::Select { inputs } => {
                let mut open = inputs.iter().filter(|i| {
                    !prog
                        .node(g, **i)
                        .and_then(|n| prog.value(n))
                        .is_some_and(|v| matches!(v.kind, ValueKind::Const { .. }))
                });
                if let (Some(only), None) = (open.next(), open.next()) {
                    push(*only, o, out);
                }
            }
            ValueKind::Op {
                op: OpKind::Arith,
                operands,
            } => {
                for v in operands {
                    push(*v, joined, out);
                }
            }
            ValueKind::Call { call } => {
                if let Some(gc) = prog.gcall(g, *call) {
                    self.made_by_call(g, gc, (o, awaited), joined, out);
                }
            }
            _ => {}
        }
    }

    /// `netloc` of `netloc.split(":")`, whose first element is the host without its port.
    fn without_port(&self, g: u32, cut: ValueId) -> Option<ValueId> {
        let prog = self.w.env.prog;
        let call = prog.call(self.call_of(prog.node(g, cut)?)?);
        let cuts = matches!(
            call.method.as_deref(),
            Some("split" | "rsplit" | "partition")
        );
        let at = prog.value(prog.node(g, call.args.first()?.value)?)?;
        let colon =
            matches!(&at.kind, ValueKind::Const { value: Const::Str(s) } if s.as_str() == ":");
        call.receiver.filter(|_| cuts && colon)
    }

    fn answered(o: Origin) -> Origin {
        Origin {
            part: Part::Whole,
            joined: false,
            normal: false,
            placed: false,
            rewritten: false,
            answer: true,
            last_part: false,
            or_nothing: false,
            awaited: false,
            ..o
        }
    }

    /// What the functions of the scan that call `gc` runs give back, by what they get: a part or
    /// a changed copy of it when every way out of each gives the same, or their answer about it.
    /// `awaited`: the code waits for what they give back.
    fn given_by_functions(
        &mut self,
        gc: u32,
        o: Origin,
        awaited: bool,
        out: &mut VecDeque<Origin>,
    ) {
        let calls = self.w.calls;
        let Some(info) = calls.get(gc as usize) else {
            return;
        };
        let prog = self.w.env.prog;
        let mut given: Vec<u32> = Vec::new();
        for (node, _) in info.targets.iter().flat_map(|t| &t.ports) {
            if !given.contains(node) && given.len() < MAX_ORIGINS {
                given.push(*node);
            }
        }
        for node in given {
            let mut made: Option<Origin> = None;
            let mut told = true;
            for t in &info.targets {
                let waits = prog.func(t.func).is_async && !awaited;
                for &(_, port) in t.ports.iter().filter(|(n, _)| *n == node) {
                    let inside = (!waits).then(|| self.given_back(t.func, port)).flatten();
                    told &= inside.is_some() && made.is_none_or(|m| Some(m) == inside);
                    made = made.or(inside);
                }
            }
            let step = match made.filter(|_| told) {
                Some(inside) => o.of_made(inside),
                None => Self::answered(o),
            };
            out.push_back(Origin { node, ..step });
        }
    }

    /// What function `f` gives back of the value it gets at `port`, when that is the same on
    /// every way out of it that gives anything.
    fn given_back(&mut self, f: u32, port: u16) -> Option<Origin> {
        let key = (f, port);
        if let Some(known) = self.given_back.get(&key) {
            return *known;
        }
        if self.followed >= MAX_CHECK_DEPTH {
            self.w.env.hits.note(Bound::AnswerDepth, f);
            return None;
        }
        // A function that calls itself is not followed.
        self.given_back.insert(key, None);
        self.followed += 1;
        let made = self.given_back_by(f, port);
        self.followed -= 1;
        self.given_back.insert(key, made);
        made
    }

    fn given_back_by(&mut self, f: u32, port: u16) -> Option<Origin> {
        let prog = self.w.env.prog;
        if prog.func(f).is_generator || !self.is_itself(f) {
            return None;
        }
        let returned = self.returned(f);
        if returned.values.len() > MAX_ORIGINS {
            self.w.env.hits.note(Bound::TestedValue, f);
            return None;
        }
        let got = port_nodes_of(self.w, f, port);
        let mut or_nothing = self.may_give_nothing(f);
        let mut made: Option<Origin> = None;
        for &value in &returned.values {
            let nothing = matches!(
                prog.value(value).map(|v| &v.kind),
                Some(ValueKind::Const {
                    value: Const::Null | Const::Undefined
                })
            );
            if nothing {
                or_nothing = true;
                continue;
            }
            let origins = self.origins_of(value);
            let o = origins.iter().find(|o| got.contains(&o.node))?;
            let o = Origin { node: 0, ..*o };
            if made.is_some_and(|m| m != o) {
                return None;
            }
            made = Some(o);
        }
        made.map(|o| Origin {
            or_nothing: o.or_nothing || or_nothing,
            ..o
        })
    }

    fn made_by_call(
        &mut self,
        g: u32,
        gc: u32,
        (o, awaited): (Origin, bool),
        joined: Origin,
        out: &mut VecDeque<Origin>,
    ) {
        let (prog, calls) = (self.w.env.prog, self.w.calls);
        let push = |value: u32, o: Origin, out: &mut VecDeque<Origin>| {
            if let Some(node) = prog.node(g, value) {
                out.push_back(Origin { node, ..o });
            }
        };
        let call = prog.call(gc);
        let Some(info) = calls.get(gc as usize) else {
            return;
        };
        if let Some(rule) = self.path_builder(gc) {
            let normal = Origin { normal: true, ..o };
            let step = match rule.op {
                PathOp::Join | PathOp::Resolve if rule.normalizes => Origin {
                    placed: o.placed || call.args.len() > 1,
                    ..normal
                },
                PathOp::Join | PathOp::Resolve => joined,
                PathOp::Dirname => Origin {
                    part: o.narrowed(Part::Directory),
                    ..o
                },
                PathOp::Normalize => normal,
            };
            for v in call
                .receiver
                .into_iter()
                .chain(call.args.iter().map(|a| a.value))
            {
                push(v, step, out);
            }
            return;
        }
        if let Some(row) = self.says(gc) {
            let part = part_of(row.says);
            let same = matches!(
                row.says,
                Says::SameText | Says::TidiedText | Says::CompiledPattern
            );
            if part.is_none() && !same {
                return;
            }
            let step = Origin {
                part: part.unwrap_or(o.part),
                normal: o.normal || row.says == Says::RelativePath,
                // `name.strip("./")` takes away more than blanks.
                rewritten: o.rewritten || (row.says == Says::TidiedText && !call.args.is_empty()),
                ..o
            };
            let from = match &row.value {
                // `relpath(path, start)`, `commonpath([a, b])`: any of them.
                None => call.args.iter().map(|a| a.value).collect(),
                Some(r) => args_for_ref(call, r),
            };
            for v in from {
                push(v, step, out);
            }
            return;
        }
        // `new URL(reference, base)` is the URL it is given, and any other object holds what it
        // is made of.
        if let Some((reference, base)) = self.url_join(gc) {
            let step = if base.is_some() { joined } else { o };
            for node in std::iter::once(reference).chain(base) {
                out.push_back(Origin { node, ..step });
            }
            return;
        }
        if call.kind == CallKind::New && info.targets.is_empty() {
            for a in &call.args {
                push(a.value, o, out);
            }
            return;
        }
        if !info.targets.is_empty() && !info.name_based {
            self.given_by_functions(gc, o, awaited, out);
            return;
        }
        // `basename(name)` is a changed copy of `name`: its last part.
        let last_part = o.last_part
            || o.is_whole()
                && info
                    .sanitizers
                    .iter()
                    .any(|s| s.classes.contains(&VulnClass::PathTraversal));
        if !info.propagators.is_empty() {
            for p in &info.propagators {
                let step = if p.key.is_some() {
                    Origin {
                        part: Part::Other,
                        ..o
                    }
                } else {
                    // The host of `urlparse(url)` is a part of `url`; `name.replace("..", "")`
                    // is another text than `name`.
                    Origin {
                        rewritten: o.rewritten || o.part == Part::Whole,
                        last_part,
                        ..o
                    }
                };
                for r in &p.from {
                    for v in args_for_ref(call, r) {
                        push(v, step, out);
                    }
                }
            }
            return;
        }
        // Anything else is asked about what it gets; one that cleans a value gives a changed
        // copy.
        let step = if info.sanitizers.is_empty() {
            Self::answered(o)
        } else {
            Origin {
                rewritten: o.rewritten || o.part == Part::Whole,
                last_part,
                ..o
            }
        };
        for v in call
            .receiver
            .into_iter()
            .chain(call.args.iter().map(|a| a.value))
        {
            push(v, step, out);
        }
    }

    /// True when both values are the same thing read twice in one function: the same field of
    /// the same object, the same key asked of the same collection, and no store to a field of
    /// that name in the function, which writes `writes`.
    pub(super) fn same_read(&self, a: u32, b: u32, depth: u32, writes: &Writes<'_>) -> bool {
        if a == b {
            return true;
        }
        let prog = self.w.env.prog;
        let (Some(&g), Some(&h)) = (prog.value_fn.get(a as usize), prog.value_fn.get(b as usize))
        else {
            return false;
        };
        if g != h || self.read_enough(a, depth) {
            return false;
        }
        let (Some(x), Some(y)) = (prog.value(a), prog.value(b)) else {
            return false;
        };
        let same = |x: u32, y: u32| match (prog.node(g, x), prog.node(g, y)) {
            (Some(x), Some(y)) => self.same_read(x, y, depth + 1, writes),
            _ => false,
        };
        let stored = |name: &str| writes.stores_field(name);
        match (&x.kind, &y.kind) {
            (ValueKind::Global { name: n }, ValueKind::Global { name: m }) => n == m,
            (ValueKind::Capture { capture: c }, ValueKind::Capture { capture: d }) => c == d,
            (ValueKind::Import { import: c }, ValueKind::Import { import: d }) => c == d,
            (ValueKind::This, ValueKind::This) => true,
            (ValueKind::Const { value: c }, ValueKind::Const { value: d }) => c == d,
            (ValueKind::Await { value: c }, ValueKind::Await { value: d }) => same(*c, *d),
            (ValueKind::Field { base: c, name: n }, ValueKind::Field { base: d, name: m }) => {
                n == m && same(*c, *d) && !stored(n)
            }
            (ValueKind::Call { call: c }, ValueKind::Call { call: d }) => {
                let (Some(gc), Some(gd)) = (prog.gcall(g, *c), prog.gcall(g, *d)) else {
                    return false;
                };
                let (c, d) = (prog.call(gc), prog.call(gd));
                let entry = |gc: u32| {
                    self.w
                        .calls
                        .get(gc as usize)
                        .is_some_and(|i| i.propagators.iter().any(|p| p.key.is_some()))
                };
                let key = |v: u32| match prog.node(g, v).and_then(|n| prog.value(n)) {
                    Some(v) => match &v.kind {
                        ValueKind::Const {
                            value: Const::Str(s),
                        } => Some(s.as_str()),
                        _ => None,
                    },
                    None => None,
                };
                entry(gc)
                    && entry(gd)
                    && c.method == d.method
                    && c.args.first().and_then(|a| key(a.value)).is_some()
                    && c.args.first().and_then(|a| key(a.value))
                        == d.args.first().and_then(|a| key(a.value))
                    && matches!((c.receiver, d.receiver), (Some(c), Some(d)) if same(c, d))
                    && !stored("")
            }
            _ => false,
        }
    }

    /// Is what `a` and `b` read the same value, also when nothing is there and a default stands
    /// in for it?
    pub(super) fn reads_the_same(&self, a: u32, b: u32, writes: &Writes<'_>) -> bool {
        self.same_read(a, b, 0, writes) && self.same_defaults(a, b, 0, writes)
    }

    /// Two reads of one entry ([`Self::same_read`]): do they give the same when it is not there?
    /// `args.get("url", form["other"])` then gives another entry of the request, and what the
    /// code writes itself is as good as the entry.
    fn same_defaults(&self, a: u32, b: u32, depth: u32, writes: &Writes<'_>) -> bool {
        let prog = self.w.env.prog;
        let (Some(x), Some(y)) = (prog.value(a), prog.value(b)) else {
            return false;
        };
        let g = prog.value_fn.get(a as usize).copied().unwrap_or(u32::MAX);
        let node = |v: ValueId| prog.node(g, v);
        let same = |x: ValueId, y: ValueId| {
            node(x)
                .zip(node(y))
                .is_some_and(|(x, y)| self.same_defaults(x, y, depth + 1, writes))
        };
        if a == b || self.read_enough(a, depth) {
            return a == b;
        }
        match (&x.kind, &y.kind) {
            (ValueKind::Await { value: c }, ValueKind::Await { value: d })
            | (ValueKind::Field { base: c, .. }, ValueKind::Field { base: d, .. }) => same(*c, *d),
            (ValueKind::Call { call: c }, ValueKind::Call { call: d }) => {
                let (Some(c), Some(d)) = (prog.gcall(g, *c), prog.gcall(g, *d)) else {
                    return false;
                };
                let (c, d) = (prog.call(c), prog.call(d));
                let others = c.args.len().max(d.args.len());
                let written = |a: &hunterkai_ir::Arg| {
                    let value = node(a.value).and_then(|n| prog.value(n));
                    let kind = value.map(|v| &v.kind);
                    a.spread.is_none() && matches!(kind, Some(ValueKind::Const { .. }))
                };
                c.receiver.zip(d.receiver).is_some_and(|(c, d)| same(c, d))
                    && (1..others).all(|i| match (c.args.get(i), d.args.get(i)) {
                        (Some(c), Some(d)) if !(written(c) && written(d)) => {
                            let nodes = node(c.value).zip(node(d.value));
                            c.keyword == d.keyword
                                && c.spread.is_none()
                                && d.spread.is_none()
                                && nodes.is_some_and(|(c, d)| {
                                    self.same_read(c, d, depth + 1, writes)
                                        && self.same_defaults(c, d, depth + 1, writes)
                                })
                        }
                        (c, d) => c.is_none_or(written) && d.is_none_or(written),
                    })
            }
            _ => true,
        }
    }

    /// True when `depth` is past what is read of one value.
    pub(super) fn read_enough(&self, node: u32, depth: u32) -> bool {
        let enough = depth > MAX_READING;
        if enough {
            self.w.env.hits.note(Bound::TestReading, node);
        }
        enough
    }
}
