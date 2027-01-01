//! Whether the application has signed a token itself.
//!
//! A service that renews a session signs a token and decodes it at once, for its id. Nobody can
//! have forged that one: it has not left the program. The rules leave such a call out, so the
//! answer rests on the code and on no name: on every way that gives the token its value there
//! is a call that signs one (`signed_by` in the rule files), in the function itself or in a
//! function of the file that it calls. Anything that this module does not read may be a token
//! that somebody sent.

use hunterkai_parse::Node;

use crate::bindings::{Bound, Parameter, Site, argument_index, bindings_of, class_around};
use crate::functions::{Called, functions_called, is_own_object, values_returned};
use crate::names::normalize_name;
use crate::syntax::{Lit, literal, name_of, named_children, text, unwrap_expr};
use crate::tokens::order::{holds, inside, operator, short_circuits};
use crate::tokens::origin::{MAX_DEPTH, Source, Trace};
use crate::tokens::{callee_name, entry, is_call};

/// What a value is, as far as the code shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Made {
    /// A token that a call of the file has signed.
    Signed,
    /// No token: `null`, or a variable that has no value yet.
    Nothing,
    /// Anything else.
    Elsewhere,
}

impl Made {
    /// What a value is that may be any of these.
    fn any(values: impl IntoIterator<Item = Made>) -> Made {
        let mut out = Made::Nothing;
        for v in values {
            match v {
                Made::Elsewhere => return Made::Elsewhere,
                Made::Signed => out = Made::Signed,
                Made::Nothing => {}
            }
        }
        out
    }
}

impl<'t> Trace<'_, '_, 't> {
    /// Is the token one that a call of this file has signed, whichever way the code took?
    pub(super) fn is_own(&mut self, token: Node<'t>) -> bool {
        !self.calls.signing.is_empty() && self.made(token, None, 0) == Made::Signed
    }

    /// What a value is, or the field `field` of it.
    fn made(&mut self, value: Node<'t>, field: Option<&str>, depth: usize) -> Made {
        if depth > MAX_DEPTH || !self.w.spend(1) {
            self.w.hit_bound();
            return Made::Elsewhere;
        }
        let depth = depth + 1;
        let (src, lang) = (self.w.src(), self.w.lang());
        let node = unwrap_expr(value);
        if literal(node, src, lang) == Some(Lit::Null) {
            return Made::Nothing;
        }
        let part = |name: &str| node.child_by_field_name(name);
        match node.kind() {
            "identifier" | "shorthand_property_identifier" => self.made_of(node, field, depth),
            // `issued.token`, `issued["token"]`
            "member_expression" | "attribute" | "subscript_expression" | "subscript"
                if field.is_none() =>
            {
                let object = part("object").or_else(|| part("value"));
                match (name_of(node, src, lang), object) {
                    (Some(name), Some(object)) if !self.is_set_again(object, &name) => {
                        self.made(object, Some(&name), depth)
                    }
                    _ => Made::Elsewhere,
                }
            }
            "object" | "dictionary" => match field.and_then(|f| entry(self.w, node, f)) {
                Some(entry) => self.made(entry, None, depth),
                None => Made::Elsewhere,
            },
            "ternary_expression" => {
                let sides = [part("consequence"), part("alternative")];
                let sides = sides.into_iter().flatten();
                Made::any(sides.map(|v| self.made(v, field, depth)))
            }
            "conditional_expression" => match named_children(node).as_slice() {
                [then, _, other] => Made::any([*then, *other].map(|v| self.made(v, field, depth))),
                _ => Made::Elsewhere,
            },
            "binary_expression" | "boolean_operator" if short_circuits(node) => {
                // `a && b` gives nothing when `a` does.
                let and = matches!(operator(node), Some("&&" | "and"));
                let left = part("left").filter(|_| !and);
                let sides = left.into_iter().chain(part("right"));
                Made::any(sides.map(|v| self.made(v, field, depth)))
            }
            k if is_call(k) => self.made_by_call(node, field, depth),
            _ => Made::Elsewhere,
        }
    }

    /// What a variable holds: any of the values it is given.
    fn made_of(&mut self, variable: Node<'t>, field: Option<&str>, depth: usize) -> Made {
        let Some(bindings) = bindings_of(self.w, variable) else {
            return Made::Elsewhere;
        };
        let Some(first) = bindings.sites.first().map(|s| s.at) else {
            return Made::Elsewhere;
        };
        let sites = bindings.sites.into_iter();
        // One that is being read already gives nothing new: its other values decide
        // (`token = token || sign()`).
        self.once(Source::Variable(first), field, Made::Nothing, |trace| {
            trace.made_at(sites, field, depth)
        })
    }

    fn made_at(
        &mut self,
        sites: impl Iterator<Item = Site<'t>>,
        field: Option<&str>,
        depth: usize,
    ) -> Made {
        Made::any(sites.map(|site| match site.bound {
            Bound::Nothing => Made::Nothing,
            Bound::Value(v) => self.made(v, field, depth),
            Bound::Field {
                object,
                key,
                default: None,
            } if field.is_none() => self.made(object, Some(&key), depth),
            Bound::Parameter(p) if field.is_none() => self.made_for(&p),
            _ => Made::Elsewhere,
        }))
    }

    /// What a parameter holds: the token, in a callback of the call that signs it
    /// (`jwt.sign(claims, key, (error, token) => ...)`).
    fn made_for(&mut self, p: &Parameter<'t>) -> Made {
        let call = self.w.parent(p.function).and_then(|a| self.w.parent(a));
        let signs = call.is_some_and(|c| self.calls.signing.contains(&c.id()));
        let takes_token = !p.field && p.default.is_none() && argument_index(self.w, p) == Some(1);
        match signs && takes_token {
            true => Made::Signed,
            false => Made::Elsewhere,
        }
    }

    fn made_by_call(&mut self, call: Node<'t>, field: Option<&str>, depth: usize) -> Made {
        if self.calls.signing.contains(&call.id()) {
            return match field {
                None => Made::Signed,
                Some(_) => Made::Elsewhere,
            };
        }
        let Some(callee) = call.child_by_field_name("function") else {
            return Made::Elsewhere;
        };
        let object = callee.child_by_field_name("object");
        let name = callee_name(self.w, call).map(|n| normalize_name(&n));
        let converts = name.is_some_and(|n| self.o.conversions.is_match(&n));
        if let Some(object) = object.filter(|_| converts && field.is_none()) {
            // `jwt.encode(...).decode("utf-8")`
            return self.made(object, None, depth);
        }
        let own = object.is_some_and(|o| is_own_object(self.w, o));
        if !own && callee.kind() != "identifier" {
            // A method of something that is not known here.
            return Made::Elsewhere;
        }
        let Some(Called::Functions(functions)) = functions_called(self.w, callee) else {
            return Made::Elsewhere;
        };
        if own {
            // One of this class, and not an inherited one.
            let class = class_around(self.w, call).map(|c| c.id());
            let same = |f: &Node<'t>| class_around(self.w, *f).map(|c| c.id()) == class;
            if class.is_none() || !functions.iter().all(same) {
                return Made::Elsewhere;
            }
        }
        let results: Vec<Made> = functions
            .into_iter()
            .map(|f| self.made_by(f, field, depth))
            .collect();
        Made::any(results)
    }

    /// What a function of the file gives back.
    fn made_by(&mut self, function: Node<'t>, field: Option<&str>, depth: usize) -> Made {
        let Some(values) = values_returned(self.w, function) else {
            return Made::Elsewhere;
        };
        let values = values.into_iter();
        self.once(
            Source::Function(function.id()),
            field,
            Made::Nothing,
            |trace| Made::any(values.map(|v| trace.made(v, field, depth))),
        )
    }

    /// Does an assignment of the file give a field of the object another value
    /// (`issued.token = sent`)?
    fn is_set_again(&mut self, object: Node<'t>, field: &str) -> bool {
        let src = self.w.src();
        let object = text(object, src);
        match self.assigned_to(field) {
            Some(given) => given.into_iter().any(|(o, _)| text(o, src) == object),
            None => true,
        }
    }

    /// What the file assigns to a field of this name: each value, after the object that has the
    /// field. None when there are too many to read.
    pub(super) fn assigned_to(&mut self, field: &str) -> Option<Vec<(Node<'t>, Node<'t>)>> {
        let unit = self.w.unit();
        let root = unit.parsed.root();
        let given = unit.slots_named(&normalize_name(field));
        if !self.w.spend(given.len()) {
            return None;
        }
        let values = given
            .iter()
            .filter_map(|r| root.named_descendant_for_byte_range(r.start, r.end));
        let assigned = values.filter_map(|value| {
            // Up to the assignment that gives the value, past whatever only wraps it.
            let mut cur = value;
            while let Some(p) = self.w.parent(cur)
                && inside(value, p)
                && p.byte_range() == value.byte_range()
            {
                cur = p;
            }
            let assignment = self
                .w
                .parent(cur)
                .filter(|p| matches!(p.kind(), "assignment" | "assignment_expression"))
                .filter(|p| holds(*p, "right", cur))?;
            let target = assignment.child_by_field_name("left")?;
            let object = target
                .child_by_field_name("object")
                .or_else(|| target.child_by_field_name("value"))?;
            Some((object, value))
        });
        Some(assigned.collect())
    }
}
