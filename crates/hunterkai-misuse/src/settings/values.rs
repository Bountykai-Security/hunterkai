//! The values a condition is evaluated over: what a setting is worth when nobody touched it, and
//! the operators and comparisons of both languages on such values.

use crate::syntax::Lit;

/// Most values one expression may have before it counts as unknown.
const MAX_VALUES: usize = 8;

/// One value an expression may have.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Val {
    /// JavaScript's `undefined`: a setting nobody set. Also a number no text spells (`NaN`),
    /// which is false and equal to no number.
    Undefined,
    /// `null` or `None`.
    Null,
    /// `undefined` or `null`, not known which: what a getter gives for a setting nobody set.
    Missing,
    Bool(bool),
    Int(i64),
    Text(String),
    /// A value somebody has to choose: a parameter without a default, an attribute that must
    /// be set somewhere. It is neither a default nor a constant.
    Chosen,
    /// True or false, as somebody chooses: what a test of a chosen value comes to.
    Either,
    /// Something true, or something false; what exactly is not known.
    Like(bool),
    /// Anything else.
    Unknown,
}

/// The truth value of a [`Val`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Truth {
    Yes,
    No,
    Chosen,
    Unknown,
}

impl Truth {
    pub(super) fn not(self) -> Truth {
        match self {
            Truth::Yes => Truth::No,
            Truth::No => Truth::Yes,
            other => other,
        }
    }

    pub(super) fn of(b: bool) -> Truth {
        if b { Truth::Yes } else { Truth::No }
    }

    pub(super) fn val(self) -> Val {
        match self {
            Truth::Yes => Val::Bool(true),
            Truth::No => Val::Bool(false),
            Truth::Chosen => Val::Either,
            Truth::Unknown => Val::Unknown,
        }
    }
}

impl From<Lit> for Val {
    /// A literal's value; `null` and `undefined` are told apart by the caller.
    fn from(l: Lit) -> Val {
        match l {
            Lit::Bool(b) => Val::Bool(b),
            Lit::Int(n) => Val::Int(n),
            Lit::Str(s) => Val::Text(s),
            Lit::Null => Val::Null,
        }
    }
}

impl Val {
    pub(super) fn truth(&self) -> Truth {
        match self {
            Val::Undefined | Val::Null | Val::Missing => Truth::No,
            Val::Bool(b) | Val::Like(b) => Truth::of(*b),
            Val::Int(n) => Truth::of(*n != 0),
            Val::Text(s) => Truth::of(!s.is_empty()),
            Val::Chosen | Val::Either => Truth::Chosen,
            Val::Unknown => Truth::Unknown,
        }
    }

    /// `undefined`, `null` or `None`.
    pub(super) fn is_nothing(&self) -> bool {
        matches!(self, Val::Undefined | Val::Null | Val::Missing)
    }

    /// Does somebody have to choose it?
    pub(super) fn is_chosen(&self) -> bool {
        matches!(self, Val::Chosen | Val::Either)
    }

    /// True or false and nothing else.
    fn is_boolean(&self) -> bool {
        matches!(self, Val::Bool(_) | Val::Either)
    }

    /// The number a JavaScript loose comparison reads.
    fn number(&self) -> Option<i64> {
        match self {
            Val::Bool(b) => Some(i64::from(*b)),
            Val::Int(n) => Some(*n),
            Val::Text(s) if s.trim().is_empty() => Some(0),
            Val::Text(s) => s.trim().parse().ok(),
            _ => None,
        }
    }
}

/// How an equality test compares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Equality {
    /// `===`.
    Strict,
    /// JavaScript's `==`.
    Loose,
    /// Python's `==` and `is`.
    Python,
}

/// Are the two values equal?
pub(super) fn equal(a: &Val, b: &Val, how: Equality) -> Truth {
    use Val::{Bool, Int, Like, Missing, Null, Text, Undefined, Unknown};
    match (a, b) {
        (Unknown, _) | (_, Unknown) => Truth::Unknown,
        _ if a.is_chosen() || b.is_chosen() => Truth::Chosen,
        // Equal values are both true or both false, except for JavaScript's `==`.
        (Like(_), _) | (_, Like(_)) => match (a.truth(), b.truth()) {
            (x, y) if x != y && how != Equality::Loose => Truth::No,
            _ => Truth::Unknown,
        },
        (Undefined, Undefined) | (Null, Null) => Truth::Yes,
        _ if a.is_nothing() && b.is_nothing() => match how {
            Equality::Loose => Truth::Yes,
            // `null === undefined` is false; which of the two a missing value is, is not known.
            _ if *a == Missing || *b == Missing => Truth::Unknown,
            _ => Truth::No,
        },
        _ if a.is_nothing() || b.is_nothing() => Truth::No,
        (Bool(x), Bool(y)) => Truth::of(x == y),
        (Int(x), Int(y)) => Truth::of(x == y),
        (Text(x), Text(y)) => Truth::of(x == y),
        (Bool(x), Int(y)) | (Int(y), Bool(x)) if how == Equality::Python => {
            Truth::of(i64::from(*x) == *y)
        }
        _ if how == Equality::Loose => match (a.number(), b.number()) {
            (Some(x), Some(y)) => Truth::of(x == y),
            _ => Truth::No,
        },
        _ => Truth::No,
    }
}

/// An ordering test of two values (`<`, `<=`, `>`, `>=`).
pub(super) fn ordered(a: &Val, op: &str, b: &Val) -> Truth {
    match (a, b) {
        (Val::Unknown, _) | (_, Val::Unknown) => Truth::Unknown,
        _ if a.is_chosen() || b.is_chosen() => Truth::Chosen,
        (Val::Int(x), Val::Int(y)) => Truth::of(match op {
            "<" => x < y,
            "<=" => x <= y,
            ">" => x > y,
            _ => x >= y,
        }),
        // Comparing `undefined` with a number is always false.
        (Val::Undefined, Val::Int(_)) | (Val::Int(_), Val::Undefined) => Truth::No,
        _ => Truth::Unknown,
    }
}

/// The values an expression may have, without duplicates: those it has when nobody chooses
/// anything, and those it has only when somebody does. `False if settings.LAB else True`, where
/// `LAB` has to be set somewhere, has two of the second kind. More than [`MAX_VALUES`] count as
/// unknown.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Vals {
    list: Vec<Val>,
    /// The values somebody's choice leads to.
    chosen: Vec<Val>,
    /// There were more than are kept.
    cut: bool,
}

impl Vals {
    pub(super) fn one(v: Val) -> Vals {
        Vals {
            list: vec![v],
            ..Vals::default()
        }
    }

    pub(super) fn unknown() -> Vals {
        Vals::one(Val::Unknown)
    }

    pub(super) fn push(&mut self, v: Val) {
        if !self.cut && !self.list.contains(&v) && self.has_room() {
            self.list.push(v);
        }
    }

    /// `v` when nobody chooses anything, and otherwise what somebody chooses.
    fn unless_chosen(v: &Val) -> Vals {
        Vals {
            list: vec![v.clone()],
            chosen: vec![Val::Chosen],
            cut: false,
        }
    }

    fn push_chosen(&mut self, v: Val) {
        let known = self.list.contains(&v) || self.chosen.contains(&v);
        if !self.cut && !known && self.has_room() {
            self.chosen.push(v);
        }
    }

    /// Is there room for one more? When not, the values are unknown from now on.
    fn has_room(&mut self) -> bool {
        if self.list.len() + self.chosen.len() < MAX_VALUES {
            return true;
        }
        *self = Vals {
            cut: true,
            ..Vals::unknown()
        };
        false
    }

    pub(super) fn extend(&mut self, other: Vals) {
        for v in other.list {
            self.push(v);
        }
        for v in other.chosen {
            self.push_chosen(v);
        }
        self.cut |= other.cut;
    }

    /// The same values, had only when somebody chooses so.
    pub(super) fn when_chosen(self) -> Vals {
        let mut out = Vals::default();
        for v in self.list.into_iter().chain(self.chosen) {
            out.push_chosen(v);
        }
        out.cut |= self.cut;
        out
    }

    /// The values the expression has when nobody chooses anything.
    pub(super) fn iter(&self) -> std::slice::Iter<'_, Val> {
        self.list.iter()
    }

    /// Those it has only when somebody does.
    pub(super) fn chosen(&self) -> std::slice::Iter<'_, Val> {
        self.chosen.iter()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.list.is_empty() && self.chosen.is_empty()
    }

    /// Were there more values than are kept?
    pub(super) fn is_cut(&self) -> bool {
        self.cut
    }

    /// Every value changed by `f`.
    pub(super) fn map(&self, f: impl Fn(&Val) -> Val) -> Vals {
        self.then(|v| Vals::one(f(v)))
    }

    /// Every value replaced by the ones `f` gives for it.
    pub(super) fn then(&self, mut f: impl FnMut(&Val) -> Vals) -> Vals {
        let mut out = Vals::default();
        for v in &self.list {
            out.extend(f(v));
        }
        for v in &self.chosen {
            out.extend(f(v).when_chosen());
        }
        out.cut |= self.cut;
        out
    }

    /// Every pair of values combined by `f`.
    pub(super) fn combine(&self, other: &Vals, f: impl Fn(&Val, &Val) -> Val) -> Vals {
        self.then(|a| other.map(|b| f(a, b)))
    }

    /// Every pair of values replaced by the ones `f` gives for it.
    pub(super) fn either(&self, other: &Vals, f: impl Fn(&Val, &Val) -> Vals) -> Vals {
        self.then(|a| other.then(|b| f(a, b)))
    }
}

/// `a && b`.
pub(super) fn and(a: &Val, b: &Val) -> Val {
    match (a.truth(), b.truth()) {
        (Truth::No, _) => a.clone(),
        (Truth::Yes, _) => b.clone(),
        // Whatever the left side is, a false right side makes the whole false.
        (_, Truth::No) => Val::Like(false),
        (Truth::Chosen, Truth::Yes | Truth::Chosen) => chosen_of(a, b),
        _ => Val::Unknown,
    }
}

/// One of the two, as somebody chooses.
fn chosen_of(a: &Val, b: &Val) -> Val {
    if a.is_boolean() && b.is_boolean() {
        Val::Either
    } else {
        Val::Chosen
    }
}

/// `a || b`. The fallback of a setting says that it may be missing; what a test comes to never
/// is.
pub(super) fn or(a: &Val, b: &Val) -> Vals {
    Vals::one(match (a.truth(), b.truth()) {
        (Truth::Yes, _) => a.clone(),
        (Truth::No, _) => b.clone(),
        (_, Truth::Yes) => Val::Like(true),
        (Truth::Chosen, Truth::No) if *a == Val::Chosen => return Vals::unless_chosen(b),
        (Truth::Chosen, Truth::No | Truth::Chosen) => chosen_of(a, b),
        _ => Val::Unknown,
    })
}

/// `a ?? b`.
pub(super) fn unless_nothing(a: &Val, b: &Val) -> Vals {
    Vals::one(match a {
        _ if a.is_nothing() => b.clone(),
        Val::Chosen if *b != Val::Chosen => return Vals::unless_chosen(b),
        Val::Unknown | Val::Like(false) => Val::Unknown,
        _ => a.clone(),
    })
}

/// `const { key = b } = object`, where `a` is what the object holds: a default replaces
/// `undefined` only.
pub(super) fn unless_undefined(a: &Val, b: &Val) -> Vals {
    match a {
        Val::Undefined => Vals::one(b.clone()),
        Val::Missing => {
            let mut out = Vals::one(Val::Null);
            out.push(b.clone());
            out
        }
        Val::Chosen if *b != Val::Chosen => Vals::unless_chosen(b),
        _ => Vals::one(a.clone()),
    }
}

/// The boolean a text spells, as the parsers of such texts read it.
pub(super) fn spelled_boolean(v: &Val) -> Val {
    match v {
        Val::Text(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "t" | "yes" | "y" | "on" => Val::Bool(true),
            "" | "0" | "false" | "f" | "no" | "n" | "off" => Val::Bool(false),
            _ => Val::Unknown,
        },
        Val::Bool(_) => v.clone(),
        Val::Chosen | Val::Either => Val::Either,
        Val::Int(n) => Val::Bool(*n != 0),
        Val::Undefined | Val::Null | Val::Missing => Val::Bool(false),
        Val::Like(_) | Val::Unknown => Val::Unknown,
    }
}

/// The value a JSON text holds.
pub(super) fn json(v: &Val) -> Val {
    match v {
        Val::Text(s) => match s.trim() {
            "true" => Val::Bool(true),
            "false" => Val::Bool(false),
            "null" => Val::Null,
            t => t.parse().map_or(Val::Unknown, Val::Int),
        },
        // `JSON.parse` turns its argument into text first.
        Val::Bool(_) | Val::Int(_) | Val::Null | Val::Chosen | Val::Either => v.clone(),
        _ => Val::Unknown,
    }
}

/// The number a value converts to.
pub(super) fn number(v: &Val) -> Val {
    match v {
        Val::Int(_) => v.clone(),
        Val::Chosen | Val::Either => Val::Chosen,
        Val::Bool(b) => Val::Int(i64::from(*b)),
        // Not a number: false, and equal to no number.
        Val::Undefined => Val::Undefined,
        Val::Text(s) => s.trim().parse().map_or(Val::Unknown, Val::Int),
        _ => Val::Unknown,
    }
}

/// The text a value converts to.
pub(super) fn as_text(v: &Val, py: bool) -> Val {
    let text = |s: &str| Val::Text(s.to_string());
    match v {
        Val::Text(_) => v.clone(),
        Val::Chosen | Val::Either => Val::Chosen,
        Val::Undefined => text("undefined"),
        Val::Null => text(if py { "None" } else { "null" }),
        Val::Bool(true) => text(if py { "True" } else { "true" }),
        Val::Bool(false) => text(if py { "False" } else { "false" }),
        Val::Int(n) => Val::Text(n.to_string()),
        Val::Missing | Val::Like(_) | Val::Unknown => Val::Unknown,
    }
}

/// What JavaScript's `typeof` gives.
pub(super) fn type_name(v: &Val) -> Val {
    let name = match v {
        Val::Undefined => "undefined",
        Val::Null => "object",
        Val::Bool(_) | Val::Either => "boolean",
        Val::Int(_) => "number",
        Val::Text(_) => "string",
        Val::Chosen => return Val::Chosen,
        Val::Missing | Val::Like(_) | Val::Unknown => return Val::Unknown,
    };
    Val::Text(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Val {
        Val::Text(s.into())
    }

    #[test]
    fn a_missing_value_is_false_and_equals_only_nothing() {
        for v in [Val::Undefined, Val::Null, Val::Missing] {
            assert_eq!(v.truth(), Truth::No);
            assert_eq!(equal(&v, &text("1"), Equality::Strict), Truth::No);
            assert_eq!(equal(&v, &Val::Bool(false), Equality::Loose), Truth::No);
            assert_eq!(equal(&v, &Val::Null, Equality::Loose), Truth::Yes);
        }
        assert_eq!(
            equal(&Val::Undefined, &Val::Null, Equality::Strict),
            Truth::No
        );
        // A getter may give either.
        assert_eq!(
            equal(&Val::Missing, &Val::Undefined, Equality::Strict),
            Truth::Unknown
        );
    }

    #[test]
    fn equality_follows_the_language() {
        assert_eq!(equal(&text("1"), &Val::Int(1), Equality::Strict), Truth::No);
        assert_eq!(equal(&text("1"), &Val::Int(1), Equality::Loose), Truth::Yes);
        assert_eq!(
            equal(&Val::Bool(true), &Val::Int(1), Equality::Python),
            Truth::Yes
        );
        assert_eq!(
            equal(&text("true"), &Val::Bool(true), Equality::Loose),
            Truth::No
        );
        assert_eq!(
            equal(&Val::Chosen, &text("x"), Equality::Strict),
            Truth::Chosen
        );
        assert_eq!(
            equal(&Val::Chosen, &Val::Unknown, Equality::Strict),
            Truth::Unknown
        );
    }

    #[test]
    fn unknown_operands_decide_nothing_a_known_one_does_not() {
        let (u, c) = (Val::Unknown, Val::Chosen);
        assert_eq!(and(&u, &Val::Undefined).truth(), Truth::No);
        assert_eq!(and(&u, &Val::Bool(true)), Val::Unknown);
        let one = Vals::one;
        assert_eq!(or(&u, &Val::Undefined), Vals::unknown());
        assert_eq!(or(&u, &Val::Bool(true)), one(Val::Like(true)));
        assert_eq!(and(&c, &Val::Bool(true)), Val::Chosen);
        assert_eq!(or(&c, &Val::Bool(true)), one(Val::Like(true)));
        assert_eq!(or(&c, &u), Vals::unknown());
        assert_eq!(and(&c, &u), Val::Unknown);
        assert_eq!(
            unless_nothing(&Val::Null, &Val::Bool(true)),
            one(Val::Bool(true))
        );
        assert_eq!(
            unless_nothing(&Val::Bool(false), &Val::Bool(true)),
            one(Val::Bool(false))
        );
        assert_eq!(unless_nothing(&u, &Val::Bool(false)), Vals::unknown());
    }

    #[test]
    fn a_fallback_is_a_default() {
        // `settings.VERIFY or False`: somebody sets it, or it is False.
        let off = Val::Bool(false);
        for fallback in [or, unless_nothing, unless_undefined] {
            let v = fallback(&Val::Chosen, &off);
            assert!(v.iter().eq([&off]));
            assert!(v.chosen().eq([&Val::Chosen]));
            assert_eq!(fallback(&Val::Chosen, &Val::Chosen), Vals::one(Val::Chosen));
            // What a test comes to is never missing.
            assert_eq!(fallback(&Val::Either, &off), Vals::one(Val::Either));
        }
    }

    #[test]
    fn a_test_of_a_chosen_value_is_true_or_false() {
        let tested = equal(&Val::Chosen, &text("strict"), Equality::Strict).val();
        assert_eq!(tested, Val::Either);
        assert_eq!(tested.truth(), Truth::Chosen);
        assert_eq!(and(&tested, &Val::Bool(true)), Val::Either);
        assert_eq!(and(&tested, &text("ca.pem")), Val::Chosen);
        assert_eq!(and(&Val::Chosen, &Val::Bool(true)), Val::Chosen);
        assert_eq!(spelled_boolean(&Val::Chosen), Val::Either);
        assert_eq!(type_name(&tested), text("boolean"));
    }

    #[test]
    fn a_value_known_only_to_be_false_equals_no_true_one() {
        // `unknown && false` is false, or whatever false thing the unknown one is.
        let like = and(&Val::Unknown, &Val::Bool(false));
        assert_eq!(like, Val::Like(false));
        assert_eq!(or(&Val::Chosen, &text("1")), Vals::one(Val::Like(true)));
        assert_eq!(equal(&like, &Val::Bool(true), Equality::Strict), Truth::No);
        for other in [Val::Bool(false), Val::Null, Val::Int(0)] {
            assert_eq!(equal(&like, &other, Equality::Strict), Truth::Unknown);
        }
        // `"0" == false`.
        assert_eq!(
            equal(&Val::Like(true), &Val::Bool(false), Equality::Loose),
            Truth::Unknown
        );
        assert_eq!(unless_nothing(&like, &Val::Bool(true)), Vals::unknown());
        assert_eq!(number(&like), Val::Unknown);
    }

    #[test]
    fn what_a_choice_leads_to_stays_apart_from_the_defaults() {
        let mut v = Vals::one(Val::Bool(true));
        v.extend(Vals::one(Val::Bool(false)).when_chosen());
        let not = v.map(|v| v.truth().not().val());
        assert!(not.iter().eq([&Val::Bool(false)]));
        assert!(not.chosen().eq([&Val::Bool(true)]));
        // Chosen on one side is chosen on the whole.
        let both = Vals::one(Val::Bool(true)).combine(&v, and);
        assert!(both.iter().eq([&Val::Bool(true)]));
        assert!(both.chosen().eq([&Val::Bool(false)]));
        // One that is there anyway needs no choice.
        v.extend(Vals::one(Val::Bool(true)).when_chosen());
        assert_eq!(v.chosen().count(), 1);
        assert!(!Vals::one(Val::Null).when_chosen().is_empty());
        for n in 0..8 {
            v.extend(Vals::one(Val::Int(n)).when_chosen());
        }
        assert!(v.is_cut() && v.iter().eq([&Val::Unknown]) && v.chosen().count() == 0);
    }

    #[test]
    fn a_text_that_spells_false_is_true_until_it_is_parsed() {
        assert_eq!(text("false").truth(), Truth::Yes);
        assert_eq!(spelled_boolean(&text(" False ")), Val::Bool(false));
        assert_eq!(spelled_boolean(&text("on")), Val::Bool(true));
        assert_eq!(spelled_boolean(&text("maybe")), Val::Unknown);
        assert_eq!(json(&text("false")), Val::Bool(false));
        assert_eq!(number(&text("0")).truth(), Truth::No);
        assert_eq!(number(&Val::Undefined).truth(), Truth::No);
        assert_eq!(as_text(&Val::Undefined, false), text("undefined"));
        assert_eq!(as_text(&Val::Null, true), text("None"));
        assert_eq!(type_name(&Val::Undefined), text("undefined"));
    }

    #[test]
    fn too_many_values_are_unknown() {
        let mut v = Vals::default();
        for n in 0..8 {
            v.push(Val::Int(n));
        }
        assert_eq!(v.iter().count(), 8);
        v.push(Val::Int(3));
        assert_eq!(v.iter().count(), 8);
        assert!(!v.is_cut());
        v.push(Val::Int(9));
        assert!(v.is_cut() && v.iter().eq([&Val::Unknown]));
        // It stays unknown, also through an operator that would decide.
        v.push(Val::Int(1));
        assert!(v.iter().eq([&Val::Unknown]));
        let off = Vals::one(Val::Bool(false));
        assert!(v.combine(&off, and).is_cut());
        assert!(v.map(|v| v.truth().not().val()).is_cut());
    }
}
