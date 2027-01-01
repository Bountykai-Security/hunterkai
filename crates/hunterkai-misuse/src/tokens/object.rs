//! Whether the object that keeps a decoded token verifies the same one
//! ([`is_verified_by_object`]).
//!
//! `class Ticket` reads the claims of `self._token` once for the printout, and `check` of the
//! same class, or of one that extends it, verifies `self._token` before anybody is let in. The
//! order of the two is not known, so the finding is held. That a file verifies some token says
//! nothing: only the field of the object ties the two, never a parameter or a variable that two
//! functions call the same.

use hunterkai_parse::Node;

use crate::bindings::{Bound, bindings_of, class_around, reads_of};
use crate::context::TokenCalls;
use crate::functions::is_own_object;
use crate::syntax::{name_of, unwrap_expr};
use crate::tokens::given::subclasses;
use crate::tokens::origin::MAX_STEPS;
use crate::tokens::{Matches, TokenLibrary, decoding_call};
use crate::value_uses::Walk;

/// Does the class around the call at `node`, or one of the file that extends it or that it
/// extends, verify the field that holds the token which the call decodes? A work bound leaves
/// the question bounded.
pub(crate) fn is_verified_by_object<'t>(
    w: &mut Walk<'_, 't>,
    node: Node<'t>,
    library: &TokenLibrary,
    calls: &TokenCalls<'t>,
    matches: &Matches<'_, 't>,
) -> bool {
    let decoded = decoding_call(w, node, library, matches)
        .and_then(|(call, entry)| Some((call, entry.token.argument(w, call)?)));
    let Some((call, token)) = decoded else {
        return false;
    };
    let Some(class) = class_around(w, call) else {
        return false;
    };
    let fields = fields_with(w, token);
    if fields.is_empty() {
        return false;
    }
    calls.verifying.iter().any(|(verifying, entry)| {
        let checked = library
            .verified_by
            .get(*entry)
            .and_then(|v| v.token.argument(w, *verifying));
        let field = checked.and_then(|c| field_read(w, c));
        field.is_some_and(|f| fields.contains(&f))
            && class_around(w, *verifying).is_some_and(|c| are_related(w, class, c))
    })
}

/// The fields of the own object that hold a token: the one it is read from, and those that the
/// same function stores it in.
fn fields_with<'t>(w: &mut Walk<'_, 't>, token: Node<'t>) -> Vec<String> {
    let mut out: Vec<String> = field_read(w, token).into_iter().collect();
    let token = unwrap_expr(token);
    if token.kind() != "identifier" {
        return out;
    }
    let reads = reads_of(w, token).map(|r| r.places).unwrap_or_default();
    for place in reads {
        let Some(assignment) = w.parent(place.node) else {
            continue;
        };
        let given = assignment.child_by_field_name("right");
        let target = assignment.child_by_field_name("left");
        if given.is_some_and(|g| g.id() == place.node.id()) {
            out.extend(target.and_then(|t| own_field(w, t)));
        }
    }
    out
}

/// The field of the own object that a value is, also through local variables.
fn field_read<'t>(w: &mut Walk<'_, 't>, value: Node<'t>) -> Option<String> {
    let mut cur = value;
    for _ in 0..MAX_STEPS {
        cur = unwrap_expr(cur);
        if cur.kind() != "identifier" {
            return own_field(w, cur);
        }
        let mut sites = bindings_of(w, cur)?.sites.into_iter().map(|s| s.bound);
        match (sites.next(), sites.next()) {
            (Some(Bound::Value(v)), None) => cur = v,
            _ => return None,
        }
    }
    w.hit_bound();
    None
}

/// The name of a member of the own object (`self._token`).
fn own_field<'t>(w: &Walk<'_, 't>, member: Node<'t>) -> Option<String> {
    let object = member.child_by_field_name("object")?;
    let own =
        matches!(member.kind(), "attribute" | "member_expression") && is_own_object(w, object);
    own.then(|| name_of(member, w.src(), w.lang())).flatten()
}

/// Are two classes the same one, or does one extend the other in this file?
fn are_related<'t>(w: &mut Walk<'_, 't>, a: Node<'t>, b: Node<'t>) -> bool {
    if a.id() == b.id() {
        return true;
    }
    let names = [a, b].map(|class| {
        let name = class.child_by_field_name("name")?;
        name_of(name, w.src(), w.lang())
    });
    let [Some(a), Some(b)] = names else {
        return false;
    };
    subclasses(w, &a).contains(&b) || subclasses(w, &b).contains(&a)
}
