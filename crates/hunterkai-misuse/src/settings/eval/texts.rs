//! Tests of the text a setting holds that say themselves who the code turns a check off for.
//!
//! `settings.PRINTER_URL.startswith("https://localhost")` holds for a service on the computer the
//! code runs on, so it is a development value like `host === "localhost"`. Only an address read
//! from the configuration counts: `https://localhost.example.org` begins the same way, and nobody
//! but the operator chooses there.
//!
//! `connection.sslmode === "no-verify"` holds when somebody wrote just that into the address of
//! the server: the name says that it is about the connection, and the word gives the check up.

use std::collections::HashSet;

use hunterkai_parse::Node;

use crate::bindings::{Bound, bindings_of, is_require};
use crate::functions::{Called, functions_called, values_returned};
use crate::local_address::names_local_host;
use crate::names::normalize_name;
use crate::settings::eval::{Eval, World};
use crate::settings::values::{Val, Vals};
use crate::syntax::{self, named_children, unwrap_expr};
use crate::value_uses::{is_function, module_constant};

/// Bytes of the file searched for one unit of work.
const BYTES_PER_STEP: usize = 64;

impl<'t> Eval<'_, '_, 't> {
    /// Does an address read from the configuration begin with `prefix`, a local address or a list
    /// of them? It is taken not to unless its visible default does, and never in a production
    /// deployment. None when this is no such test.
    pub(super) fn begins_as_local_address(
        &mut self,
        address: Node<'t>,
        prefix: Node<'t>,
        depth: usize,
    ) -> Option<Vals> {
        let listed = syntax::list_elements(prefix).or_else(|| {
            let constant = module_constant(self.w, prefix)?;
            syntax::list_elements(constant)
        });
        let mut prefixes = Vec::new();
        for part in listed.unwrap_or_else(|| vec![prefix]) {
            let Some(Val::Text(text)) = self.constant(part) else {
                return None;
            };
            if !names_local_host(&text, true, &self.c.local_hosts) {
                return None;
            }
            prefixes.push(text);
        }
        if prefixes.is_empty() {
            return None;
        }
        let (name, at) = self.subject(address)?;
        if self.is_from_outside(at, 0, false) {
            return None;
        }
        let (values, configured) = self.behind_name(address, depth);
        if !configured {
            return None;
        }
        if self.only.is_some_and(|p| p != at.start_byte()) {
            return Some(Vals::unknown());
        }
        self.record(&name, at, false, None);
        Some(values.map(|v| match v {
            Val::Text(s) if self.world == World::Unset => {
                Val::Bool(prefixes.iter().any(|p| s.starts_with(p.as_str())))
            }
            _ => Val::Bool(false),
        }))
    }

    /// Is `node` the mode of a connection, and equal to `word`, which gives up the option the rule
    /// asks about? It is taken not to be unless the code gives it that value. None when this is no
    /// such comparison: also for a variable that no declaration of the file gives its value (a
    /// parameter, which any caller may pass; each of several modes that a loop tries), in a file
    /// that writes the word as a value itself, and where a value of another file may stand in.
    pub(super) fn gives_up_by_mode(
        &mut self,
        node: Node<'t>,
        word: &str,
        depth: usize,
    ) -> Option<Vals> {
        let given_up = self.names?.matches_first.as_ref()?;
        if !given_up.is_match(&normalize_name(word)) {
            return None;
        }
        let (name, at) = self.subject(node)?;
        if !self.c.connection_modes.is_match(&normalize_name(&name))
            || self.is_from_outside(at, 0, false)
            || self.is_given_by_others(at)
            || self.is_written(word)
            || self.may_come_from_another_file([node, at])
        {
            return None;
        }
        let (values, _) = self.behind_name(node, depth);
        if self.only.is_some_and(|p| p != at.start_byte()) {
            return Some(Vals::unknown());
        }
        self.record(&name, at, false, None);
        // Callers of the function may write it into the object it is read from.
        let object = at.child_by_field_name("object").map(unwrap_expr);
        self.mark(at, |s| s.object = object);
        // The address that a file of variables gives says it as well.
        let values = self.assumed_name(&name).unwrap_or(values);
        Some(values.map(|v| Val::Bool(matches!(v, Val::Text(s) if s == word))))
    }

    fn is_given_by_others(&mut self, at: Node<'t>) -> bool {
        at.kind() == "identifier"
            && bindings_of(self.w, at).is_none_or(|b| {
                let shown = |b: &Bound<'t>| {
                    matches!(b, Bound::Value(_) | Bound::Nothing | Bound::Field { .. })
                };
                b.sites.is_empty() || !b.sites.iter().all(|s| shown(&s.bound))
            })
    }

    /// Does a value that another file defines stand in when nobody sets what these expressions
    /// read, as in `parse(process.env.DATABASE_URL ?? DEFAULT_URL)` with an imported default? It
    /// may hold the word, and that file is not asked. A work bound answers yes.
    fn may_come_from_another_file(&mut self, read: [Node<'t>; 2]) -> bool {
        let src = self.w.src();
        // Each expression, and whether it stands in for another one.
        let mut left: Vec<(Node<'t>, bool)> = read.map(|n| (n, false)).to_vec();
        let mut seen = HashSet::new();
        while let Some((node, instead)) = left.pop() {
            let node = unwrap_expr(node);
            if !self.w.spend(1) {
                return true;
            }
            if !seen.insert((node.id(), instead)) {
                continue;
            }
            if instead && is_require(node, src) {
                return true;
            }
            let field = |name: &str| node.child_by_field_name(name);
            match node.kind() {
                "identifier" | "shorthand_property_identifier" => {
                    let Some(bound) = bindings_of(self.w, node) else {
                        return true;
                    };
                    let one_of = instead || bound.sites.len() > 1;
                    for site in bound.sites {
                        match site.bound {
                            Bound::Import if instead && !self.reads_environment(node) => {
                                return true;
                            }
                            Bound::Value(value) => left.push((value, one_of)),
                            Bound::Field {
                                object, default, ..
                            } => {
                                left.push((object, one_of));
                                left.extend(default.map(|d| (d, true)));
                            }
                            Bound::Parameter(p) => left.extend(p.default.map(|d| (d, true))),
                            Bound::Import | Bound::Nothing | Bound::Opaque => {}
                        }
                    }
                }
                "attribute" | "member_expression" | "subscript" | "subscript_expression" => {
                    let object = field("object").or_else(|| field("value"));
                    left.extend(object.map(|o| (o, instead)));
                }
                "call" | "call_expression" | "new_expression" => {
                    let Some(callee) = field("function").or_else(|| field("constructor")) else {
                        continue;
                    };
                    if let Some(Called::Functions(functions)) = functions_called(self.w, callee) {
                        for f in functions {
                            let values = values_returned(self.w, f).unwrap_or_default();
                            let one_of = instead || values.len() > 1;
                            left.extend(values.into_iter().map(|v| (v, one_of)));
                        }
                    }
                    let arguments = field("arguments").map(named_children).unwrap_or_default();
                    // `getenv("DATABASE_URL", DEFAULT_URL)`.
                    let reader = self.key_argument(node).is_some();
                    // A function that makes something of its arguments gives no value of its own.
                    if arguments.is_empty() || reader || unwrap_expr(callee).kind() != "identifier"
                    {
                        left.push((callee, instead));
                    }
                    let arguments = arguments.into_iter().enumerate();
                    left.extend(arguments.map(|(i, a)| (a, instead || (reader && i > 0))));
                }
                "binary_expression" | "boolean_operator" => {
                    let operator = field("operator").map(|o| o.kind());
                    let falls_back = matches!(operator, Some("||" | "??" | "or"));
                    left.extend(field("left").map(|n| (n, instead)));
                    left.extend(field("right").map(|n| (n, instead || falls_back)));
                }
                "ternary_expression" => {
                    let branches = [field("consequence"), field("alternative")];
                    left.extend(branches.into_iter().flatten().map(|n| (n, true)));
                }
                "conditional_expression" => {
                    let branches = named_children(node).into_iter().step_by(2);
                    left.extend(branches.map(|n| (n, true)));
                }
                "pair" | "keyword_argument" => {
                    left.extend(field("value").map(|n| (n, instead)));
                }
                // What an object is spread from holds for every entry it does not name.
                "spread_element" | "dictionary_splat" => {
                    left.extend(named_children(node).into_iter().map(|n| (n, true)));
                }
                kind if is_function(kind) => {}
                _ => left.extend(named_children(node).into_iter().map(|n| (n, instead))),
            }
        }
        false
    }

    /// Does the file write `word` anywhere as a value, and not only compare something with it: in
    /// an address (`?sslmode=no-verify`), an entry, a list, an argument? A work bound answers yes.
    fn is_written(&mut self, word: &str) -> bool {
        let src = self.w.src();
        if !self.w.spend(src.len() / BYTES_PER_STEP + 1) {
            return true;
        }
        let src = String::from_utf8_lossy(src);
        src.match_indices(word).any(|(at, _)| {
            let before = &src[..at];
            match before.strip_suffix(['"', '\'', '`']) {
                Some(b) => {
                    let b = b.trim_end();
                    !b.ends_with("==") && !b.ends_with("!=")
                }
                None => before.ends_with('='),
            }
        })
    }
}
