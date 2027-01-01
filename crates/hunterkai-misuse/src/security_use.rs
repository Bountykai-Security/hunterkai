//! Whether a weak hash is seen to serve security: the `security_use` requirement of the
//! weak-hash rules.
//!
//! MD5 and SHA-1 are reported where their digest protects something. A digest of plain data
//! used only as a file name or a cache key protects nothing, and a rule says so only when it
//! can see every use of the digest. The check looks for evidence of a security use:
//!
//! * a hashed input whose name reads as a credential (`password`, `api_token`, `pw`), directly
//!   or through the values bound to the locals it reads (a few bindings back);
//! * a destination whose name reads as a security value: the local, attribute, key or keyword
//!   the digest is stored under, the function it is passed to, or the function returning it
//!   (`token_digest`, `signature`, `verify_session`);
//! * a constant-time comparison taking the digest (`timingSafeEqual`, `compare_digest`);
//! * an equality or membership test of the digest against a value whose name reads as a
//!   credential or a security value (`digest == user.password`, `digest in user.tokens`); a
//!   test against any other value (`digest == previous`) is no evidence;
//! * a key argument: the digest passed to a cipher, HMAC, token-signing or key-derivation call.
//!
//! The digest is followed up its expression (method calls on it, concatenation, templates,
//! containers), through the locals of its function it is bound to, through any call that takes
//! it (whose result is computed from it), and out of a function that returns it to that
//! function's callers in the same unit, a few levels up.
//!
//! Two of these say little on their own: a hashed input that is the application's own secret
//! (`SECRET_KEY`), which salts every kind of digest, and the name of the function around the
//! hashing call. They do not count where every use of the digest is seen and each one is a key
//! of a counter or a cache (`RateLimiter.take(digest)`, `cache.get("ip:" + digest)`): such a
//! key protects nothing. A digest that is also compared, stored, sent or returned keeps them.
//!
//! Every way the digest could reach code the check cannot see keeps the match: a module-level
//! binding, a value returned from a function of a classic script or one handed on under a name
//! the check does not follow, a function with no call in the unit or referenced other than by a
//! call, or a store through a name that may be module-level. A value computed by another call
//! from the digest (file contents read from a path built from it) is followed for evidence but
//! does not keep the match when it leaves. Which names and calls count is rule data; this module
//! only knows grammar node kinds.
//!
//! A function that code in other files can call as well (a Python function at module level, a
//! method, an exported JavaScript function) is followed to its calls in this unit like any
//! other. When none of them serves security, the answer depends on the rest of the scan: the
//! finding says which functions hand the digest on ([`crate::MisuseFinding::returned_by`]), and
//! stands only if another file names one of them.
//!
//! What such a function hashes may come from one level further out: `matches(value, stored)`
//! that compares `digest_text(value)` with `stored` hashes whatever its own callers pass. A
//! function that gives one of its parameters to the digest function as it is counts like that
//! function: its calls in this unit are read for credentials, another file may name it, and one
//! whose callers this check cannot see keeps the match. That is asked only where the digest
//! could serve security for some input. A digest that ends up in a path, an address or as the
//! key of a counter or a cache does not, whatever was hashed.

use std::collections::{BTreeSet, HashMap, HashSet};

use hunterkai_parse::Node;

use crate::lazy_regex::Regex;
use crate::names::{normalize_name, reads_as_name};
use crate::predicates::Paths;
use crate::project_use::in_name;
use crate::syntax::{
    first_named, is_py, name_of, named_children, string_literal, target_names, text, unwrap_expr,
};
use crate::value_uses::{
    Local, Walk, assigned_local, bindings_in, bound_local, is_function, is_wrapper, iterated_local,
    local_bindings, local_owner, local_uses, unit_occurrences,
};

/// Most levels of callers followed from a function that returns the digest.
const MAX_CALLER_LEVELS: usize = 3;
/// Most call sites read, all levels together.
const MAX_CALL_SITES: usize = 64;
/// Most bindings followed back from a hashed input.
const MAX_INPUT_BINDINGS: usize = 4;
/// Most nodes of one input expression read for names.
const MAX_INPUT_NODES: usize = 256;
/// Most locals of one input expression whose bindings are followed.
const MAX_INPUT_LOCALS: usize = 16;
/// Most steps walked up from the digest before it reaches a statement.
const MAX_FORWARD_STEPS: usize = 64;
/// Most steps walked up from a `return` to its function.
const MAX_RETURN_WALK: usize = 256;
/// Longest text read before a digest for the key it is written under, in bytes.
const MAX_KEY_TEXT: usize = 128;
/// Most parts of a text put together around a digest that are read for a path or an address.
const MAX_TEXT_PARTS: usize = 32;
/// Most top-level statements read to tell a JavaScript module from a classic script.
const MAX_TOP_LEVEL: usize = 10_000;
/// Bytes of source searched for a method's name per step of the work budget.
const BYTES_PER_STEP: usize = 256;

/// What counts as a security use (from the rule's `security_use` requirement).
#[derive(Debug)]
pub(crate) struct SecurityUse {
    /// Normalised names of hashed inputs that read as credentials.
    pub inputs: Regex,
    /// Normalised names of destinations that read as security values.
    pub destinations: Regex,
    /// API paths (or callee text) of constant-time comparisons.
    pub compares: Regex,
    /// API paths (or callee text) of calls that take a key.
    pub keys: Regex,
    /// API paths of calls that pass the digest on, converted.
    pub conversions: Option<Paths>,
    /// Methods whose result holds what the function given to them returns (`map`).
    pub maps: Vec<String>,
    /// API paths (or callee text) of calls that join their arguments to a path.
    pub joins: Option<Regex>,
    /// Those names of `inputs` that are the application's own secret (`SECRET_KEY`).
    pub own_secrets: Option<Regex>,
    /// Normalised names of counters and caches (`RateLimiter`, `cache`).
    pub counters: Option<Regex>,
}

/// How a value relates to the digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Carry {
    /// The value holds the digest's text or bytes (a method of the digest, a concatenation).
    Digest,
    /// The value is a path or an address with the digest's text in it.
    Address,
    /// The value was computed by another call from the digest (`readFile(join(dir, d))`).
    Derived,
}

impl Carry {
    /// Does the value hold the digest's text or bytes?
    fn holds_digest(self) -> bool {
        self != Carry::Derived
    }
}

/// The state of one check.
struct Check<'s, 'q, 't> {
    w: &'s mut Walk<'q, 't>,
    s: &'s SecurityUse,
    /// Call sites read so far.
    sites: usize,
    /// Bound values already read for credential names, by node id: a value is read once
    /// however many locals lead back to it (`s = s + part`).
    inputs_read: HashSet<usize>,
    /// Locals followed as holding the digest itself, by function and name.
    digest_locals: HashSet<(usize, &'t [u8])>,
    /// Calls whose results are followed, by node id, and whether as the digest itself: what an
    /// inline callback returns goes there, and each is followed once.
    results: HashSet<(usize, bool)>,
    /// Calls that map a list of digests with a function written as their argument, by node id:
    /// how many locals away from the digest the list is. The function's result is as near.
    mapped: HashMap<usize, usize>,
    /// Calls of functions that return the value, by node id, and what they return: each is
    /// followed once (a function may call itself, a method one of the same name).
    callers: HashSet<(usize, Carry)>,
    /// The functions whose calls are followed, by node id.
    called: HashSet<usize>,
    /// The digest is used somewhere in a way that serves security if a credential was hashed.
    open_use: bool,
    /// Those of `callers` whose digest has such a use.
    open_calls: Vec<Node<'t>>,
    /// The application's own secret is among the hashed inputs.
    salted: bool,
    /// The digest is a key of a counter or a cache somewhere.
    counts: bool,
    /// The digest is used in some other way somewhere.
    used: bool,
    /// The functions the digest is returned from, or that hand it their own parameters, and that
    /// code in other files can call.
    returned_by: BTreeSet<String>,
}

/// What the check of a hashing call finds.
pub(crate) enum Found {
    /// A security use of the digest, or a way for it to reach code this check cannot see. A
    /// work bound also answers so ([`Walk::bounded`] tells).
    Use,
    /// Every use of the digest, and none serves security.
    NoUse,
    /// No use in this unit serves security, but code in other files can call functions of these
    /// names, which return the digest or hand the function that does their own parameters.
    NoUseHere(Vec<String>),
}

/// How a function can be called.
struct Callable<'t> {
    function: Node<'t>,
    /// Its name, where it is defined.
    name: Node<'t>,
    /// It is called through an object (`store.digest_of(text)`).
    method: bool,
    /// Code in other files can call it too.
    elsewhere: bool,
}

/// What a word that spells the name of a method does with it.
enum Member<'t> {
    /// This call calls it.
    Called(Node<'t>),
    /// It is read without a call (`key=self.digest_of`).
    HandedOn,
    /// It is no reference to the method.
    Other,
}

/// Find a security use of the digest of the hashing call `call`.
pub(crate) fn check<'t>(w: &mut Walk<'_, 't>, call: Node<'t>, s: &SecurityUse) -> Found {
    let call = unwrap_expr(call);
    let mut c = Check {
        w,
        s,
        sites: 0,
        inputs_read: HashSet::new(),
        digest_locals: HashSet::new(),
        results: HashSet::new(),
        mapped: HashMap::new(),
        callers: HashSet::new(),
        called: HashSet::new(),
        open_use: false,
        open_calls: Vec::new(),
        salted: false,
        counts: false,
        used: false,
        returned_by: BTreeSet::new(),
    };
    if c.args_named(call) || c.forward(call, Carry::Digest, 0, 0) || c.w.bounded() {
        return Found::Use;
    }
    let only_counts = c.counts && !c.used;
    if !only_counts && (c.salted || c.computed_for_security(call)) {
        return Found::Use;
    }
    if c.returned_by.is_empty() {
        Found::NoUse
    } else if c.hashes_unseen_text() || c.w.bounded() {
        Found::Use
    } else {
        Found::NoUseHere(c.returned_by.into_iter().collect())
    }
}

/// Is the byte `byte` among those of `range`?
fn spells(src: &[u8], range: std::ops::Range<usize>, byte: u8) -> bool {
    src.get(range).is_some_and(|text| text.contains(&byte))
}

/// Is this node text a program can read: a string, or what stands outside the script of a
/// component (its template), which only the root node covers?
fn is_text(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "string" | "string_content" | "string_fragment" | "template_string"
    ) || node.parent().is_none()
}

impl<'t> Check<'_, '_, 't> {
    fn src(&self) -> &'t [u8] {
        self.w.src()
    }

    /// Does this name read as a security destination?
    fn destination(&self, name: &str) -> bool {
        self.s.destinations.is_match(&normalize_name(name))
    }

    /// Is the hashing call written in a function named like a security destination
    /// (`set_password`, `authenticate`)? The function is the innermost one around it that has a
    /// name; callbacks have none.
    fn computed_for_security(&mut self, call: Node<'t>) -> bool {
        let mut cur = call;
        for _ in 0..MAX_RETURN_WALK {
            let Some(p) = self.w.parent(cur) else {
                return false;
            };
            if is_function(p.kind()) {
                let names = self.function_names(p);
                if !names.is_empty() {
                    return names.iter().any(|n| self.destination(n));
                }
            }
            cur = p;
        }
        self.w.hit_bound();
        true
    }

    /// Does the text written right before the value `node` name a security destination
    /// (`"&sign=" + digest`, `` `?token=${digest}` ``, `"password = '" + digest`)? `parent` is
    /// the concatenation (or `%` formatting), the substitution of a template or the
    /// interpolation of an f-string that holds it.
    fn follows_security_key(&self, parent: Node<'t>, node: Node<'t>) -> bool {
        self.key_before(parent, node)
            .is_some_and(|key| self.destination(&key))
    }

    /// The key the text right before the value `node` in `parent` gives it, as
    /// [`Check::follows_security_key`] reads it (`v` in `"/app.js?v=" + digest`).
    fn key_before(&self, parent: Node<'t>, node: Node<'t>) -> Option<String> {
        let src = self.src();
        let raw = match parent.kind() {
            "template_substitution" | "interpolation" => {
                let whole = self.w.parent(parent)?;
                src.get(whole.start_byte()..parent.start_byte())
            }
            _ => {
                let mut before = parent.child_by_field_name("left")?;
                if before.id() == node.id() {
                    return None;
                }
                // `a + "&sign=" + digest` nests to the left: the last operand comes before.
                while let Some(last) =
                    matches!(before.kind(), "binary_expression" | "binary_operator")
                        .then(|| before.child_by_field_name("right"))
                        .flatten()
                {
                    before = last;
                }
                if !matches!(before.kind(), "string" | "template_string") {
                    return None;
                }
                // Without its closing quote.
                src.get(before.start_byte()..before.end_byte().saturating_sub(1))
            }
        };
        let raw = raw.unwrap_or_default();
        let tail = String::from_utf8_lossy(&raw[raw.len().saturating_sub(MAX_KEY_TEXT)..]);
        let quotes = ['\'', '"', '\\', '`'];
        let tail = tail.trim_end_matches(quotes);
        // `"sign=%s" % digest` holds its place in the text.
        let tail = tail.strip_suffix("%s").unwrap_or(tail);
        let tail = tail.trim_end_matches(quotes).trim_end();
        let tail = tail.strip_suffix(['=', ':'])?;
        let tail = tail.trim_end().trim_end_matches(quotes);
        let name = tail
            .rsplit(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-')))
            .next()
            .unwrap_or_default();
        (!name.is_empty()).then(|| name.to_string())
    }

    /// The name a call is given as a plain string argument: the key it looks up or stores a
    /// value under (`form.get("password")`, `os.getenv("APP_SECRET")`, `store.set("token", v)`),
    /// or the id of a page element (`$("#password")`).
    fn key(&self, argument: Node<'t>) -> Option<String> {
        if !matches!(argument.kind(), "string" | "template_string") {
            return None;
        }
        string_literal(argument, self.src(), self.w.lang())
            .map(|s| s.value)
            .filter(|v| reads_as_name(v.strip_prefix('#').unwrap_or(v)))
    }

    /// Does the value `node` the digest is tested against read as a credential or a security
    /// value? Its name is its own (`user.password`, `row["password"]`); a call has its callee's
    /// (`user.get_password()`) and the key it looks up first (`user.get("password")`). A literal
    /// has no name: its text is a value, not a label.
    fn security_named(&self, node: Node<'t>) -> bool {
        let src = self.src();
        let lang = self.w.lang();
        let node = unwrap_expr(node);
        let names = match node.kind() {
            "call" | "call_expression" => {
                let callee = node
                    .child_by_field_name("function")
                    .and_then(|f| name_of(f, src, lang));
                let key = node
                    .child_by_field_name("arguments")
                    .and_then(first_named)
                    .and_then(|first| self.key(first));
                [callee, key]
            }
            "string" | "template_string" | "concatenated_string" => [None, None],
            _ => [name_of(node, src, lang), None],
        };
        names.iter().flatten().any(|n| {
            let n = normalize_name(n);
            self.s.destinations.is_match(&n) || self.s.inputs.is_match(&n)
        })
    }

    /// The value `cur` is an operand of the Python comparison `cmp`: evidence when every
    /// operator tests equality or membership and another operand reads as a credential or a
    /// security value.
    fn compared_py(&self, cmp: Node<'t>, cur: Node<'t>) -> bool {
        let src = self.src();
        let mut others = Vec::new();
        let mut cursor = cmp.walk();
        for child in cmp.children(&mut cursor) {
            if child.is_named() {
                if child.id() != cur.id() {
                    others.push(child);
                }
                continue;
            }
            let raw = text(child, src);
            let op = raw.split_whitespace().collect::<Vec<_>>().join(" ");
            // `not in` may come as one token or as `not` and `in`.
            if !matches!(op.as_str(), "==" | "!=" | "in" | "not in" | "not") {
                return false;
            }
        }
        others.into_iter().any(|o| self.security_named(o))
    }

    /// The container of a Python membership test of `cur` (`digest in seen`); None for any other
    /// comparison.
    fn member_test(&self, cmp: Node<'t>, cur: Node<'t>) -> Option<Node<'t>> {
        let operands = named_children(cmp);
        let [left, right] = operands.as_slice() else {
            return None;
        };
        let mut cursor = cmp.walk();
        let member = cmp
            .children(&mut cursor)
            .filter(|c| !c.is_named())
            .all(|op| matches!(text(op, self.src()).as_ref(), "in" | "not in" | "not"));
        (member && left.id() == cur.id()).then_some(*right)
    }

    /// The answer when the value leaves for code the check cannot see.
    fn leaves(&self, carry: Carry) -> bool {
        carry.holds_digest()
    }

    /// Note a use of the value other than as a key of a counter or a cache.
    fn note_use(&mut self, carry: Carry) {
        self.used |= carry.holds_digest();
        self.open_use |= carry == Carry::Digest;
    }

    // -----------------------------------------------------------------------------------------
    // Counters and caches

    /// Note that the value is looked up in `container`, when that is known.
    fn note_lookup(&mut self, container: Option<Node<'t>>, carry: Carry) {
        if carry.holds_digest() && container.is_some_and(|c| self.names_counter(c)) {
            self.counts = true;
        } else {
            self.note_use(carry);
        }
    }

    /// Is `node`, a callee or a container, a counter or a cache by a name of its own or of what
    /// it is reached through (`cache.get`, `Counter.objects.get_or_create`,
    /// `caches["pages"]`)?
    fn names_counter(&mut self, node: Node<'t>) -> bool {
        let Some(counters) = &self.s.counters else {
            return false;
        };
        let (src, lang) = (self.w.src(), self.w.lang());
        let mut cur = unwrap_expr(node);
        for _ in 0..MAX_FORWARD_STEPS {
            if name_of(cur, src, lang).is_some_and(|n| counters.is_match(&normalize_name(&n))) {
                return true;
            }
            let reached_through = match cur.kind() {
                "attribute" | "member_expression" | "subscript_expression" => "object",
                "subscript" => "value",
                "call" | "call_expression" => "function",
                _ => return false,
            };
            let Some(next) = cur.child_by_field_name(reached_through) else {
                return false;
            };
            cur = unwrap_expr(next);
        }
        self.w.hit_bound()
    }

    /// Is the argument `value` of `call` the key a counter or a cache is asked for: the first
    /// argument, or the one named `key`, of a call on something named like one?
    fn counter_key(&mut self, call: Node<'t>, value: Node<'t>) -> bool {
        let is_key = if value.kind() == "keyword_argument" {
            name_of(value, self.w.src(), self.w.lang()).is_some_and(|n| n == "key")
        } else {
            call.child_by_field_name("arguments")
                .and_then(first_named)
                .is_some_and(|first| first.id() == value.id())
        };
        is_key
            && call
                .child_by_field_name("function")
                .is_some_and(|callee| self.names_counter(callee))
    }

    // -----------------------------------------------------------------------------------------
    // Inputs

    /// Does an argument of `call` read as a credential?
    fn args_named(&mut self, call: Node<'t>) -> bool {
        let Some(args) = call.child_by_field_name("arguments") else {
            return false;
        };
        for a in named_children(args) {
            if self.input_named(a, 0) {
                return true;
            }
        }
        false
    }

    /// Does a name in the expression `node`, or in a value bound to a local it reads (`hops`
    /// bindings back so far), read as a credential? Names are the variables, members and keys
    /// it reads, a key being a subscript (`form["password"]`) or the first argument of a call
    /// inside it (`form.get("password")`).
    fn input_named(&mut self, node: Node<'t>, hops: usize) -> bool {
        let src = self.src();
        let lang = self.w.lang();
        let mut stack = vec![node];
        let mut locals = Vec::new();
        let mut visited = 0usize;
        while let Some(n) = stack.pop() {
            visited += 1;
            if visited > MAX_INPUT_NODES || !self.w.spend(1) {
                self.w.hit_bound();
                return true;
            }
            let name = match n.kind() {
                "identifier"
                | "property_identifier"
                | "shorthand_property_identifier"
                | "private_property_identifier" => Some(text(n, src).into_owned()),
                "string" | "template_string" => match self.w.parent(n) {
                    Some(p) if matches!(p.kind(), "subscript" | "subscript_expression") => {
                        string_literal(n, src, lang).map(|s| s.value)
                    }
                    Some(p)
                        if n.id() != node.id()
                            && matches!(p.kind(), "argument_list" | "arguments")
                            && first_named(p).is_some_and(|a| a.id() == n.id()) =>
                    {
                        self.key(n)
                    }
                    _ => None,
                },
                _ => None,
            };
            if let Some(name) = name {
                let word = normalize_name(&name);
                if self.s.inputs.is_match(&word) {
                    let own = |r: &Regex| r.is_match(&word);
                    if !self.s.own_secrets.as_ref().is_some_and(own) {
                        return true;
                    }
                    self.salted = true;
                }
                // A local read twice (`self.a + self.b`) is followed once.
                let same = |l: &Node<'t>| src.get(l.byte_range()) == src.get(n.byte_range());
                if n.kind() == "identifier" && !self.names_member(n) && !locals.iter().any(same) {
                    if locals.len() >= MAX_INPUT_LOCALS {
                        self.w.hit_bound();
                        return true;
                    }
                    locals.push(n);
                }
            }
            stack.extend(named_children(n));
        }
        for local in locals {
            let Some(mut values) = local_bindings(self.w, local) else {
                continue;
            };
            // Each value is read once, as close to the call as it is bound: a local built up
            // over several statements (`name = name.strip()`) reads the ones before it.
            values.retain(|v| self.inputs_read.insert(v.id()));
            if values.is_empty() {
                continue;
            }
            if hops >= MAX_INPUT_BINDINGS {
                self.w.hit_bound();
                return true;
            }
            if values.into_iter().any(|v| self.input_named(v, hops + 1)) {
                return true;
            }
        }
        false
    }

    /// Is this identifier a member or keyword name rather than a variable?
    fn names_member(&self, ident: Node<'t>) -> bool {
        let Some(parent) = self.w.parent(ident) else {
            return false;
        };
        let holds = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|c| c.id() == ident.id())
        };
        (parent.kind() == "attribute" && holds("attribute"))
            || (parent.kind() == "keyword_argument" && holds("name"))
    }

    // -----------------------------------------------------------------------------------------
    // Where the digest goes

    /// Follow the value `node` up its expression. True when a security use is seen or the
    /// value leaves for code the check cannot see.
    fn forward(&mut self, node: Node<'t>, carry: Carry, hops: usize, level: usize) -> bool {
        let py = self.w.py();
        let src = self.src();
        let lang = self.w.lang();
        let mut cur = node;
        let mut carry = carry;
        for _ in 0..MAX_FORWARD_STEPS {
            if !self.w.spend(1) {
                return true;
            }
            let Some(parent) = self.w.parent(cur) else {
                return self.leaves(carry);
            };
            let holds = |field: &str| {
                parent
                    .child_by_field_name(field)
                    .is_some_and(|c| c.id() == cur.id())
            };
            match parent.kind() {
                k if is_wrapper(k) => {}
                // A method of the value: `.digest("hex")`, `.update(password)`, `.slice(0, 8)`.
                "attribute" | "member_expression" if holds("object") => {
                    if let Some(call) = self.w.parent(parent).filter(|gp| {
                        matches!(gp.kind(), "call" | "call_expression")
                            && gp
                                .child_by_field_name("function")
                                .is_some_and(|f| f.id() == parent.id())
                    }) {
                        if self.args_named(call) {
                            return true;
                        }
                        if self.maps_inline(call) {
                            // The result holds what the function returns, followed from there.
                            self.mapped.insert(call.id(), hops);
                            return self.given_to_callbacks(call, carry, hops, level);
                        }
                        self.results.insert((call.id(), carry.holds_digest()));
                        if self.given_to_callbacks(call, carry, hops, level) {
                            return true;
                        }
                        cur = call;
                        continue;
                    }
                }
                "subscript" if holds("value") => {}
                "subscript_expression" if holds("object") => {}
                // The value indexes a container (`sessions[digest]`), whose name may say what
                // it holds.
                "subscript" | "subscript_expression" => {
                    let container = parent.child_by_field_name(if py { "value" } else { "object" });
                    self.note_lookup(container, carry);
                    return container
                        .and_then(|c| name_of(c, src, lang))
                        .is_some_and(|n| self.destination(&n));
                }
                // A condition that only tests the value (or, by a method of it, compares it).
                "if_statement" | "while_statement" | "do_statement" | "assert_statement"
                | "elif_clause" | "switch_statement" | "not_operator" | "unary_expression" => {
                    self.note_use(carry);
                    return false;
                }
                "call" | "call_expression" if holds("function") => {}
                "keyword_argument" if holds("value") => {
                    if name_of(parent, src, lang).is_some_and(|n| self.destination(&n)) {
                        return true;
                    }
                }
                "argument_list" | "arguments" | "call"
                    if parent.kind() != "call" || holds("arguments") =>
                {
                    // A generator that is a call's only argument stands in the call itself.
                    let call = if parent.kind() == "call" {
                        Some(parent)
                    } else {
                        self.w.parent(parent)
                    };
                    let Some(call) = call else {
                        return self.leaves(carry);
                    };
                    if self.takes_securely(call) || self.stored_under_security_key(cur) {
                        return true;
                    }
                    if carry.holds_digest() && self.counter_key(call, cur) {
                        // What is kept under the digest is not computed from it.
                        self.counts = true;
                        return false;
                    }
                    if !self.converts(call) {
                        if carry == Carry::Digest && self.joins_path(call) {
                            carry = Carry::Address;
                        }
                        self.note_use(carry);
                        carry = Carry::Derived;
                    }
                    cur = call;
                    continue;
                }
                "binary_expression" => {
                    let op = parent
                        .child_by_field_name("operator")
                        .map(|o| text(o, src).into_owned())
                        .unwrap_or_default();
                    match op.as_str() {
                        // An equality test against a credential or security value
                        // (`hash !== user.password`) is evidence; against anything else it
                        // only tests the value.
                        "==" | "===" | "!=" | "!==" => {
                            self.note_use(carry);
                            let other = if holds("left") { "right" } else { "left" };
                            return parent
                                .child_by_field_name(other)
                                .is_some_and(|o| self.security_named(o));
                        }
                        // `digest in tokens`: the container on the right may say what it holds.
                        "in" => {
                            let container = parent.child_by_field_name("right");
                            self.note_lookup(container.filter(|_| holds("left")), carry);
                            return holds("left")
                                && parent
                                    .child_by_field_name("right")
                                    .is_some_and(|o| self.security_named(o));
                        }
                        "<" | ">" | "<=" | ">=" | "instanceof" => {
                            self.note_use(carry);
                            return false;
                        }
                        "+" if self.follows_security_key(parent, cur) => return true,
                        _ => carry = self.placed_in(parent, cur, carry),
                    }
                }
                "binary_operator" if self.follows_security_key(parent, cur) => return true,
                "binary_operator" => carry = self.placed_in(parent, cur, carry),
                "boolean_operator" => {}
                "comparison_operator" => {
                    self.note_lookup(self.member_test(parent, cur), carry);
                    return self.compared_py(parent, cur);
                }
                "template_substitution" | "interpolation"
                    if self.follows_security_key(parent, cur) =>
                {
                    return true;
                }
                "template_substitution" | "interpolation" => {
                    carry = self.placed_in(parent, cur, carry);
                }
                "template_string" | "string" | "concatenated_string" => {}
                "ternary_expression" | "conditional_expression" => {
                    let condition = if py {
                        // `a if c else b`: the condition is the second operand.
                        named_children(parent)
                            .get(1)
                            .is_some_and(|c| c.id() == cur.id())
                    } else {
                        holds("condition")
                    };
                    if condition {
                        self.note_use(carry);
                        return false;
                    }
                }
                "pair" => {
                    self.note_use(carry);
                    if !holds("value") {
                        return false;
                    }
                    if name_of(parent, src, lang).is_some_and(|n| self.destination(&n)) {
                        return true;
                    }
                }
                "object"
                | "array"
                | "list"
                | "tuple"
                | "set"
                | "dictionary"
                | "spread_element"
                | "list_splat"
                | "expression_list"
                | "sequence_expression" => self.note_use(carry),
                // The elements of a comprehension are those of the collection it builds.
                "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension"
                | "generator_expression"
                    if holds("body") =>
                {
                    self.note_use(carry);
                }
                "return_statement" => return self.returned(parent, carry, hops, level),
                "arrow_function" | "lambda" if holds("body") => {
                    return self.returned_from(parent, carry, hops, level);
                }
                "yield" | "yield_expression" => return self.leaves(carry),
                "expression_statement" => return false,
                _ => {
                    let local =
                        bound_local(self.w, parent, cur).or_else(|| iterated_local(parent, cur));
                    if let Some(local) = local {
                        return self.bound(local, carry, hops, level);
                    }
                    let Some(local) = assigned_local(self.w, parent, cur) else {
                        return self.stored(parent, cur, carry);
                    };
                    if self.bound(local, carry, hops, level) {
                        return true;
                    }
                    // The assignment is itself an expression with the value.
                }
            }
            cur = parent;
        }
        self.w.hit_bound();
        true
    }

    /// Is `call` (a call or `new` taking the value as an argument) a security use: a
    /// constant-time comparison, a call that takes a key, or a function named like a security
    /// destination?
    fn takes_securely(&mut self, call: Node<'t>) -> bool {
        let Some(callee) = call
            .child_by_field_name("function")
            .or_else(|| call.child_by_field_name("constructor"))
        else {
            return false;
        };
        if self.names_call(callee, &self.s.compares) || self.names_call(callee, &self.s.keys) {
            return true;
        }
        name_of(callee, self.src(), self.w.lang()).is_some_and(|n| self.destination(&n))
    }

    /// Does the pattern `calls` match the text of `callee`, or the API path it stands for?
    fn names_call(&self, callee: Node<'t>, calls: &Regex) -> bool {
        let raw: String = text(callee, self.src())
            .chars()
            .filter(|c| !c.is_whitespace())
            .take(256)
            .collect();
        calls.is_match(&raw)
            || self
                .w
                .unit()
                .resolve(callee)
                .is_some_and(|r| calls.is_match(&r.path))
    }

    /// Does `call` join its arguments to a path (`os.path.join(ROOT, digest)`)?
    fn joins_path(&self, call: Node<'t>) -> bool {
        self.s.joins.as_ref().is_some_and(|joins| {
            call.child_by_field_name("function")
                .is_some_and(|callee| self.names_call(callee, joins))
        })
    }

    /// What the text that `parent` puts together from the value `node` carries: the digest, in a
    /// path or an address when another part of the text spells a slash (`f"/srv/{digest}.png"`,
    /// `"badges/" + digest`) or Python's `/` joins them (`ROOT / digest`). A digest under a key
    /// of its own (`"/verify?check=" + digest`) is a value the address carries.
    fn placed_in(&mut self, parent: Node<'t>, node: Node<'t>, carry: Carry) -> Carry {
        if carry != Carry::Digest || self.key_before(parent, node).is_some() {
            return carry;
        }
        let address = if matches!(parent.kind(), "template_substitution" | "interpolation") {
            self.w
                .parent(parent)
                .is_some_and(|whole| self.spells_slash(whole))
        } else {
            let operator = parent
                .child_by_field_name("operator")
                .map(|op| text(op, self.src()));
            match operator.as_deref() {
                Some("/") => self.w.py(),
                Some("+" | "%") => ["left", "right"]
                    .iter()
                    .filter_map(|side| parent.child_by_field_name(side))
                    .any(|operand| operand.id() != node.id() && self.spells_slash(operand)),
                _ => false,
            }
        };
        if address { Carry::Address } else { carry }
    }

    /// Does a string in `node`, a string, a template or a concatenation of them, spell a slash
    /// outside the code it holds?
    fn spells_slash(&mut self, node: Node<'t>) -> bool {
        let src = self.src();
        let mut parts = vec![node];
        let mut read = 0usize;
        while let Some(part) = parts.pop() {
            read += 1;
            if read > MAX_TEXT_PARTS {
                return self.w.hit_bound();
            }
            let part = unwrap_expr(part);
            match part.kind() {
                "binary_expression" | "binary_operator" => parts.extend(named_children(part)),
                "string" | "template_string" => {
                    if !self.w.spend(1 + part.byte_range().len() / BYTES_PER_STEP) {
                        return false;
                    }
                    let mut cursor = part.walk();
                    let mut from = part.start_byte();
                    for code in part
                        .named_children(&mut cursor)
                        .filter(|c| matches!(c.kind(), "template_substitution" | "interpolation"))
                    {
                        if spells(src, from..code.start_byte(), b'/') {
                            return true;
                        }
                        from = code.end_byte();
                    }
                    if spells(src, from..part.end_byte(), b'/') {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    /// Is the argument `value` stored under a key named like a security destination, the string
    /// before it (`headers.set("X-Signature", digest)`, `setattr(user, "password", digest)`)?
    fn stored_under_security_key(&self, value: Node<'t>) -> bool {
        let mut before = value.prev_named_sibling();
        while before.is_some_and(|n| n.kind() == "comment") {
            before = before.and_then(|n| n.prev_named_sibling());
        }
        before
            .and_then(|n| self.key(n))
            .is_some_and(|k| self.destination(&k))
    }

    /// Does `call` pass its argument's value on, converted (`Buffer.from(digest)`)?
    fn converts(&self, call: Node<'t>) -> bool {
        let Some(conversions) = &self.s.conversions else {
            return false;
        };
        call.child_by_field_name("function")
            .or_else(|| call.child_by_field_name("constructor"))
            .and_then(|f| self.w.unit().resolve(f))
            .is_some_and(|r| conversions.matches(&r.path))
    }

    /// The value is bound to the local `local` of its function (or of the module).
    fn bound(&mut self, local: Node<'t>, carry: Carry, hops: usize, level: usize) -> bool {
        if self.destination(&text(local, self.src())) {
            return true;
        }
        let known = local_owner(self.w, local).zip(self.src().get(local.byte_range()));
        // False when an earlier value of the local was only computed from the digest.
        let followed_as_digest = known.is_some_and(|k| self.digest_locals.contains(&k));
        if carry.holds_digest() {
            self.digest_locals.extend(known);
        }
        match local_uses(self.w, local, hops) {
            Local::Seen => {
                // Its uses were read for another value of it, which may have been a path.
                self.open_use |= carry == Carry::Digest;
                !followed_as_digest && self.leaves(carry)
            }
            Local::Unknown => self.w.bounded() || self.leaves(carry),
            Local::Uses(uses) => {
                for u in uses {
                    if self.forward(u.node, carry, hops + 1, level) {
                        return true;
                    }
                }
                false
            }
        }
    }

    /// The functions written as arguments of `call`, a method called on the value, are given it
    /// or its parts (`bytes.forEach((b) => { hex += b.toString(16); })`): is a security use seen
    /// where they take it to? What they return goes into the call's result.
    fn given_to_callbacks(
        &mut self,
        call: Node<'t>,
        carry: Carry,
        hops: usize,
        level: usize,
    ) -> bool {
        let Some(args) = call.child_by_field_name("arguments") else {
            return false;
        };
        for f in named_children(args) {
            if !is_function(f.kind()) {
                continue;
            }
            let params = match f.child_by_field_name("parameter") {
                Some(only) => vec![only],
                None => f
                    .child_by_field_name("parameters")
                    .map(named_children)
                    .unwrap_or_default(),
            };
            for param in params {
                let name = param.child_by_field_name("pattern").unwrap_or(param);
                let seen = if name.kind() == "identifier" {
                    self.bound(name, carry, hops, level)
                } else {
                    // Taken apart by a pattern this check does not follow.
                    name.kind() != "comment" && self.leaves(carry)
                };
                if seen {
                    return true;
                }
            }
        }
        false
    }

    /// The call whose result holds what the function `f`, written as its argument, returns: a
    /// method of `maps` (`names.map((n) => digestOf(n))`), or a method called on the digest
    /// itself, whose result the walk follows.
    fn result_of_callback(&self, f: Node<'t>, carry: Carry) -> Option<Node<'t>> {
        let args = self.w.parent(f).filter(|p| p.kind() == "arguments")?;
        let call = self.w.parent(args)?;
        if self.results.contains(&(call.id(), carry.holds_digest())) {
            return Some(call);
        }
        self.maps(call).then_some(call)
    }

    /// Is `call` a call of one of the `maps` methods?
    fn maps(&self, call: Node<'t>) -> bool {
        let method = call
            .child_by_field_name("function")
            .filter(|callee| callee.kind() == "member_expression")
            .and_then(|callee| callee.child_by_field_name("property"));
        method.is_some_and(|method| {
            let method = text(method, self.src());
            self.s.maps.iter().any(|m| *m == method.as_ref())
        })
    }

    /// Is `call` a call of one of the `maps` methods with a function written as its first
    /// argument (`keys.map((key) => db.get(key))`)?
    fn maps_inline(&self, call: Node<'t>) -> bool {
        self.maps(call)
            && call
                .child_by_field_name("arguments")
                .and_then(first_named)
                .is_some_and(|f| is_function(f.kind()))
    }

    /// The value is stored by `parent` some other way: an assignment to an attribute, a key or
    /// a name that may live outside the function, a destructuring, or a use this check does
    /// not know.
    fn stored(&mut self, parent: Node<'t>, cur: Node<'t>, carry: Carry) -> bool {
        let src = self.src();
        let lang = self.w.lang();
        let holds = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|c| c.id() == cur.id())
        };
        let (target_field, value_field) = match parent.kind() {
            "assignment"
            | "augmented_assignment"
            | "assignment_expression"
            | "augmented_assignment_expression" => ("left", "right"),
            "variable_declarator" => ("name", "value"),
            _ => return self.leaves(carry),
        };
        if !holds(value_field) {
            // The value is overwritten here, not used.
            return false;
        }
        self.note_use(carry);
        let Some(target) = parent.child_by_field_name(target_field) else {
            return self.leaves(carry);
        };
        if target_names(target, src, lang)
            .iter()
            .any(|n| self.destination(n))
        {
            return true;
        }
        match target.kind() {
            // A store into an object: its name was the destination.
            "attribute" | "member_expression" => carry.holds_digest() && self.exported(target),
            "subscript" | "subscript_expression" => false,
            // A plain name assigned outside a declaration, or a destructuring: it may be read
            // by code this check does not follow.
            _ => self.leaves(carry),
        }
    }

    /// Is this member target a CommonJS export (`module.exports.x`, `exports.x`)?
    fn exported(&mut self, target: Node<'t>) -> bool {
        let mut cur = target;
        for _ in 0..MAX_FORWARD_STEPS {
            match cur.child_by_field_name("object") {
                Some(o) => cur = o,
                None => {
                    return cur.kind() == "identifier"
                        && matches!(text(cur, self.src()).as_ref(), "module" | "exports");
                }
            }
        }
        self.w.hit_bound();
        true
    }

    // -----------------------------------------------------------------------------------------
    // Returned values

    /// The value is returned by the `return` statement `ret`.
    fn returned(&mut self, ret: Node<'t>, carry: Carry, hops: usize, level: usize) -> bool {
        let mut cur = ret;
        for _ in 0..MAX_RETURN_WALK {
            let Some(p) = self.w.parent(cur) else {
                return self.leaves(carry);
            };
            if is_function(p.kind()) {
                return self.returned_from(p, carry, hops, level);
            }
            cur = p;
        }
        self.w.hit_bound();
        true
    }

    /// The value is returned from the function `f`: its name may be a security destination,
    /// and its callers in the unit decide the rest. A function written as an argument has the
    /// call that takes it instead ([`Check::result_of_callback`]).
    fn returned_from(&mut self, f: Node<'t>, carry: Carry, hops: usize, level: usize) -> bool {
        if let Some(call) = self.result_of_callback(f, carry) {
            let hops = self.mapped.get(&call.id()).copied().unwrap_or(hops);
            if self.results.insert((call.id(), carry.holds_digest())) {
                return self.forward(call, carry, hops, level);
            }
            // The result was followed for another value, which may have been a path.
            self.open_use |= carry == Carry::Digest;
            return false;
        }
        let names = self.function_names(f);
        if names.iter().any(|n| self.destination(n)) {
            return true;
        }
        let Some(callable) = self.callable(f) else {
            return self.leaves(carry);
        };
        if callable.elsewhere && carry == Carry::Derived {
            return false;
        }
        if level >= MAX_CALLER_LEVELS {
            self.w.hit_bound();
            return true;
        }
        let Some((calls, handed_on)) = self.calls_of(&callable) else {
            return true;
        };
        if (handed_on || calls.is_empty()) && self.leaves(carry) {
            return true;
        }
        self.sites += calls.len();
        if self.sites > MAX_CALL_SITES {
            self.w.hit_bound();
            return true;
        }
        self.called.insert(f.id());
        for call in calls {
            if !self.callers.insert((call.id(), carry)) {
                continue;
            }
            let open_elsewhere = std::mem::replace(&mut self.open_use, false);
            if self.args_named(call) || self.forward(call, carry, 0, level + 1) {
                return true;
            }
            if self.open_use {
                self.open_calls.push(call);
            }
            self.open_use |= open_elsewhere;
        }
        if callable.elsewhere {
            let name = text(callable.name, self.src()).into_owned();
            self.returned_by.insert(name);
        }
        false
    }

    // -----------------------------------------------------------------------------------------
    // Text from further out

    /// Do the followed calls whose digest could serve security hash text that may be a
    /// credential, as far as this unit tells: the parameter of a function that is given one
    /// here, or that code out of sight calls? The functions whose parameters they hash and that
    /// other files can call by their name go into `returned_by`.
    fn hashes_unseen_text(&mut self) -> bool {
        let mut texts: Vec<Node<'t>> = std::mem::take(&mut self.open_calls)
            .into_iter()
            .filter_map(|call| call.child_by_field_name("arguments"))
            .collect();
        while let Some(text_read) = texts.pop() {
            let Some(functions) = self.parameters_read(text_read) else {
                return true;
            };
            for f in functions {
                if !self.called.insert(f.id()) {
                    continue;
                }
                if let Some(list) = self.mapped_list(f) {
                    if self.input_named(list, 0) {
                        return true;
                    }
                    texts.push(list);
                    continue;
                }
                let Some(callable) = self.callable(f) else {
                    return true;
                };
                let Some((calls, handed_on)) = self.calls_of(&callable) else {
                    return true;
                };
                self.sites += calls.len();
                if self.sites > MAX_CALL_SITES {
                    self.w.hit_bound();
                    return true;
                }
                if handed_on {
                    return true;
                }
                for call in calls {
                    if self.args_named(call) {
                        return true;
                    }
                    texts.extend(call.child_by_field_name("arguments"));
                }
                if callable.elsewhere {
                    let name = text(callable.name, self.src()).into_owned();
                    self.returned_by.insert(name);
                }
            }
        }
        false
    }

    /// The functions one of whose parameters the expression `node` reads as it is, itself or
    /// through the values of the variables it reads (`raw = value.strip()`). What a parameter
    /// holds under a name (`member.label`, `form["title"]`) has that name, which
    /// [`Check::input_named`] reads. None past a work bound.
    fn parameters_read(&mut self, node: Node<'t>) -> Option<Vec<Node<'t>>> {
        let mut functions: Vec<Node<'t>> = Vec::new();
        let mut values_read: HashSet<usize> = HashSet::new();
        let mut stack = vec![(node, 0usize)];
        let mut visited = 0usize;
        while let Some((n, hops)) = stack.pop() {
            visited += 1;
            if visited > MAX_INPUT_NODES || hops > MAX_INPUT_BINDINGS || !self.w.spend(1) {
                self.w.hit_bound();
                return None;
            }
            stack.extend(named_children(n).into_iter().map(|c| (c, hops)));
            let variable = matches!(n.kind(), "identifier" | "shorthand_property_identifier")
                && !self.names_member(n)
                && !self.named_part_read(n);
            if !variable {
                continue;
            }
            let (function, values) = self.given(n)?;
            if let Some(f) = function
                && !functions.iter().any(|known| known.id() == f.id())
            {
                functions.push(f);
            }
            for value in values {
                if values_read.insert(value.id()) {
                    stack.push((value, hops + 1));
                }
            }
        }
        Some(functions)
    }

    /// Is only what the variable `ident` holds under a name read: a member (`member.label`), a
    /// key (`form["title"]`, `form.get("title")`) or what a method named for it gives
    /// (`member.get_label()`)? Any other method gives its text in another form
    /// (`value.strip()`), except of the object a method belongs to.
    fn named_part_read(&self, ident: Node<'t>) -> bool {
        let src = self.src();
        let Some(parent) = self.w.parent(ident) else {
            return false;
        };
        let holds = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|c| c.id() == ident.id())
        };
        match parent.kind() {
            "subscript" if holds("value") => parent
                .child_by_field_name("subscript")
                .is_some_and(|key| key.kind() == "string"),
            "subscript_expression" if holds("object") => parent
                .child_by_field_name("index")
                .is_some_and(|key| key.kind() == "string"),
            "attribute" | "member_expression" if holds("object") => {
                let Some(call) = self.call_of(parent) else {
                    return true;
                };
                let method = name_of(parent, src, self.w.lang()).unwrap_or_default();
                let keyed = call
                    .child_by_field_name("arguments")
                    .and_then(first_named)
                    .is_some_and(|first| self.key(first).is_some());
                let own = self.w.py() && matches!(text(ident, src).as_ref(), "self" | "cls");
                own || (method.starts_with("get") && (keyed || method.len() > "get".len()))
            }
            _ => false,
        }
    }

    /// What the variable `ident` stands for where it is read: the function around it whose
    /// parameter it is, and the values it is given there or in a comprehension around it. Both
    /// are missing for a name of the module. None past a work bound.
    fn given(&mut self, ident: Node<'t>) -> Option<(Option<Node<'t>>, Vec<Node<'t>>)> {
        let name = self.src().get(ident.byte_range())?;
        let mut cur = ident;
        while let Some(p) = self.w.parent(cur) {
            if !self.w.spend(1) {
                return None;
            }
            if p.kind().ends_with("_comprehension") || p.kind() == "generator_expression" {
                for clause in named_children(p) {
                    let variable = (clause.kind() == "for_in_clause")
                        .then(|| clause.child_by_field_name("left"))
                        .flatten();
                    if let Some(variable) = variable
                        && self.spells_name(variable, name)?
                    {
                        let list = clause.child_by_field_name("right");
                        return Some((None, list.into_iter().collect()));
                    }
                }
            } else if is_function(p.kind()) {
                let parameters = p
                    .child_by_field_name("parameters")
                    .or_else(|| p.child_by_field_name("parameter"));
                let parameter = match parameters {
                    Some(parameters) => self.spells_name(parameters, name)?,
                    None => false,
                };
                let values = bindings_in(self.w, name, p)?;
                if parameter || !values.is_empty() {
                    return Some((parameter.then_some(p), values));
                }
            }
            cur = p;
        }
        Some((None, Vec::new()))
    }

    /// Is one of the identifiers in `node`, a parameter list or the target of a loop, `name`?
    /// None past a work bound.
    fn spells_name(&mut self, node: Node<'t>, name: &[u8]) -> Option<bool> {
        let mut stack = vec![node];
        while let Some(n) = stack.pop() {
            if !self.w.spend(1) {
                return None;
            }
            let names = matches!(
                n.kind(),
                "identifier" | "shorthand_property_identifier_pattern"
            );
            if names && self.src().get(n.byte_range()) == Some(name) {
                return Some(true);
            }
            stack.extend(named_children(n));
        }
        Some(false)
    }

    /// The list whose elements the function `f` is given, when it is written as the argument of
    /// one of the `maps` methods of that list (`names.map((n) => digestOf(n))`).
    fn mapped_list(&self, f: Node<'t>) -> Option<Node<'t>> {
        let args = self.w.parent(f).filter(|p| p.kind() == "arguments")?;
        let call = self.w.parent(args).filter(|call| self.maps(*call))?;
        call.child_by_field_name("function")?
            .child_by_field_name("object")
    }

    // -----------------------------------------------------------------------------------------
    // Calls

    /// The call whose callee is `callee`, if there is one.
    fn call_of(&self, callee: Node<'t>) -> Option<Node<'t>> {
        self.w.parent(callee).filter(|p| {
            matches!(p.kind(), "call" | "call_expression")
                && p.child_by_field_name("function")
                    .is_some_and(|f| f.id() == callee.id())
        })
    }

    /// The calls of a function in the unit, and whether the unit refers to it in any other way:
    /// what is not a call may hand it on. None past a work bound.
    fn calls_of(&mut self, callable: &Callable<'t>) -> Option<(Vec<Node<'t>>, bool)> {
        let mut calls = Vec::new();
        let mut handed_on = false;
        if !callable.method {
            for o in unit_occurrences(self.w, callable.name, MAX_CALL_SITES)? {
                if o.node.id() == callable.name.id() {
                    continue;
                }
                match self.call_of(o.node) {
                    Some(c) if !o.shorthand => calls.push(c),
                    _ => handed_on = true,
                }
            }
        }
        if !callable.method && !callable.elsewhere {
            return Some((calls, handed_on));
        }
        let own = callable.function.byte_range();
        for place in self.places_of(callable.name)? {
            if is_text(place) {
                // A string may say which function to call (`"app.digests.digest_of"`).
                handed_on |= !own.contains(&place.start_byte());
            } else if callable.method {
                match self.member_called(place) {
                    Member::Called(call) => calls.push(call),
                    Member::HandedOn => handed_on = true,
                    Member::Other => {}
                }
            }
        }
        Some((calls, handed_on))
    }

    /// The places where the text of the unit holds the name `name` as a word, in order: the
    /// smallest node around each, which is larger than the name in a string. Comments are left
    /// out. None past a work bound. The text is read once, word by word, however long the name
    /// is.
    fn places_of(&mut self, name: Node<'t>) -> Option<Vec<Node<'t>>> {
        let src = self.src();
        let word = src.get(name.byte_range()).filter(|w| !w.is_empty())?;
        // The mark of a private name (`#digestOf`) stands before the word.
        let (private, word) = match word.strip_prefix(b"#") {
            Some(bare) => (true, bare),
            None => (false, word),
        };
        if !self.w.spend(1 + src.len() / BYTES_PER_STEP) {
            return None;
        }
        let root = self.w.unit().parsed.root();
        let mut places = Vec::new();
        let mut next = 0usize;
        for found in src.split(|&b| !in_name(b)) {
            let mut start = next;
            let end = start + found.len();
            next = end + 1;
            if found != word {
                continue;
            }
            if private {
                start = match start.checked_sub(1) {
                    Some(mark) if src.get(mark) == Some(&b'#') => mark,
                    _ => continue,
                };
            }
            let around = root.descendant_for_byte_range(start, end).unwrap_or(root);
            if around.kind() == "comment" {
                continue;
            }
            places.push(around);
            if places.len() > MAX_CALL_SITES {
                self.w.hit_bound();
                return None;
            }
        }
        Some(places)
    }

    /// What `place`, a word that spells the name of a method, does with that method, whatever
    /// object it is reached through.
    fn member_called(&mut self, place: Node<'t>) -> Member<'t> {
        let Some(parent) = self.w.parent(place) else {
            return Member::Other;
        };
        let holds = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|c| c.id() == place.id())
        };
        match (place.kind(), parent.kind()) {
            (_, "attribute") if !holds("attribute") => Member::Other,
            (_, "member_expression") if !holds("property") => Member::Other,
            (_, "attribute" | "member_expression") => match self.call_of(parent) {
                Some(call) => Member::Called(call),
                None => Member::HandedOn,
            },
            ("shorthand_property_identifier_pattern", _) => Member::HandedOn,
            (_, "pair_pattern") if holds("key") => Member::HandedOn,
            // A plain name is a variable of its own, except in a class body, where it is the
            // method; the name of a definition or of a keyword is no reference.
            ("identifier", kind)
                if kind != "keyword_argument"
                    && !(kind == "function_definition" && holds("name"))
                    && self.in_class_body(place) =>
            {
                Member::HandedOn
            }
            _ => Member::Other,
        }
    }

    /// Is a class the innermost scope around `node`?
    fn in_class_body(&mut self, node: Node<'t>) -> bool {
        let mut cur = node;
        for _ in 0..MAX_RETURN_WALK {
            let Some(p) = self.w.parent(cur) else {
                return false;
            };
            if is_function(p.kind()) {
                return false;
            }
            if matches!(p.kind(), "class_definition" | "class_body") {
                return true;
            }
            cur = p;
        }
        self.w.hit_bound();
        true
    }

    /// The names of the function `f`: its own name and the name it is bound to.
    fn function_names(&self, f: Node<'t>) -> Vec<String> {
        let src = self.src();
        let lang = self.w.lang();
        let mut out = Vec::new();
        if let Some(n) = f
            .child_by_field_name("name")
            .and_then(|n| name_of(n, src, lang))
        {
            out.push(n);
        }
        if let Some(p) = self.w.parent(f) {
            let holds = |field: &str| {
                p.child_by_field_name(field)
                    .is_some_and(|c| c.id() == f.id())
            };
            match p.kind() {
                "variable_declarator" if holds("value") => {
                    out.extend(
                        p.child_by_field_name("name")
                            .and_then(|n| name_of(n, src, lang)),
                    );
                }
                "pair" if holds("value") => out.extend(name_of(p, src, lang)),
                "assignment" | "assignment_expression" if holds("right") => {
                    if let Some(t) = p.child_by_field_name("left") {
                        out.extend(target_names(t, src, lang));
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// How `f` is called, when every call goes by its name. In this unit alone: a JavaScript
    /// function of a module, declared or bound to a `const`, `let` or `var` and not exported, a
    /// private method, a Python function defined inside another function. Also from other files:
    /// a JavaScript function exported by its own name, a Python function at module level, a
    /// method. None for anything that code out of sight may call without its name (a decorated
    /// function, an accessor, a constructor, a special method, a method its base class may
    /// call) and for a function that goes by another name elsewhere.
    fn callable(&mut self, f: Node<'t>) -> Option<Callable<'t>> {
        let parent = self.w.parent(f)?;
        if is_py(self.w.lang()) {
            return self.callable_py(f, parent);
        }
        if !self.js_module() {
            return None;
        }
        if f.kind() == "method_definition" {
            let name = f.child_by_field_name("name")?;
            let mut cursor = f.walk();
            let accessor = f
                .children(&mut cursor)
                .any(|c| matches!(c.kind(), "get" | "set"));
            let private = name.kind() == "private_property_identifier";
            let named = private || name.kind() == "property_identifier";
            let constructor = text(name, self.src()) == "constructor";
            let class = self
                .w
                .parent(parent)
                .filter(|_| parent.kind() == "class_body")?;
            let derived = named_children(class)
                .iter()
                .any(|c| c.kind() == "class_heritage");
            let plain = named && !accessor && !constructor;
            return (plain && !derived && !self.decorated_js(f)).then_some(Callable {
                function: f,
                name,
                method: true,
                elsewhere: !private,
            });
        }
        let (name, declaration) = match f.kind() {
            "function_declaration" | "generator_function_declaration" => {
                (f.child_by_field_name("name")?, f)
            }
            "arrow_function" | "function_expression" | "function" | "generator_function" => {
                if parent.kind() != "variable_declarator"
                    || parent.child_by_field_name("value")?.id() != f.id()
                {
                    return None;
                }
                (parent.child_by_field_name("name")?, self.w.parent(parent)?)
            }
            _ => return None,
        };
        if name.kind() != "identifier" {
            return None;
        }
        let export = self
            .w
            .parent(declaration)
            .filter(|p| p.kind() == "export_statement");
        if let Some(export) = export {
            // Each importing file gives a default export a name of its own.
            let mut cursor = export.walk();
            if export.children(&mut cursor).any(|c| c.kind() == "default") {
                return None;
            }
        }
        Some(Callable {
            function: f,
            name,
            method: false,
            elsewhere: export.is_some(),
        })
    }

    /// Has the JavaScript method `f` a decorator? It is a child of the method, or stands before
    /// it in the class body.
    fn decorated_js(&self, f: Node<'t>) -> bool {
        let mut before = f.prev_named_sibling();
        while before.is_some_and(|b| b.kind() == "comment") {
            before = before.and_then(|b| b.prev_named_sibling());
        }
        before
            .into_iter()
            .chain(named_children(f))
            .any(|n| n.kind() == "decorator")
    }

    /// [`Check::callable`] of a Python function, whose parent is `parent`.
    fn callable_py(&mut self, f: Node<'t>, parent: Node<'t>) -> Option<Callable<'t>> {
        if f.kind() != "function_definition" {
            return None;
        }
        let name = f
            .child_by_field_name("name")
            .filter(|n| n.kind() == "identifier")?;
        let decorated = parent.kind() == "decorated_definition";
        let mut cur = parent;
        for _ in 0..MAX_RETURN_WALK {
            match cur.kind() {
                "function_definition" | "lambda" | "module" => {
                    return (!decorated).then_some(Callable {
                        function: f,
                        name,
                        method: false,
                        elsewhere: cur.kind() == "module",
                    });
                }
                "class_definition" => {
                    let word = text(name, self.src());
                    let special = word.starts_with("__") && word.ends_with("__");
                    let plain = !decorated || self.binding_decorators_only(parent);
                    let derived = cur
                        .child_by_field_name("superclasses")
                        .is_some_and(|bases| {
                            named_children(bases)
                                .into_iter()
                                .any(|base| text(base, self.src()) != "object")
                        });
                    return (plain && !special && !derived).then_some(Callable {
                        function: f,
                        name,
                        method: true,
                        elsewhere: true,
                    });
                }
                _ => {}
            }
            cur = self.w.parent(cur)?;
        }
        self.w.hit_bound();
        None
    }

    /// Are `staticmethod` and `classmethod` the only decorators of this definition? They change
    /// what a method is called on, not who calls it.
    fn binding_decorators_only(&self, definition: Node<'t>) -> bool {
        named_children(definition)
            .into_iter()
            .filter(|c| c.kind() == "decorator")
            .all(|d| {
                first_named(d).is_some_and(|n| {
                    matches!(text(n, self.src()).as_ref(), "staticmethod" | "classmethod")
                })
            })
    }

    /// Is this JavaScript unit a module (CommonJS or ECMAScript) rather than a classic script,
    /// whose top-level functions are globals any other script can call?
    fn js_module(&mut self) -> bool {
        let unit = self.w.unit();
        if !unit.index().modules.is_empty() {
            return true;
        }
        let names = unit.names();
        if ["require", "module", "exports"]
            .iter()
            .any(|n| names.has(n.as_bytes()))
        {
            return true;
        }
        let root = unit.parsed.root();
        let mut cursor = root.walk();
        for (i, child) in root.named_children(&mut cursor).enumerate() {
            if i >= MAX_TOP_LEVEL {
                // Read as a classic script, whose functions any other script can call: the
                // match is kept.
                self.w.hit_bound();
                return false;
            }
            if matches!(child.kind(), "import_statement" | "export_statement") {
                return true;
            }
        }
        false
    }
}
