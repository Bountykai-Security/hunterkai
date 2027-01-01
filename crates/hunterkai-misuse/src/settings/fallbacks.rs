//! A text in the code that takes the place of a secret nobody has set (`published_fallback`).
//!
//! `const secret = process.env.JWT_SECRET || "secret"` starts without the variable, says nothing
//! about it, and signs with a text that everybody who can read the code knows. The question about
//! such a text has three steps:
//!
//! 1. **The form** ([`place`]): the text stands where the code reads a setting of the environment
//!    and finds none, behind `||`, `??` or `or`, as a default of a reading call, of a destructured
//!    variable or of a field of a settings class or schema, or in the branch for a missing value.
//! 2. **The weakness** ([`Weakness`]): the text is a key, or opens the application itself: then
//!    every text counts, an ordinary word above all. A credential for another service counts only
//!    when it reads as a generated one: `postgres` is what a local database is set up with.
//! 3. **What stands against it** ([`Standing`]): the code reaches the text only outside
//!    production, ends the program rather than run with it, or belongs to settings for
//!    development, or what the text opens does not show. The finding is then held at Plausible
//!    and says so.
//!
//! Every name, word and function that matters is rule data ([`Fallbacks`]); this module knows
//! grammar node kinds, and [`refused`] the built-in methods a check is written with. A question
//! that hits a work bound says so, and the answer is then the one that keeps the finding.

mod reached;
mod refused;

use std::collections::BTreeMap;
use std::ops::Range;

use hunterkai_parse::Node;
use rustc_hash::FxHashSet;

pub(crate) use self::refused::Checks;
use self::refused::{Known, Refusal};
use super::elsewhere::speaks_of_settings;
use super::eval::{Counting, Eval, World};
use super::{
    Condition, Configuration, NamedSetting, SettingNames, conditions_around, nearest_condition,
    shown_name,
};
use crate::Hit;
use crate::bindings::{
    MAX_BINDING_POSITIONS, bindings_of, class_around, function_around, module_reads_of, reads_of,
};
use crate::catalog::{Body, Rule};
use crate::index::DefKind;
use crate::lazy_regex::Regex;
use crate::names::normalize_name;
use crate::predicates::{NameTest, Paths};
use crate::same_decision::Also;
use crate::secrets::{Check, SecretFilter};
use crate::syntax::{
    ArgFound, arg_at, first_named, name_of, named_children, string_literal, text, unwrap_expr,
};
use crate::text::SecretRange;
use crate::value_uses::{
    Occurrence, Walk, binding_positions, is_function, is_wrapper, module_constant, occurrences_of,
};

/// Most steps climbed from a value to what is made of it, and most steps down into the expression
/// that is read as the setting a text stands in for.
const MAX_CLIMB: usize = 24;
/// Most uses of one variable read.
const MAX_USES: usize = 64;
/// Variables followed one after the other (`const key = Buffer.from(secret)`).
const MAX_HOPS: usize = 2;
/// Most nodes of a condition searched for a name.
const MAX_TEST_NODES: usize = 256;
/// Shortest generated value. A shorter one is as often a word with a number (`harvest2024`).
const MIN_GENERATED: usize = 12;
/// Bytes of source text read for one unit of work.
const TEXT_PER_WORK: usize = 64;
/// The nodes that name a variable or a member.
const NAMES: [&str; 3] = [
    "identifier",
    "property_identifier",
    "shorthand_property_identifier",
];
/// Those, and the texts that may name an entry of the environment.
const NAMES_AND_TEXTS: [&str; 4] = [NAMES[0], NAMES[1], NAMES[2], "string"];

/// What a rule asks about a text that takes the place of a setting.
#[derive(Debug)]
pub(crate) struct Fallbacks {
    /// Names that hold a secret.
    pub names: NameTest,
    /// Names, as written, of settings that a build puts into the pages everybody loads.
    pub public: Regex,
    /// Names of the keys an application signs or encrypts its own values with.
    pub own_keys: NameTest,
    /// Names of the variables and entries that such a key is given to.
    pub key_holders: Regex,
    /// Names, as written, under which a framework takes such a key.
    pub key_targets: Regex,
    /// Names of what opens the application itself.
    pub own_access: NameTest,
    /// Names of what another party hands out.
    pub issued: Regex,
    /// Names that a key may have, and something that is no key of the application too.
    pub unclear_keys: Vec<UnclearKey>,
    /// Entries and variables that hold what a key or a cookie is called.
    pub key_labels: Regex,
    /// Entries beside a password that say it opens another service (`database`).
    pub connection: Regex,
    /// Entries beside a password that hold an address: of another service, or of the application
    /// itself (`port`).
    pub address: Regex,
    /// Calls that take a key, and the names of the key among their arguments.
    pub key_calls: Vec<KeyCalls>,
    pub key_arguments: Regex,
    /// Calls that take a key in an object with their options, and the names it has there.
    pub key_option_calls: Regex,
    pub key_options: Regex,
    /// Calls that compare in constant time, and those that make an account or hash its password.
    pub access_calls: Vec<Regex>,
    /// Calls that write a message.
    pub log_calls: Regex,
    /// Functions and methods that hand a text on in another form.
    pub conversions: Regex,
    /// API paths of the functions that read a setting by name and take a default.
    pub readers: Option<Paths>,
    /// Base classes whose fields are read from the environment, and the calls that give such a
    /// field its default.
    pub settings_classes: Option<Paths>,
    pub field_calls: Option<Paths>,
    /// Calls that check the environment against a schema they are given.
    pub schema_calls: Option<Paths>,
    /// Functions, as written, that end the program.
    pub exits: Vec<String>,
    /// API paths of the decorators that make a method check the fields of its class whenever an
    /// object of it is made.
    pub validators: Option<Paths>,
    /// Functions that throw an error unless what they are given is as they say.
    pub assertions: Assertions,
    /// Methods that give a schema a check of its own.
    pub schema_checks: SchemaChecks,
    /// Settings, as written, that have exactly this value in production.
    pub in_production: Vec<(String, String)>,
    /// Names that speak of development only beside others that name an environment, or in a
    /// place for settings (`local`).
    pub unclear_places: Regex,
    /// Texts that everybody may know: a public key.
    pub public_texts: Regex,
    /// Words that people write, which a generated value does not hold.
    pub words: Regex,
    /// Forms of values that generators write.
    pub generated: Regex,
}

/// Calls that take a key at one place among their arguments.
#[derive(Debug)]
pub(crate) struct KeyCalls {
    pub calls: Regex,
    /// The position of the key.
    pub at: usize,
}

/// Names that a key may have, and something else too.
#[derive(Debug)]
pub(crate) struct UnclearKey {
    pub names: Regex,
    /// What a file holds, over its text, in which such a name is that of a key.
    pub shown_by: Option<Regex>,
    /// What a file holds, over its text, without which nobody doubts such a name.
    pub doubted_by: Option<Regex>,
}

/// API paths of the functions that throw an error unless their first argument is true, unless
/// their first two are equal, and when they are.
#[derive(Debug)]
pub(crate) struct Assertions {
    pub holds: Option<Paths>,
    pub equal: Option<Paths>,
    pub different: Option<Paths>,
}

/// Methods of a schema, as written, whose function says whether what was read is right, those
/// whose function reports what is wrong, and the methods it does that with.
#[derive(Debug)]
pub(crate) struct SchemaChecks {
    pub answers: Vec<String>,
    pub reports: Vec<String>,
    pub issues: Vec<String>,
}

/// What the text opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Weakness {
    /// It signs or encrypts.
    Key,
    /// It lets somebody into the application itself.
    Access,
    /// It is a credential for another service.
    Credential,
}

/// What stands against the finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Nothing.
    Used,
    /// The code reaches the text only where nothing says that this is production.
    OutsideProduction,
    /// The code ends the program, or replaces the text, before it is used.
    Refused,
    /// A function does that which nothing in the file calls, and another file can.
    RefusedByOthers,
    /// A check of the setting is not readable.
    UnreadCheck,
    /// The settings around it are named for development.
    Development,
    /// A condition that says nothing about the setting decides.
    Unclear,
    /// It stands beside the address of a service, which may be another one.
    AnotherService,
    /// The name of the setting is one of a key, and of something else.
    UnclearName,
}

/// A text that takes the place of a secret nobody has set.
#[derive(Debug)]
pub(crate) struct Fallback {
    pub weakness: Weakness,
    pub standing: Standing,
    pub setting: SettingNames,
    pub text: String,
    /// Where the text stands: at the match, or in the constant that the match names.
    pub range: Range<usize>,
}

impl Fallback {
    /// The sentence for the message, in which `{setting}` stands for the setting.
    pub(crate) fn note(&self) -> &'static str {
        match (self.standing, self.weakness) {
            (Standing::Used, Weakness::Key) => {
                "As long as nobody sets {setting}, the program signs or encrypts with the text \
                 written here."
            }
            (Standing::Used, Weakness::Access) => {
                "As long as nobody sets {setting}, the text written here opens the application."
            }
            (Standing::Used, Weakness::Credential) => {
                "As long as nobody sets {setting}, the program uses the credential written here."
            }
            (Standing::OutsideProduction, _) => {
                "This text takes the place of {setting} only where the program is not told that it \
                 runs in production."
            }
            (Standing::Refused, _) => {
                "This file ends the program, or takes another value, when {setting} is missing or \
                 holds this text, so the text is used only where that check does not run."
            }
            (Standing::RefusedByOthers, _) => {
                "A function of this file ends the program, or takes another value, when {setting} \
                 holds this text, but nothing in this file calls it. The text is used wherever \
                 that check does not run."
            }
            (Standing::UnreadCheck, _) => {
                "This text takes the place of {setting} unless a check of the schema refuses it, \
                 which HunterKai cannot read."
            }
            (Standing::AnotherService, _) => {
                "This text takes the place of {setting} beside the address of a service, so it may \
                 open that service and not this application."
            }
            (Standing::UnclearName, _) => {
                "The name of {setting} does not say whether the application signs or encrypts with \
                 it. This text matters when it does."
            }
            (Standing::Development, _) => {
                "This text takes the place of {setting} in settings that are named for development \
                 or tests, so it is used only where the program runs with them."
            }
            (Standing::Unclear, _) => {
                "This text takes the place of {setting} only under a condition that HunterKai \
                 cannot decide."
            }
        }
    }
}

/// A setting as the code reads it.
#[derive(Clone, Debug)]
struct Read {
    name: String,
    at: usize,
}

/// Where a text stands in for a setting.
struct Place<'t> {
    read: Read,
    /// The expression, pattern or field that holds the setting or the text.
    whole: Node<'t>,
    /// Another condition than the presence of the setting chooses the text.
    chosen: bool,
}

/// What becomes of the value.
#[derive(Default)]
struct Uses<'t> {
    /// The names it is given, as written.
    names: Vec<String>,
    key: bool,
    access: bool,
    /// It is written into a message.
    logged: bool,
    /// Something else is done with it too, or may be.
    other: bool,
    /// The entries and arguments that hold it themselves, with their names.
    entries: Vec<(Node<'t>, String)>,
}

/// What the entries beside a password say about the service it opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Beside {
    /// Nothing against the application itself.
    Nothing,
    /// It may be another one.
    Unclear,
    /// It is another one.
    Service,
}

/// The question about one text.
struct Question<'e, 'q, 't> {
    w: &'e mut Walk<'q, 't>,
    ask: &'e Fallbacks,
    c: &'e Configuration,
    /// Where the variables stand that the current search for a setting has followed. A variable
    /// made of itself (`title = title or "..."`) is followed once.
    followed: FxHashSet<usize>,
}

/// The text at `value` (a string, or the name of a constant that holds one), when it takes the
/// place of a secret nobody has set. `path` is the path of the file.
pub(crate) fn published_fallback<'t>(
    w: &mut Walk<'_, 't>,
    value: Node<'t>,
    ask: &Fallbacks,
    c: &Configuration,
    secrets: &SecretFilter,
    path: &str,
) -> Option<Fallback> {
    let mut q = Question {
        w,
        ask,
        c,
        followed: FxHashSet::default(),
    };
    // The form is asked first: it costs a few steps, and hardly any text has it.
    let place = q.place(value)?;
    let holder = match value.kind() {
        "identifier" => module_constant(q.w, value)?,
        _ => value,
    };
    let written = string_literal(holder, q.w.src(), q.w.lang())?;
    if written.value.trim().is_empty()
        || ask.public.is_match(&place.read.name)
        || ask.public_texts.is_match(&written.value)
    {
        return None;
    }
    let mut uses = Uses::default();
    q.follow(place.whole, &mut uses, 0);
    // What a person only reads in a message opens nothing.
    if uses.logged && !uses.other {
        return None;
    }
    let generated = ask.is_generated(&written.value, &place.read.name, secrets);
    let (weakness, doubt) = q.weakness(&place.read.name, &uses, generated)?;
    let mut names = uses.names;
    names.push(place.read.name.clone());
    let mut known = Known::new(
        &place.read.name,
        &written.value,
        &names,
        place.whole.byte_range(),
    );
    let standing = if q.is_outside_production(value) {
        Standing::OutsideProduction
    } else if !generated && q.is_for_development(value, path) {
        Standing::Development
    } else {
        match q.refusal(&mut known, place.whole) {
            Refusal::Ends => Standing::Refused,
            Refusal::Unread => Standing::UnreadCheck,
            Refusal::ByOthers => Standing::RefusedByOthers,
            Refusal::No if place.chosen && !q.is_chosen_in_production(value) => Standing::Unclear,
            Refusal::No => doubt.unwrap_or(Standing::Used),
        }
    };
    Some(Fallback {
        weakness,
        standing,
        setting: SettingNames {
            named: vec![NamedSetting {
                name: shown_name(&place.read.name),
                at: place.read.at,
                parameter: false,
            }],
            number: 1,
        },
        text: written.value,
        range: written.content,
    })
}

impl Fallbacks {
    /// Does the call of `called` take the value as a key? `argument` is the value, or holds it
    /// under the names `path`. The other arguments of such a call are no keys, and neither is what
    /// an object in one of them says about something else (`jwt.sign({ apiKey }, secret)`).
    fn takes_key(&self, call: Node<'_>, called: &str, argument: Node<'_>, path: &[String]) -> bool {
        let is_named = |names: &Regex| match path {
            [name] => names.is_match(&normalize_name(name)),
            _ => false,
        };
        if self.key_option_calls.is_match(called) && is_named(&self.key_options) {
            return true;
        }
        let mut calls = self.key_calls.iter().filter(|k| k.calls.is_match(called));
        calls.any(|k| match argument.kind() {
            "keyword_argument" => is_named(&self.key_arguments),
            _ => {
                is_argument(call, k.at, argument)
                    && (path.is_empty() || is_named(&self.key_arguments))
            }
        })
    }

    /// Does the text read as a value that a generator wrote: long, of letters and digits that
    /// take turns, without the words people write?
    fn is_generated(&self, value: &str, name: &str, secrets: &SecretFilter) -> bool {
        let check = Check {
            placeholders: true,
            generic: true,
            modes: true,
            markers: true,
        };
        let digits = value.bytes().filter(u8::is_ascii_digit).count();
        let letters = value.bytes().filter(u8::is_ascii_alphabetic).count();
        if value.chars().count() < MIN_GENERATED || digits == 0 || letters == 0 {
            return false;
        }
        let bytes = value.as_bytes();
        let turns = bytes.windows(2).filter(|pair| {
            matches!(pair, [a, b] if (a.is_ascii_digit() && b.is_ascii_alphabetic())
                || (a.is_ascii_alphabetic() && b.is_ascii_digit()))
        });
        (turns.count() >= 2 || self.generated.is_match(value))
            && !self.words.is_match(value)
            && secrets.accept(value, check, Some(name))
    }
}

/// Is `child` in the field `field` of `parent`?
fn is_in(parent: Node<'_>, field: &str, child: Node<'_>) -> bool {
    parent
        .child_by_field_name(field)
        .is_some_and(|c| c.id() == child.id())
}

/// The function of a call, or the class of a `new` expression.
fn callee(call: Node<'_>) -> Option<Node<'_>> {
    call.child_by_field_name("function")
        .or_else(|| call.child_by_field_name("constructor"))
        .map(unwrap_expr)
}

/// Is `argument` the one at the position `at` of the call?
fn is_argument(call: Node<'_>, at: usize, argument: Node<'_>) -> bool {
    matches!(arg_at(call, at), ArgFound::Found(a) if a.id() == argument.id())
}

impl<'t> Question<'_, '_, 't> {
    fn is_operator(&self, node: Node<'t>, operators: &[&str]) -> bool {
        node.child_by_field_name("operator")
            .is_some_and(|o| operators.contains(&text(o, self.w.src()).as_ref()))
    }

    fn name(&self, node: Node<'t>) -> Option<String> {
        name_of(node, self.w.src(), self.w.lang())
    }

    fn is_environment(&mut self, object: Node<'t>) -> bool {
        Eval::new(self.w, None, self.c, Counting::Any, 0..0).is_environment(object)
    }

    /// The children of a node that may have any number of them. They are paid for before they are
    /// read: None when the work does not reach.
    fn children(&mut self, node: Node<'t>) -> Option<Vec<Node<'t>>> {
        self.w
            .spend(node.named_child_count())
            .then(|| named_children(node))
    }

    /// Does the text of the file hold what the pattern describes?
    fn file_holds(&mut self, pattern: &Regex) -> bool {
        let src = self.w.src();
        self.w.spend(src.len() / TEXT_PER_WORK) && pattern.is_match(&String::from_utf8_lossy(src))
    }

    /// Does the node, as written, hold one of these texts?
    fn is_written_with(&mut self, node: Node<'t>, parts: &[&str]) -> bool {
        if !self.w.spend(node.byte_range().len() / TEXT_PER_WORK) {
            return false;
        }
        let written = text(node, self.w.src());
        parts.iter().any(|part| written.contains(part))
    }

    /// What a text in the place of the setting `name` opens, and what leaves that open. None when
    /// it is no secret, or one that an ordinary word does not give away.
    fn weakness(
        &mut self,
        name: &str,
        uses: &Uses<'t>,
        generated: bool,
    ) -> Option<(Weakness, Option<Standing>)> {
        // A call that takes the value as a key says what it is, under any name.
        if uses.key {
            return Some((Weakness::Key, None));
        }
        let ask = self.ask;
        let setting = normalize_name(name);
        let given: Vec<String> = uses.names.iter().map(|n| normalize_name(n)).collect();
        // What another party hands out stays that under any name.
        let own = !ask.issued.is_match(&setting);
        let named_as_key = own
            && (given.iter().any(|n| ask.key_holders.is_match(n))
                || uses.names.iter().any(|n| ask.key_targets.is_match(n)));
        let mut unclear = ask.unclear_keys.iter().find(|u| u.names.is_match(&setting));
        if let Some(doubt) = unclear.and_then(|u| u.doubted_by.as_ref())
            && !self.file_holds(doubt)
        {
            unclear = None;
        }
        if let Some(unclear) = unclear.filter(|_| !named_as_key) {
            if given.iter().any(|n| ask.key_labels.is_match(n)) {
                return None;
            }
            // `app.secret_key = os.getenv("SESSION_KEY", "...")`: the other name leaves no doubt.
            let is_named = |n: &String| {
                ask.own_keys.qualifies(n) && !ask.unclear_keys.iter().any(|u| u.names.is_match(n))
            };
            let shown_by = unclear.shown_by.as_ref();
            let is_shown = (own && given.iter().any(is_named))
                || shown_by.is_some_and(|shown| self.file_holds(shown));
            return Some(match (is_shown, generated) {
                (true, _) => (Weakness::Key, None),
                (false, true) => (Weakness::Credential, None),
                (false, false) => (Weakness::Key, Some(Standing::UnclearName)),
            });
        }
        if named_as_key || ask.own_keys.qualifies(&setting) {
            return Some((Weakness::Key, None));
        }
        let hidden = ask.names.not_matches.as_ref();
        if hidden.is_some_and(|r| r.is_match(&setting)) {
            return None;
        }
        let named = |n: &String| ask.names.qualifies(n) || ask.own_access.qualifies(n);
        if !named(&setting) && !given.iter().any(named) {
            return None;
        }
        if uses.access {
            return Some((Weakness::Access, None));
        }
        let opens = ask.own_access.qualifies(&setting)
            || (own && given.iter().any(|n| ask.own_access.qualifies(n)));
        let beside = match opens {
            true => {
                let entries = uses.entries.iter();
                let beside = entries.map(|(entry, name)| self.beside(*entry, name));
                beside.max().unwrap_or(Beside::Nothing)
            }
            false => Beside::Service,
        };
        match beside {
            Beside::Nothing => Some((Weakness::Access, None)),
            _ if generated => Some((Weakness::Credential, None)),
            Beside::Unclear => Some((Weakness::Access, Some(Standing::AnotherService))),
            Beside::Service => None,
        }
    }

    /// The API path of what a call calls, or its text when it resolves to none.
    fn called(&self, call: Node<'t>) -> Option<String> {
        let callee = callee(call)?;
        if let Some(path) = self.w.unit().resolve(callee) {
            return Some(path.path.clone());
        }
        // A method of a value that has no path (`Buffer.concat([...]).toString()`).
        self.name(callee)
    }

    fn calls(&self, call: Node<'t>, paths: Option<&Paths>) -> bool {
        let Some((paths, callee)) = paths.zip(callee(call)) else {
            return false;
        };
        self.w
            .unit()
            .resolve(callee)
            .is_some_and(|r| paths.matches(&r.path))
    }

    /// Does the call read a setting by name: a function that is known to, or a method of an
    /// object whose declared type is a service that does?
    fn is_reader(&mut self, call: Node<'t>) -> bool {
        if self.calls(call, self.ask.readers.as_ref()) {
            return true;
        }
        let (Some(readers), Some(callee)) = (&self.ask.readers, callee(call)) else {
            return false;
        };
        if self.w.py() || callee.kind() != "member_expression" {
            return false;
        }
        let Some((object, method)) = callee
            .child_by_field_name("object")
            .map(unwrap_expr)
            .zip(self.name(callee))
        else {
            return false;
        };
        // Most files import no such type.
        let imports = &self.w.unit().index().imports;
        if !self.w.spend(imports.len())
            || !imports
                .values()
                .any(|t| readers.matches(&format!("{t}().{method}")))
        {
            return false;
        }
        let name = object.child_by_field_name("property").unwrap_or(object);
        let Some(places) = binding_positions(self.w, name, MAX_BINDING_POSITIONS) else {
            return false;
        };
        places.iter().any(|place| {
            self.declared_type(*place)
                .is_some_and(|t| readers.matches(&format!("{t}().{method}")))
        })
    }

    /// The API path of the type that a parameter named here is declared with.
    fn declared_type(&self, name: Node<'t>) -> Option<String> {
        let parameter = self.w.parent(name)?;
        if !matches!(
            parameter.kind(),
            "required_parameter" | "optional_parameter"
        ) {
            return None;
        }
        let declared = first_named(parameter.child_by_field_name("type")?)?;
        let declared = text(declared, self.w.src());
        self.w
            .unit()
            .index()
            .imports
            .get(declared.as_ref())
            .cloned()
    }

    // -----------------------------------------------------------------------------------------
    // The form

    /// The setting an expression reads from the environment.
    fn read(&mut self, node: Node<'t>, depth: usize) -> Option<Read> {
        self.followed.clear();
        self.search(node, depth)
    }

    fn search(&mut self, node: Node<'t>, depth: usize) -> Option<Read> {
        if depth > MAX_CLIMB {
            self.w.hit_bound();
            return None;
        }
        if !self.w.spend(1) {
            return None;
        }
        let node = unwrap_expr(node);
        match node.kind() {
            "member_expression" | "subscript_expression" | "attribute" | "subscript" => {
                let object = node
                    .child_by_field_name("object")
                    .or_else(|| node.child_by_field_name("value"))?;
                if !self.is_environment(object) {
                    return None;
                }
                Some(Read {
                    name: self.name(node)?,
                    at: node.start_byte(),
                })
            }
            "call_expression" | "call" => {
                if self.is_reader(node) {
                    return self.asked_name(node);
                }
                let callee = callee(node)?;
                if !self.converts(callee) {
                    return None;
                }
                // `read.trim()`, or `String(read)` and `Buffer.from(read)`.
                let object = callee.child_by_field_name("object");
                if let Some(found) = object.and_then(|o| self.search(o, depth + 1)) {
                    return Some(found);
                }
                match arg_at(node, 0) {
                    ArgFound::Found(a) => self.search(a, depth + 1),
                    _ => None,
                }
            }
            "binary_expression" if self.is_operator(node, &["||", "??"]) => {
                self.either(node, depth)
            }
            "boolean_operator" if self.is_operator(node, &["or"]) => self.either(node, depth),
            "identifier" => self.bound(node, depth),
            _ => None,
        }
    }

    fn either(&mut self, node: Node<'t>, depth: usize) -> Option<Read> {
        let left = node.child_by_field_name("left")?;
        let right = node.child_by_field_name("right")?;
        self.search(left, depth + 1)
            .or_else(|| self.search(right, depth + 1))
    }

    /// The places that bind the name of `variable` as the scopes around it see it. In the body of
    /// a class that includes the assignments of that body.
    fn binding_sites(&mut self, variable: Node<'t>) -> Option<Vec<Node<'t>>> {
        let bound = bindings_of(self.w, variable)?;
        let mut sites = binding_positions(self.w, variable, MAX_BINDING_POSITIONS)?;
        let class = match self.w.py() && bound.home.is_none() {
            true => class_around(self.w, variable).map(|c| c.id()),
            false => None,
        };
        sites.retain(|site| {
            let at = site.start_byte();
            bound.sites.binary_search_by_key(&at, |s| s.at).is_ok()
                || (class.is_some() && self.assigned_in(*site) == class)
        });
        Some(sites)
    }

    /// The class whose body holds the assignment to `name`.
    fn assigned_in(&self, name: Node<'t>) -> Option<usize> {
        let assignment = self.w.parent(name).filter(|a| is_in(*a, "left", name))?;
        let statement = self.w.parent(assignment)?;
        let body = self.w.parent(statement).filter(|b| b.kind() == "block")?;
        let class = self.w.parent(body);
        class
            .filter(|c| c.kind() == "class_definition")
            .map(|c| c.id())
    }

    /// The setting a variable is given where it is declared.
    fn bound(&mut self, variable: Node<'t>, depth: usize) -> Option<Read> {
        for site in self.binding_sites(variable)? {
            if !self.followed.insert(site.start_byte()) {
                continue;
            }
            let parent = self.w.parent(site)?;
            let found = match (site.kind(), parent.kind()) {
                (_, "variable_declarator") if is_in(parent, "name", site) => {
                    let value = parent.child_by_field_name("value");
                    value.and_then(|v| self.search(v, depth + 1))
                }
                (_, "assignment") if is_in(parent, "left", site) => {
                    let value = parent.child_by_field_name("right");
                    value.and_then(|v| self.search(v, depth + 1))
                }
                ("shorthand_property_identifier_pattern", "object_pattern") => self
                    .takes_from_environment(parent)
                    .then(|| self.read_at(site))
                    .flatten(),
                (_, "pair_pattern") => match self.w.parent(parent) {
                    Some(pattern) if self.takes_from_environment(pattern) => parent
                        .child_by_field_name("key")
                        .and_then(|key| self.read_at(key)),
                    _ => None,
                },
                _ => None,
            };
            if found.is_some() {
                return found;
            }
        }
        None
    }

    fn read_at(&self, name: Node<'t>) -> Option<Read> {
        Some(Read {
            name: self.name(name)?,
            at: name.start_byte(),
        })
    }

    /// Does the pattern take the object of the environment apart?
    fn takes_from_environment(&mut self, pattern: Node<'t>) -> bool {
        let Some(holder) = self.w.parent(pattern) else {
            return false;
        };
        let value = match holder.kind() {
            "variable_declarator" => holder.child_by_field_name("value"),
            "assignment_expression" => holder.child_by_field_name("right"),
            _ => None,
        };
        value.is_some_and(|v| self.is_environment(v))
    }

    /// The name a reading call is given.
    fn asked_name(&self, call: Node<'t>) -> Option<Read> {
        let ArgFound::Found(first) = arg_at(call, 0) else {
            return None;
        };
        let name = string_literal(first, self.w.src(), self.w.lang())?.value;
        Some(Read {
            name,
            at: first.start_byte(),
        })
    }

    fn converts(&self, callee: Node<'t>) -> bool {
        self.name(callee)
            .is_some_and(|n| self.ask.conversions.is_match(&n))
    }

    /// Is the text that a conversion hands on its first argument (`String(x)`, `Buffer.from(x)`,
    /// `new TextEncoder().encode(x)`)? A method of the text itself takes something else there:
    /// `x.toString("hex")`.
    fn takes_text(&self, callee: Node<'t>) -> bool {
        let Some(object) = callee.child_by_field_name("object").map(unwrap_expr) else {
            return true;
        };
        let made = match object.kind() {
            "new_expression" | "call" | "call_expression" => self::callee(object),
            _ => Some(object),
        };
        made.and_then(|m| self.name(m)).is_some_and(|name| {
            name.starts_with(|c: char| c.is_ascii_uppercase())
                && name.contains(|c: char| c.is_ascii_lowercase())
        })
    }

    /// The setting that the text at `value` stands in for.
    fn place(&mut self, value: Node<'t>) -> Option<Place<'t>> {
        let mut cur = value;
        let mut is_field = false;
        for _ in 0..MAX_CLIMB {
            if !self.w.spend(1) {
                return None;
            }
            let parent = self.w.parent(cur)?;
            let found = |read: Read, whole: Node<'t>| {
                Some(Place {
                    read,
                    whole,
                    chosen: false,
                })
            };
            match parent.kind() {
                kind if is_wrapper(kind) => cur = parent,
                // `"...".encode()`
                "member_expression" | "attribute" => {
                    if !is_in(parent, "object", cur) || !self.converts(parent) {
                        return None;
                    }
                    let call = self.w.parent(parent)?;
                    cur = Some(call).filter(|c| is_in(*c, "function", parent))?;
                }
                "binary_expression" | "boolean_operator" => {
                    if !is_in(parent, "right", cur)
                        || !self.is_operator(parent, &["||", "??", "or"])
                    {
                        return None;
                    }
                    let read = self.read(parent.child_by_field_name("left")?, 0)?;
                    return found(read, parent);
                }
                "augmented_assignment_expression" => {
                    if !is_in(parent, "right", cur) || !self.is_operator(parent, &["||=", "??="]) {
                        return None;
                    }
                    let read = self.read(parent.child_by_field_name("left")?, 0)?;
                    return found(read, parent);
                }
                "ternary_expression" | "conditional_expression" => {
                    return self.branch_of(parent, cur);
                }
                "object_assignment_pattern" => {
                    if !is_in(parent, "right", cur) {
                        return None;
                    }
                    let pattern = self.w.parent(parent)?;
                    let name = parent.child_by_field_name("left")?;
                    if !self.takes_from_environment(pattern) {
                        return None;
                    }
                    return found(self.read_at(name)?, parent);
                }
                "assignment_pattern" => {
                    let pair = self.w.parent(parent)?;
                    let pattern = self.w.parent(pair)?;
                    if pair.kind() != "pair_pattern" || !self.takes_from_environment(pattern) {
                        return None;
                    }
                    let name = pair.child_by_field_name("key")?;
                    return found(self.read_at(name)?, parent);
                }
                "assignment" if self.w.py() && is_in(parent, "right", cur) => {
                    if self.is_settings_field(parent) {
                        return found(self.read_at(parent.child_by_field_name("left")?)?, parent);
                    }
                    return self.set_when_missing(parent);
                }
                "assignment_expression" if is_in(parent, "right", cur) => {
                    return self.set_when_missing(parent);
                }
                "keyword_argument" | "arguments" | "argument_list" => {
                    let by_name = parent.kind() == "keyword_argument";
                    let list = if by_name {
                        self.w.parent(parent)?
                    } else {
                        parent
                    };
                    if by_name && self.name(parent)? != "default" {
                        return None;
                    }
                    let call = self.w.parent(list)?;
                    if !matches!(call.kind(), "call" | "call_expression") {
                        return None;
                    }
                    if self.is_reader(call) {
                        if !by_name && !is_argument(call, 1, cur) {
                            return None;
                        }
                        return found(self.asked_name(call)?, call);
                    }
                    if !by_name && !is_argument(call, 0, cur) {
                        return None;
                    }
                    if self.calls(call, self.ask.field_calls.as_ref()) {
                        is_field = true;
                        cur = call;
                        continue;
                    }
                    let callee = callee(call)?;
                    if !self.w.py() && self.name(callee)? == "default" {
                        return self.schema_field(call);
                    }
                    if by_name || !self.converts(callee) || !self.takes_text(callee) {
                        return None;
                    }
                    cur = call;
                }
                // `str({ default: "..." })`: a field of a schema whose options hold the default.
                "pair" if !self.w.py() && !is_field => {
                    if !is_in(parent, "value", cur) || self.name(parent)? != "default" {
                        return None;
                    }
                    let list = self.w.parent(self.w.parent(parent)?)?;
                    let call = self.w.parent(list)?;
                    if list.kind() != "arguments" || call.kind() != "call_expression" {
                        return None;
                    }
                    return self.schema_field(call);
                }
                _ => return None,
            }
        }
        self.w.hit_bound();
        None
    }

    /// The text in one branch of a conditional expression whose other branch reads the setting.
    fn branch_of(&mut self, whole: Node<'t>, branch: Node<'t>) -> Option<Place<'t>> {
        let (test, one, other) = if whole.kind() == "ternary_expression" {
            (
                whole.child_by_field_name("condition")?,
                whole.child_by_field_name("consequence")?,
                whole.child_by_field_name("alternative")?,
            )
        } else {
            // Python writes `value if test else other`, without field names.
            match named_children(whole).as_slice() {
                [one, test, other] => (*test, *one, *other),
                _ => return None,
            }
        };
        let reading = match branch.id() {
            id if id == one.id() => other,
            id if id == other.id() => one,
            _ => return None,
        };
        let read = self.read(reading, 0)?;
        let chosen = !self.mentions(test, std::slice::from_ref(&read.name))
            && !self.tests_variable_of(test, &read);
        Some(Place {
            read,
            whole,
            chosen,
        })
    }

    /// Does the test ask about a variable that holds the setting (`given ? given : "..."`)?
    fn tests_variable_of(&mut self, test: Node<'t>, read: &Read) -> bool {
        self.asked_presence(test)
            .and_then(|subject| self.read(subject, 0))
            .is_some_and(|r| r.name == read.name)
    }

    /// The value that a test asks to be there, or to be missing: `x`, `!x`, `not x`,
    /// `x === undefined`, `x is None`.
    fn asked_presence(&mut self, test: Node<'t>) -> Option<Node<'t>> {
        let test = unwrap_expr(test);
        match test.kind() {
            "unary_expression" | "not_operator" => {
                Some(unwrap_expr(test.child_by_field_name("argument")?))
            }
            "binary_expression" => {
                let right = unwrap_expr(test.child_by_field_name("right")?);
                let nothing = matches!(right.kind(), "undefined" | "null")
                    || matches!(
                        text(right, self.w.src()).as_ref(),
                        "undefined" | "''" | "\"\""
                    );
                nothing.then(|| test.child_by_field_name("left"))?
            }
            "comparison_operator" => match self.children(test)?.as_slice() {
                [subject, nothing] if nothing.kind() == "none" => Some(*subject),
                _ => None,
            },
            _ => Some(test),
        }
    }

    /// `if (!process.env.NAME) process.env.NAME = "..."`: the text is written where the setting,
    /// or the variable that holds it, is missing.
    fn set_when_missing(&mut self, assignment: Node<'t>) -> Option<Place<'t>> {
        // The condition is asked first: a page put together from thousands of lines binds one
        // variable as often, and hardly any text is written under a condition.
        let nearest = nearest_condition(self.w, assignment)?;
        let test = unwrap_expr(nearest.test);
        let negated = match test.kind() {
            "unary_expression" => self.is_operator(test, &["!"]),
            "not_operator" => true,
            "binary_expression" => self.is_operator(test, &["===", "=="]),
            "comparison_operator" => self.is_written_with(test, &[" is None"]),
            _ => false,
        };
        if negated != nearest.wanted {
            return None;
        }
        let subject = self.asked_presence(test)?;
        let asked = self.read(subject, 0)?;
        let read = self.read(assignment.child_by_field_name("left")?, 0)?;
        (asked.name == read.name).then_some(Place {
            read,
            whole: assignment,
            chosen: false,
        })
    }

    /// Is the assignment a field of a class whose fields are read from the environment?
    fn is_settings_field(&mut self, assignment: Node<'t>) -> bool {
        let Some(class) = self
            .w
            .parent(assignment)
            .filter(|s| s.kind() == "expression_statement")
            .and_then(|s| self.w.parent(s))
            .filter(|b| b.kind() == "block")
            .and_then(|b| self.w.parent(b))
            .filter(|c| c.kind() == "class_definition")
        else {
            return false;
        };
        let Some(paths) = &self.ask.settings_classes else {
            return false;
        };
        let bases = class
            .child_by_field_name("superclasses")
            .and_then(|bases| self.children(bases))
            .unwrap_or_default();
        bases.iter().any(|b| {
            let base = self.w.unit().resolve(*b);
            base.is_some_and(|r| paths.matches(&r.path))
        })
    }

    /// The field of a schema that `call` describes, when the environment is checked against it:
    /// `NAME: z.string().default("...")`.
    fn schema_field(&mut self, call: Node<'t>) -> Option<Place<'t>> {
        let mut cur = call;
        for _ in 0..MAX_CLIMB {
            if !self.w.spend(1) {
                return None;
            }
            let parent = self.w.parent(cur)?;
            match parent.kind() {
                "member_expression" | "call_expression" => cur = parent,
                "pair" if is_in(parent, "value", cur) => {
                    let read = self.read_at(parent.child_by_field_name("key")?)?;
                    return self.checks_environment(parent).then_some(Place {
                        read,
                        whole: parent,
                        chosen: false,
                    });
                }
                _ => return None,
            }
        }
        self.w.hit_bound();
        None
    }

    /// Is the environment checked against the schema that holds `field`: is it given to a call
    /// that also takes the environment, or does a call read it by itself?
    fn checks_environment(&mut self, field: Node<'t>) -> bool {
        let mut cur = field;
        for _ in 0..MAX_CLIMB {
            let Some(parent) = self.w.parent(cur) else {
                return false;
            };
            if !self.w.spend(1) {
                return false;
            }
            if parent.kind() == "call_expression" && self.takes_environment(parent) {
                return true;
            }
            if parent.kind() == "variable_declarator" {
                let Some(name) = parent.child_by_field_name("name") else {
                    return false;
                };
                let key = text(name, self.w.src()).into_owned();
                let uses = occurrences_of(self.w, key.as_bytes(), MAX_USES).unwrap_or_default();
                return uses.iter().any(|o| self.is_given_with_environment(o.node));
            }
            cur = parent;
        }
        self.w.hit_bound()
    }

    fn is_given_with_environment(&mut self, schema: Node<'t>) -> bool {
        let mut cur = schema;
        for _ in 0..MAX_CLIMB {
            let Some(parent) = self.w.parent(cur) else {
                return false;
            };
            match parent.kind() {
                "call_expression" if self.takes_environment(parent) => return true,
                "call_expression" | "member_expression" | "arguments" | "pair" | "object" => {
                    cur = parent;
                }
                _ => return false,
            }
        }
        self.w.hit_bound()
    }

    /// Does the call take the environment, itself, as an entry or spread into an object, or read
    /// it without being told?
    fn takes_environment(&mut self, call: Node<'t>) -> bool {
        if self.calls(call, self.ask.schema_calls.as_ref()) {
            return true;
        }
        let arguments = call.child_by_field_name("arguments");
        let given = arguments.and_then(|list| self.children(list));
        for argument in given.unwrap_or_default() {
            let argument = unwrap_expr(argument);
            if self.is_environment(argument) {
                return true;
            }
            if argument.kind() != "object" {
                continue;
            }
            let Some(entries) = self.children(argument) else {
                return false;
            };
            for entry in entries {
                let value = match entry.kind() {
                    "pair" => entry.child_by_field_name("value"),
                    "spread_element" => first_named(entry),
                    _ => None,
                };
                if value.is_some_and(|v| self.is_environment(v)) {
                    return true;
                }
            }
        }
        false
    }

    // -----------------------------------------------------------------------------------------
    // What becomes of the value

    /// Follow the value at `node` to the names it is given and to the calls that take it.
    fn follow(&mut self, node: Node<'t>, uses: &mut Uses<'t>, hops: usize) {
        let is_message = self.is_message(node, uses, hops);
        uses.logged |= is_message;
        uses.other |= !is_message;
    }

    /// Does the value at `node` go into a message here, and nowhere else? For a variable, the
    /// places that read it say so themselves.
    fn is_message(&mut self, node: Node<'t>, uses: &mut Uses<'t>, hops: usize) -> bool {
        let mut cur = node;
        // The names of the entries and arguments around it, the innermost first.
        let mut path: Vec<String> = Vec::new();
        for _ in 0..MAX_CLIMB {
            if !self.w.spend(1) {
                return false;
            }
            // A pattern or an assignment binds the value itself.
            if let Some(target) = self.target_of(cur) {
                return self.given_to(target, uses, hops);
            }
            let Some(parent) = self.w.parent(cur) else {
                return false;
            };
            match parent.kind() {
                kind if is_wrapper(kind) => cur = parent,
                "ternary_expression" | "conditional_expression" | "array" | "list" => cur = parent,
                "binary_expression" | "boolean_operator" | "comparison_operator" => {
                    if self.is_operator(parent, &["||", "??", "or"]) {
                        cur = parent;
                        continue;
                    }
                    uses.access |= self.is_compared(parent, cur);
                    return false;
                }
                "member_expression" | "attribute" => {
                    let call = self
                        .w
                        .parent(parent)
                        .filter(|c| is_in(*c, "function", parent));
                    match call {
                        Some(call) if is_in(parent, "object", cur) && self.converts(parent) => {
                            cur = call;
                        }
                        _ => return false,
                    }
                }
                "keyword_argument" => {
                    let name = self.name(parent);
                    if name.as_deref() == Some("default_factory") {
                        cur = parent;
                        continue;
                    }
                    if let Some(name) = name {
                        if path.is_empty() {
                            uses.entries.push((parent, name.clone()));
                        }
                        if hops == 0 {
                            uses.names.push(name.clone());
                        }
                        path.push(name);
                    }
                    cur = parent;
                }
                // `field(default_factory=lambda: os.environ.get("NAME", "..."))`
                "lambda" if is_in(parent, "body", cur) => {
                    let factory = self.w.parent(parent).and_then(|k| self.name(k));
                    if factory.as_deref() != Some("default_factory") {
                        return false;
                    }
                    cur = parent;
                }
                "pair" if is_in(parent, "value", cur) => {
                    let Some(name) = self.name(parent) else {
                        return false;
                    };
                    if path.is_empty() {
                        uses.entries.push((parent, name.clone()));
                        if hops == 0 {
                            uses.names.push(name.clone());
                        }
                    }
                    path.push(name);
                    cur = parent;
                }
                "object" | "dictionary" => cur = parent,
                "template_substitution" | "interpolation" | "template_string" | "string" => {
                    return self.is_logged(parent);
                }
                "arguments" | "argument_list" => {
                    let Some(call) = self.w.parent(parent) else {
                        return false;
                    };
                    let hands_on = path.is_empty()
                        && callee(call).is_some_and(|f| self.converts(f))
                        && is_argument(call, 0, cur);
                    let is_factory = cur.kind() == "keyword_argument" && path.is_empty();
                    if hands_on || is_factory {
                        cur = call;
                        continue;
                    }
                    return self.given_to_call(call, cur, &path, uses);
                }
                _ => return false,
            }
        }
        self.w.hit_bound()
    }

    /// The name or member that `node` gives its value to: `node` is the pattern or assignment
    /// itself, or the value of one.
    fn target_of(&self, node: Node<'t>) -> Option<Node<'t>> {
        if matches!(
            node.kind(),
            "object_assignment_pattern"
                | "assignment_pattern"
                | "assignment"
                | "assignment_expression"
                | "augmented_assignment_expression"
        ) {
            return node.child_by_field_name("left");
        }
        let parent = self.w.parent(node)?;
        match parent.kind() {
            "variable_declarator" if is_in(parent, "value", node) => {
                parent.child_by_field_name("name")
            }
            "public_field_definition" if is_in(parent, "value", node) => {
                parent.child_by_field_name("name")
            }
            "field_definition" if is_in(parent, "value", node) => {
                parent.child_by_field_name("property")
            }
            "assignment" | "assignment_expression" | "augmented_assignment_expression"
                if is_in(parent, "right", node) =>
            {
                parent.child_by_field_name("left")
            }
            _ => None,
        }
    }

    /// Follow the value into the name `target`. Is that a variable which only this file reads, and
    /// only to write it into messages?
    fn given_to(&mut self, target: Node<'t>, uses: &mut Uses<'t>, hops: usize) -> bool {
        let Some(name) = self.name(target) else {
            return false;
        };
        if hops == 0 {
            uses.names.push(name.clone());
        }
        let is_variable = matches!(
            target.kind(),
            "identifier" | "shorthand_property_identifier_pattern"
        );
        if !is_variable {
            return false;
        }
        if hops >= MAX_HOPS {
            return false;
        }
        let key = text(target, self.w.src()).into_owned();
        let Some(places) = self.readers(target) else {
            return false;
        };
        let mut only_messages = !self.is_open_name(target);
        let mut is_read = false;
        for place in places {
            if self.is_bound(place.node) {
                continue;
            }
            is_read = true;
            only_messages &= if place.node.kind() == "shorthand_property_identifier" {
                self.shorthand_use(place.node, &key, uses)
            } else {
                self.is_message(place.node, uses, hops + 1)
            };
        }
        only_messages && is_read
    }

    /// The places that read the variable `target` binds. Another one of the same name, in
    /// another function, has nothing to do with it.
    fn readers(&mut self, target: Node<'t>) -> Option<Vec<Occurrence<'t>>> {
        if bindings_of(self.w, target)?.home.is_some() {
            return reads_of(self.w, target).map(|reads| reads.places);
        }
        module_reads_of(self.w, target)
    }

    /// Can another file read the variable that `target` binds: is it exported, or one of a Python
    /// module?
    fn is_open_name(&mut self, target: Node<'t>) -> bool {
        if self.w.py() {
            return !matches!(function_around(self.w, target), Some(Some(_)));
        }
        let mut cur = target;
        for _ in 0..MAX_CLIMB {
            let Some(parent) = self.w.parent(cur) else {
                return false;
            };
            match parent.kind() {
                "export_statement" => return true,
                "program" | "statement_block" => return false,
                _ => cur = parent,
            }
        }
        self.w.hit_bound();
        true
    }

    /// Does this occurrence of a name give it a value?
    fn is_bound(&self, name: Node<'t>) -> bool {
        self.w
            .parent(name)
            .is_some_and(|p| is_in(p, "left", name) && p.kind().contains("assignment"))
    }

    /// `session({ secret })`: the entry has the name of the variable. The same question as
    /// [`Question::is_message`].
    fn shorthand_use(&mut self, entry: Node<'t>, name: &str, uses: &mut Uses<'t>) -> bool {
        uses.entries.push((entry, name.to_string()));
        let mut path = vec![name.to_string()];
        let mut cur = entry;
        for _ in 0..MAX_CLIMB {
            let Some(parent) = self.w.parent(cur) else {
                return false;
            };
            match parent.kind() {
                "object" => cur = parent,
                "pair" => {
                    path.extend(self.name(parent));
                    cur = parent;
                }
                "arguments" => {
                    let call = self.w.parent(parent);
                    return call.is_some_and(|c| self.given_to_call(c, cur, &path, uses));
                }
                _ => return false,
            }
        }
        self.w.hit_bound()
    }

    /// Note what a call does with the value, which its argument `argument` is, or holds under the
    /// names `path`. Does it write a message?
    fn given_to_call(
        &mut self,
        call: Node<'t>,
        argument: Node<'t>,
        path: &[String],
        uses: &mut Uses<'t>,
    ) -> bool {
        let Some(called) = self.called(call) else {
            return false;
        };
        uses.key |= self.ask.takes_key(call, &called, argument, path);
        uses.access |= self.ask.access_calls.iter().any(|r| r.is_match(&called));
        self.ask.log_calls.is_match(&called)
    }

    /// Is the value compared with one that the code does not hold itself?
    fn is_compared(&mut self, comparison: Node<'t>, value: Node<'t>) -> bool {
        let (left, right) = if comparison.kind() == "comparison_operator" {
            let operator = comparison
                .child_by_field_name("operators")
                .map(|o| text(o, self.w.src()).into_owned());
            if !matches!(operator.as_deref(), Some("==" | "!=")) {
                return false;
            }
            match self.children(comparison).as_deref() {
                Some([left, right]) => (*left, *right),
                _ => return false,
            }
        } else {
            if !self.is_operator(comparison, &["===", "==", "!==", "!="]) {
                return false;
            }
            let left = comparison.child_by_field_name("left");
            match left.zip(comparison.child_by_field_name("right")) {
                Some(sides) => sides,
                None => return false,
            }
        };
        let other = unwrap_expr(if left.id() == value.id() { right } else { left });
        let known = crate::syntax::literal(other, self.w.src(), self.w.lang()).is_some()
            || string_literal(other, self.w.src(), self.w.lang()).is_some()
            || matches!(other.kind(), "undefined" | "null" | "none")
            || module_constant(self.w, other).is_some();
        !known && self.read(other, 0).is_none()
    }

    /// What the entries or arguments beside `entry`, which has the name `name`, say about the
    /// service that the value opens. `{ port, adminPassword }` holds the settings of an
    /// application: the entry says itself what it opens, and `port` is where the application
    /// listens. The `password` beside a `host` may belong to another service, and does when a
    /// database is named too or a call takes the two.
    fn beside(&mut self, entry: Node<'t>, name: &str) -> Beside {
        let Some(holder) = self.w.parent(entry) else {
            return Beside::Nothing;
        };
        let Some(entries) = self.children(holder) else {
            return Beside::Nothing;
        };
        let (mut address, mut service) = (false, false);
        for other in entries.into_iter().filter(|e| e.id() != entry.id()) {
            let Some(other) = self.name(other).map(|n| normalize_name(&n)) else {
                continue;
            };
            address |= self.ask.address.is_match(&other);
            service |= self.ask.connection.is_match(&other);
        }
        let says_so = self.ask.own_access.qualifies(&normalize_name(name));
        let is_given = entry.kind() == "keyword_argument"
            || self
                .w
                .parent(holder)
                .is_some_and(|p| matches!(p.kind(), "arguments" | "argument_list"));
        match (service, address) {
            (true, _) if says_so => Beside::Unclear,
            (true, _) => Beside::Service,
            (false, true) if says_so => Beside::Nothing,
            (false, true) if is_given => Beside::Service,
            (false, true) => Beside::Unclear,
            (false, false) => Beside::Nothing,
        }
    }

    /// Does the text around the value go into a message? One that is given to a variable first is
    /// not followed.
    fn is_logged(&mut self, node: Node<'t>) -> bool {
        let mut cur = node;
        for _ in 0..MAX_CLIMB {
            let Some(parent) = self.w.parent(cur) else {
                return false;
            };
            if matches!(parent.kind(), "arguments" | "argument_list") {
                let call = self.w.parent(parent).and_then(|c| self.called(c));
                return call.is_some_and(|path| self.ask.log_calls.is_match(&path));
            }
            let kind = parent.kind();
            if kind.ends_with("_statement") || kind.ends_with("_declaration") || is_function(kind) {
                return false;
            }
            cur = parent;
        }
        self.w.hit_bound()
    }

    // -----------------------------------------------------------------------------------------
    // What stands against it

    /// Does a condition about the environment keep the code away from the text in production?
    fn is_outside_production(&mut self, value: Node<'t>) -> bool {
        let Some(conditions) = conditions_around(self.w, value, None) else {
            return false;
        };
        conditions.iter().any(|condition| {
            let branch = condition.branch.clone();
            let mut e = Eval::new(self.w, None, self.c, Counting::Any, branch);
            let away = e.keeps_away(condition, World::Production);
            let names: Vec<String> = e.settings.iter().map(|s| normalize_name(&s.name)).collect();
            let of_environment = names
                .iter()
                .any(|n| e.names_flag(n) || self.c.environment_names.is_match(n));
            away && of_environment && !self.leads_in_production(condition)
        })
    }

    /// Does the condition that chooses the text come out for it in production, whatever the
    /// setting is?
    fn is_chosen_in_production(&mut self, value: Node<'t>) -> bool {
        let Some(conditions) = conditions_around(self.w, value, None) else {
            return false;
        };
        let nearest = conditions.first();
        nearest.is_some_and(|condition| self.leads_in_production(condition))
    }

    /// Does the condition lead to its branch in production, as far as it asks for settings whose
    /// value there is known exactly?
    fn leads_in_production(&mut self, condition: &Condition<'t>) -> bool {
        self.in_production(condition.test, condition, 0) == Some(condition.wanted)
    }

    /// Do the file, or the class, function or entry around the text, have the name of settings
    /// for development?
    fn is_for_development(&mut self, value: Node<'t>, path: &str) -> bool {
        if is_development_file(self.c, path) {
            return true;
        }
        let places = &self.c.development_places;
        let index = self.w.unit().index();
        let (start, end) = (value.start_byte(), value.end_byte());
        let mut around = index.enclosing_names(start, end);
        around.extend(index.scope_names(start, end, Some(DefKind::Class)));
        let named: Vec<String> = around
            .iter()
            .map(|n| normalize_name(n))
            .filter(|n| places.is_match(n))
            .collect();
        let is_unclear = |n: &String| self.ask.unclear_places.is_match(n);
        !named.is_empty()
            && (!named.iter().all(is_unclear) || self.is_among_environments(value, &named))
    }

    /// Does an entry, variable or class around the text that has one of the names `named` stand
    /// beside another one that is named for an environment (`{ local: ..., production: ... }`)?
    fn is_among_environments(&mut self, value: Node<'t>, named: &[String]) -> bool {
        let c = self.c;
        let of_environment =
            |n: &str| c.development_places.is_match(n) || c.production_places.is_match(n);
        let mut cur = value;
        while let Some(holder) = self.w.parent(cur) {
            if !self.w.spend(1) {
                return false;
            }
            if self.place_name(cur).is_some_and(|n| named.contains(&n)) {
                let Some(others) = self.children(holder) else {
                    return false;
                };
                let mut others = others.into_iter().filter(|o| o.id() != cur.id());
                if others.any(|o| self.place_name(o).is_some_and(|n| of_environment(&n))) {
                    return true;
                }
            }
            cur = holder;
        }
        false
    }

    /// The (normalised) name of an entry, a class or the variable of a statement.
    fn place_name(&self, node: Node<'t>) -> Option<String> {
        let named = match node.kind() {
            "pair" | "keyword_argument" => node,
            "class_definition" | "class_declaration" => node.child_by_field_name("name")?,
            "expression_statement" => first_named(node)?.child_by_field_name("left")?,
            "lexical_declaration" | "variable_declaration" => {
                first_named(node)?.child_by_field_name("name")?
            }
            "export_statement" => return self.place_name(first_named(node)?),
            _ => return None,
        };
        self.name(named).map(|n| normalize_name(&n))
    }

    /// Does the expression hold one of these names, as an identifier or as a text?
    fn mentions(&mut self, node: Node<'t>, names: &[String]) -> bool {
        self.holds_name(node, names, &NAMES_AND_TEXTS) == Some(true)
    }

    /// Does the expression hold a node of these kinds with one of these names? None when it is too
    /// long to tell.
    fn holds_name(&mut self, node: Node<'t>, names: &[String], kinds: &[&str]) -> Option<bool> {
        let mut stack = vec![node];
        for _ in 0..MAX_TEST_NODES {
            let Some(n) = stack.pop() else {
                return Some(false);
            };
            let is_name = kinds.contains(&n.kind());
            if is_name && self.name(n).is_some_and(|name| names.contains(&name)) {
                return Some(true);
            }
            stack.extend(self.children(n)?);
        }
        self.w.hit_bound();
        None
    }
}

/// One finding for a variable of a unit: the hits of a rule about published fallbacks, from
/// `first` on, are joined by the setting they name. The first that nothing stands against stays,
/// and says where the others are. A text that another rule reports as a secret in the code, also in
/// the constant that holds it, is one finding too: that of the other rule, unless only this one is
/// listed or the other rule is held for review.
///
/// Returns the secrets of the hits that go: they are masked like those of any other finding,
/// because another rule may quote their line.
pub(crate) fn join(rules: &[Rule], hits: &mut Vec<Hit>, first: usize) -> Vec<SecretRange> {
    let is_fallback = |h: &Hit| {
        rules.get(h.rule).is_some_and(|r| match &r.body {
            Body::Code(code) => code.where_.iter().any(|p| p.asks_fallback()),
            _ => false,
        })
    };
    let own: Vec<bool> = hits.iter().map(is_fallback).collect();
    if !own.iter().skip(first).any(|o| *o) {
        return Vec::new();
    }
    let mut gone = vec![false; hits.len()];
    let secret = |h: &Hit| h.secret.as_ref().map(|s| (s.range.start, s.range.end));
    // The hits of the other rules, by where the secret stands.
    let mut by_secret: BTreeMap<(usize, usize), Vec<usize>> = BTreeMap::new();
    for (j, other) in hits.iter().enumerate().skip(first) {
        if let Some(range) = secret(other).filter(|_| own.get(j) == Some(&false)) {
            by_secret.entry(range).or_default().push(j);
        }
    }
    for (i, h) in hits.iter().enumerate().skip(first) {
        if own.get(i) != Some(&true) {
            continue;
        }
        let same = secret(h).and_then(|range| by_secret.get(&range));
        for j in same.into_iter().flatten().copied() {
            let Some(other) = hits.get(j) else { continue };
            if rules.get(other.rule).map(|r| r.class) != rules.get(h.rule).map(|r| r.class) {
                continue;
            }
            let in_review = |h: &Hit| rules.get(h.rule).is_some_and(|r| r.held_for_review);
            let is_better = in_review(other) || (other.held.is_some() && h.held.is_none());
            let loser = if is_better { j } else { i };
            if let Some(g) = gone.get_mut(loser) {
                *g = true;
            }
        }
    }
    let mut by_name: BTreeMap<(usize, String), Vec<usize>> = BTreeMap::new();
    for (i, h) in hits.iter().enumerate().skip(first) {
        if !own.get(i).copied().unwrap_or(false) || gone.get(i).copied().unwrap_or(true) {
            continue;
        }
        if let Some(name) = setting_of(h) {
            by_name.entry((h.rule, name)).or_default().push(i);
        }
    }
    for places in by_name.values().filter(|p| p.len() > 1) {
        let at = |i: &usize| hits.get(*i).map(|h| (h.held.is_some(), h.range.start));
        let Some(stays) = places.iter().copied().min_by_key(|i| at(i)) else {
            continue;
        };
        let mut others: Vec<usize> = places.iter().copied().filter(|i| *i != stays).collect();
        others.sort_by_key(|i| at(i).map(|(_, start)| start));
        let next = others
            .first()
            .and_then(|i| hits.get(*i))
            .map(|h| h.range.start);
        for i in &others {
            if let Some(g) = gone.get_mut(*i) {
                *g = true;
            }
        }
        if let (Some(h), Some(at)) = (hits.get_mut(stays), next) {
            let note = match others.len() {
                1 => "A text takes the place of this setting on line {line} too.".to_string(),
                n => format!(
                    "A text takes the place of this setting on line {{line}} and at {} more of \
                     this file too.",
                    match n - 1 {
                        1 => "one place".to_string(),
                        more => format!("{more} places"),
                    }
                ),
            };
            h.also = Some(Also { note, at });
        }
    }
    let mut secrets = Vec::new();
    let mut index = 0;
    hits.retain_mut(|h| {
        index += 1;
        let goes = gone.get(index - 1) == Some(&true);
        if goes {
            secrets.extend(h.secret.take());
        }
        !goes
    });
    secrets
}

/// Is the file one of settings for development, by its name and the folder it stands in:
/// `config.dev.js`, `local_settings.py`, `config/local.js`? A word such as `local` in the name of
/// any other file says something else (`auth/local.js`).
fn is_development_file(c: &Configuration, path: &str) -> bool {
    let mut parts = path.rsplit(['/', '\\']);
    let file = parts.next().unwrap_or(path);
    let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
    let name = normalize_name(&stem.replace('.', "_"));
    let of_settings = |name: &str| {
        speaks_of_settings(c, name)
            || name
                .strip_suffix('s')
                .is_some_and(|one| speaks_of_settings(c, one))
    };
    c.development_places.is_match(&name)
        && (of_settings(&name)
            || parts
                .next()
                .is_some_and(|folder| of_settings(&normalize_name(folder))))
}

/// The setting that a hit about a published fallback names.
fn setting_of(h: &Hit) -> Option<String> {
    let settings = match (&h.present, &h.held) {
        (Some(present), _) => &present.settings,
        (None, Some(held)) => &held.switch.as_ref()?.settings,
        (None, None) => return None,
    };
    settings.named.first()?.name.clone()
}
