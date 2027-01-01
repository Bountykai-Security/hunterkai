//! What the other files of a scan show of a token that a function takes
//! ([`crate::settings::GivenIn::Token`]).
//!
//! Each file says whether it passes the function something from outside
//! ([`SettingValue::Sent`]): in a call, by handing the function itself to something that calls it,
//! or in a way that is not read, such as a class that extends the asked one and may be made in a
//! third file. A name alone tells which function is called, so whatever may be the function
//! counts: a name that is imported from anywhere, a member of an object that some other code
//! passes along, a method of any object. Two answers take that back:
//!
//! * a call that names a module of the scan by a relative path (`require("./csv").claimsOf`)
//!   carries the module, and the file that is this module says when it defines a function of that
//!   name itself ([`SettingValue::Defined`]);
//! * a method may override one that a package calls. When the class extends one that may come from
//!   a package or from the project, the file that defines this class says so
//!   ([`SettingValue::Base`]).

use std::collections::BTreeSet;

use hunterkai_parse::Node;

use crate::bindings::{Bound, bindings_of, class_around, function_around, is_class};
use crate::context::UnitContext;
use crate::exports::{Exported, exported, exported_at};
use crate::functions::{functions_called, functions_named, is_own_object, own_class};
use crate::index::DefKind;
use crate::settings::{
    BaseClass, Module, SettingValue, TokenParameter, calls_of_required, ends_with, extends,
    imported_names, is_module, module_itself, module_named, modules_of, required_places,
};
use crate::syntax::{self, ArgFound, Via, name_of, named_children, text, unwrap_expr};
use crate::tokens::given::{is_constructor, is_from_outside, is_reference, subclasses};
use crate::tokens::order::spelled;
use crate::tokens::origin::Origins;
use crate::tokens::{MAX_NODES, Tokens, is_call};
use crate::value_uses::{Walk, is_function, occurrences_of};

/// The classes from other modules that a class extends, also through classes of its own file.
pub(super) enum Bases {
    /// These, and no package calls what the class defines, unless one stands behind them.
    Read(Vec<Extended>),
    /// A package's class, whose code may call any method, or something that is not read.
    Unread,
}

/// A class that may be defined in another file of the scan.
#[derive(Clone, Debug)]
pub(super) struct Extended {
    /// The API path it is imported by.
    path: String,
    /// Its name in the module; None when it is the module itself.
    name: Option<String>,
}

impl Extended {
    fn new(w: &Walk<'_, '_>, path: String) -> Extended {
        let name = member_named(w, &path).map(str::to_string);
        Extended { path, name }
    }

    /// The class, with the modules it may stand in, as seen from the file at `importer`.
    pub(super) fn located(self, importer: &str, py: bool) -> BaseClass {
        let modules = match self.name {
            None if !py => module_itself(&self.path, importer),
            _ => modules_of(&self.path, importer, true, py),
        };
        BaseClass {
            modules,
            in_project: self.path.starts_with('.'),
            name: self.name,
        }
    }
}

/// What an API path names of the module it is imported from. None when it is the module itself:
/// `./member.service` is a file with a dot in its name, unless the unit imports `./member`.
fn member_named<'p>(w: &Walk<'_, '_>, path: &'p str) -> Option<&'p str> {
    let start = path.rfind('/').map_or(0, |i| i + 1);
    let (_, name) = path[start..].trim_start_matches('.').rsplit_once('.')?;
    let modules = &w.unit().index().modules;
    let mut dots = path[start..].match_indices('.').map(|(i, _)| start + i);
    let imports = |module: &str| modules.binary_search_by(|m| m.as_str().cmp(module)).is_ok();
    let named = w.py() || dots.any(|dot| imports(&path[..dot]));
    (named && name != "default").then_some(name)
}

/// The classes that a class extends and that other modules define.
pub(super) fn bases_of<'t>(w: &mut Walk<'_, 't>, o: &Origins, class: Node<'t>) -> Bases {
    let (src, py) = (w.src(), w.py());
    let mut out = Vec::new();
    let mut left = vec![class];
    let mut seen = BTreeSet::new();
    let declared = declarations(w.unit());
    while let Some(cur) = left.pop() {
        if !w.spend(declared.len() + 1) {
            return Bases::Unread;
        }
        if !seen.insert(cur.id()) {
            continue;
        }
        if is_class(cur.kind()) || cur.kind() == "interface_declaration" {
            left.extend(heritage(cur));
            continue;
        }
        match cur.kind() {
            "identifier"
            | "type_identifier"
            | "attribute"
            | "member_expression"
            | "nested_type_identifier" => {}
            // `PassportStrategy(Strategy)`, `Generic[T]`, `Base<T>`.
            _ => {
                let parts = named_children(cur).into_iter();
                left.extend(parts.filter(|n| n.kind() != "type_arguments"));
                continue;
            }
        }
        let imports = &w.unit().index().imports;
        let resolved = w.unit().resolve(cur).filter(|r| r.via != Via::Global);
        let path = resolved
            .map(|r| r.path.clone())
            .or_else(|| imports.get(text(cur, src).as_ref()).cloned());
        if let Some(path) = path {
            let plain = |p: &String| path == *p || path.starts_with(&format!("{p}."));
            if o.plain_bases.iter().any(plain) {
                continue;
            }
            let local = path.starts_with('.');
            if !local && modules_of(&path, "", true, py).is_empty() {
                return Bases::Unread;
            }
            out.push(Extended::new(w, path));
            continue;
        }
        if cur.kind() != "identifier" && cur.kind() != "type_identifier" {
            // A member of something that is not imported here.
            return Bases::Unread;
        }
        // A class of the same file, or one of the language itself.
        let written = text(cur, src);
        let named = |n: Node<'t>| n.child_by_field_name("name");
        let own = |c: &&Node<'t>| named(**c).is_some_and(|n| text(n, src) == written);
        let own: Vec<Node<'t>> = declared.iter().filter(own).copied().collect();
        if own.is_empty() {
            let Some(bindings) = bindings_of(w, cur) else {
                return Bases::Unread;
            };
            if py && imports_everything(w) {
                return Bases::Unread;
            }
            // `const Base = mixin(Strategy)`; a parameter may be any class.
            for site in bindings.sites {
                match site.bound {
                    Bound::Value(v) => left.push(v),
                    _ => return Bases::Unread,
                }
            }
        }
        left.extend(own);
    }
    Bases::Read(out)
}

/// The classes and interfaces that a declaration names as those it extends or implements.
fn heritage(class: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = class.walk();
    let holders = class.children(&mut cursor).filter(|c| {
        matches!(
            c.kind(),
            "argument_list" | "class_heritage" | "extends_type_clause"
        )
    });
    let named = holders.flat_map(named_children);
    named
        .flat_map(|n| match n.kind() {
            "extends_clause" | "implements_clause" => named_children(n),
            _ => vec![n],
        })
        // `class Member(Base, metaclass=ABCMeta)`, and the types a generic class is used with.
        .filter(|n| !matches!(n.kind(), "keyword_argument" | "type_arguments"))
        .collect()
}

/// The classes, interfaces and types that a unit declares.
fn declarations<'t>(unit: &UnitContext<'t>) -> Vec<Node<'t>> {
    let root = unit.parsed.root();
    let defs = unit.index().defs.iter();
    let classes = defs.filter(|d| d.kind == DefKind::Class);
    let mut out: Vec<Node<'t>> = classes
        .filter_map(|d| root.named_descendant_for_byte_range(d.start, d.end))
        .map(|n| n.child_by_field_name("definition").unwrap_or(n))
        .collect();
    let exported = |n: Node<'t>| n.child_by_field_name("declaration").unwrap_or(n);
    let statements = named_children(root).into_iter().map(exported);
    out.extend(
        statements
            .filter(|n| matches!(n.kind(), "interface_declaration" | "type_alias_declaration")),
    );
    out
}

/// Does a module of Python take every name of another one (`from members import *`)?
fn imports_everything(w: &Walk<'_, '_>) -> bool {
    named_children(w.unit().parsed.root())
        .into_iter()
        .filter(|n| n.kind() == "import_from_statement")
        .any(|n| {
            named_children(n)
                .iter()
                .any(|c| c.kind() == "wildcard_import")
        })
}

/// Does the unit read a member of this name other than to call it (`server.auth(members.read)`,
/// `this.read.bind(this)`)? Whatever takes it may call it. A work bound answers yes.
pub(super) fn is_member_handed_over<'t>(w: &mut Walk<'_, 't>, name: &str) -> bool {
    let Some(places) = member_places(w, name) else {
        return true;
    };
    places
        .into_iter()
        .any(|m| is_reference(w, m) || is_called_through(w, m))
}

/// The member expressions of the unit that read a member of this name. None (and the question
/// bounded) when that is too much to read.
fn member_places<'t>(w: &mut Walk<'_, 't>, name: &str) -> Option<Vec<Node<'t>>> {
    let places = spelled(w, name)?;
    let mut out = Vec::new();
    for place in places {
        let Some(parent) = w.parent(place) else {
            continue;
        };
        let holds = |field: &str| {
            parent
                .child_by_field_name(field)
                .is_some_and(|c| c.id() == place.id())
        };
        if holds("property") || holds("attribute") {
            out.push(parent);
        }
    }
    Some(out)
}

/// Is a function called through a method of its own (`read.call(null, token)`), or bound to its
/// object for somebody who calls it?
fn is_called_through<'t>(w: &Walk<'_, 't>, function: Node<'t>) -> bool {
    let through = w.parent(function).filter(|p| {
        let object = p.child_by_field_name("object");
        p.kind() == "member_expression" && object.is_some_and(|o| o.id() == function.id())
    });
    let name = through.and_then(|p| name_of(p, w.src(), w.lang()));
    name.is_some_and(|n| matches!(n.as_str(), "bind" | "call" | "apply"))
}

/// What a unit of another file shows of a token that a function takes, each answer with the place
/// that shows it. `path` is the file's.
pub(crate) fn callers_of<'t>(
    w: &mut Walk<'_, 't>,
    tokens: &Tokens,
    asked: &TokenParameter,
    name: &str,
    path: &str,
) -> Vec<(SettingValue, usize)> {
    let imported = imported_names(w, &asked.functions, asked.module.as_ref(), path);
    let mut callers = Callers {
        w,
        tokens,
        asked,
        name,
        path,
        imported,
        out: BTreeSet::new(),
    };
    callers.read_bases();
    callers.read_definitions();
    callers.read_calls();
    callers.read_references();
    callers.read_exports();
    if asked.constructor {
        callers.read_subclasses();
    }
    callers.out.into_iter().collect()
}

struct Callers<'x, 'q, 't> {
    w: &'x mut Walk<'q, 't>,
    tokens: &'x Tokens,
    asked: &'x TokenParameter,
    /// The name of the parameter.
    name: &'x str,
    path: &'x str,
    /// The names under which the unit imports the function.
    imported: Vec<&'q str>,
    out: BTreeSet<(SettingValue, usize)>,
}

impl<'q, 't> Callers<'_, 'q, 't> {
    fn sent(&mut self, through: Option<Module>, at: usize) {
        self.out.insert((SettingValue::Sent(through), at));
    }

    fn is_function_name(&self, name: &str) -> bool {
        self.asked.functions.iter().any(|f| f == name)
    }

    /// Does this file define a class that the one asked about extends, and is no package behind
    /// it?
    fn read_bases(&mut self) {
        let here = Module::of_file(self.path);
        for base in &self.asked.bases {
            if !base.modules.iter().any(|m| m.is_file(&here)) {
                continue;
            }
            let declared = declarations(self.w.unit());
            let mut same: Vec<Node<'t>> = Vec::new();
            for d in &declared {
                let own = d.child_by_field_name("name");
                let named = base
                    .name
                    .as_deref()
                    .is_some_and(|name| own.is_some_and(|n| text(n, self.w.src()) == name));
                if named || exported(self.w, *d).is(base.name.as_deref()) {
                    same.push(*d);
                }
            }
            let mut plain = !same.is_empty();
            for class in same {
                let bases = bases_of(self.w, &self.tokens.origins, class);
                plain &= matches!(bases, Bases::Read(bases) if bases.is_empty());
            }
            if plain {
                self.out.insert((SettingValue::Base(here.clone()), 0));
            } else if base.in_project || !declared.is_empty() {
                self.sent(None, 0);
            }
        }
    }

    /// Does this file define and hand out a function of the name itself?
    fn read_definitions(&mut self) {
        if self.asked.method || self.asked.constructor {
            return;
        }
        for name in &self.asked.functions {
            if self.w.unit().index().imports.contains_key(name) {
                continue;
            }
            for f in functions_named(self.w, name).unwrap_or_default() {
                let of_module = own_class(self.w, f).is_none()
                    && matches!(function_around(self.w, f), Some(None));
                let handed_out = match self.w.py() {
                    true => of_module,
                    false => of_module && exported(self.w, f).is(Some(name)),
                };
                if handed_out {
                    let here = Module::of_file(self.path);
                    self.out
                        .insert((SettingValue::Defined(here), f.start_byte()));
                }
            }
        }
    }

    /// The calls that may run the function, and pass it something from outside.
    fn read_calls(&mut self) {
        let position = self.asked.position.and_then(|p| usize::try_from(p).ok());
        for call in self.calls() {
            let mut passed = Vec::new();
            passed.extend(position.map(|p| syntax::arg_at(call, p)));
            if self.w.py() {
                // The name is normalised in the question, as the words of the keyword are here.
                passed.push(self.keyword(call));
            }
            let from_outside = passed.into_iter().any(|a| match a {
                ArgFound::Found(a) => is_from_outside(self.w, self.tokens, a),
                ArgFound::Absent => false,
                // `read(*arguments)`
                ArgFound::Unknown => true,
            });
            if from_outside {
                let through = callee_of(call).and_then(|c| self.module_of(c));
                self.sent(through, call.start_byte());
            }
        }
    }

    /// The argument that a Python call passes by the name of the parameter.
    fn keyword(&self, call: Node<'t>) -> ArgFound<'t> {
        let arguments = call.child_by_field_name("arguments");
        for a in arguments.map(named_children).unwrap_or_default() {
            match a.kind() {
                "dictionary_splat" => return ArgFound::Unknown,
                "keyword_argument" => {
                    let name = a.child_by_field_name("name");
                    let name = name.map(|n| text(n, self.w.src()));
                    if name.is_some_and(|n| crate::names::normalize_name(&n) == self.name)
                        && let Some(value) = a.child_by_field_name("value")
                    {
                        return ArgFound::Found(value);
                    }
                }
                _ => {}
            }
        }
        ArgFound::Absent
    }

    /// The calls of the unit that may run the function.
    fn calls(&mut self) -> Vec<Node<'t>> {
        let unit = self.w.unit();
        let mut names: BTreeSet<&str> = self.asked.functions.iter().map(String::as_str).collect();
        names.extend(self.imported.iter().copied());
        if self.asked.module.is_some() {
            names.insert("default");
        }
        let mut found: Vec<Node<'t>> = Vec::new();
        for name in &names {
            found.extend_from_slice(unit.calls_to(name));
        }
        if self.asked.constructor {
            for name in ["super", "__init__", "cls", "__class__"] {
                found.extend_from_slice(unit.calls_to(name));
            }
        }
        if !self.w.spend(found.len()) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for call in found {
            if self.may_run(call) {
                out.push(call);
            }
        }
        out.extend(calls_of_required(
            self.w,
            self.asked.module.as_ref(),
            self.path,
        ));
        if self.asked.constructor {
            for extending in self.extending() {
                out.extend_from_slice(unit.calls_to(&extending));
            }
        }
        out
    }

    /// May the call run the function?
    fn may_run(&mut self, call: Node<'t>) -> bool {
        let Some(callee) = callee_of(call) else {
            return false;
        };
        let written = match text(callee, self.w.src()).as_ref() {
            "super" => Some("super".to_string()),
            _ => name_of(callee, self.w.src(), self.w.lang()),
        };
        let Some(written) = written else {
            return false;
        };
        if self.asked.constructor
            && (is_constructor(&written) || matches!(written.as_str(), "cls" | "__class__"))
        {
            // `super().__init__(token)` in a class that extends the asked one.
            let class = class_around(self.w, call);
            return class.is_some_and(|c| self.extends_asked(c));
        }
        let object = callee
            .child_by_field_name("object")
            .or_else(|| callee.child_by_field_name("value"));
        let method = self.asked.method && !self.asked.constructor;
        if let Some(resolved) = self.w.unit().resolve(callee)
            && resolved.via != Via::Global
        {
            let module = self.asked.module.as_ref();
            let of_function = |f: &String| ends_with(&resolved.path, f);
            return if method {
                // Any object may be one of the class.
                object.is_some()
            } else {
                self.is_function_name(&written)
                    || self.asked.functions.iter().any(of_function)
                    || module.is_some_and(|m| is_module(&resolved.path, self.path, m))
            };
        }
        let Some(object) = object.map(unwrap_expr) else {
            // A name that the unit does not define itself: taken out of an object, or shared by
            // the scripts of a page.
            return !method && functions_called(self.w, callee).is_none();
        };
        let own = is_own_object(self.w, object) || text(object, self.w.src()).starts_with("super");
        if own {
            return self.is_inherited(call, &written);
        }
        !self.is_own_literal(object)
    }

    /// Does the class around a call leave the method of this name to one that it extends? Also
    /// yes outside of a class.
    fn is_inherited(&mut self, call: Node<'t>, name: &str) -> bool {
        let Some(class) = class_around(self.w, call) else {
            return true;
        };
        let functions = functions_named(self.w, name).unwrap_or_default();
        let defines = functions
            .into_iter()
            .any(|f| own_class(self.w, f).is_some_and(|c| c.id() == class.id()));
        let source = callee_of(call).map(|c| text(c, self.w.src()));
        let above = source.is_some_and(|s| s.starts_with("super"));
        (above || !defines) && !heritage(class).is_empty()
    }

    /// Is the object one that the unit writes down itself (`const members = { read() {} }`)?
    fn is_own_literal(&mut self, object: Node<'t>) -> bool {
        if object.kind() != "identifier" {
            return false;
        }
        let Some(bindings) = bindings_of(self.w, object) else {
            return false;
        };
        let literal = |b: &Bound<'t>| match b {
            Bound::Value(v) => {
                let v = unwrap_expr(*v);
                let spread = |n: &Node<'t>| n.kind() == "spread_element";
                let shorthand = |n: &Node<'t>| n.kind() == "shorthand_property_identifier";
                let entries = named_children(v);
                v.kind() == "object" && !entries.iter().any(|n| spread(n) || shorthand(n))
            }
            Bound::Nothing => true,
            _ => false,
        };
        let sites = bindings.sites;
        !sites.is_empty() && sites.iter().all(|s| literal(&s.bound))
    }

    /// The module of the scan that a callee, or a name that is handed over, names.
    fn module_of(&self, function: Node<'t>) -> Option<Module> {
        if self.asked.method || self.asked.constructor {
            return None;
        }
        let resolved = self.w.unit().resolve(function)?;
        if resolved.via == Via::Global {
            return None;
        }
        let functions = self.asked.functions.iter();
        let mut members = functions.filter_map(|f| resolved.path.strip_suffix(f.as_str()));
        let module = members.find_map(|m| m.strip_suffix('.'));
        // Python writes the package itself as a dot: `.read` of `from . import read`.
        let module = module.unwrap_or(&resolved.path);
        // `./lib.members` is something in that module.
        let last = module.rsplit('/').next().unwrap_or(module);
        let member = last.trim_start_matches('.').contains('.') && !self.w.py();
        (!member)
            .then(|| module_named(module, self.path, self.w.py()))
            .flatten()
    }

    /// The places that hand the function itself to something that may call it.
    fn read_references(&mut self) {
        // `server.auth(read)`, where the name is imported, taken out of an object, or bound by
        // nothing in the unit.
        let mut names: BTreeSet<&str> = self.imported.iter().copied().collect();
        if !self.asked.method || self.asked.constructor {
            names.extend(self.asked.functions.iter().map(String::as_str));
        }
        for name in names {
            let Some(places) = occurrences_of(self.w, name.as_bytes(), MAX_NODES) else {
                return self.sent(None, 0);
            };
            for place in places {
                if !(is_reference(self.w, place.node) || is_called_through(self.w, place.node)) {
                    continue;
                }
                let elsewhere = |b: &Bound<'t>| matches!(b, Bound::Import | Bound::Field { .. });
                let from_elsewhere = self.imported.contains(&name)
                    || bindings_of(self.w, place.node).is_none_or(|b| {
                        b.sites.is_empty() || b.sites.iter().any(|s| elsewhere(&s.bound))
                    });
                if from_elsewhere {
                    let through = self.module_of(place.node);
                    self.sent(through, place.node.start_byte());
                }
            }
        }
        // `server.auth(members.read)`, also when nothing says what `members` is.
        for name in &self.asked.functions {
            let Some(places) = member_places(self.w, name) else {
                return self.sent(None, 0);
            };
            for place in places {
                let given = exported_at(self.w, place);
                if is_reference(self.w, place)
                    || is_called_through(self.w, place)
                    || self.is_renamed(&given)
                {
                    let through = self.module_of(place);
                    self.sent(through, place.start_byte());
                }
            }
        }
        // `server.auth(require("./read"))`
        for required in required_places(self.w, self.asked.module.as_ref(), self.path) {
            let member = self.w.parent(required).filter(|p| {
                p.kind() == "member_expression"
                    && name_of(*p, self.w.src(), self.w.lang()).as_deref() == Some("default")
            });
            let value = member.unwrap_or(required);
            let given = exported_at(self.w, value);
            let bound = self.w.parent(value).map(|p| p.kind()) == Some("variable_declarator");
            if (is_reference(self.w, value) && !bound) || self.is_renamed(&given) {
                self.sent(None, value.start_byte());
            }
        }
    }

    /// Does the module hand the function out under a name that no question asks for?
    fn is_renamed(&self, given: &Exported) -> bool {
        given.whole || given.names.iter().any(|n| !self.is_function_name(n))
    }

    /// The statements that hand the function on under another name, for a third file to call.
    fn read_exports(&mut self) {
        for i in 0..self.imported.len() {
            let Some(name) = self.imported.get(i).copied() else {
                break;
            };
            // `from .members import read as reader` in the file of a package.
            if self.w.py() && self.path.ends_with("__init__.py") && !self.is_function_name(name) {
                self.sent(None, 0);
            }
            let Some(places) = occurrences_of(self.w, name.as_bytes(), MAX_NODES) else {
                return self.sent(None, 0);
            };
            for place in places {
                let given = exported_at(self.w, place.node);
                if self.is_renamed(&given) {
                    self.sent(None, place.node.start_byte());
                }
            }
        }
        if self.w.py() {
            return;
        }
        // `export { read as reader } from "./members"`
        let (src, lang) = (self.w.src(), self.w.lang());
        let statements = named_children(self.w.unit().parsed.root());
        if !self.w.spend(statements.len()) {
            return;
        }
        for statement in statements {
            let source = statement.child_by_field_name("source");
            let source = source.and_then(|s| syntax::string_literal(s, src, lang));
            let Some(source) = source.filter(|_| statement.kind() == "export_statement") else {
                continue;
            };
            let module = self.asked.module.as_ref();
            let home = module.is_some_and(|m| is_module(&source.value, self.path, m));
            let clauses = named_children(statement).into_iter();
            for clause in clauses.filter(|c| c.kind() == "export_clause") {
                for specifier in named_children(clause) {
                    let part = |field: &str| {
                        specifier
                            .child_by_field_name(field)
                            .map(|n| text(n, src).into_owned())
                    };
                    let Some(name) = part("name") else {
                        continue;
                    };
                    let alias = part("alias").unwrap_or_else(|| name.clone());
                    let whole = home && name == "default";
                    if (whole || self.is_function_name(&name)) && !self.is_function_name(&alias) {
                        self.sent(None, specifier.start_byte());
                    }
                }
            }
        }
    }

    /// The classes of the unit that extend the one asked about, by their names.
    fn extending(&mut self) -> Vec<String> {
        let mut names: BTreeSet<String> = self.asked.functions.iter().cloned().collect();
        names.extend(self.imported.iter().map(|n| n.to_string()));
        let mut out = BTreeSet::new();
        for name in names {
            out.extend(subclasses(self.w, &name));
        }
        out.into_iter().collect()
    }

    fn extends_asked(&mut self, class: Node<'t>) -> bool {
        let mut names: Vec<&str> = self.asked.functions.iter().map(String::as_str).collect();
        names.extend(self.imported.iter().copied());
        if names.iter().any(|n| extends(self.w.src(), class, n)) {
            return true;
        }
        let own = class.child_by_field_name("name");
        let own = own.map(|n| text(n, self.w.src()).into_owned());
        own.is_some_and(|n| self.extending().contains(&n))
    }

    /// A class that extends the one asked about and has no constructor of its own is made with
    /// the token too, and a third file may do that.
    fn read_subclasses(&mut self) {
        let unit = self.w.unit();
        for name in self.extending() {
            let classes = declarations(unit)
                .into_iter()
                .filter(|c| is_class(c.kind()));
            for class in classes {
                let own = class.child_by_field_name("name");
                if own.is_none_or(|n| text(n, self.w.src()) != name.as_str()) {
                    continue;
                }
                let body = class.child_by_field_name("body");
                let methods = body.map(named_children).unwrap_or_default();
                if !self.w.spend(methods.len()) {
                    return;
                }
                let makes_itself = methods.into_iter().any(|m| {
                    let m = m.child_by_field_name("definition").unwrap_or(m);
                    let name = m.child_by_field_name("name");
                    is_function(m.kind())
                        && name.is_some_and(|n| is_constructor(&text(n, self.w.src())))
                });
                if !makes_itself && (self.w.py() || exported(self.w, class).any()) {
                    self.sent(None, class.start_byte());
                }
            }
        }
    }
}

/// The function that a call names.
fn callee_of(call: Node<'_>) -> Option<Node<'_>> {
    debug_assert!(is_call(call.kind()));
    call.child_by_field_name("function")
        .or_else(|| call.child_by_field_name("constructor"))
        .map(unwrap_expr)
}
