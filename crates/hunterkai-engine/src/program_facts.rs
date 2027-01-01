//! What occurrence ids and cone signatures read of the lowered program. The program is freed
//! before the records are written, so this is read while it is there ([`ProgramFacts::read`]).
//!
//! * **Names.** What tells the functions without a name of their own apart ([`Callbacks`]).
//! * **Functions inside statements.** `exec(command, (err, out) => { ... })` holds a function that
//!   runs when the call is done. What it does is not what was reported, so the text of a
//!   reported statement leaves the functions written inside it out ([`ProgramFacts::inside`]).
//! * **Routes of a handler and the checks in front of it.** The route inventory knows the method and
//!   the path of each route, and what runs before its handler: decorators, middleware,
//!   dependencies, base classes and listed check classes, and the checks the handler makes itself. A
//!   signature covers the routes of the handlers around each place of its evidence
//!   ([`ProgramFacts::routes_around`]), so that a record lapses when a check is removed, when the page
//!   moves to another path, and when the same handler gets one more route.
//!
//! Which checks of a route count:
//!
//! * those attached to the route or the handler itself, whatever their purpose, and those the
//!   handler's own body makes;
//! * those attached to its router or application, or inherited from further out, when the spec
//!   packs or the check's own body tell that it is a check. Middleware of the whole application
//!   whose purpose is not known (a request logger) stays out: adding one is no reason to look at
//!   every finding again.
//!
//! The inventory names the place that binds a check, not the one that attaches it, so the values
//! a registration is given are read from the program ([`given`]).
//!
//! A check counts by its name and, where the code asks something of it, by that code
//! ([`ProgramFacts::read_checks`]): the decorator, the call (`requireRole("admin")`), or what is written
//! in the registration or in the handler. A check that is only named there counts by its name: its own
//! code is no part of the signature.
//!
//! The kind of a check, its rule and what the route policy says about it stay out too: they change
//! with a release or with the policy, not with the code.

use std::collections::{BTreeMap, BTreeSet};

use hunterkai_core::hash::hash_fields;
use hunterkai_core::inventory::{CheckBasis, Route, RouteCheck, RouteCheckVia, RouteInventory};
use hunterkai_core::occurrence::stable_symbol;
use hunterkai_core::record::Location;
use hunterkai_core::{ByteRange, Span};
use hunterkai_flow::FlowCandidate;
use hunterkai_ir::{BindingTarget, Entry, Function, Module, ValueId, ValueKind};
use hunterkai_misuse::SecretSpan;

use crate::callbacks::Callbacks;
use crate::records::{FileTexts, function_in_module, without_module};

/// The handler of a route, and the route as a cone signature hashes it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Handler {
    span: ByteRange,
    /// Its [`address`], then the checks that count, sorted, one per line. After
    /// [`ProgramFacts::read_checks`] a digest of all routes of the handler.
    route: String,
    /// Where the code asks something of one of the checks: path, start and end.
    asked: BTreeSet<(String, u32, u32)>,
}

/// The route handlers of a file, by position.
#[derive(Clone, Debug, Default)]
struct Handlers {
    list: Vec<Handler>,
    /// How far the handlers up to each one reach.
    reach: Vec<u32>,
}

impl Handlers {
    fn sort(&mut self) {
        self.list.sort_unstable();
        self.list.dedup();
        self.reach = reach(self.list.iter().map(|h| h.span));
    }

    /// One entry for each handler, with a digest of all its routes.
    fn join_routes(&mut self) {
        let mut routes: BTreeMap<ByteRange, BTreeSet<String>> = BTreeMap::new();
        for h in std::mem::take(&mut self.list) {
            routes.entry(h.span).or_default().insert(h.route);
        }
        let joined = routes.into_iter().map(|(span, routes)| {
            let routes: Vec<&str> = routes.iter().map(String::as_str).collect();
            Handler {
                span,
                route: hash_fields(&routes).to_hex()[..32].to_string(),
                asked: BTreeSet::new(),
            }
        });
        self.list = joined.collect();
        self.sort();
    }

    /// The handlers that hold all of `at`.
    fn around(&self, at: ByteRange) -> impl Iterator<Item = &Handler> {
        let before = self.list.partition_point(|h| h.span.start <= at.start);
        let near = self.list[..before].iter().zip(&self.reach).rev();
        near.take_while(move |&(_, &reach)| reach >= at.end)
            .map(|(h, _)| h)
            .filter(move |h| h.span.end >= at.end)
    }
}

/// How far the ranges up to each one of `ranges` reach, which are sorted by their start.
fn reach(ranges: impl Iterator<Item = ByteRange>) -> Vec<u32> {
    let mut furthest = 0;
    ranges
        .map(|r| {
            furthest = r.end.max(furthest);
            furthest
        })
        .collect()
}

/// What ids and cone signatures read of the lowered program.
#[derive(Clone, Debug, Default)]
pub struct ProgramFacts {
    pub callbacks: Callbacks,
    /// Per path, the functions written inside a reported statement, by position.
    functions: BTreeMap<String, Vec<ByteRange>>,
    /// The route handlers per path.
    handlers: BTreeMap<String, Handlers>,
}

impl ProgramFacts {
    /// Read what the records of `candidates` and of the findings at `sites` need. `routes` is the
    /// scan's route inventory, `secrets` are the detected secret ranges per path.
    pub fn read<'a>(
        candidates: &'a [FlowCandidate],
        sites: impl Iterator<Item = (&'a str, Span)>,
        routes: Option<&RouteInventory>,
        modules: &[Module],
        secrets: &BTreeMap<String, Vec<SecretSpan>>,
    ) -> ProgramFacts {
        let sinks = candidates
            .iter()
            .map(|c| (c.sink.path.as_str(), c.sink.span));
        let mut statements: BTreeMap<&str, Vec<ByteRange>> = BTreeMap::new();
        for (path, span) in sinks.chain(sites) {
            statements.entry(path).or_default().push(span.bytes());
        }
        let evidence: BTreeSet<&str> = candidates
            .iter()
            .flat_map(|c| {
                let steps = c.witness.iter().map(|s| &s.location);
                steps.chain(&c.other_sources).chain([&c.sink, &c.source])
            })
            .map(|l| l.path.as_str())
            .collect();
        let mut facts = ProgramFacts {
            callbacks: Callbacks::of_candidates(candidates, modules, secrets),
            ..ProgramFacts::default()
        };
        let routes: Vec<&Route> = routes
            .iter()
            .flat_map(|r| &r.routes)
            .filter(|r| evidence.contains(r.handler.location.path.as_str()))
            .collect();
        let mut asked: BTreeMap<&str, Places> = BTreeMap::new();
        // Where the checks are bound that a registration or a router is given.
        let mut bound: BTreeMap<&str, BTreeSet<ByteRange>> = BTreeMap::new();
        for route in &routes {
            for l in route.checks.iter().filter_map(|c| c.location.as_ref()) {
                bound.entry(&l.path).or_default().insert(l.span.bytes());
            }
            let mut open = route
                .checks
                .iter()
                .filter_map(|c| match counts(route, c) {
                    Counts::WhenGiven(place) => Some(place),
                    _ => None,
                })
                .peekable();
            if open.peek().is_some() {
                let of_path = asked.entry(&route.registration.path).or_default();
                let of_route = of_path.entry(route.registration.span.bytes()).or_default();
                of_route.extend(open);
            }
        }
        let mut values: BTreeMap<&str, Places> = BTreeMap::new();
        for module in modules {
            let path = module.path.as_str();
            if let Some(statements) = statements.get_mut(path) {
                let inside = functions_inside(module, statements);
                if !inside.is_empty() {
                    facts.functions.insert(path.to_string(), inside);
                }
            }
            if let Some(asked) = asked.get(path) {
                values.insert(path, given(module, asked));
            }
            if let Some(bound) = bound.get_mut(path) {
                let calls = module.functions.iter().flat_map(|f| &f.calls);
                let calls = calls.map(|c| c.span.bytes()).filter(|c| bound.contains(c));
                *bound = calls.collect();
            }
        }
        if !routes.is_empty() {
            let names: BTreeSet<&str> = modules.iter().map(|m| m.module_name.as_str()).collect();
            for route in routes {
                let at = &route.registration;
                let of_path = values.get(at.path.as_str());
                let given = of_path.and_then(|v| v.get(&at.span.bytes()));
                let handler = &route.handler.location;
                let of_path = facts.handlers.entry(handler.path.clone()).or_default();
                let (checks, asked) = counted_checks(route, given, &names, &bound);
                of_path.list.push(Handler {
                    span: handler.span.bytes(),
                    route: format!("{}\n{checks}", address(route)),
                    asked,
                });
            }
            facts.handlers.values_mut().for_each(Handlers::sort);
        }
        facts
    }

    /// Read the code with which a route asks something of its checks from the files, as `texts` has
    /// them.
    pub fn read_checks(&mut self, texts: &FileTexts<'_>) {
        for handlers in self.handlers.values_mut() {
            for h in &mut handlers.list {
                // Sorted by what is asked: the name of a file and the order in it say nothing.
                let asked: BTreeSet<String> = std::mem::take(&mut h.asked)
                    .into_iter()
                    .filter_map(|(path, start_byte, end_byte)| {
                        let span = Span {
                            start_byte,
                            end_byte,
                            ..Span::default()
                        };
                        texts.statement(&path, &span)
                    })
                    .collect();
                for code in asked {
                    h.route.push('\n');
                    h.route.push_str(&code);
                }
            }
            handlers.join_routes();
        }
    }

    /// The functions written inside the statement at `span`, by position.
    pub fn inside<'a>(&'a self, path: &str, span: &Span) -> impl Iterator<Item = ByteRange> + 'a {
        let statement = span.bytes();
        let functions = self.functions.get(path).map_or(&[][..], Vec::as_slice);
        let first = functions.partition_point(|f| f.start < statement.start);
        functions[first..]
            .iter()
            .take_while(move |f| f.start < statement.end)
            .filter(move |f| f.end <= statement.end && **f != statement)
            .copied()
    }

    /// The name of the function around `location` as a cone signature hashes it: without its
    /// module and without counters, and with what is written next to it when it has no name of
    /// its own.
    pub fn function_at(&self, location: &Location) -> [String; 2] {
        let callback = self.callbacks.at(location);
        [
            function_in_module(location),
            callback
                .and_then(|c| c.evidence.clone())
                .unwrap_or_default(),
        ]
    }

    /// The routes whose handler holds `location`, each with its checks. Empty around a function that
    /// is no handler.
    pub fn routes_around(&self, location: &Location) -> String {
        let handlers = self.handlers.get(&location.path);
        let around = handlers
            .into_iter()
            .flat_map(|h| h.around(location.span.bytes()));
        let routes: BTreeSet<&str> = around.map(|h| h.route.as_str()).collect();
        routes.into_iter().collect::<Vec<_>>().join("\n\n")
    }
}

/// The functions of `module` that lie inside one of `statements`, by position. A function that is
/// a statement of the list as a whole is none.
fn functions_inside(module: &Module, statements: &mut [ByteRange]) -> Vec<ByteRange> {
    statements.sort_unstable();
    let reach = reach(statements.iter().copied());
    let mut inside: Vec<ByteRange> = module
        .functions
        .iter()
        .skip(1)
        .map(|f| f.span.bytes())
        .filter(|f| {
            let before = statements.partition_point(|s| s.start <= f.start);
            let reached = before.checked_sub(1).and_then(|i| reach.get(i));
            f.start < f.end && reached.is_some_and(|&end| f.end <= end)
        })
        .collect();
    inside.sort_unstable();
    inside.dedup();
    inside
}

/// Places in one file, by the position of the route registration they are about.
type Places = BTreeMap<ByteRange, BTreeSet<ByteRange>>;

/// Which of the places `asked` for each registration bind a value that the registration is given:
/// an argument of a call inside it, or an element of a list among them ([`list_of`]). A function
/// that a route is given by its name is at the place that defines or imports it.
///
/// The elements of a list are read once, however many routes are given it, and the shorter of the
/// two sides is looked up in the other, so this costs no more than the inventory's own reading.
fn given(module: &Module, asked: &Places) -> Places {
    let mut names: BTreeMap<&str, Option<ValueId>> = BTreeMap::new();
    for b in &module.bindings {
        let value = match b.target {
            BindingTarget::Value { value } => Some(value),
            _ => None,
        };
        let one = names.entry(&b.name).or_insert(value);
        if *one != value {
            *one = None;
        }
    }
    let mut calls: Vec<_> = module
        .functions
        .iter()
        .enumerate()
        .flat_map(|(i, f)| f.calls.iter().map(move |c| (c.span.bytes(), i, f, c)))
        .collect();
    calls.sort_by_key(|&(at, ..)| at);
    let place = |f: &Function, v: ValueId| f.values.get(v as usize).map(|v| v.span().bytes());
    let mut lists: BTreeMap<(usize, ValueId), Vec<ByteRange>> = BTreeMap::new();
    let mut given = Places::new();
    for (&at, asked) in asked {
        let mut found = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let first = calls.partition_point(|(call, ..)| call.start < at.start);
        let near = calls[first..].iter();
        let inside = near
            .take_while(|(call, ..)| call.start < at.end)
            .filter(|(call, ..)| call.end <= at.end);
        for &(_, i, f, call) in inside {
            for arg in &call.args {
                found.extend(place(f, arg.value).filter(|p| asked.contains(p)));
                let Some((f, at, entries)) = list_of(module, &names, i, arg.value) else {
                    continue;
                };
                if !seen.insert(at) {
                    continue;
                }
                let list = lists.entry(at).or_insert_with(|| {
                    let places = entries.iter().filter_map(|e| place(f, e.value));
                    places.collect::<BTreeSet<_>>().into_iter().collect()
                });
                if list.len() < asked.len() {
                    found.extend(list.iter().filter(|p| asked.contains(p)));
                } else {
                    found.extend(asked.iter().filter(|p| list.binary_search(p).is_ok()));
                }
            }
        }
        given.insert(at, found);
    }
    given
}

/// The list, set or object that value `v` of function `i` is, itself or through the name that an
/// enclosing function or the module binds it to, with its function and where it is written.
/// `names` are the values of the module's names that it binds once.
fn list_of<'m>(
    module: &'m Module,
    names: &BTreeMap<&str, Option<ValueId>>,
    mut i: usize,
    mut v: ValueId,
) -> Option<(&'m Function, (usize, ValueId), &'m [Entry])> {
    loop {
        let f = module.functions.get(i)?;
        let (enclosing, value) = match &f.values.get(v as usize)?.kind {
            ValueKind::Container { entries, .. } => return Some((f, (i, v), entries.as_slice())),
            ValueKind::Capture { capture } => f.captures.get(*capture as usize)?.outer?,
            ValueKind::Global { name } => (0, (*names.get(name.as_str())?)?),
            _ => return None,
        };
        // Every step leads further out, so there is an end.
        let enclosing = enclosing as usize;
        if enclosing >= i {
            return None;
        }
        (i, v) = (enclosing, value);
    }
}

/// Whether a check of a route counts for a cone signature (see the module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Counts {
    Yes,
    No,
    /// When its registration is given the value that this place of its file binds ([`given`]).
    WhenGiven(ByteRange),
}

/// True when `place` lies inside `of`.
fn within(place: &Location, of: &Location) -> bool {
    place.path == of.path && of.span.contains(&place.span)
}

fn counts(route: &Route, c: &RouteCheck) -> Counts {
    let within = |of: &Location| c.location.as_ref().is_some_and(|l| within(l, of));
    let known = matches!(c.basis, CheckBasis::Spec | CheckBasis::Inferred);
    let in_handler = within(&route.handler.location);
    let counted = match c.via {
        RouteCheckVia::Decorator | RouteCheckVia::Base | RouteCheckVia::Listed => true,
        RouteCheckVia::Middleware | RouteCheckVia::Dependency => {
            known || in_handler || within(&route.registration)
        }
        RouteCheckVia::Call | RouteCheckVia::Read | RouteCheckVia::PrincipalTest => {
            return if in_handler { Counts::Yes } else { Counts::No };
        }
    };
    match &c.location {
        _ if counted => Counts::Yes,
        Some(l) if l.path == route.registration.path => Counts::WhenGiven(l.span.bytes()),
        _ => Counts::No,
    }
}

/// A digest of the method and the path of a route. A path over several lines is the same whatever the
/// line ends of its file are, and one that many routes share is not copied for each.
fn address(route: &Route) -> String {
    let path = route.path.as_deref().unwrap_or("?");
    let path = path.replace("\r\n", "\n").replace('\r', "\n");
    hash_fields(&[&route.method, &path]).to_hex()[..32].to_string()
}

/// The checks of a route that count for a cone signature (see the module docs), one per line, and
/// the places where the code asks something of one ([`Handler::asked`]). `given` are the places asked
/// for that bind a value its registration is given, `modules` are the names of the modules of the
/// scan, `calls` are the checks that a call makes, per path.
fn counted_checks(
    route: &Route,
    given: Option<&BTreeSet<ByteRange>>,
    modules: &BTreeSet<&str>,
    calls: &BTreeMap<&str, BTreeSet<ByteRange>>,
) -> (String, BTreeSet<(String, u32, u32)>) {
    let counts = |c: &RouteCheck| match counts(route, c) {
        Counts::Yes => true,
        Counts::No => false,
        Counts::WhenGiven(place) => given.is_some_and(|g| g.contains(&place)),
    };
    let counted: Vec<&RouteCheck> = route.checks.iter().filter(|c| counts(c)).collect();
    let asked = counted
        .iter()
        .filter_map(|c| Some((c, c.location.as_ref()?)))
        .filter(|(c, l)| match c.via {
            RouteCheckVia::Decorator | RouteCheckVia::Listed => true,
            // The place of the whole class.
            RouteCheckVia::Base => false,
            _ => {
                let called = calls.get(l.path.as_str());
                called.is_some_and(|calls| calls.contains(&l.span.bytes()))
                    || within(l, &route.registration)
                    || within(l, &route.handler.location)
            }
        })
        .map(|(_, l)| (l.path.clone(), l.span.start_byte, l.span.end_byte))
        .collect();
    let lines: BTreeSet<String> = counted
        .into_iter()
        .map(|c| {
            let name = match c.basis {
                // The path of a library's API.
                CheckBasis::Spec => c.name.as_str(),
                _ => local_name(&c.name, modules),
            };
            format!("{} {}", c.via.id(), stable_symbol(name))
        })
        .collect();
    (lines.into_iter().collect::<Vec<_>>().join("\n"), asked)
}

/// The qualified name of a function or class of the project without its module, the longest of
/// `modules` it starts with.
fn local_name<'n>(name: &'n str, modules: &BTreeSet<&str>) -> &'n str {
    name.char_indices()
        .rev()
        .filter(|(_, c)| matches!(c, '.' | ':'))
        .find(|(i, _)| modules.contains(&name[..*i]))
        .map_or(name, |(i, _)| without_module(name, &name[..i]))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use hunterkai_core::Lang;
    use hunterkai_core::inventory::{RouteCheckKind, RouteHandler};

    fn at(path: &str, start: u32, end: u32) -> Location {
        Location {
            path: path.into(),
            span: Span {
                start_byte: start,
                end_byte: end,
                ..Span::default()
            },
            ..Location::default()
        }
    }

    fn check(via: RouteCheckVia, basis: CheckBasis, name: &str, place: Location) -> RouteCheck {
        RouteCheck {
            kind: RouteCheckKind::Unclassified,
            via,
            basis,
            name: name.into(),
            rule: None,
            location: Some(place),
        }
    }

    fn route(checks: Vec<RouteCheck>) -> Route {
        Route {
            id: String::new(),
            method: "GET".into(),
            path: Some("/ping".into()),
            action: false,
            rule: "r".into(),
            framework: "js/x".into(),
            registration: at("web/server.js", 100, 140),
            handler: RouteHandler {
                name: "web/server:ping".into(),
                location: at("web/server.js", 10, 90),
            },
            group: "g".into(),
            checks,
            reads_principal: false,
            object_reads: vec![],
        }
    }

    #[test]
    fn a_check_is_named_without_its_module() {
        let modules = BTreeSet::from(["app", "app.auth", "web/auth"]);
        assert_eq!(local_name("app.auth.staff_only", &modules), "staff_only");
        assert_eq!(local_name("web/auth:staffOnly", &modules), "staffOnly");
        assert_eq!(local_name("guards.staff", &modules), "guards.staff");
    }

    #[test]
    fn a_check_of_the_route_counts_and_a_logger_of_the_application_does_not() {
        use CheckBasis::{Inferred, None as Unknown, Policy, Spec};
        use RouteCheckVia::{Call, Decorator, Middleware};
        let modules = BTreeSet::from(["web/server", "web/auth"]);
        let of = |checks| counted_checks(&route(checks), None, &modules, &BTreeMap::new()).0;
        let own = at("web/server.js", 110, 120);
        let application = at("web/server.js", 200, 210);
        let elsewhere = at("web/store.js", 20, 30);
        assert_eq!(of(vec![]), "");
        // On the route itself: whatever its purpose, and whoever named it.
        for basis in [Unknown, Inferred, Policy] {
            let c = check(Middleware, basis, "web/auth:staffOnly", own.clone());
            assert_eq!(of(vec![c]), "middleware staffOnly", "{basis:?}");
        }
        // On the application: what is known to be a check.
        let c = |basis| check(Middleware, basis, "web/auth:staffOnly", application.clone());
        assert_eq!(of(vec![c(Inferred)]), "middleware staffOnly");
        assert_eq!(of(vec![c(Unknown)]), "");
        // The policy may only be in force in a trusted scan, and a signature is the same in both.
        assert_eq!(of(vec![c(Policy)]), "");
        // In the handler, not in a function it calls.
        let inside = at("web/server.js", 20, 30);
        assert_eq!(
            of(vec![check(Call, Spec, "lib.isStaff", inside)]),
            "call lib.isStaff"
        );
        assert_eq!(
            of(vec![check(Call, Spec, "lib.isStaff", elsewhere.clone())]),
            ""
        );
        assert_eq!(
            of(vec![check(Decorator, Unknown, "web/auth:own", elsewhere)]),
            "decorator own"
        );
    }

    #[test]
    fn the_code_that_asks_something_of_a_check_is_read_and_a_name_alone_is_not() {
        use CheckBasis::{None as Unknown, Spec};
        use RouteCheckVia::{Base, Call, Decorator, Dependency, Listed, Middleware};
        let bound = at("web/auth.js", 5, 30);
        let factory = at("web/auth.js", 50, 70);
        let calls = BTreeMap::from([("web/auth.js", BTreeSet::from([factory.span.bytes()]))]);
        let asked = |via, basis, place: &Location| {
            let checks = vec![check(via, basis, "lib.check", place.clone())];
            let (lines, asked) = counted_checks(&route(checks), None, &BTreeSet::new(), &calls);
            assert_eq!(lines, format!("{} lib.check", via.id()));
            let span = (place.span.start_byte, place.span.end_byte);
            assert!(asked.is_empty() || asked == [(place.path.clone(), span.0, span.1)].into());
            !asked.is_empty()
        };
        // Only named: at the import or the function that binds the name, or as a base class.
        assert!(!asked(Middleware, Spec, &bound));
        assert!(!asked(Dependency, Spec, &bound));
        assert!(!asked(Base, Spec, &bound));
        // The call that makes it, a decorator, a list of check classes.
        assert!(asked(Middleware, Spec, &factory));
        assert!(asked(Decorator, Unknown, &bound));
        assert!(asked(Listed, Unknown, &bound));
        // Written in the registration, or in the handler.
        assert!(asked(Middleware, Unknown, &at("web/server.js", 110, 120)));
        assert!(asked(Dependency, Spec, &at("web/server.js", 12, 20)));
        assert!(asked(Call, Spec, &at("web/server.js", 40, 60)));
        // What does not count is not read either.
        let logger = check(Middleware, Unknown, "log", factory);
        let read = counted_checks(&route(vec![logger]), None, &BTreeSet::new(), &calls);
        assert_eq!(read, (String::new(), BTreeSet::new()));
    }

    /// Of the places that bind the names `asked`, those that the first call of `call` in `source`
    /// (a JavaScript file) is given.
    fn given_names(source: &str, call: &str, asked: &[&str]) -> Vec<String> {
        let parsed = hunterkai_parse::parse(Lang::JavaScript, source.as_bytes(), 200).unwrap();
        let module = hunterkai_javascript::lower(&[parsed], source.as_bytes(), "server.js");
        let at = |text: &str| ByteRange {
            start: source.find(text).unwrap() as u32,
            end: (source.find(text).unwrap() + text.len()) as u32,
        };
        // The module binds a name at its import or its function, and another function where it
        // reads the name first.
        let values = module.functions.iter().flat_map(|f| &f.values);
        let places: BTreeMap<ByteRange, &str> = values
            .map(|v| v.span().bytes())
            .flat_map(|p| {
                let text = &source[p.start as usize..p.end as usize];
                let bound = |n: &&str| text == *n || text.contains(&format!("function {n}("));
                asked.iter().copied().find(bound).map(|n| (p, n))
            })
            .collect();
        assert!(places.len() >= asked.len(), "{places:?}");
        let route = at(call);
        let asked = Places::from([(route, places.keys().copied().collect())]);
        let given = given(&module, &asked);
        let mut names: Vec<String> = given[&route].iter().map(|p| places[p].into()).collect();
        names.sort();
        names.dedup();
        names
    }

    #[test]
    fn a_route_is_given_its_arguments_and_the_elements_of_its_lists() {
        let top = "const { limited } = require('./mw');\n\
                   function traced(q, r, next) { next(); }\n\
                   const all = [limited, traced];\nconst twice = [all, all];\n\
                   app.use(limited);\n";
        let asked = ["limited", "traced"];
        for (routes, call, expected) in [
            ("app.get('/a', run);", "app.get('/a', run)", vec![]),
            (
                "app.get('/a', limited, run);",
                "app.get('/a', limited, run)",
                vec!["limited"],
            ),
            (
                "app.get('/a', [traced], run);",
                "app.get('/a', [traced], run)",
                vec!["traced"],
            ),
            (
                "app.get('/a', all, run);",
                "app.get('/a', all, run)",
                vec!["limited", "traced"],
            ),
            (
                "app.get('/a', once(limited), run);",
                "app.get('/a', once(limited), run)",
                vec!["limited"],
            ),
            // In functions that register the routes, with a list of the file.
            (
                "function add() { app.get('/a', all, run); }",
                "app.get('/a', all, run)",
                vec!["limited", "traced"],
            ),
            (
                "function add() { const own = [traced]; return () => { app.get('/a', own, run); }; }",
                "app.get('/a', own, run)",
                vec!["traced"],
            ),
            // The inventory reads one level of a list.
            (
                "app.get('/a', twice, run);",
                "app.get('/a', twice, run)",
                vec![],
            ),
        ] {
            let source = format!("{top}{routes}\n");
            assert_eq!(given_names(&source, call, &asked), expected, "{routes}");
        }
    }

    #[test]
    fn a_long_list_that_many_routes_are_given_is_read_once() {
        // Every element of a list is a list again, three times over, and every route is given it.
        let entries = |name: &str| format!("{name},").repeat(2_000);
        let mut source = format!(
            "const {{ limited }} = require('./mw');\nconst a = [{}];\nconst b = [{}];\n\
             const all = [{}];\n",
            entries("limited"),
            entries("a"),
            entries("b")
        );
        for _ in 0..2_000 {
            source.push_str("app.get('/a', all, a, limited, run);\n");
        }
        let parsed = hunterkai_parse::parse(Lang::JavaScript, source.as_bytes(), 200).unwrap();
        let module = hunterkai_javascript::lower(&[parsed], source.as_bytes(), "server.js");
        let route = |c: &hunterkai_ir::Call| c.args.len() == 5;
        let calls = module.functions[0].calls.iter().filter(|c| route(c));
        let nowhere = BTreeSet::from([ByteRange { start: 1, end: 2 }]);
        let asked: Places = calls.map(|c| (c.span.bytes(), nowhere.clone())).collect();
        assert_eq!(asked.len(), 2_000);
        // Read for every route, the lists have more elements than a scan can look at.
        let given = given(&module, &asked);
        assert!(given.len() == 2_000 && given.values().all(BTreeSet::is_empty));
    }

    #[test]
    fn a_place_has_every_route_of_the_handler_around_it() {
        let mut facts = ProgramFacts::default();
        let handler = |start, end, route: &str| Handler {
            span: ByteRange { start, end },
            route: route.into(),
            asked: BTreeSet::new(),
        };
        let mut handlers = Handlers {
            list: vec![
                handler(60, 70, "GET /own"),
                handler(10, 90, "GET /staff"),
                handler(10, 90, "GET /all"),
                handler(10, 90, "GET /all"),
            ],
            ..Handlers::default()
        };
        handlers.sort();
        facts.handlers.insert("web/server.js".into(), handlers);
        let around = |facts: &ProgramFacts, start, end| {
            facts.routes_around(&at("web/server.js", start, end))
        };
        assert_eq!(around(&facts, 20, 30), "GET /all\n\nGET /staff");
        assert_eq!(around(&facts, 62, 65), "GET /all\n\nGET /own\n\nGET /staff");
        // Not all of it lies in the handler; no handler; another file.
        for (start, end) in [(80, 92), (92, 94)] {
            assert_eq!(around(&facts, start, end), "");
        }
        assert_eq!(facts.routes_around(&at("web/other.js", 20, 30)), "");
        // One digest for each handler, however many routes it has.
        for handlers in facts.handlers.values_mut() {
            handlers.join_routes();
            assert_eq!(handlers.list.len(), 2);
        }
        let outer = around(&facts, 20, 30);
        let inner = around(&facts, 62, 65);
        assert_eq!(outer.len(), 32);
        assert!(inner.len() == 66 && inner.contains(&outer));
        assert_eq!(around(&facts, 80, 92), "");
    }
}
