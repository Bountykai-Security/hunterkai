//! Spec packs: what HunterKai knows about libraries and frameworks, as data.
//!
//! Engine code never special-cases a library. Everything it knows about one lives in a YAML pack
//! under `specs/<family>/`, built into the binary. A pack is named `<family>/<name>` after its
//! file (`python/flask` is `specs/python/flask.yaml`), so packs of different families can share a
//! short name (`python/db`, `js/db`) and every full name stays unique. A pack lists:
//!
//! * `types`: API paths whose values have a known type (`sqlite3.connect()` is a
//!   `sqlite3.Connection`);
//! * `sources`: API paths whose values carry attacker-controlled data;
//! * `param_sources`: naming heuristics for handler parameters (never enough for Validated);
//! * `sinks`: calls or stores where tainted data is dangerous, with the class, the dangerous
//!   arguments, the position inside them and optional conditions;
//! * `sanitizers`: calls whose result is clean for some classes;
//! * `propagators`: calls that move taint between receiver, arguments and result (and, for a
//!   call that inserts into a list, where the values land: `at`);
//! * `callbacks`: registration calls whose callback parameters are typed or sources
//!   (`app.get(path, handler)`);
//! * `decorators`: decorators whose function parameters are typed or sources (`@app.route`);
//! * `param_decorators`: decorators of one parameter that make it a source or give it a type
//!   (`find(@Query("q") q: string)`);
//! * `class_methods`: methods of subclasses of a base class whose parameters are typed
//!   (`View.get(self, request)`);
//! * `file_exports`: functions a framework finds by the place of their file and the name they
//!   are exported under, whose parameters are typed (the default export of `app/**/page.tsx`);
//! * `checked_types`: types whose values a library checks before the code reads them, and the
//!   models whose declared fields it checks (see [`checked_types`]);
//! * `path_bases`: values that name a known directory or file for path building (`__dirname`,
//!   `process.cwd()`, `__file__`);
//! * `path_builders`: calls, property reads and operators that build a file-system path from
//!   their parts (`path.join`, `os.path.join`, `os.path.dirname`, pathlib's `Path.parent` and
//!   `/` operator);
//! * `url_joins`: calls that resolve a URL reference against a base URL, and which argument is
//!   which (`urljoin(base, url)`, `new URL(input, base)`), or that hand a URL on in another form
//!   (`url.toString()`, `urlsplit(url)`), for the URL host positions of SSRF and redirect sinks;
//! * `url_values`: values that are a URL, and which of their fields and methods hold which part
//!   of it (`url.pathname`, `parsed._replace(query=...)`), for the same positions (see [`urls`]);
//! * `served_roots`: directories a framework serves to clients (`express.static(dir)`, a
//!   Flask application's static folder), for the sinks of uploads into served directories;
//! * `csrf`: what cross-site request forgery review pointers need: cookie sessions and where
//!   their SameSite attribute is set, session reads, token middleware, Origin checks and the
//!   registrations of state-changing routes;
//! * `unmodelled_frameworks`: web frameworks HunterKai has no model for, and the modules whose
//!   import shows one is in use (see [`unmodelled`]), so that the coverage ledger and every
//!   report can say that its requests are not followed.
//!
//! The route inventory reads six more lists (see [`routes`]): `routes` (how a framework
//! registers a route), `route_mounts` (how routers are mounted under a prefix), `route_owners`
//! (router constructors with their own prefix or dependencies), `checks` (authentication, role
//! and ownership checks), `principals` (where the current user comes from) and `object_reads`
//! (calls that read a stored object by a key).
//!
//! Stored cross-site scripting reads three more (see [`stores`]): `stored_writes` (calls that
//! write a model's fields, write or persist model objects, or build them in memory),
//! `stored_reads` (calls that read a model's objects back; `object_reads` rows count as reads
//! too) and `stored_fields` (declarations that make a model's fields server-chosen).
//!
//! The checks of filtered comprehensions read `character_checks` (see [`checks`]): predicates
//! that hold only for values made of some characters (`str.isalnum()`).
//! `character_replacements` (see [`replacements`]) names the calls that replace or drop
//! characters of a text (`name.replace("/", "_")`), for path traversal and for quotes doubled in
//! SQL text, and `text_parts` (see [`text_parts`]) those that give a part of a text, which holds
//! no other characters (`name.strip()`).
//!
//! `library_fields` rows (see [`library_fields`]) name the fields of a library's objects that the
//! library fills in itself, such as the path it stored an upload at.
//!
//! The engine's test scope reads `module_loaders` ([`ModuleLoaderRule`]): calls that load a
//! module by a name or file path their argument holds (`importlib.import_module(name)`,
//! `require(path)`). Their rows carry `must_flow` and `must_not_flow` snippets as well.
//!
//! `flow_rules` rows (see [`flow_rules`]) set a property of a whole flow rule, one class in one
//! family: `held_for_review` keeps its findings, or those that pass through several functions, at
//! Plausible.
//!
//! The checks the engine sees and cannot work out read `value_checks` (see [`value_checks`]):
//! what common functions and properties say about a value, and which functions never return.
//!
//! Every source, sink, sanitizer, propagator, URL-join and URL-value row carries `must_flow` and
//! `must_not_flow` snippets; the format check rejects a row without them. A callback rule may
//! carry them too. Paths and patterns are described in
//! [`pattern`].

pub mod checked_types;
pub mod checks;
pub mod flow_rules;
pub mod library_fields;
pub mod pattern;
pub mod replacements;
pub mod routes;
pub mod stores;
pub mod text_parts;
pub mod unmodelled;
pub mod urls;
pub mod value_checks;

use std::collections::{BTreeMap, HashMap, HashSet};

use smallvec::SmallVec;

use flow_rules::{FlowRule, HeldForReview};
use hunterkai_core::atoms::SinkPosition;
use hunterkai_core::{LangFamily, VulnClass};
use pattern::{PathPattern, PatternError};
use routes::{
    CheckRule, CheckSite, MountRule, ObjectReadRule, OwnerRule, PrincipalRule, RouteKind, RouteRule,
};
use serde::{Deserialize, Serialize};
use stores::{StoreFieldRule, StoreReadRule, StoreWriteRule};
use unmodelled::{UnmodelledFramework, UnmodelledIndex, UnmodelledPackage};

/// One or several strings in YAML.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl Default for OneOrMany {
    fn default() -> Self {
        OneOrMany::Many(Vec::new())
    }
}

impl OneOrMany {
    pub fn to_vec(&self) -> Vec<String> {
        match self {
            OneOrMany::One(s) => vec![s.clone()],
            OneOrMany::Many(v) => v.clone(),
        }
    }
}

/// An argument reference: a position (`0`), a keyword or options-field name (`sql`), or one of
/// the special names `receiver`, `result`, `*` (every argument) and `**` (the keyword spreads,
/// `f(**changes)`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ArgRef {
    Pos(u32),
    Name(String),
}

impl ArgRef {
    pub fn is_receiver(&self) -> bool {
        matches!(self, ArgRef::Name(n) if n == "receiver")
    }
    pub fn is_result(&self) -> bool {
        matches!(self, ArgRef::Name(n) if n == "result")
    }
    pub fn is_all(&self) -> bool {
        matches!(self, ArgRef::Name(n) if n == "*")
    }
}

/// A literal to compare an argument against.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Literal {
    Bool(bool),
    Int(i64),
    Str(String),
}

/// A condition on another argument of a sink call.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgCondition {
    /// The argument (position or keyword).
    pub arg: Option<ArgRef>,
    /// A field of an options object passed as that argument (`{ shell: true }`).
    #[serde(default)]
    pub field: Option<String>,
    /// The argument (or field) is this constant.
    #[serde(default)]
    pub equals: Option<Literal>,
    /// Compare an `equals` string without regard to ASCII case (HTTP header names).
    #[serde(default)]
    pub ignore_case: bool,
    /// The argument (or field) was built by a call for which this condition, on that call's
    /// own arguments, holds (`parser=etree.XMLParser(resolve_entities=True)`). The value is
    /// followed through local names, branches and module-level names; a value whose building
    /// call is not visible does not satisfy it.
    #[serde(default)]
    pub built_with: Option<Box<ArgCondition>>,
    /// The argument's API path matches this pattern (`yaml.SafeLoader`).
    #[serde(default)]
    pub path: Option<String>,
    /// The argument is absent (true) or present (false).
    #[serde(default)]
    pub absent: Option<bool>,
    /// The argument is a list or array literal (an argument vector, not a shell string).
    #[serde(default)]
    pub is_list: Option<bool>,
    /// The argument is an object or dict literal written at the call (a fresh object), or a
    /// branch merge of such literals. A `null` or `undefined` input of the merge is left out:
    /// writing into it throws before anything is written.
    #[serde(default)]
    pub is_object: Option<bool>,
    /// The argument is (true) or is not (false) a string built in place from parts:
    /// concatenation, a template literal or a format call (an IR `Concat` value). Lets a sink
    /// matched only by a method name fire on query text built at the call site, not on any value.
    #[serde(default)]
    pub is_concat: Option<bool>,
    /// The argument (or field) is (true) or is not (false) a constant that stands for no value:
    /// `None`, `null`, `undefined`, `false`, zero or an empty text (a key a library is not given).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_empty: Option<bool>,
}

/// Snippets that must and must not produce a flow for this row. Each snippet is a complete,
/// small file in the pack's language. Sink rows use the test pack's `hunterkai_test.source()` as
/// the source; source rows use `hunterkai_test.sink(x)` as the sink.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtomTests {
    #[serde(default)]
    pub must_flow: OneOrMany,
    #[serde(default)]
    pub must_not_flow: OneOrMany,
    /// The path of the file every snippet of the row is read as, for a row that only applies to
    /// files at a place a framework looks in (`app/search/page.tsx`, see [`FileExportRule`]).
    /// Absent, a snippet is a file with a neutral name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

impl AtomTests {
    pub fn is_complete(&self) -> bool {
        !self.must_flow.to_vec().is_empty() && !self.must_not_flow.to_vec().is_empty()
    }

    /// True when no snippet is given at all.
    pub fn is_empty(&self) -> bool {
        self.must_flow.to_vec().is_empty() && self.must_not_flow.to_vec().is_empty()
    }
}

/// What kind of data a source produces. Only enabled labels create findings (by default
/// `user-input`; `database` feeds stored-XSS rules).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum SourceLabel {
    /// Remote, attacker-controlled input (HTTP request data, message payloads).
    #[default]
    UserInput,
    Env,
    Cli,
    File,
    Network,
    Database,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeRule {
    pub id: String,
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// Canonical type path for values matching `paths`.
    #[serde(rename = "type")]
    pub type_path: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceAtom {
    pub id: String,
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    #[serde(default)]
    pub label: SourceLabel,
    /// Classes this source is relevant to (default: every flow class).
    #[serde(default)]
    pub classes: Option<Vec<VulnClass>>,
    /// Classes this source starts no finding of, although it is relevant to the others: a
    /// request header chooses no open redirect, because nobody can make the browser of somebody
    /// else send one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except_classes: Vec<VulnClass>,
    /// For paths that name a call (they end in `()`): the call's first argument is one of these
    /// strings, written at the call or in a constant (`request.META.get("QUERY_STRING")`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub first_argument: Vec<String>,
    /// Matched by naming convention rather than a typed API: never enough for Validated.
    #[serde(default)]
    pub heuristic: bool,
    /// Fields of the object this source is read from whose checks are the guard that matters
    /// for it (`origin` of a message event: who sent the data). Checks of those fields in the
    /// function that reads the source are listed with every finding it starts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guarded_by: Vec<String>,
    /// What must hold for a value of this source to do harm at a sink of its classes, written to
    /// follow "only if", when the engine cannot tell (text that arrives percent-encoded: "the
    /// text does harm although it is percent-encoded"). The flows it starts stay Plausible, with
    /// the condition named (`undecided-condition`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harmful_only_if: Option<String>,
    /// Which of the paths, as patterns like `paths`, give a text, or a list or an object of
    /// texts whose names the program chose (the address of a request, the parameters of its
    /// route). No part of it is an object, so a database takes none for a query operator until
    /// the code makes an object of the text (`JSON.parse(req.get("X-Filter"))`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub texts: Vec<String>,
    /// Which of the paths give an object of texts whose names the client chose (the headers of a
    /// request). A value read by its name is a text as in `texts`; the object as a whole is not,
    /// because one of its names may be an operator (`find(request.args)`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named_texts: Vec<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub tests: AtomTests,
}

/// A naming heuristic: a parameter called one of `names` (in a function no callback, decorator
/// or class-method rule typed) whose listed fields are read is a source.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamSource {
    pub id: String,
    pub names: Vec<String>,
    pub fields: Vec<String>,
    /// Classes the fields start no finding of (see [`SourceAtom::except_classes`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except_classes: Vec<VulnClass>,
    /// Which of the fields hold texts (see [`SourceAtom::texts`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub texts: Vec<String>,
    /// Which of the fields hold texts under names the client chose (see
    /// [`SourceAtom::named_texts`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named_texts: Vec<String>,
    #[serde(default)]
    pub label: SourceLabel,
    #[serde(default)]
    pub tests: AtomTests,
}

/// Where a sink matches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SinkKind {
    /// A call; `paths` match the callee path.
    #[default]
    Call,
    /// A store; `paths` match `<base path>.<field>` (`**.innerHTML`).
    Store,
    /// A JSX property; `paths` match `<tag or component path>.<prop>` (`*.dangerouslySetInnerHTML`).
    JsxProp,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkAtom {
    pub id: String,
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    #[serde(default)]
    pub kind: SinkKind,
    pub class: VulnClass,
    /// The dangerous arguments (default `[0]`). Ignored for store sinks (the stored value).
    /// A name means the keyword argument of that name, or the key of a mapping spread into the
    /// call; in JavaScript, which has no keyword arguments, the key of an options object. The
    /// key of a mapping that is itself an argument is meant with `field`.
    #[serde(default)]
    pub args: Option<Vec<ArgRef>>,
    /// Only taint at this field path inside the argument counts. Segments are separated by
    /// `.`: a field name (`$where`, `__html`), a list position (`0` for the program of an
    /// argument vector, `-1` for the last element), or `[]` for every element and entry value
    /// (a list of SQL fragments, a list of property paths).
    #[serde(default)]
    pub field: Option<String>,
    /// Where the taint must land (default: anywhere).
    #[serde(default)]
    pub position: Option<SinkPosition>,
    /// The sink applies only when every condition holds.
    #[serde(default)]
    pub when: Vec<ArgCondition>,
    /// The sink does not apply when any condition holds.
    #[serde(default)]
    pub unless: Vec<ArgCondition>,
    /// Further positions that must carry the sink's class too, or the sink does not fire. For
    /// a call sink these are argument references like `args`. For a store sink: `value` (the
    /// stored value), `key` (a computed key), `base` (the object written to) and `base-key`
    /// (a key of a computed read the base object comes from, through branch merges, loops and
    /// the arguments a parameter receives: `target[a][b] = v` needs both `a` and `b`). For a
    /// JSX property sink: `value`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also_tainted: Vec<ArgRef>,
    /// The database that runs the query text reads a backslash in a quoted text as an escape
    /// unless it is told otherwise, so doubling the quotes of a value does not hold it there:
    /// `\'` becomes `\''`, an escaped quote and one that ends the text. With
    /// `position: query-text` only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub backslash_escapes: bool,
    /// The call only makes a statement of the query text, or a part of one, and other calls may
    /// give that statement values, which a driver may write into the text wherever it names one,
    /// inside quotes too (`text("... = :value")`, run with `{"value": value}`). With `position:
    /// query-text` only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub values_later: bool,
    /// Matched by naming convention (for example any `.execute` method): never enough for Validated.
    #[serde(default)]
    pub heuristic: bool,
    /// The sink writes a file that may be served back to clients (an upload). It fires only
    /// when the written path provably lies under a served root (see [`ServedRootRule`]) and
    /// the taint is in its last segment, at the end of the file name: the client chose the
    /// name and its extension.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub served: Option<ServedWrite>,
    /// File paths: the callees among `paths` that work on a whole directory too. They list it,
    /// change its rights, copy, move or delete it with all it holds, or put files into it or
    /// take them out. A path that ends in `..` leads such a call to the directory above, where
    /// a call that uses one file fails. So a name that may be `..` is harmless in a file path
    /// but not here, and a callee left out of the list loses findings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whole_directory: Option<OneOrMany>,
    /// File paths: the library joins the argument to a folder, so the text is never the start of
    /// the path the library opens, where a drive could be named (`C:`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_folder: bool,
    /// What must hold for a tainted value to do harm here, written to follow "only if", when the
    /// scanned code does not tell (which release of the library is installed). The flows into it
    /// stay Plausible, with the condition named (`undecided-condition`), unless they are weaker
    /// for another reason already.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harmful_only_if: Option<String>,
    /// Names of an object in the argument under which a text does harm, although the class
    /// needs an object elsewhere: MongoDB runs the text under `$where`, and takes a text that
    /// begins with `$` under `$group` for the name of a field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text_keys: Vec<String>,
    /// Names of an object in the argument whose value the library takes for a regular expression
    /// (`$regex`). A text is no operator there and still chooses what the query finds: `.*`
    /// matches everything. It does no harm once each character with a meaning in a pattern is
    /// escaped ([`SanitizerAtom::escapes_patterns`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pattern_keys: Vec<String>,
    /// Written are the names of the value itself only: an object under one of them is stored as
    /// it is, whatever names it holds (`Object.assign` copies the reference). Set where the
    /// documentation of the library says so. Elsewhere an object of the request under a name the
    /// code wrote may name what else is written, such as the columns of a related record. With
    /// `position: property-name` only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shallow: bool,
    /// With `shallow`: the modules of libraries whose objects store what they get under a name by
    /// the names in it, as a document of Mongoose does by its schema. Where a module of the scan
    /// imports one of them, the call may write into such an object, and the row is not `shallow`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deep_with: Vec<String>,
    /// With `shallow`: the row is not `shallow` at a call where one of these conditions holds: the
    /// value written into is known to be such an object of a library.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deep_when: Vec<ArgCondition>,
    /// Fix-note id in `rules/fix-notes/`.
    pub fix_note: String,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub tests: AtomTests,
}

impl SinkAtom {
    pub fn dangerous_args(&self) -> Vec<ArgRef> {
        self.args.clone().unwrap_or_else(|| vec![ArgRef::Pos(0)])
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SanitizerAtom {
    pub id: String,
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// Classes for which the call's result is clean.
    pub classes: Vec<VulnClass>,
    /// The result says where the library stored the content of the receiver, which stays what the
    /// client sent (see [`library_fields::LibraryField::stored_at`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stored_at: bool,
    /// The result is a regular expression that matches the text the call was given and nothing
    /// else: each character with a meaning in a pattern is escaped (`re.escape(text)`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub escapes_patterns: bool,
    #[serde(default)]
    pub heuristic: bool,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub tests: AtomTests,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropagatorAtom {
    pub id: String,
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// Where taint comes from: `receiver`, positions, keywords or `*`. Empty for a call that only
    /// reads what it is given (`console.log(url)`): nothing of it goes into the result or into
    /// another argument, and no argument is written into. Such a row says nothing else.
    pub from: Vec<ArgRef>,
    /// Where it goes: `result` (default), `receiver` or an argument.
    #[serde(default)]
    pub to: Option<ArgRef>,
    /// The result lists the own property names of the `from` values (`Object.keys(obj)`). A
    /// computed write or read `obj[key]` with such a key of the same object only touches a
    /// property the object already has, so it never names a new one such as `__proto__`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_keys: bool,
    /// The result holds the names of the `from` values, mappings or lists, and no others: as a
    /// mapping (`dict(fields)`, `Object.assign({}, fields)`), as pairs of a name and a value
    /// (`fields.items()`, `Object.entries(fields)`) or as a list of what they list
    /// (`sorted(names)`). An argument given by name adds that name (`dict(title=title)`). A
    /// sink that writes one property per name (`position: property-name`) then counts only what
    /// chooses the names, not the values under them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keeps_names: bool,
    /// The result is the receiver, a text with fields in Python's format syntax (`{}`, `{0}`,
    /// `{name}`), filled in with the arguments by position and by name
    /// (`ITEM_URL.format(item)`). Where the scan shows every text the receiver may be, a sink
    /// that needs a URL's host then places an argument by the text before its field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fills_template: bool,
    /// Where the `from` values land, in order, when `to` is a list: at its end (absent, or
    /// `end`: `append`, `push`), at its start (`start`: `unshift`, `appendleft`), or at the
    /// index an argument holds (`{arg: 0}`: `insert(i, x)`, `splice(i, n, ...items)`). With
    /// `at`, `from` names argument positions only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<InsertAt>,
    /// The result holds the elements of the `from` value from the index on that argument
    /// `{arg: N}` holds (`slice(start)`), or from the first where it is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_index: Option<IndexArg>,
    /// The result may start with another element than the `from` value does: the call moves
    /// elements or leaves some out (`sorted`, `filter`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reorders: bool,
    /// The result is the receiver's entry named by the key argument `{arg: N}` holds
    /// (`d.get("k")`), not the receiver as a whole: when that argument is a string constant,
    /// the call reads the receiver like a constant-key field read (`d["k"]`), so a literal's
    /// other entries do not reach the result. Any other key, or absent, reads the receiver as
    /// a whole. `from` names the receiver and not the key, and `to` is the result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<IndexArg>,
    /// Classes this row does not decide: for them the call stays one without a model, so that a
    /// finding through it stays Plausible. A query parameter is text, which is no query operator
    /// until the code parses it (`JSON.parse(params.get("filter"))`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except_classes: Vec<VulnClass>,
    /// The classes that go through, where the others do not: a compiled regular expression
    /// chooses what a query finds, and is no text a statement or a page could hold.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub only_classes: Vec<VulnClass>,
    /// The row applies only to a call where every one of these conditions holds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<ArgCondition>,
    /// The row does not apply to a call where one of these conditions holds (`jwt.decode()`
    /// told not to check the signature).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unless: Vec<ArgCondition>,
    /// Ids of rows that say less about a call this row applies to, and are left out there: one
    /// that knows the method's name alone (`**.decode`), or what the same call does under other
    /// conditions. Where the conditions of this row cannot be decided, all of them apply, and what
    /// only one of them says of texts does not count: a token whose check may be switched off holds
    /// what the client wrote.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instead_of: Vec<String>,
    /// Which of the paths, as patterns like `paths`, give a text or a list of texts whatever
    /// they are called on (`trim`, `split`). See [`SourceAtom::texts`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub texts: Vec<String>,
    /// Which of the paths give a text or a list whatever they are called on (`concat`, `filter`,
    /// `String`), so that the `length` of the result is a number. Those in `texts` do too, and so
    /// does every path of a row with `own_keys`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sequences: Vec<String>,
    /// Which of the paths make an object of what a text says (`JSON.parse`), or one with names
    /// that come from a text (`urllib.parse.parse_qs`, `dict`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parses: Vec<String>,
    /// Names under which every result holds a text: `sub` of the claims of a token, which its
    /// standard defines as a string. What the code reads by such a name is no object, whatever the
    /// result was parsed from. See [`SourceAtom::texts`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text_fields: Vec<String>,
    /// The result is a regular expression with the text of the `from` values for its pattern
    /// (`new RegExp(text)`). In a query, a text does harm there as under [`SinkAtom::pattern_keys`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub makes_pattern: bool,
    /// The result holds the texts of the `from` values as they are, one behind the other
    /// (`parts.join("|")`): what was escaped in them stays escaped.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub joins_texts: bool,
    /// The call opens the files whose paths the `from` values are, so the result holds what is in
    /// them too (`zipfile.ZipFile(path)`). See [`library_fields::LibraryField::stored_at`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub opens: bool,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub tests: AtomTests,
}

/// Where a propagator that writes into a list puts the values it adds (see
/// [`PropagatorAtom::at`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum InsertAt {
    /// `end` or `start`.
    Place(InsertPlace),
    /// `{arg: N}`: at the index argument `N` holds.
    Index(IndexArg),
}

/// The end or the start of a list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InsertPlace {
    /// After the list's own elements: the default.
    End,
    /// Before them.
    Start,
}

/// The argument holding the index a propagator inserts at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexArg {
    /// Its position.
    pub arg: u32,
}

/// A parameter of a callback or decorated function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamSpec {
    /// Parameter position (receiver parameters such as `self` count).
    pub index: u32,
    /// Canonical type path given to the parameter.
    #[serde(default, rename = "type")]
    pub type_path: Option<String>,
    /// The parameter itself is a source with this label.
    #[serde(default)]
    pub source: Option<SourceLabel>,
    /// The source is a text (see [`SourceAtom::texts`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub text: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallbackRule {
    pub id: String,
    /// Registration call paths (`express.Application.{get,post}`).
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// Constant arguments the registration call must have for the rule to apply
    /// (`addEventListener("message", handler)`): each condition names an `arg` and the literal
    /// it `equals`. A rule whose condition cannot be decided at a call does not apply there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<ArgCondition>,
    /// Arguments that are callbacks (or arrays of callbacks).
    #[serde(default)]
    pub callbacks: Vec<ArgRef>,
    /// Every argument from this position on is a callback.
    #[serde(default)]
    pub callbacks_from: Option<u32>,
    pub params: Vec<ParamSpec>,
    /// Route facts: the argument holding the route path, if any.
    #[serde(default)]
    pub route_arg: Option<ArgRef>,
    /// Values the library passes to the callback when it calls it (`arr.reduce(cb, init)`
    /// calls `cb(accumulator, element)`): each entry sends an argument of the registration
    /// call, or its receiver, into one parameter of the callback. Without entries, a call
    /// matched by the rule passes nothing into its callbacks.
    #[serde(default)]
    pub param_flows: Vec<ParamFlow>,
    /// What `param_flows` passes to the callback is an object the library makes of a text (the
    /// header of a token). See [`PropagatorAtom::parses`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub parses: bool,
    /// The callback's return values become the call's result.
    #[serde(default)]
    pub returns_result: bool,
    /// With `returns_result`: the result is a list of what the callback returns
    /// (`list.map(callback)`), and not one of these values (`list.reduce(callback)`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub collects: bool,
    #[serde(default)]
    pub note: Option<String>,
    /// Snippets that show what the rule changes, optional: when one kind is given, both are.
    #[serde(default, skip_serializing_if = "AtomTests::is_empty")]
    pub tests: AtomTests,
}

/// One value a library passes into a callback parameter (see [`CallbackRule::param_flows`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamFlow {
    /// The registration call's argument (position or keyword) or `receiver`.
    pub from: ArgRef,
    /// The callback parameter's position.
    pub to: u32,
}

/// How a sink with [`SinkAtom::served`] finds the path it writes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServedWrite {
    /// The directory, when the dangerous argument is only the file's name: an argument of the
    /// registration call whose callback rule typed the sink's callee (multer's
    /// `diskStorage({ destination, filename })` hands `filename` a callback that receives the
    /// name; the directory is `destination`). Without it, the dangerous argument is the whole
    /// path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<RegistrationArg>,
    /// When the `directory` value is a function, the library calls it and the function hands
    /// the directory to a callback it receives: the callback is parameter `param` of the
    /// function, and the directory is argument `arg` of the function's call to it (multer's
    /// `destination(req, file, cb)` calls `cb(null, dir)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_callback: Option<CallbackResult>,
}

/// A value a function hands to a callback it receives: argument `arg` of its calls to its
/// parameter `param` (both positions count from 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallbackResult {
    pub param: u32,
    pub arg: u32,
}

/// An argument of a registration call, or a field of an options object passed there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationArg {
    pub arg: ArgRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

/// What a known path value is, for path building.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum PathBaseKind {
    /// The process's working directory, against which relative paths resolve.
    #[default]
    WorkingDirectory,
    /// The directory of the module the value is read in (`__dirname`).
    ModuleDirectory,
    /// The module's own file (`__file__`, `__filename`); its directory is one `dirname` away.
    ModuleFile,
    /// The character that separates the parts of a path (`os.sep`): no path, but a path that
    /// starts with it starts at the root.
    Separator,
}

/// A value that names a known directory or file (`__dirname`, `process.cwd()`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathBaseRule {
    pub id: String,
    /// API paths of the values.
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    pub base: PathBaseKind,
    #[serde(default)]
    pub note: Option<String>,
}

/// How a path-building call combines its arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PathOp {
    /// Joins every argument with separators; an absolute argument after the first is joined
    /// too (Node's `path.join`).
    Join,
    /// Joins its arguments, but an absolute argument starts the path again (Node's
    /// `path.resolve`, Python's `os.path.join`).
    Resolve,
    /// The directory of its argument: the last segment dropped.
    Dirname,
    /// Its argument, normalised (`path.normalize`, `os.path.abspath`).
    Normalize,
}

/// Where the parts of a path a [`PathBuilderRule`] builds come from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PathForm {
    /// A call: its positional arguments, in order (`path.join(a, b)`). `paths` are callee paths.
    #[default]
    Call,
    /// A method call: its receiver, then its positional arguments (`base.joinpath(name)`).
    /// `paths` are callee paths.
    Method,
    /// A property read: the value it is read on (`base.parent`). `paths` are the API paths of
    /// the property: a path of the value it is read on followed by its name.
    Property,
    /// An arithmetic operator: its operands, in order (`base / name`). `paths` are API paths of
    /// an operand that makes the operator a path operation; an operand that is itself such an
    /// operation counts too.
    Operator,
}

impl PathForm {
    fn is_call(&self) -> bool {
        *self == PathForm::Call
    }
}

/// A call, property read or operator that builds a file-system path from its parts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathBuilderRule {
    pub id: String,
    /// Callee paths, or for properties and operators the API paths `form` describes.
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    pub op: PathOp,
    /// Where the parts come from (default: the call's positional arguments).
    #[serde(default, skip_serializing_if = "PathForm::is_call")]
    pub form: PathForm,
    /// A join or resolve that also takes the `..` segments out of what it joined, as
    /// [`PathOp::Normalize`] does.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub normalizes: bool,
    #[serde(default)]
    pub note: Option<String>,
}

/// A call that resolves a URL reference against a base URL (`urljoin(base, url)`,
/// `new URL(input, base)`, `url.resolve(from, to)`): which argument is the base and which the
/// reference. The result is the reference when it is an absolute URL, the base's scheme with
/// the reference's host when it starts with two slashes, and otherwise the base's scheme and
/// host with the reference's path, query or fragment. So the reference's tainted parts land in
/// the result where they land in the reference read as a URL of its own, and the base's where
/// they land in the base, unless the reference is an absolute URL, which ignores the base.
///
/// A row without a base names a call that hands its reference on in another form, with every
/// part of the URL where it was: the URL as text (`url.toString()`, `str(url)`,
/// `parsed.geturl()`) or parsed (`urlsplit(url)`), or its text with characters escaped that
/// delimit no part (`encodeURI(url)`). Where such a call also takes the parts of a URL one by
/// one (`urlunsplit((scheme, netloc, path, query, fragment))`), `elements` says which part each
/// of them is. A call no row names stays a value whose structure is not known.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UrlJoinRule {
    pub id: String,
    /// Callee paths.
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// The base URL; none for a call that only hands its reference on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<UrlJoinArg>,
    /// The reference resolved against the base.
    pub reference: UrlJoinArg,
    /// For a row without a base: the part of a URL each element of a list or tuple given as the
    /// reference holds, in order. The call adds the characters that delimit the parts, and a
    /// path without an authority before it starts the URL.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub elements: Vec<urls::UrlPart>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub tests: AtomTests,
}

/// An argument of a [`UrlJoinRule`] call: its position (or `receiver`, the value a method is
/// called on), and its keyword name where the language passes arguments by name (Python's
/// `urljoin(base=..., url=...)`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UrlJoinArg {
    pub arg: ArgRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyword: Option<String>,
}

/// Most dots in the callee path of a [`ModuleLoaderRule`]; a pack with a longer one does not load,
/// so a call through more fields than this is no loader.
pub const MAX_LOADER_PATH_DOTS: usize = 4;

/// A call that loads a module by a name or a file path its argument holds
/// (`importlib.import_module(name)`, `require(path)`). The loaded module runs when the caller
/// does, so the engine's test scope treats a module of the scan such a call can load like one
/// the caller imports: a name the code fixes names that module, and a name that starts with
/// fixed text covers every module of the scan whose name or path starts with it
/// (`hunterkai_flow::module_links`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleLoaderRule {
    pub id: String,
    /// Callee paths.
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// The position of the argument that holds the module's name or path.
    pub arg: u32,
    /// The argument's keyword name, where the language passes arguments by name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyword: Option<String>,
    /// The argument that names the package a relative name (`.plugins`) starts from, for a loader
    /// that takes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<LoaderPackageArg>,
    /// A relative path starts from the module the program was started with, not from the calling
    /// one, for a JavaScript loader (`require.main.require`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub from_entry: bool,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub tests: AtomTests,
}

/// The argument of a module loader that names the package a relative name starts from
/// (`importlib.import_module(".plugins", package="app")`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoaderPackageArg {
    /// The argument's position.
    pub arg: u32,
    /// Its keyword name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyword: Option<String>,
}

/// A directory a framework serves to clients. Exactly one of `calls`, `values` and
/// `directory` says where it is.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServedRootRule {
    pub id: String,
    /// Calls whose argument names the served directory (`express.static(root)`), matched by
    /// callee path.
    #[serde(default)]
    pub calls: OneOrMany,
    /// For `calls`: the argument holding the directory (default: position 0).
    #[serde(default)]
    pub arg: Option<ArgRef>,
    /// For `calls`: the directory when the call does not pass that argument, relative to
    /// `relative_to` (a Flask application serves `static` next to its module by default).
    #[serde(default)]
    pub default: Option<String>,
    /// Values whose API path makes them a served directory themselves
    /// (`flask.Flask.static_folder`).
    #[serde(default)]
    pub values: OneOrMany,
    /// A directory every project using the framework serves (Next.js's `public`), relative to
    /// `relative_to`.
    #[serde(default)]
    pub directory: Option<String>,
    /// For `directory`: the root applies only when a module of the scan imports one of these
    /// modules (or a submodule of one).
    #[serde(default)]
    pub when_imported: Vec<String>,
    /// Where a relative directory resolves (default: the working directory).
    #[serde(default)]
    pub relative_to: PathBaseKind,
    /// The directory is served only in some deployments: findings through it stay Plausible.
    #[serde(default)]
    pub heuristic: bool,
    #[serde(default)]
    pub note: Option<String>,
}

/// What a [`CsrfRule`] describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CsrfRuleKind {
    /// A call that sets up a cookie-backed session (`session(...)`, `cookieSession(...)`,
    /// `Flask(...)`); `same_site` says where its cookie's SameSite attribute is set.
    Session,
    /// Values whose read in a route handler shows the route is authenticated by that cookie
    /// session (`express.Request.session`, `flask.session`).
    SessionRead,
    /// A call that installs CSRF token checking (`csurf()`, `CSRFProtect(app)`). Whether it is
    /// switched off is the misuse rules' business; a pointer is only for absent protection.
    Protection,
    /// Values whose read is a check of the request's Origin header.
    OriginRead,
    /// Route registrations (calls or decorators) for state-changing methods only
    /// (`app.post`, `@app.delete`).
    StateChangingRoute,
    /// Route registrations whose methods are listed in an argument (`@app.route(path,
    /// methods=[...])`): state-changing when the list holds a method other than GET, HEAD and
    /// OPTIONS.
    MethodsRoute,
    /// Settings that configure the session cookie's SameSite attribute
    /// (`SESSION_COOKIE_SAMESITE`), by name.
    SameSiteSetting,
}

/// One piece of request-forgery knowledge for Assist pointers (see [`CsrfRuleKind`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CsrfRule {
    pub id: String,
    pub kind: CsrfRuleKind,
    /// Callee or value API paths (patterns), or setting names for `same-site-setting`.
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// For `session`: where the cookie's SameSite attribute is set, an argument and a dotted
    /// field path inside it (`cookie.sameSite`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_site: Option<RegistrationArg>,
    /// For `methods-route`: the argument listing the methods.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods_arg: Option<ArgRef>,
    /// For `protection`: conditions on the call's arguments that must all hold for the call to
    /// install token checking (`lusca(options)` checks tokens only when its options name
    /// `csrf`). Each names an `arg`, an optional `field` inside it, and whether that is
    /// `absent` or `equals` a literal. A condition that cannot be decided at a call (options
    /// HunterKai cannot see) holds: the call may install the checks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<ArgCondition>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecoratorRule {
    pub id: String,
    /// Decorator callee paths (`flask.Flask.route`).
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// Every parameter (except the receiver) is a source with this label.
    #[serde(default)]
    pub all_params: Option<SourceLabel>,
    /// Parameters excluded from `all_params` when their default value's API path matches
    /// (`fastapi.Depends()`), or the API path of an item of their `Annotated[T, ...]`
    /// annotation's metadata does (`db: Annotated[Session, Depends(get_db)]`, directly or
    /// through a type alias): Python frameworks read that metadata as they read a default.
    #[serde(default)]
    pub except_default: Vec<String>,
    /// Parameters excluded from `all_params` when their annotation resolves to one of these types.
    #[serde(default)]
    pub except_type: Vec<String>,
    /// Parameters excluded from `all_params` when their annotation names a checked type: the
    /// library converts and checks the value before it calls the function (see
    /// [`checked_types`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub except_checked_types: bool,
    /// Classes a parameter of `all_params` starts no finding of, by the API path of its default
    /// value or of an item of its annotation's metadata, matched like `except_default`
    /// (`fastapi.Header()`: see [`SourceAtom::except_classes`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub except_classes: BTreeMap<String, Vec<VulnClass>>,
    /// Every parameter of `all_params` is a text, a part of the address (see
    /// [`SourceAtom::texts`]). With `except_checked_types`, one declared as a text is one too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all_texts: bool,
    /// Typed parameters.
    #[serde(default)]
    pub params: Vec<ParamSpec>,
    /// Parameters typed by their annotation: annotation path -> canonical type.
    #[serde(default)]
    pub annotation_types: BTreeMap<String, String>,
    #[serde(default)]
    pub route_arg: Option<ArgRef>,
    #[serde(default)]
    pub note: Option<String>,
}

/// A decorator of one parameter (TypeScript `find(@Query("q") q: string)`): the decorated
/// parameter is a source, or has a type.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamDecoratorRule {
    pub id: String,
    /// Decorator callee paths (`@nestjs/common.Query`), or the decorator's own path when it is
    /// written without a call.
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    /// The decorated parameter is a source with this label.
    #[serde(default)]
    pub source: Option<SourceLabel>,
    /// Classes the decorated parameter starts no finding of (see
    /// [`SourceAtom::except_classes`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except_classes: Vec<VulnClass>,
    /// Which of the paths, as patterns like `paths`, give a text (see [`SourceAtom::texts`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub texts: Vec<String>,
    /// Which of the paths give texts under names the client chose (see
    /// [`SourceAtom::named_texts`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named_texts: Vec<String>,
    /// What converts the value, or refuses the request, before the function gets it. A parameter
    /// whose value is converted is no source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub converted_by: Option<checked_types::Conversions>,
    /// Canonical type path given to the decorated parameter.
    #[serde(default, rename = "type")]
    pub type_path: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassMethodRule {
    pub id: String,
    /// Base-class paths (`django.views.View`).
    pub bases: OneOrMany,
    /// Method names the rule applies to.
    pub methods: Vec<String>,
    pub params: Vec<ParamSpec>,
    #[serde(default)]
    pub note: Option<String>,
}

/// Functions a framework calls because of the place of their file and the name they are exported
/// under, whatever the code calls them: the default export of `app/**/page.tsx` is a page of
/// Next.js.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileExportRule {
    pub id: String,
    /// The places the framework looks in, as globs over paths from the scanned folder: `*` within
    /// a name, `**` across folders, `{a,b}` alternatives.
    pub files: Vec<String>,
    /// The exported names it looks for there (`default`).
    pub exports: Vec<String>,
    /// Modules that show the framework is in use: the scanned code imports one of them, or a part
    /// of one (`next/link` for `next`). Another framework may use the same folder names.
    pub when_imported: Vec<String>,
    pub params: Vec<ParamSpec>,
    #[serde(default)]
    pub note: Option<String>,
}

/// One spec pack file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecPack {
    /// The pack's unique name, `<family>/<name>`: its path under `specs/` without `.yaml`
    /// (`python/flask`, `js/express`, `test/python`). [`SpecSet::new`] rejects a duplicate.
    pub pack: String,
    pub family: LangFamily,
    pub version: u32,
    #[serde(default)]
    pub description: String,
    /// Library or framework names this pack models (coverage ledger rows).
    #[serde(default)]
    pub models: Vec<String>,
    /// Module names whose import shows the library is in use.
    #[serde(default)]
    pub detect: Vec<String>,
    /// Web frameworks HunterKai has no model for (coverage ledger rows).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmodelled_frameworks: Vec<UnmodelledFramework>,
    #[serde(default)]
    pub types: Vec<TypeRule>,
    #[serde(default)]
    pub sources: Vec<SourceAtom>,
    #[serde(default)]
    pub param_sources: Vec<ParamSource>,
    #[serde(default)]
    pub sinks: Vec<SinkAtom>,
    #[serde(default)]
    pub sanitizers: Vec<SanitizerAtom>,
    #[serde(default)]
    pub propagators: Vec<PropagatorAtom>,
    #[serde(default)]
    pub callbacks: Vec<CallbackRule>,
    #[serde(default)]
    pub decorators: Vec<DecoratorRule>,
    #[serde(default)]
    pub param_decorators: Vec<ParamDecoratorRule>,
    #[serde(default)]
    pub class_methods: Vec<ClassMethodRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_exports: Vec<FileExportRule>,
    /// Types whose values the library checks before the code reads them, and its models.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checked_types: Vec<checked_types::CheckedTypes>,
    /// Fields of its objects that the library fills in itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub library_fields: Vec<library_fields::LibraryField>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_bases: Vec<PathBaseRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_builders: Vec<PathBuilderRule>,
    /// Calls that resolve a URL reference against a base URL (URL host positions).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_joins: Vec<UrlJoinRule>,
    /// Values that are a URL, with the fields and methods that hold its parts (URL host
    /// positions).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_values: Vec<urls::UrlValueRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub served_roots: Vec<ServedRootRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub csrf: Vec<CsrfRule>,
    /// How the library registers routes (route inventory).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<RouteRule>,
    /// How the library mounts routers under a prefix (route inventory).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route_mounts: Vec<MountRule>,
    /// Router constructors with their own prefix or dependencies (route inventory).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route_owners: Vec<OwnerRule>,
    /// Authentication, role and ownership checks (route inventory).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<CheckRule>,
    /// Values that hold the current user (route inventory).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub principals: Vec<PrincipalRule>,
    /// Calls that read a stored object by a key (route inventory).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_reads: Vec<ObjectReadRule>,
    /// Calls that write a model's fields, write or persist model objects, or build them in
    /// memory (stored cross-site scripting).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stored_writes: Vec<StoreWriteRule>,
    /// Calls that read a model's objects back (stored cross-site scripting).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stored_reads: Vec<StoreReadRule>,
    /// Declarations that make a model's fields server-chosen (stored cross-site scripting).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stored_fields: Vec<StoreFieldRule>,
    /// Predicates that hold only for values made of some characters (the checks of filtered
    /// comprehensions).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub character_checks: Vec<checks::CharacterCheck>,
    /// Calls that load a module by a name or file path (test scope).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub module_loaders: Vec<ModuleLoaderRule>,
    /// Calls that replace or drop characters of a text (path traversal, SQL text).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub character_replacements: Vec<replacements::CharacterReplacement>,
    /// Calls that give a part of a text (path traversal).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text_parts: Vec<text_parts::TextPart>,
    /// Properties of whole flow rules, by rule id (`py.sql-injection`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flow_rules: Vec<FlowRule>,
    /// What common functions and properties say about a value (the checks the engine sees and
    /// cannot work out).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub value_checks: Vec<value_checks::ValueCheck>,
}

/// A pack failed to load or validate.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SpecError {
    #[error("{file}: YAML error: {msg}")]
    Yaml { file: String, msg: String },
    #[error("{pack}: {msg}")]
    Invalid { pack: String, msg: String },
    #[error(transparent)]
    Pattern(#[from] PatternError),
}

/// Parse one pack from YAML text.
pub fn parse_pack(file: &str, yaml: &str) -> Result<SpecPack, SpecError> {
    serde_yaml_ng::from_str(yaml).map_err(|e| SpecError::Yaml {
        file: file.into(),
        msg: e.to_string(),
    })
}

/// The rows of one table a path matches: indices into the table's rows, in pack order. Most
/// lookups match at most a few rows, which then need no allocation.
pub(crate) type RowRefs = SmallVec<[usize; 4]>;

/// A pattern table: exact paths in a hash map, wildcard patterns by the literal their first
/// segment must hold (patterns that start with `*` or `**` apart), so a lookup tries only the
/// patterns that can match its path.
#[derive(Clone, Debug, Default)]
struct Table {
    exact: HashMap<String, Vec<usize>>,
    /// Wildcard patterns with the row each belongs to, in the order they were added.
    wild: Vec<(PathPattern, usize)>,
    /// For each text a first segment may hold: the wildcard patterns (indices into `wild`)
    /// whose first segment is that literal or lists it among its alternatives.
    wild_by_first: HashMap<String, Vec<usize>>,
    /// The wildcard patterns (indices into `wild`) whose first segment is `*` or `**`.
    wild_any_first: Vec<usize>,
}

impl Table {
    fn add(&mut self, patterns: &[String], idx: usize) -> Result<(), PatternError> {
        for p in patterns {
            let pat = PathPattern::parse(p)?;
            if pat.is_exact() {
                for path in pat.expand_exact() {
                    self.exact.entry(path).or_default().push(idx);
                }
            } else {
                let w = self.wild.len();
                match pat.first_segment_texts() {
                    Some(texts) => {
                        for text in texts {
                            let list = self.wild_by_first.entry(text.to_string()).or_default();
                            if list.last() != Some(&w) {
                                list.push(w);
                            }
                        }
                    }
                    None => self.wild_any_first.push(w),
                }
                self.wild.push((pat, idx));
            }
        }
        Ok(())
    }

    /// The rows `path` matches, sorted and without repeats, into `out` (cleared first). The
    /// exact matches are read from the map in place, and only the wildcard patterns whose first
    /// segment can hold the path's first segment are tried.
    fn lookup_into(&self, path: &str, out: &mut RowRefs) {
        out.clear();
        if let Some(rows) = self.exact.get(path) {
            out.extend(rows.iter().copied());
        }
        if !self.wild.is_empty() {
            let first = path.split_once('.').map_or(path, |(f, _)| f);
            let by_first = self.wild_by_first.get(first).map_or(&[][..], Vec::as_slice);
            for &w in by_first.iter().chain(&self.wild_any_first) {
                if let Some((p, row)) = self.wild.get(w)
                    && p.matches(path)
                {
                    out.push(*row);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
    }

    /// The rows `path` matches, sorted and without repeats.
    fn lookup(&self, path: &str) -> RowRefs {
        let mut out = RowRefs::new();
        self.lookup_into(path, &mut out);
        out
    }
}

#[derive(Clone, Debug, Default)]
struct FamilyIndex {
    types: Vec<TypeRule>,
    t_types: Table,
    sources: Vec<SourceAtom>,
    t_sources: Table,
    param_sources: Vec<ParamSource>,
    sinks: Vec<SinkAtom>,
    t_sinks_call: Table,
    t_sinks_store: Table,
    t_sinks_jsx: Table,
    /// The callees that work on a whole directory ([`SinkAtom::whole_directory`]).
    t_whole_directories: Table,
    sanitizers: Vec<SanitizerAtom>,
    t_sanitizers: Table,
    propagators: Vec<PropagatorAtom>,
    t_propagators: Table,
    callbacks: Vec<CallbackRule>,
    t_callbacks: Table,
    decorators: Vec<DecoratorRule>,
    t_decorators: Table,
    param_decorators: Vec<ParamDecoratorRule>,
    t_param_decorators: Table,
    class_methods: Vec<ClassMethodRule>,
    t_class_methods: Table,
    /// Each rule with its compiled globs.
    file_exports: Vec<(FileExportRule, globset::GlobSet)>,
    checked_types: checked_types::CheckedTypeIndex,
    library_fields: Vec<library_fields::LibraryFieldRule>,
    /// Each module a pack's `detect` list names, with the names of the packs that list it, in
    /// pack order.
    detect: HashMap<String, Vec<String>>,
    /// Length of the longest module in `detect`.
    longest_detected: usize,
    unmodelled: UnmodelledIndex,
    path_bases: Vec<PathBaseRule>,
    t_path_bases: Table,
    path_builders: Vec<PathBuilderRule>,
    t_path_builders: Table,
    url_joins: Vec<UrlJoinRule>,
    t_url_joins: Table,
    url_values: urls::UrlIndex,
    served_roots: Vec<ServedRootRule>,
    t_served_calls: Table,
    t_served_values: Table,
    csrf: Vec<CsrfRule>,
    routes: Vec<RouteRule>,
    route_packs: Vec<String>,
    t_route_calls: Table,
    t_route_decorators: Table,
    mounts: Vec<MountRule>,
    t_mounts: Table,
    owners: Vec<OwnerRule>,
    t_owners: Table,
    checks: Vec<CheckRule>,
    t_checks: Table,
    principals: Vec<PrincipalRule>,
    t_principals: Table,
    object_reads: Vec<ObjectReadRule>,
    t_object_reads: Table,
    stored_writes: Vec<StoreWriteRule>,
    t_stored_writes: Table,
    stored_reads: Vec<StoreReadRule>,
    t_stored_reads: Table,
    stored_fields: Vec<StoreFieldRule>,
    t_stored_fields: Table,
    character_checks: checks::CheckIndex,
    module_loaders: Vec<ModuleLoaderRule>,
    t_module_loaders: Table,
    character_replacements: replacements::ReplacementIndex,
    text_parts: Vec<text_parts::TextPart>,
    t_text_parts: Table,
    value_checks: value_checks::ValueCheckIndex,
}

/// Every loaded pack, indexed for lookup by language family and API path.
#[derive(Clone, Debug)]
pub struct SpecSet {
    packs: Vec<SpecPack>,
    py: FamilyIndex,
    js: FamilyIndex,
    hash: String,
}

impl SpecSet {
    /// Validate and index packs.
    pub fn new(mut packs: Vec<SpecPack>) -> Result<SpecSet, SpecError> {
        packs.sort_by(|a, b| a.pack.cmp(&b.pack));
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        let mut py = FamilyIndex::default();
        let mut js = FamilyIndex::default();
        let mut hasher = blake3::Hasher::new();
        for pack in &packs {
            let bad = |msg: String| SpecError::Invalid {
                pack: pack.pack.clone(),
                msg,
            };
            if !names.insert(pack.pack.clone()) {
                return Err(bad("duplicate pack name".into()));
            }
            validate_pack(pack, &mut ids).map_err(bad)?;
            let canonical = serde_json::to_string(pack).map_err(|e| bad(e.to_string()))?;
            hasher.update(canonical.as_bytes());
            let fi = match pack.family {
                LangFamily::Python => &mut py,
                LangFamily::Js => &mut js,
            };
            for r in &pack.types {
                fi.t_types.add(&r.paths.to_vec(), fi.types.len())?;
                fi.types.push(r.clone());
            }
            for r in &pack.sources {
                fi.t_sources.add(&r.paths.to_vec(), fi.sources.len())?;
                fi.sources.push(r.clone());
            }
            fi.param_sources.extend(pack.param_sources.iter().cloned());
            for r in &pack.sinks {
                let t = match r.kind {
                    SinkKind::Call => &mut fi.t_sinks_call,
                    SinkKind::Store => &mut fi.t_sinks_store,
                    SinkKind::JsxProp => &mut fi.t_sinks_jsx,
                };
                t.add(&r.paths.to_vec(), fi.sinks.len())?;
                if let Some(callees) = &r.whole_directory {
                    fi.t_whole_directories
                        .add(&callees.to_vec(), fi.sinks.len())?;
                }
                fi.sinks.push(r.clone());
            }
            for r in &pack.sanitizers {
                fi.t_sanitizers
                    .add(&r.paths.to_vec(), fi.sanitizers.len())?;
                fi.sanitizers.push(r.clone());
            }
            for r in &pack.propagators {
                fi.t_propagators
                    .add(&r.paths.to_vec(), fi.propagators.len())?;
                fi.propagators.push(r.clone());
            }
            for r in &pack.callbacks {
                fi.t_callbacks.add(&r.paths.to_vec(), fi.callbacks.len())?;
                fi.callbacks.push(r.clone());
            }
            for r in &pack.decorators {
                fi.t_decorators
                    .add(&r.paths.to_vec(), fi.decorators.len())?;
                fi.decorators.push(r.clone());
            }
            for r in &pack.param_decorators {
                fi.t_param_decorators
                    .add(&r.paths.to_vec(), fi.param_decorators.len())?;
                fi.param_decorators.push(r.clone());
            }
            for r in &pack.class_methods {
                fi.t_class_methods
                    .add(&r.bases.to_vec(), fi.class_methods.len())?;
                fi.class_methods.push(r.clone());
            }
            for r in &pack.file_exports {
                let globs = file_globs(&r.files).map_err(|e| bad(format!("`{}`: {e}", r.id)))?;
                fi.file_exports.push((r.clone(), globs));
            }
            fi.checked_types.add(&pack.checked_types)?;
            for r in &pack.library_fields {
                let rule = library_fields::LibraryFieldRule::new(r)?;
                fi.library_fields.push(rule);
            }
            for d in &pack.detect {
                fi.longest_detected = fi.longest_detected.max(d.len());
                fi.detect
                    .entry(d.clone())
                    .or_default()
                    .push(pack.pack.clone());
            }
            fi.unmodelled
                .add(&pack.unmodelled_frameworks)
                .map_err(bad)?;
            for r in &pack.path_bases {
                fi.t_path_bases
                    .add(&r.paths.to_vec(), fi.path_bases.len())?;
                fi.path_bases.push(r.clone());
            }
            for r in &pack.path_builders {
                fi.t_path_builders
                    .add(&r.paths.to_vec(), fi.path_builders.len())?;
                fi.path_builders.push(r.clone());
            }
            for r in &pack.url_joins {
                fi.t_url_joins.add(&r.paths.to_vec(), fi.url_joins.len())?;
                fi.url_joins.push(r.clone());
            }
            fi.url_values.add(&pack.url_values)?;
            fi.csrf.extend(pack.csrf.iter().cloned());
            for r in &pack.served_roots {
                let i = fi.served_roots.len();
                fi.t_served_calls.add(&r.calls.to_vec(), i)?;
                fi.t_served_values.add(&r.values.to_vec(), i)?;
                fi.served_roots.push(r.clone());
            }
            for r in &pack.routes {
                match r.kind {
                    RouteKind::Call => fi.t_route_calls.add(&r.paths.to_vec(), fi.routes.len())?,
                    RouteKind::Decorator => fi
                        .t_route_decorators
                        .add(&r.paths.to_vec(), fi.routes.len())?,
                    RouteKind::File | RouteKind::Directive => {}
                }
                fi.routes.push(r.clone());
                fi.route_packs.push(pack.pack.clone());
            }
            for r in &pack.route_mounts {
                fi.t_mounts.add(&r.paths.to_vec(), fi.mounts.len())?;
                fi.mounts.push(r.clone());
            }
            for r in &pack.route_owners {
                fi.t_owners.add(&r.paths.to_vec(), fi.owners.len())?;
                fi.owners.push(r.clone());
            }
            for r in &pack.checks {
                fi.t_checks.add(&r.paths.to_vec(), fi.checks.len())?;
                fi.checks.push(r.clone());
            }
            for r in &pack.principals {
                fi.t_principals
                    .add(&r.paths.to_vec(), fi.principals.len())?;
                fi.principals.push(r.clone());
            }
            for r in &pack.object_reads {
                fi.t_object_reads
                    .add(&r.paths.to_vec(), fi.object_reads.len())?;
                fi.object_reads.push(r.clone());
            }
            for r in &pack.stored_writes {
                fi.t_stored_writes
                    .add(&r.paths.to_vec(), fi.stored_writes.len())?;
                fi.stored_writes.push(r.clone());
            }
            for r in &pack.stored_reads {
                fi.t_stored_reads
                    .add(&r.paths.to_vec(), fi.stored_reads.len())?;
                fi.stored_reads.push(r.clone());
            }
            for r in &pack.stored_fields {
                fi.t_stored_fields
                    .add(&r.paths.to_vec(), fi.stored_fields.len())?;
                fi.stored_fields.push(r.clone());
            }
            fi.character_checks.add(&pack.character_checks)?;
            for r in &pack.module_loaders {
                fi.t_module_loaders
                    .add(&r.paths.to_vec(), fi.module_loaders.len())?;
                fi.module_loaders.push(r.clone());
            }
            fi.character_replacements
                .add(&pack.character_replacements)?;
            for r in &pack.text_parts {
                fi.t_text_parts
                    .add(&r.paths.to_vec(), fi.text_parts.len())?;
                fi.text_parts.push(r.clone());
            }
            fi.value_checks.add(&pack.value_checks)?;
        }
        flow_rules::validate(&packs)?;
        validate_replaced_rows(&packs)?;
        let hash = format!("specs1-{}", &hasher.finalize().to_hex()[..24]);
        Ok(SpecSet {
            packs,
            py,
            js,
            hash,
        })
    }

    /// The packs shipped in this build (everything under `specs/python` and `specs/js`).
    pub fn builtin() -> Result<SpecSet, SpecError> {
        let mut packs = Vec::new();
        for (file, text) in builtin::PACKS {
            packs.push(parse_pack(file, text)?);
        }
        SpecSet::new(packs)
    }

    /// The shipped packs plus the test-only pack (`hunterkai_test.source()` /
    /// `hunterkai_test.sink(x)`), for running the `must_flow` and `must_not_flow` snippets. Never
    /// used by a real scan.
    pub fn builtin_with_test_pack() -> Result<SpecSet, SpecError> {
        let mut packs = Vec::new();
        for (file, text) in builtin::PACKS.iter().chain(builtin::TEST_PACKS) {
            packs.push(parse_pack(file, text)?);
        }
        SpecSet::new(packs)
    }

    pub fn packs(&self) -> &[SpecPack] {
        &self.packs
    }

    /// The ids of the flow rules held for review, each with the findings of it that are held
    /// ([`FlowRule::held_for_review`]), in pack order.
    pub fn held_flow_rules(&self) -> impl Iterator<Item = (&str, HeldForReview)> {
        self.packs
            .iter()
            .flat_map(|p| &p.flow_rules)
            .filter(|r| !r.held_for_review.is_none())
            .map(|r| (r.id.as_str(), r.held_for_review))
    }

    /// Hash of every loaded pack, part of the pipeline key.
    pub fn pipeline_hash(&self) -> &str {
        &self.hash
    }

    fn fam(&self, f: LangFamily) -> &FamilyIndex {
        match f {
            LangFamily::Python => &self.py,
            LangFamily::Js => &self.js,
        }
    }

    /// The canonical type of a value with this API path, if a type rule names one.
    pub fn type_of(&self, f: LangFamily, path: &str) -> Option<&str> {
        let fi = self.fam(f);
        fi.t_types
            .lookup(path)
            .first()
            .map(|&i| fi.types[i].type_path.as_str())
    }

    pub fn sources(&self, f: LangFamily, path: &str) -> Vec<&SourceAtom> {
        let fi = self.fam(f);
        fi.t_sources
            .lookup(path)
            .into_iter()
            .map(|i| &fi.sources[i])
            .collect()
    }

    pub fn param_sources(&self, f: LangFamily) -> &[ParamSource] {
        &self.fam(f).param_sources
    }

    /// Sinks for a call whose callee has this API path.
    pub fn call_sinks(&self, f: LangFamily, callee_path: &str) -> Vec<&SinkAtom> {
        let fi = self.fam(f);
        fi.t_sinks_call
            .lookup(callee_path)
            .into_iter()
            .map(|i| &fi.sinks[i])
            .collect()
    }

    /// True when a sink row says that the callee with this API path works on a whole directory
    /// ([`SinkAtom::whole_directory`]).
    pub fn takes_directory(&self, f: LangFamily, callee_path: &str) -> bool {
        let callees = &self.fam(f).t_whole_directories;
        !callees.lookup(callee_path).is_empty()
    }

    /// Sinks for a store to `<base path>.<field>`.
    pub fn store_sinks(&self, f: LangFamily, field_path: &str) -> Vec<&SinkAtom> {
        let fi = self.fam(f);
        fi.t_sinks_store
            .lookup(field_path)
            .into_iter()
            .map(|i| &fi.sinks[i])
            .collect()
    }

    /// Sinks for a JSX property `<tag path>.<prop>`.
    pub fn jsx_sinks(&self, f: LangFamily, prop_path: &str) -> Vec<&SinkAtom> {
        let fi = self.fam(f);
        fi.t_sinks_jsx
            .lookup(prop_path)
            .into_iter()
            .map(|i| &fi.sinks[i])
            .collect()
    }

    pub fn sanitizers(&self, f: LangFamily, callee_path: &str) -> Vec<&SanitizerAtom> {
        let fi = self.fam(f);
        fi.t_sanitizers
            .lookup(callee_path)
            .into_iter()
            .map(|i| &fi.sanitizers[i])
            .collect()
    }

    pub fn propagators(&self, f: LangFamily, callee_path: &str) -> Vec<&PropagatorAtom> {
        let fi = self.fam(f);
        fi.t_propagators
            .lookup(callee_path)
            .into_iter()
            .map(|i| &fi.propagators[i])
            .collect()
    }

    pub fn callbacks(&self, f: LangFamily, callee_path: &str) -> Vec<&CallbackRule> {
        let fi = self.fam(f);
        fi.t_callbacks
            .lookup(callee_path)
            .into_iter()
            .map(|i| &fi.callbacks[i])
            .collect()
    }

    /// Parameter-decorator rules whose paths match a decorator's callee (or own) path.
    pub fn param_decorators(
        &self,
        f: LangFamily,
        decorator_path: &str,
    ) -> Vec<&ParamDecoratorRule> {
        let fi = self.fam(f);
        fi.t_param_decorators
            .lookup(decorator_path)
            .into_iter()
            .map(|i| &fi.param_decorators[i])
            .collect()
    }

    /// What converts the values of decorated parameters, of every rule of a language family.
    pub fn conversions(&self, f: LangFamily) -> impl Iterator<Item = &checked_types::Conversions> {
        let rules = self.fam(f).param_decorators.iter();
        rules.filter_map(|r| r.converted_by.as_ref())
    }

    pub fn decorators(&self, f: LangFamily, decorator_path: &str) -> Vec<&DecoratorRule> {
        let fi = self.fam(f);
        fi.t_decorators
            .lookup(decorator_path)
            .into_iter()
            .map(|i| &fi.decorators[i])
            .collect()
    }

    pub fn class_methods(&self, f: LangFamily, base_path: &str) -> Vec<&ClassMethodRule> {
        let fi = self.fam(f);
        fi.t_class_methods
            .lookup(base_path)
            .into_iter()
            .map(|i| &fi.class_methods[i])
            .collect()
    }

    /// The rules for the functions a framework finds in a file at `path`, relative to the scanned
    /// folder, in pack order.
    pub fn file_exports(&self, f: LangFamily, path: &str) -> Vec<&FileExportRule> {
        self.fam(f)
            .file_exports
            .iter()
            .filter(|(_, globs)| globs.is_match(path))
            .map(|(rule, _)| rule)
            .collect()
    }

    /// The types whose values libraries check before the code reads them.
    pub fn checked_types(&self, f: LangFamily) -> &checked_types::CheckedTypeIndex {
        &self.fam(f).checked_types
    }

    /// The fields libraries fill in themselves, in pack order (see [`library_fields`]).
    pub fn library_fields(&self, f: LangFamily) -> &[library_fields::LibraryFieldRule] {
        &self.fam(f).library_fields
    }

    /// The first path-base rule (by pack order) for a value with this API path.
    pub fn path_base(&self, f: LangFamily, path: &str) -> Option<&PathBaseRule> {
        let fi = self.fam(f);
        fi.t_path_bases
            .lookup(path)
            .first()
            .map(|&i| &fi.path_bases[i])
    }

    /// The first path-builder rule (by pack order) for a call with this callee path: a rule of
    /// the `call` or `method` form.
    pub fn path_builder(&self, f: LangFamily, callee_path: &str) -> Option<&PathBuilderRule> {
        self.path_builder_of(f, callee_path, |form| {
            matches!(form, PathForm::Call | PathForm::Method)
        })
    }

    /// The first path-builder rule (by pack order) of the `property` form for a property value
    /// with this API path.
    pub fn path_property(&self, f: LangFamily, path: &str) -> Option<&PathBuilderRule> {
        self.path_builder_of(f, path, |form| form == PathForm::Property)
    }

    /// The first path-builder rule (by pack order) of the `operator` form for an operand with
    /// this API path.
    pub fn path_operator(&self, f: LangFamily, path: &str) -> Option<&PathBuilderRule> {
        self.path_builder_of(f, path, |form| form == PathForm::Operator)
    }

    fn path_builder_of(
        &self,
        f: LangFamily,
        path: &str,
        form: impl Fn(PathForm) -> bool,
    ) -> Option<&PathBuilderRule> {
        let fi = self.fam(f);
        fi.t_path_builders
            .lookup(path)
            .into_iter()
            .map(|i| &fi.path_builders[i])
            .find(|r| form(r.form))
    }

    /// The first URL-join rule (by pack order) for a call with this callee path.
    pub fn url_join(&self, f: LangFamily, callee_path: &str) -> Option<&UrlJoinRule> {
        let fi = self.fam(f);
        fi.t_url_joins
            .lookup(callee_path)
            .first()
            .map(|&i| &fi.url_joins[i])
    }

    /// The first URL-value rule (by pack order) for a value with this API path.
    pub fn url_value(&self, f: LangFamily, path: &str) -> Option<&urls::UrlValueRule> {
        self.fam(f).url_values.lookup(path)
    }

    /// The first module-loader rule (by pack order) for a call with this callee path.
    pub fn module_loader(&self, f: LangFamily, callee_path: &str) -> Option<&ModuleLoaderRule> {
        let fi = self.fam(f);
        fi.t_module_loaders
            .lookup(callee_path)
            .first()
            .map(|&i| &fi.module_loaders[i])
    }

    /// True when some pack of the family has a module-loader rule.
    pub fn has_module_loaders(&self, f: LangFamily) -> bool {
        !self.fam(f).module_loaders.is_empty()
    }

    /// Served-root rules whose `calls` match a callee path.
    pub fn served_root_calls(&self, f: LangFamily, callee_path: &str) -> Vec<&ServedRootRule> {
        let fi = self.fam(f);
        fi.t_served_calls
            .lookup(callee_path)
            .into_iter()
            .map(|i| &fi.served_roots[i])
            .collect()
    }

    /// Served-root rules whose `values` match a value's API path.
    pub fn served_root_values(&self, f: LangFamily, path: &str) -> Vec<&ServedRootRule> {
        let fi = self.fam(f);
        fi.t_served_values
            .lookup(path)
            .into_iter()
            .map(|i| &fi.served_roots[i])
            .collect()
    }

    /// Served-root rules that name a `directory` of the project.
    pub fn served_root_directories(&self, f: LangFamily) -> Vec<&ServedRootRule> {
        self.fam(f)
            .served_roots
            .iter()
            .filter(|r| r.directory.is_some())
            .collect()
    }

    /// Request-forgery rules of a family, in pack order.
    pub fn csrf_rules(&self, f: LangFamily) -> &[CsrfRule] {
        &self.fam(f).csrf
    }

    /// Call-kind route rules whose paths match a registration call's callee path, with the
    /// name of the pack each comes from.
    pub fn route_calls(&self, f: LangFamily, callee_path: &str) -> Vec<(&RouteRule, &str)> {
        let fi = self.fam(f);
        fi.t_route_calls
            .lookup(callee_path)
            .into_iter()
            .map(|i| (&fi.routes[i], fi.route_packs[i].as_str()))
            .collect()
    }

    /// Decorator-kind route rules whose paths match a decorator's callee (or own) path, with
    /// the name of the pack each comes from.
    pub fn route_decorators(&self, f: LangFamily, decorator_path: &str) -> Vec<(&RouteRule, &str)> {
        let fi = self.fam(f);
        fi.t_route_decorators
            .lookup(decorator_path)
            .into_iter()
            .map(|i| (&fi.routes[i], fi.route_packs[i].as_str()))
            .collect()
    }

    /// File- and directive-kind route rules of a family, with the name of the pack each comes
    /// from, in pack order.
    pub fn route_conventions(&self, f: LangFamily) -> Vec<(&RouteRule, &str)> {
        let fi = self.fam(f);
        fi.routes
            .iter()
            .zip(&fi.route_packs)
            .filter(|(r, _)| matches!(r.kind, RouteKind::File | RouteKind::Directive))
            .map(|(r, p)| (r, p.as_str()))
            .collect()
    }

    /// Mount rules whose paths match a call's callee path.
    pub fn route_mounts(&self, f: LangFamily, callee_path: &str) -> Vec<&MountRule> {
        let fi = self.fam(f);
        fi.t_mounts
            .lookup(callee_path)
            .into_iter()
            .map(|i| &fi.mounts[i])
            .collect()
    }

    /// Owner rules whose paths match a constructor's callee path.
    pub fn route_owners(&self, f: LangFamily, callee_path: &str) -> Vec<&OwnerRule> {
        let fi = self.fam(f);
        fi.t_owners
            .lookup(callee_path)
            .into_iter()
            .map(|i| &fi.owners[i])
            .collect()
    }

    /// Check rules of one site whose paths match.
    pub fn checks(&self, f: LangFamily, site: CheckSite, path: &str) -> Vec<&CheckRule> {
        let fi = self.fam(f);
        fi.t_checks
            .lookup(path)
            .into_iter()
            .map(|i| &fi.checks[i])
            .filter(|r| r.on == site)
            .collect()
    }

    /// `list` check rules written as a class attribute, in pack order.
    pub fn check_attributes(&self, f: LangFamily) -> Vec<&CheckRule> {
        self.fam(f)
            .checks
            .iter()
            .filter(|r| r.on == CheckSite::List && r.attribute.is_some())
            .collect()
    }

    /// Principal rules whose paths match a value's path.
    pub fn principals(&self, f: LangFamily, path: &str) -> Vec<&PrincipalRule> {
        let fi = self.fam(f);
        fi.t_principals
            .lookup(path)
            .into_iter()
            .map(|i| &fi.principals[i])
            .collect()
    }

    /// Object-read rules whose paths match a call's callee path.
    pub fn object_reads(&self, f: LangFamily, callee_path: &str) -> Vec<&ObjectReadRule> {
        let fi = self.fam(f);
        fi.t_object_reads
            .lookup(callee_path)
            .into_iter()
            .map(|i| &fi.object_reads[i])
            .collect()
    }

    /// Stored-write rules whose paths match a call's callee path, sorted by id.
    pub fn stored_writes(&self, f: LangFamily, callee_path: &str) -> Vec<&StoreWriteRule> {
        let fi = self.fam(f);
        let mut out: Vec<&StoreWriteRule> = fi
            .t_stored_writes
            .lookup(callee_path)
            .into_iter()
            .map(|i| &fi.stored_writes[i])
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Stored-read rules whose paths match a call's callee path, sorted by id.
    pub fn stored_reads(&self, f: LangFamily, callee_path: &str) -> Vec<&StoreReadRule> {
        let fi = self.fam(f);
        let mut out: Vec<&StoreReadRule> = fi
            .t_stored_reads
            .lookup(callee_path)
            .into_iter()
            .map(|i| &fi.stored_reads[i])
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Server-chosen field rules whose paths match a callee path or a base-class path, sorted
    /// by id.
    pub fn stored_fields(&self, f: LangFamily, path: &str) -> Vec<&StoreFieldRule> {
        let fi = self.fam(f);
        let mut out: Vec<&StoreFieldRule> = fi
            .t_stored_fields
            .lookup(path)
            .into_iter()
            .map(|i| &fi.stored_fields[i])
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Character-check rows whose paths match a predicate call's callee path, in pack order.
    pub fn character_checks(
        &self,
        f: LangFamily,
        callee_path: &str,
    ) -> Vec<&checks::CharacterCheck> {
        self.fam(f).character_checks.lookup(callee_path)
    }

    /// The first row (by pack order) of the calls with this callee path that give a part of a
    /// text (see [`text_parts`]).
    pub fn text_part(&self, f: LangFamily, callee_path: &str) -> Option<&text_parts::TextPart> {
        let fi = self.fam(f);
        fi.t_text_parts
            .lookup(callee_path)
            .first()
            .and_then(|&i| fi.text_parts.get(i))
    }

    /// Character-replacement rows whose paths match a callee path, in pack order, each with
    /// its index for [`SpecSet::builds_replacement`].
    pub fn character_replacements(
        &self,
        f: LangFamily,
        callee_path: &str,
    ) -> Vec<(usize, &replacements::CharacterReplacement)> {
        let index = &self.fam(f).character_replacements;
        index
            .lookup(callee_path)
            .into_iter()
            .filter_map(|i| Some((i, index.row(i)?)))
            .collect()
    }

    /// True when a callee path is a call that builds the table or the pattern of character
    /// replacement `row` (an index [`SpecSet::character_replacements`] gives).
    pub fn builds_replacement(&self, f: LangFamily, row: usize, callee_path: &str) -> bool {
        self.fam(f)
            .character_replacements
            .is_builder(row, callee_path)
    }

    /// True when a callee path is a call that builds the table of a character replacement.
    pub fn builds_table(&self, f: LangFamily, callee_path: &str) -> bool {
        self.fam(f)
            .character_replacements
            .is_table_builder(callee_path)
    }

    /// True when any pack of the family has server-chosen field rows.
    pub fn has_stored_fields(&self, f: LangFamily) -> bool {
        !self.fam(f).stored_fields.is_empty()
    }

    /// True when any pack of the family has stored-write rows that write (not only build).
    pub fn has_stored_writes(&self, f: LangFamily) -> bool {
        self.fam(f).stored_writes.iter().any(|r| !r.builds)
    }

    /// True when any pack of the family holds route inventory rows.
    pub fn has_route_rules(&self, f: LangFamily) -> bool {
        !self.fam(f).routes.is_empty()
    }

    /// Packs whose `detect` list names this imported module (or a parent of it), sorted and
    /// without repeats. A listed module names `module` when it is `module` itself or the part of
    /// it before a `.` or a `/`.
    pub fn packs_detected_by(&self, f: LangFamily, module: &str) -> Vec<&str> {
        let fi = self.fam(f);
        let mut out: Vec<&str> = parts_of_module(module, &['.', '/'], fi.longest_detected)
            .filter_map(|part| fi.detect.get(part))
            .flatten()
            .map(String::as_str)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The web framework without a model that an import of `module`, or of `member` from it,
    /// shows to be in use (see [`unmodelled`]).
    pub fn unmodelled_framework(
        &self,
        f: LangFamily,
        module: &str,
        member: Option<&str>,
    ) -> Option<&str> {
        self.fam(f).unmodelled.lookup(f, module, member)
    }

    /// Whether applications register HTTP routes through `framework`, a web framework without a
    /// model, so that a route inventory may miss some (see [`unmodelled`]).
    pub fn registers_routes(&self, f: LangFamily, framework: &str) -> bool {
        self.fam(f).unmodelled.registers_routes(framework)
    }

    /// The package that an import of `module`, or of `member` from it, binds, when a web
    /// framework without a model is listed below it (`tornado`, above `tornado.web`). The
    /// import does not say whether the code uses the framework; the API paths of the code do
    /// (see [`UnmodelledPackage::used_by`]).
    pub fn unmodelled_package(
        &self,
        f: LangFamily,
        module: &str,
        member: Option<&str>,
    ) -> Option<&UnmodelledPackage> {
        self.fam(f).unmodelled.package(module, member)
    }
}

/// `module` and the parts of it before each of `separators`, nearest first, without those longer
/// than `longest`, the longest module the caller looks for: at most `longest + 1` parts, however
/// long the module is.
fn parts_of_module<'m>(
    module: &'m str,
    separators: &'static [char],
    longest: usize,
) -> impl Iterator<Item = &'m str> {
    let nearest = match module.as_bytes().get(..=longest) {
        None => Some(module),
        // The separators are ASCII, so the position of one is a character boundary.
        Some(head) => head
            .iter()
            .rposition(|&b| separators.contains(&char::from(b)))
            .and_then(|end| module.get(..end)),
    };
    std::iter::successors(nearest, move |part| {
        part.rsplit_once(separators).map(|(parent, _)| parent)
    })
}

/// The matcher of a rule's file globs: `*` stays within a name, `**` crosses folders.
fn file_globs(globs: &[String]) -> Result<globset::GlobSet, globset::Error> {
    let mut set = globset::GlobSetBuilder::new();
    for g in globs {
        set.add(
            globset::GlobBuilder::new(g)
                .literal_separator(true)
                .build()?,
        );
    }
    set.build()
}

/// True when an `also_tainted` reference names a position a sink of this kind has: an
/// argument of a call (not its result), `value`, `key`, `base` or `base-key` of a store, the
/// `value` of a JSX property.
fn also_tainted_fits(kind: SinkKind, r: &ArgRef) -> bool {
    match (kind, r) {
        (SinkKind::Call, ArgRef::Pos(_)) => true,
        (SinkKind::Call, ArgRef::Name(_)) => !r.is_result(),
        (SinkKind::Store, ArgRef::Name(n)) => {
            matches!(n.as_str(), "value" | "key" | "base" | "base-key")
        }
        (SinkKind::JsxProp, ArgRef::Name(n)) => n == "value",
        _ => false,
    }
}

/// Callees that work on a whole directory are callees of their own row, of a call sink that
/// reports a file path.
fn validate_whole_directory(r: &SinkAtom) -> Result<(), String> {
    let Some(callees) = &r.whole_directory else {
        return Ok(());
    };
    let is_file_path = r.kind == SinkKind::Call
        && r.class == VulnClass::PathTraversal
        && r.position == Some(SinkPosition::FilePath);
    if !is_file_path {
        return Err(format!(
            "sink `{}`: `whole_directory` needs a call sink for path traversal at a file path",
            r.id
        ));
    }
    let parse = |p: &String| PathPattern::parse(p).map_err(|e| e.to_string());
    let paths = r.paths.to_vec();
    let paths: Vec<PathPattern> = paths.iter().map(parse).collect::<Result<_, _>>()?;
    for callee in callees.to_vec() {
        let named = parse(&callee)?.expand_exact();
        let is_own = |path: &String| paths.iter().any(|p| p.matches(path));
        if named.is_empty() || !named.iter().all(is_own) {
            return Err(format!(
                "sink `{}`: `whole_directory` names `{callee}`, which is no exact path of the row",
                r.id
            ));
        }
    }
    Ok(())
}

/// True when a callback rule's condition is one the rules can decide at a registration call: a
/// named argument equal to a literal, optionally ignoring case.
fn callback_condition_fits(c: &ArgCondition) -> bool {
    c.arg.is_some()
        && c.equals.is_some()
        && c.field.is_none()
        && c.built_with.is_none()
        && c.path.is_none()
        && c.absent.is_none()
        && c.is_list.is_none()
        && c.is_object.is_none()
        && c.is_concat.is_none()
        && c.is_empty.is_none()
}

/// Every row that a propagator stands in for ([`PropagatorAtom::instead_of`]) is another
/// propagator of its language.
fn validate_replaced_rows(packs: &[SpecPack]) -> Result<(), SpecError> {
    let rows: HashSet<(LangFamily, &str)> = packs
        .iter()
        .flat_map(|p| p.propagators.iter().map(|r| (p.family, r.id.as_str())))
        .collect();
    for pack in packs {
        for r in &pack.propagators {
            for id in &r.instead_of {
                if *id == r.id || !rows.contains(&(pack.family, id.as_str())) {
                    return Err(SpecError::Invalid {
                        pack: pack.pack.clone(),
                        msg: format!(
                            "propagator `{}`: `instead_of` names `{id}`, which is no other propagator of its language",
                            r.id
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

/// The path patterns that say what the paths of a row hold (`texts`, `named_texts`, `sequences`,
/// `parses`) can be read.
fn need_patterns(id: &str, lists: &[&[String]]) -> Result<(), String> {
    lists.iter().copied().flatten().try_for_each(|p| {
        PathPattern::parse(p)
            .map(|_| ())
            .map_err(|e| format!("`{id}`: {e}"))
    })
}

/// Format checks shared by every pack. Returns a message on the first problem.
fn validate_pack(pack: &SpecPack, ids: &mut HashSet<String>) -> Result<(), String> {
    let mut check_id = |id: &str| -> Result<(), String> {
        if id.is_empty() || id.contains(char::is_whitespace) {
            return Err(format!("bad id `{id}`"));
        }
        if !ids.insert(id.to_string()) {
            return Err(format!("duplicate id `{id}`"));
        }
        Ok(())
    };
    let need_tests = |id: &str, t: &AtomTests| -> Result<(), String> {
        if t.is_complete() {
            Ok(())
        } else {
            Err(format!(
                "`{id}` needs at least one must_flow and one must_not_flow snippet"
            ))
        }
    };
    let need_paths = |id: &str, p: &OneOrMany| -> Result<(), String> {
        if p.to_vec().is_empty() {
            Err(format!("`{id}` has no paths"))
        } else {
            Ok(())
        }
    };
    let need_condition = |kind: &str, id: &str, condition: Option<&str>| match condition {
        Some(c) if c.trim().is_empty() || c.contains(char::is_control) => Err(format!(
            "{kind} `{id}`: `harmful_only_if` is empty or more than one line"
        )),
        _ => Ok(()),
    };
    for r in &pack.types {
        check_id(&r.id)?;
        need_paths(&r.id, &r.paths)?;
    }
    for r in &pack.sources {
        check_id(&r.id)?;
        need_paths(&r.id, &r.paths)?;
        need_tests(&r.id, &r.tests)?;
        if !r.first_argument.is_empty() && !r.paths.to_vec().iter().all(|p| p.ends_with("()")) {
            return Err(format!(
                "source `{}`: `first_argument` needs paths that name a call and end in `()`",
                r.id
            ));
        }
        need_condition("source", &r.id, r.harmful_only_if.as_deref())?;
        need_patterns(&r.id, &[&r.texts, &r.named_texts])?;
    }
    for r in &pack.param_sources {
        check_id(&r.id)?;
        need_tests(&r.id, &r.tests)?;
        let mut held = r.texts.iter().chain(&r.named_texts);
        if let Some(f) = held.find(|f| !r.fields.contains(f)) {
            return Err(format!("parameter source `{}` has no field `{f}`", r.id));
        }
    }
    for r in &pack.sinks {
        check_id(&r.id)?;
        need_paths(&r.id, &r.paths)?;
        need_tests(&r.id, &r.tests)?;
        if r.fix_note.is_empty() {
            return Err(format!("sink `{}` has no fix_note", r.id));
        }
        if r.backslash_escapes && r.position != Some(SinkPosition::QueryText) {
            return Err(format!(
                "sink `{}`: `backslash_escapes` is about query text (`position: query-text`)",
                r.id
            ));
        }
        if r.shallow && r.position != Some(SinkPosition::PropertyName) {
            return Err(format!(
                "sink `{}`: `shallow` is about the names written (`position: property-name`)",
                r.id
            ));
        }
        if !(r.shallow || r.deep_with.is_empty() && r.deep_when.is_empty()) {
            return Err(format!(
                "sink `{}`: `deep_with` and `deep_when` say where the row is not `shallow`, so they \
                 need `shallow`",
                r.id
            ));
        }
        if r.values_later && r.position != Some(SinkPosition::QueryText) {
            return Err(format!(
                "sink `{}`: `values_later` is about query text (`position: query-text`)",
                r.id
            ));
        }
        validate_whole_directory(r)?;
        if !r.pattern_keys.is_empty() && r.class != VulnClass::NosqlInjection {
            return Err(format!(
                "sink `{}`: `pattern_keys` is about the patterns of a NoSQL query",
                r.id
            ));
        }
        if let Some(key) = r.pattern_keys.iter().find(|k| r.text_keys.contains(k)) {
            return Err(format!(
                "sink `{}`: `{key}` is one of `text_keys` and of `pattern_keys`",
                r.id
            ));
        }
        need_condition("sink", &r.id, r.harmful_only_if.as_deref())?;
        for a in &r.also_tainted {
            if !also_tainted_fits(r.kind, a) {
                return Err(format!(
                    "sink `{}`: `also_tainted` reference {a:?} does not name a position of a {} sink",
                    r.id,
                    match r.kind {
                        SinkKind::Call => "call",
                        SinkKind::Store => "store",
                        SinkKind::JsxProp => "JSX property",
                    }
                ));
            }
        }
    }
    for r in &pack.sanitizers {
        check_id(&r.id)?;
        need_paths(&r.id, &r.paths)?;
        need_tests(&r.id, &r.tests)?;
    }
    for r in &pack.propagators {
        check_id(&r.id)?;
        need_paths(&r.id, &r.paths)?;
        need_tests(&r.id, &r.tests)?;
        need_patterns(&r.id, &[&r.texts, &r.sequences, &r.parses])?;
        if (r.own_keys || r.keeps_names) && r.to.as_ref().is_some_and(|t| !t.is_result()) {
            return Err(format!(
                "propagator `{}`: `own_keys` and `keeps_names` say what the result lists, so `to` must be the result",
                r.id
            ));
        }
        if !r.sequences.is_empty() && r.to.as_ref().is_some_and(|t| !t.is_result()) {
            return Err(format!(
                "propagator `{}`: `sequences` says what the result is, so `to` must be the result",
                r.id
            ));
        }
        let says_more = r.to.is_some()
            || r.own_keys
            || r.keeps_names
            || r.fills_template
            || r.reorders
            || r.from_index.is_some()
            || r.at.is_some()
            || r.key.is_some()
            || !r.except_classes.is_empty()
            || !r.only_classes.is_empty()
            || !r.instead_of.is_empty()
            || !r.texts.is_empty()
            || !r.sequences.is_empty()
            || !r.parses.is_empty()
            || r.makes_pattern
            || r.joins_texts
            || !r.text_fields.is_empty()
            || r.opens;
        if r.from.is_empty() && says_more {
            return Err(format!(
                "propagator `{}`: without `from`, a row says that the call only reads what it is given, and nothing else",
                r.id
            ));
        }
        let to_result = r.to.as_ref().is_none_or(|t| t.is_result());
        if r.fills_template && !(to_result && r.from.iter().any(ArgRef::is_receiver)) {
            return Err(format!(
                "propagator `{}`: with `fills_template` the result is the receiver filled in, so `from` must name the receiver and `to` the result",
                r.id
            ));
        }
        if (r.makes_pattern || r.joins_texts) && !to_result {
            return Err(format!(
                "propagator `{}`: `makes_pattern` and `joins_texts` say what the result is, so `to` must be the result",
                r.id
            ));
        }
        if !r.text_fields.is_empty()
            && (!to_result || r.text_fields.iter().any(|name| name.is_empty()))
        {
            return Err(format!(
                "propagator `{}`: `text_fields` are names of the result, so `to` must be the result and no name empty",
                r.id
            ));
        }
        if let Some(class) = r.only_classes.iter().find(|c| r.except_classes.contains(c)) {
            return Err(format!(
                "propagator `{}`: {} is one of `only_classes` and of `except_classes`",
                r.id,
                class.id()
            ));
        }
        if (r.reorders || r.from_index.is_some()) && r.to.as_ref().is_some_and(|t| !t.is_result()) {
            return Err(format!(
                "propagator `{}`: `from_index` and `reorders` say what the result starts with, so `to` must be the result",
                r.id
            ));
        }
        if r.at.is_some() {
            let into_list = r.to.as_ref().is_some_and(|t| !t.is_result());
            let positions = r.from.iter().all(|f| matches!(f, ArgRef::Pos(_)));
            if !into_list || !positions || r.from.is_empty() {
                return Err(format!(
                    "propagator `{}`: `at` needs a `to` that is the receiver or an argument, and `from` argument positions",
                    r.id
                ));
            }
        }
        if let Some(k) = r.key {
            let to_result = r.to.as_ref().is_none_or(ArgRef::is_result);
            let from_receiver = r.from.iter().any(ArgRef::is_receiver);
            let key_flows = r
                .from
                .iter()
                .any(|f| *f == ArgRef::Pos(k.arg) || f.is_all());
            if !to_result || !from_receiver || key_flows || r.at.is_some() {
                return Err(format!(
                    "propagator `{}`: `key` needs a `to` that is the result, a `from` that names the receiver and not the key, and no `at`",
                    r.id
                ));
            }
        }
    }
    for r in &pack.callbacks {
        check_id(&r.id)?;
        need_paths(&r.id, &r.paths)?;
        if !r.tests.is_empty() {
            need_tests(&r.id, &r.tests)?;
        }
        if r.collects && !r.returns_result {
            return Err(format!(
                "callback rule `{}`: `collects` says how the result holds what the callback returns, so the rule needs `returns_result`",
                r.id
            ));
        }
        for c in &r.when {
            if !callback_condition_fits(c) {
                return Err(format!(
                    "callback rule `{}`: a `when` condition must name an `arg` and the literal it `equals`, and nothing else",
                    r.id
                ));
            }
        }
    }
    for r in &pack.decorators {
        check_id(&r.id)?;
        need_paths(&r.id, &r.paths)?;
    }
    for r in &pack.param_decorators {
        check_id(&r.id)?;
        need_paths(&r.id, &r.paths)?;
        need_patterns(&r.id, &[&r.texts, &r.named_texts])?;
        if r.source.is_none() && r.type_path.is_none() {
            return Err(format!(
                "parameter decorator `{}` gives neither a source nor a type",
                r.id
            ));
        }
        if let Some(c) = &r.converted_by {
            checked_types::validate_conversions(c)
                .map_err(|why| format!("parameter decorator `{}`: {why}", r.id))?;
        }
    }
    for r in &pack.class_methods {
        check_id(&r.id)?;
        need_paths(&r.id, &r.bases)?;
    }
    for r in &pack.file_exports {
        check_id(&r.id)?;
        if [&r.files, &r.exports, &r.when_imported]
            .iter()
            .any(|list| list.is_empty())
            || r.params.is_empty()
        {
            return Err(format!(
                "file export rule `{}` needs `files`, `exports`, `when_imported` and `params`",
                r.id
            ));
        }
    }
    for r in &pack.checked_types {
        check_id(&r.id)?;
        need_tests(&r.id, &r.tests)?;
        checked_types::validate(r)?;
    }
    for r in &pack.library_fields {
        check_id(&r.id)?;
        need_tests(&r.id, &r.tests)?;
        library_fields::validate(r)?;
    }
    for r in &pack.routes {
        check_id(&r.id)?;
        routes::validate_route(r)?;
    }
    for r in &pack.route_mounts {
        check_id(&r.id)?;
        routes::validate_mount(r)?;
    }
    for r in &pack.route_owners {
        check_id(&r.id)?;
        routes::validate_owner(r)?;
    }
    for r in &pack.checks {
        check_id(&r.id)?;
        routes::validate_check(r)?;
    }
    for r in &pack.principals {
        check_id(&r.id)?;
        routes::validate_principal(r)?;
    }
    for r in &pack.object_reads {
        check_id(&r.id)?;
        routes::validate_object_read(r)?;
    }
    for r in &pack.stored_writes {
        check_id(&r.id)?;
        need_tests(&r.id, &r.tests)?;
        stores::validate_write(r)?;
    }
    for r in &pack.stored_reads {
        check_id(&r.id)?;
        need_tests(&r.id, &r.tests)?;
        stores::validate_read(r)?;
    }
    for r in &pack.stored_fields {
        check_id(&r.id)?;
        need_tests(&r.id, &r.tests)?;
        stores::validate_field(r)?;
    }
    for r in &pack.character_checks {
        check_id(&r.id)?;
        need_tests(&r.id, &r.tests)?;
        checks::validate_check(r)?;
    }
    for r in &pack.character_replacements {
        check_id(&r.id)?;
        need_tests(&r.id, &r.tests)?;
        replacements::validate_replacement(r)?;
    }
    for r in &pack.text_parts {
        check_id(&r.id)?;
        need_paths(&r.id, &r.paths)?;
        need_tests(&r.id, &r.tests)?;
        text_parts::validate_text_part(r)?;
    }
    for r in &pack.value_checks {
        check_id(&r.id)?;
        value_checks::validate(r)?;
    }
    for r in &pack.path_bases {
        check_id(&r.id)?;
        need_paths(&r.id, &r.paths)?;
    }
    for r in &pack.path_builders {
        check_id(&r.id)?;
        need_paths(&r.id, &r.paths)?;
        let fits = match r.form {
            PathForm::Call | PathForm::Method => true,
            PathForm::Property => matches!(r.op, PathOp::Dirname | PathOp::Normalize),
            PathForm::Operator => matches!(r.op, PathOp::Join | PathOp::Resolve),
        };
        if !fits {
            return Err(format!(
                "path builder `{}`: a property takes one part (dirname or normalize), an operator joins two (join or resolve)",
                r.id
            ));
        }
    }
    for r in &pack.url_joins {
        check_id(&r.id)?;
        need_paths(&r.id, &r.paths)?;
        need_tests(&r.id, &r.tests)?;
        validate_url_join(r)?;
    }
    for r in &pack.url_values {
        check_id(&r.id)?;
        need_paths(&r.id, &r.paths)?;
        need_tests(&r.id, &r.tests)?;
        urls::validate_url_value(r)?;
    }
    for r in &pack.module_loaders {
        check_id(&r.id)?;
        need_paths(&r.id, &r.paths)?;
        need_tests(&r.id, &r.tests)?;
        if let Some(path) = r
            .paths
            .to_vec()
            .iter()
            .find(|p| p.contains("**") || p.matches('.').count() > MAX_LOADER_PATH_DOTS)
        {
            return Err(format!(
                "module loader `{}`: path `{path}` holds `**` or more than {MAX_LOADER_PATH_DOTS} dots",
                r.id
            ));
        }
        let package = r.package.as_ref();
        for keyword in [&r.keyword, &package.and_then(|p| p.keyword.clone())]
            .into_iter()
            .flatten()
        {
            if !is_argument_name(keyword) {
                return Err(format!(
                    "module loader `{}`: keyword `{keyword}` is not an argument name",
                    r.id
                ));
            }
        }
        if package.is_some_and(|p| p.arg == r.arg) {
            return Err(format!(
                "module loader `{}`: the name and its package are the same argument",
                r.id
            ));
        }
    }
    for r in &pack.served_roots {
        check_id(&r.id)?;
        validate_served_root(r)?;
    }
    for r in &pack.csrf {
        check_id(&r.id)?;
        need_paths(&r.id, &r.paths)?;
        if r.kind != CsrfRuleKind::SameSiteSetting {
            for p in r.paths.to_vec() {
                PathPattern::parse(&p).map_err(|e| e.to_string())?;
            }
        }
        if r.same_site.is_some() && r.kind != CsrfRuleKind::Session {
            return Err(format!(
                "csrf rule `{}`: only a session names `same_site`",
                r.id
            ));
        }
        if r.methods_arg.is_some() != (r.kind == CsrfRuleKind::MethodsRoute) {
            return Err(format!(
                "csrf rule `{}`: a methods route, and only a methods route, names `methods_arg`",
                r.id
            ));
        }
        if !r.when.is_empty() && r.kind != CsrfRuleKind::Protection {
            return Err(format!(
                "csrf rule `{}`: only a protection names `when` conditions",
                r.id
            ));
        }
        for c in &r.when {
            let check = usize::from(c.absent.is_some()) + usize::from(c.equals.is_some());
            let other = c.built_with.is_some()
                || c.path.is_some()
                || c.is_list.is_some()
                || c.is_object.is_some()
                || c.is_concat.is_some();
            if c.arg.is_none() || check != 1 || other {
                return Err(format!(
                    "csrf rule `{}`: a `when` condition names an `arg`, an optional `field`, and `absent` or `equals`",
                    r.id
                ));
            }
        }
    }
    for r in &pack.unmodelled_frameworks {
        unmodelled::validate(r)?;
    }
    for r in &pack.sinks {
        let directory = r.served.as_ref().and_then(|w| w.directory.as_ref());
        if directory.is_some_and(|d| d.arg.is_result() || d.arg.is_all()) {
            return Err(format!(
                "sink `{}`: a served write's directory must name one argument of the registration call",
                r.id
            ));
        }
        let callback = r.served.as_ref().and_then(|w| w.directory_callback);
        if callback.is_some() && directory.is_none() {
            return Err(format!(
                "sink `{}`: a served write's `directory_callback` needs its `directory`",
                r.id
            ));
        }
    }
    Ok(())
}

/// True for a keyword argument name: one identifier.
fn is_argument_name(k: &str) -> bool {
    k.chars()
        .next()
        .is_some_and(|c| c.is_alphabetic() || c == '_')
        && k.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// A URL join's base and reference are two different arguments, each a position or the
/// receiver, and a keyword name is one identifier. Elements are the parts of one URL, its
/// authority included, of a row without a base.
fn validate_url_join(r: &UrlJoinRule) -> Result<(), String> {
    use urls::UrlPart;
    if !r.elements.is_empty() {
        let authorities = r.elements.iter().filter(|p| **p == UrlPart::Authority);
        let whole = |p: &UrlPart| matches!(p, UrlPart::Url | UrlPart::Origin);
        if r.base.is_some() || authorities.count() != 1 || r.elements.iter().any(whole) {
            return Err(format!(
                "url join `{}`: elements are the parts of one URL with its authority, of a row \
                 without a base",
                r.id
            ));
        }
    }
    let same = r.base.as_ref().is_some_and(|base| {
        base.arg == r.reference.arg
            || (base.keyword.is_some() && base.keyword == r.reference.keyword)
    });
    if same {
        return Err(format!(
            "url join `{}`: the base and the reference must be different arguments",
            r.id
        ));
    }
    let args = || r.base.iter().chain([&r.reference]);
    if args().any(|a| !matches!(a.arg, ArgRef::Pos(_)) && !a.arg.is_receiver()) {
        return Err(format!(
            "url join `{}`: an argument is a position or `receiver`",
            r.id
        ));
    }
    for k in args().filter_map(|a| a.keyword.as_ref()) {
        let identifier = k
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_')
            && k.chars().all(|c| c.is_alphanumeric() || c == '_');
        if !identifier {
            return Err(format!(
                "url join `{}`: keyword `{k}` is not an argument name",
                r.id
            ));
        }
    }
    Ok(())
}

/// A served root says where it is in exactly one way; a call root's default and a project
/// directory are relative paths without `..`; a project directory names the imports that
/// show the framework is in use.
fn validate_served_root(r: &ServedRootRule) -> Result<(), String> {
    let ways = usize::from(!r.calls.to_vec().is_empty())
        + usize::from(!r.values.to_vec().is_empty())
        + usize::from(r.directory.is_some());
    if ways != 1 {
        return Err(format!(
            "served root `{}` needs exactly one of `calls`, `values` and `directory`",
            r.id
        ));
    }
    if matches!(
        r.relative_to,
        PathBaseKind::ModuleFile | PathBaseKind::Separator
    ) {
        return Err(format!(
            "served root `{}`: a directory cannot be relative to a module's file or a separator",
            r.id
        ));
    }
    let relative_ok = |d: &str| {
        !d.is_empty()
            && !d.starts_with('/')
            && d.split('/').all(|seg| !seg.is_empty() && seg != "..")
    };
    for d in r.default.iter().chain(&r.directory) {
        if !relative_ok(d) {
            return Err(format!(
                "served root `{}`: `{d}` must be a relative path without `..`",
                r.id
            ));
        }
    }
    if r.directory.is_some() && r.when_imported.is_empty() {
        return Err(format!(
            "served root `{}`: a project directory needs `when_imported`",
            r.id
        ));
    }
    if r.calls.to_vec().is_empty() && (r.arg.is_some() || r.default.is_some()) {
        return Err(format!(
            "served root `{}`: `arg` and `default` belong to a call root",
            r.id
        ));
    }
    Ok(())
}

mod builtin {
    include!(concat!(env!("OUT_DIR"), "/builtin_packs.rs"));
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACK: &str = r#"
pack: python/demo
family: python
version: 1
types:
  - id: demo.connect
    path: demo.connect()
    type: demo.Conn
sinks:
  - id: demo.exec
    paths: [demo.Conn.run, "**.run_raw"]
    class: sql-injection
    args: [0, sql]
    position: query-text
    fix_note: sql-parameterize
    tests:
      must_flow: "x"
      must_not_flow: ["y"]
"#;

    #[test]
    fn callees_that_work_on_a_whole_directory_are_callees_of_their_row() {
        let load = |row: &str| {
            let pack = format!(
                r#"
pack: python/demo
family: python
version: 1
sinks:
  - id: demo.files
    paths: ["demo.{{read,clear}}", "**.wipe"]
    fix_note: path-confine
    {row}
    tests:
      must_flow: "x"
      must_not_flow: "y"
"#
            );
            SpecSet::new(vec![parse_pack("demo.yaml", &pack).expect("parses")])
        };
        const PATH: &str = "class: path-traversal\n    position: file-path\n    ";
        let set = load(&format!("{PATH}whole_directory: demo.clear")).expect("a valid pack");
        assert!(set.takes_directory(LangFamily::Python, "demo.clear"));
        assert!(!set.takes_directory(LangFamily::Python, "demo.read"));
        assert!(!set.takes_directory(LangFamily::Js, "demo.clear"));
        let set = load(PATH.trim_end()).expect("a valid pack");
        assert!(!set.takes_directory(LangFamily::Python, "demo.clear"));
        for bad in [
            // A callee the row does not have, a pattern, and no callee.
            format!("{PATH}whole_directory: demo.remove"),
            format!("{PATH}whole_directory: \"**.wipe\""),
            format!("{PATH}whole_directory: \"demo.{{clear\""),
            "class: sql-injection\n    whole_directory: demo.clear".to_string(),
            format!("kind: store\n    {PATH}whole_directory: demo.clear"),
        ] {
            assert!(
                matches!(load(&bad), Err(SpecError::Invalid { .. })),
                "{bad}"
            );
        }
    }

    #[test]
    fn parameter_decorator_rules_index_and_validate() {
        let pack = r#"
pack: js/demo
family: js
version: 1
param_decorators:
  - id: demo.query
    paths: ["webfw.{Query,Body}"]
    source: user-input
  - id: demo.req
    path: webfw.Req
    type: webfw.Request
"#;
        let set = SpecSet::new(vec![parse_pack("demo.yaml", pack).unwrap()]).unwrap();
        let ids = |p: &str| -> Vec<String> {
            set.param_decorators(LangFamily::Js, p)
                .iter()
                .map(|r| r.id.clone())
                .collect()
        };
        assert_eq!(ids("webfw.Body"), vec!["demo.query"]);
        assert_eq!(ids("webfw.Req"), vec!["demo.req"]);
        assert!(ids("webfw.Get").is_empty());
        let empty = r#"
pack: js/demo
family: js
version: 1
param_decorators:
  - id: demo.nothing
    path: webfw.Query
"#;
        let err = SpecSet::new(vec![parse_pack("demo.yaml", empty).unwrap()]).unwrap_err();
        assert!(
            err.to_string().contains("neither a source nor a type"),
            "{err}"
        );
    }

    #[test]
    fn parse_index_and_lookup() {
        let p = parse_pack("demo.yaml", PACK).unwrap();
        let set = SpecSet::new(vec![p]).unwrap();
        assert_eq!(
            set.type_of(LangFamily::Python, "demo.connect()"),
            Some("demo.Conn")
        );
        assert_eq!(set.call_sinks(LangFamily::Python, "demo.Conn.run").len(), 1);
        assert_eq!(set.call_sinks(LangFamily::Python, "?.run_raw").len(), 1);
        assert!(set.call_sinks(LangFamily::Js, "demo.Conn.run").is_empty());
        let s = set.call_sinks(LangFamily::Python, "demo.Conn.run")[0];
        assert_eq!(
            s.dangerous_args(),
            vec![ArgRef::Pos(0), ArgRef::Name("sql".into())]
        );
        assert!(set.pipeline_hash().starts_with("specs1-"));
    }

    #[test]
    fn rejects_rows_without_tests() {
        let bad = PACK.replace("      must_not_flow: [\"y\"]\n", "");
        let p = parse_pack("demo.yaml", &bad).unwrap();
        assert!(matches!(
            SpecSet::new(vec![p]),
            Err(SpecError::Invalid { .. })
        ));
    }

    #[test]
    fn only_query_text_has_backslash_escapes() {
        let escapes = |position: &str| {
            let lines = format!("position: {position}\n    backslash_escapes: true");
            let p = parse_pack("demo.yaml", &PACK.replace("position: query-text", &lines));
            SpecSet::new(vec![p.unwrap()])
                .map(|set| set.call_sinks(LangFamily::Python, "demo.Conn.run")[0].backslash_escapes)
        };
        assert!(escapes("query-text").unwrap());
        assert!(escapes("argv").is_err());
        let p = parse_pack("demo.yaml", PACK).unwrap();
        assert!(!p.sinks[0].backslash_escapes);
        // A pack that does not say so keeps its hash.
        let text = serde_json::to_string(&p).unwrap();
        assert!(!text.contains("backslash_escapes"), "{text}");
    }

    #[test]
    fn only_a_sink_that_writes_names_is_shallow() {
        let shallow = |position: &str| {
            let lines = format!("position: {position}\n    shallow: true");
            let p = parse_pack("demo.yaml", &PACK.replace("position: query-text", &lines));
            SpecSet::new(vec![p.unwrap()])
                .map(|set| set.call_sinks(LangFamily::Python, "demo.Conn.run")[0].shallow)
        };
        assert!(shallow("property-name").unwrap());
        assert!(shallow("query-text").is_err());
        for deep in [
            "deep_with: [store]",
            "deep_when: [{ arg: 0, path: store.Row }]",
        ] {
            let lines = format!("position: property-name\n    {deep}");
            let p = parse_pack("demo.yaml", &PACK.replace("position: query-text", &lines));
            let err = SpecSet::new(vec![p.unwrap()]).unwrap_err().to_string();
            assert!(err.contains("they need `shallow`"), "{err}");
        }
        // A pack that does not say so keeps its hash.
        let p = parse_pack("demo.yaml", PACK).unwrap();
        let text = serde_json::to_string(&p).unwrap();
        assert!(!text.contains("shallow"), "{text}");
        assert!(!text.contains("deep_w"), "{text}");
    }

    #[test]
    fn only_query_text_takes_values_later() {
        let later = |position: &str| {
            let lines = format!("position: {position}\n    values_later: true");
            let p = parse_pack("demo.yaml", &PACK.replace("position: query-text", &lines));
            SpecSet::new(vec![p.unwrap()])
                .map(|set| set.call_sinks(LangFamily::Python, "demo.Conn.run")[0].values_later)
        };
        assert!(later("query-text").unwrap());
        assert!(later("argv").is_err());
        let p = parse_pack("demo.yaml", PACK).unwrap();
        assert!(!p.sinks[0].values_later);
        // A pack that does not say so keeps its hash.
        let text = serde_json::to_string(&p).unwrap();
        assert!(!text.contains("values_later"), "{text}");
    }

    /// A pack with one propagator whose `from`, `to` and `at` lines are given.
    fn inserting(from: &str, to: &str, at: &str) -> String {
        format!(
            r#"
pack: python/demo
family: python
version: 1
propagators:
  - id: demo.insert
    path: "**.insert"
    from: {from}
    {to}
    {at}
    tests:
      must_flow: "x"
      must_not_flow: "y"
"#
        )
    }

    #[test]
    fn propagators_say_where_they_insert_into_a_list() {
        let at = |text: &str| {
            let p = parse_pack("demo.yaml", &inserting("[1]", "to: receiver", text)).unwrap();
            let set = SpecSet::new(vec![p]).unwrap();
            set.propagators(LangFamily::Python, "?.insert")[0]
                .at
                .clone()
        };
        assert_eq!(at(""), None);
        assert_eq!(at("at: end"), Some(InsertAt::Place(InsertPlace::End)));
        assert_eq!(at("at: start"), Some(InsertAt::Place(InsertPlace::Start)));
        assert_eq!(
            at("at: {arg: 0}"),
            Some(InsertAt::Index(IndexArg { arg: 0 }))
        );
        for bad in ["at: middle", "at: {arg: 0, step: 1}", "at: {index: 0}"] {
            assert!(
                parse_pack("demo.yaml", &inserting("[1]", "to: receiver", bad)).is_err(),
                "{bad}"
            );
        }
        // `at` places the values a row adds into a list, in the order its `from` names them.
        for (from, to) in [
            ("[1]", ""),
            ("[1]", "to: result"),
            ("[\"*\"]", "to: receiver"),
        ] {
            let p = parse_pack("demo.yaml", &inserting(from, to, "at: start")).unwrap();
            let err = SpecSet::new(vec![p]).unwrap_err();
            assert!(err.to_string().contains("`at` needs"), "{err}");
        }
    }

    /// A pack with one propagator whose `from`, `to` and `key` lines are given.
    fn keyed(from: &str, to: &str, key: &str) -> String {
        format!(
            r#"
pack: python/demo
family: python
version: 1
propagators:
  - id: demo.lookup
    path: "**.lookup"
    from: {from}
    {to}
    {key}
    tests:
      must_flow: "x"
      must_not_flow: "y"
"#
        )
    }

    #[test]
    fn propagators_name_the_key_they_read() {
        let key = |text: &str| {
            let p = parse_pack("demo.yaml", &keyed("[receiver, 1]", "", text)).unwrap();
            let set = SpecSet::new(vec![p]).unwrap();
            set.propagators(LangFamily::Python, "?.lookup")[0].key
        };
        assert_eq!(key(""), None);
        assert_eq!(key("key: {arg: 0}"), Some(IndexArg { arg: 0 }));
        for bad in ["key: 0", "key: {arg: 0, step: 1}", "key: {index: 0}"] {
            assert!(
                parse_pack("demo.yaml", &keyed("[receiver]", "", bad)).is_err(),
                "{bad}"
            );
        }
        // A keyed row reads one entry of the receiver into the result; the key never flows.
        for (from, to) in [
            ("[1]", ""),
            ("[receiver, 0]", ""),
            ("[receiver, \"*\"]", ""),
            ("[receiver]", "to: receiver"),
            ("[receiver]", "to: 1"),
        ] {
            let p = parse_pack("demo.yaml", &keyed(from, to, "key: {arg: 0}")).unwrap();
            let err = SpecSet::new(vec![p]).unwrap_err();
            assert!(
                err.to_string().contains("`key` needs"),
                "{from} {to}: {err}"
            );
        }
        let p = parse_pack(
            "demo.yaml",
            &keyed("[receiver, 1, default]", "to: result", "key: {arg: 0}"),
        )
        .unwrap();
        assert!(SpecSet::new(vec![p]).is_ok());
    }

    #[test]
    fn propagators_say_when_their_result_keeps_names() {
        let atom = |text: &str| {
            let p = parse_pack("demo.yaml", &keyed("[receiver]", "", text)).unwrap();
            let set = SpecSet::new(vec![p]).unwrap();
            let atom = set.propagators(LangFamily::Python, "?.lookup")[0];
            (atom.own_keys, atom.keeps_names)
        };
        assert_eq!(atom(""), (false, false));
        assert_eq!(atom("own_keys: true"), (true, false));
        assert_eq!(atom("keeps_names: true"), (false, true));
        // Both say what the result lists, so a row that writes into the receiver has neither.
        for text in ["own_keys: true", "keeps_names: true"] {
            let p = parse_pack("demo.yaml", &keyed("[0]", "to: receiver", text)).unwrap();
            let err = SpecSet::new(vec![p]).unwrap_err();
            assert!(err.to_string().contains("`to` must be the result"), "{err}");
        }
    }

    #[test]
    fn rows_say_when_their_result_is_a_text_or_a_list() {
        let row = |from: &str, to: &str, text: &str| {
            let p = parse_pack("demo.yaml", &keyed(from, to, text)).unwrap();
            SpecSet::new(vec![p])
        };
        let lists = "sequences: [\"**.lookup\"]";
        let set = row("[receiver]", "", lists).unwrap();
        let atom = set.propagators(LangFamily::Python, "?.lookup")[0];
        assert_eq!(atom.sequences, ["**.lookup"]);
        // They say what the result is, so a row that writes into the receiver has none.
        let err = row("[0]", "to: receiver", lists).unwrap_err().to_string();
        assert!(err.contains("`to` must be the result"), "{err}");
        assert!(row("[receiver]", "", "sequences: [\"lookup{\"]").is_err());

        let each = |more: &str| {
            let text = format!(
                r#"
pack: js/demo
family: js
version: 1
callbacks:
  - id: demo.each
    paths: ["**.each"]
    callbacks: [0]
    params: []
    {more}
"#
            );
            parse_pack("demo.yaml", &text).unwrap()
        };
        let p = each("returns_result: true\n    collects: true");
        let set = SpecSet::new(vec![p]).unwrap();
        assert!(set.callbacks(LangFamily::Js, "?.each")[0].collects);
        let err = SpecSet::new(vec![each("collects: true")]).unwrap_err();
        assert!(err.to_string().contains("needs `returns_result`"), "{err}");
        // A pack that does not say so keeps its hash.
        let p = each("returns_result: true");
        let text = serde_json::to_string(&p).unwrap();
        assert!(!text.contains("collects"), "{text}");
        let p = parse_pack("demo.yaml", &keyed("[receiver]", "", "")).unwrap();
        let text = serde_json::to_string(&p).unwrap();
        assert!(!text.contains("sequences"), "{text}");
    }

    #[test]
    fn a_propagator_stands_in_for_another_row_of_its_language() {
        let load = |named: &str| {
            let mut pack = parse_pack("demo.yaml", &keyed("[0]", "", "")).unwrap();
            let mut other = pack.propagators[0].clone();
            other.id = "demo.other".into();
            other.instead_of = vec![named.into()];
            pack.propagators.push(other);
            SpecSet::new(vec![pack])
        };
        let named = parse_pack("demo.yaml", &keyed("[0]", "", "")).unwrap();
        load(&named.propagators[0].id).expect("a row of the same language");
        for unknown in ["demo.other", "demo.missing"] {
            let err = load(unknown).unwrap_err().to_string();
            assert!(err.contains("no other propagator of its language"), "{err}");
        }
    }

    #[test]
    fn a_propagator_that_fills_in_a_text_gives_its_receiver() {
        let load = |from: &str, to: &str| {
            let p = parse_pack("demo.yaml", &keyed(from, to, "fills_template: true")).unwrap();
            SpecSet::new(vec![p])
        };
        let set = load("[receiver, \"*\"]", "").expect("a receiver that is filled in");
        assert!(set.propagators(LangFamily::Python, "?.lookup")[0].fills_template);
        for (from, to) in [("[0]", ""), ("[receiver, 0]", "to: 0")] {
            let err = load(from, to).unwrap_err().to_string();
            assert!(
                err.contains("the result is the receiver filled in"),
                "{err}"
            );
        }
    }

    #[test]
    fn a_propagator_without_inputs_says_nothing_else() {
        let load = |to: &str, more: &str| {
            let p = parse_pack("demo.yaml", &keyed("[]", to, more)).unwrap();
            SpecSet::new(vec![p])
        };
        let set = load("", "").expect("a call that only reads what it is given");
        assert!(
            set.propagators(LangFamily::Python, "?.lookup")[0]
                .from
                .is_empty()
        );
        for (to, more) in [
            ("to: receiver", ""),
            ("", "own_keys: true"),
            ("", "keeps_names: true"),
            ("", "fills_template: true"),
            ("", "reorders: true"),
            ("", "from_index: {arg: 0}"),
            ("", "key: {arg: 0}"),
            ("", "except_classes: [ssrf]"),
            ("", "only_classes: [ssrf]"),
            ("", "makes_pattern: true"),
            ("", "joins_texts: true"),
            ("", "text_fields: [sub]"),
            ("", "instead_of: [demo.other]"),
        ] {
            let err = load(to, more).unwrap_err().to_string();
            assert!(err.contains("only reads what it is given"), "{err}");
        }
    }

    #[test]
    fn patterns_are_made_of_texts_and_put_in_results() {
        let load = |to: &str, more: &str| {
            let p = parse_pack("demo.yaml", &keyed("[0]", to, more)).unwrap();
            SpecSet::new(vec![p])
        };
        let set = load(
            "",
            "makes_pattern: true\n    only_classes: [nosql-injection]",
        )
        .unwrap();
        let row = set.propagators(LangFamily::Python, "?.lookup")[0];
        assert!(row.makes_pattern && !row.joins_texts);
        assert_eq!(row.only_classes, [VulnClass::NosqlInjection]);
        let set = load("", "joins_texts: true").unwrap();
        assert!(set.propagators(LangFamily::Python, "?.lookup")[0].joins_texts);
        for more in ["makes_pattern: true", "joins_texts: true"] {
            let err = load("to: receiver", more).unwrap_err().to_string();
            assert!(err.contains("`to` must be the result"), "{err}");
        }
        let set = load("", "text_fields: [sub, jti]").unwrap();
        let row = set.propagators(LangFamily::Python, "?.lookup")[0];
        assert_eq!(row.text_fields, ["sub", "jti"]);
        for (to, names) in [("to: receiver", "[sub]"), ("", "[sub, \"\"]")] {
            let err = load(to, &format!("text_fields: {names}")).unwrap_err();
            assert!(err.to_string().contains("`text_fields` are names"), "{err}");
        }
        let both = "only_classes: [ssrf]\n    except_classes: [ssrf]";
        let err = load("", both).unwrap_err().to_string();
        assert!(err.contains("one of `only_classes`"), "{err}");
    }

    #[test]
    fn only_a_nosql_query_takes_patterns() {
        let load = |class: &str, more: &str| {
            let keys = format!("class: {class}\n    pattern_keys: [$regex]\n    {more}");
            let pack = PACK.replace("class: sql-injection", &keys);
            assert_ne!(pack, PACK);
            SpecSet::new(vec![parse_pack("demo.yaml", &pack).unwrap()])
        };
        assert!(load("nosql-injection", "").is_ok());
        let err = load("sql-injection", "").unwrap_err().to_string();
        assert!(err.contains("patterns of a NoSQL query"), "{err}");
        let twice = load("nosql-injection", "text_keys: [$regex]").unwrap_err();
        assert!(twice.to_string().contains("one of `text_keys`"), "{twice}");
    }

    #[test]
    fn propagators_say_what_their_result_starts_with() {
        let atom = |text: &str| {
            let p = parse_pack("demo.yaml", &keyed("[receiver]", "", text)).unwrap();
            let set = SpecSet::new(vec![p]).unwrap();
            let atom = set.propagators(LangFamily::Python, "?.lookup")[0];
            (atom.from_index, atom.reorders)
        };
        assert_eq!(atom(""), (None, false));
        assert_eq!(
            atom("from_index: {arg: 0}"),
            (Some(IndexArg { arg: 0 }), false)
        );
        assert_eq!(atom("reorders: true"), (None, true));
        for text in ["from_index: {arg: 0}", "reorders: true"] {
            let p = parse_pack("demo.yaml", &keyed("[0]", "to: receiver", text)).unwrap();
            let err = SpecSet::new(vec![p]).unwrap_err();
            assert!(err.to_string().contains("`to` must be the result"), "{err}");
        }
    }

    /// A made-up framework that exists only in this test: every route inventory list.
    const ROUTE_PACK: &str = r#"
pack: python/quillweb
family: python
version: 1
routes:
  - id: quill.expose
    kind: decorator
    paths: ["quillweb.App.expose"]
    path_arg: 0
    method_arg: verbs
    methods: [GET]
  - id: quill.bind
    paths: ["quillweb.App.bind"]
    path_arg: 0
    method_from_name: true
    handler: [1, target]
    class_methods:
      - {name: fetch, method: GET}
      - {name: fetch_one, method: GET, suffix: "/{key}"}
  - id: quill.pages
    kind: file
    files: ["**/endpoints/**/*.py"]
    file_path: {after: [endpoints], file: stem, skip_segments: ["(*)"]}
    exports: {handle: ANY}
  - id: quill.remote
    kind: directive
    directive: quill remote
    methods: [POST]
route_mounts:
  - id: quill.attach
    paths: ["quillweb.App.attach"]
    mounted: [1]
    prefix_arg: 0
route_owners:
  - id: quill.section
    paths: [quillweb.Section]
    prefix_arg: base
checks:
  - id: quill.signed-in
    on: decorator
    kind: authentication
    paths: [quillweb.guards.signed_in]
  - id: quill.wrap
    on: adapter
    paths: [quillweb.guards.wrap]
    apply_args: [0]
  - id: quill.grants
    on: list
    attribute: grants
    object_methods: [allows_object]
  - id: quill.staff
    on: listed
    kind: role
    paths: [quillweb.grants.Staff]
principals:
  - id: quill.visitor
    paths: [quillweb.Request.visitor]
object_reads:
  - id: quill.lookup
    paths: [quillweb.Store.lookup]
    key: ["**"]
    model: 0
"#;

    #[test]
    fn route_inventory_rows_index_and_validate() {
        let set = SpecSet::new(vec![parse_pack("quillweb.yaml", ROUTE_PACK).unwrap()]).unwrap();
        let py = LangFamily::Python;
        let ids = |rows: Vec<(&RouteRule, &str)>| -> Vec<String> {
            rows.iter().map(|(r, _)| r.id.clone()).collect()
        };
        assert_eq!(
            ids(set.route_decorators(py, "quillweb.App.expose")),
            ["quill.expose"]
        );
        assert_eq!(
            ids(set.route_calls(py, "quillweb.App.bind")),
            ["quill.bind"]
        );
        assert!(set.route_calls(py, "quillweb.App.expose").is_empty());
        assert_eq!(
            ids(set.route_conventions(py)),
            ["quill.pages", "quill.remote"]
        );
        assert_eq!(
            set.route_calls(py, "quillweb.App.bind")[0].1,
            "python/quillweb"
        );
        assert_eq!(set.route_mounts(py, "quillweb.App.attach").len(), 1);
        assert_eq!(set.route_owners(py, "quillweb.Section").len(), 1);
        assert_eq!(
            set.checks(py, CheckSite::Decorator, "quillweb.guards.signed_in")
                .len(),
            1
        );
        assert!(
            set.checks(py, CheckSite::Call, "quillweb.guards.signed_in")
                .is_empty()
        );
        assert_eq!(set.check_attributes(py).len(), 1);
        assert_eq!(set.principals(py, "quillweb.Request.visitor").len(), 1);
        assert_eq!(set.object_reads(py, "quillweb.Store.lookup").len(), 1);
        assert!(set.has_route_rules(py));
        assert!(!set.has_route_rules(LangFamily::Js));
        let lookup = &set.object_reads(py, "quillweb.Store.lookup")[0];
        assert_eq!(lookup.model, routes::ModelRef::Arg(ArgRef::Pos(0)));

        // Every list is validated: a method name, a missing handler, a check without a kind.
        for (from, to, message) in [
            (
                "methods: [GET]",
                "methods: [get]",
                "not an upper-case HTTP method",
            ),
            (
                "    handler: [1, target]\n",
                "",
                "names no handler argument",
            ),
            (
                "    kind: authentication\n    paths: [quillweb.guards.signed_in]",
                "    paths: [quillweb.guards.signed_in]",
                "does not say what it checks",
            ),
            (
                "    apply_args: [0]\n",
                "",
                "needs `paths` and `apply_args`",
            ),
            (
                "    key: [\"**\"]\n",
                "    key: []\n",
                "names no key argument",
            ),
            ("    directive: quill remote\n", "", "has no directive"),
        ] {
            let bad = ROUTE_PACK.replacen(from, to, 1);
            assert_ne!(bad, ROUTE_PACK, "{from}");
            let err = SpecSet::new(vec![parse_pack("quillweb.yaml", &bad).unwrap()]).unwrap_err();
            assert!(err.to_string().contains(message), "{err}");
        }
    }

    #[test]
    fn packs_without_route_rows_keep_their_hash() {
        // The route inventory lists are left out of the canonical form when empty, so adding the
        // lists did not change the pipeline hash of packs that do not use them.
        let p = parse_pack("demo.yaml", PACK).unwrap();
        let json = serde_json::to_string(&p).unwrap();
        for key in [
            "routes",
            "route_mounts",
            "route_owners",
            "checks",
            "principals",
            "object_reads",
        ] {
            assert!(!json.contains(&format!("\"{key}\"")), "{key}");
        }
    }

    #[test]
    fn served_roots_path_builders_and_bases_index_and_validate() {
        let pack = r#"
pack: js/demo
family: js
version: 1
path_bases:
  - id: demo.dirname
    paths: [__dirname]
    base: module-directory
path_builders:
  - id: demo.join
    paths: ["path.{join,normalize}"]
    op: join
served_roots:
  - id: demo.static
    calls: [web.static]
  - id: demo.public
    directory: public
    when_imported: [web]
    heuristic: true
  - id: demo.folder
    values: [web.App.static_folder]
"#;
        let set = SpecSet::new(vec![parse_pack("demo.yaml", pack).unwrap()]).unwrap();
        let js = LangFamily::Js;
        assert_eq!(
            set.path_base(js, "__dirname").map(|r| r.base),
            Some(PathBaseKind::ModuleDirectory)
        );
        assert_eq!(
            set.path_builder(js, "path.normalize").map(|r| r.op),
            Some(PathOp::Join)
        );
        assert!(set.path_builder(js, "path.resolve").is_none());
        assert_eq!(set.served_root_calls(js, "web.static").len(), 1);
        assert_eq!(set.served_root_values(js, "web.App.static_folder").len(), 1);
        let dirs: Vec<&str> = set
            .served_root_directories(js)
            .iter()
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(dirs, ["demo.public"]);
        assert!(
            set.served_root_calls(LangFamily::Python, "web.static")
                .is_empty()
        );

        for (bad, why) in [
            (
                "  - id: x\n    calls: [a]\n    values: [b]\n",
                "exactly one",
            ),
            ("  - id: x\n    directory: public\n", "when_imported"),
            (
                "  - id: x\n    directory: ../public\n    when_imported: [web]\n",
                "without `..`",
            ),
            (
                "  - id: x\n    values: [a]\n    default: static\n",
                "call root",
            ),
            (
                "  - id: x\n    calls: [a]\n    relative_to: module-file\n",
                "module's file",
            ),
        ] {
            let text = format!("pack: js/demo\nfamily: js\nversion: 1\nserved_roots:\n{bad}");
            let err = SpecSet::new(vec![parse_pack("demo.yaml", &text).unwrap()]).unwrap_err();
            assert!(err.to_string().contains(why), "{err}");
        }
    }

    #[test]
    fn file_export_rules_cover_the_places_their_globs_name() {
        let pack = r#"
pack: js/demo
family: js
version: 1
file_exports:
  - id: demo.screen
    files: ["**/screens/**/index.{js,ts}", "main.ts"]
    exports: [default]
    when_imported: [demo]
    params:
      - {index: 0, type: demo.Props}
"#;
        let set = SpecSet::new(vec![parse_pack("demo.yaml", pack).unwrap()]).unwrap();
        let covered = |f, path: &str| {
            set.file_exports(f, path)
                .iter()
                .any(|r| r.id == "demo.screen")
        };
        for path in [
            "screens/index.js",
            "web/screens/index.ts",
            "web/screens/(shop)/[id]/index.ts",
            "main.ts",
        ] {
            assert!(covered(LangFamily::Js, path), "{path}");
        }
        for path in [
            "index.ts",
            "web/main.ts",
            "web/screens/index.tsx",
            "web/screens/old.index.ts",
            "myscreens/index.ts",
        ] {
            assert!(!covered(LangFamily::Js, path), "{path}");
        }
        assert!(!covered(LangFamily::Python, "main.ts"));

        for (from, to, why) in [
            ("exports: [default]", "exports: []", "needs `files`"),
            (
                "when_imported: [demo]",
                "when_imported: []",
                "needs `files`",
            ),
            ("\"main.ts\"", "\"{main.ts\"", "demo.screen"),
        ] {
            let text = pack.replace(from, to);
            assert_ne!(text, pack);
            let err = SpecSet::new(vec![parse_pack("demo.yaml", &text).unwrap()]).unwrap_err();
            assert!(err.to_string().contains(why), "{err}");
        }
    }

    #[test]
    fn path_builder_forms_are_looked_up_apart() {
        let pack = r#"
pack: python/demo
family: python
version: 1
path_builders:
  - id: demo.new
    paths: [paths.Path]
    op: resolve
  - id: demo.child
    paths: [paths.Path.child]
    form: method
    op: join
  - id: demo.parent
    paths: [paths.Path.parent]
    form: property
    op: dirname
  - id: demo.slash
    paths: [paths.Path]
    form: operator
    op: resolve
"#;
        let set = SpecSet::new(vec![parse_pack("demo.yaml", pack).unwrap()]).unwrap();
        let py = LangFamily::Python;
        let id = |r: Option<&PathBuilderRule>| r.map(|r| r.id.clone());
        assert_eq!(
            id(set.path_builder(py, "paths.Path")),
            Some("demo.new".into())
        );
        assert_eq!(
            id(set.path_operator(py, "paths.Path")),
            Some("demo.slash".into())
        );
        assert_eq!(
            id(set.path_builder(py, "paths.Path.child")),
            Some("demo.child".into())
        );
        assert_eq!(
            id(set.path_property(py, "paths.Path.parent")),
            Some("demo.parent".into())
        );
        assert!(set.path_builder(py, "paths.Path.parent").is_none());
        assert!(set.path_property(py, "paths.Path").is_none());
        // The default form is not written back, so packs without forms keep their hash.
        let json = serde_json::to_string(&set.packs()[0].path_builders[0]).unwrap();
        assert!(!json.contains("form"), "{json}");
        for (bad, why) in [
            (
                "    form: property
    op: join
",
                "a property takes one part",
            ),
            (
                "    form: operator
    op: dirname
",
                "an operator joins two",
            ),
        ] {
            let text = format!(
                "pack: python/demo
family: python
version: 1
path_builders:
  - id: x
    paths: [a]
{bad}"
            );
            let err = SpecSet::new(vec![parse_pack("demo.yaml", &text).unwrap()]).unwrap_err();
            assert!(err.to_string().contains(why), "{err}");
        }
        let text = "pack: js/demo
family: js
version: 1
sinks:
  - id: x
    paths: [a]
    class: file-upload
    served: {directory_callback: {param: 2, arg: 1}}
    fix_note: upload-validate
    tests: {must_flow: x, must_not_flow: y}
";
        let err = SpecSet::new(vec![parse_pack("demo.yaml", text).unwrap()]).unwrap_err();
        assert!(err.to_string().contains("needs its `directory`"), "{err}");
    }

    #[test]
    fn the_condition_of_a_source_or_sink_is_one_line_of_text() {
        for row in ["sources", "sinks"] {
            let more = match row {
                "sinks" => "class: ssrf\n    fix_note: ssrf-allowlist-host",
                _ => "label: user-input",
            };
            let pack = |cond: &str| {
                format!(
                    "pack: js/demo
family: js
version: 1
{row}:
  - id: demo.segment
    paths: [webfw.Req.segment]
    {more}
    harmful_only_if: {cond}
    tests: {{must_flow: x, must_not_flow: y}}
"
                )
            };
            let good = parse_pack("demo.yaml", &pack("the code decodes it first")).unwrap();
            assert!(SpecSet::new(vec![good]).is_ok());
            for bad in ["\"\"", "\"  \"", "\"it is decoded\\nor not\""] {
                let p = parse_pack("demo.yaml", &pack(bad)).unwrap();
                let err = SpecSet::new(vec![p]).unwrap_err();
                assert!(err.to_string().contains("`harmful_only_if`"), "{err}");
            }
        }
    }

    #[test]
    fn url_join_rows_index_and_validate() {
        let pack = r#"
pack: python/demo
family: python
version: 1
url_joins:
  - id: demo.join
    paths: ["links.{join,resolve}"]
    base: {arg: 0, keyword: base}
    reference: {arg: 1, keyword: target}
    tests: {must_flow: x, must_not_flow: y}
"#;
        let set = SpecSet::new(vec![parse_pack("demo.yaml", pack).unwrap()]).unwrap();
        let py = LangFamily::Python;
        let rule = set.url_join(py, "links.resolve").unwrap();
        assert_eq!(rule.id, "demo.join");
        assert_eq!(rule.base.as_ref().map(|b| &b.arg), Some(&ArgRef::Pos(0)));
        assert_eq!(rule.reference.keyword.as_deref(), Some("target"));
        assert!(set.url_join(py, "links.split").is_none());
        assert!(set.url_join(LangFamily::Js, "links.join").is_none());
        // Packs without URL joins keep their canonical form, and so their hash.
        let json = serde_json::to_string(&parse_pack("demo.yaml", PACK).unwrap()).unwrap();
        assert!(!json.contains("url_joins"), "{json}");
        for (row, why) in [
            (
                "    base: {arg: 1}\n    reference: {arg: 1}\n    tests: {must_flow: x, must_not_flow: y}\n",
                "different arguments",
            ),
            (
                "    base: {arg: 0, keyword: url}\n    reference: {arg: 1, keyword: url}\n    tests: {must_flow: x, must_not_flow: y}\n",
                "different arguments",
            ),
            (
                "    base: {arg: 0, keyword: \"two words\"}\n    reference: {arg: 1}\n    tests: {must_flow: x, must_not_flow: y}\n",
                "not an argument name",
            ),
            (
                "    base: {arg: receiver}\n    reference: {arg: receiver}\n    tests: {must_flow: x, must_not_flow: y}\n",
                "different arguments",
            ),
            (
                "    reference: {arg: result}\n    tests: {must_flow: x, must_not_flow: y}\n",
                "a position or `receiver`",
            ),
            ("    base: {arg: 0}\n    reference: {arg: 1}\n", "must_flow"),
        ] {
            let text = format!(
                "pack: python/demo\nfamily: python\nversion: 1\nurl_joins:\n  - id: x\n    paths: [a]\n{row}"
            );
            let err = SpecSet::new(vec![parse_pack("demo.yaml", &text).unwrap()]).unwrap_err();
            assert!(err.to_string().contains(why), "{err}");
        }
        let unknown = "pack: python/demo\nfamily: python\nversion: 1\nurl_joins:\n  - id: x\n    paths: [a]\n    base: {arg: 0, at: 1}\n    reference: {arg: 1}\n";
        assert!(parse_pack("demo.yaml", unknown).is_err());
        // A row without a base hands its reference on, here the value a method is called on.
        let form = "pack: python/demo\nfamily: python\nversion: 1\nurl_joins:\n  - id: x\n    paths: [\"links.Link.text\"]\n    reference: {arg: receiver}\n    tests: {must_flow: x, must_not_flow: y}\n";
        let set = SpecSet::new(vec![parse_pack("demo.yaml", form).unwrap()]).unwrap();
        let rule = set.url_join(py, "links.Link.text").unwrap();
        assert!(rule.base.is_none() && rule.reference.arg.is_receiver());
    }

    #[test]
    fn url_join_elements_are_the_parts_of_one_url() {
        let row = |rest: &str| {
            let text = format!(
                "pack: python/demo\nfamily: python\nversion: 1\nurl_joins:\n  - id: x\n    paths: [links.build]\n    reference: {{arg: 0}}\n{rest}    tests: {{must_flow: x, must_not_flow: y}}\n"
            );
            SpecSet::new(vec![parse_pack("demo.yaml", &text).unwrap()])
        };
        let set = row("    elements: [scheme, authority, path, query]\n").unwrap();
        let rule = set.url_join(LangFamily::Python, "links.build").unwrap();
        assert_eq!(rule.elements.get(2), Some(&urls::UrlPart::Path));
        for rest in [
            "    elements: [scheme, path, query]\n",
            "    elements: [authority, authority, path]\n",
            "    elements: [origin, authority, path]\n",
            "    base: {arg: 1}\n    elements: [scheme, authority, path]\n",
        ] {
            let err = row(rest).unwrap_err();
            assert!(err.to_string().contains("the parts of one URL"), "{err}");
        }
    }

    #[test]
    fn module_loader_rows_index_and_validate() {
        let pack = r#"
pack: python/demo
family: python
version: 1
module_loaders:
  - id: demo.load
    paths: ["plugins.{load,load_path}", "plugins.Loader()"]
    arg: 0
    keyword: name
    package: {arg: 1, keyword: package}
    tests: {must_flow: x, must_not_flow: y}
"#;
        let set = SpecSet::new(vec![parse_pack("demo.yaml", pack).unwrap()]).unwrap();
        let py = LangFamily::Python;
        let rule = set.module_loader(py, "plugins.load_path").unwrap();
        assert_eq!(rule.id, "demo.load");
        assert_eq!((rule.arg, rule.keyword.as_deref()), (0, Some("name")));
        let package = rule.package.as_ref().unwrap();
        assert_eq!(
            (package.arg, package.keyword.as_deref()),
            (1, Some("package"))
        );
        assert!(set.module_loader(py, "plugins.Loader()").is_some());
        assert!(set.module_loader(py, "plugins.unload").is_none());
        assert!(set.module_loader(LangFamily::Js, "plugins.load").is_none());
        assert!(set.has_module_loaders(py));
        assert!(!set.has_module_loaders(LangFamily::Js));
        // Packs without loaders keep their canonical form, and so their hash.
        let json = serde_json::to_string(&parse_pack("demo.yaml", PACK).unwrap()).unwrap();
        assert!(!json.contains("module_loaders"), "{json}");
        for (row, why) in [
            (
                "    arg: 0\n    keyword: \"two words\"\n    tests: {must_flow: x, must_not_flow: y}\n",
                "not an argument name",
            ),
            (
                "    arg: 0\n    package: {arg: 1, keyword: \"a b\"}\n    tests: {must_flow: x, must_not_flow: y}\n",
                "not an argument name",
            ),
            (
                "    arg: 1\n    package: {arg: 1}\n    tests: {must_flow: x, must_not_flow: y}\n",
                "the same argument",
            ),
            ("    arg: 0\n    tests: {must_flow: x}\n", "must_not_flow"),
            ("    arg: 0\n", "must_flow"),
        ] {
            let text = format!(
                "pack: python/demo\nfamily: python\nversion: 1\nmodule_loaders:\n  - id: x\n    paths: [a]\n{row}"
            );
            let err = SpecSet::new(vec![parse_pack("demo.yaml", &text).unwrap()]).unwrap_err();
            assert!(err.to_string().contains(why), "{err}");
        }
        let long = "pack: python/demo\nfamily: python\nversion: 1\nmodule_loaders:\n  - id: x\n    paths: [a.b.c.d.e.f]\n    arg: 0\n    tests: {must_flow: x, must_not_flow: y}\n";
        let err = SpecSet::new(vec![parse_pack("demo.yaml", long).unwrap()]).unwrap_err();
        assert!(err.to_string().contains("more than 4 dots"), "{err}");
        let no_paths = "pack: python/demo\nfamily: python\nversion: 1\nmodule_loaders:\n  - id: x\n    paths: []\n    arg: 0\n    tests: {must_flow: x, must_not_flow: y}\n";
        let err = SpecSet::new(vec![parse_pack("demo.yaml", no_paths).unwrap()]).unwrap_err();
        assert!(err.to_string().contains("has no paths"), "{err}");
        let unknown = "pack: python/demo\nfamily: python\nversion: 1\nmodule_loaders:\n  - id: x\n    paths: [a]\n    arg: 0\n    args: [1]\n";
        assert!(parse_pack("demo.yaml", unknown).is_err());
    }

    #[test]
    fn stored_field_rows_index_and_validate() {
        let pack = r#"
pack: python/demo
family: python
version: 1
stored_fields:
  - id: demo.base
    paths: [orm.Model]
    site: base
    implicit: [id]
    tests: {must_flow: x, must_not_flow: y}
  - id: demo.key
    paths: ["orm.*"]
    site: declaration
    when: [{arg: primary_key, equals: true}]
    tests: {must_flow: x, must_not_flow: y}
  - id: demo.define
    paths: [orm.define]
    site: definition
    fields: {arg: 1}
    entry_when: [{field: key, equals: true}]
    implicit: [created]
    tests: {must_flow: x, must_not_flow: y}
"#;
        let set = SpecSet::new(vec![parse_pack("demo.yaml", pack).unwrap()]).unwrap();
        let py = LangFamily::Python;
        assert!(set.has_stored_fields(py));
        assert!(!set.has_stored_fields(LangFamily::Js));
        let ids: Vec<&str> = set
            .stored_fields(py, "orm.Model")
            .iter()
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(ids, ["demo.base", "demo.key"]);
        assert_eq!(set.stored_fields(py, "orm.define").len(), 2);
        for (bad, why) in [
            (
                "    site: base
",
                "names only its `implicit` fields",
            ),
            (
                "    site: declaration
    implicit: [id]
",
                "takes only `when` conditions",
            ),
            (
                "    site: definition
",
                "names its `fields` or its `implicit`",
            ),
            (
                "    site: definition
    implicit: [id]
    entry_when: [{field: key, equals: true}]
",
                "needs `fields`",
            ),
            (
                "    site: definition
    fields: {arg: 0}
    entry_when: [{arg: 0, equals: true}]
",
                "names no `arg`",
            ),
            (
                "    site: declaration
    when: [{field: key, equals: true}]
",
                "names the argument it reads",
            ),
            (
                "    site: base
    implicit: [\"\"]
",
                "has no name",
            ),
            (
                "    site: declaration
    when: [{arg: 0, is_list: true}]
",
                "checks only `field`, `absent`, `equals` and `path`",
            ),
            (
                "    site: declaration
    when: [{arg: 0, path: \"orm.{Integer\"}]
",
                "bad path pattern",
            ),
        ] {
            let text = format!(
                "pack: python/demo
family: python
version: 1
stored_fields:
  - id: x
    paths: [a]
    tests: {{must_flow: x, must_not_flow: y}}
{bad}"
            );
            let err = SpecSet::new(vec![parse_pack("demo.yaml", &text).unwrap()]).unwrap_err();
            assert!(err.to_string().contains(why), "{bad}: {err}");
        }
    }

    #[test]
    fn csrf_rules_list_per_family_and_validate() {
        let pack = r#"
pack: js/demo
family: js
version: 1
csrf:
  - id: demo.session
    kind: session
    paths: [web-session]
    same_site: {arg: 0, field: cookie.sameSite}
  - id: demo.routes
    kind: methods-route
    paths: [web.App.route]
    methods_arg: methods
"#;
        let set = SpecSet::new(vec![parse_pack("demo.yaml", pack).unwrap()]).unwrap();
        let ids: Vec<&str> = set
            .csrf_rules(LangFamily::Js)
            .iter()
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(ids, ["demo.session", "demo.routes"]);
        assert!(set.csrf_rules(LangFamily::Python).is_empty());
        for (bad, why) in [
            (
                "  - id: x\n    kind: protection\n    paths: [a]\n    same_site: {arg: 0}\n",
                "only a session",
            ),
            (
                "  - id: x\n    kind: methods-route\n    paths: [a]\n",
                "methods_arg",
            ),
            (
                "  - id: x\n    kind: protection\n    paths: [\"a.{b\"]\n",
                "bad path pattern",
            ),
            (
                "  - id: x\n    kind: session\n    paths: [a]\n    when: [{arg: 0, absent: false}]\n",
                "only a protection",
            ),
            (
                "  - id: x\n    kind: protection\n    paths: [a]\n    when: [{field: csrf, absent: false}]\n",
                "names an `arg`",
            ),
            (
                "  - id: x\n    kind: protection\n    paths: [a]\n    when: [{arg: 0, field: csrf}]\n",
                "names an `arg`",
            ),
        ] {
            let text = format!("pack: js/demo\nfamily: js\nversion: 1\ncsrf:\n{bad}");
            let err = SpecSet::new(vec![parse_pack("demo.yaml", &text).unwrap()]).unwrap_err();
            assert!(err.to_string().contains(why), "{err}");
        }
    }

    #[test]
    fn builtin_packs_load() {
        SpecSet::builtin().unwrap();
        SpecSet::builtin_with_test_pack().unwrap();
    }

    /// Every pattern table of a family, by name.
    fn tables(fi: &FamilyIndex) -> Vec<(&'static str, &Table)> {
        vec![
            ("types", &fi.t_types),
            ("sources", &fi.t_sources),
            ("call sinks", &fi.t_sinks_call),
            ("store sinks", &fi.t_sinks_store),
            ("jsx sinks", &fi.t_sinks_jsx),
            ("sanitizers", &fi.t_sanitizers),
            ("propagators", &fi.t_propagators),
            ("callbacks", &fi.t_callbacks),
            ("decorators", &fi.t_decorators),
            ("parameter decorators", &fi.t_param_decorators),
            ("class methods", &fi.t_class_methods),
            ("path bases", &fi.t_path_bases),
            ("path builders", &fi.t_path_builders),
            ("url joins", &fi.t_url_joins),
            ("served calls", &fi.t_served_calls),
            ("served values", &fi.t_served_values),
            ("route calls", &fi.t_route_calls),
            ("route decorators", &fi.t_route_decorators),
            ("mounts", &fi.t_mounts),
            ("owners", &fi.t_owners),
            ("checks", &fi.t_checks),
            ("principals", &fi.t_principals),
            ("object reads", &fi.t_object_reads),
            ("stored writes", &fi.t_stored_writes),
            ("stored reads", &fi.t_stored_reads),
            ("stored fields", &fi.t_stored_fields),
        ]
    }

    /// The lookup this crate had before tables were indexed by first segment: the exact
    /// matches, then every wildcard pattern tried with the reference matcher, sorted and
    /// without repeats.
    fn reference_lookup(t: &Table, path: &str) -> Vec<usize> {
        let mut out: Vec<usize> = t.exact.get(path).cloned().unwrap_or_default();
        for (p, i) in &t.wild {
            if pattern::reference_matches(p, path) {
                out.push(*i);
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// A small deterministic generator (a linear congruential one).
    fn next(seed: &mut u64) -> usize {
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (*seed >> 33) as usize
    }

    /// Paths to look up in a family's tables: every exact path, concrete paths built from each
    /// wildcard pattern (each `*` and `**` filled with words the patterns use, each list of
    /// alternatives by one of them), and paths of random words.
    fn generated_paths(fi: &FamilyIndex) -> Vec<String> {
        let mut words: Vec<String> = vec!["?".into(), "x".into(), "x()".into(), "[]".into()];
        let mut patterns: Vec<&str> = Vec::new();
        for (_, t) in tables(fi) {
            for key in t.exact.keys() {
                words.extend(key.split('.').map(String::from));
            }
            for (p, _) in &t.wild {
                patterns.push(p.as_str());
                for seg in p.as_str().split('.') {
                    let seg = seg.trim_start_matches('{').trim_end_matches('}');
                    if seg != "*" && seg != "**" {
                        words.extend(seg.split(',').map(|a| a.trim().to_string()));
                    }
                }
            }
        }
        words.sort();
        words.dedup();
        let mut seed = 7u64;
        let mut out: Vec<String> = Vec::new();
        for (_, t) in tables(fi) {
            out.extend(t.exact.keys().cloned());
        }
        for p in &patterns {
            for _ in 0..3 {
                let mut segs: Vec<String> = Vec::new();
                for seg in p.split('.') {
                    match seg {
                        "*" => segs.push(words[next(&mut seed) % words.len()].clone()),
                        "**" => {
                            for _ in 0..next(&mut seed) % 3 {
                                segs.push(words[next(&mut seed) % words.len()].clone());
                            }
                        }
                        _ if seg.starts_with('{') => {
                            let alts: Vec<&str> = seg
                                .trim_start_matches('{')
                                .trim_end_matches('}')
                                .split(',')
                                .map(str::trim)
                                .collect();
                            segs.push(alts[next(&mut seed) % alts.len()].to_string());
                        }
                        _ => segs.push(seg.to_string()),
                    }
                }
                out.push(segs.join("."));
            }
        }
        for _ in 0..3000 {
            let n = 1 + next(&mut seed) % 5;
            let segs: Vec<&str> = (0..n)
                .map(|_| words[next(&mut seed) % words.len()].as_str())
                .collect();
            out.push(segs.join("."));
        }
        out.sort();
        out.dedup();
        out
    }

    #[test]
    fn lookup_into_equals_the_scan_of_every_pattern() {
        let set = SpecSet::builtin_with_test_pack().unwrap();
        let mut looked_up = 0usize;
        let mut matched = 0usize;
        let mut out = RowRefs::new();
        for fi in [&set.py, &set.js] {
            let paths = generated_paths(fi);
            for (name, t) in tables(fi) {
                for path in &paths {
                    let want = reference_lookup(t, path);
                    t.lookup_into(path, &mut out);
                    assert_eq!(
                        out.as_slice(),
                        want.as_slice(),
                        "{name} table, path `{path}`"
                    );
                    assert_eq!(t.lookup(path).as_slice(), want.as_slice());
                    looked_up += 1;
                    matched += usize::from(!want.is_empty());
                }
            }
        }
        assert!(looked_up > 100_000, "{looked_up} lookups");
        assert!(matched > 1_000, "{matched} lookups matched a row");
    }

    #[test]
    fn lookup_into_clears_what_it_held() {
        let set = SpecSet::new(vec![parse_pack("demo.yaml", PACK).unwrap()]).unwrap();
        let mut out = RowRefs::new();
        set.py.t_sinks_call.lookup_into("demo.Conn.run", &mut out);
        assert_eq!(out.as_slice(), [0]);
        set.py
            .t_sinks_call
            .lookup_into("any.thing.run_raw", &mut out);
        assert_eq!(out.as_slice(), [0]);
        set.py.t_sinks_call.lookup_into("demo.Conn.other", &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn the_parts_of_a_module_are_bounded_by_what_is_looked_for() {
        let parts = |module: &'static str, longest| -> Vec<&str> {
            parts_of_module(module, &['.', '/'], longest).collect()
        };
        assert_eq!(parts("a/bc.d", 9), ["a/bc.d", "a/bc", "a"]);
        assert_eq!(parts("a/bc.d", 6), ["a/bc.d", "a/bc", "a"]);
        assert_eq!(parts("a/bc.d", 5), ["a/bc", "a"]);
        assert_eq!(parts("a/bc.d", 4), ["a/bc", "a"]);
        assert_eq!(parts("a/bc.d", 3), ["a"]);
        assert_eq!(parts("/a", 9), ["/a", ""]);
        assert_eq!(parts("abc", 2), Vec::<&str>::new());
        assert_eq!(parts("", 0), [""]);
        // A position inside a character is no separator.
        assert_eq!(parts("\u{e9}\u{e9}/a", 1), Vec::<&str>::new());
        assert_eq!(parts("\u{e9}\u{e9}/a", 4), ["\u{e9}\u{e9}"]);
        for segment in ["a/", "a.", "\u{e9}/", "//", "a"] {
            let long = segment.repeat(100_000);
            let looked_up: Vec<&str> = parts_of_module(&long, &['.', '/'], 20).collect();
            assert!(looked_up.len() <= 21, "{segment}: {}", looked_up.len());
            assert!(looked_up.iter().all(|part| part.len() <= 20));
        }
    }

    #[test]
    fn packs_detected_by_equals_the_prefix_rule() {
        // The rule `packs_detected_by` had before its index: a listed module names the import
        // itself and every import under it, after a `.` or a `/`.
        fn reference<'a>(set: &'a SpecSet, f: LangFamily, module: &str) -> Vec<&'a str> {
            let mut out: Vec<&str> = Vec::new();
            for (m, packs) in &set.fam(f).detect {
                if module == m
                    || module.starts_with(&format!("{m}."))
                    || module.starts_with(&format!("{m}/"))
                {
                    out.extend(packs.iter().map(String::as_str));
                }
            }
            out.sort_unstable();
            out.dedup();
            out
        }
        let set = SpecSet::builtin().unwrap();
        let mut modules: Vec<String> = vec![
            String::new(),
            ".".into(),
            "/".into(),
            "./local".into(),
            "a.b/c".into(),
        ];
        for f in [LangFamily::Python, LangFamily::Js] {
            for m in set.fam(f).detect.keys() {
                modules.push(m.clone());
                modules.push(format!("{m}.sub"));
                modules.push(format!("{m}/sub/deeper"));
                modules.push(format!("{m}x"));
                modules.push(format!("x{m}"));
                modules.push(format!("{m}."));
                modules.push(format!("{m}/{}", "sub.".repeat(500)));
                modules.push(m.chars().take(m.len() / 2).collect());
            }
        }
        let mut detected = 0usize;
        for f in [LangFamily::Python, LangFamily::Js] {
            for m in &modules {
                let want = reference(&set, f, m);
                assert_eq!(set.packs_detected_by(f, m), want, "module `{m}`");
                detected += usize::from(!want.is_empty());
            }
        }
        assert!(detected > 10, "{detected} modules named a pack");
    }

    #[test]
    fn builtin_pack_names_follow_their_file_paths() {
        for (file, text) in builtin::PACKS.iter().chain(builtin::TEST_PACKS) {
            let pack = parse_pack(file, text).unwrap();
            assert_eq!(
                Some(pack.pack.as_str()),
                file.strip_suffix(".yaml"),
                "{file}: the pack name is the file path without .yaml"
            );
        }
    }

    #[test]
    fn packs_of_different_families_may_share_a_short_name() {
        let python = parse_pack("python/demo.yaml", PACK).unwrap();
        let mut js = parse_pack("js/demo.yaml", PACK).unwrap();
        js.pack = "js/demo".to_string();
        js.family = LangFamily::Js;
        js.sinks[0].id = "js.demo.exec".to_string();
        js.types[0].id = "js.demo.connect".to_string();
        let set = SpecSet::new(vec![python.clone(), js]).unwrap();
        let names: Vec<&str> = set.packs().iter().map(|p| p.pack.as_str()).collect();
        assert_eq!(names, ["js/demo", "python/demo"]);

        let mut same_name = python.clone();
        same_name.sinks[0].id = "other.exec".to_string();
        same_name.types[0].id = "other.connect".to_string();
        match SpecSet::new(vec![python, same_name]) {
            Err(SpecError::Invalid { pack, msg }) => {
                assert_eq!(pack, "python/demo");
                assert_eq!(msg, "duplicate pack name");
            }
            other => panic!("expected a duplicate pack name error, got {other:?}"),
        }
    }
}
