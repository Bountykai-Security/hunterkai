//! What the other files of a scan give a setting by default.
//!
//! `if (!settings.VERIFY_SSL) session.verify = False` is reached only when somebody turns
//! `VERIFY_SSL` off, as far as its own file shows. The module that defines the setting may say
//! `VERIFY_SSL = False`, and a caller in a third file may pass `insecure=True`. So a file whose
//! finding a setting holds back asks the others about it ([`SettingQuestion`]), they answer with
//! the values they give it when nobody sets anything ([`SettingAnswer`]), and the file is checked
//! again with the answers: a value that switches the misuse on leaves the finding misuse present,
//! as a constant of the same file does.
//!
//! A name is all that ties a setting to its definition in another file, so a question says where
//! a value must stand to be the setting's ([`GivenIn`]). A name that speaks of the option itself
//! counts anywhere; `region` or `debug` only in a settings module, class or object; a parameter
//! only in the calls of its function.
//!
//! A name may be shared by chance, so each value also says whether more than the name ties it to
//! the setting ([`Home`]). Only such a value decides; for any other the finding stays held, and
//! its message says where the value stands. What several files ask about one name is read once, and
//! each of them is told what is tied to its own setting.
//!
//! What a call works out (`load(url, attempt + 1)`) or takes from a request is nobody's setting:
//! it is passed on as [`SettingValue::Computed`], which may be a value that switches the misuse on.
//!
//! Left out: what the code gives only when somebody asks for it (`if (argv.lab) ...`), what a
//! settings module, class or key named for development holds, and a value inside another finding
//! of the same problem, which is reported on its own. When a settings place named for production
//! gives the setting a value, only such places count; each object and each call stands for
//! itself, and a value that only shares the name never takes a tied one back. What a file could
//! not be asked, or not in full, counts as a value that switches the misuse on.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ops::Range;
use std::rc::Rc;

use hunterkai_core::ByteRange;
use hunterkai_parse::Node;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};

use crate::FileInput;
use crate::bindings::{Bound, Parameter, bindings_of, class_around, function_around, is_require};
use crate::catalog::catalog;
use crate::context::UnitContext;
use crate::exports::{Exported, exported, is_open};
use crate::functions::{Called, functions_called, own_class, values_returned};
use crate::index::DefKind;
use crate::names::normalize_name;
use crate::reading;
use crate::settings::environment::converted;
use crate::settings::eval::{
    Counting, Eval, MAX_EVALUATION_DEPTH, Place, Setting, extends, own_constructors,
};
use crate::settings::ties::{Home, Module, is_module, modules_of};
use crate::settings::values::{Val, as_text, spelled_boolean};
use crate::settings::{Condition, Configuration, OtherFiles, call_around};
use crate::syntax::{
    self, ArgFound, Lit, Via, literal, name_of, named_children, text, unwrap_expr,
};
use crate::text::LineIndex;
use crate::tokens;
use crate::value_uses::Walk;

/// Most questions the files of one scan are asked. What is asked for settings of the same name
/// that are defined in different modules is one question.
const MAX_QUESTIONS: usize = 256;
/// Most settings that all of them together are about.
const MAX_SETTINGS: usize = 4096;
/// Most different values one question gets.
const MAX_ANSWERS: usize = 32;
/// Bytes of a text that is passed on as it is; of a longer one only that it is a text.
const MAX_ANSWER_TEXT: usize = 256;
/// Most words of one condition that the files of environment variables are asked for.
const MAX_WORDS: usize = 16;
/// Folders above a file that say what its settings are for: a service and an environment, in either
/// order (`production/api/`, `api/production/`).
const NAMED_FOLDERS: usize = 2;

/// A setting that holds a finding of one file back, as the other files are asked about it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SettingQuestion {
    /// The setting's name, in lower-case words. Repository text.
    pub name: String,
    /// The fix note of the rule whose finding the setting holds back.
    pub problem: String,
    /// Where a value must stand to be the setting's.
    pub given_in: GivenIn,
    /// Where the setting is defined, for what ties a value to it beside the name.
    #[serde(default)]
    pub home: Home,
}

impl SettingQuestion {
    /// The question without the module of the setting: every file that asks it is answered with
    /// the same values.
    fn anywhere(&self) -> SettingQuestion {
        SettingQuestion {
            home: Home::default(),
            ..self.clone()
        }
    }
}

/// Where a value must stand to be the one of a setting asked about.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum GivenIn {
    /// Under the setting's name, anywhere: the name says what it is for.
    Name,
    /// Under the setting's name, in a module, class or object that holds settings.
    Settings,
    /// In a member of an object of `class`: `client.verify = False`, a field of a class that
    /// extends it, a keyword of the call that makes one.
    Member {
        class: Option<String>,
        /// The module that is the class itself, for whoever imports it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        module: Option<Module>,
    },
    /// As an argument of a call to one of `functions`.
    Call {
        /// The names the function is called by; for a constructor the name of its class.
        functions: Vec<String>,
        /// The class it is a method of.
        class: Option<String>,
        /// It makes an object of that class.
        constructor: bool,
        /// The parameter's position among the arguments; None when it has none.
        position: Option<u32>,
        /// The setting is an entry of that argument rather than the argument itself; the name
        /// the function gives it, empty when it has none. Repository text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        holder: Option<String>,
        /// The module that is the function, or the class, itself (`module.exports = connect`):
        /// whoever imports it calls it by a name of its own.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        module: Option<Module>,
    },
    /// In a file of environment variables, under whatever name: one of these (normalised) words,
    /// which the condition compares the setting with. A field may be read from a variable with a
    /// name of its own, and a Compose file fills one variable from another
    /// (`RELAY_TLS: ${TLS_OF_THE_RELAY}`). Repository text.
    Word { words: Vec<String> },
    /// As a token that a function takes: the question is whether any call passes one from outside
    /// ([`SettingValue::Sent`]).
    Token(TokenParameter),
}

/// The parameter of a function that takes a token, as the other files are asked about it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TokenParameter {
    /// The names the function is called by; for a constructor the name of its class.
    pub functions: Vec<String>,
    /// It is a method of a class: any object may be one of it.
    pub method: bool,
    /// It makes an object of its class.
    pub constructor: bool,
    /// The parameter's position among the arguments; None when it has none.
    pub position: Option<u32>,
    /// The module that is the function, or the class, itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<Module>,
    /// The classes from other modules that the class of a method extends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bases: Vec<BaseClass>,
}

/// A class that another one extends, whose own code may call the methods of that one.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BaseClass {
    /// The modules it may stand in.
    pub modules: Vec<Module>,
    /// It stands in the project for sure: a relative path names it. Otherwise it may be one of a
    /// package, until the module says that it defines it.
    pub in_project: bool,
    /// Its name there; None when it is the module itself. Repository text.
    pub name: Option<String>,
}

/// A finding of a file that is asked: a value inside it is that finding's own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportedUse {
    /// The finding's fix note.
    pub problem: String,
    pub range: ByteRange,
}

/// A value one file gives a setting when nobody sets anything.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SettingAnswer {
    pub question: SettingQuestion,
    pub value: SettingValue,
    /// The place it stands in is named for production.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub production: bool,
    /// More than the name ties it to the setting: an import, a class, the environment.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tied: bool,
    /// Where it stands; None when the file was not read in full.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<ValuePlace>,
}

/// Where a value of another file stands.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ValuePlace {
    /// The path of the file. Repository text.
    pub path: String,
    pub line: u32,
}

/// The value of a [`SettingAnswer`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind", content = "value")]
pub enum SettingValue {
    /// JavaScript's `undefined`.
    Undefined,
    /// `null` or `None`.
    Null,
    Bool(bool),
    Int(i64),
    /// Repository text.
    Text(String),
    /// A longer text, which is not passed on.
    LongText,
    /// Something the code works out in a way that does not show, or takes from a request.
    Computed,
    /// What a request, a message or a framework brings, passed for a token, or something that is
    /// not read; with the module that the call names for the function, when that is one file.
    Sent(Option<Module>),
    /// This module defines a function of the name asked about itself, so a call that names the
    /// module runs that one.
    Defined(Module),
    /// This module defines the class that the one asked about extends, and no package stands
    /// behind it.
    Base(Module),
    /// Some values were not read: a work bound was hit, or the file could not be asked.
    Unread,
}

impl SettingValue {
    /// The values that stand for `v`; none for one that somebody has to choose.
    pub(super) fn of(v: &Val) -> Vec<SettingValue> {
        match v {
            Val::Undefined => vec![SettingValue::Undefined],
            Val::Null => vec![SettingValue::Null],
            Val::Missing => vec![SettingValue::Undefined, SettingValue::Null],
            // Only whether it is true is known, and that is what a condition asks.
            Val::Bool(b) | Val::Like(b) => vec![SettingValue::Bool(*b)],
            Val::Int(n) => vec![SettingValue::Int(*n)],
            Val::Text(s) if s.len() <= MAX_ANSWER_TEXT => vec![SettingValue::Text(s.clone())],
            Val::Text(_) => vec![SettingValue::LongText],
            Val::Unknown => vec![SettingValue::Computed],
            Val::Chosen | Val::Either => Vec::new(),
        }
    }

    /// The value a condition is evaluated with; None for one that was not read.
    pub(super) fn val(&self) -> Option<Val> {
        Some(match self {
            SettingValue::Undefined => Val::Undefined,
            SettingValue::Null => Val::Null,
            SettingValue::Bool(b) => Val::Bool(*b),
            SettingValue::Int(n) => Val::Int(*n),
            SettingValue::Text(s) => Val::Text(s.clone()),
            // Not empty, and equal to no text a condition compares it with.
            SettingValue::LongText => Val::Text("\u{fffd}".repeat(MAX_ANSWER_TEXT)),
            SettingValue::Computed
            | SettingValue::Sent(_)
            | SettingValue::Defined(_)
            | SettingValue::Base(_) => Val::Unknown,
            SettingValue::Unread => return None,
        })
    }
}

/// The questions and answers of one scan.
#[derive(Debug, Default)]
pub struct SettingSurvey {
    /// The questions the files are asked: the first ones, up to the most a scan asks.
    asked: BTreeSet<SettingQuestion>,
    /// The values each of them got that are tied to its setting, and under the question without
    /// the setting's module those that any file gives.
    given: BTreeMap<SettingQuestion, BTreeMap<Given, Givers>>,
}

/// A value of a setting, and what is known of the place it stands in.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Given {
    value: SettingValue,
    /// The place is named for production.
    production: bool,
    /// More than the name ties it to the setting.
    tied: bool,
}

/// The first two files that gave a value, by number, each with the place: enough to tell whether
/// any file but the one that asks did, and where.
#[derive(Clone, Debug)]
struct Givers {
    first: (usize, Option<ValuePlace>),
    second: Option<(usize, Option<ValuePlace>)>,
}

impl Givers {
    /// Where the first file other than `asking` gives the value. None when only that one does.
    fn beside(&self, asking: usize) -> Option<&Option<ValuePlace>> {
        let both = [Some(&self.first), self.second.as_ref()];
        let mut others = both.into_iter().flatten().filter(|(f, _)| *f != asking);
        others.next().map(|(_, place)| place)
    }
}

impl SettingSurvey {
    /// A survey of these questions.
    pub fn new(questions: impl IntoIterator<Item = SettingQuestion>) -> SettingSurvey {
        let all: BTreeSet<SettingQuestion> = questions.into_iter().collect();
        let mut survey = SettingSurvey::default();
        let mut different = BTreeSet::new();
        for q in all {
            different.insert(q.anywhere());
            if different.len() > MAX_QUESTIONS || survey.asked.len() >= MAX_SETTINGS {
                break;
            }
            survey.given.entry(q.anywhere()).or_default();
            survey.given.entry(q.clone()).or_default();
            survey.asked.insert(q);
        }
        survey
    }

    /// Nothing to ask.
    pub fn is_empty(&self) -> bool {
        self.asked.is_empty()
    }

    /// The questions to ask, in order; one beyond the most a scan asks is left out, and counts
    /// as answered with [`SettingValue::Unread`].
    pub fn questions(&self) -> Vec<SettingQuestion> {
        self.asked.iter().cloned().collect()
    }

    /// Add what the file with this number answered.
    pub fn add(&mut self, file: usize, answers: Vec<SettingAnswer>) {
        for a in answers {
            if let Some(given) = self.given.get_mut(&a.question) {
                let value = Given {
                    value: a.value,
                    production: a.production,
                    tied: a.tied,
                };
                note(given, file, value, a.place);
            }
        }
    }

    /// The file with this number could not be asked.
    pub fn add_unread(&mut self, file: usize) {
        for given in self.given.values_mut() {
            note(given, file, Given::unread(), None);
        }
    }

    /// What the files other than `file` answered to `questions`.
    pub fn answers_for(&self, file: usize, questions: &[SettingQuestion]) -> Vec<SettingAnswer> {
        let mut out = BTreeSet::new();
        for q in questions {
            if !self.asked.contains(q) {
                out.insert(unread(q));
                continue;
            }
            let from = |key: &SettingQuestion| {
                let given = self.given.get(key).into_iter().flatten();
                given.filter_map(|(given, by)| Some((given.clone(), by.beside(file)?.clone())))
            };
            let mut others: BTreeMap<Given, Option<ValuePlace>> = from(q).collect();
            for (given, place) in from(&q.anywhere()) {
                // A value that is tied to this setting is known already.
                let known = Given {
                    tied: true,
                    ..given.clone()
                };
                if !others.contains_key(&known) {
                    others.entry(given).or_insert(place);
                }
            }
            if others.len() > MAX_ANSWERS {
                out.insert(unread(q));
                continue;
            }
            // What production sets takes back what other places give. A value that only shares
            // the name says nothing about a tied one.
            let production = |tied: bool| others.keys().any(|g| g.production && (g.tied || !tied));
            let (tied, named) = (production(true), production(false));
            let counts = |g: &Given| {
                let taken_back = if g.tied { tied } else { named };
                !taken_back || g.production || g.value == SettingValue::Unread
            };
            let kept = others.iter().filter(|(g, _)| counts(g));
            out.extend(kept.map(|(g, place)| g.clone().answers(q, place.clone())));
        }
        out.into_iter().collect()
    }
}

impl Given {
    /// Some values were not read, so one that switches the misuse on may be among them.
    fn unread() -> Given {
        Given {
            value: SettingValue::Unread,
            production: false,
            tied: true,
        }
    }

    fn answers(self, question: &SettingQuestion, place: Option<ValuePlace>) -> SettingAnswer {
        SettingAnswer {
            question: question.clone(),
            value: self.value,
            production: self.production,
            tied: self.tied,
            place,
        }
    }
}

/// Note a value a file gave. One file gives at most [`MAX_ANSWERS`], so once there are more than
/// twice as many, every file that asks is told that not all of them are known.
fn note(given: &mut BTreeMap<Given, Givers>, file: usize, value: Given, place: Option<ValuePlace>) {
    let room = given.len() <= 2 * MAX_ANSWERS;
    match given.get_mut(&value) {
        Some(by) if by.first.0 != file => {
            by.second.get_or_insert((file, place));
        }
        Some(_) => {}
        None if room => {
            let by = Givers {
                first: (file, place),
                second: None,
            };
            given.insert(value, by);
        }
        None => {}
    }
}

fn unread(question: &SettingQuestion) -> SettingAnswer {
    Given::unread().answers(question, None)
}

/// Questions ready to be asked of many files.
#[derive(Debug, Default)]
pub struct SettingQuestions {
    /// Each question without the module of the setting, and the modules it is asked for.
    list: Vec<(SettingQuestion, Vec<Home>)>,
    /// A file that does not match it answers nothing.
    mention: Option<Regex>,
}

/// The values a file gives a setting, each with the first place it stands in.
type Values = BTreeMap<Given, Option<usize>>;

impl SettingQuestions {
    pub fn new(list: Vec<SettingQuestion>) -> SettingQuestions {
        let mut homes: BTreeMap<SettingQuestion, Vec<Home>> = BTreeMap::new();
        for q in list {
            homes.entry(q.anywhere()).or_default().push(q.home);
        }
        let mention = mention(homes.keys());
        SettingQuestions {
            list: homes.into_iter().collect(),
            mention,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// The questions, each with the module of its setting.
    pub(super) fn asked(&self) -> impl Iterator<Item = SettingQuestion> {
        self.list.iter().flat_map(|(q, homes)| {
            homes.iter().map(|home| SettingQuestion {
                home: home.clone(),
                ..q.clone()
            })
        })
    }

    /// Does the file mention a name asked about? One that does not needs no parsing.
    pub fn mentioned_in(&self, bytes: &[u8]) -> bool {
        !self.list.is_empty() && self.mention.as_ref().is_none_or(|m| m.is_match(bytes))
    }

    /// The values the file gives the settings asked about when nobody sets anything, sorted.
    /// `reported` are its own findings.
    pub fn answers(&self, input: &FileInput<'_>, reported: &[ReportedUse]) -> Vec<SettingAnswer> {
        let Some(c) = catalog().configuration.as_ref() else {
            return Vec::new();
        };
        let file = FilePlace::of(c, input.path);
        if file.development || !self.mentioned_in(input.bytes) {
            return Vec::new();
        }
        // The values for any setting of the name, and those tied to the one of each module.
        let mut given: Vec<(Values, Vec<Values>)> = self
            .list
            .iter()
            .map(|(_, homes)| (Values::new(), vec![Values::new(); homes.len()]))
            .collect();
        // Code that the indexes leave out may give a value to any setting it mentions.
        let mut left_out = false;
        for parsed in input.units {
            let unit = UnitContext::new(parsed, input.bytes);
            reading::start();
            unit.build_indexes();
            left_out |= reading::left_code_out();
            for ((q, homes), (any, tied)) in self.list.iter().zip(&mut given) {
                // A limit reached on the way to one answer says nothing about the others.
                reading::start();
                let mut w = Walk::new(&unit);
                let mut survey = Survey {
                    e: Eval::new(&mut w, None, c, Counting::Configured, 0..0),
                    file: &file,
                    path: input.path,
                    reported,
                };
                for f in survey.answers(q, homes) {
                    if !survey.e.w.spend(homes.len()) {
                        break;
                    }
                    for (home, values) in homes.iter().zip(tied.iter_mut()) {
                        if survey.is_tied(&q.given_in, home, &f.ties) {
                            values.entry(f.given(true)).or_insert(Some(f.at));
                        }
                    }
                    any.entry(f.given(false)).or_insert(Some(f.at));
                }
                if w.bounded() || !reading::take().is_empty() {
                    any.insert(Given::unread(), None);
                }
            }
        }
        let lines = LineIndex::new(input.bytes);
        let mut out = Vec::new();
        for ((q, homes), (mut any, tied)) in self.list.iter().zip(given) {
            let unread = left_out && is_mentioned(q, input.bytes);
            if unread || any.len() > MAX_ANSWERS {
                any = Values::from([(Given::unread(), None)]);
            }
            // A value that is tied to every setting asked about is told once for each of them.
            any.retain(|value, _| {
                let known = Given {
                    tied: true,
                    ..value.clone()
                };
                value.tied || !tied.iter().all(|values| values.contains_key(&known))
            });
            let asked = homes.iter().map(|home| SettingQuestion {
                home: home.clone(),
                ..q.clone()
            });
            for (question, values) in std::iter::once((q.clone(), any)).chain(asked.zip(tied)) {
                out.extend(values.into_iter().map(|(value, at)| {
                    let place = at.map(|at| ValuePlace {
                        path: input.path.to_string(),
                        line: lines.span(at..at).start_line,
                    });
                    value.answers(&question, place)
                }));
            }
        }
        out.sort();
        out
    }
}

/// A pattern that every file holding an answer matches: a setting's name in any spelling, or a
/// function's name as it is written.
fn mention<'q>(list: impl IntoIterator<Item = &'q SettingQuestion>) -> Option<Regex> {
    let spelled = |name: &str| {
        let words: Vec<String> = name.split('_').map(regex::escape).collect();
        format!("(?i:{})", words.join("[^0-9A-Za-z]{0,4}"))
    };
    let mut parts = BTreeSet::new();
    for q in list {
        match &q.given_in {
            GivenIn::Call {
                functions,
                class,
                module,
                ..
            } => {
                parts.extend(functions.iter().chain(class).map(|n| regex::escape(n)));
                parts.extend(module.as_ref().map(import_of));
            }
            GivenIn::Token(t) => {
                let bases = t.bases.iter();
                let names = bases.clone().filter_map(|b| b.name.as_ref());
                parts.extend(t.functions.iter().chain(names).map(|n| regex::escape(n)));
                parts.extend(t.module.as_ref().map(import_of));
                // A class that is the module itself may have no name there.
                if bases.clone().any(|b| b.name.is_none()) {
                    parts.insert(r"module\.exports|export\s+default".to_string());
                }
            }
            GivenIn::Word { .. } => {}
            _ => {
                parts.insert(spelled(&q.name));
            }
        }
    }
    let parts: Vec<String> = parts.into_iter().collect();
    Regex::new(&parts.join("|")).ok()
}

/// A pattern that every file importing the module matches: the last name of its path, or for the
/// module of a folder a path of dots.
fn import_of(module: &Module) -> String {
    let dots = r#"["'`]\.[./]*(?:index(?:\.\w+)?)?["'`]"#;
    match module.path.rsplit('/').next() {
        Some(name) if !name.is_empty() => format!("{}|{dots}", regex::escape(name)),
        _ => dots.to_string(),
    }
}

/// Does the file mention what the question is about? One that does not holds no answer.
fn is_mentioned(question: &SettingQuestion, bytes: &[u8]) -> bool {
    !matches!(question.given_in, GivenIn::Word { .. })
        && mention([question]).is_none_or(|m| m.is_match(bytes))
}

/// What a file's path says about the settings in it.
#[derive(Debug, Default)]
struct FilePlace {
    /// A module of settings.
    settings: bool,
    /// Settings for development or tests only.
    development: bool,
    /// Settings for production.
    production: bool,
}

impl FilePlace {
    /// Read off the file's name and the folders next above it: `config.dev.js`,
    /// `settings/production.py`, `config/dev/index.js`.
    fn of(c: &Configuration, path: &str) -> FilePlace {
        let mut parts = path.rsplit('/');
        let file = parts.next().unwrap_or(path);
        let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
        let mut names: Vec<String> = stem.split('.').map(normalize_name).collect();
        names.extend(parts.take(NAMED_FOLDERS).map(normalize_name));
        let any = |r: &regex::Regex| names.iter().any(|n| r.is_match(n));
        // `settings_local` holds settings as `local_settings` does.
        let settings = names.iter().any(|n| speaks_of_settings(c, n));
        FilePlace {
            settings,
            development: settings && any(&c.development_places),
            production: settings && any(&c.production_places),
        }
    }
}

/// Does a word in the (normalised) name speak of settings?
pub(super) fn speaks_of_settings(c: &Configuration, name: &str) -> bool {
    name.split('_').any(|word| c.objects.is_match(word))
}

/// A value the file gives a setting.
struct Found {
    value: SettingValue,
    production: bool,
    at: usize,
    ties: Rc<Ties>,
}

impl Found {
    fn given(&self, tied: bool) -> Given {
        Given {
            value: self.value.clone(),
            production: self.production,
            tied,
        }
    }
}

/// What ties a value to a setting beside the name, by the code around it.
#[derive(Default)]
struct Ties {
    /// It is stored in an environment variable.
    environment: bool,
    /// The modules that the object it is stored in, the function it is passed to, or the class
    /// that the one around extends may come from.
    modules: Vec<Module>,
}

/// One question to one unit.
struct Survey<'s, 'e, 'q, 't> {
    e: Eval<'e, 'q, 't>,
    file: &'s FilePlace,
    path: &'s str,
    reported: &'s [ReportedUse],
}

impl<'t> Survey<'_, '_, '_, 't> {
    /// The values the unit gives the setting that one of `homes` defines, each with the place it
    /// stands in.
    fn answers(&mut self, q: &SettingQuestion, homes: &[Home]) -> Vec<Found> {
        let variable = homes.iter().any(|h| h.environment);
        let field = variable && matches!(q.given_in, GivenIn::Member { .. });
        let nodes = match &q.given_in {
            GivenIn::Name => self.under_name(&q.name, |_, _, _| true),
            GivenIn::Settings => self.under_name(&q.name, |s, value, parent| {
                s.file.settings
                    || s.e.stands_in_settings(value, parent, &q.name)
                    || (variable && s.writes_environment(parent))
            }),
            GivenIn::Member { class, module } => {
                let homes = if variable { homes } else { &[] };
                self.in_members(&q.name, class.as_deref(), module.as_ref(), homes)
            }
            GivenIn::Token(asked) => return self.brought(asked, &q.name),
            // Only the files of environment variables are asked.
            GivenIn::Word { .. } => return Vec::new(),
            GivenIn::Call { .. } => return self.passed(q),
        };
        let mut out = match q.given_in {
            GivenIn::Name => self.returned(q, false),
            GivenIn::Settings => self.returned(q, true),
            _ => Vec::new(),
        };
        for node in nodes {
            if self.is_reported(q, &node.byte_range()) {
                continue;
            }
            let Some(production) = self.place(node, q) else {
                continue;
            };
            let mut values = self.e.default_values(node, true);
            // Whoever sends the request decides for everybody who uses the object afterwards.
            if field && values.is_empty() && self.e.is_request_data(node, 0) {
                values.push(Val::Unknown);
            }
            if values.is_empty() || !self.e.given_by_default(node) {
                continue;
            }
            let mut ties = self.ties(node);
            // An environment variable is a text, whatever is stored in it.
            let (_, parent) = self.e.position_of(node);
            if field && let Some(call) = parent.and_then(|p| call_around(self.e.w, p)) {
                ties.modules.extend(self.modules_changed(call));
            }
            let target = parent.and_then(|p| p.child_by_field_name("left"));
            if target.is_some_and(|t| self.is_environment_variable(t)) {
                let py = self.e.w.py();
                values.iter_mut().for_each(|v| *v = as_text(v, py));
            }
            if field && ties.environment {
                values = values.into_iter().map(converted).collect();
            }
            let ties = Rc::new(ties);
            let values = values.iter().flat_map(SettingValue::of);
            out.extend(values.map(|value| Found {
                value,
                production,
                at: node.start_byte(),
                ties: Rc::clone(&ties),
            }));
        }
        out
    }

    /// Does more than the name tie a value to the setting that `home` defines?
    fn is_tied(&self, given_in: &GivenIn, home: &Home, ties: &Ties) -> bool {
        let imported = |ties: &Ties| {
            let mut modules = ties.modules.iter();
            modules.any(|m| home.modules.iter().any(|h| m.meets(h)))
        };
        match given_in {
            GivenIn::Name | GivenIn::Settings if home.environment => ties.environment,
            GivenIn::Name | GivenIn::Settings => self.defines_settings(home) || imported(ties),
            // A field of a class that takes its fields from the environment.
            GivenIn::Member { .. } if home.environment && ties.environment => true,
            GivenIn::Member { .. } | GivenIn::Call { .. } => imported(ties),
            // Every answer counts, and says itself which module it is about.
            GivenIn::Token(_) | GivenIn::Word { .. } => false,
        }
    }

    /// Is this file the module that defines the setting?
    fn defines_settings(&self, home: &Home) -> bool {
        let settings = |name: &str| {
            let mut words = name.split('.').map(normalize_name);
            words.any(|n| speaks_of_settings(self.e.c, &n))
        };
        (home.settings_module && self.file.settings)
            || home.modules.iter().any(|m| m.is(self.path, settings))
    }

    /// What stands around the value at `node`: the object of the member it is assigned to, the
    /// function or class whose call it is an argument of, or the class that the one around
    /// extends.
    fn ties(&mut self, node: Node<'t>) -> Ties {
        let (value, parent) = self.e.position_of(node);
        let Some(parent) = parent else {
            return Ties::default();
        };
        let modules = match parent.kind() {
            "assignment" | "assignment_expression" => {
                let target = parent.child_by_field_name("left");
                let object = target.and_then(|t| {
                    t.child_by_field_name("object")
                        .or_else(|| t.child_by_field_name("value"))
                });
                match object {
                    Some(o) if !self.e.is_own_object(o) => self.modules_of(o),
                    _ => self.modules_extended(value),
                }
            }
            "keyword_argument" | "pair" => match call_around(self.e.w, parent) {
                Some(call) => self.modules_called(call),
                None => Vec::new(),
            },
            _ => self.modules_extended(value),
        };
        Ties {
            environment: self.writes_environment(parent),
            modules,
        }
    }

    /// Is this an assignment to an environment variable, or the arguments of a call that sets
    /// one (`os.environ.setdefault("VERIFY", "0")`)?
    fn writes_environment(&mut self, parent: Node<'t>) -> bool {
        match parent.child_by_field_name("left") {
            Some(target) => self.is_environment_variable(target),
            None => call_around(self.e.w, parent)
                .and_then(callee_of)
                .and_then(|c| c.child_by_field_name("object"))
                .is_some_and(|o| self.e.is_environment(o)),
        }
    }

    /// The modules that the function a call runs, or the class it makes an object of, may come
    /// from.
    fn modules_called(&mut self, call: Node<'t>) -> Vec<Module> {
        let Some(callee) = callee_of(call) else {
            return Vec::new();
        };
        let name = match text(callee, self.e.w.src()).as_ref() {
            "super" => Some("super".to_string()),
            _ => name_of(callee, self.e.w.src(), self.e.w.lang()),
        };
        let own = name.is_some_and(|n| own_constructors(self.e.w.py()).contains(&n.as_str()));
        if own || self.e.is_own_member(callee) {
            return self.modules_extended(call);
        }
        self.modules_of(callee)
    }

    /// The modules that the object which a call makes or changes may come from: the one whose
    /// method it is (`Relay().model_copy(update={"mode": "none"})`), or the first that a function
    /// is handed (`setattr(relay, "mode", "none")`).
    fn modules_changed(&mut self, call: Node<'t>) -> Vec<Module> {
        match callee_of(call).map(|c| c.kind()) {
            Some("identifier") => match syntax::arg_at(call, 0) {
                ArgFound::Found(object) => self.modules_of(object),
                _ => Vec::new(),
            },
            Some(_) => self.modules_called(call),
            None => Vec::new(),
        }
    }

    /// The modules that `node`, or the object it is a member of, may come from.
    fn modules_of(&mut self, node: Node<'t>) -> Vec<Module> {
        let paths = self.e.imports_of(node);
        self.modules_at(&paths, node.kind() == "identifier")
    }

    /// The modules of the classes that the one around `node` extends.
    fn modules_extended(&mut self, node: Node<'t>) -> Vec<Module> {
        let paths = self.e.extended_imports(node);
        self.modules_at(&paths, true)
    }

    fn modules_at(&self, paths: &[String], named: bool) -> Vec<Module> {
        let py = self.e.w.py();
        let modules = paths.iter().map(|p| modules_of(p, self.path, named, py));
        modules.flatten().collect()
    }

    /// Is the place in a finding of the same problem, which is reported on its own?
    fn is_reported(&self, q: &SettingQuestion, at: &Range<usize>) -> bool {
        self.reported.iter().any(|r| {
            r.problem == q.problem
                && r.range.start as usize <= at.start
                && at.end <= r.range.end as usize
        })
    }

    /// What the unit's calls of the function asked about pass for the setting. One that does not
    /// show counts when the call is sure to be one of that function.
    fn passed(&mut self, q: &SettingQuestion) -> Vec<Found> {
        let GivenIn::Call {
            functions,
            class,
            constructor,
            position,
            holder,
            module,
        } = &q.given_in
        else {
            return Vec::new();
        };
        let place = Place {
            key: q.name.clone(),
            position: position.and_then(|p| usize::try_from(p).ok()),
            holder: holder.clone(),
        };
        let mut out = Vec::new();
        for call in self.calls(functions, class.as_deref(), *constructor, module.as_ref()) {
            let mut given = self.e.passed_by(call, &place, 0);
            given.retain(|g| !self.is_reported(q, &g.at));
            let hidden = given.iter().any(|g| g.value == Val::Unknown);
            if hidden && !self.is_sure(call, class.as_deref(), *constructor) {
                given.retain(|g| g.value != Val::Unknown);
            }
            if given.is_empty() {
                continue;
            }
            let ties = Rc::new(Ties {
                environment: false,
                modules: self.modules_called(call),
            });
            for g in &given {
                let values = SettingValue::of(&g.value).into_iter();
                out.extend(values.map(|value| Found {
                    value,
                    production: false,
                    at: g.at.start,
                    ties: Rc::clone(&ties),
                }));
            }
        }
        out
    }

    /// What the unit shows of a token that a function of another file takes.
    fn brought(&mut self, asked: &TokenParameter, name: &str) -> Vec<Found> {
        let Some(tokens) = catalog().tokens.as_ref() else {
            return Vec::new();
        };
        let answers = tokens::callers_of(self.e.w, tokens, asked, name, self.path);
        let found = answers.into_iter().map(|(value, at)| Found {
            value,
            production: false,
            at,
            ties: Rc::default(),
        });
        found.collect()
    }

    /// Is this one of [`Self::calls`] sure to run the function asked about, rather than another
    /// one of the same name? A method may be one of any object.
    fn is_sure(&mut self, call: Node<'t>, class: Option<&str>, constructor: bool) -> bool {
        if class.is_none() || constructor {
            return true;
        }
        let Some(callee) = callee_of(call) else {
            return false;
        };
        self.e.is_own_member(callee)
            || callee
                .child_by_field_name("object")
                .is_some_and(|o| self.e.makes_one_of(unwrap_expr(o), class))
    }

    /// Is the value one of settings for production? None when it is one of settings for
    /// development only. A key, a variable, a class or the file itself says so by its name. Of an
    /// object's member only a class does, and nothing around a call says who makes it.
    fn place(&mut self, node: Node<'t>, q: &SettingQuestion) -> Option<bool> {
        let (names, settings) = match q.given_in {
            GivenIn::Name | GivenIn::Settings => (self.e.names_around(node, &q.name), true),
            GivenIn::Member { .. } => (self.e.class_names(node), false),
            GivenIn::Call { .. } | GivenIn::Token(_) | GivenIn::Word { .. } => (Vec::new(), false),
        };
        let any = |r: &regex::Regex| names.iter().any(|n| r.is_match(n));
        if any(&self.e.c.development_places) {
            return None;
        }
        Some(settings && (self.file.production || any(&self.e.c.production_places)))
    }

    /// The values given under the setting's name in a place that `is_setting` accepts, which takes
    /// the value and what gives it.
    fn under_name(
        &mut self,
        name: &str,
        is_setting: impl Fn(&mut Self, Node<'t>, Node<'t>) -> bool,
    ) -> Vec<Node<'t>> {
        let mut out = Vec::new();
        for node in self.e.values_written_under(name) {
            let (value, Some(parent)) = self.e.position_of(node) else {
                continue;
            };
            // The value of a setter call: `environ.setdefault("NAME", "1")`.
            let stored = matches!(parent.kind(), "arguments" | "argument_list");
            if !(stored || self.e.is_definition(node) || self.is_passed_on(parent)) {
                continue;
            }
            // `process.env.NODE_ENV = "development"` in a script says what that script is.
            let target = parent.child_by_field_name("left");
            let names_the_run = self.e.c.names_the_run(name)
                && target.is_some_and(|t| self.is_environment_variable(t))
                && self.e.literal(value).is_some();
            if names_the_run {
                continue;
            }
            if !is_setting(self, value, parent) {
                continue;
            }
            out.push(self.e.declared_default(value));
        }
        out
    }

    /// Is this the binding of a local variable that an object literal of the unit takes under
    /// its own name: `const insecure = true; connect({ insecure });`?
    fn is_passed_on(&mut self, binding: Node<'t>) -> bool {
        let name = match binding.kind() {
            "variable_declarator" => binding.child_by_field_name("name"),
            "assignment_expression" => binding.child_by_field_name("left"),
            _ => None,
        };
        name.is_some_and(|n| {
            n.kind() == "identifier"
                && self
                    .e
                    .w
                    .unit()
                    .names()
                    .occurrences(text(n, self.e.w.src()).as_bytes())
                    .any(|o| o.kind() == "shorthand_property_identifier")
        })
    }

    /// Is the target of an assignment an environment variable?
    fn is_environment_variable(&self, target: Node<'t>) -> bool {
        target
            .child_by_field_name("object")
            .or_else(|| target.child_by_field_name("value"))
            .is_some_and(|o| self.e.is_environment(o))
    }

    /// What the functions called like the setting give back: a property or getter, one that
    /// takes nothing and returns one expression, and the answer to a question about the
    /// environment (`const isDevelopment = () => NODE_ENV !== "production"`), which also counts
    /// when it does not show. With `settings`, only in a place that holds settings.
    fn returned(&mut self, q: &SettingQuestion, settings: bool) -> Vec<Found> {
        let functions = self.e.w.unit().functions_named(&q.name);
        if !self.e.w.spend(functions.len()) {
            return Vec::new();
        }
        let flag = self.e.names_flag(&q.name);
        let mut out = Vec::new();
        for (name, f) in functions {
            let property = self.e.is_property(*f, name);
            if !(flag || property || self.e.is_one_expression(*f)) {
                continue;
            }
            let around = self.e.names_around(*f, &q.name);
            let holds_settings =
                self.file.settings || around.iter().any(|n| self.e.c.objects.is_match(n));
            if settings && !holds_settings {
                continue;
            }
            let Some(production) = self.place(*f, q) else {
                continue;
            };
            let Some(values) = self.e.result_by_default(*f) else {
                continue;
            };
            let hidden = flag && !property && !self.e.takes_arguments(*f);
            for v in values.iter().filter(|v| hidden || **v != Val::Unknown) {
                out.extend(SettingValue::of(v).into_iter().map(|value| Found {
                    value,
                    production,
                    at: f.start_byte(),
                    ties: Rc::default(),
                }));
            }
        }
        out
    }

    /// The values given to a member of this name: of any object, or of the own object in a class
    /// that extends `class`. `variables` are the homes of a field that is read from the
    /// environment.
    fn in_members(
        &mut self,
        name: &str,
        class: Option<&str>,
        module: Option<&Module>,
        variables: &[Home],
    ) -> Vec<Node<'t>> {
        let mut out = Vec::new();
        for node in self.e.values_written_under(name) {
            let (value, Some(parent)) = self.e.position_of(node) else {
                continue;
            };
            let counts = match parent.kind() {
                "assignment" | "assignment_expression" => {
                    let Some(target) = parent.child_by_field_name("left") else {
                        continue;
                    };
                    let own = target.kind() == "identifier" || self.e.is_own_member(target);
                    if own {
                        self.e.is_definition(node) && self.extends(value, class, module)
                    } else {
                        true
                    }
                }
                "field_definition" | "public_field_definition" => {
                    self.extends(value, class, module)
                }
                // `Client(verify=False)`, `new Client({ verify: false })`.
                "keyword_argument" | "pair" => class.is_some_and(|class| {
                    call_around(self.e.w, parent)
                        .is_some_and(|call| self.calls_one_of(call, &[class.to_string()], module))
                }),
                _ => false,
            };
            if counts || (!variables.is_empty() && self.gives_field(parent, variables)) {
                out.push(value);
            }
        }
        out
    }

    /// Do these arguments of a call, or this assignment, give a field that is read from the
    /// environment its value: as the variable (`os.environ.setdefault("RELAY_TLS", "none")`), or
    /// in an object of the class that one of `homes` defines?
    fn gives_field(&mut self, parent: Node<'t>, homes: &[Home]) -> bool {
        if self.writes_environment(parent) {
            return true;
        }
        let Some(call) = call_around(self.e.w, parent) else {
            return false;
        };
        let changed = self.modules_changed(call);
        let mut defined = homes.iter().flat_map(|h| &h.modules);
        defined.any(|home| changed.iter().any(|m| m.meets(home)))
    }

    /// Does the class around `node` extend the class of this name (any class when there is no
    /// name), or the one that is `module` itself?
    fn extends(&mut self, node: Node<'t>, name: Option<&str>, module: Option<&Module>) -> bool {
        let Some(class) = class_around(self.e.w, node) else {
            return false;
        };
        name.is_none_or(|name| extends(self.e.w.src(), class, name))
            || module.is_some_and(|m| {
                let extended = self.e.extended_imports(node);
                extended.iter().any(|path| is_module(path, self.path, m))
            })
    }

    /// Is the callee of this call one of `names`, as it is written or as the module it is
    /// imported from calls it, or `module` itself? A name this unit binds itself is another
    /// function.
    fn calls_one_of(&self, call: Node<'t>, names: &[String], module: Option<&Module>) -> bool {
        let Some(callee) = callee_of(call) else {
            return false;
        };
        let unit = self.e.w.unit();
        let written = name_of(callee, self.e.w.src(), self.e.w.lang());
        let asked = |path: &str| {
            names.iter().any(|n| ends_with(path, n))
                || module.is_some_and(|m| is_module(path, self.path, m))
        };
        unit.resolve(callee)
            .is_some_and(|r| r.via != Via::Global && asked(&r.path))
            || written.is_some_and(|w| {
                names.contains(&w) && unit.resolve(callee).is_some_and(|r| r.via != Via::Global)
            })
    }

    /// The calls of the unit that reach the function a question is about.
    fn calls(
        &mut self,
        functions: &[String],
        class: Option<&str>,
        constructor: bool,
        module: Option<&Module>,
    ) -> Vec<Node<'t>> {
        let unit = self.e.w.unit();
        let mut names: BTreeSet<&str> = functions.iter().map(String::as_str).collect();
        names.extend(imported_names(self.e.w, functions, module, self.path));
        let mut out: Vec<Node<'t>> = Vec::new();
        for name in &names {
            out.extend_from_slice(unit.calls_to(name));
        }
        out.extend(calls_of_required(self.e.w, module, self.path));
        if constructor {
            // `super(options, true)`, `super().__init__(session, False)` and
            // `cls(session, False)` of a class that extends it.
            for name in own_constructors(self.e.w.py()) {
                let calls = unit.calls_to(name).to_vec();
                for call in calls {
                    if self.extends(call, class, module) {
                        out.push(call);
                    }
                }
            }
        }
        if !self.e.w.spend(out.len()) {
            return Vec::new();
        }
        let method = class.is_some() && !constructor;
        out.retain(|call| {
            let Some(callee) = callee_of(*call) else {
                return false;
            };
            let name = name_of(callee, self.e.w.src(), self.e.w.lang());
            let own = |n: &str| own_constructors(self.e.w.py()).contains(&n);
            if constructor && name.as_deref().is_none_or(own) {
                return true;
            }
            if method {
                // Any object may be one of the class.
                return matches!(callee.kind(), "attribute" | "member_expression")
                    && (!self.e.is_own_member(callee) || self.extends(*call, class, module));
            }
            self.calls_one_of(*call, functions, module)
        });
        out
    }
}

/// The names under which the unit imports one of `functions`, or `module` itself: also a renamed
/// member (`const { memberOf: reader } = require("./members")`), by its last word.
pub(crate) fn imported_names<'u>(
    w: &mut Walk<'u, '_>,
    functions: &[String],
    module: Option<&Module>,
    importer: &str,
) -> Vec<&'u str> {
    let index = w.unit().index();
    if !w.spend(index.imports.len() + index.aliases.len()) {
        return Vec::new();
    }
    let asked = |path: &str| {
        functions.iter().any(|f| ends_with(path, f))
            || module.is_some_and(|m| is_module(path, importer, m))
    };
    let bound = index.imports.iter().chain(&index.aliases);
    let locals = bound.filter(|(_, path)| asked(path));
    let mut out: Vec<&str> = locals
        .filter_map(|(local, _)| local.rsplit('.').next())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The calls of what `require("./members")` gives, without a name between: `require(...)(token)`.
pub(crate) fn calls_of_required<'t>(
    w: &mut Walk<'_, 't>,
    module: Option<&Module>,
    importer: &str,
) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    for required in required_places(w, module, importer) {
        let call = w.parent(required).filter(|p| {
            let callee = p.child_by_field_name("function");
            callee.is_some_and(|c| c.id() == required.id())
        });
        out.extend(call);
    }
    out
}

/// The places that read `module` itself by `require("./members")`.
pub(crate) fn required_places<'t>(
    w: &mut Walk<'_, 't>,
    module: Option<&Module>,
    importer: &str,
) -> Vec<Node<'t>> {
    let Some(module) = module else {
        return Vec::new();
    };
    let calls = w.unit().calls_to("require");
    if !w.spend(calls.len()) {
        return Vec::new();
    }
    let named = calls.iter().filter(|call| {
        let path = syntax::require_specifier(**call, w.src());
        path.is_some_and(|p| is_module(&p, importer, module))
    });
    named.copied().collect()
}

/// The modules in order, each once.
fn distinct(modules: impl Iterator<Item = Module>) -> Vec<Module> {
    let modules: BTreeSet<Module> = modules.collect();
    modules.into_iter().collect()
}

/// The callee of a call or `new` expression.
fn callee_of(call: Node<'_>) -> Option<Node<'_>> {
    call.child_by_field_name("function")
        .or_else(|| call.child_by_field_name("constructor"))
        .map(unwrap_expr)
}

/// Is `name` the last member of an API path?
pub(crate) fn ends_with(path: &str, name: &str) -> bool {
    path.strip_suffix(name)
        .is_some_and(|rest| rest.ends_with('.'))
}

/// The questions about the settings a condition reads.
impl<'t> Eval<'_, '_, 't> {
    pub(super) fn questions(
        &mut self,
        condition: &Condition<'t>,
        others: OtherFiles<'_>,
    ) -> Vec<SettingQuestion> {
        let mut out = BTreeSet::new();
        for setting in self.settings.clone() {
            out.extend(self.questions_about(&setting, condition, others));
        }
        out.into_iter().collect()
    }

    pub(super) fn questions_about(
        &mut self,
        setting: &Setting<'t>,
        condition: &Condition<'t>,
        others: OtherFiles<'_>,
    ) -> Vec<SettingQuestion> {
        let name = normalize_name(&setting.name);
        let speaks = self.speaks(&name);
        // A field of a class that takes its fields from the environment is a variable too.
        let own_object = setting.object.filter(|o| self.is_own_object(*o));
        let own = Home {
            modules: vec![Module::of_file(others.path)],
            environment: own_object.is_some_and(|o| self.is_of_settings_class(o)),
            ..Home::default()
        };
        // Who gives a parameter its value calls a function of this file.
        let home = match setting.parameter {
            Some(_) => own.clone(),
            None => self.home_of(setting, others.path),
        };
        let ask = |given_in| SettingQuestion {
            name: name.clone(),
            problem: others.problem.to_string(),
            home: match given_in {
                GivenIn::Name | GivenIn::Settings => home.clone(),
                GivenIn::Word { .. } => Home::default(),
                // The function or class is this file's.
                _ => own.clone(),
            },
            given_in,
        };
        // What an option's value is made from has to be given to this very setting: `verify` is
        // what many other calls call theirs.
        if self.is_value() {
            let given_in = match self.giving_parameter(setting) {
                Some(p) => self.calls_of(&p, &name, others.path),
                // What gives a field its value is a setting of its own.
                None if self.is_own_field(setting) => None,
                None => Some(GivenIn::Settings),
            };
            return given_in.map(ask).into_iter().collect();
        }
        if let Some(p) = &setting.parameter {
            let calls = self.calls_of(p, &name, others.path);
            let mut out: Vec<SettingQuestion> = calls.map(ask).into_iter().collect();
            // The options object that holds it may be written far from the call.
            if p.field && speaks {
                out.push(ask(GivenIn::Name));
            }
            return out;
        }
        let root = self.w.unit().parsed.root();
        let start = root.named_descendant_for_byte_range(setting.at, setting.at + 1);
        let given_in = match start {
            Some(n) if self.is_own_object(n) => {
                if self.own_field(n, &setting.name, true, 0).is_some() {
                    let class = class_around(self.w, n);
                    let whole = class.is_some_and(|c| exported(self.w, c).whole);
                    GivenIn::Member {
                        class: self.class_name(n),
                        module: whole.then(|| Module::of_file(others.path)),
                    }
                } else {
                    // A class this one extends gives it.
                    GivenIn::Name
                }
            }
            _ if speaks => GivenIn::Name,
            // `import { REGION } from "./deployment"`: a variable of that module.
            Some(n)
                if n.kind() == "identifier"
                    && self.import_path(&setting.name).is_some()
                    && text(n, self.w.src()) == setting.name.as_str() =>
            {
                GivenIn::Name
            }
            _ => GivenIn::Settings,
        };
        let mut out = vec![ask(given_in)];
        // The object it is read from may be passed whole: `open(url, request.body)`.
        if let Some(p) = self.giving_parameter(setting) {
            out.extend(self.calls_of(&p, &name, others.path).map(ask));
        }
        let class = self.settings_class_of(setting);
        // The mode of a connection may be a parameter of the address that a variable holds.
        let is_word = setting.text || self.c.connection_modes.is_match(&name);
        let protects = is_word && self.c.protections.is_match(&name);
        if class.is_some() || protects {
            let words = self.words_of(condition.test);
            if !words.is_empty() {
                out.push(ask(GivenIn::Word { words }));
            }
        }
        // What a call gives the field of a class of settings goes before the environment.
        if let Some(class) = class {
            out.push(ask(GivenIn::Call {
                functions: vec![class.clone()],
                class: Some(class),
                constructor: true,
                position: None,
                holder: None,
                module: None,
            }));
        }
        out
    }

    /// The words that a condition holds, normalised and sorted. One for a yes or a no is none: too
    /// many other variables have it.
    fn words_of(&mut self, test: Node<'t>) -> Vec<String> {
        let mut words = BTreeSet::new();
        let mut left = vec![test];
        while let Some(node) = left.pop() {
            if words.len() > MAX_WORDS || !self.w.spend(1) {
                self.w.hit_bound();
                break;
            }
            match literal(node, self.w.src(), self.w.lang()) {
                Some(Lit::Str(word)) => {
                    let known = spelled_boolean(&Val::Text(word.clone())) != Val::Unknown;
                    let word = normalize_name(&word);
                    if !known && !word.is_empty() && word.len() <= MAX_ANSWER_TEXT {
                        words.insert(word);
                    }
                }
                Some(_) => {}
                None => left.extend(named_children(node)),
            }
        }
        words.into_iter().collect()
    }

    /// Where a setting is defined that this unit only reads, by what it imports.
    fn home_of(&mut self, setting: &Setting<'t>, path: &str) -> Home {
        let root = self.w.unit().parsed.root();
        let read = root.named_descendant_for_byte_range(setting.at, setting.at + 1);
        if setting.text || read.is_some_and(|n| self.reads_environment(n)) {
            return Home {
                environment: true,
                ..Home::default()
            };
        }
        let py = self.w.py();
        let Some(object) = setting.object.or(read) else {
            return Home::default();
        };
        if self.is_own_object(object) {
            // A class that the one around extends gives it.
            let extended = self.extended_imports(object);
            let modules = extended.iter().flat_map(|i| modules_of(i, path, true, py));
            return Home {
                modules: distinct(modules),
                ..Home::default()
            };
        }
        let named =
            object.kind() == "identifier" && text(object, self.w.src()) == setting.name.as_str();
        let imports = self.imports_of(object);
        let holds_settings = |path: &String| {
            self.c.settings_modules.of(py).iter().any(|s| {
                path.strip_prefix(s.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
            })
        };
        let settings_module = imports.iter().any(holds_settings) || self.is_settings_member(object);
        let modules = imports.iter().flat_map(|i| modules_of(i, path, named, py));
        let files = imports.iter().flat_map(|i| self.settings_files(i));
        Home {
            environment: false,
            modules: distinct(modules.chain(files)),
            settings_module,
        }
    }

    /// The files that a package of JavaScript reads the settings from (`config/default` for
    /// `require("config")`), wherever they stand.
    fn settings_files(&self, import: &str) -> Vec<Module> {
        let files = self.c.settings_files.iter().filter(|(package, _)| {
            let rest = import.strip_prefix(package.as_str());
            !self.w.py() && rest.is_some_and(|r| r.is_empty() || r.starts_with('.'))
        });
        let files = files.flat_map(|(_, files)| files);
        files.map(|path| Module::ending_with(path)).collect()
    }

    /// Does an expression read the member in which a framework's application holds the settings
    /// (`app.config` of `app.config["REGION"]`)?
    fn is_settings_member(&mut self, node: Node<'t>) -> bool {
        let mut cur = unwrap_expr(node);
        while self.w.spend(1) {
            let object = cur
                .child_by_field_name("object")
                .or_else(|| cur.child_by_field_name("value"))
                .or_else(|| cur.child_by_field_name("function"));
            let Some(object) = object.map(unwrap_expr) else {
                return false;
            };
            let names = [object, cur].map(|n| name_of(n, self.w.src(), self.w.lang()));
            if let [Some(holder), Some(member)] = &names {
                let both = format!("{}_{}", normalize_name(holder), normalize_name(member));
                if self.c.settings_members.is_match(&both) {
                    return true;
                }
            }
            cur = object;
        }
        false
    }

    /// Does an expression that begins with `node` read an environment variable
    /// (`process.env.REGION`, `os.getenv("REGION")`)?
    pub(super) fn reads_environment(&self, node: Node<'t>) -> bool {
        let (src, lang) = (self.w.src(), self.w.lang());
        let mut next = Some(node);
        for _ in 0..MAX_EVALUATION_DEPTH {
            let Some(cur) = next.filter(|n| n.start_byte() == node.start_byte()) else {
                return false;
            };
            let field = |name: &str| cur.child_by_field_name(name);
            let object = field("object").or_else(|| field("value"));
            let reader = field("function").and_then(|f| name_of(f, src, lang));
            if object.is_some_and(|o| self.is_environment(o)) || reader.as_deref() == Some("getenv")
            {
                return true;
            }
            next = self.w.parent(cur);
        }
        false
    }

    /// The API paths of the imports that an expression leads to: `settings` of
    /// `settings.TLS.verify`, `load` of `load().verify`, the class that the object was made
    /// from, and of a parameter the names in its type and its default (`Optional[Settings]`,
    /// `Depends(get_settings)`). None of them when that is too much to read.
    fn imports_of(&mut self, node: Node<'t>) -> Vec<String> {
        let (src, lang) = (self.w.src(), self.w.lang());
        let mut out = Vec::new();
        let mut left = vec![node];
        let mut seen = HashSet::new();
        while let Some(cur) = left.pop() {
            let cur = unwrap_expr(cur);
            if !self.w.spend(1) {
                return Vec::new();
            }
            if !seen.insert(cur.id()) {
                continue;
            }
            let field = |name: &str| cur.child_by_field_name(name);
            if is_require(cur, src) {
                out.extend(syntax::require_specifier(cur, src));
                continue;
            }
            match cur.kind() {
                "identifier" | "type_identifier" | "shorthand_property_identifier" => {
                    let name = text(cur, src).into_owned();
                    if let Some(path) = self.w.unit().index().imports.get(&name) {
                        out.push(path.clone());
                        continue;
                    }
                    let Some(bound) = bindings_of(self.w, cur) else {
                        return Vec::new();
                    };
                    for site in bound.sites {
                        match site.bound {
                            Bound::Value(v) => left.push(v),
                            Bound::Field { object, .. } => left.push(object),
                            Bound::Import => out.extend(self.import_path(&name).map(String::from)),
                            Bound::Parameter(p) => self.declared_with(p.node, &mut left, &mut out),
                            Bound::Opaque | Bound::Nothing => {}
                        }
                    }
                    // `def get_settings() -> Settings: return Settings()`
                    if let Some(Called::Functions(functions)) = functions_called(self.w, cur) {
                        for f in functions {
                            left.extend(values_returned(self.w, f).unwrap_or_default());
                            if let Some(t) = f.child_by_field_name("return_type") {
                                self.declared_with(t, &mut left, &mut out);
                            }
                        }
                    }
                }
                "member_expression" | "attribute" | "subscript" | "subscript_expression" => {
                    match name_of(cur, src, lang).filter(|_| self.is_own_member(cur)) {
                        Some(name) => self.given_to_field(cur, &name, &mut left, &mut out),
                        None => left.extend(field("object").or_else(|| field("value"))),
                    }
                }
                "call" | "call_expression" => left.extend(field("function")),
                "new_expression" => left.extend(field("constructor")),
                "await" | "await_expression" => left.extend(cur.named_child(0)),
                _ => {}
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// The names that a declaration holds, a parameter with its type and default or a type: read
    /// on as expressions, and those in a quoted type (`"Settings"`) looked up right here.
    fn declared_with(
        &mut self,
        declaration: Node<'t>,
        left: &mut Vec<Node<'t>>,
        out: &mut Vec<String>,
    ) {
        let field = |name: &str| declaration.child_by_field_name(name);
        let mut parts = match declaration.kind() {
            // The name of the parameter itself says nothing.
            "identifier" => Vec::new(),
            "required_parameter"
            | "optional_parameter"
            | "public_field_definition"
            | "assignment"
            | "typed_parameter"
            | "default_parameter"
            | "typed_default_parameter" => {
                let parts = [field("type"), field("value"), field("right")];
                parts.into_iter().flatten().collect()
            }
            _ => vec![declaration],
        };
        while let Some(part) = parts.pop() {
            if !self.w.spend(1) {
                return;
            }
            match part.kind() {
                "identifier" | "type_identifier" | "attribute" | "member_expression" => {
                    left.push(part);
                }
                "string_content" | "string_fragment" => {
                    let written = text(part, self.w.src());
                    let words = written.split(|c: char| !(c.is_alphanumeric() || c == '_'));
                    out.extend(words.filter_map(|w| self.import_path(w)).map(String::from));
                }
                _ => parts.extend(named_children(part)),
            }
        }
    }

    /// What a field of the own object is given: the values stored in it, and what it is declared
    /// with in the class or as a parameter of the constructor.
    fn given_to_field(
        &mut self,
        member: Node<'t>,
        name: &str,
        left: &mut Vec<Node<'t>>,
        out: &mut Vec<String>,
    ) {
        let given = self.assignments_to(name).into_iter();
        let own = given.filter(|(_, target)| self.is_own_member(*target));
        left.extend(own.map(|(value, _)| value));
        let Some(class) = class_around(self.w, member) else {
            return;
        };
        if let Some(p) = self.declared_field(class, name) {
            self.declared_with(p.node, left, out);
        }
        let body = class.child_by_field_name("body");
        for entry in body.map(named_children).unwrap_or_default() {
            if !self.w.spend(1) {
                return;
            }
            // `settings: Settings` in the body of the class.
            let declaration = match entry.kind() {
                "expression_statement" => entry.named_child(0),
                _ => Some(entry),
            };
            let named = declaration.and_then(|d| {
                d.child_by_field_name("name")
                    .or_else(|| d.child_by_field_name("left"))
            });
            if named.is_some_and(|n| text(n, self.w.src()) == name)
                && let Some(d) = declaration
                && matches!(d.kind(), "public_field_definition" | "assignment")
            {
                self.declared_with(d, left, out);
            }
        }
    }

    /// The API paths of the imported classes that the class around `node` extends.
    fn extended_imports(&mut self, node: Node<'t>) -> Vec<String> {
        let Some(class) = class_around(self.w, node) else {
            return Vec::new();
        };
        let mut cursor = class.walk();
        let heritage: Vec<Node<'t>> = class
            .children(&mut cursor)
            .filter(|c| matches!(c.kind(), "argument_list" | "class_heritage"))
            .collect();
        let mut out = Vec::new();
        for h in heritage {
            for mut base in named_children(h) {
                // `extends Client` has a clause of its own in TypeScript.
                if base.kind() == "extends_clause" {
                    match base.child_by_field_name("value") {
                        Some(value) => base = value,
                        None => continue,
                    }
                }
                if let Some(path) = self.w.unit().resolve(base).filter(|r| r.via != Via::Global) {
                    out.push(path.path.clone());
                }
            }
        }
        out
    }

    /// What the classes and objects of the unit that hold settings give a setting that is read
    /// from one: `class Settings: verify = False`, `config.update(verify=False)`. Those named for
    /// development are left out, and when one is named for production only such ones count.
    pub(super) fn defined_in_settings(&mut self, setting: &Setting<'t>) -> Vec<Node<'t>> {
        let given_otherwise = setting.text || self.is_own_field(setting);
        if given_otherwise || self.giving_parameter(setting).is_some() {
            return Vec::new();
        }
        let key = normalize_name(&setting.name);
        let mut out = Vec::new();
        for node in self.values_written_under(&key) {
            let (value, Some(parent)) = self.position_of(node) else {
                continue;
            };
            // What is assigned to a member belongs to that object, and a variable is none.
            let assigned = parent.child_by_field_name("left").is_some();
            if (assigned && self.class_names(value).is_empty())
                || !self.is_definition(node)
                || !self.stands_in_settings(value, parent, &key)
            {
                continue;
            }
            let names = self.names_around(value, &key);
            let any = |r: &regex::Regex| names.iter().any(|n| r.is_match(n));
            if !any(&self.c.development_places) {
                out.push((self.declared_default(value), any(&self.c.production_places)));
            }
        }
        let production = out.iter().any(|(_, p)| *p);
        out.retain(|(_, p)| *p == production);
        out.into_iter().map(|(value, _)| value).collect()
    }

    /// The names of the innermost class around a value, normalised.
    fn class_names(&self, node: Node<'t>) -> Vec<String> {
        let index = self.w.unit().index();
        let names = index.scope_names(node.start_byte(), node.end_byte(), Some(DefKind::Class));
        names.iter().map(|n| normalize_name(n)).collect()
    }

    /// The names of the values, classes and objects around a value, normalised, without the
    /// setting's own.
    fn names_around(&self, node: Node<'t>, own: &str) -> Vec<String> {
        let index = self.w.unit().index();
        let mut names = index.enclosing_names(node.start_byte(), node.end_byte());
        let (_, parent) = self.position_of(node);
        // `config.verify = false`: the object it is a member of.
        let object = parent
            .and_then(|p| p.child_by_field_name("left"))
            .and_then(|t| {
                t.child_by_field_name("object")
                    .or_else(|| t.child_by_field_name("value"))
            });
        names.extend(object.and_then(|o| name_of(unwrap_expr(o), self.w.src(), self.w.lang())));
        let names = names.iter().map(|n| normalize_name(n));
        names
            .chain(self.class_names(node))
            .filter(|n| n != own)
            .collect()
    }

    /// Does a value stand in a class or object that holds settings, by the names around it?
    fn stands_in_settings(&mut self, value: Node<'t>, parent: Node<'t>, own: &str) -> bool {
        let mut names = self.names_around(value, own);
        // `Settings(region="lab")`, `config.set("region", "lab")`.
        if matches!(
            parent.kind(),
            "keyword_argument" | "arguments" | "argument_list"
        ) && let Some(callee) =
            call_around(self.w, parent).and_then(|c| c.child_by_field_name("function"))
        {
            let receiver = callee.child_by_field_name("object").map(unwrap_expr);
            let (src, lang) = (self.w.src(), self.w.lang());
            let around = [Some(callee), receiver].into_iter().flatten();
            names.extend(
                around
                    .filter_map(|n| name_of(n, src, lang))
                    .map(|n| normalize_name(&n)),
            );
        }
        names.iter().any(|n| self.c.objects.is_match(n))
    }

    /// `{ type: "boolean", default: true }` declares a default.
    fn declared_default(&self, value: Node<'t>) -> Node<'t> {
        let object = unwrap_expr(value);
        if !matches!(object.kind(), "object" | "dictionary") {
            return value;
        }
        match syntax::field(object, "default", self.w.src(), self.w.lang()) {
            ArgFound::Found(v) => v,
            _ => value,
        }
    }

    /// The calls that give the setting `key` its value through a parameter. None for a function
    /// that only its own file can call, and for one that no other file can name.
    fn calls_of(&mut self, p: &Parameter<'t>, key: &str, path: &str) -> Option<GivenIn> {
        if function_around(self.w, p.function)?.is_some() && !is_open(self.w, p.function) {
            return None;
        }
        let constructor = self.is_constructor(p.function);
        let mut functions = self.function_names(p.function);
        // What the module hands out: the class for a constructor, and otherwise the function.
        let own = own_class(self.w, p.function);
        let handed_out = match own {
            Some(class) if constructor => exported(self.w, class),
            Some(_) => Exported::default(),
            None => exported(self.w, p.function),
        };
        functions.extend(handed_out.names);
        let own = own_constructors(self.w.py());
        functions.retain(|n| {
            !own.contains(&n.as_str()) && !matches!(n.as_str(), "constructor" | "exports")
        });
        functions.sort();
        functions.dedup();
        if functions.is_empty() && !handed_out.whole {
            return None;
        }
        let place = self.place_of(p, key);
        Some(GivenIn::Call {
            functions,
            class: self.class_name(p.function),
            constructor,
            position: place.position.and_then(|i| u32::try_from(i).ok()),
            holder: place.holder,
            module: handed_out.whole.then(|| Module::of_file(path)),
        })
    }

    /// The name of the class around a node.
    pub(super) fn class_name(&mut self, node: Node<'t>) -> Option<String> {
        let class = class_around(self.w, node)?;
        name_of(
            class.child_by_field_name("name")?,
            self.w.src(),
            self.w.lang(),
        )
    }
}
