//! Whether the code reaches a match only when a setting selects it: the `switched` context.
//!
//! `if (config.allowSelfSigned) { options.rejectUnauthorized = false; }` turns the certificate
//! check off for whoever sets `allowSelfSigned`, and for nobody else. This module reads the
//! conditions around a match and works out what they come to when nobody has touched a setting,
//! and once more for a production deployment. The match is *switched* when one condition keeps
//! the code away from it in both cases.
//!
//! # Defaults decide
//!
//! A setting nobody set is `undefined` or `None`; one with a visible default is that default
//! (`getenv("VERIFY", "1")`, `options.verify ?? true`, `def get(url, verify=True)`, a field the
//! constructor fills, a declared command-line option). A condition is evaluated over these
//! values ([`eval`]), and anything the evaluation does not know leaves it unknown. An unknown
//! condition never switches a match. So a default that is insecure is never switched:
//! `if (!options.verify)` is reached when the option is left out, and `NODE_ENV !==
//! "production"` when the variable is not set.
//!
//! The value of an option may be no literal itself (`verify=settings.VERIFY_TLS`). It is asked
//! the same way ([`option_value`]): is the option off when nobody sets anything, off as long as
//! nothing says that this is production, or off only when a setting says so?
//!
//! # Which settings count
//!
//! A setting counts when what it is says that turning the option off is a choice:
//!
//! * its name speaks of the option (`names`: `allowSelfSigned`, `verify_ssl`);
//! * it says which environment the code runs in, and the condition compares it with a
//!   development value (`ENV == "development"`, `host === "localhost"`, `settings.DEBUG`);
//! * it holds an address, and the condition asks whether that begins with one of the computer
//!   itself (`settings.PRINTER_URL.startswith("https://localhost")`);
//! * it is the mode of a connection, compared with a word that gives the option up
//!   (`connection.sslmode === "no-verify"`);
//! * any other configuration value, and a parameter that a caller may leave out, counts only
//!   when the branch taken by default visibly keeps the option on ([`otherwise`]). A condition
//!   such as `useTls` decides whether there is a connection to protect, not whether it is
//!   protected. Where a call made a secure object and the branch relaxes it, no other branch
//!   shows, and only a mode of the connection counts that gives the check up and that is not the
//!   default this file shows.
//!
//! What somebody outside sends never counts, and neither does what the other side of a
//! connection shows: a client that turns a check off is no operator ([`eval`]).
//!
//! # What takes the answer back
//!
//! A value in the unit that switches the option on, a constant or something a caller works out
//! (`connect({ insecure: true })`, `connect(url, attempt > 0)`), and
//! another match of the same problem in the branch taken by default, are reported by
//! [`Switch::constants`] and [`Switch::others`]; the rule runner then leaves the finding misuse
//! present ([`settle`]). So does a value that another file gives the setting by default
//! ([`elsewhere`]), when more than its name ties it to the setting ([`ties`]), and one that a file
//! of variables gives it for everybody who starts the application ([`environment`]). A work bound
//! also answers no.
//!
//! Every name, value and reading function that matters is rule data ([`Configuration`],
//! [`Switches`]); this module knows grammar node kinds only.

mod caught;
pub(crate) mod conditions;
mod elsewhere;
mod environment;
mod eval;
mod fallbacks;
mod only_refused;
mod otherwise;
mod refused;
mod reported;
mod start_files;
mod ties;
mod values;

use std::collections::BTreeMap;
use std::ops::Range;

use hunterkai_parse::Node;

use crate::Hit;
use crate::lazy_regex::Regex;
use crate::predicates::{NameTest, Paths, PresentBySetting};
pub(crate) use crate::settings::caught::CaughtErrors;
pub(crate) use crate::settings::conditions::{
    Condition, conditions_around, leaves, nearest_condition,
};
pub use crate::settings::elsewhere::{
    BaseClass, GivenIn, ReportedUse, SettingAnswer, SettingQuestion, SettingQuestions,
    SettingSurvey, SettingValue, TokenParameter, ValuePlace,
};
pub(crate) use crate::settings::elsewhere::{
    calls_of_required, ends_with, imported_names, required_places,
};
pub use crate::settings::environment::gives_environment;
pub(crate) use crate::settings::environment::{is_for_production, value_of};
pub(crate) use crate::settings::eval::extends;
use crate::settings::eval::{Counting, Eval, Setting, World};
pub(crate) use crate::settings::fallbacks::{
    Assertions, Checks, Fallbacks, KeyCalls, SchemaChecks, Standing, UnclearKey,
    join as join_fallbacks, published_fallback,
};
pub use crate::settings::only_refused::{Holding, RefusedName};
pub(crate) use crate::settings::only_refused::{only_refused, refused_imports};
use crate::settings::otherwise::Otherwise;
pub(crate) use crate::settings::refused::refused_at_start;
pub(crate) use crate::settings::start_files::variables_of;
pub use crate::settings::ties::{Home, Module, Within};
pub(crate) use crate::settings::ties::{is_module, module_itself, module_named, modules_of};
use crate::settings::values::Val;
use crate::syntax::{Lit, unwrap_expr};
use crate::value_uses::Walk;

/// Most steps climbed from a match to the call it stands in.
const MAX_CALL_CLIMB: usize = 16;
/// Characters of a setting's name shown in a message; a longer name is not shown.
const SHOWN_NAME_CHARS: usize = 64;
/// Characters of a file's path shown in one.
const SHOWN_PATH_CHARS: usize = 200;

/// How code reads its configuration, and the words that say which environment it runs in (the
/// `configuration` block of the rule files). Regexes run over normalised names unless said
/// otherwise.
#[derive(Debug)]
pub(crate) struct Configuration {
    /// The objects that hold environment variables, as source text or API path (`process.env`).
    pub environment: Vec<String>,
    /// Objects of frameworks, by API path, that hold what the settings modules of the
    /// application say (`django.conf.settings`).
    pub settings_modules: SettingsModules,
    /// JavaScript packages that read the settings from files of the application, and the ends of
    /// the paths of these files.
    pub settings_files: BTreeMap<String, Vec<String>>,
    /// Members of a framework's application that hold it too, as `object_member`
    /// (`app_config`).
    pub settings_members: Regex,
    /// The lists that hold command-line arguments (`process.argv`).
    pub arguments: Vec<String>,
    /// Names of objects whose fields are settings.
    pub objects: Regex,
    /// Names of the classes whose subclasses get their fields from the environment
    /// (`BaseSettings`).
    pub settings_bases: Regex,
    /// Arguments that give a field of such a class the name of its variable (`validation_alias`).
    pub other_names: Regex,
    /// Paths of the files that give a program its environment variables (`.env`, `Dockerfile`).
    pub environment_files: Regex,
    /// Names of objects that hold the command line when the code shows it (`args`), and of the
    /// functions and objects that parse one (`parse_args`).
    pub argument_objects: Regex,
    pub argument_parsers: Regex,
    /// Functions that take a setting's name and return its value (`getenv`, `env`).
    pub readers: Regex,
    /// The readers that return nothing for a setting nobody set. The others fail, so the value
    /// they return is one somebody chose.
    pub optional_readers: Regex,
    /// Methods of a settings object that take a setting's name (`get`, `getboolean`).
    pub getters: Regex,
    /// Methods that store a value under a setting's name (`setdefault`).
    pub setters: Regex,
    /// Calls that declare a command-line option (`add_argument`).
    pub declarations: Regex,
    /// Arguments of such a declaration that say what the option is when it is not given.
    pub flags: Vec<Flag>,
    /// Calls that carry the default of the parameter or field they are given to (`Option`).
    pub defaults: Regex,
    /// Functions that read a boolean out of a string (`strtobool`).
    pub parsers: Regex,
    /// Names of request data, which is never a setting.
    pub requests: Regex,
    /// Names of request data unless the code shows that it comes from somewhere else.
    pub request_parts: Regex,
    /// Decorators whose function takes its parameters from a request (`get`, `route`).
    pub handlers: Regex,
    /// Directives that let the clients of an application call the functions below them.
    pub remote_directives: Vec<String>,
    /// The first parameter of a function that answers a query, before what the client asks with
    /// (`_`, `parent`), and the one that Python has before it (`info`).
    pub query_parents: Regex,
    pub query_context: Regex,
    /// Functions, as written, that call the one they are handed with every message (`on`).
    pub listeners: Vec<String>,
    /// Functions that call the one they are handed with the elements of what they belong to or
    /// are given, or with the result of a promise (`forEach`, `then`).
    pub iterations: Regex,
    /// HTTP clients, as `function` or `object_method` (`fetch`, `axios_get`), and the methods
    /// that give the body of an answer or the next message (`json`).
    pub clients: Regex,
    pub bodies: Regex,
    /// Names of objects that tell what the other side showed or what went wrong (`cert`,
    /// `error`), and of the states read from one that nobody chose (`self_signed`).
    pub facts: Regex,
    pub states: Regex,
    /// Names of the function that reads an attribute by name (`getattr`).
    pub attribute_readers: Regex,
    /// Functions and methods that ask whether a setting is there at all (`hasattr`, `has`).
    pub presence: Regex,
    /// Language conversions, by callee text.
    pub conversions: Conversions,
    /// Names of settings that say which environment, host or scheme the code runs with.
    pub environment_names: Regex,
    /// String values of a development or test environment (`localhost`).
    pub development_values: Regex,
    /// Names of the setting that says how a connection is secured (`sslmode`).
    pub connection_modes: Regex,
    /// Names of settings that say how a connection is protected (`database_tls`), and the words
    /// for a mode in which nobody checks who is at the other end (`require`), normalised.
    pub protections: Regex,
    pub unchecked_modes: Regex,
    /// Names and addresses of the computer the code runs on (`localhost`), as a host.
    pub local_hosts: Regex,
    /// String values of a production environment.
    pub production_values: Regex,
    /// Names of flags that are on in development only.
    pub development_flags: Regex,
    /// Names of flags that are on in production only.
    pub production_flags: Regex,
    /// Names under which a method, or a call with an argument, asks for such a flag.
    pub flag_questions: Regex,
    /// Decorators that make a method a property.
    pub properties: Regex,
    /// Names of the files, classes and keys that hold the settings of a development or test
    /// environment only.
    pub development_places: Regex,
    /// Names of those that hold the settings of a production environment.
    pub production_places: Regex,
}

impl Configuration {
    /// Does a variable of this normalised name say with which environment, host or scheme the code
    /// runs? What it holds in a file of variables is then no choice of an option. The mode of a
    /// connection is one: `DB_SSL_MODE` says how it is protected, and `APP_MODE` where the code
    /// runs.
    fn names_the_run(&self, name: &str) -> bool {
        self.environment_names.is_match(name)
            && !(name.ends_with("mode") && self.protections.is_match(name))
    }
}

/// API paths of the objects that hold what the settings modules say, by language.
#[derive(Debug)]
pub(crate) struct SettingsModules {
    pub python: Vec<String>,
    pub javascript: Vec<String>,
}

impl SettingsModules {
    fn of(&self, py: bool) -> &[String] {
        if py { &self.python } else { &self.javascript }
    }
}

/// An argument of a declaration that makes the option a flag (`action="store_true"`).
#[derive(Debug)]
pub(crate) struct Flag {
    pub argument: String,
    pub value: Lit,
    /// What the option is when the command line does not give it.
    pub absent: bool,
}

/// Names of the conversions a value may pass through on its way into a condition.
#[derive(Debug, Default)]
pub(crate) struct Conversions {
    /// Truth value of the argument (`bool`, `Boolean`).
    pub truth: Vec<String>,
    /// Number the argument spells (`int`, `Number`).
    pub number: Vec<String>,
    /// Text of the argument (`str`, `String`).
    pub text: Vec<String>,
    /// Value a JSON text holds (`JSON.parse`).
    pub json: Vec<String>,
    /// Methods without arguments: lower case, upper case, and white space removed.
    pub lower: Vec<String>,
    pub upper: Vec<String>,
    pub trim: Vec<String>,
    /// The method that tests whether a list holds a value (`includes`).
    pub contains: Vec<String>,
    /// The method that tests how a text begins (`startsWith`).
    pub begins: Vec<String>,
    /// Functions that make one object of those they are given, where a later one replaces what
    /// an earlier one holds (`Object.assign`).
    pub merge: Vec<String>,
}

/// What a rule asks about the settings around its matches.
#[derive(Debug)]
pub(crate) struct Switches {
    /// Names that speak of the option: whoever sets such a setting chooses to turn it off.
    pub names: NameTest,
    /// Names of the option itself, as written at the match (`verify`, `reject_unauthorized`).
    pub options: Option<Regex>,
    /// Literals that keep the option on.
    pub secure: Vec<Lit>,
    /// API paths that keep it on (`ssl.create_default_context`).
    pub secure_paths: Option<Paths>,
    /// The option is on when the code says nothing about it. False: every switched match needs
    /// the branch taken by default to turn it on.
    pub on_by_default: bool,
}

/// What switches a match on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Switch {
    /// The setting that decides; more than one when any of them can.
    pub settings: SettingNames,
    /// The code that runs when the match does not.
    pub others: Vec<Range<usize>>,
    /// Values in the unit that switch the match on, or may do so.
    pub constants: Vec<(Range<usize>, Shown)>,
    /// Another file gives a setting such a value, or one that shares its name.
    pub elsewhere: Elsewhere,
    /// What the other files are asked about the settings that keep the code away.
    pub questions: Vec<SettingQuestion>,
}

/// The values of other files that switch a match on, or may do so.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Elsewhere {
    /// One that is the setting's by more than a name: it decides.
    pub tied: Option<Shown>,
    /// One that only the name ties to the setting: the message says where it stands.
    pub named: Option<NamedElsewhere>,
}

/// A value that another file gives under the name of a setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NamedElsewhere {
    shown: Shown,
    /// Where it stands.
    place: Option<ValuePlace>,
}

/// What the code shows of a value that it gives a setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Shown {
    /// The value: it switches the match on.
    Value,
    /// Only that it is worked out or comes from a request: it may.
    Origin,
}

impl Shown {
    fn of(value: &Val) -> Shown {
        match value {
            Val::Unknown => Shown::Origin,
            _ => Shown::Value,
        }
    }
}

/// When the value of an option, which is no literal, turns the option off.
#[derive(Clone, Debug)]
pub(crate) enum OptionValue {
    /// When nobody sets anything. The settings that can turn it on, if one shows.
    ByDefault(SettingNames),
    /// When nobody sets anything, but not in a production deployment. The settings that say
    /// which it is.
    OutsideProduction(SettingNames),
    /// As a setting says.
    Switched(Switch),
}

/// What a rule asks about the value of an option.
#[derive(Debug)]
pub(crate) struct OptionCheck {
    /// The literals that turn the option off.
    pub off: Vec<Lit>,
    /// Names that speak of the option.
    pub names: NameTest,
    /// What the option is called in a message (`certificate check`).
    pub option: String,
    /// It takes nothing but true and false.
    pub yes_or_no: bool,
}

/// The settings a message names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SettingNames {
    /// The first of them.
    named: Vec<NamedSetting>,
    /// How many there are.
    number: usize,
}

/// A setting as a message names it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NamedSetting {
    /// Its name, when it is short and made of plain name characters. Repository text.
    name: Option<String>,
    /// Where the condition reads it.
    at: usize,
    /// A parameter of a function rather than a configuration value.
    parameter: bool,
}

/// Most settings a message names.
const NAMED_SETTINGS: usize = 3;

/// What a rule knows of the scan's other files.
#[derive(Clone, Copy)]
pub(crate) struct OtherFiles<'a> {
    /// The rule's fix note, for the questions to them.
    pub problem: &'a str,
    /// The values they give the settings.
    pub answers: &'a [SettingAnswer],
    /// The path of the file being checked.
    pub path: &'a str,
}

/// The setting that switches `site` on, when the code reaches `site` only through one. None
/// when it can be reached with every setting left alone, when no setting that counts decides,
/// and (with the question bounded) when a work bound is hit.
///
/// Of several conditions that keep the code away, the first that no value of the unit or of
/// another file undoes; the questions are about the settings of all of them.
pub(crate) fn switch_around<'t>(
    w: &mut Walk<'_, 't>,
    site: Node<'t>,
    s: &Switches,
    c: &Configuration,
    others: OtherFiles<'_>,
) -> Option<Switch> {
    let conditions = conditions_around(w, site, None)?;
    let mut questions = Vec::new();
    let (mut found, mut undone): (Option<Switch>, Option<Switch>) = (None, None);
    for condition in &conditions {
        for counting in [Counting::Speaking, Counting::Any] {
            let mut e = Eval::new(w, Some(&s.names), c, counting, condition.branch.clone());
            let away =
                e.keeps_away(condition, World::Unset) && e.keeps_away(condition, World::Production);
            if !away || e.settings.is_empty() || e.leads_whatever(condition) {
                continue;
            }
            // Whoever sets a setting whose name speaks of the option chooses to turn it off, so
            // the code that runs otherwise only must not do so too. For any other setting that
            // code has to keep the option on, for all to see.
            let explicit = counting == Counting::Speaking && s.on_by_default;
            let mut otherwise = Otherwise::new(e.w, site, s, c);
            let safe = if explicit {
                !otherwise.turns_off(condition)
            } else {
                otherwise.keeps_on(condition, &e.settings)
            };
            if !safe {
                continue;
            }
            let switch = switch_of(&mut e, site, condition, others)?;
            questions.extend(switch.questions.iter().cloned());
            let slot = if switch.is_undone() {
                &mut undone
            } else {
                &mut found
            };
            slot.get_or_insert(switch);
            break;
        }
    }
    questions.sort();
    questions.dedup();
    let switch = found.or(undone)?;
    Some(Switch {
        questions,
        ..switch
    })
}

/// The settings `e` read while it evaluated the condition, as what switches the match on. None,
/// and the question bounded, when a work bound is hit. When only the other files could not be read
/// in full, the value of an option stays what its own file shows, and the question is bounded.
fn switch_of<'t>(
    e: &mut Eval<'_, '_, 't>,
    site: Node<'t>,
    condition: &Condition<'t>,
    others: OtherFiles<'_>,
) -> Option<Switch> {
    let questions = e.questions(condition, others);
    let constants = e.constants(site, condition);
    let settings = e.deciding(condition, &[World::Unset, World::Production]);
    if e.w.bounded() || settings.is_empty() {
        return None;
    }
    let elsewhere = e.switched_elsewhere(condition, others);
    let read = !e.w.bounded();
    if !read && !e.is_value() {
        return None;
    }
    Some(Switch {
        settings,
        others: condition.others.iter().map(|n| n.byte_range()).collect(),
        constants,
        elsewhere: if read {
            elsewhere
        } else {
            Elsewhere::default()
        },
        questions,
    })
}

/// When the value of an option at `site`, which is no literal, turns the option off. None when
/// that does not show, or when it never does.
///
/// A setting counts as in [`switch_around`]. One whose name does not speak of the option counts
/// when the code itself makes one of the values out of it (`mode != "relaxed"`), or when the
/// option takes nothing but true and false; passed on to another option it may be anything
/// (`verify=ca_file`). A parameter without a default whose name says nothing, and a field whose
/// value the unit shows, count only when a value of the unit turns the option off through them.
pub(crate) fn option_value<'t>(
    w: &mut Walk<'_, 't>,
    site: Node<'t>,
    value: Node<'t>,
    check: &OptionCheck,
    c: &Configuration,
    others: OtherFiles<'_>,
) -> Option<OptionValue> {
    let off: Vec<Val> = check.off.iter().cloned().map(Val::from).collect();
    let names = Some(&check.names);
    let test = unwrap_expr(value);
    let nowhere = test.start_byte()..test.start_byte();
    // The value is a condition of its own: the match is there when it comes to one of these.
    let condition = Condition {
        test,
        wanted: true,
        others: Vec::new(),
        holder: test,
        branch: nowhere.clone(),
    };
    let mut e = Eval::new(w, names, c, Counting::Any, nowhere.clone()).asking(&off);
    if e.literal(test).is_some() || e.declares_setting(test) {
        return None;
    }
    let off_unset = e.leads_by_default(&condition, World::Unset);
    let on_in_production = e.keeps_away(&condition, World::Production);
    if off_unset && on_in_production {
        let settings = e.deciding(&condition, &[World::Production]);
        return (!settings.is_empty()).then_some(OptionValue::OutsideProduction(settings));
    }
    if off_unset || e.leads_by_default(&condition, World::Production) {
        return Some(OptionValue::ByDefault(e.turned_on_by(&condition)));
    }
    for counting in [Counting::Speaking, Counting::Any] {
        let mut e = Eval::new(w, names, c, counting, nowhere.clone()).asking(&off);
        let away =
            e.keeps_away(&condition, World::Unset) && e.keeps_away(&condition, World::Production);
        if !away {
            continue;
        }
        if e.leads_whatever(&condition) {
            return Some(OptionValue::ByDefault(e.turned_on_by(&condition)));
        }
        let open = e.can_be_switched(&condition, check.yes_or_no, false);
        if open || e.can_be_switched(&condition, check.yes_or_no, true) {
            let switch = switch_of(&mut e, site, &condition, others)?;
            let shown = open || switch.is_undone() || switch.elsewhere.named.is_some();
            return shown.then_some(OptionValue::Switched(switch));
        }
    }
    None
}

/// A setting's name as a message may show it: short, and made of plain name characters only, so
/// it reads as a name in every output format. None for any other text.
fn shown_name(name: &str) -> Option<String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '$');
    (!name.is_empty() && name.chars().count() <= SHOWN_NAME_CHARS && name.chars().all(plain))
        .then(|| name.to_string())
}

/// The path of a file as a message may show it, under the same rule: short, and made of the
/// plain characters of file names. Repository text.
fn shown_path(path: &str) -> Option<&str> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-./$@+()[]".contains(c);
    let shown =
        !path.is_empty() && path.chars().count() <= SHOWN_PATH_CHARS && path.chars().all(plain);
    shown.then_some(path)
}

impl OptionValue {
    /// The sentence for the message, in which `{setting}` stands for the settings.
    pub(crate) fn note(&self, option: &str) -> String {
        match self {
            OptionValue::ByDefault(_) => {
                format!("The {option} is off here unless {{setting}} turns it on.")
            }
            OptionValue::OutsideProduction(_) => {
                format!(
                    "The {option} is on here in production, and off while {{setting}} is not set."
                )
            }
            OptionValue::Switched(_) => format!(
                "The {option} can be off here: that is up to {{setting}}, whose value HunterKai \
                 does not know."
            ),
        }
    }
}

impl Switch {
    /// Switched on by these settings, and by nothing the scan shows.
    pub(crate) fn by(settings: SettingNames) -> Switch {
        Switch {
            settings,
            others: Vec::new(),
            constants: Vec::new(),
            elsewhere: Elsewhere::default(),
            questions: Vec::new(),
        }
    }

    /// Held back by nothing but what the callers of functions in other files do not show. One of
    /// them that passes something from outside undoes it, and so does a class that may be a
    /// package's, whose code calls the function.
    pub(crate) fn by_callers(questions: Vec<SettingQuestion>, others: OtherFiles<'_>) -> Switch {
        let settings = SettingNames {
            named: Vec::new(),
            number: 0,
        };
        let is_sent = |q: &SettingQuestion| {
            let answers = others.answers.iter().filter(|a| a.question == *q);
            let values: Vec<&SettingValue> = answers.map(|a| &a.value).collect();
            // Two files may be one module (`members.ts` next to the `members.js` built from it): a
            // call of the module that asks is one of the function, whatever the other defines.
            let defines = |module: &Module| {
                let mut values = values.iter();
                !q.home.modules.contains(module)
                    && values.any(|v| matches!(v, SettingValue::Defined(m) if m == module))
            };
            let sent = values.iter().any(|v| match v {
                SettingValue::Unread | SettingValue::Sent(None) => true,
                SettingValue::Sent(Some(module)) => !defines(module),
                _ => false,
            });
            let is_known = |base: &BaseClass| {
                let mut values = values.iter();
                base.in_project
                    || values.any(|v| match v {
                        SettingValue::Base(m) => base.modules.iter().any(|b| b.is_file(m)),
                        _ => false,
                    })
            };
            let bases = match &q.given_in {
                GivenIn::Token(t) => t.bases.as_slice(),
                _ => &[],
            };
            sent || !bases.iter().all(is_known)
        };
        let tied = questions.iter().any(is_sent).then_some(Shown::Origin);
        Switch {
            elsewhere: Elsewhere { tied, named: None },
            questions,
            ..Switch::by(settings)
        }
    }

    /// The sentence about a value that another file gives under the setting's name, for the
    /// message of a match that is held all the same.
    pub(crate) fn named_elsewhere(&self) -> Option<String> {
        self.elsewhere.named.as_ref().map(NamedElsewhere::note)
    }

    /// Were the answers to one of the questions not read in full?
    pub(crate) fn is_unread(&self, answers: &[SettingAnswer]) -> bool {
        answers
            .iter()
            .any(|a| a.value == SettingValue::Unread && self.questions.contains(&a.question))
    }

    /// Does the code itself switch the match on: a constant here, or another file?
    pub(crate) fn is_undone(&self) -> bool {
        !self.constants.is_empty() || self.elsewhere.tied.is_some()
    }
}

impl NamedElsewhere {
    fn note(&self) -> String {
        let place = self.place.as_ref().and_then(|p| {
            let path = shown_path(&p.path)?;
            Some(format!("{path}, line {}, gives", p.line))
        });
        let place = place.unwrap_or_else(|| "Another file of the scan gives".to_string());
        let value = match self.shown {
            Shown::Value => "a value that would switch this on",
            Shown::Origin => "a value that is worked out or comes from a request",
        };
        format!(
            "{place} something of that name {value}, but HunterKai found nothing but the name \
             that ties the two."
        )
    }
}

impl SettingNames {
    fn of(settings: &[Setting<'_>]) -> SettingNames {
        let named = settings.iter().take(NAMED_SETTINGS).map(|s| NamedSetting {
            name: shown_name(&s.name),
            at: s.at,
            parameter: s.parameter.is_some(),
        });
        SettingNames {
            named: named.collect(),
            number: settings.len(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.named.is_empty()
    }

    /// The settings in words, for the message; `line` gives the line of a position.
    pub(crate) fn describe(&self, line: impl Fn(usize) -> u32) -> String {
        let one = |s: &NamedSetting| {
            let what = if s.parameter { "parameter" } else { "setting" };
            match &s.name {
                Some(name) => format!("the {what} `{name}` (line {})", line(s.at)),
                None => format!("the {what} read on line {}", line(s.at)),
            }
        };
        let mut words: Vec<String> = self.named.iter().map(one).collect();
        if self.number > words.len() {
            words.push(format!(
                "another of the {} settings read there",
                self.number
            ));
        }
        words.join(" or ")
    }
}

/// What the scanned code shows about a held hit that makes it present all the same.
enum Undone {
    /// A value that switches the misuse on, or may do so, stands here.
    Here(usize, Shown),
    /// Another file gives such a value.
    Elsewhere(Shown),
    /// The code that runs when the setting is off has the same problem.
    EitherWay,
}

/// Leave a held hit misuse present after all when the code itself switches it on: a constant
/// that turns the setting on, here or in another file, or a hit of the same problem (`problem`
/// of a rule: its fix note) in the code that runs when the setting is off. A constant that is
/// itself a hit of the problem is judged on its own.
pub(crate) fn settle<'r>(hits: &mut [Hit], problem: impl Fn(usize) -> Option<&'r str>) {
    let inside = |inner: &Range<usize>, outer: &Range<usize>| {
        outer.start <= inner.start && inner.end <= outer.end
    };
    // Each pass frees at least one hit, so there are at most as many passes as held hits.
    loop {
        let mut freed = Vec::new();
        for (i, h) in hits.iter().enumerate() {
            let Some(switch) = h.held.as_ref().and_then(|held| held.switch.as_ref()) else {
                continue;
            };
            let same = |o: &&Hit| problem(o.rule) == problem(h.rule);
            let constant = switch
                .constants
                .iter()
                .filter(|(c, _)| !hits.iter().filter(same).any(|o| inside(c, &o.range)))
                .min_by_key(|(c, shown)| (*shown, c.start));
            // Off in the other branch too: by default, or because that branch is the one the
            // same condition leads to when it leaves this one.
            let mut same_problem = hits.iter().filter(same);
            let insecure_too = same_problem.any(|o| {
                switch.others.iter().any(|other| inside(&o.range, other))
                    && o.held.as_ref().is_none_or(|held| {
                        held.switch
                            .as_ref()
                            .is_some_and(|s| s.others.iter().any(|other| inside(&h.range, other)))
                    })
            });
            if let Some((c, shown)) = constant {
                freed.push((i, Undone::Here(c.start, *shown)));
            } else if let Some(shown) = switch.elsewhere.tied {
                freed.push((i, Undone::Elsewhere(shown)));
            } else if insecure_too {
                freed.push((i, Undone::EitherWay));
            }
        }
        if freed.is_empty() {
            return;
        }
        for (i, undone) in freed {
            if let Some(h) = hits.get_mut(i) {
                let Some(switch) = h.held.take().and_then(|held| held.switch) else {
                    continue;
                };
                // What stands behind a class of another module is not known until that file has
                // said so: the finding is held again when it does.
                if matches!(undone, Undone::Elsewhere(_)) {
                    h.asked = switch.questions;
                }
                h.present = undone.reason(switch.settings);
            }
        }
    }
}

impl Undone {
    /// What the message says about the settings the hit depends on.
    fn reason(self, settings: SettingNames) -> Option<PresentBySetting> {
        // In this file the setting, or the function that takes it, may be known at the value by
        // its name only. Another file has more to go by.
        let (who, value, shown) = match self {
            Undone::Here(at, shown) => ("going by the names, line {line}", Some(at), shown),
            Undone::Elsewhere(shown) => ("another file of the scan", None, shown),
            // Whatever the setting says, the rule's message is true.
            Undone::EitherWay => return None,
        };
        let so = match shown {
            Shown::Value => "makes it apply",
            Shown::Origin => "is worked out or comes from a request, so it may apply",
        };
        (!settings.is_empty()).then(|| PresentBySetting {
            note: format!(
                "Whether this applies depends on {{setting}}; {who} gives it a value that {so}."
            ),
            settings,
            value,
        })
    }
}

/// The call or `new` expression whose arguments hold `site` (or `site` itself).
fn call_around<'t>(w: &mut Walk<'_, 't>, site: Node<'t>) -> Option<Node<'t>> {
    let mut cur = site;
    for _ in 0..MAX_CALL_CLIMB {
        match cur.kind() {
            "call" | "call_expression" | "new_expression" => return Some(cur),
            "pair"
            | "object"
            | "dictionary"
            | "arguments"
            | "argument_list"
            | "keyword_argument"
            | "parenthesized_expression" => cur = w.parent(cur)?,
            _ => return None,
        }
    }
    w.hit_bound();
    None
}

#[cfg(test)]
mod tests;
