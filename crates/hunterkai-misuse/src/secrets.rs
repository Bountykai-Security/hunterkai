//! Secret values: the shared filters that tell a real secret from a placeholder, and the
//! known-format scan over raw file bytes.
//!
//! A secret's raw value never leaves this crate: findings carry a [`MaskedSecret`] (prefix,
//! length, hash) and the byte range of the value, which the snippet renderer masks.

use std::collections::HashSet;
use std::ops::Range;

use globset::GlobSet;
use hunterkai_core::BlockingCause;
use hunterkai_core::record::MaskedSecret;

use crate::catalog::catalog;
use crate::lazy_regex::Regex;
use crate::names::{MAX_NAME, key_ends_in_name, normalize_name, same_name};
use crate::predicates::NameTest;
use crate::seeds;
use crate::settings::Configuration;
use crate::text::SecretRange;
use crate::unspaced::{self, Unspaced};

/// Longest value treated as one secret (a PEM private key fits).
const DEFAULT_MAX_LENGTH: usize = 16 * 1024;

/// Most placeholders read inside one another (`{env:A:{env:B:default}}`); a value inside more of
/// them counts as a secret.
const MAX_PLACEHOLDERS: usize = 4;

/// Filters shared by every secret rule (from `secret_values` in `rules/secrets.yaml`).
pub(crate) struct SecretFilter {
    pub placeholders: Vec<Regex>,
    /// Texts that somebody was meant to replace; see [`SecretFilter::published_example`].
    pub examples: Vec<ExampleTexts>,
    /// Files in which such a text is in its place.
    pub example_places: Option<ExamplePlaces>,
    /// Words that mark a documentation example (`EXAMPLE`); see [`Check::markers`].
    pub markers: Vec<Regex>,
    pub min_length: usize,
    pub max_length: usize,
    pub min_distinct: usize,
    pub not_matches: Vec<Regex>,
    /// Example credentials from vendors' own documentation; see [`DocumentedExample`].
    pub documented: Vec<DocumentedExample>,
    /// Words that name a mode, not a secret; see [`Check::modes`].
    pub mode_words: Vec<Regex>,
    /// A run of letters of the scripts that are written without spaces; see
    /// [`SecretFilter::unspaced`].
    pub unspaced: Option<Regex>,
}

/// Texts that guides and templates put in the place of a secret, and the names under which one of
/// them is reported.
pub(crate) struct ExampleTexts {
    pub values: Vec<Regex>,
    pub names: Vec<NameTest>,
    /// Templates, by the ending of their name.
    pub not_in: Option<GlobSet>,
    /// The finding is held at Plausible: the names do not say who makes the secret up.
    pub cause: Option<BlockingCause>,
    /// The sentence that says so in a finding.
    pub note: String,
}

/// Files, objects and classes in which a text that somebody was meant to replace is in its place,
/// beside the files that the engine knows as being for development and tests. A program may read one
/// of them all the same.
pub(crate) struct ExamplePlaces {
    pub files: GlobSet,
    /// Names of the objects and classes (normalised).
    pub names: Regex,
    /// Keys that hold the entries of a file and say nothing about them (normalised).
    pub holders: Option<Regex>,
    pub cause: BlockingCause,
    pub note: String,
}

/// The names around a value.
#[derive(Default)]
pub(crate) struct Around {
    /// Those of the objects, sections and keys it stands in, the innermost first.
    pub keys: Vec<String>,
    /// Those of the class it stands in.
    pub classes: Vec<String>,
}

/// A text that somebody was meant to replace, under the name of a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PublishedExample<'f> {
    /// Given when the finding is held at Plausible.
    pub cause: Option<BlockingCause>,
    /// The sentence that a finding begins with.
    pub note: &'f str,
}

/// An example credential a vendor publishes in its own documentation.
pub(crate) struct DocumentedExample {
    /// The example's random part, without the suffix that marks it as an example.
    pub body: String,
    /// The vendor's credential names (matched against the normalised name). None: any name.
    pub names: Option<Regex>,
}

impl ExampleTexts {
    fn holds(&self, value: &str) -> bool {
        self.values.iter().any(|r| r.is_match(value))
    }
}

impl DocumentedExample {
    /// Is `value`, held under `name`, this example? It is when the value holds the body and
    /// the entry names no credential, or the value's name is one of the vendor's own. The
    /// same random part under another name (a session secret set to it) is a value someone
    /// chose and is reported.
    fn covers(&self, value: &str, name: Option<&str>) -> bool {
        value.contains(&self.body)
            && match &self.names {
                None => true,
                Some(re) => name.is_some_and(|n| re.is_match(&normalize_name(n))),
            }
    }
}

impl Default for SecretFilter {
    fn default() -> Self {
        SecretFilter {
            placeholders: Vec::new(),
            examples: Vec::new(),
            example_places: None,
            markers: Vec::new(),
            documented: Vec::new(),
            mode_words: Vec::new(),
            min_length: 1,
            max_length: DEFAULT_MAX_LENGTH,
            min_distinct: 1,
            not_matches: Vec::new(),
            unspaced: None,
        }
    }
}

/// Which filters [`SecretFilter::accept`] applies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Check {
    /// Skip placeholders (`<...>`, `${...}`) and texts that somebody was meant to replace
    /// (`changeme`).
    pub placeholders: bool,
    /// Skip values marked as documentation examples (`EXAMPLE`). Known-format rules read
    /// documentation too, where such values are common; a literal secret in production code is
    /// reported whatever it says.
    pub markers: bool,
    /// Apply the filters for secrets found by name only.
    pub generic: bool,
    /// Skip words that name a mode (`true`, `bearer`, `no-auth`), as [`Check::generic`] does: a
    /// value compared with a credential name skips the other generic filters, which judge its
    /// shape, but a mode switch is no credential.
    pub modes: bool,
}

/// The default that `value` gives for a value held elsewhere, if `placeholder` matches it: the
/// pattern's group `default`, without its quotes.
fn filled_in<'v>(placeholder: &Regex, value: &'v str) -> Option<Option<&'v str>> {
    if !placeholder.is_match(value) {
        return None;
    }
    if !placeholder
        .capture_names()
        .flatten()
        .any(|n| n == "default")
    {
        return Some(None);
    }
    let default = placeholder.captures(value)?.name("default");
    Some(default.map(|d| d.as_str().trim_matches(['"', '\'', ' '])))
}

impl SecretFilter {
    /// Is `value` a secret worth reporting?
    ///
    /// * always: not empty and at most [`DEFAULT_MAX_LENGTH`] characters (a whole private key
    ///   fits; a known format's own regex bounds its length);
    /// * [`Check::placeholders`]: matches none of the placeholder patterns, except where the
    ///   placeholder holds a default that is a secret itself (`{env:NAME:default}`), and is no
    ///   text that somebody was meant to replace ([`SecretFilter::published_example`] knows the
    ///   names under which one is a secret all the same);
    /// * always: is not a vendor's documented example credential under that vendor's own
    ///   credential name (see [`DocumentedExample`]);
    /// * [`Check::markers`]: matches none of the documentation markers;
    /// * [`Check::modes`], and [`Check::generic`]: is no word that names a mode;
    /// * [`Check::generic`] (secrets found by name only): within the generic length range,
    ///   varied enough, not a reference or label, not equal to its own name
    ///   (`API_KEY = "API_KEY"`), and not a dotted key of words that ends in it
    ///   (`repeatedPassphrase: "form.sign-up.repeated-passphrase"`).
    pub(crate) fn accept(&self, value: &str, check: Check, name: Option<&str>) -> bool {
        self.accept_within(value, check, name, 0)
    }

    /// [`SecretFilter::accept`] for a value inside `levels` placeholders.
    fn accept_within(&self, value: &str, check: Check, name: Option<&str>, levels: usize) -> bool {
        let len = value.chars().count();
        if len == 0 || len > DEFAULT_MAX_LENGTH {
            return false;
        }
        if self.documented.iter().any(|d| d.covers(value, name)) {
            return false;
        }
        if check.placeholders
            && let Some(filled) = self.placeholders.iter().find_map(|r| filled_in(r, value))
        {
            // A default in the place of a value is judged like the value. A single word in lower
            // case there is a mode or a name.
            return filled.is_some_and(|default| {
                default.contains(|c: char| !c.is_ascii_lowercase())
                    && (levels >= MAX_PLACEHOLDERS
                        || self.accept_within(default, check, name, levels + 1))
            });
        }
        if check.placeholders && self.examples.iter().any(|e| e.holds(value)) {
            return false;
        }
        if check.markers && self.markers.iter().any(|r| r.is_match(value)) {
            return false;
        }
        if (check.modes || check.generic) && self.mode_words.iter().any(|r| r.is_match(value)) {
            return false;
        }
        if check.generic {
            if len < self.min_length || len > self.max_length {
                return false;
            }
            let distinct: HashSet<char> = value.chars().take(4096).collect();
            if distinct.len() < self.min_distinct {
                return false;
            }
            if self.not_matches.iter().any(|r| r.is_match(value)) {
                return false;
            }
            if name.is_some_and(|n| same_name(n, value) || key_ends_in_name(n, value)) {
                return false;
            }
        }
        true
    }

    /// What to say of a value that somebody was meant to replace, held under the name of a secret in
    /// the file at `path`: the key that an application signs with is whatever stands there. None for
    /// every other value, for one that only repeats its name, under the name of what a service hands
    /// out, and in a template.
    ///
    /// `around` gives the names around the value, which say whose secret it is as well: the
    /// `password` of `smtp` is what a mail server asks for. It is only asked for such a text.
    pub(crate) fn published_example(
        &self,
        path: &str,
        value: &str,
        name: Option<&str>,
        around: impl FnOnce() -> Around,
    ) -> Option<PublishedExample<'_>> {
        let name = name.filter(|n| !same_name(n, value))?;
        let is_text = value.chars().count() > self.max_length
            || value.contains(char::is_whitespace)
            || self.placeholders.iter().any(|r| r.is_match(value));
        if is_text {
            return None;
        }
        let find = |name: &str, held: bool| {
            self.examples.iter().find(|e| {
                (e.cause.is_some() || !held)
                    && e.holds(value)
                    && e.names.iter().any(|t| t.test(&[name]))
                    && !e.not_in.as_ref().is_some_and(|files| files.is_match(path))
            })
        };
        let group = |name: &str| find(name, false);
        let own = group(name)?;
        let around = around();
        let configuration = catalog().configuration.as_ref();
        let parents = self.parents_of(name, &around.keys, configuration);
        // The group of a name that says that the program makes the secret up. A text that asks for a
        // login (`your-password`) is held under the word alone, and an account does not say where
        // the login is: with the name of a service before it, it is held again.
        let certain = |name: &str| {
            let is_certain = |name: &str| group(name).filter(|g| g.cause.is_none());
            let found = is_certain(name)?;
            let says_where = || is_certain(&format!("elsewhere_{name}")).is_some();
            Some(if own.cause.is_none() || says_where() {
                found
            } else {
                own
            })
        };
        let found = match parents.first() {
            None => self.of_its_owner(name, own, group).unwrap_or(own),
            Some(nearest) => {
                // The nearest object says whose the secret is, as the entry itself does.
                let unclear = group(&format!("{nearest}_{name}"))?;
                // The name as somebody would write it without the objects.
                let whole = parents.iter().rfold(String::new(), |all, p| all + p + "_") + name;
                // An entry of `users` belongs to one user.
                let forms = [nearest, nearest.strip_suffix('s').unwrap_or(nearest)];
                let near = |key: &str| forms.iter().find_map(|p| certain(&format!("{p}_{key}")));
                // What holds one secret of the program (`auth_secret`) holds its others as well.
                let is_own = || near("secret").or_else(|| near("password")).is_some();
                if group(&whole).is_none() {
                    // Only an object further out names a service. The program can be about that
                    // itself: `mail.admin` may be the first account of a mail server.
                    find(name, true).unwrap_or(own)
                } else {
                    certain(&whole)
                        .or_else(|| near(name))
                        .or_else(|| is_own().then_some(own))
                        .or_else(|| self.of_its_owner(name, own, group))
                        .unwrap_or(unclear)
                }
            }
        };
        if let Some(places) = &self.example_places {
            let is_named = |name: &String| places.names.is_match(&normalize_name(name));
            // `config/production.local.yaml` holds what production works with on one machine.
            let is_production = |part: &str| {
                let places = configuration.map(|c| &c.production_places);
                places.is_some_and(|r| r.is_match(&normalize_name(part)))
            };
            let mut words = path.rsplit('/').next().unwrap_or(path).split('.');
            if places.files.is_match(path)
                || seeds::is_working_file(path)
                || (seeds::is_for_development(path) && !words.any(is_production))
                || around.keys.iter().chain(&around.classes).any(is_named)
            {
                return Some(PublishedExample {
                    cause: Some(places.cause),
                    note: &places.note,
                });
            }
        }
        Some(PublishedExample {
            cause: found.cause,
            note: &found.note,
        })
    }

    /// The group of a name whose word before the kind of secret says who has it: an account that the
    /// program makes, or the framework it is built on (`first_admin_password`, `flask_secret`). Such
    /// an owner has a password of its own. Other words say only what the secret is for
    /// (`signing_secret`).
    ///
    /// `own` is the group of the whole name. Where that says nothing certain, a text that asks for a
    /// login (`your-password`) stays unclear: the account may be one that somebody has elsewhere.
    fn of_its_owner<'f>(
        &'f self,
        name: &str,
        own: &'f ExampleTexts,
        group: impl Fn(&str) -> Option<&'f ExampleTexts>,
    ) -> Option<&'f ExampleTexts> {
        let name = normalize_name(name);
        let is_certain = |name: &str| group(name).is_some_and(|g| g.cause.is_none());
        name.match_indices('_').find_map(|(i, _)| {
            let (before, kind) = (name.get(..i)?, name.get(i + 1..)?);
            let owner = before.rsplit('_').next()?;
            let has_password = is_certain(&format!("{owner}_password"));
            if self.only_holds(owner) || !has_password {
                None
            } else if own.cause.is_none() {
                group(kind).map(|_| own)
            } else if is_certain(kind) {
                group(&format!("{owner}_{kind}"))
            } else {
                None
            }
        })
    }

    /// Is this the name of an object that holds entries and says nothing about them?
    fn only_holds(&self, key: &str) -> bool {
        let holders = self
            .example_places
            .as_ref()
            .and_then(|p| p.holders.as_ref());
        holders.is_some_and(|r| r.is_match(key))
    }

    /// The names around an entry that say something about it, the innermost first and as many as a
    /// name can hold. One with dots stands for several (`[mail.admin]`). `settings`, `env` and
    /// `production` say where the entry counts and not whose it is, and the name of an environment
    /// variable is written whole.
    fn parents_of(
        &self,
        name: &str,
        keys: &[String],
        configuration: Option<&Configuration>,
    ) -> Vec<String> {
        let is_variable = name.contains('_') && !name.contains(char::is_lowercase);
        if is_variable {
            return Vec::new();
        }
        let mut room = MAX_NAME.saturating_sub(name.len());
        let mut out = Vec::new();
        for key in keys.iter().flat_map(|key| key.rsplit('.')) {
            let key = normalize_name(key);
            if self.only_holds(&key)
                || configuration.is_some_and(|c| c.production_places.is_match(&key))
            {
                continue;
            }
            let rest = match configuration {
                Some(c) => c.objects.replace_all(&key, "").into_owned(),
                None => key,
            };
            if rest.is_empty() {
                continue;
            }
            if rest.len() >= room {
                break;
            }
            room -= rest.len() + 1;
            out.push(rest);
        }
        out
    }

    /// What `value` reads as when it holds letters of a script that is written without spaces
    /// (`crate::unspaced`).
    pub(crate) fn unspaced(&self, value: &str) -> Option<Unspaced> {
        unspaced::read(self.unspaced.as_ref()?, value)
    }

    /// The masked form of an accepted value at `range`.
    pub(crate) fn mask(value: &str, range: Range<usize>) -> SecretRange {
        SecretRange {
            range,
            masked: MaskedSecret::new(value),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(glob: &str) -> GlobSet {
        let mut set = globset::GlobSetBuilder::new();
        set.add(globset::Glob::new(glob).unwrap());
        set.build().unwrap()
    }

    /// Names of what a program makes up itself: the secret of its sessions, also with other words
    /// before it, and the password of an account.
    const OWN: &str = "^(([a-z]+_)*session_secret|app_secret|(admin_)?(password|passphrase))$";
    /// Names that say nothing certain.
    const UNCLEAR: &str = "(^|_)(secret|password|passphrase)$";

    /// `replace-me`, in every file but the templates.
    fn group(name: &str, cause: Option<BlockingCause>) -> ExampleTexts {
        ExampleTexts {
            values: vec![Regex::new("(?i)replace-me").unwrap()],
            names: vec![NameTest {
                matches: Some(Regex::new(name).unwrap()),
                matches_first: None,
                not_matches: Some(Regex::new("(^|_)client(_|$)").unwrap()),
            }],
            not_in: Some(files("**/*.sample.*")),
            cause,
            note: format!("Accepted by {name}."),
        }
    }

    fn filter() -> SecretFilter {
        SecretFilter {
            placeholders: vec![
                Regex::new("(?i)^(?:undefined|changeme)$").unwrap(),
                Regex::new("(?i)changeme|your[-_]?api[-_]?key|^x+$").unwrap(),
                Regex::new(r"^\$\{.*\}$").unwrap(),
            ],
            markers: vec![Regex::new("(?i)example").unwrap()],
            min_length: 6,
            max_length: 100,
            min_distinct: 4,
            not_matches: vec![Regex::new(r"\s").unwrap()],
            mode_words: vec![Regex::new("(?i)^(true|required|no-auth)$").unwrap()],
            examples: vec![
                group(OWN, None),
                group(UNCLEAR, Some(BlockingCause::AssumedSafeUse)),
            ],
            unspaced: None,
            example_places: Some(ExamplePlaces {
                files: files("**/*-sample.*"),
                names: Regex::new("^(development|testing_config)$").unwrap(),
                holders: Some(Regex::new("^entries$").unwrap()),
                cause: BlockingCause::AssumedSafeUse,
                note: "In its place.".to_string(),
            }),
            documented: vec![
                DocumentedExample {
                    body: "VNDR7Q4ZK2MW".to_string(),
                    names: Some(Regex::new(r"(^|_)vendor_access_key$").unwrap()),
                },
                DocumentedExample {
                    body: "q8Lr2Vx7Tn4Wb6Zc".to_string(),
                    names: None,
                },
            ],
        }
    }

    const KNOWN: Check = Check {
        placeholders: true,
        markers: true,
        generic: false,
        modes: false,
    };
    const NAMED: Check = Check {
        placeholders: true,
        markers: false,
        generic: true,
        modes: true,
    };

    #[test]
    fn a_text_to_replace_is_a_secret_under_the_name_of_an_own_key() {
        let f = filter();
        let found = |path: &str, value: &str, name: &str| {
            let example = f.published_example(path, value, Some(name), Around::default)?;
            Some((example.cause, example.note))
        };
        // No filter takes the text for a secret by itself.
        assert!(!f.accept("Replace-Me-2", NAMED, Some("app_secret")));
        let note = format!("Accepted by {OWN}.");
        let certain = Some((None, note.as_str()));
        assert_eq!(found("desk/app.py", "Replace-Me-2", "APP_SECRET"), certain);
        assert_eq!(found("desk/app.py", "replace-me", "sessionSecret"), certain);
        // An account has a password of its own, whatever the words before it say.
        let account = "FIRST_ADMIN_PASSWORD";
        assert_eq!(found("desk/app.py", "replace-me", account), certain);
        // The first group that holds the value under the name decides.
        for name in ["LANTERN_SECRET", "FIRST_APP_PASSWORD"] {
            let unclear = found("desk/app.py", "replace-me", name);
            let cause = unclear.and_then(|(cause, _)| cause);
            assert_eq!(cause, Some(BlockingCause::AssumedSafeUse), "{name}");
        }
        for (path, value, name) in [
            // What a service hands out, another value, a text to read, a reference.
            ("desk/app.py", "replace-me", "CLIENT_SECRET"),
            ("desk/app.py", "s3cr3t-Value-91", "APP_SECRET"),
            ("desk/app.py", "replace-me with your own", "APP_SECRET"),
            ("desk/app.py", "${replace-me}", "APP_SECRET"),
            // A template.
            ("deploy/desk.sample.ini", "replace-me", "APP_SECRET"),
        ] {
            assert_eq!(found(path, value, name), None, "{path}: {name}={value}");
        }
        assert!(
            f.published_example("desk/app.py", "replace-me", None, Around::default)
                .is_none()
        );
    }

    #[test]
    fn the_names_around_an_entry_are_a_part_of_its_name() {
        let f = filter();
        let found = |path: &str, keys: &[&str], name: &str| {
            let keys = keys.iter().map(ToString::to_string).collect();
            let around = || Around {
                keys,
                classes: Vec::new(),
            };
            f.published_example(path, "replace-me", Some(name), around)
                .map(|example| example.note)
        };
        let notes = [OWN, UNCLEAR].map(|names| format!("Accepted by {names}."));
        let [certain, unclear] = notes.each_ref().map(|note| Some(note.as_str()));
        // The innermost name comes first.
        for (keys, name, expected) in [
            (&[][..], "secret", unclear),
            (&["session"], "secret", certain),
            (&["session", "desk"], "secret", certain),
            (&["sessions"], "secret", certain),
            (&["desk", "session"], "secret", unclear),
            (&["desk"], "app-secret", unclear),
            // The other secrets of what holds one of the program's own.
            (&[], "passphrase", certain),
            (&["session", "desk"], "passphrase", certain),
            (&["desk"], "passphrase", unclear),
            // Its own name says who has it, and more than what it is for.
            (&["desk"], "admin_password", certain),
            (&["desk", "tower"], "firstAdminPassword", certain),
            (&["client"], "admin_password", None),
            // Names that say where the entry counts, and not whose it is.
            (
                &["entries", "production", "settings"],
                "app_secret",
                certain,
            ),
            (&["session_settings", "env"], "secret", certain),
            // A service in the nearest object, and one further out only.
            (&["client"], "secret", None),
            (&["client_config", "app"], "secret", None),
            (&["app", "client"], "secret", unclear),
            (&["admin", "client"], "password", unclear),
            (&["client.admin"], "password", unclear),
            // The name of an environment variable is written whole.
            (&["desk", "client"], "APP_SECRET", certain),
            // Named for development, or with a word that may say something else.
            (&["session", "development"], "secret", Some("In its place.")),
            (&["session", "test"], "secret", certain),
        ] {
            assert_eq!(
                found("desk/app.yaml", keys, name),
                expected,
                "{keys:?} {name}"
            );
        }
        // Names that are longer than any name read are left out.
        let long = "desk".repeat(40);
        let keys = ["session", &long];
        assert_eq!(found("desk/app.yaml", &keys, "secret"), certain);
    }

    #[test]
    fn an_example_is_held_where_it_is_in_its_place() {
        let f = filter();
        let classes = |name: &str| {
            let classes = vec![name.to_string()];
            move || Around {
                keys: Vec::new(),
                classes,
            }
        };
        let cause = |path: &str, class: &str| {
            f.published_example(path, "replace-me", Some("APP_SECRET"), classes(class))
                .map(|example| example.cause)
        };
        let held = Some(Some(BlockingCause::AssumedSafeUse));
        for (path, class) in [
            ("deploy/desk-sample.ini", ""),
            (".env.development", ""),
            ("dev/desk.env", ""),
            ("README.md", ""),
            ("desk/config.py", "TestingConfig"),
        ] {
            assert_eq!(cause(path, class), held, "{path} {class}");
        }
        for (path, class) in [
            ("deploy/desk.env", ""),
            ("desk/tester.py", ""),
            ("desk/config.py", "Config"),
            // Production on one machine, and the accounts that a program keeps itself.
            ("config/production.local.yaml", ""),
            (".env.production.local", ""),
            ("desk/config.py", "LocalSignInSettings"),
        ] {
            assert_eq!(cause(path, class), Some(None), "{path} {class}");
        }
        // A file for development holds what a service hands out as little as any other.
        let name = Some("CLIENT_SECRET");
        let found = f.published_example(".env.development", "replace-me", name, Around::default);
        assert_eq!(found, None);
    }

    #[test]
    fn placeholders_and_generic_filters() {
        let f = filter();
        assert!(f.accept("s3cr3t-Value-91", NAMED, Some("api_key")));
        assert!(!f.accept("", Check::default(), None));
        assert!(!f.accept("${DB_PASSWORD}", NAMED, None));
        assert!(!f.accept("abc", NAMED, None));
        assert!(!f.accept("aaaaaaaaaa", NAMED, None));
        assert!(!f.accept("Enter your password", NAMED, None));
        assert!(!f.accept("API_KEY", NAMED, Some("apiKey")));
        // A dotted key of words that ends in the value's name labels a field; under another
        // name, or with a generated part, it may be a secret.
        let label = "form.sign-up.repeated-passphrase";
        assert!(!f.accept(label, NAMED, Some("repeatedPassphrase")));
        assert!(f.accept(label, NAMED, Some("passphrase")));
        assert!(f.accept(label, NAMED, None));
        assert!(f.accept(
            "a91f3c.repeated-passphrase",
            NAMED,
            Some("repeatedPassphrase")
        ));
        // Known-format secrets skip the generic filters, including the generic length range:
        // a private key is far longer than any name-based secret.
        assert!(f.accept("abc", KNOWN, None));
        let long = "Zq9".repeat(400);
        assert!(f.accept(&long, KNOWN, None));
        assert!(!f.accept(&long, NAMED, None));
        assert!(!f.accept(&"z".repeat(DEFAULT_MAX_LENGTH + 1), Check::default(), None));
    }

    #[test]
    fn compared_values_skip_the_shape_filters_but_not_placeholders() {
        let f = filter();
        // The check a literal compared with a credential name gets.
        let compared = Check {
            placeholders: true,
            modes: true,
            ..Check::default()
        };
        // A literal a credential is compared with counts whatever its shape: spaces or a short
        // value.
        assert!(f.accept("Night Shift Harbor", compared, Some("password")));
        assert!(f.accept("abc", compared, Some("password")));
        assert!(!f.accept("Night Shift Harbor", NAMED, Some("password")));
        // A placeholder, reference or template is the unconfigured value the code rejects.
        assert!(!f.accept("undefined", compared, Some("password")));
        assert!(!f.accept("ChangeMe", compared, Some("password")));
        assert!(!f.accept("changeme-now", compared, Some("password")));
        assert!(!f.accept("YOUR_API_KEY_HERE", compared, Some("api_key")));
        assert!(!f.accept("${API_KEY}", compared, Some("api_key")));
        assert!(f.accept("undefined", Check::default(), None));
        // A flag, or a word for having no credential, is a mode the code tests for.
        assert!(!f.accept("true", compared, Some("require_password")));
        assert!(!f.accept("No-Auth", compared, Some("auth_token")));
        assert!(!f.accept("required", NAMED, Some("password")));
        assert!(f.accept("true-harbor", compared, Some("password")));
        assert!(f.accept("true", KNOWN, None));
    }

    #[test]
    fn documentation_markers_apply_only_when_asked() {
        let f = filter();
        // A known format in documentation: the documented example key is skipped.
        assert!(!f.accept("AKIAIOSFODNN7EXAMPLE", KNOWN, None));
        // A literal assigned to a secret name in production code is reported.
        assert!(f.accept("example-session-secret-9f8e", NAMED, Some("secret")));
        // Placeholders still apply to both.
        assert!(!f.accept("changeme-now", NAMED, Some("secret")));
        // A key block that opts out of every placeholder check.
        assert!(f.accept("EXAMPLEKEYMATERIAL", Check::default(), None));
    }

    #[test]
    fn documented_examples_are_skipped_under_their_vendor_names_only() {
        let f = filter();
        // The documented random part under the vendor's own credential name, in any style and
        // with any suffix, is the example copied from the documentation.
        for name in ["vendor_access_key", "VENDOR_ACCESS_KEY", "vendorAccessKey"] {
            assert!(
                !f.accept("VNDR7Q4ZK2MWEXAMPLE", NAMED, Some(name)),
                "{name}"
            );
            assert!(!f.accept("VNDR7Q4ZK2MWOTHER", KNOWN, Some(name)), "{name}");
        }
        // The same random part chosen as another secret is reported, and so is it in text,
        // where no name says which credential it is.
        assert!(f.accept("VNDR7Q4ZK2MW", NAMED, Some("session_signing_secret")));
        assert!(f.accept("VNDR7Q4ZK2MWEXAMPLE", NAMED, None));
        assert!(f.accept("VNDR7Q4ZK2MW", KNOWN, None));
        // A different random part under the vendor's name is a credential.
        assert!(f.accept("VNDR7Q4ZK2MXEXAMPLE", NAMED, Some("vendor_access_key")));
        // An entry without names applies everywhere.
        assert!(!f.accept("q8Lr2Vx7Tn4Wb6Zc", NAMED, Some("session_signing_secret")));
        assert!(!f.accept("q8Lr2Vx7Tn4Wb6Zc", KNOWN, None));
    }
}
