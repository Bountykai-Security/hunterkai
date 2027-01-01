//! What the files that start the application say about the settings it runs with.
//!
//! # The environment
//!
//! `STAGES[os.environ["SHOP_STAGE"]]` leaves it to whoever starts the program which class of
//! settings it gets. A Dockerfile of the repository that says `ENV SHOP_STAGE=development`, or a
//! Compose file or a `.env` file that does, starts it with the class for development, so what that
//! class holds opens the application that others reach.
//!
//! A file says nothing about it when it is there for development or tests itself, or when somebody
//! has to copy it and fill it in (`.env.example`). A variable that no Python code speaks of belongs
//! to another program (`NODE_ENV` of the pages beside it). And where one of the files starts the
//! application for production, the others are for whoever works on it.
//!
//! # The project
//!
//! A unit file of systemd keeps what it starts running on a server. One that runs the command line
//! of a project (`ExecStart=python manage.py runserver`) runs it with the settings that the command
//! line names itself. And a script that puts the name of a server module together
//! (`gunicorn "$PROJECT.wsgi"`) may start any project of the scan.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use super::project::{COMMENT_LINE, runs_command_line};
use super::{Source, Words, short_environment};
use crate::catalog::catalog;
use crate::lazy_regex::Regex;
use crate::names::normalize_name;
use crate::settings::{gives_environment, is_for_production, value_of, variables_of};

/// What the files that start the application say about its environment.
#[derive(Debug, Default)]
pub(super) struct Started {
    /// The variables that choose an environment, each with the ones for development it is given.
    development: BTreeMap<String, BTreeSet<String>>,
    /// Those that are given the word for production.
    production: BTreeSet<String>,
    /// One of the files is there for production.
    has_production: bool,
    /// The names in Python code that may be the name of such a variable.
    named: BTreeSet<String>,
    /// A unit file runs the command line of a project.
    pub(super) has_service: bool,
    /// A file starts a server module of a project whose name it puts together.
    pub(super) may_start_any: bool,
}

/// The end of the name of a unit file that describes a service
/// (<https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html>).
const SERVICE: &str = ".service";

/// A variable of a shell, and what stands behind it in the same name or path: `.wsgi` in
/// `$PROJECT.wsgi`, `_site/wsgi.py` in `${PROJECT}_site/wsgi.py`.
static BEHIND_VARIABLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::later(r"\$(?:\w+|\{[^}\s]*\})([\w./-]*)"));

/// A name in the text of a program.
static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::later(r"[A-Za-z_][A-Za-z0-9_]*"));

impl Started {
    /// Add what one file of the scan says.
    pub(super) fn add(&mut self, words: &Words<'_>, source: &Source<'_>) {
        let chooses = |name: &str| words.development.choosers.is_match(name);
        if source.is_python {
            let all: BTreeSet<&str> = WORD.find_iter(source.text).map(|w| w.as_str()).collect();
            let all = all.into_iter().map(normalize_name);
            self.named.extend(all.filter(|name| chooses(name)));
            return;
        }
        self.add_start(words, source);
        let file_name = normalize_name(source.path.rsplit('/').next().unwrap_or(source.path));
        if !gives_environment(source.path) || crate::is_for_development(source.path) {
            return;
        }
        self.has_production |= is_for_production(source.path);
        if words.development.templates.is_match(&file_name) {
            return;
        }
        let is_production = |value: &str| {
            let c = catalog().configuration.as_ref();
            c.is_some_and(|c| c.production_values.is_match(value))
        };
        for given in variables_of(source.path, source.text) {
            let name = normalize_name(&given.name);
            let Some(value) = value_of(&given.written).filter(|_| chooses(&name)) else {
                continue;
            };
            if words.is_for_development(value) {
                let word = normalize_name(value);
                let word = short_environment(&word).to_string();
                self.development.entry(name).or_default().insert(word);
            } else if is_production(value) {
                self.production.insert(name);
            }
        }
    }

    /// Add what a file says about the projects it starts.
    fn add_start(&mut self, words: &Words<'_>, source: &Source<'_>) {
        let servers = &words.development.server_modules;
        let is_service = source.path.ends_with(SERVICE);
        let speaks_of_server = servers.iter().any(|s| source.text.contains(s.as_str()));
        if !(is_service || speaks_of_server) || crate::is_for_development(source.path) {
            return;
        }
        let text = COMMENT_LINE.replace_all(source.text, "");
        self.has_service |= is_service && runs_command_line(words, &text);
        let is_server = |part: &str| servers.iter().any(|server| server == part);
        self.may_start_any |= BEHIND_VARIABLE
            .captures_iter(&text)
            .any(|found| found[1].split(['.', '/']).any(is_server));
    }

    /// The environments for development that the application starts with.
    pub(super) fn environments(&self) -> impl Iterator<Item = &String> {
        let is_known = |name: &String| self.named.contains(name);
        let is_apart = self.has_production || self.production.iter().any(is_known);
        let given = self.development.iter();
        given
            .filter(move |(name, _)| !is_apart && self.named.contains(*name))
            .flat_map(|(_, words)| words)
    }
}
