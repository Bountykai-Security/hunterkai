//! The values that the files beside the code give environment variables.
//!
//! `if os.environ.get("TLS_MODE") == "none"` turns the check off for whoever sets `TLS_MODE`. A
//! `.env` file, a Compose file or a Dockerfile of the repository that says `TLS_MODE=none` sets it
//! for everybody who starts the application as it is shipped, so it answers the questions about a
//! setting ([`SettingQuestion`]) as a module of settings does: for the variable itself, for a field
//! that a class takes from the environment, and for a member of a settings object by its name. For
//! a mode that a condition compares with a word (`"none"`), any variable that holds this word
//! counts, and so does a mode in the address that one holds (`?sslmode=no-verify`).
//!
//! What a file for development or tests says is left out, and so are a variable without a value
//! (`TLS_MODE=`), one that somebody has to give (`${TLS_MODE}`; of `${TLS_MODE:-none}` the default
//! counts), and what says which environment the code runs in: `NODE_ENV=development` in a template
//! is there to be changed.

use std::sync::LazyLock;

use regex::Regex;

use crate::catalog::catalog;
use crate::names::normalize_name;
use crate::settings::Configuration;
use crate::settings::elsewhere::{
    GivenIn, SettingAnswer, SettingQuestion, SettingQuestions, SettingValue, ValuePlace,
};
use crate::settings::start_files::variables_of;
use crate::settings::values::{Val, spelled_boolean};

/// Folders above a file that say what its variables are for: a service and an environment, in either
/// order (`production/api/`, `api/production/`).
const NAMED_FOLDERS: usize = 2;

/// A line that gives a variable a value: `NAME=value`, `export NAME=value`, `NAME: value`, and
/// both as an item of a list.
static GIVEN: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let line =
        r#"^\s*(?:-\s+)?["']?(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)["']?\s*(?:=|:\s)\s*(\S.*)$"#;
    Regex::new(line).ok()
});

/// A pair in a map or list that stands on one line (`environment: { NAME: value }`,
/// `["NAME=value"]`). What begins with `$` is a reference to a variable.
static IN_LINE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let pair = r#"(\$?)[{,\[]\s*["']?([A-Za-z_][A-Za-z0-9_]*)["']?\s*(?:=|:\s?)\s*("[^"]*"|'[^']*'|\$\{[^}]*\}|[^\s,{}\[\]"'][^,{}\[\]"']*)"#;
    Regex::new(pair).ok()
});

/// Is this a file that gives a program its environment variables, and not only for development or
/// tests?
pub fn gives_environment(path: &str) -> bool {
    let c = catalog().configuration.as_ref();
    c.is_some_and(|c| c.environment_files.is_match(path) && !is_named(c, path, true))
        && !crate::is_for_development(path)
}

/// Is it one that gives them for production only?
pub(crate) fn is_for_production(path: &str) -> bool {
    let c = catalog().configuration.as_ref();
    c.is_some_and(|c| c.environment_files.is_match(path) && is_named(c, path, false))
}

/// Do the names of the file and of the folders next above it speak of development (or of
/// production)?
fn is_named(c: &Configuration, path: &str, development: bool) -> bool {
    let places = if development {
        &c.development_places
    } else {
        &c.production_places
    };
    let mut parts = path.rsplit('/');
    let file = parts.next().unwrap_or(path);
    let folders = parts.take(NAMED_FOLDERS);
    file.split('.').chain(folders).any(|part| {
        let name = normalize_name(part);
        places.is_match(&name) || name.split('_').any(|word| places.is_match(word))
    })
}

/// The variables that a line gives a value, each with the value as it is written.
pub(super) fn given_by(line: &str) -> Vec<(String, String)> {
    if line.trim_start().starts_with('#') {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some(found) = GIVEN.as_ref().and_then(|g| g.captures(line))
        && !found[2].starts_with(['{', '['])
    {
        out.push((found[1].to_string(), found[2].to_string()));
    }
    // A map may go on from the line before.
    let continued = format!(",{line}");
    let pairs = IN_LINE.as_ref().into_iter();
    let pairs = pairs.flat_map(|p| p.captures_iter(&continued));
    let pairs = pairs.filter(|p| p[1].is_empty());
    out.extend(pairs.map(|p| (p[2].to_string(), p[3].to_string())));
    out
}

/// Is the variable the one of the setting asked about? A class may put a word before the names of
/// its fields (`env_prefix="RELAY_"`).
fn is_variable_of(question: &SettingQuestion, name: &str) -> bool {
    let field = matches!(question.given_in, GivenIn::Member { .. }) && question.home.environment;
    match name.strip_suffix(question.name.as_str()) {
        Some("") => true,
        Some(prefix) => field && prefix.ends_with('_'),
        None => false,
    }
}

/// The value as the program gets it. None when the file leaves it to somebody else.
pub(crate) fn value_of(written: &str) -> Option<&str> {
    let written = written.trim();
    let quote = written.chars().next().filter(|c| matches!(c, '"' | '\''));
    let value = match quote {
        Some(q) => {
            let inner = written.strip_prefix(q).unwrap_or(written);
            inner.split(q).next().unwrap_or(inner)
        }
        // `NAME=value  # why`; an item of a list may be quoted as a whole.
        None => {
            let value = written.split(" #").next().unwrap_or(written).trim_end();
            value.trim_end_matches(['"', '\''])
        }
    };
    let value = match value.strip_prefix("${").and_then(|v| v.strip_suffix('}')) {
        Some(variable) => {
            let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
            let rest = variable.trim_start_matches(is_name);
            let default = rest.strip_prefix(":-").or_else(|| rest.strip_prefix('-'));
            default.unwrap_or_default()
        }
        None => value,
    };
    (!value.is_empty() && !value.contains('$')).then_some(value)
}

/// The parameters of the address that a variable holds
/// (`postgres://db.example/shop?sslmode=no-verify`).
fn parameters_of(value: &str) -> impl Iterator<Item = (&str, &str)> {
    let address = value
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('?'));
    let query = address.map_or("", |(_, query)| query.split('#').next().unwrap_or(query));
    query.split('&').filter_map(|pair| pair.split_once('='))
}

/// What the value of a variable is for this question; None when a file of variables cannot answer
/// it. A setting that is no variable itself was read from one: a yes or no in it was converted.
fn answer_to(question: &SettingQuestion, value: &str) -> Option<SettingValue> {
    let text = Val::Text(value.to_string());
    let is_variable = question.home.environment;
    let value = match question.given_in {
        GivenIn::Name | GivenIn::Settings if is_variable => text,
        GivenIn::Name | GivenIn::Settings => converted(text),
        GivenIn::Member { .. } if is_variable => converted(text),
        GivenIn::Word { .. } => text,
        _ => return None,
    };
    SettingValue::of(&value).pop()
}

/// A text as a field that is a yes or a no holds it.
pub(super) fn converted(text: Val) -> Val {
    match spelled_boolean(&text) {
        Val::Unknown => text,
        spelled => spelled,
    }
}

impl SettingQuestions {
    /// What the file at `path`, for which [`gives_environment`] holds, gives the settings asked
    /// about, sorted.
    pub fn answers_of_environment(&self, path: &str, bytes: &[u8]) -> Vec<SettingAnswer> {
        let Some(c) = catalog().configuration.as_ref() else {
            return Vec::new();
        };
        let asked: Vec<SettingQuestion> = self.asked().collect();
        let production = is_named(c, path, false);
        let mut out = Vec::new();
        for given in variables_of(path, &String::from_utf8_lossy(bytes)) {
            let Some(value) = value_of(&given.written) else {
                continue;
            };
            let own = std::iter::once((normalize_name(&given.name), value, false));
            let parameters = parameters_of(value);
            let parameters = parameters.map(|(name, value)| (normalize_name(name), value, true));
            let modes = parameters.filter(|(name, ..)| c.connection_modes.is_match(name));
            for (name, value, is_in_address) in own.chain(modes) {
                let names_the_run = c.names_the_run(&name)
                    || c.development_flags.is_match(&name)
                    || c.production_flags.is_match(&name);
                if names_the_run {
                    continue;
                }
                let word = normalize_name(value);
                let about = asked.iter().filter(|q| match &q.given_in {
                    // The variable of the setting's own name answers for itself.
                    GivenIn::Word { words } => {
                        (is_in_address || q.name != name) && words.contains(&word)
                    }
                    _ => !is_in_address && is_variable_of(q, &name),
                });
                for question in about {
                    let Some(value) = answer_to(question, value) else {
                        continue;
                    };
                    out.push(SettingAnswer {
                        question: question.clone(),
                        value,
                        // What production gives one variable says nothing about another one.
                        production: production
                            && !matches!(question.given_in, GivenIn::Word { .. }),
                        tied: true,
                        place: Some(ValuePlace {
                            path: path.to_string(),
                            line: given.line,
                        }),
                    });
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_that_everybody_starts_with() {
        for path in [
            ".env",
            ".env.example",
            "deploy/.env.production",
            "server/relay.env",
            "server/relay.env.example",
            ".env-example",
            ".env_sample",
            ".envrc",
            "env.example",
            "deploy/env.template",
            "docker-compose.yml",
            "compose.yaml",
            "docker-compose.prod.yml",
            "Dockerfile",
            "images/Dockerfile.web",
            "web.dockerfile",
            "Containerfile",
            "fly.toml",
        ] {
            assert!(gives_environment(path), "{path}");
        }
        for path in [
            ".env.development",
            ".env.test.example",
            "docker-compose.dev.yml",
            "docker-compose-local.yml",
            "dev/docker-compose.yml",
            "e2e/docker-compose.yml",
            "Dockerfile.dev",
            "dev/Dockerfile",
            ".devcontainer/Dockerfile",
            ".dockerignore",
            "config.yml",
            "config.toml",
            "environment.py",
            "src/env.ts",
            "src/envelope.example",
        ] {
            assert!(!gives_environment(path), "{path}");
        }
    }

    #[test]
    fn the_value_a_line_gives() {
        let read = |line: &str| {
            let given = given_by(line).into_iter();
            let mut given = given.filter_map(|(name, v)| Some(format!("{name} {}", value_of(&v)?)));
            given.next()
        };
        for (line, expected) in [
            ("TLS_MODE=none", "TLS_MODE none"),
            ("export TLS_MODE='none'  # for now", "TLS_MODE none"),
            ("TLS_MODE=none # for now", "TLS_MODE none"),
            ("      TLS_MODE: \"none\"", "TLS_MODE none"),
            ("      - TLS_MODE=none", "TLS_MODE none"),
            ("      - \"TLS_MODE=none\"", "TLS_MODE none"),
            ("  TLS_MODE: \"${TLS_MODE:-none}\"", "TLS_MODE none"),
            ("    environment: { TLS_MODE: none }", "TLS_MODE none"),
            (
                "    environment: { \"TLS_MODE\": \"none\", HOST: relay }",
                "TLS_MODE none",
            ),
            ("    environment: [\"TLS_MODE=none\"]", "TLS_MODE none"),
            (
                "services: { api: { environment: { TLS_MODE: '${MODE:-none}' } } }",
                "TLS_MODE none",
            ),
        ] {
            assert_eq!(read(line).as_deref(), Some(expected), "{line}");
        }
        let address = "postgres://shop@db.example/shop?connect_timeout=5&sslmode=no-verify#note";
        let parameters: Vec<_> = parameters_of(address).collect();
        assert_eq!(
            parameters,
            [("connect_timeout", "5"), ("sslmode", "no-verify")]
        );
        assert_eq!(parameters_of("on?sslmode=no-verify").count(), 0);
        for line in [
            "# TLS_MODE=none",
            "TLS_MODE=",
            "TLS_MODE=\"\"",
            "  TLS_MODE:",
            "  TLS_MODE: ${TLS_MODE}",
            "  TLS_MODE: ${TLS_MODE:?set it to full-check}",
            "  image: relay:latest none",
            "  HOST: ${TLS_MODE:-none}",
            "    # environment: { TLS_MODE: none }",
        ] {
            assert_eq!(read(line).filter(|r| r.starts_with("TLS")), None, "{line}");
        }
    }
}
