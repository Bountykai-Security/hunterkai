//! The variables that the files a program starts from give it.
//!
//! Four kinds of files are read, each as its documentation describes it: `.env` files, the files
//! of Docker Compose, the `ENV` instructions of a Dockerfile
//! (<https://docs.docker.com/reference/dockerfile/#env>), and the `[env]` table of the
//! configuration of Fly.io (<https://fly.io/docs/reference/configuration/>).
//!
//! `docker build` makes the last stage of a Dockerfile
//! (<https://docs.docker.com/build/building/multi-stage/>), so what another stage sets counts only
//! when the last one is made from it, and where two of them set the same variable, the later one
//! wins.

use std::collections::BTreeSet;

use crate::settings::environment::given_by;

/// A variable that a file gives a value, as it is written.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Given {
    pub name: String,
    pub written: String,
    /// The line, counted from one.
    pub line: u32,
}

/// The variables in the text of the file at `path`, in the order of the file.
pub(crate) fn variables_of(path: &str, text: &str) -> Vec<Given> {
    // Some editors put a mark before the first line.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let name = path.rsplit('/').next().unwrap_or(path).to_lowercase();
    if ["dockerfile", "containerfile"]
        .iter()
        .any(|f| name.contains(f))
    {
        return of_image(text);
    }
    let is_table = name.ends_with(".toml");
    let mut is_inside = !is_table;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if is_table && line.trim_start().starts_with('[') {
            is_inside = line.trim_start().starts_with("[env]");
        } else if is_inside {
            let line_number = number(i);
            out.extend(given_by(line).into_iter().map(|(name, written)| Given {
                name,
                written,
                line: line_number,
            }));
        }
    }
    // A pair on a line of its own reads as one inside a line too.
    out.dedup();
    out
}

fn number(index: usize) -> u32 {
    u32::try_from(index + 1).unwrap_or(u32::MAX)
}

/// One stage of a Dockerfile.
#[derive(Default)]
struct Stage {
    name: String,
    /// The image or the stage it is made from.
    from: String,
    given: Vec<Given>,
}

fn of_image(text: &str) -> Vec<Given> {
    let mut stages: Vec<Stage> = Vec::new();
    let mut instruction = String::new();
    let mut first_line = 1;
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.starts_with('#') || (instruction.is_empty() && line.is_empty()) {
            continue;
        }
        if instruction.is_empty() {
            first_line = number(i);
        }
        let (part, goes_on) = match line.strip_suffix('\\') {
            Some(part) => (part, true),
            None => (line, false),
        };
        instruction.push_str(part);
        instruction.push(' ');
        if !goes_on {
            read_instruction(&mut stages, &instruction, first_line);
            instruction.clear();
        }
    }
    let mut out: Vec<Given> = Vec::new();
    let mut names = BTreeSet::new();
    let mut from: Option<String> = None;
    while let Some(stage) = stages.pop() {
        if from.as_ref().is_some_and(|from| *from != stage.name) {
            continue;
        }
        let later = stage.given.into_iter().rev();
        out.extend(later.filter(|g| names.insert(g.name.clone())));
        from = Some(stage.from);
    }
    // They were read from the last one to the first.
    out.reverse();
    out
}

fn read_instruction(stages: &mut Vec<Stage>, instruction: &str, line: u32) {
    let instruction = instruction.trim();
    let Some((word, rest)) = instruction.split_once(char::is_whitespace) else {
        return;
    };
    let rest = rest.trim();
    match word.to_ascii_uppercase().as_str() {
        // `FROM --platform=linux/amd64 python:3 AS base`
        "FROM" => {
            let mut words = rest.split_whitespace().filter(|w| !w.starts_with("--"));
            let from = words.next().unwrap_or_default().to_lowercase();
            let name = words.nth(1).unwrap_or_default().to_lowercase();
            stages.push(Stage {
                name,
                from,
                given: Vec::new(),
            });
        }
        "ENV" => {
            let Some(stage) = stages.last_mut() else {
                return;
            };
            let given = pairs(rest).into_iter().map(|(name, written)| Given {
                name,
                written,
                line,
            });
            stage.given.extend(given);
        }
        _ => {}
    }
}

/// The pairs of an `ENV` instruction: `NAME=value OTHER="a value"`, or the older `NAME value`.
fn pairs(rest: &str) -> Vec<(String, String)> {
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = Vec::new();
    let mut rest = rest;
    while !rest.is_empty() {
        let end = rest.find(|c| !is_name(c)).unwrap_or(rest.len());
        let (name, behind) = rest.split_at(end);
        let Some(value) = behind.strip_prefix('=').filter(|_| !name.is_empty()) else {
            if out.is_empty() && !name.is_empty() {
                out.push((name.to_string(), behind.trim().to_string()));
            }
            break;
        };
        let end = end_of_value(value);
        let (written, behind) = value.split_at(end);
        out.push((name.to_string(), written.to_string()));
        rest = behind.trim_start();
    }
    out
}

/// Where the value at the beginning of the text ends: at the first space outside of quotation
/// marks that has no backslash before it.
fn end_of_value(text: &str) -> usize {
    let mut quote = None;
    let mut is_escaped = false;
    for (i, c) in text.char_indices() {
        match (quote, c) {
            _ if is_escaped => is_escaped = false,
            (_, '\\') => is_escaped = true,
            (Some(q), _) if c == q => quote = None,
            (None, '"' | '\'') => quote = Some(c),
            (None, _) if c.is_whitespace() => return i,
            _ => {}
        }
    }
    text.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(path: &str, text: &str) -> Vec<(String, String, u32)> {
        let given = variables_of(path, text).into_iter();
        given.map(|g| (g.name, g.written, g.line)).collect()
    }

    fn owned(expected: &[(&str, &str, u32)]) -> Vec<(String, String, u32)> {
        let all = expected.iter();
        all.map(|(name, value, line)| (name.to_string(), value.to_string(), *line))
            .collect()
    }

    #[test]
    fn an_image_gives_what_its_last_stage_sets() {
        for (text, expected) in [
            (
                "FROM python:3\n# ENV LAMP=off\nENV LAMP=on OIL=\"a little\" WICK=long\\ one\n",
                &[
                    ("LAMP", "on", 3),
                    ("OIL", "\"a little\"", 3),
                    ("WICK", "long\\ one", 3),
                ][..],
            ),
            // The older form, and an instruction over several lines.
            (
                "from python:3\nenv LAMP on\n\nENV OIL=full \\\n    # for the winter\n    WICK=long\n",
                &[("LAMP", "on", 2), ("OIL", "full", 4), ("WICK", "long", 4)],
            ),
            // A stage that the last one is made from, one that is only copied from, and a value
            // that is given twice.
            (
                "FROM node:22 AS base\nENV LAMP=on OIL=full\nFROM base AS trial\nENV LAMP=dim\nFROM --platform=linux/amd64 Base AS shop\nENV OIL=empty\nCOPY --from=trial /srv /srv\n",
                &[("LAMP", "on", 2), ("OIL", "empty", 6)],
            ),
            ("ENV LAMP=on\n", &[]),
            (
                "FROM python:3\nARG LAMP=on\nRUN LAMP=on ./light\nENV\nENV =on\n",
                &[],
            ),
        ] {
            assert_eq!(read("deploy/Dockerfile", text), owned(expected), "{text}");
        }
        let image = "FROM python:3\nENV LAMP=on\n";
        for path in ["web.Dockerfile", "Dockerfile.web", "Containerfile"] {
            assert_eq!(read(path, image), owned(&[("LAMP", "on", 2)]), "{path}");
        }
    }

    #[test]
    fn a_platform_file_gives_what_its_table_of_variables_holds() {
        let text =
            "app = \"lamp\"\n\n[env]\n  LAMP = \"on\"\n\n[http_service]\n  force_https = true\n";
        assert_eq!(read("fly.toml", text), owned(&[("LAMP", "\"on\"", 4)]));
    }

    #[test]
    fn every_line_of_the_other_files_counts() {
        let text = "\u{feff}LAMP=on\n# OIL=full\nWICK=long\n";
        assert_eq!(
            read(".env", text),
            owned(&[("LAMP", "on", 1), ("WICK", "long", 3)])
        );
    }
}
