//! A scan of a few files, for tests in which the files answer each other's questions.

#![allow(dead_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::OnceLock;

use hunterkai_core::FileKind;
use hunterkai_misuse::{
    CheckOptions, FileInput, MisuseFinding, MisuseReport, ReportedUse, RulePack, SettingQuestions,
    SettingSurvey, check_file_with, gives_environment,
};
use hunterkai_parse::Parsed;

mod shipped {
    include!(concat!(env!("OUT_DIR"), "/builtin_rules.rs"));
}

/// The shipped rules as if none were held for review. A held rule gives way to the rule for a text
/// that a secret falls back to, so a test of what the rule itself says reads the rules like this.
pub fn rules_without_marks() -> &'static RulePack {
    static RULES: OnceLock<RulePack> = OnceLock::new();
    RULES.get_or_init(|| {
        let unmarked = |text: &str| -> String {
            text.lines()
                .filter(|line| line.trim() != "held_for_review: true")
                .map(|line| format!("{line}\n"))
                .collect()
        };
        let files: Vec<(&str, String)> = shipped::RULE_FILES
            .iter()
            .map(|&(name, text)| (name, unmarked(text)))
            .collect();
        let files: Vec<(&str, &str)> = files.iter().map(|(n, t)| (*n, t.as_str())).collect();
        let rules = RulePack::load(&files).unwrap();
        assert!(rules.rules().iter().all(|r| !r.held_for_review));
        rules
    })
}

/// A scan of a few files, as the engine runs it: every file is checked, the files with held
/// findings ask the others, and are checked again with the answers.
pub struct Scan {
    pub reports: Vec<(String, MisuseReport)>,
}

pub fn scan(files: &[(&str, &str)]) -> Scan {
    scan_by(check_file_with, files)
}

/// The same with [`rules_without_marks`].
pub fn scan_without_marks(files: &[(&str, &str)]) -> Scan {
    let rules = rules_without_marks();
    scan_by(|input, options| rules.check_file(input, options), files)
}

fn scan_by(
    check: impl Fn(&FileInput<'_>, &CheckOptions) -> MisuseReport,
    files: &[(&str, &str)],
) -> Scan {
    let parsed: Vec<Vec<Parsed>> = files
        .iter()
        .map(|(path, code)| {
            let kind = FileKind::from_path(path);
            if !kind.is_code() {
                return Vec::new();
            }
            hunterkai_parse::parse_file(kind, code.as_bytes(), 512).unwrap()
        })
        .collect();
    let input = |i: usize| FileInput {
        path: files[i].0,
        kind: FileKind::from_path(files[i].0),
        bytes: files[i].1.as_bytes(),
        units: &parsed[i],
    };
    let mut reports: Vec<MisuseReport> = (0..files.len())
        .map(|i| check(&input(i), &CheckOptions::default()))
        .collect();
    let mut survey = SettingSurvey::new(reports.iter().flat_map(|r| r.questions.clone()));
    let questions = SettingQuestions::new(survey.questions());
    for (i, r) in reports.iter().enumerate() {
        if r.non_production {
            continue;
        }
        let reported: Vec<ReportedUse> = r
            .findings
            .iter()
            .map(|f| ReportedUse {
                problem: f.fix_note.clone(),
                range: f.span.bytes(),
            })
            .collect();
        survey.add(i, questions.answers(&input(i), &reported));
    }
    for (i, (path, text)) in files.iter().enumerate() {
        if gives_environment(path) {
            survey.add(i, questions.answers_of_environment(path, text.as_bytes()));
        }
    }
    for (i, report) in reports.iter_mut().enumerate() {
        let answers = survey.answers_for(i, &report.questions);
        if !answers.is_empty() {
            let options = CheckOptions {
                answers,
                ..CheckOptions::default()
            };
            *report = check(&input(i), &options);
        }
    }
    let paths = files.iter().map(|(p, _)| p.to_string());
    Scan {
        reports: paths.zip(reports).collect(),
    }
}

impl Scan {
    /// The one finding of the file at `path` with the fix note.
    pub fn finding(&self, path: &str, fix_note: &str) -> &MisuseFinding {
        let (_, report) = self.reports.iter().find(|(p, _)| p == path).unwrap();
        let found: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.fix_note == fix_note)
            .collect();
        assert_eq!(found.len(), 1, "{path}: {found:?}");
        found[0]
    }
}
