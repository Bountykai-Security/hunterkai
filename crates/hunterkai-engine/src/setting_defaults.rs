//! The second look at findings that a setting holds back.
//!
//! A worker checks one file at a time. A finding that only a setting switches on is held at
//! Plausible on what its own file shows, but another file may give that setting its default, or
//! pass it: the settings module that says `VERIFY_SSL = False`, a caller with `insecure: true`.
//! So once every file is analysed, the workers ask the production code what it gives those
//! settings when nobody sets anything ([`hunterkai_misuse::SettingQuestions`]), and check the
//! waiting files again with the answers. A default that switches the misuse on leaves the
//! finding misuse present. The files that give the application its environment (`.env`,
//! `docker-compose.yml`) are asked too, on the main thread: they are read line by line.
//!
//! A scan without such a finding does neither. Test, fixture and example files are not asked,
//! unless production code imports them; nor is a file that could not be parsed, which has its
//! own ledger row. A file that could not be asked after all counts as one that switches the
//! misuse on, and its row says so. When the workers stop on the way, the findings stay as they
//! are, and the ledger's `misuse:setting-defaults` row counts the files that hold them.

use std::collections::BTreeSet;
use std::sync::atomic::AtomicBool;

use hunterkai_core::ledger::{FileStatus, SkipRule};
use hunterkai_misuse::{
    ReportedUse, SettingAnswer, SettingQuestions, SettingSurvey, gives_environment,
};
use hunterkai_universe::Universe;

use crate::files::{FileReport, worse};
use crate::supervisor::{self, PoolConfig, PoolStats};
use crate::wire::{FileJob, JobSettings};

/// Check the files whose findings a setting holds back again, with what the other files give
/// their settings. `reports` are those of `jobs`, in the same order; `imported` are the places
/// in them of the files on test paths that production code imports, and `universe` holds the
/// files of variables. `stats` takes the measurements of the workers.
///
/// Returns how many files were left as they were because the workers had stopped.
pub(crate) fn check_again(
    jobs: &[FileJob],
    reports: &mut [FileReport],
    imported: &[usize],
    universe: &Universe,
    pool: &PoolConfig,
    stats: &mut PoolStats,
    cancel: &AtomicBool,
) -> u64 {
    let waiting: Vec<usize> = places(reports, |_, r| !r.questions.is_empty());
    let left = waiting.len() as u64;
    if waiting.is_empty() || stats.stopped {
        return left;
    }
    let imported: BTreeSet<usize> = imported.iter().copied().collect();
    let questions = waiting.iter().filter_map(|&k| reports.get(k));
    let mut survey = SettingSurvey::new(questions.flat_map(|r| r.questions.iter().cloned()));

    let asked = places(reports, |k, r| {
        r.module.is_some() && (!r.non_production || imported.contains(&k))
    });
    let asking = PoolConfig {
        settings: JobSettings {
            questions: survey.questions(),
            ..pool.settings.clone()
        },
        ..pool.clone()
    };
    let questioned = jobs_at(jobs, &asked, |k, job| FileJob {
        reported: reports.get(k).map(reported_uses).unwrap_or_default(),
        ..job.clone()
    });
    let Some(answers) = run(&questioned, &asking, stats, cancel) else {
        return left;
    };
    for (&k, answer) in asked.iter().zip(answers) {
        if answer.status == FileStatus::Analysed {
            survey.add(k, answer.answers);
        } else {
            survey.add_unread(k);
            if let Some(r) = reports.get_mut(k) {
                r.status = worse(r.status.clone(), answer.status);
            }
        }
    }

    let variables = ask_environment(universe, &SettingQuestions::new(survey.questions()));
    for (i, answers) in variables.into_iter().enumerate() {
        // Numbered after the files of the workers.
        match answers {
            Some(answers) => survey.add(jobs.len() + i, answers),
            None => survey.add_unread(jobs.len() + i),
        }
    }

    // A file whose settings no other file gives a value is as its first check left it.
    let mut again = Vec::new();
    let mut second_look = Vec::new();
    for k in waiting {
        let (Some(job), Some(r)) = (jobs.get(k), reports.get(k)) else {
            continue;
        };
        let answers = survey.answers_for(k, &r.questions);
        if !answers.is_empty() {
            again.push(k);
            second_look.push(FileJob {
                imported_by_production: imported.contains(&k),
                answers,
                ..job.clone()
            });
        }
    }
    if again.is_empty() {
        return 0;
    }
    let Some(checked) = run(&second_look, pool, stats, cancel) else {
        return again.len() as u64;
    };
    for (&k, checked) in again.iter().zip(checked) {
        let Some(r) = reports.get_mut(k) else {
            continue;
        };
        let status = worse(r.status.clone(), checked.status.clone());
        if checked.module.is_some() {
            *r = checked;
        }
        r.status = status;
    }
    0
}

/// What each file of the scan that gives the application its environment answers; None for one
/// that could not be read. A file that Git ignores is not shipped, and says nothing; neither does
/// one of an installed package.
pub fn ask_environment(
    universe: &Universe,
    questions: &SettingQuestions,
) -> Vec<Option<Vec<SettingAnswer>>> {
    if questions.is_empty() {
        return Vec::new();
    }
    let is_shipped = |status: Option<&FileStatus>| match status {
        Some(FileStatus::Skipped { rule }) => matches!(
            rule,
            SkipRule::TooLarge
                | SkipRule::Binary
                | SkipRule::LfsPointer
                | SkipRule::Unreadable
                | SkipRule::UnsupportedLanguage
        ),
        _ => true,
    };
    let files = universe.files.iter();
    let shipped = files.filter(|f| is_shipped(f.status.as_ref()) && gives_environment(&f.path));
    let answers = shipped.map(|f| {
        let bytes = f.read().ok()?;
        Some(questions.answers_of_environment(&f.path, &bytes))
    });
    answers.collect()
}

/// The places of the reports that `is` accepts.
fn places(reports: &[FileReport], is: impl Fn(usize, &FileReport) -> bool) -> Vec<usize> {
    let all = reports.iter().enumerate();
    all.filter(|(k, r)| is(*k, r)).map(|(k, _)| k).collect()
}

/// One job for each of the places, made by `make` from the one of the first analysis.
fn jobs_at(
    jobs: &[FileJob],
    places: &[usize],
    make: impl Fn(usize, &FileJob) -> FileJob,
) -> Vec<FileJob> {
    let known = places.iter().filter_map(|&k| Some((k, jobs.get(k)?)));
    known.map(|(k, job)| make(k, job)).collect()
}

fn reported_uses(report: &FileReport) -> Vec<ReportedUse> {
    let uses = report.misuse.iter().map(|f| ReportedUse {
        problem: f.fix_note.clone(),
        range: f.span.bytes(),
    });
    uses.collect()
}

/// Run a pool of workers over `jobs`: one report each, or None when the pool stopped first.
/// Every file was analysed before, so a stop here is no stop of the analysis.
fn run(
    jobs: &[FileJob],
    pool: &PoolConfig,
    stats: &mut PoolStats,
    cancel: &AtomicBool,
) -> Option<Vec<FileReport>> {
    let (reports, more) = supervisor::analyse_files(jobs, pool, &|_| {}, cancel);
    let stopped = stats.stopped;
    stats.absorb(&more);
    stats.stopped = stopped;
    (!more.stopped).then_some(reports)
}
