//! Analysis of one file, as a worker process runs it: read, pre-screen, parse, lower, misuse
//! rules, inline ignore markers, the tests of the code (`hunterkai_core::decisions`), and what
//! project configuration files and package manifests say (module-path aliases, and which files
//! the project's build takes and names).
//!
//! Everything here touches repository bytes through tree-sitter's C code, which is why it runs
//! in worker processes ([`crate::worker`]). The result is a [`FileReport`] with the file's
//! final ledger status. The status keeps the worst state the file reached: crashed, then capped,
//! then partial, then analysed.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use hunterkai_core::decisions::Decisions;
use hunterkai_core::ledger::{FileStatus, PartialReason, SkipRule};
use hunterkai_core::project::PathAlias;
use hunterkai_core::{ByteRange, FileKind, Lang, LangFamily};
use hunterkai_ir::Module;
use hunterkai_javascript::package_json::{self, PackageNames};
use hunterkai_javascript::tsconfig::{self, AliasProblem, BuildLimit, BuildSelection};
use hunterkai_ledger::in_tree::state;
use hunterkai_misuse::{
    CheckOptions, FileInput, MisuseFinding, RefusedName, SecretSpan, SettingAnswer,
    SettingQuestion, SettingQuestions,
};
use hunterkai_parse::{ParseError, ParseLimits, Parsed};
use hunterkai_universe::changes::end_python_lines;
use hunterkai_universe::{FileFlags, UniverseFile};
use serde::{Deserialize, Serialize};

use crate::inline::{self, InlineIgnore};
use crate::wire::{FileJob, JobSettings};
use crate::worker::faults;

/// What a worker found in one file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileReport {
    /// The job's id.
    pub id: u32,
    /// The file's final ledger status.
    pub status: FileStatus,
    /// The lowered module (code files that parsed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<Module>,
    /// Misuse findings, sorted by position.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub misuse: Vec<MisuseFinding>,
    /// Secret values detected in the file (ranges and masked forms only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretSpan>,
    /// Inline ignore markers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignores: Vec<InlineIgnore>,
    /// More inline ignore markers than were listed.
    #[serde(default)]
    pub ignores_capped: bool,
    /// Module-path aliases of a `tsconfig.json` or `jsconfig.json` (project data, read in every
    /// trust mode: an alias only adds resolved modules and never hides a library call).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_aliases: Vec<PathAlias>,
    /// The coverage-ledger `config` state of a `tsconfig.json` or `jsconfig.json` whose
    /// module-path aliases were not all read (`ignored-invalid` or `ignored-capped`), so the
    /// file is listed instead of silently giving fewer aliases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_state: Option<String>,
    /// Which files a `tsconfig.json` or `jsconfig.json` gives the compiler, or which files a
    /// `package.json` names (project data, read in every trust mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<BuildFacts>,
    /// The path is test, fixture, example, sample-data or build-tool code, so the misuse rules
    /// that skip such paths did not run on it (unless the job said production code imports it).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub non_production: bool,
    /// What the other files are asked about the settings that hold findings of this one back.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub questions: Vec<SettingQuestion>,
    /// What this file answers to such questions of others ([`answer`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub answers: Vec<SettingAnswer>,
    /// The misuse rules whose use in the project this file's text shows; `None` when the text
    /// was not checked (`hunterkai_misuse::ProjectUses`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_uses: Option<Vec<String>>,
    /// The names that this file imports and only refuses the value of
    /// (`hunterkai_misuse::DevelopmentSettings::add_refused`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused: Vec<RefusedName>,
    /// The tests of a code file and the code that runs only on one outcome of them, for the
    /// flow analysis. None for a file without a test a check could be read from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decisions: Option<Decisions>,
}

impl FileReport {
    /// A report that only carries a status.
    pub fn status_only(id: u32, status: FileStatus) -> FileReport {
        FileReport {
            id,
            status,
            module: None,
            misuse: Vec::new(),
            secrets: Vec::new(),
            ignores: Vec::new(),
            ignores_capped: false,
            path_aliases: Vec::new(),
            config_state: None,
            build: None,
            non_production: false,
            questions: Vec::new(),
            answers: Vec::new(),
            project_uses: None,
            refused: Vec::new(),
            decisions: None,
        }
    }
}

/// What a project configuration file or a package manifest says about the files of the
/// project's build ([`crate::test_scope::BuildExcluded`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BuildFacts {
    /// The files a `tsconfig.json` or `jsconfig.json` gives the compiler.
    Selection(BuildSelection),
    /// The files a `package.json` names.
    Package(PackageNames),
    /// The file went past a limit of its reader, so what it says is not known.
    Limit(BuildLimit),
}

/// What a project configuration file or a package manifest says about the files of the
/// project's build, read from `bytes`; `None` for any other file.
pub fn build_facts(path: &str, bytes: &[u8]) -> Option<BuildFacts> {
    if tsconfig::is_project_config(path) {
        let read = tsconfig::read_build_selection(path, bytes);
        return match (read.selection, read.limit) {
            (Some(selection), _) => Some(BuildFacts::Selection(selection)),
            (None, limit) => Some(BuildFacts::Limit(limit.unwrap_or(BuildLimit::TooLarge))),
        };
    }
    if package_json::is_package_manifest(path) {
        let read = package_json::read_package_names(path, bytes);
        return match (read.names, read.limit) {
            (Some(names), _) => Some(BuildFacts::Package(names)),
            (None, limit) => Some(BuildFacts::Limit(limit.unwrap_or(BuildLimit::TooLarge))),
        };
    }
    None
}

/// A status, ranked so that the worst state wins.
fn rank(s: &FileStatus) -> u8 {
    match s {
        FileStatus::Crashed { .. } => 5,
        FileStatus::Capped { .. } => 4,
        FileStatus::Partial { .. } => 3,
        FileStatus::Skipped { .. } | FileStatus::NotAnalysed { .. } => 2,
        FileStatus::Analysed => 1,
    }
}

/// The worse of two statuses of one file, the first when they are equally bad.
pub(crate) fn worse(current: FileStatus, next: FileStatus) -> FileStatus {
    if rank(&next) > rank(&current) {
        next
    } else {
        current
    }
}

/// Does this status say that the file is a packed script? Its code stays unread, but its text is
/// searched for keys of known formats ([`FileKind::Other`]).
pub fn is_packed_script(status: Option<&FileStatus>) -> bool {
    let rule = SkipRule::Minified;
    status == Some(&FileStatus::Skipped { rule })
}

fn whole_file(bytes: &[u8]) -> Vec<ByteRange> {
    vec![ByteRange {
        start: 0,
        end: u32::try_from(bytes.len()).unwrap_or(u32::MAX).max(1),
    }]
}

fn merge(mut v: Vec<ByteRange>) -> Vec<ByteRange> {
    v.retain(|r| r.start <= r.end);
    v.sort();
    let mut out: Vec<ByteRange> = Vec::with_capacity(v.len());
    for r in v {
        match out.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => out.push(r),
        }
    }
    out
}

/// Load everything [`analyse`] needs that is built once per process (the misuse rule catalog,
/// the inline-marker pattern), so that no file's analysis time includes it.
pub fn prepare() {
    hunterkai_misuse::prepare();
    crate::inline::prepare();
}

/// Compile the code-rule queries of the grammars `jobs` need that are not compiled yet. A worker
/// compiles a grammar's queries only once it meets a file of that grammar, so a scan pays only
/// for the languages it holds.
pub fn prepare_for(jobs: &[FileJob]) {
    let mut langs: Vec<Lang> = Vec::new();
    for job in jobs {
        let needed = match job.kind {
            FileKind::Source(lang) => [Some(lang), None],
            // A component's script block is JavaScript or, with `lang="ts"`, TypeScript.
            FileKind::Vue | FileKind::Svelte => [Some(Lang::JavaScript), Some(Lang::TypeScript)],
            _ => [None, None],
        };
        for lang in needed.into_iter().flatten() {
            if !langs.contains(&lang) {
                langs.push(lang);
            }
        }
    }
    hunterkai_misuse::prepare_grammars(&langs);
}

/// The bytes of a job's file, as the universe recorded them.
fn read(job: &FileJob) -> Option<Vec<u8>> {
    let file = UniverseFile {
        path: job.path.clone(),
        abs: job.abs.to_path_buf()?,
        kind: job.kind,
        size: job.size,
        hash: job.hash.clone(),
        status: None,
        flags: FileFlags::default(),
    };
    let mut bytes = hunterkai_universe::read(&file).ok()?;
    if job.kind.is_code() {
        blank_nul_bytes(job.kind, &mut bytes);
    }
    Some(bytes)
}

fn unreadable(job: &FileJob) -> FileReport {
    FileReport::status_only(
        job.id,
        FileStatus::Skipped {
            rule: SkipRule::Unreadable,
        },
    )
}

/// Ask one file what it gives the settings `questions` are about ([`crate::setting_defaults`]).
/// The report carries the answers and nothing else of the file; its status says whether the file
/// could be asked.
pub fn answer(job: &FileJob, settings: &JobSettings, questions: &SettingQuestions) -> FileReport {
    let not_asked = |why: &str| {
        FileReport::status_only(
            job.id,
            FileStatus::Capped {
                stage: "misuse setting-defaults".into(),
                bound: format!("the settings this file defines were not read: {why}"),
            },
        )
    };
    let Some(bytes) = read(job) else {
        return not_asked("it could not be read a second time");
    };
    let mut report = FileReport::status_only(job.id, FileStatus::Analysed);
    if !questions.mentioned_in(&bytes) {
        return report;
    }
    match hunterkai_parse::parse_file_with(job.kind, &bytes, &parse_limits(settings)) {
        Ok(units) => {
            let input = FileInput {
                path: &job.path,
                kind: job.kind,
                bytes: &bytes,
                units: &units,
            };
            match catch_unwind(AssertUnwindSafe(|| {
                questions.answers(&input, &job.reported)
            })) {
                Ok(answers) => report.answers = answers,
                Err(_) => {
                    report.status = FileStatus::Crashed {
                        detail: "reading the settings this file defines failed".into(),
                    };
                }
            }
        }
        Err(_) => return not_asked("it could not be parsed a second time"),
    }
    report
}

fn parse_limits(settings: &JobSettings) -> ParseLimits {
    ParseLimits {
        max_depth: settings.max_depth,
        deadline: Instant::now().checked_add(Duration::from_millis(settings.parse_limit_ms)),
    }
}

/// Analyse one file.
pub fn analyse(job: &FileJob, settings: &JobSettings) -> FileReport {
    let Some(bytes) = read(job) else {
        return unreadable(job);
    };
    if job.kind.is_code() {
        analyse_code(job, settings, &bytes)
    } else {
        analyse_text(job, &bytes)
    }
}

/// Prepare the bytes of a code file for the grammars, with every position the same: a carriage
/// return alone ends a line of a Python file ([`end_python_lines`]), and NUL bytes become spaces.
///
/// In the grammars, a NUL byte ends the comment or the string it stands in. JavaScript allows one
/// in a comment, a string or a template. Python 3.11 and earlier run a script that holds one and
/// leave out the rest of its line, so in Python that rest becomes spaces too: a quote in it must
/// not hide the lines below.
pub fn blank_nul_bytes(kind: FileKind, bytes: &mut [u8]) {
    end_python_lines(kind, bytes);
    let python = matches!(kind, FileKind::Source(lang) if lang.family() == LangFamily::Python);
    let mut left_out = false;
    for b in bytes {
        left_out = *b == 0 || (python && left_out && !matches!(*b, b'\n' | b'\r'));
        if left_out {
            *b = b' ';
        }
    }
}

/// Code files: parse, lower, misuse rules, inline ignores.
fn analyse_code(job: &FileJob, settings: &JobSettings, bytes: &[u8]) -> FileReport {
    let limits = parse_limits(settings);
    let mut status = FileStatus::Analysed;
    let units: Vec<Parsed> = match hunterkai_parse::parse_file_with(job.kind, bytes, &limits) {
        Ok(units) => units,
        Err(ParseError::Refused(_)) => {
            status = FileStatus::Partial {
                reason: PartialReason::DepthLimit,
                ranges: whole_file(bytes),
            };
            Vec::new()
        }
        Err(ParseError::TimedOut) => {
            status = FileStatus::Capped {
                stage: "parse".into(),
                bound: format!(
                    "parsing stopped after {} s",
                    settings.parse_limit_ms.div_ceil(1000)
                ),
            };
            Vec::new()
        }
        Err(_) => {
            status = FileStatus::Capped {
                stage: "parse".into(),
                bound: "the parser returned no tree".into(),
            };
            Vec::new()
        }
    };

    let mut module = None;
    if !units.is_empty() {
        let lowered = catch_unwind(AssertUnwindSafe(|| lower(job, &units, bytes)));
        match lowered {
            Ok(Some(m)) if m.unsupported.iter().any(|u| u.kind == "internal-error") => {
                status = worse(status, lowering_failed(job.kind));
            }
            Ok(Some(m)) => {
                status = worse(status, partial_status(&units, &m));
                module = Some(m);
            }
            Ok(None) => {}
            Err(_) => status = worse(status, lowering_failed(job.kind)),
        }
    }

    let query_limit = Duration::from_millis(settings.query_limit_ms);
    let report = misuse(job, bytes, &units, Some(query_limit));
    let (ignores, ignores_capped) = if units.is_empty() {
        (Vec::new(), false)
    } else {
        catch_unwind(AssertUnwindSafe(|| inline::find(bytes, &units))).unwrap_or_default()
    };
    let mut status = worse(status, misuse_status(&report, bytes));
    let mut decisions = None;
    if module.is_some() {
        match catch_unwind(AssertUnwindSafe(|| {
            hunterkai_misuse::decisions_of(&job.path, &units, bytes, &report.secrets)
        })) {
            Ok(table) => decisions = table,
            Err(_) => {
                status = worse(
                    status,
                    FileStatus::Crashed {
                        detail: "reading the tests of this file failed: flows behind its checks \
                                 are listed like any other"
                            .into(),
                    },
                );
            }
        }
    }
    FileReport {
        id: job.id,
        status,
        module,
        misuse: report.findings,
        secrets: report.secrets,
        ignores,
        ignores_capped,
        path_aliases: Vec::new(),
        config_state: None,
        build: None,
        non_production: report.non_production,
        questions: report.questions,
        answers: Vec::new(),
        project_uses: report.project_uses,
        refused: report.refused,
        decisions,
    }
}

/// Workflow, configuration and manifest files: misuse rules, the path aliases of a project
/// configuration file, and what a project configuration file or a package manifest says about
/// the files of the project's build.
fn analyse_text(job: &FileJob, bytes: &[u8]) -> FileReport {
    let report = misuse(job, bytes, &[], None);
    let mut status = worse(FileStatus::Analysed, misuse_status(&report, bytes));
    let mut path_aliases = Vec::new();
    let mut config_state = None;
    if tsconfig::is_project_config(&job.path) {
        match catch_unwind(AssertUnwindSafe(|| {
            tsconfig::read_path_aliases(&job.path, bytes)
        })) {
            Ok(read) => {
                path_aliases = read.aliases;
                config_state = read.problem.map(alias_problem_state);
            }
            Err(_) => {
                status = worse(
                    status,
                    FileStatus::Crashed {
                        detail: "reading the module-path aliases of this file failed".into(),
                    },
                );
            }
        }
    }
    let build = match catch_unwind(AssertUnwindSafe(|| build_facts(&job.path, bytes))) {
        Ok(build) => build,
        Err(_) => {
            status = worse(
                status,
                FileStatus::Crashed {
                    detail: "reading which files of the build this file names failed".into(),
                },
            );
            None
        }
    };
    FileReport {
        id: job.id,
        status,
        module: None,
        misuse: report.findings,
        secrets: report.secrets,
        ignores: Vec::new(),
        ignores_capped: false,
        path_aliases,
        config_state,
        build,
        non_production: report.non_production,
        questions: Vec::new(),
        answers: Vec::new(),
        project_uses: report.project_uses,
        refused: Vec::new(),
        decisions: None,
    }
}

/// The coverage-ledger `config` state of a project configuration file whose module-path
/// aliases were not all read: `ignored-invalid` when it does not parse, `ignored-capped` when it
/// is over a size or count bound.
fn alias_problem_state(problem: AliasProblem) -> String {
    match problem {
        AliasProblem::NotParseable => state::IGNORED_INVALID,
        AliasProblem::TooLarge | AliasProblem::TooManyAliases | AliasProblem::EntriesCut => {
            state::IGNORED_CAPPED
        }
    }
    .to_string()
}

fn lower(job: &FileJob, units: &[Parsed], bytes: &[u8]) -> Option<Module> {
    match job.kind {
        FileKind::Source(Lang::Python) => units
            .first()
            .map(|u| hunterkai_python::lower(u, bytes, &job.path)),
        FileKind::Source(_) | FileKind::Vue | FileKind::Svelte => {
            Some(hunterkai_javascript::lower(units, bytes, &job.path))
        }
        _ => None,
    }
}

fn lowering_failed(kind: FileKind) -> FileStatus {
    let lowerer = match kind {
        FileKind::Source(Lang::Python) => "Python",
        _ => "JavaScript and TypeScript",
    };
    FileStatus::Crashed {
        detail: format!("the {lowerer} lowering failed on this file; it was not analysed"),
    }
}

/// The partial status of a parsed and lowered file, or `Analysed`.
fn partial_status(units: &[Parsed], module: &Module) -> FileStatus {
    let parse_errors: Vec<ByteRange> = units
        .iter()
        .flat_map(|u| u.error_ranges.iter().copied())
        .collect();
    let cutoffs: Vec<ByteRange> = units
        .iter()
        .flat_map(|u| u.depth_cutoffs.iter().copied())
        .collect();
    let reason = if !parse_errors.is_empty() {
        PartialReason::ParseErrors
    } else if !cutoffs.is_empty() {
        PartialReason::DepthLimit
    } else if !module.partial_ranges.is_empty() {
        // Code the lowerer left out on its own: deeper than its nesting bound, past its value
        // bound, or names that are not valid UTF-8.
        PartialReason::UnsupportedConstructs
    } else if module.respelled_names {
        // The text may say something else than what the language reads. All of it was analysed, so
        // no range is named: one would lower the tier of what was found there, and a pull request
        // could pass its check by a spelling.
        PartialReason::UnsupportedConstructs
    } else {
        return FileStatus::Analysed;
    };
    let mut ranges = parse_errors;
    ranges.extend(cutoffs);
    ranges.extend(module.partial_ranges.iter().copied());
    FileStatus::Partial {
        reason,
        ranges: merge(ranges),
    }
}

/// The stage a report names when the misuse rules failed on a file, instead of what they found.
const MISUSE_RULES: &str = "misuse-rules";

fn misuse(
    job: &FileJob,
    bytes: &[u8],
    units: &[Parsed],
    query_limit: Option<Duration>,
) -> hunterkai_misuse::MisuseReport {
    let input = FileInput {
        path: &job.path,
        kind: job.kind,
        bytes,
        units,
    };
    let options = CheckOptions {
        include_non_production: job.imported_by_production,
        answers: job.answers.clone(),
        query_limit,
    };
    catch_unwind(AssertUnwindSafe(|| {
        faults::in_local_rules(&job.path);
        hunterkai_misuse::check_file_with(&input, &options)
    }))
    .unwrap_or_else(|_| hunterkai_misuse::MisuseReport {
        not_checked: vec![hunterkai_misuse::NotChecked {
            stage: MISUSE_RULES.into(),
            reason: "the misuse rules failed on this file".into(),
        }],
        secrets: vec![hunterkai_misuse::SecretSpan::whole_file(bytes)],
        ..Default::default()
    })
}

/// What the misuse report adds to a file's status: a crashed row when the rules failed on it (its
/// module is searched for flows all the same), a capped row for a work bound, a partial row for a
/// file they could not parse.
fn misuse_status(report: &hunterkai_misuse::MisuseReport, bytes: &[u8]) -> FileStatus {
    if report.not_checked.iter().any(|n| n.stage == MISUSE_RULES) {
        return FileStatus::Crashed {
            detail: "the local rules failed on this file".into(),
        };
    }
    if let Some(c) = report.capped.first() {
        return FileStatus::Capped {
            stage: format!("misuse {}", c.stage),
            bound: c.bound.clone(),
        };
    }
    if !report.not_checked.is_empty() {
        return FileStatus::Partial {
            reason: PartialReason::ParseErrors,
            ranges: whole_file(bytes),
        };
    }
    FileStatus::Analysed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::NativePath;
    use std::path::Path;

    fn settings() -> JobSettings {
        JobSettings {
            max_depth: 512,
            parse_limit_ms: 30_000,
            query_limit_ms: 20_000,
            watchdog_ms: 120_000,
            questions: Vec::new(),
        }
    }

    fn job_for(dir: &Path, rel: &str, content: &[u8]) -> FileJob {
        let abs = dir.join(rel);
        if let Some(parent) = abs.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&abs, content).unwrap();
        FileJob {
            id: 3,
            path: rel.into(),
            abs: NativePath::new(&abs),
            kind: FileKind::from_path(rel),
            size: content.len() as u64,
            hash: Some(hunterkai_core::hash::content_hash(content)),
            imported_by_production: false,
            answers: Vec::new(),
            reported: Vec::new(),
        }
    }

    #[test]
    fn a_clean_python_file_is_analysed_and_lowered() {
        let dir = tempfile::tempdir().unwrap();
        let job = job_for(dir.path(), "app/views.py", b"def f(x):\n    return x\n");
        let r = analyse(&job, &settings());
        assert_eq!(r.id, 3);
        assert_eq!(r.status, FileStatus::Analysed);
        let m = r.module.unwrap();
        assert_eq!(m.module_name, "app.views");
        assert!(m.functions.len() >= 2);
    }

    #[test]
    fn code_after_a_nul_byte_is_analysed() {
        let dir = tempfile::tempdir().unwrap();
        let functions = |rel: &str, content: &[u8]| {
            let r = analyse(&job_for(dir.path(), rel, content), &settings());
            assert_eq!(r.status, FileStatus::Analysed, "{rel}");
            let names = r.module.unwrap().functions.into_iter().map(|f| f.name);
            names.collect::<Vec<_>>()
        };
        for (rel, content) in [
            (
                "a.js",
                b"const s = '\0';\nfunction handler() {}\n".as_slice(),
            ),
            ("b.ts", b"// \0\nfunction handler() {}\n"),
            ("c.vue", b"\0<script>function handler() {}</script>\n"),
            ("d.py", b"# \0\ndef handler():\n    pass\n"),
            // Python leaves out the quotes: they open no string.
            (
                "e.py",
                b"x = 1;\0\"\"\"\ndef handler():\n    pass\nx = 2;\0\"\"\"\n",
            ),
        ] {
            let names = functions(rel, content);
            assert!(names.iter().any(|n| n == "handler"), "{rel}: {names:?}");
        }
    }

    #[test]
    fn deep_python_indentation_is_refused_with_a_partial_row() {
        let dir = tempfile::tempdir().unwrap();
        let mut src = String::new();
        for depth in 0..520 {
            src.push_str(&" ".repeat(depth));
            src.push_str("if x:\n");
        }
        src.push_str(&" ".repeat(520));
        src.push_str("y = 'text'\n");
        let job = job_for(dir.path(), "deep.py", src.as_bytes());
        let r = analyse(&job, &settings());
        assert!(r.module.is_none());
        match r.status {
            FileStatus::Partial { reason, ranges } => {
                assert_eq!(reason, PartialReason::DepthLimit);
                assert_eq!(ranges[0].start, 0);
                assert_eq!(ranges[0].end as usize, src.len());
            }
            other => panic!("unexpected status {other:?}"),
        }
    }

    #[test]
    fn parse_errors_give_a_partial_row_with_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let job = job_for(
            dir.path(),
            "broken.js",
            b"function ok(a) { return a; }\nfunction bad( { return 1;\n",
        );
        let r = analyse(&job, &settings());
        assert!(r.module.is_some());
        match r.status {
            FileStatus::Partial { reason, ranges } => {
                assert_eq!(reason, PartialReason::ParseErrors);
                assert!(!ranges.is_empty());
            }
            other => panic!("unexpected status {other:?}"),
        }
    }

    #[test]
    fn a_changed_or_missing_file_is_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let mut job = job_for(dir.path(), "a.py", b"x = 1\n");
        job.hash = Some("0".repeat(64));
        let r = analyse(&job, &settings());
        assert_eq!(
            r.status,
            FileStatus::Skipped {
                rule: SkipRule::Unreadable
            }
        );
        job.abs = NativePath::new(&dir.path().join("missing.py"));
        assert!(matches!(
            analyse(&job, &settings()).status,
            FileStatus::Skipped { .. }
        ));
    }

    #[test]
    fn configuration_files_get_misuse_rules_only() {
        let dir = tempfile::tempdir().unwrap();
        let job = job_for(dir.path(), "config/app.yaml", b"debug: true\nname: demo\n");
        let r = analyse(&job, &settings());
        assert!(r.module.is_none());
        assert_eq!(r.status, FileStatus::Analysed);
        assert!(r.path_aliases.is_empty());
    }

    #[test]
    fn project_configuration_files_report_their_path_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let config = br#"{
  // comments and trailing commas are allowed
  "compilerOptions": { "baseUrl": ".", "paths": { "@lib/*": ["src/lib/*"], }, },
}"#;
        let job = job_for(dir.path(), "web/tsconfig.json", config);
        let r = analyse(&job, &settings());
        assert_eq!(r.status, FileStatus::Analysed);
        let lib = r
            .path_aliases
            .iter()
            .find(|a| a.pattern == "@lib/*")
            .expect("the paths entry is an alias");
        assert_eq!(lib.scope, "web");
        assert_eq!(lib.targets, vec!["web/src/lib/*".to_string()]);

        // The same options in a file that is not a project configuration give no alias.
        let other = job_for(dir.path(), "web/settings.json", config);
        assert!(analyse(&other, &settings()).path_aliases.is_empty());
        assert_eq!(r.config_state, None);
    }

    #[test]
    fn project_configuration_files_that_cannot_be_read_say_so() {
        let dir = tempfile::tempdir().unwrap();
        let broken = job_for(dir.path(), "web/tsconfig.json", b"{\"compilerOptions\": {");
        let r = analyse(&broken, &settings());
        // The misuse rules still ran on the file; only its aliases are missing.
        assert_eq!(r.status, FileStatus::Analysed);
        assert!(r.path_aliases.is_empty());
        assert_eq!(r.config_state.as_deref(), Some("ignored-invalid"));

        let mut huge = b"{\"compilerOptions\": {\"baseUrl\": \".\"}}".to_vec();
        huge.resize(tsconfig::MAX_CONFIG_BYTES + 1, b' ');
        let big = job_for(dir.path(), "jsconfig.json", &huge);
        let r = analyse(&big, &settings());
        assert!(r.path_aliases.is_empty());
        assert_eq!(r.config_state.as_deref(), Some("ignored-capped"));

        let entries: Vec<String> = (0..=tsconfig::MAX_ALIASES)
            .map(|i| format!("\"p{i}/*\": [\"src/{i}/*\"]"))
            .collect();
        let many = format!(
            "{{\"compilerOptions\": {{\"paths\": {{{}}}}}}}",
            entries.join(",")
        );
        let r = analyse(
            &job_for(dir.path(), "app/tsconfig.base.json", many.as_bytes()),
            &settings(),
        );
        assert_eq!(r.path_aliases.len(), tsconfig::MAX_ALIASES);
        assert_eq!(r.config_state.as_deref(), Some("ignored-capped"));
    }

    #[test]
    fn configuration_files_and_manifests_report_what_the_build_takes_and_names() {
        let dir = tempfile::tempdir().unwrap();
        let config = br#"{"include": ["src"], "exclude": ["src/snippets"]}"#;
        let r = analyse(
            &job_for(dir.path(), "web/tsconfig.json", config),
            &settings(),
        );
        match r.build {
            Some(BuildFacts::Selection(s)) => {
                assert_eq!(s.dir, "web");
                assert_eq!(s.include, Some(vec!["web/src".to_string()]));
                assert_eq!(s.exclude, Some(vec!["web/src/snippets".to_string()]));
            }
            other => panic!("unexpected build facts {other:?}"),
        }
        let manifest = br#"{"main": "dist/index.js", "scripts": {"seed": "tsx tools/seed.ts"}}"#;
        let r = analyse(
            &job_for(dir.path(), "web/package.json", manifest),
            &settings(),
        );
        match r.build {
            Some(BuildFacts::Package(p)) => {
                assert_eq!(p.entries, vec!["web/dist/index.js".to_string()]);
                assert!(p.script_paths.contains(&"web/tools/seed.ts".to_string()));
            }
            other => panic!("unexpected build facts {other:?}"),
        }
        let many: Vec<String> = (0..=tsconfig::MAX_FILES_ENTRIES)
            .map(|i| format!("\"src/{i}.ts\""))
            .collect();
        let past = format!("{{\"files\": [{}]}}", many.join(","));
        let r = analyse(
            &job_for(dir.path(), "tsconfig.json", past.as_bytes()),
            &settings(),
        );
        assert_eq!(r.build, Some(BuildFacts::Limit(BuildLimit::TooManyEntries)));
        // Unreadable files are marked, not dropped.
        let r = analyse(&job_for(dir.path(), "jsconfig.json", b"{"), &settings());
        assert!(matches!(r.build, Some(BuildFacts::Selection(s)) if s.unreadable));
        // Other files say nothing about the build.
        let r = analyse(
            &job_for(dir.path(), "web/settings.json", config),
            &settings(),
        );
        assert_eq!(r.build, None);
    }

    #[test]
    fn a_parse_past_its_limit_is_capped() {
        let dir = tempfile::tempdir().unwrap();
        let src = "function f(a) { return [a, g(a, 'x'), { k: a }]; }\n".repeat(40_000);
        let job = job_for(dir.path(), "big.js", src.as_bytes());
        let mut s = settings();
        s.parse_limit_ms = 0;
        match analyse(&job, &s).status {
            FileStatus::Capped { stage, .. } => assert_eq!(stage, "parse"),
            other => panic!("unexpected status {other:?}"),
        }
    }
}
