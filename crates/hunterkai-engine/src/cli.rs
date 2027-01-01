//! The command line: `scan` (the offline one-shot form for CI), `verify` (re-derive a verify
//! bundle cold), `serve` (the JSON-RPC sidecar) and `version`. Exit status (`docs/rpc.md`,
//! section 4): 0 when the report was produced and no finding matched `--fail-on`, or a bundle was
//! re-derived with no difference; 1 when a finding matched `--fail-on` (in a diff scan, a new
//! one), when an ignore rule of the repository hid a changed source file from a diff scan with
//! `--fail-on`, or when `verify` found a difference; 2 for a usage error; 3 when the scan or the
//! write failed, or when a full scan with `--fail-on` found no Python or JavaScript/TypeScript
//! file, so that a wrong path in a CI job does not pass. A diff scan whose change holds no such
//! file passes. A full scan fails on nothing unless `--fail-on` says so; a diff scan (`--diff` or
//! `--changed-files`) fails by default on new findings of the tiers of
//! [`hunterkai_report::gate::default_diff_fail_on`]. Findings in test scope never fail a run
//! unless `--include-tests` is given. `--git <absolute path>` names the Git program a diff scan
//! reads the base with (and the file universe's listing runs), checked as the `git` parameters of
//! the RPC are.
//!
//! A stage of the scan that failed left findings out ([`hunterkai_report::scan_failures`]), so
//! such a scan never ends with 0. The report is still written, standard error says what failed,
//! and the status is 3, or 1 when a finding matched `--fail-on`, or `verify` found a difference,
//! all the same.

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use hunterkai_core::Tier;
use hunterkai_core::config::ScanConfig;
use hunterkai_ledger::StateStore;
use hunterkai_report::escape::term_inline;
use hunterkai_report::gate;
use hunterkai_universe::GitListingOptions;

use crate::diff::{self, DiffBase, DiffRequest};
use crate::progress::Silent;
use crate::reports::{self, Destination, ReportFormat, ReportRequest};
use crate::runs;
use crate::scan::{self, Engine};
use crate::verify;

/// Exit status of a scan or write that failed.
pub const EXIT_FAILED: u8 = 3;

/// Exit status of `verify` when the re-derivation differs from the bundle.
pub const EXIT_DIFFERS: u8 = 1;

/// Exit status of a usage error.
pub const EXIT_USAGE: u8 = 2;

/// The engine's command line.
#[derive(Debug, Parser)]
#[command(
    name = "hunterkai-engine",
    version,
    about = "HunterKai engine: finds source-to-sink flows and local misuse in Python and \
             JavaScript/TypeScript code without running it",
    disable_help_subcommand = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// A command.
// Parsed once per process, so the size of `scan`'s arguments costs nothing worth a box.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan a directory offline and print or write one report (no model, no network).
    Scan(ScanArgs),
    /// Scan a checkout again and compare it with a verify bundle; exit 1 on any difference.
    Verify(VerifyArgs),
    /// Speak JSON-RPC 2.0 on standard input and output, for the hunterkai CLI.
    Serve,
    /// Print the engine version.
    Version,
}

/// A report format on the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum FormatArg {
    Text,
    Json,
    Sarif,
    Md,
}

impl From<FormatArg> for ReportFormat {
    fn from(f: FormatArg) -> ReportFormat {
        match f {
            FormatArg::Text => ReportFormat::Text,
            FormatArg::Json => ReportFormat::Json,
            FormatArg::Sarif => ReportFormat::Sarif,
            FormatArg::Md => ReportFormat::Markdown,
        }
    }
}

fn tier_arg(s: &str) -> Result<Tier, String> {
    reports::parse_tier(s).ok_or_else(|| {
        format!(
            "unknown tier {s:?}; use validated, validated-policy, misuse-present, candidate, \
             agent-observed, plausible, assist, unresolved, suppressed, all or none"
        )
    })
}

/// A tier list of `--show`, `--sarif-include` or `--fail-on`: tier names, `all` (every printable
/// tier) or `none`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TierList(pub BTreeSet<Tier>);

fn tier_list_arg(s: &str) -> Result<TierList, String> {
    let mut tiers = BTreeSet::new();
    let names: Vec<&str> = s
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .collect();
    if names.is_empty() {
        return Err("give at least one tier, or none".into());
    }
    for name in names {
        match name {
            "none" => {}
            "all" => tiers.extend(
                [
                    Tier::Validated,
                    Tier::ValidatedPolicy,
                    Tier::MisusePresent,
                    Tier::Candidate,
                    Tier::AgentObserved,
                    Tier::Plausible,
                    Tier::Assist,
                    Tier::Unresolved,
                    Tier::Suppressed,
                ]
                .into_iter()
                .filter(|t| t.renderable()),
            ),
            other => {
                let tier = tier_arg(other)?;
                if !tier.renderable() {
                    return Err(format!("unknown tier {other:?}"));
                }
                tiers.insert(tier);
            }
        }
    }
    Ok(TierList(tiers))
}

/// The tiers of an option that may be given more than once, or `None` when it was not given.
fn tiers_of(lists: Option<&Vec<TierList>>) -> Option<BTreeSet<Tier>> {
    lists.map(|lists| lists.iter().flat_map(|l| l.0.iter().copied()).collect())
}

/// Arguments of `scan`.
#[derive(Debug, Args)]
pub struct ScanArgs {
    /// The directory to scan.
    pub path: PathBuf,
    /// Report format.
    #[arg(long, value_enum, default_value = "text")]
    pub format: FormatArg,
    /// Write the report to this file (atomically), or to this pipe, instead of standard output.
    #[arg(long, value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Untrusted mode (the default): in-tree .hunterkai/ settings and inline ignores are ignored
    /// and listed in the coverage ledger. Use it for code you did not write.
    #[arg(long, conflicts_with = "trusted")]
    pub audit: bool,
    /// Trusted mode: honour the in-tree dismissals, baseline and inline ignores of a repository
    /// you trust (for example a CI job scanning its own repository).
    #[arg(long)]
    pub trusted: bool,
    /// Tiers listed in full in text and Markdown reports: comma-separated tiers, all or none.
    #[arg(long, value_parser = tier_list_arg, value_name = "TIERS")]
    pub show: Option<Vec<TierList>>,
    /// Tiers emitted as SARIF results: comma-separated tiers, all or none.
    #[arg(long = "sarif-include", value_parser = tier_list_arg, value_name = "TIERS")]
    pub sarif_include: Option<Vec<TierList>>,
    /// Files larger than this many bytes are skipped (default 2097152).
    #[arg(long = "max-file-bytes", value_name = "N",
          value_parser = clap::value_parser!(u64).range(1..=hunterkai_universe::MAX_READ_BYTES))]
    pub max_file_bytes: Option<u64>,
    /// Analysis worker processes and threads (default: enough workers for the amount of source,
    /// at most one per core).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..=scan::MAX_WORKERS as u64))]
    pub threads: Option<u64>,
    /// List findings in test, fixture or example code too (left out of text, Markdown and SARIF
    /// reports and of --fail-on by default; JSON always carries them).
    #[arg(long = "include-tests")]
    pub include_tests: bool,
    /// List the routes in the text report, which otherwise says how many there are (Markdown
    /// lists them in a full scan; JSON and SARIF always carry them).
    #[arg(long)]
    pub routes: bool,
    /// Also write the scan's verify bundle to this file (atomically), or to this pipe.
    #[arg(long, value_name = "FILE")]
    pub bundle: Option<PathBuf>,
    /// A diff scan against this Git revision (for example origin/main): the whole tree is
    /// analysed, and the report lists the findings whose evidence touches what changed since
    /// the merge base of BASE and HEAD. Git is never asked to fetch.
    #[arg(long, value_name = "BASE", conflicts_with = "changed_files")]
    pub diff: Option<String>,
    /// With --diff: the Git program to read the base with, an absolute path outside the scanned
    /// directory (default: the first git on the engine's search path). The file universe's Git
    /// listing runs the same program. Git runs with a scrubbed environment and only reads.
    #[arg(long, value_name = "PATH")]
    pub git: Option<PathBuf>,
    /// A diff scan against a list of changed paths (one per line, relative to the scanned
    /// directory), as CI systems provide one.
    #[arg(long = "changed-files", value_name = "FILE")]
    pub changed_files: Option<PathBuf>,
    /// With --diff or --changed-files: the JSON report of a scan of the base. Findings it does
    /// not hold are new; findings it holds never fail the run.
    #[arg(long = "base-results", value_name = "FILE")]
    pub base_results: Option<PathBuf>,
    /// Exit with status 1 when an open finding of these tiers is reported (in a diff scan, a new
    /// one, or a changed source file that an ignore rule of the repository hides):
    /// comma-separated tiers, all or none. Default: none for a full scan; validated,
    /// validated-policy, misuse-present and candidate for a diff scan.
    #[arg(long = "fail-on", value_name = "TIERS", value_parser = tier_list_arg)]
    pub fail_on: Option<TierList>,
    /// A route policy kept outside the scanned tree, with its acceptance record beside it. It
    /// is read in untrusted scans too, since the tree cannot write it.
    #[arg(long, value_name = "FILE")]
    pub policy: Option<PathBuf>,
    /// Bytes of source the scan analyses (default 314572800, 300 MiB): files are analysed in
    /// path order while their sizes fit, and a file that does not fit gets a capped row.
    #[arg(long = "max-source-bytes", value_name = "N",
          value_parser = clap::value_parser!(u64).range(1..))]
    pub max_source_bytes: Option<u64>,
    /// Values the flow analysis holds (default 12000000): modules join it in path order while
    /// their values fit, and a module that does not fit gets a capped row.
    #[arg(long = "max-values", value_name = "N",
          value_parser = clap::value_parser!(u64).range(1..=hunterkai_flow::MAX_PROGRAM_VALUES))]
    pub max_values: Option<u64>,
}

/// An output format of `verify`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum VerifyFormat {
    Text,
    Json,
}

/// Arguments of `verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// A verify bundle file, or the scan id of a run in the state directory.
    pub bundle: String,
    /// The checkout to re-derive from (default: the current directory).
    #[arg(long, value_name = "DIR")]
    pub path: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value = "text")]
    pub format: VerifyFormat,
    /// The route policy kept outside the tree that the scan read (`scan --policy`): bundles keep
    /// the user's own path out, so it is given again.
    #[arg(long, value_name = "FILE")]
    pub policy: Option<PathBuf>,
    /// Re-derive a trusted scan's bundle trusted: honour the checkout's in-tree dismissals,
    /// baseline and inline ignores, as `scan --trusted` does. Without it a trusted scan's bundle
    /// re-derives untrusted and the difference is listed; a bundle never decides this itself.
    #[arg(long)]
    pub trusted: bool,
}

/// Parse the command line and run it.
pub fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan(args) => run_scan(&args),
        Command::Verify(args) => run_verify(&args),
        Command::Serve => crate::serve::serve(),
        Command::Version => {
            println!("hunterkai-engine {}", hunterkai_core::ENGINE_VERSION);
            ExitCode::SUCCESS
        }
    }
}

fn fail(message: &str) -> ExitCode {
    eprintln!("hunterkai-engine: {}", term_inline(message, 2_000));
    ExitCode::from(EXIT_FAILED)
}

/// Say what failed in a scan, one line for each stage, and return the exit status of a command
/// that has nothing worse to say: 3 when a stage failed, so that a scan with findings left out
/// never ends like a clean one, and 0 otherwise.
fn say_failures(failures: &[String]) -> ExitCode {
    let mut status = ExitCode::SUCCESS;
    for message in failures {
        status = fail(message);
    }
    status
}

/// The scan configuration of `scan` arguments.
pub fn scan_config(args: &ScanArgs) -> ScanConfig {
    let mut config = ScanConfig {
        trusted: args.trusted && !args.audit,
        ..ScanConfig::default()
    };
    if let Some(n) = args.max_file_bytes {
        config.max_file_bytes = n;
    }
    if let Some(n) = args.threads {
        config.threads = Some(usize::try_from(n).unwrap_or(scan::MAX_WORKERS));
    }
    if let Some(p) = &args.policy {
        let absolute = std::path::absolute(p).unwrap_or_else(|_| p.clone());
        config.policy_file = Some(absolute.to_string_lossy().into_owned());
    }
    if let Some(n) = args.max_source_bytes {
        config.max_source_bytes = n;
    }
    config.max_program_values = args.max_values;
    config
}

/// The Git program of `--git`: an absolute path, as the `git` parameters of the RPC require
/// (`docs/rpc.md`, section 3.2). Whether it is a file outside the scanned directory is checked
/// where Git would run; a program inside it is never run, and the change set is then unavailable.
pub fn git_program(args: &ScanArgs) -> Result<Option<PathBuf>, String> {
    let Some(git) = &args.git else {
        return Ok(None);
    };
    if args.diff.is_none() {
        return Err("--git applies only with --diff".into());
    }
    if git.as_os_str().is_empty() || !git.is_absolute() {
        return Err("--git must be an absolute path".into());
    }
    Ok(Some(git.clone()))
}

/// The diff request of `scan` arguments, or `None` for a full scan. Paths are made absolute.
pub fn diff_request(args: &ScanArgs) -> Result<Option<DiffRequest>, String> {
    let absolute = |p: &Path| {
        std::path::absolute(p).map_err(|e| format!("{} cannot be resolved: {e}", p.display()))
    };
    let git = git_program(args)?;
    let base = match (&args.diff, &args.changed_files) {
        (Some(base), None) => DiffBase::Git {
            base: base.clone(),
            git,
        },
        (None, Some(list)) => DiffBase::ChangedFiles(absolute(list)?),
        (None, None) => {
            if args.base_results.is_some() {
                return Err("--base-results needs --diff or --changed-files".into());
            }
            return Ok(None);
        }
        (Some(_), Some(_)) => return Err("give either --diff or --changed-files".into()),
    };
    let request = DiffRequest {
        base,
        base_results: args.base_results.as_deref().map(absolute).transpose()?,
    };
    request.check()?;
    Ok(Some(request))
}

/// The engine of a one-shot command: the default state directory and this binary.
fn one_shot_engine() -> Result<Engine, String> {
    let Some(state_root) = hunterkai_ledger::default_state_root() else {
        return Err(
            "no state directory: set HUNTERKAI_STATE_DIR to an absolute path outside the scanned tree"
                .into(),
        );
    };
    std::fs::create_dir_all(&state_root)
        .map_err(|e| format!("the state directory cannot be created: {e}"))?;
    let state = StateStore::open(&state_root)
        .map_err(|e| format!("the state directory cannot be used: {e}"))?;
    let worker_program =
        std::env::current_exe().map_err(|e| format!("the engine binary cannot be located: {e}"))?;
    Ok(Engine {
        state,
        worker_program,
    })
}

/// What the scan's stderr says about findings in test, fixture or example code, as the report
/// format treats them: JSON carries every finding with its scope, and the other formats leave
/// them out unless `--include-tests` lists them. `None` when there is nothing to say.
fn test_scope_line(in_tests: u64, format: ReportFormat, include_tests: bool) -> Option<String> {
    if in_tests == 0 || include_tests {
        return None;
    }
    let are = if in_tests == 1 { "is" } else { "are" };
    Some(if format == ReportFormat::Json {
        format!(
            "{in_tests} of the findings {are} in test, fixture or example code: the report \
             marks them scope \"test\"; text, Markdown and SARIF reports leave them out unless \
             --include-tests"
        )
    } else {
        format!(
            "{in_tests} of the findings {are} in test, fixture or example code and {are} not \
             listed; --include-tests lists them"
        )
    })
}

/// What the scan's stderr says beside the counts when nobody reads the report there: it goes to a
/// file, or is JSON or SARIF for a program. A text or Markdown report on standard output says it
/// itself. The sentences of `failures` are left out: they are said in any case.
fn unread_notices<'a>(
    notices: &'a [String],
    failures: &[String],
    format: ReportFormat,
    to_file: bool,
) -> Vec<&'a str> {
    let read = !to_file && matches!(format, ReportFormat::Text | ReportFormat::Markdown);
    notices
        .iter()
        .filter(|n| !read && !failures.contains(n))
        .map(String::as_str)
        .collect()
}

/// What is printed on standard output, which always ends with a line break.
struct Printed<W> {
    out: W,
    line_ended: bool,
}

impl<W: Write> Printed<W> {
    fn finish(mut self) -> io::Result<()> {
        if !self.line_ended {
            self.out.write_all(b"\n")?;
        }
        self.out.flush()
    }
}

impl<W: Write> Write for Printed<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.out.write(bytes)?;
        if let Some(last) = n.checked_sub(1).and_then(|i| bytes.get(i)) {
            self.line_ended = *last == b'\n';
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// `hunterkai-engine scan`.
pub fn run_scan(args: &ScanArgs) -> ExitCode {
    let diff_request = match diff_request(args) {
        Ok(d) => d,
        Err(e) => return usage(&e),
    };
    // What cannot be written is refused before the scan, not after its work.
    let refused = |flag: &str, path: &Path, hint: &str| {
        let e = reports::check_destination(path).err()?;
        let path = path.to_string_lossy();
        Some(fail(&format!("{flag} {path} cannot be written: {e}{hint}")))
    };
    // By one of its names, standard output is where a report goes without `--output`.
    let output = args
        .output
        .as_deref()
        .filter(|path| !matches!(reports::destination(path), Ok(Destination::StandardOutput)));
    if let Some(path) = output
        && let Some(code) = refused(
            "--output",
            path,
            "; without --output the report goes to standard output",
        )
    {
        return code;
    }
    if let Some(path) = &args.bundle
        && let Some(code) = refused("--bundle", path, "")
    {
        return code;
    }
    let engine = match one_shot_engine() {
        Ok(e) => e,
        Err(m) => return fail(&m),
    };
    let config = scan_config(args);
    // `--git` (only with `--diff`) also guides the universe's listing; it was checked above.
    let listing = GitListingOptions {
        git: args.git.clone(),
        ..GitListingOptions::default()
    };
    let outcome = match scan::scan_with_listing(
        &engine,
        &args.path,
        &config,
        diff_request.as_ref(),
        &listing,
        &Silent,
    ) {
        Ok(o) => o,
        Err(e) => return fail(&format!("the scan failed: {e}")),
    };
    let request = ReportRequest {
        show: tiers_of(args.show.as_ref()),
        sarif_include: tiers_of(args.sarif_include.as_ref()),
        limit: None,
        include_tests: args.include_tests,
        routes: args.routes,
    };
    let format = ReportFormat::from(args.format);
    let threads = config
        .threads
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, usize::from));
    let write_report = |out: &mut dyn Write| {
        reports::write_with_routes(
            format,
            &outcome.findings,
            &outcome.ledger,
            &outcome.evidence.meta,
            &request,
            Some(&outcome.routes),
            threads,
            out,
        )
    };
    let s = &outcome.summary;
    let candidates = s
        .candidates
        .by_tier
        .iter()
        .find(|(t, _)| *t == Tier::Candidate)
        .map_or(0, |(_, n)| *n);
    eprintln!(
        "hunterkai-engine: scan {}: {} {} ({candidates} {}, not yet judged) in {} ms; {} of {} \
         files analysed",
        outcome.scan_id,
        s.findings.total,
        if s.findings.total == 1 {
            "finding"
        } else {
            "findings"
        },
        if candidates == 1 {
            "candidate"
        } else {
            "candidates"
        },
        s.wall_ms,
        s.files.analysed + s.files.partial,
        s.files.universe
    );
    let status = say_failures(&s.failures);
    for notice in unread_notices(&s.notices, &s.failures, format, output.is_some()) {
        eprintln!("hunterkai-engine: {}", term_inline(notice, 2_000));
    }
    if let Some(line) = test_scope_line(s.test_scope.total, format, args.include_tests) {
        eprintln!("hunterkai-engine: {line}");
    }
    if let Some(d) = &s.diff {
        eprintln!(
            "hunterkai-engine: {}",
            term_inline(&diff::stderr_line(d), 2_000)
        );
    }
    if let Some(path) = &args.bundle {
        let written = outcome
            .bundle
            .to_bytes()
            .and_then(|b| reports::write_report(path, &b).map_err(|e| e.to_string()));
        if let Err(e) = written {
            return fail(&format!("the verify bundle could not be written: {e}"));
        }
        eprintln!(
            "hunterkai-engine: verify bundle written to {}",
            term_inline(&path.to_string_lossy(), 400)
        );
    }
    match output {
        Some(path) => {
            let written = match reports::write_report_with(path, write_report) {
                Ok(w) => w,
                Err(e) => return fail(&format!("the report could not be written: {e}")),
            };
            eprintln!(
                "hunterkai-engine: {} report written to {} ({} listed)",
                format.as_str(),
                term_inline(&path.to_string_lossy(), 400),
                written.listed
            );
        }
        None => {
            let mut stdout = Printed {
                out: io::BufWriter::new(io::stdout().lock()),
                line_ended: false,
            };
            let written = write_report(&mut stdout).and_then(|_| Ok(stdout.finish()?));
            if let Err(e) = written {
                return fail(&format!("the report could not be printed: {e}"));
            }
        }
    }
    let meta = &outcome.evidence.meta;
    let tiers = gate::fail_on_tiers(args.fail_on.as_ref().map(|t| &t.0), meta);
    let failing: Vec<_> = gate::failing(&outcome.findings, meta, &tiers)
        .into_iter()
        .filter(|f| args.include_tests || f.scope.is_production())
        .collect();
    if !failing.is_empty() {
        let names: Vec<&str> = tiers
            .iter()
            .filter_map(|t| reports::tier_name(*t))
            .collect();
        eprintln!(
            "hunterkai-engine: --fail-on: {} open {}{} in {}",
            failing.len(),
            if meta.diff.is_some() { "new " } else { "" },
            if failing.len() == 1 {
                "finding"
            } else {
                "findings"
            },
            names.join(", ")
        );
        return ExitCode::from(gate::EXIT_FINDINGS);
    }
    if !tiers.is_empty() && gate::hides_changes(meta) {
        let hidden = meta
            .diff
            .as_ref()
            .and_then(|d| d.hidden_changes_statement(|path| term_inline(path, 400)));
        eprintln!(
            "hunterkai-engine: --fail-on: {}",
            hidden.unwrap_or_default()
        );
        return ExitCode::from(gate::EXIT_FINDINGS);
    }
    if meta.diff.is_none() && !tiers.is_empty() && s.source_files == Some(0) {
        return fail(
            "--fail-on: nothing to check: there are no Python or JavaScript/TypeScript files in \
             the scanned folder",
        );
    }
    status
}

/// `hunterkai-engine verify`: re-derive a bundle cold and compare. A file argument is read as a
/// bundle; otherwise the argument must be a scan id of a run in the state directory.
pub fn run_verify(args: &VerifyArgs) -> ExitCode {
    let engine = match one_shot_engine() {
        Ok(e) => e,
        Err(m) => return fail(&m),
    };
    let file = std::path::Path::new(&args.bundle);
    let bundle = if file.is_file() {
        verify::read_bundle_file(file)
    } else if runs::valid_scan_id(&args.bundle) {
        match runs::find_run(&engine.state, &args.bundle) {
            Ok(Some((repo, dir))) => match runs::load(repo, dir) {
                Ok(run) => verify::bundle_of_run(&run),
                Err(e) => return fail(&format!("the scan cannot be read: {e:?}")),
            },
            Ok(None) => return usage(&format!("no scan with id {:?}", args.bundle)),
            Err(e) => return fail(&format!("the state directory cannot be read: {e:?}")),
        }
    } else {
        return usage("the argument is neither a bundle file nor a scan id");
    };
    let bundle = match bundle {
        Ok(b) => b,
        Err(e) => return fail(&e.to_string()),
    };
    let root = args.path.clone().unwrap_or_else(|| PathBuf::from("."));
    let policy = args
        .policy
        .as_ref()
        .map(|p| std::path::absolute(p).unwrap_or_else(|_| p.clone()));
    let (outcome, _) = match verify::verify(
        &engine,
        &bundle,
        &root,
        policy.as_deref(),
        args.trusted,
        &Silent,
    ) {
        Ok(r) => r,
        Err(e) => return fail(&format!("the bundle could not be re-derived: {e}")),
    };
    let printed = match args.format {
        VerifyFormat::Text => verify::outcome_text(&outcome, usize::MAX).0,
        VerifyFormat::Json => match serde_json::to_string(&outcome) {
            Ok(s) => s + "\n",
            Err(e) => return fail(&format!("the result could not be written: {e}")),
        },
    };
    let mut stdout = std::io::stdout().lock();
    if let Err(e) = stdout
        .write_all(printed.as_bytes())
        .and_then(|()| stdout.flush())
    {
        return fail(&format!("the result could not be printed: {e}"));
    }
    let status = say_failures(&outcome.failures);
    if outcome.differences_total > 0 {
        ExitCode::from(EXIT_DIFFERS)
    } else {
        status
    }
}

fn usage(message: &str) -> ExitCode {
    eprintln!("hunterkai-engine: {}", term_inline(message, 2_000));
    ExitCode::from(EXIT_USAGE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn notices_are_said_beside_the_counts_when_no_report_says_them_there() {
        let failure = "The search for data flows failed.".to_string();
        let held = "Held for review: 1 finding.".to_string();
        let notices = [failure.clone(), held.clone()];
        let said = |format, to_file| {
            let failures = std::slice::from_ref(&failure);
            unread_notices(&notices, failures, format, to_file)
        };
        for format in [ReportFormat::Text, ReportFormat::Markdown] {
            assert!(said(format, false).is_empty());
            assert_eq!(said(format, true), [held.as_str()]);
        }
        for format in [ReportFormat::Json, ReportFormat::Sarif] {
            assert_eq!(said(format, false), [held.as_str()]);
            assert_eq!(said(format, true), [held.as_str()]);
        }
    }

    #[test]
    fn the_test_scope_line_says_what_each_format_does_with_test_findings() {
        assert_eq!(
            test_scope_line(477, ReportFormat::Json, false).as_deref(),
            Some(
                "477 of the findings are in test, fixture or example code: the report marks them \
                 scope \"test\"; text, Markdown and SARIF reports leave them out unless \
                 --include-tests"
            )
        );
        for format in [
            ReportFormat::Text,
            ReportFormat::Markdown,
            ReportFormat::Sarif,
        ] {
            assert_eq!(
                test_scope_line(2, format, false).as_deref(),
                Some(
                    "2 of the findings are in test, fixture or example code and are not listed; \
                     --include-tests lists them"
                )
            );
        }
        assert_eq!(
            test_scope_line(1, ReportFormat::Text, false).as_deref(),
            Some(
                "1 of the findings is in test, fixture or example code and is not listed; \
                 --include-tests lists them"
            )
        );
        assert!(
            test_scope_line(1, ReportFormat::Json, false)
                .is_some_and(|l| l.starts_with("1 of the findings is in test"))
        );
        // Nothing to say: no finding in test code, or every one listed.
        assert_eq!(test_scope_line(0, ReportFormat::Json, false), None);
        assert_eq!(test_scope_line(3, ReportFormat::Text, true), None);
        assert_eq!(test_scope_line(3, ReportFormat::Json, true), None);
    }

    #[test]
    fn scan_arguments_parse_and_default_to_untrusted() {
        let cli = Cli::try_parse_from([
            "hunterkai-engine",
            "scan",
            "repo",
            "--format",
            "sarif",
            "--show",
            "candidate,plausible",
            "--threads",
            "2",
        ])
        .unwrap();
        let Command::Scan(args) = cli.command else {
            panic!("not a scan");
        };
        assert_eq!(args.format, FormatArg::Sarif);
        assert_eq!(
            tiers_of(args.show.as_ref()),
            Some([Tier::Candidate, Tier::Plausible].into_iter().collect())
        );
        assert_eq!(tiers_of(args.sarif_include.as_ref()), None);
        let config = scan_config(&args);
        assert!(!config.trusted);
        assert_eq!(config.threads, Some(2));

        let trusted =
            Cli::try_parse_from(["hunterkai-engine", "scan", "repo", "--trusted"]).unwrap();
        let Command::Scan(args) = trusted.command else {
            panic!("not a scan");
        };
        assert!(scan_config(&args).trusted);
        assert_eq!(scan_config(&args).policy_file, None);

        let with_policy = Cli::try_parse_from([
            "hunterkai-engine",
            "scan",
            "repo",
            "--policy",
            "route-policy.yaml",
        ])
        .unwrap();
        let Command::Scan(args) = with_policy.command else {
            panic!("not a scan");
        };
        let file = scan_config(&args).policy_file.unwrap();
        assert!(std::path::Path::new(&file).is_absolute());
        assert!(file.ends_with("route-policy.yaml"));
    }

    #[test]
    fn memory_budget_flags_set_the_scan_budgets() {
        let parse = |args: &[&str]| {
            let mut all = vec!["hunterkai-engine", "scan", "repo"];
            all.extend_from_slice(args);
            Cli::try_parse_from(all)
        };
        let config_of = |args: &[&str]| {
            let Command::Scan(args) = parse(args).unwrap().command else {
                panic!("not a scan");
            };
            scan_config(&args)
        };
        let plain = config_of(&[]);
        assert_eq!(
            plain.max_source_bytes,
            ScanConfig::default().max_source_bytes
        );
        assert_eq!(plain.max_program_values, None);
        let set = config_of(&["--max-source-bytes", "4096", "--max-values", "5000"]);
        assert_eq!(set.max_source_bytes, 4096);
        assert_eq!(set.max_program_values, Some(5000));
        let ceiling = hunterkai_flow::MAX_PROGRAM_VALUES.to_string();
        assert_eq!(
            config_of(&["--max-values", &ceiling]).max_program_values,
            Some(hunterkai_flow::MAX_PROGRAM_VALUES)
        );
        let past = (hunterkai_flow::MAX_PROGRAM_VALUES + 1).to_string();
        for bad in [
            ["--max-source-bytes", "0"],
            ["--max-values", "0"],
            ["--max-values", past.as_str()],
        ] {
            assert!(parse(&bad).is_err(), "{bad:?}");
        }
        // The defaults the help states are the defaults a scan uses.
        let mut cli = Cli::command();
        let help = cli
            .find_subcommand_mut("scan")
            .unwrap()
            .render_long_help()
            .to_string();
        let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
        for default in [
            ScanConfig::default().max_source_bytes,
            hunterkai_flow::WorkBounds::default().max_program_values,
        ] {
            assert!(help.contains(&format!("(default {default}")), "{help}");
        }
    }

    #[test]
    fn diff_arguments_make_a_diff_request() {
        let parse = |args: &[&str]| {
            let mut all = vec!["hunterkai-engine", "scan", "repo"];
            all.extend_from_slice(args);
            let Command::Scan(a) = Cli::try_parse_from(all).unwrap().command else {
                panic!("not a scan");
            };
            a
        };
        assert_eq!(diff_request(&parse(&[])).unwrap(), None);
        let git = diff_request(&parse(&["--diff", "origin/main"]))
            .unwrap()
            .unwrap();
        assert_eq!(
            git.base,
            DiffBase::Git {
                base: "origin/main".into(),
                git: None
            }
        );
        let listed = diff_request(&parse(&[
            "--changed-files",
            "changed.txt",
            "--base-results",
            "base.json",
        ]))
        .unwrap()
        .unwrap();
        let DiffBase::ChangedFiles(list) = &listed.base else {
            panic!("not a list");
        };
        assert!(list.is_absolute() && listed.base_results.unwrap().is_absolute());
        assert!(diff_request(&parse(&["--base-results", "base.json"])).is_err());
        assert!(diff_request(&parse(&["--diff=-c"])).is_err());
    }

    #[test]
    fn git_names_the_program_of_a_diff_scan_as_an_absolute_path() {
        let parse = |args: &[&str]| {
            let mut all = vec!["hunterkai-engine", "scan", "repo"];
            all.extend_from_slice(args);
            let Command::Scan(a) = Cli::try_parse_from(all).unwrap().command else {
                panic!("not a scan");
            };
            a
        };
        let program = std::env::temp_dir().join("tools").join("git");
        let program_arg = program.to_string_lossy().into_owned();
        let with_git = diff_request(&parse(&["--diff", "origin/main", "--git", &program_arg]))
            .unwrap()
            .unwrap();
        assert_eq!(
            with_git.base,
            DiffBase::Git {
                base: "origin/main".into(),
                git: Some(program.clone())
            }
        );
        // A relative path is refused, as the RPC refuses it.
        let relative = diff_request(&parse(&["--diff", "origin/main", "--git", "bin/git"]));
        assert_eq!(relative.unwrap_err(), "--git must be an absolute path");
        // Only a Git base is read with Git.
        for args in [
            vec!["--git", program_arg.as_str()],
            vec![
                "--changed-files",
                "changed.txt",
                "--git",
                program_arg.as_str(),
            ],
        ] {
            assert_eq!(
                diff_request(&parse(&args)).unwrap_err(),
                "--git applies only with --diff"
            );
        }
    }

    #[test]
    fn show_and_sarif_include_take_the_lists_of_fail_on() {
        let tiers = |args: &[&str]| {
            let mut all = vec!["hunterkai-engine", "scan", "repo"];
            all.extend_from_slice(args);
            let Command::Scan(a) = Cli::try_parse_from(all).unwrap().command else {
                panic!("not a scan");
            };
            (
                tiers_of(a.show.as_ref()),
                tiers_of(a.sarif_include.as_ref()),
            )
        };
        let every = tier_list_arg("all").unwrap().0;
        assert_eq!(
            tiers(&["--show", "all", "--sarif-include", "none"]),
            (Some(every), Some(BTreeSet::new()))
        );
        // An option given twice adds up.
        assert_eq!(
            tiers(&["--show", "candidate", "--show", "plausible,assist"]),
            (
                Some(
                    [Tier::Candidate, Tier::Plausible, Tier::Assist]
                        .into_iter()
                        .collect()
                ),
                None
            )
        );
    }

    #[test]
    fn fail_on_lists_take_all_and_none() {
        assert!(tier_list_arg("none").unwrap().0.is_empty());
        let all = tier_list_arg("all").unwrap().0;
        assert!(all.contains(&Tier::Plausible) && !all.contains(&Tier::Confirmed));
        assert_eq!(
            tier_list_arg("candidate, misuse-present").unwrap().0,
            [Tier::Candidate, Tier::MisusePresent].into_iter().collect()
        );
        for bad in ["", ",", "confirmed", "Candidate", "candidate,nope"] {
            assert!(tier_list_arg(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn usage_errors_are_rejected() {
        for bad in [
            vec!["hunterkai-engine", "scan", "repo", "--audit", "--trusted"],
            vec![
                "hunterkai-engine",
                "scan",
                "repo",
                "--show",
                "confirmed,nope",
            ],
            vec!["hunterkai-engine", "scan", "repo", "--threads", "0"],
            vec!["hunterkai-engine", "scan", "repo", "--format", "html"],
            vec!["hunterkai-engine", "scan"],
            vec!["hunterkai-engine", "serve", "extra"],
            vec!["hunterkai-engine", "verify"],
            vec!["hunterkai-engine", "verify", "b.json", "--format", "sarif"],
        ] {
            assert!(Cli::try_parse_from(&bad).is_err(), "{bad:?}");
        }
    }
}
