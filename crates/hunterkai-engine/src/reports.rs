//! Rendering a run's report in one format, and writing it to a file or a stream.
//!
//! The `show`, `sarif_include` and `limit` of a request (`docs/rpc.md`, section 3.8) map onto
//! [`ReportOptions`]:
//!
//! * `text` and `md` list the `show` tiers and count the others. By default (Validated, Validated ·
//!   policy, misuse present and candidates) they list a few entries of each rule and say how many
//!   findings they leave out; with `show` they list every finding of those tiers. `limit` caps how
//!   many findings they list in full; an entry may also name a few candidates that start at its
//!   source line;
//! * `sarif` emits exactly the `sarif_include` tiers as results (default: the `show` default and
//!   Unresolved, so a finding a judge objected to stays in SARIF); the Validated, Validated ·
//!   policy and misuse tiers among them that are also shown are `kind: fail`, every other result
//!   `kind: review`;
//! * `json` always carries every printable finding and the coverage ledger.
//!
//! `text` and `md` end with the command that explains the first listed finding.
//!
//! With the scan's route inventory ([`render_with_routes`]), `text` says in one line how many
//! routes there are and lists them when the request asks for `routes`; `md` carries the inventory's
//! section; neither mentions routes in a diff scan unless the request asks. `json` and `sarif` carry it (`route_inventory`, and the run property `hk.routes`), whole or
//! as a bounded summary that points at the run's `inventory.json`.
//!
//! A finding a judge objected to is printed by `text` and `md` with the place the model cited
//! and what the engine made of the objection: certified (the finding is Unresolved) or disputed
//! (it stays listed) ([`render_with_judgements`]).
//!
//! "Confirmed" never renders: the renderers withhold it whatever a request asks for.

use std::collections::BTreeSet;
use std::io::{self, ErrorKind, Seek, Write};
use std::path::Path;

use hunterkai_core::Tier;
use hunterkai_core::inventory::RouteInventory;
use hunterkai_core::ledger::CoverageLedger;
use hunterkai_core::record::Finding;
use hunterkai_misuse::mask_known_secrets;
use hunterkai_report::{
    Format, Objection, Rendered, ReportError, ReportInput, ReportOptions, RoutesInput, ScanMeta,
    Written,
};

/// A report format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportFormat {
    Text,
    Json,
    Sarif,
    Markdown,
}

impl ReportFormat {
    /// Parse a format name: `text`, `json`, `sarif` or `md`.
    pub fn parse(s: &str) -> Option<ReportFormat> {
        match s {
            "text" => Some(ReportFormat::Text),
            "json" => Some(ReportFormat::Json),
            "sarif" => Some(ReportFormat::Sarif),
            "md" => Some(ReportFormat::Markdown),
            _ => None,
        }
    }

    /// The format's name.
    pub fn as_str(self) -> &'static str {
        match self {
            ReportFormat::Text => "text",
            ReportFormat::Json => "json",
            ReportFormat::Sarif => "sarif",
            ReportFormat::Markdown => "md",
        }
    }

    fn renderer(self) -> Format {
        match self {
            ReportFormat::Text => Format::Text { color: false },
            ReportFormat::Json => Format::Json,
            ReportFormat::Sarif => Format::Sarif,
            ReportFormat::Markdown => Format::Markdown,
        }
    }
}

/// What to render.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportRequest {
    /// Tiers listed in full in `text` and `md` (default: [`Tier::shown_by_default`]).
    pub show: Option<BTreeSet<Tier>>,
    /// Tiers SARIF emits as results (default: [`default_sarif_include`]).
    pub sarif_include: Option<BTreeSet<Tier>>,
    /// Most findings `text` and `md` list in full.
    pub limit: Option<usize>,
    /// List findings in test scope too. Without it, `text`, `md` and `sarif` leave them out
    /// (`text` and `md` say how many); `json` always carries every finding with its `scope`.
    pub include_tests: bool,
    /// List the routes in `text`, which otherwise says in one line how many there are, and in
    /// the `text` and `md` reports of a diff scan, which otherwise leave them out.
    pub routes: bool,
}

/// Parse a tier name (`candidate`, `misuse-present`, ...).
pub fn parse_tier(s: &str) -> Option<Tier> {
    serde_json::from_value(serde_json::Value::String(s.to_string())).ok()
}

/// The name of a printable tier, as `parse_tier` reads it; `None` for the word-locked tier.
pub fn tier_name(tier: Tier) -> Option<&'static str> {
    if !tier.renderable() {
        return None;
    }
    Some(match tier {
        Tier::Validated => "validated",
        Tier::ValidatedPolicy => "validated-policy",
        Tier::MisusePresent => "misuse-present",
        Tier::Candidate => "candidate",
        Tier::AgentObserved => "agent-observed",
        Tier::Plausible => "plausible",
        Tier::Assist => "assist",
        Tier::Unresolved => "unresolved",
        Tier::Suppressed => "suppressed",
        Tier::Confirmed => return None,
    })
}

/// The tiers shown by default.
pub fn default_show() -> BTreeSet<Tier> {
    [
        Tier::Validated,
        Tier::ValidatedPolicy,
        Tier::MisusePresent,
        Tier::Candidate,
    ]
    .into_iter()
    .filter(|t| t.shown_by_default())
    .collect()
}

/// The tiers SARIF emits by default: the tiers shown by default, and Unresolved. Only a judge's
/// accepted objection makes a finding Unresolved, and such a finding is never dropped from SARIF;
/// it is a `kind: review` result there.
pub fn default_sarif_include() -> BTreeSet<Tier> {
    let mut tiers = default_show();
    tiers.insert(Tier::Unresolved);
    tiers
}

/// The renderer options of a request in a format.
pub fn options(format: ReportFormat, req: &ReportRequest) -> ReportOptions {
    let mut o = ReportOptions::default();
    let show = req.show.clone().unwrap_or_else(default_show);
    match format {
        ReportFormat::Sarif => {
            let include = req
                .sarif_include
                .clone()
                .unwrap_or_else(default_sarif_include);
            o.show = show.intersection(&include).copied().collect();
            o.sarif_include = include;
        }
        ReportFormat::Text | ReportFormat::Markdown => {
            o.show = show;
            if req.show.is_some() {
                // Tiers asked for by name are listed whole.
                o.candidate_limit = None;
                o.rule_limit = None;
            }
            if let Some(limit) = req.limit {
                o.max_results = limit;
                o.candidate_limit = Some(limit);
            }
        }
        ReportFormat::Json => {}
    }
    o
}

/// Render a report without the route inventory and without the closing command.
pub fn render(
    format: ReportFormat,
    findings: &[Finding],
    ledger: &CoverageLedger,
    meta: &ScanMeta,
    req: &ReportRequest,
) -> Result<Rendered, ReportError> {
    render_carrying(format, findings, ledger, meta, req, None, &[])
}

/// What the renderer reads for a request.
fn input<'a>(
    format: ReportFormat,
    findings: &'a [Finding],
    ledger: &'a CoverageLedger,
    meta: &ScanMeta,
    req: &ReportRequest,
    objections: &'a [Objection],
) -> ReportInput<'a> {
    ReportInput {
        findings,
        ledger,
        meta: meta.clone(),
        options: options(format, req),
        lines: None,
        objections,
        without_tests: !req.include_tests && format != ReportFormat::Json,
    }
}

/// Render a report; `json` and `sarif` carry `routes` when it is given.
fn render_carrying(
    format: ReportFormat,
    findings: &[Finding],
    ledger: &CoverageLedger,
    meta: &ScanMeta,
    req: &ReportRequest,
    routes: Option<&RoutesInput<'_>>,
    objections: &[Objection],
) -> Result<Rendered, ReportError> {
    let input = input(format, findings, ledger, meta, req, objections);
    let mut rendered = hunterkai_report::render_with_routes(format.renderer(), &input, routes)?;
    let hidden = if input.without_tests {
        findings.iter().filter(|f| !f.scope.is_production()).count() as u64
    } else {
        0
    };
    if hidden > 0 && matches!(format, ReportFormat::Text | ReportFormat::Markdown) {
        if !rendered.output.is_empty() && !rendered.output.ends_with('\n') {
            rendered.output.push('\n');
        }
        rendered.output.push_str(&tests_hidden_line(hidden));
    }
    Ok(rendered)
}

/// The line `text` and `md` reports end with when they leave findings in test scope out.
/// Engine text only.
pub fn tests_hidden_line(hidden: u64) -> String {
    let (noun, verb) = if hidden == 1 {
        ("finding", "is")
    } else {
        ("findings", "are")
    };
    format!(
        "\n{} {noun} in test, fixture or example code {verb} not listed. --include-tests lists \
         them.\n",
        hunterkai_report::Count(hidden)
    )
}

/// Render a report with the route inventory: `text` and `md` carry what [`ReportRequest::routes`]
/// says of it (see [`crate::inventory::report`]); `json` carries it under `route_inventory` and `sarif` as the run
/// property `hk.routes`, never as results, whole or as a bounded summary that points at the run's
/// `inventory.json` (`hunterkai_report::routes`). Repository strings in it are masked with the
/// known secret formats.
pub fn render_with_routes(
    format: ReportFormat,
    findings: &[Finding],
    ledger: &CoverageLedger,
    meta: &ScanMeta,
    req: &ReportRequest,
    routes: Option<&RouteInventory>,
) -> Result<Rendered, ReportError> {
    render_with_judgements(format, findings, ledger, meta, req, routes, &[])
}

/// [`render_with_routes`], with the objections judges made to the run's findings, certified or
/// disputed (`crate::claims::objections`): `text` and `md` print each under its finding.
pub fn render_with_judgements(
    format: ReportFormat,
    findings: &[Finding],
    ledger: &CoverageLedger,
    meta: &ScanMeta,
    req: &ReportRequest,
    routes: Option<&RouteInventory>,
    objections: &[Objection],
) -> Result<Rendered, ReportError> {
    let carried = routes.map(|inventory| RoutesInput {
        inventory,
        mask: &mask_known_secrets,
    });
    let mut rendered = render_carrying(
        format,
        findings,
        ledger,
        meta,
        req,
        carried.as_ref(),
        objections,
    )?;
    if let Some(inventory) = routes {
        use crate::inventory::report::{markdown_section, summary_line, text_section};
        let full_scan = meta.diff.is_none();
        let section = match format {
            ReportFormat::Text if req.routes => text_section(inventory),
            ReportFormat::Text if full_scan => summary_line(inventory),
            ReportFormat::Markdown if req.routes || full_scan => markdown_section(inventory),
            _ => String::new(),
        };
        rendered.output.push_str(&section);
    }
    // Last, after every section: a terminal shows the end of a report.
    if let Some(next) = &rendered.next_step {
        rendered.output.push('\n');
        rendered.output.push_str(next);
        rendered.output.push('\n');
    }
    Ok(rendered)
}

/// Write what [`render_with_routes`] gives to `out`. `json` and `sarif`, which hold every finding,
/// are written piece by piece and never whole in memory; up to `threads` threads print their
/// findings. The bytes are the same at every number of threads. When this fails, `out` may have
/// taken a part of the report.
#[allow(clippy::too_many_arguments)]
pub fn write_with_routes(
    format: ReportFormat,
    findings: &[Finding],
    ledger: &CoverageLedger,
    meta: &ScanMeta,
    req: &ReportRequest,
    routes: Option<&RouteInventory>,
    threads: usize,
    out: &mut dyn Write,
) -> Result<Written, ReportError> {
    write_with_judgements(
        format,
        findings,
        ledger,
        meta,
        req,
        routes,
        &[],
        threads,
        out,
    )
}

/// [`write_with_routes`] with the objections judges made ([`render_with_judgements`]).
#[allow(clippy::too_many_arguments)]
pub fn write_with_judgements(
    format: ReportFormat,
    findings: &[Finding],
    ledger: &CoverageLedger,
    meta: &ScanMeta,
    req: &ReportRequest,
    routes: Option<&RouteInventory>,
    objections: &[Objection],
    threads: usize,
    out: &mut dyn Write,
) -> Result<Written, ReportError> {
    match format {
        ReportFormat::Json | ReportFormat::Sarif => {
            let carried = routes.map(|inventory| RoutesInput {
                inventory,
                mask: &mask_known_secrets,
            });
            hunterkai_report::write_with_routes(
                format.renderer(),
                &input(format, findings, ledger, meta, req, objections),
                carried.as_ref(),
                threads,
                out,
            )
        }
        ReportFormat::Text | ReportFormat::Markdown => {
            let rendered =
                render_with_judgements(format, findings, ledger, meta, req, routes, objections)?;
            out.write_all(rendered.output.as_bytes())?;
            Ok(Written {
                notes: rendered.notes,
                listed: rendered.listed,
            })
        }
    }
}

/// Counts the bytes written through it.
pub struct Counted<'a> {
    pub out: &'a mut dyn Write,
    pub bytes: u64,
}

impl Write for Counted<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.out.write(bytes)?;
        self.bytes = self.bytes.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// What a path that a report is written to names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    /// A file: written completely or not at all.
    File,
    /// Something that exists and is no regular file, such as a named pipe or `/dev/null`: opened
    /// and written to as it is.
    Stream,
    /// The standard output of this process, by one of its names (`/dev/stdout`, `/dev/fd/1`).
    StandardOutput,
    /// Another open file of this process (`/dev/fd/3`, as a shell passes it for `>(...)`),
    /// written to like a stream.
    Descriptor,
}

/// What `path` names, or why no report can be written there. A link is no destination of its own:
/// it is replaced by the report, so a link inside a scanned repository never leads the report
/// elsewhere. Only the links of `/dev` and `/proc` are followed.
pub fn destination(path: &Path) -> io::Result<Destination> {
    if cfg!(unix)
        && let Some(descriptor) = descriptor(path)
    {
        return match descriptor {
            "0" => Err(io::Error::other("it is standard input")),
            "1" => Ok(Destination::StandardOutput),
            _ => match std::fs::metadata(path)?.file_type() {
                kind if kind.is_dir() => Err(ErrorKind::IsADirectory.into()),
                kind if kind.is_file() || is_stream(kind) => Ok(Destination::Descriptor),
                _ => Err(io::Error::other("it is no file, pipe or terminal")),
            },
        };
    }
    let mut kind = match std::fs::symlink_metadata(path) {
        Ok(m) => m.file_type(),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Destination::File),
        Err(e) => return Err(e),
    };
    if kind.is_symlink() {
        if !in_system_folder(path) {
            return Ok(Destination::File);
        }
        kind = std::fs::metadata(path)?.file_type();
    }
    if kind.is_file() {
        Ok(Destination::File)
    } else if kind.is_dir() {
        Err(io::Error::new(ErrorKind::IsADirectory, "it is a folder"))
    } else if is_stream(kind) {
        Ok(Destination::Stream)
    } else {
        Err(io::Error::other("it is no file, pipe or terminal"))
    }
}

/// The descriptor of this process that `path` names: `1` for `/dev/stdout`.
fn descriptor(path: &Path) -> Option<&str> {
    let path = path.to_str()?;
    match path {
        "/dev/stdin" => Some("0"),
        "/dev/stdout" => Some("1"),
        "/dev/stderr" => Some("2"),
        _ => path
            .strip_prefix("/dev/fd/")
            .or_else(|| path.strip_prefix("/proc/self/fd/")),
    }
}

/// True for an entry of `/dev` itself or of `/proc`, whose links lead to devices and open files.
fn in_system_folder(path: &Path) -> bool {
    cfg!(unix)
        && std::fs::canonicalize(folder_of(path))
            .is_ok_and(|folder| folder == Path::new("/dev") || folder.starts_with("/proc"))
}

/// A pipe or a character device. A block device holds a disk, which a report would overwrite.
#[cfg(unix)]
fn is_stream(kind: std::fs::FileType) -> bool {
    use std::os::unix::fs::FileTypeExt;
    kind.is_fifo() || kind.is_char_device()
}

#[cfg(not(unix))]
fn is_stream(_kind: std::fs::FileType) -> bool {
    false
}

fn folder_of(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Fail when no report can be written to `path`: before a scan, so that its work is not lost. A
/// file is tried with an empty temporary file beside it. A pipe is not opened: its reader would
/// take that for the end of the report.
pub fn check_destination(path: &Path) -> io::Result<()> {
    if destination(path)? == Destination::File
        && let Err(e) = temporary_beside(path)
    {
        // Its own text names the temporary file.
        let kind = e.kind();
        let why = match kind {
            ErrorKind::NotFound => "its folder does not exist".to_string(),
            _ => format!("no file can be made in its folder ({kind})"),
        };
        return Err(io::Error::new(kind, why));
    }
    Ok(())
}

/// Write `content` to `path`: to a file completely or not at all ([`write_atomic`]), to anything
/// else that exists as it is.
pub fn write_report(path: &Path, content: &[u8]) -> io::Result<()> {
    write_report_with(path, |out| out.write_all(content))
}

/// [`write_report`] for a report that `fill` writes piece by piece. When `fill` fails, a file is
/// left as it was, while a pipe or an open file may have taken a part.
pub fn write_report_with<T, E: From<io::Error>>(
    path: &Path,
    fill: impl FnOnce(&mut dyn Write) -> Result<T, E>,
) -> Result<T, E> {
    match destination(path)? {
        Destination::File => write_atomic_with(path, fill),
        Destination::StandardOutput => fill_buffered(io::stdout().lock(), fill),
        Destination::Stream | Destination::Descriptor => {
            fill_buffered(std::fs::OpenOptions::new().append(true).open(path)?, fill)
        }
    }
}

/// Give `fill` a buffer in front of `out`, and empty the buffer when it is done.
fn fill_buffered<T, E: From<io::Error>>(
    out: impl Write,
    fill: impl FnOnce(&mut dyn Write) -> Result<T, E>,
) -> Result<T, E> {
    let mut out = io::BufWriter::with_capacity(256 * 1024, out);
    let value = fill(&mut out)?;
    out.flush()?;
    Ok(value)
}

fn temporary_beside(path: &Path) -> io::Result<tempfile::NamedTempFile> {
    tempfile::Builder::new()
        .prefix(".hunterkai-report-")
        .tempfile_in(folder_of(path))
}

/// Write `content` to the file `path` atomically: a temporary file in the same directory, then a
/// rename. Nothing is left half-written at `path` when this fails, and a file that was there keeps
/// its permissions.
pub fn write_atomic(path: &Path, content: &[u8]) -> io::Result<()> {
    write_atomic_with(path, |out| out.write_all(content))
}

/// [`write_atomic`] for content that `fill` writes piece by piece.
///
/// Rendering a large report takes a while, in which the process may be ended. So `fill` writes to
/// a file that ends with the process ([`tempfile::tempfile_in`]: one without a name, or one the
/// system deletes when it is closed), and the file that is renamed to `path` exists only while
/// the finished content is copied to it.
pub fn write_atomic_with<T, E: From<io::Error>>(
    path: &Path,
    fill: impl FnOnce(&mut dyn Write) -> Result<T, E>,
) -> Result<T, E> {
    let mut rendered = tempfile::tempfile_in(folder_of(path))?;
    let value = fill_buffered(&mut rendered, fill)?;
    rendered.rewind()?;
    let mut tmp = temporary_beside(path)?;
    io::copy(&mut rendered, tmp.as_file_mut())?;
    drop(rendered);
    #[cfg(unix)]
    if let Ok(before) = std::fs::symlink_metadata(path)
        && before.is_file()
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = before.permissions().mode() & 0o777;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_and_tiers_parse() {
        for f in ["text", "json", "sarif", "md"] {
            assert_eq!(ReportFormat::parse(f).map(ReportFormat::as_str), Some(f));
        }
        assert_eq!(ReportFormat::parse("html"), None);
        assert_eq!(parse_tier("misuse-present"), Some(Tier::MisusePresent));
        assert_eq!(parse_tier("candidate"), Some(Tier::Candidate));
        assert_eq!(parse_tier("Candidate"), None);
    }

    #[test]
    fn sarif_emits_exactly_the_included_tiers() {
        let req = ReportRequest {
            show: None,
            sarif_include: Some([Tier::Plausible].into_iter().collect()),
            limit: None,
            include_tests: false,
            routes: false,
        };
        let o = options(ReportFormat::Sarif, &req);
        assert!(o.show.is_empty());
        assert_eq!(o.sarif_include, [Tier::Plausible].into_iter().collect());
        let o = options(ReportFormat::Sarif, &ReportRequest::default());
        assert_eq!(o.show, default_show());
        // By default SARIF also holds the findings a judge objected to, as review results.
        assert_eq!(o.sarif_include, default_sarif_include());
        assert!(o.sarif_include.contains(&Tier::Unresolved));
        assert!(!o.show.contains(&Tier::Unresolved));
    }

    #[test]
    fn a_limit_caps_text_listings() {
        let req = ReportRequest {
            limit: Some(3),
            ..ReportRequest::default()
        };
        let o = options(ReportFormat::Text, &req);
        assert_eq!((o.max_results, o.candidate_limit), (3, Some(3)));
    }

    #[test]
    fn tiers_asked_for_by_name_are_listed_whole() {
        let o = options(ReportFormat::Text, &ReportRequest::default());
        assert!(o.candidate_limit.is_some() && o.rule_limit.is_some());
        let req = ReportRequest {
            show: Some([Tier::Candidate].into_iter().collect()),
            ..ReportRequest::default()
        };
        let o = options(ReportFormat::Text, &req);
        assert_eq!((o.candidate_limit, o.rule_limit), (None, None));
        let req = ReportRequest {
            limit: Some(20),
            ..req
        };
        assert_eq!(options(ReportFormat::Text, &req).max_results, 20);
    }

    #[test]
    fn atomic_writes_replace_and_leave_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("report.sarif");
        write_atomic(&target, b"one").unwrap();
        write_atomic(&target, b"two").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"two");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        assert!(write_atomic(&dir.path().join("missing").join("r.txt"), b"x").is_err());
        // A report that fails half-way leaves the earlier one, and nothing else.
        let failed = write_atomic_with(&target, |out| {
            out.write_all(b"three")?;
            Err::<(), _>(io::Error::other("planted by a test"))
        });
        assert!(failed.is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"two");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_report_that_is_being_rendered_has_no_file_an_interruption_would_leave() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("report.json");
        let names = || -> Vec<String> {
            std::fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        };
        let content = b"a piece of a report\n".repeat(50_000);
        write_atomic_with(&target, |out| {
            out.write_all(&content)?;
            out.flush()?;
            // Windows lists the file that it deletes when the process ends.
            let left: Vec<String> = names()
                .into_iter()
                .filter(|n| cfg!(not(windows)) || n.starts_with(".hunterkai-report-"))
                .collect();
            assert_eq!(left, Vec::<String>::new());
            Ok::<(), io::Error>(())
        })
        .unwrap();
        assert_eq!(names(), ["report.json"]);
        assert_eq!(std::fs::read(&target).unwrap(), content);
    }

    #[test]
    fn a_destination_is_checked_without_leaving_anything_behind() {
        let dir = tempfile::tempdir().unwrap();
        let report = dir.path().join("report.json");
        check_destination(&report).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        let folder = check_destination(dir.path()).unwrap_err();
        assert_eq!(folder.to_string(), "it is a folder");
        let missing = check_destination(&dir.path().join("missing").join("r.txt")).unwrap_err();
        assert_eq!(missing.to_string(), "its folder does not exist");
        write_report(&report, b"{}").unwrap();
        assert_eq!(std::fs::read(&report).unwrap(), b"{}");
        assert_eq!(destination(&report).unwrap(), Destination::File);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_is_replaced_keeps_its_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("report.sarif");
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        write_report(&target, b"one").unwrap();
        assert_eq!(mode(&target), 0o600);
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_report(&target, b"two").unwrap();
        assert_eq!(
            (mode(&target), std::fs::read(&target).unwrap()),
            (0o644, b"two".to_vec())
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_replaced_and_what_it_leads_to_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let (kept, link) = (dir.path().join("kept.txt"), dir.path().join("report.txt"));
        std::fs::write(&kept, "kept").unwrap();
        for target in [kept.as_path(), Path::new("/dev/null")] {
            std::os::unix::fs::symlink(target, &link).unwrap();
            write_report(&link, b"report").unwrap();
            assert!(std::fs::symlink_metadata(&link).unwrap().is_file());
            assert_eq!(std::fs::read(&link).unwrap(), b"report");
            std::fs::remove_file(&link).unwrap();
        }
        assert_eq!(std::fs::read(&kept).unwrap(), b"kept");
    }

    #[cfg(unix)]
    #[test]
    fn standard_output_and_streams_are_recognised() {
        let of = |path: &str| destination(Path::new(path)).unwrap();
        for name in ["/dev/stdout", "/dev/fd/1", "/proc/self/fd/1"] {
            assert_eq!(of(name), Destination::StandardOutput, "{name}");
        }
        assert_eq!(of("/dev/fd/2"), Destination::Descriptor);
        assert_eq!(of("/dev/null"), Destination::Stream);
        // Standard input, and a descriptor that nobody opened.
        for name in ["/dev/stdin", "/dev/fd/0", "/dev/fd/987654"] {
            assert!(check_destination(Path::new(name)).is_err(), "{name}");
        }
        // A socket cannot be opened by a path.
        let (socket, _other) = std::os::unix::net::UnixStream::pair().unwrap();
        let name = format!("/dev/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&socket));
        assert!(check_destination(Path::new(&name)).is_err(), "{name}");
        check_destination(Path::new("/dev/null")).unwrap();
        write_report(Path::new("/dev/null"), b"report").unwrap();
    }
}
