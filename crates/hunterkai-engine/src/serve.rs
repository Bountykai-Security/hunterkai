//! `hunterkai-engine serve`: the JSON-RPC sidecar of the `hunterkai` CLI (`docs/rpc.md`).
//!
//! A reader thread reads request lines from standard input; the main thread answers them one
//! at a time, in arrival order, and writes responses and `progress` notifications to standard
//! output, one message per line. Diagnostics go to standard error. When standard input ends
//! without a `shutdown`, the engine exits with status 0; if a request is running then (a scan,
//! say), it is abandoned and the analysis workers are stopped first, so a client that was killed
//! leaves no engine behind.

use std::collections::BTreeSet;
use std::io::{self, BufReader, BufWriter, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use hunterkai_core::atoms::ClaimAtom;
use hunterkai_core::config::ScanConfig;
use hunterkai_core::inventory::RouteInventory;
use hunterkai_core::{BlockingCause, ClaimType, Disposition, SCHEMA_VERSION, Tier};
use hunterkai_ledger::StateStore;
use hunterkai_report::gate;
use hunterkai_report::{DiffScope, ReportError};
use hunterkai_universe::GitListingOptions;
use serde_json::{Map, Value, json};

use crate::claims::{self, ClaimContext, Dispute, ObjectionState};
use crate::diff::{DiffBase, DiffRequest};
use crate::evidence::{self, Judge, JudgeRole, JudgedFinding, NotJudged, Submission, Usage};
use crate::explain;
use crate::graph::{self, GraphError, RunGraph};
use crate::graph_queries::{self, CallersOf};
use crate::inventory::store::{self as inventory_store, InventoryError};
use crate::progress::{Pacer, Update};
use crate::redact::REDACTION_VERSION;
use crate::reports::{self, Destination, ReportFormat, ReportRequest};
use crate::review::{self, Confirmation};
use crate::rpc::{self, Incoming, Line, RpcError};
use crate::runs::{self, LoadedRun, RunError};
use crate::scan::{self, Engine};
use crate::supervisor;
use crate::verify::{self, VerifyError};

/// The methods this engine implements.
pub const METHODS: [&str; 23] = [
    "initialize",
    "scan",
    "findings",
    "explain",
    "coverage",
    "slice",
    "submit_claims",
    "report",
    "expand",
    "callers",
    "guards",
    "list_validated",
    "dismiss",
    "remove_dismissal",
    "list_dismissals",
    "write_baseline",
    "read_baseline",
    "bundle",
    "verify",
    "inventory",
    "policy_draft",
    "policy_check",
    "shutdown",
];

/// Runs kept loaded in memory.
const CACHED_RUNS: usize = 2;
/// Default and largest page of `findings`.
const DEFAULT_LIMIT: u64 = 100;
const MAX_LIMIT: u64 = 1000;
/// Default caps of `coverage` and `slice` text.
const DEFAULT_COVERAGE_CHARS: u64 = 8_000;
const DEFAULT_SLICE_CHARS: u64 = 24_000;
// A default slice holds every check-site window and joined gap the engine adds to it.
const _: () = assert!(DEFAULT_SLICE_CHARS >= evidence::SLICE_READ_CHARS as u64);
/// Most atoms in one submission.
const MAX_ATOMS: usize = 256;
/// Longest judge field (provider, model, prompt).
const MAX_JUDGE_FIELD: usize = 256;
/// Largest report content returned inline (larger reports need an output file).
const MAX_INLINE_REPORT: usize = 48 * 1024 * 1024;
/// After `shutdown`, how long the engine waits for requests the client already wrote, to
/// answer them with `shutting_down`.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_millis(100);

/// Standard output, shared by responses and notifications.
struct Output {
    w: Mutex<BufWriter<io::Stdout>>,
}

impl Output {
    fn send(&self, message: &Value) {
        let bytes = rpc::encode(message);
        let mut w = self.w.lock().unwrap_or_else(|p| p.into_inner());
        let _ = w.write_all(&bytes);
        let _ = w.flush();
    }
}

enum Input {
    Line(Line),
    End,
}

/// Run the sidecar until `shutdown` or the end of its input.
pub fn serve() -> ExitCode {
    let out = Arc::new(Output {
        w: Mutex::new(BufWriter::new(io::stdout())),
    });
    let worker_program =
        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("hunterkai-engine"));
    let busy = Arc::new(AtomicBool::new(false));
    let client_gone = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<Input>();
    {
        let (busy, client_gone) = (busy.clone(), client_gone.clone());
        let spawned = std::thread::Builder::new()
            .name("rpc-reader".into())
            .spawn(move || {
                let mut input = BufReader::new(io::stdin().lock());
                loop {
                    match rpc::read_line(&mut input, rpc::MAX_REQUEST_BYTES) {
                        Ok(Some(line)) => {
                            if tx.send(Input::Line(line)).is_err() {
                                return;
                            }
                        }
                        Ok(None) | Err(_) => {
                            client_gone.store(true, Ordering::SeqCst);
                            if busy.load(Ordering::SeqCst) {
                                // The client went away while a request runs: abandon it.
                                supervisor::kill_all_workers();
                                std::process::exit(0);
                            }
                            let _ = tx.send(Input::End);
                            return;
                        }
                    }
                }
            });
        if let Err(e) = spawned {
            eprintln!("hunterkai-engine: cannot read requests: {e}");
            return ExitCode::from(3);
        }
    }

    let mut server = Server {
        out: out.clone(),
        worker_program,
        engine: None,
        cache: Vec::new(),
        graphs: Vec::new(),
        inventories: Vec::new(),
        shutting_down: false,
    };
    while let Ok(input) = rx.recv() {
        let Input::Line(line) = input else { break };
        busy.store(true, Ordering::SeqCst);
        if client_gone.load(Ordering::SeqCst) {
            break;
        }
        if let Some(response) = server.dispatch(line) {
            out.send(&response);
        }
        busy.store(false, Ordering::SeqCst);
        if server.shutting_down {
            // Answer what the client already wrote (given a moment to arrive), then exit.
            while let Ok(Input::Line(line)) = rx.recv_timeout(SHUTDOWN_GRACE) {
                if let Line::Text(bytes) = line
                    && let Incoming::Request { id, .. } = rpc::parse_line(&bytes)
                {
                    out.send(&rpc::error(&id, &RpcError::shutting_down()));
                }
            }
            break;
        }
    }
    ExitCode::SUCCESS
}

struct Server {
    out: Arc<Output>,
    worker_program: PathBuf,
    engine: Option<Engine>,
    cache: Vec<LoadedRun>,
    /// Graphs of recently queried runs, by scan id (at most [`CACHED_RUNS`]).
    graphs: Vec<(String, Arc<RunGraph>)>,
    /// Route inventories of recently queried runs, by scan id (at most [`CACHED_RUNS`]).
    inventories: Vec<(String, Arc<RouteInventory>)>,
    shutting_down: bool,
}

/// Parameter access with type checks.
struct Params(Map<String, Value>);

impl Params {
    fn new(p: Option<Value>) -> Params {
        match p {
            Some(Value::Object(m)) => Params(m),
            _ => Params(Map::new()),
        }
    }

    fn get(&self, key: &str) -> Option<&Value> {
        self.0.get(key).filter(|v| !v.is_null())
    }

    fn str(&self, key: &str) -> Result<Option<&str>, RpcError> {
        match self.get(key) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s)),
            Some(_) => Err(RpcError::invalid_params(format!("{key} must be a string"))),
        }
    }

    fn req_str(&self, key: &str) -> Result<&str, RpcError> {
        self.str(key)?
            .ok_or_else(|| RpcError::invalid_params(format!("{key} is required")))
    }

    fn bool(&self, key: &str) -> Result<Option<bool>, RpcError> {
        match self.get(key) {
            None => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(RpcError::invalid_params(format!(
                "{key} must be true or false"
            ))),
        }
    }

    fn count(&self, key: &str) -> Result<Option<u64>, RpcError> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => v.as_u64().map(Some).ok_or_else(|| {
                RpcError::invalid_params(format!("{key} must be a non-negative integer"))
            }),
        }
    }

    fn strings(&self, key: &str) -> Result<Option<Vec<&str>>, RpcError> {
        match self.get(key) {
            None => Ok(None),
            Some(Value::Array(items)) => items
                .iter()
                .map(|v| {
                    v.as_str().ok_or_else(|| {
                        RpcError::invalid_params(format!("{key} must be a list of strings"))
                    })
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Some),
            Some(_) => Err(RpcError::invalid_params(format!("{key} must be a list"))),
        }
    }

    /// A node or function id: an integer from 1 to 2^32 - 1.
    fn id(&self, key: &str) -> Result<Option<u32>, RpcError> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n > 0)
                .map(Some)
                .ok_or_else(|| {
                    RpcError::invalid_params(format!(
                        "{key} must be an integer from 1 to {}",
                        u32::MAX
                    ))
                }),
        }
    }

    /// A page size: `default` when absent, at most `max`.
    fn limit(&self, key: &str, default: usize, max: usize) -> Result<usize, RpcError> {
        match self.count(key)? {
            None => Ok(default),
            Some(n) if n <= max as u64 => Ok(usize::try_from(n).unwrap_or(max)),
            Some(_) => Err(RpcError::invalid_params(format!("{key} is at most {max}"))),
        }
    }

    /// A text cap of a graph query: the default when absent, larger values capped.
    fn text_chars(&self) -> Result<usize, RpcError> {
        Ok(self
            .count("max_chars")?
            .map_or(graph_queries::DEFAULT_TEXT_CHARS, |n| {
                usize::try_from(n).unwrap_or(usize::MAX)
            })
            .min(graph_queries::MAX_TEXT_CHARS))
    }

    /// Refuse parameters the method does not take.
    fn only(&self, keys: &[&str]) -> Result<(), RpcError> {
        match self.0.keys().find(|k| !keys.contains(&k.as_str())) {
            Some(k) => Err(RpcError::invalid_params(format!(
                "unknown parameter {:?}",
                cut(k)
            ))),
            None => Ok(()),
        }
    }

    fn tiers(&self, key: &str) -> Result<Option<BTreeSet<Tier>>, RpcError> {
        let Some(items) = self.strings(key)? else {
            return Ok(None);
        };
        items
            .into_iter()
            .map(|s| {
                reports::parse_tier(s).ok_or_else(|| {
                    RpcError::invalid_params(format!("{key}: unknown tier {:?}", cut(s)))
                })
            })
            .collect::<Result<BTreeSet<_>, _>>()
            .map(Some)
    }
}

fn cut(s: &str) -> String {
    s.chars().take(64).collect()
}

fn to_json<T: serde::Serialize>(v: &T) -> Result<Value, RpcError> {
    serde_json::to_value(v).map_err(|e| RpcError::internal(format!("serialization failed: {e}")))
}

/// A skeptic's objection as `submit_claims` reports it: what the engine made of it, the node and
/// mechanism cited, the engine's reason, and where the node is when the engine located it.
fn objection_json(state: &str, d: &Dispute) -> Value {
    let mut v = json!({
        "state": state,
        "node": d.node,
        "mechanism": d.mechanism,
        "reason": d.reason,
    });
    if let Some(site) = &d.site {
        v["location"] = json!({ "path": site.path, "line": site.span.start_line });
    }
    v
}

fn absolute(path: &str, key: &str) -> Result<PathBuf, RpcError> {
    let p = PathBuf::from(path);
    if path.is_empty() || !p.is_absolute() {
        return Err(RpcError::invalid_params(format!(
            "{key} must be an absolute path"
        )));
    }
    Ok(p)
}

/// The optional `git` param of `scan` and `verify`: the absolute path of the Git program the
/// file universe's listing may run (`docs/rpc.md`, section 3.2). The universe checks it again
/// against the scan root before running it.
fn git_program(p: &Params) -> Result<Option<PathBuf>, RpcError> {
    p.str("git")?.map(|g| absolute(g, "git")).transpose()
}

impl Server {
    /// Answer one line, or `None` for a notification.
    fn dispatch(&mut self, line: Line) -> Option<Value> {
        let bytes = match line {
            Line::Text(b) => b,
            Line::TooLong => {
                return Some(rpc::error(
                    &Value::Null,
                    &RpcError::invalid_request("the request line is longer than 1 MiB"),
                ));
            }
        };
        match rpc::parse_line(&bytes) {
            Incoming::Invalid { id, error } => Some(rpc::error(&id, &error)),
            Incoming::Notification { .. } => None,
            Incoming::Request { id, method, params } => {
                let outcome = catch_unwind(AssertUnwindSafe(|| self.handle(&method, params)));
                Some(match outcome {
                    Ok(Ok(result)) => rpc::result(&id, result),
                    Ok(Err(e)) => rpc::error(&id, &e),
                    Err(_) => rpc::error(
                        &id,
                        &RpcError::internal("the engine failed while handling this request"),
                    ),
                })
            }
        }
    }

    fn handle(&mut self, method: &str, params: Option<Value>) -> Result<Value, RpcError> {
        if self.shutting_down {
            return Err(RpcError::shutting_down());
        }
        if !METHODS.contains(&method) {
            return Err(RpcError::method_not_found(method));
        }
        let p = Params::new(params);
        if method == "initialize" {
            return self.initialize(&p);
        }
        if self.engine.is_none() {
            return Err(RpcError::not_initialized());
        }
        match method {
            "scan" => self.scan(&p),
            "findings" => self.findings(&p),
            "explain" => self.explain(&p),
            "coverage" => self.coverage(&p),
            "slice" => self.slice(&p),
            "submit_claims" => self.submit_claims(&p),
            "report" => self.report(&p),
            "expand" => self.expand(&p),
            "callers" => self.callers(&p),
            "guards" => self.guards(&p),
            "list_validated" => self.list_validated(&p),
            "dismiss" => self.dismiss(&p),
            "remove_dismissal" => self.remove_dismissal(&p),
            "list_dismissals" => self.list_dismissals(&p),
            "write_baseline" => self.write_baseline(&p),
            "read_baseline" => self.read_baseline(&p),
            "bundle" => self.bundle(&p),
            "verify" => self.verify(&p),
            "inventory" => self.inventory(&p),
            "policy_draft" => self.policy_draft(&p),
            "policy_check" => self.policy_check(&p),
            "shutdown" => {
                self.shutting_down = true;
                Ok(Value::Null)
            }
            other => Err(RpcError::method_not_found(other)),
        }
    }

    fn initialize(&mut self, p: &Params) -> Result<Value, RpcError> {
        if self.engine.is_some() {
            return Err(RpcError::invalid_request("initialize was already called"));
        }
        let schema = p.req_str("schema")?;
        if schema != SCHEMA_VERSION {
            return Err(RpcError::invalid_params(format!(
                "this engine speaks schema {SCHEMA_VERSION}, not {:?}",
                cut(schema)
            )));
        }
        if let Some(client) = p.get("client")
            && !client.is_object()
        {
            return Err(RpcError::invalid_params("client must be an object"));
        }
        let dir = absolute(p.req_str("state_dir")?, "state_dir")?;
        std::fs::create_dir_all(&dir).map_err(|e| {
            RpcError::invalid_params(format!("the state directory cannot be created: {e}"))
        })?;
        let state = StateStore::open(&dir).map_err(|e| {
            RpcError::invalid_params(format!("the state directory cannot be used: {e}"))
        })?;
        self.engine = Some(Engine {
            state,
            worker_program: self.worker_program.clone(),
        });
        Ok(json!({
            "schema": SCHEMA_VERSION,
            "engine": {"name": "hunterkai-engine", "version": hunterkai_core::ENGINE_VERSION},
            "methods": METHODS,
        }))
    }

    fn engine(&self) -> Result<&Engine, RpcError> {
        self.engine.as_ref().ok_or_else(RpcError::not_initialized)
    }

    fn scan(&mut self, p: &Params) -> Result<Value, RpcError> {
        let root = absolute(p.req_str("root")?, "root")?;
        let config = match p.get("config") {
            None => ScanConfig::default(),
            Some(v) => serde_json::from_value::<ScanConfig>(v.clone())
                .map_err(|e| RpcError::invalid_params(format!("config: {e}")))?,
        };
        check_config(&config).map_err(RpcError::invalid_params)?;
        let listing = GitListingOptions {
            git: git_program(p)?,
            ..GitListingOptions::default()
        };
        let out = self.out.clone();
        let pacer = Pacer::new(move |u: &Update| {
            out.send(&rpc::notification(
                "progress",
                json!({"scan_id": u.scan_id, "phase": u.phase.as_str(), "done": u.done, "total": u.total}),
            ));
        });
        let diff = diff_request(p)?;
        let result = scan::scan_with_listing(
            self.engine()?,
            &root,
            &config,
            diff.as_ref(),
            &listing,
            &pacer,
        );
        pacer.finish();
        let outcome = result.map_err(|e| RpcError::scan_failed(e.to_string()))?;
        let value = json!({"scan_id": outcome.scan_id, "summary": to_json(&outcome.summary)?});
        self.remember(LoadedRun::from_outcome(outcome));
        Ok(value)
    }

    fn remember(&mut self, run: LoadedRun) {
        self.cache.retain(|r| r.scan_id != run.scan_id);
        self.cache.push(run);
        if self.cache.len() > CACHED_RUNS {
            self.cache.remove(0);
        }
    }

    /// The run with this scan id, loaded (and kept for later requests).
    fn run(&mut self, scan_id: &str) -> Result<&mut LoadedRun, RpcError> {
        if !runs::valid_scan_id(scan_id) {
            return Err(RpcError::invalid_params("scan_id is not a valid scan id"));
        }
        if let Some(i) = self.cache.iter().position(|r| r.scan_id == scan_id) {
            let run = self.cache.remove(i);
            self.cache.push(run);
        } else {
            let found = runs::find_run(&self.engine()?.state, scan_id).map_err(run_error)?;
            let (repo, dir) = found.ok_or_else(|| RpcError::unknown_scan(scan_id))?;
            let loaded = runs::load(repo, dir).map_err(|e| match e {
                RunError::Unknown(_) => RpcError::unknown_scan(scan_id),
                other => run_error(other),
            })?;
            self.remember(loaded);
        }
        self.cache
            .last_mut()
            .ok_or_else(|| RpcError::internal("the run cache is empty"))
    }

    fn findings(&mut self, p: &Params) -> Result<Value, RpcError> {
        let scan_id = p.req_str("scan_id")?.to_string();
        let tiers = p.tiers("tiers")?;
        let dispositions = match p.strings("dispositions")? {
            None => None,
            Some(items) => Some(
                items
                    .into_iter()
                    .map(|s| {
                        serde_json::from_value::<Disposition>(Value::String(s.to_string())).map_err(
                            |_| {
                                RpcError::invalid_params(format!(
                                    "dispositions: unknown disposition {:?}",
                                    cut(s)
                                ))
                            },
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        };
        let offset = p.count("offset")?.unwrap_or(0);
        let limit = p.count("limit")?.unwrap_or(DEFAULT_LIMIT);
        if limit > MAX_LIMIT {
            return Err(RpcError::invalid_params(format!(
                "limit is at most {MAX_LIMIT}"
            )));
        }
        let include_tests = p.bool("include_tests")?.unwrap_or(false);
        let scope = SelectionScope::parse(p.str("scope")?)?;
        let run = self.run(&scan_id)?;
        let diff = run.evidence.meta.diff.clone();
        let matching: Vec<_> = run
            .findings()
            .into_iter()
            .filter(|f| f.tier.renderable())
            .filter(|f| scope.holds(f, diff.as_ref()))
            .filter(|f| tiers.as_ref().is_none_or(|t| t.contains(&f.tier)))
            .filter(|f| {
                dispositions
                    .as_ref()
                    .is_none_or(|d| d.contains(&f.disposition))
            })
            .collect();
        let (matching, hidden): (Vec<_>, Vec<_>) = matching
            .into_iter()
            .partition(|f| include_tests || f.scope.is_production());
        let total = matching.len() as u64;
        let page: Vec<_> = matching
            .into_iter()
            .skip(usize::try_from(offset).unwrap_or(usize::MAX))
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .collect();
        Ok(json!({
            "scan_id": scan_id,
            "total": total,
            "offset": offset,
            "findings": to_json(&page)?,
            "tests_hidden": hidden.len(),
        }))
    }

    /// The run named by `scan_id` or, with `root`, the latest complete run of that root.
    fn run_by_id_or_root(&mut self, p: &Params) -> Result<&mut LoadedRun, RpcError> {
        match (p.str("scan_id")?, p.str("root")?) {
            (Some(id), None) => {
                let id = id.to_string();
                self.run(&id)
            }
            (None, Some(root)) => {
                let root = absolute(root, "root")?;
                let found = runs::latest_run(&self.engine()?.state, &root).map_err(run_error)?;
                let (_, dir) = found.ok_or_else(RpcError::no_scan_of_root)?;
                let id = dir.scan_id().as_str().to_string();
                self.run(&id)
            }
            _ => Err(RpcError::invalid_params(
                "give exactly one of scan_id and root",
            )),
        }
    }

    fn explain(&mut self, p: &Params) -> Result<Value, RpcError> {
        let reference = p.req_str("id")?.to_string();
        let full = p.bool("full")?.unwrap_or(false);
        let details = p.bool("details")?.unwrap_or(false);
        let run = self.run_by_id_or_root(p)?;
        let i = run
            .find(&reference)
            .ok_or_else(|| RpcError::unknown_finding(&reference))?;
        let findings = run.findings();
        let f = findings
            .get(i)
            .ok_or_else(|| RpcError::unknown_finding(&reference))?;
        let options = explain::ExplainOptions {
            full,
            details,
            evidence: run.evidence.flow(&f.id),
            held_through_functions: &run.evidence.meta.held_through_functions,
        };
        let text = explain::explain(f, run.notes(&f.id), options);
        Ok(json!({"scan_id": run.scan_id, "finding": to_json(f)?, "text": text}))
    }

    fn coverage(&mut self, p: &Params) -> Result<Value, RpcError> {
        let scan_id = p.req_str("scan_id")?.to_string();
        let with_files = p.bool("files")?.unwrap_or(false);
        let max_chars = p.count("max_chars")?.unwrap_or(DEFAULT_COVERAGE_CHARS);
        let policy_hash = self.policy_in_force(&scan_id)?;
        let run = self.run(&scan_id)?;
        let findings = run.findings();
        let mut ledger = run.ledger(&findings);
        let (text, truncated) =
            explain::coverage_text(&ledger, usize::try_from(max_chars).unwrap_or(usize::MAX));
        let (files_omitted, dirs_omitted) = if with_files {
            (0, 0)
        } else {
            let counts = (ledger.files.len() as u64, ledger.skipped_dirs.len() as u64);
            ledger.files.clear();
            ledger.skipped_dirs.clear();
            counts
        };
        let mut result = json!({
            "scan_id": scan_id,
            // Of the engine that made the scan: a stored one may be older than this engine.
            "engine_version": run.evidence.meta.engine_version,
            "ledger": to_json(&ledger)?,
            "files_omitted": files_omitted,
            "dirs_omitted": dirs_omitted,
            "text": text,
            "truncated": truncated,
        });
        if let Some(hash) = policy_hash {
            result["policy_hash"] = Value::String(hash);
        }
        let failures = hunterkai_report::scan_failures(&run.scanned_ledger);
        if !failures.is_empty() {
            result["failures"] = json!(failures);
        }
        Ok(result)
    }

    /// The hash of the accepted route policy the scan checked the routes against; `None` when no
    /// policy was in force, and the scan then has no policy finding.
    fn policy_in_force(&mut self, scan_id: &str) -> Result<Option<String>, RpcError> {
        let layers = &self.run(scan_id)?.scanned_ledger.layers;
        if !layers
            .iter()
            .any(|l| l.name == "route-policy" && l.state == "ran")
        {
            return Ok(None);
        }
        let inventory = self.inventory_if_kept(scan_id)?;
        Ok(inventory.and_then(|i| i.policy.hash.clone()))
    }

    fn slice(&mut self, p: &Params) -> Result<Value, RpcError> {
        let scan_id = p.req_str("scan_id")?.to_string();
        let reference = p.req_str("id")?.to_string();
        let max_chars = p.count("max_chars")?.unwrap_or(DEFAULT_SLICE_CHARS);
        let run = self.run(&scan_id)?;
        let i = run
            .find(&reference)
            .ok_or_else(|| RpcError::unknown_finding(&reference))?;
        let findings = run.findings();
        let f = findings
            .get(i)
            .ok_or_else(|| RpcError::unknown_finding(&reference))?;
        if f.claim_type != ClaimType::Flow {
            return Err(RpcError::not_applicable(
                "a slice exists only for flow findings; this finding has no witness",
            ));
        }
        let ev = run
            .evidence
            .flow(&f.id)
            .ok_or_else(|| RpcError::not_applicable("this finding has no recorded witness"))?;
        let (text, cut_now) =
            evidence::cut_chars(&ev.text, usize::try_from(max_chars).unwrap_or(usize::MAX));
        // What the load-bearing atoms cite besides the nodes, so a judge that agrees with the
        // evidence can state it exactly: the hand-written source atoms and the sink position.
        let source_atoms = claims::claimable_sources(f);
        let mut slice = json!({
            "scan_id": scan_id,
            "id": f.id,
            "occurrence_id": f.occurrence_id,
            "class": f.class,
            "tier": f.tier,
            "redaction": REDACTION_VERSION,
            "witness": ev.witness,
            "text": text,
            "truncated": cut_now || ev.text_truncated,
            "nodes": to_json(&ev.nodes)?,
            "unresolved_calls": ev.unresolved_calls,
            "incomplete_regions": ev.incomplete_regions,
            "source_atoms": source_atoms,
            "position": claims::claimable_position(ev),
        });
        // The first blocking cause, when there is one, so a reader can tell a candidate a model
        // judged without confirming it from one no model has judged.
        if let (Some(cause), Some(fields)) = (f.blocking_cause, slice.as_object_mut()) {
            fields.insert("blocking_cause".into(), json!(cause));
        }
        Ok(slice)
    }

    fn submit_claims(&mut self, p: &Params) -> Result<Value, RpcError> {
        let scan_id = p.req_str("scan_id")?.to_string();
        let reference = p.req_str("id")?.to_string();
        let judge: Judge = match p.get("judge") {
            Some(v) => serde_json::from_value(v.clone())
                .map_err(|e| RpcError::invalid_params(format!("judge: {e}")))?,
            None => return Err(RpcError::invalid_params("judge is required")),
        };
        for field in [&judge.provider, &judge.model, &judge.prompt]
            .into_iter()
            .flatten()
        {
            if field.chars().count() > MAX_JUDGE_FIELD {
                return Err(RpcError::invalid_params("a judge field is too long"));
            }
        }
        // Claim atoms are read strictly: a judge never gets a malformed atom recorded.
        let atoms: Option<Vec<ClaimAtom>> = match p.get("atoms") {
            None => None,
            Some(v) => Some(claims::parse_atoms(v, MAX_ATOMS).map_err(RpcError::invalid_params)?),
        };
        let not_judged: Option<NotJudged> = match p.get("not_judged") {
            None => None,
            Some(v) => Some(
                serde_json::from_value(v.clone())
                    .map_err(|e| RpcError::invalid_params(format!("not_judged: {e}")))?,
            ),
        };
        let usage: Option<Usage> = match p.get("usage") {
            None => None,
            Some(v) => Some(
                serde_json::from_value(v.clone())
                    .map_err(|e| RpcError::invalid_params(format!("usage: {e}")))?,
            ),
        };
        if let Some(u) = &usage
            && (!u.cost_usd.is_finite() || u.cost_usd < 0.0 || u.price_table_date.len() > 64)
        {
            return Err(RpcError::invalid_params(
                "usage holds an invalid cost or date",
            ));
        }
        match (&atoms, &not_judged) {
            (Some(_), None) | (None, Some(_)) => {}
            _ => {
                return Err(RpcError::invalid_params(
                    "give exactly one of atoms and not_judged",
                ));
            }
        }
        let run = self.run(&scan_id)?;
        let i = run
            .find(&reference)
            .ok_or_else(|| RpcError::unknown_finding(&reference))?;
        let scanned = run
            .scanned
            .get(i)
            .cloned()
            .ok_or_else(|| RpcError::unknown_finding(&reference))?;
        if scanned.claim_type != ClaimType::Flow {
            return Err(RpcError::not_applicable(
                "claims apply only to flow findings; this finding has no witness",
            ));
        }
        let ev = run
            .evidence
            .flow(&scanned.id)
            .cloned()
            .ok_or_else(|| RpcError::not_applicable("this finding has no recorded witness"))?;
        let nodes = run.evidence.nodes;
        let ctx = ClaimContext {
            scan_id: &scan_id,
            finding: &scanned,
            evidence: &ev,
            scan_nodes: nodes,
        };
        let atoms = atoms.unwrap_or_default();
        let checks = ctx.check_atoms(judge.role, &atoms);
        let base = (scanned.tier, scanned.blocking_cause);
        let role = judge.role;
        // What a skeptic's objection amounts to, said back to the judge.
        let objection = (role == JudgeRole::Skeptic && not_judged.is_none())
            .then(|| ctx.objection_state(&atoms));
        let submission = Submission {
            judge,
            atoms,
            not_judged,
            checks: checks.clone(),
            usage,
            received_at: hunterkai_ledger::time::now_rfc3339(),
        };
        let mut recorded = base;
        let mut held_by_guards = false;
        run.update_judgements(|j| {
            let entry = j
                .findings
                .entry(scanned.id.clone())
                .or_insert_with(|| JudgedFinding {
                    hunter: None,
                    skeptic: None,
                    tier: base.0,
                    blocking_cause: base.1,
                });
            match role {
                JudgeRole::Hunter => entry.hunter = Some(submission),
                JudgeRole::Skeptic => entry.skeptic = Some(submission),
            }
            let (tier, cause) = ctx.outcome(base, entry.hunter.as_ref(), entry.skeptic.as_ref());
            entry.tier = tier;
            entry.blocking_cause = cause;
            recorded = (tier, cause);
            held_by_guards = recorded == (Tier::Candidate, Some(BlockingCause::JudgeUnconfirmed))
                && entry
                    .hunter
                    .as_ref()
                    .is_some_and(|s| ctx.held_by_guards(base, s));
        })
        .map_err(|e| RpcError::internal(format!("the judgement could not be recorded: {e}")))?;
        // The run's verify bundle carries the claims with their results.
        if let Err(e) = verify::refresh_claims(run) {
            eprintln!("hunterkai-engine: the verify bundle was not updated with the claims: {e}");
        }
        let mut result = json!({
            "scan_id": scan_id,
            "id": scanned.id,
            "atoms": to_json(&checks)?,
            "tier": recorded.0,
        });
        if let Some(cause) = recorded.1 {
            result["blocking_cause"] = to_json(&cause)?;
        }
        match objection {
            Some(ObjectionState::Certified(d)) => {
                result["objection"] = objection_json("certified", &d);
            }
            Some(ObjectionState::Disputed(d)) => {
                result["objection"] = objection_json("disputed", &d);
            }
            Some(ObjectionState::Refused) => {
                result["objection"] = json!({
                    "state": "refused",
                    "reason": "no objection cites a node of this finding's slice",
                });
            }
            Some(ObjectionState::None) | None => {}
        }
        // A complete hunter claim kept a candidate only by the checks on its chop: say so.
        if held_by_guards && let Some(reason) = ctx.guarded_chop() {
            result["guarded_chop"] = json!({
                "guards": scanned.guards_on_chop.len(),
                "reason": reason,
            });
        }
        Ok(result)
    }

    fn report(&mut self, p: &Params) -> Result<Value, RpcError> {
        let scan_id = p.req_str("scan_id")?.to_string();
        let format_name = p.req_str("format")?;
        let format = ReportFormat::parse(format_name).ok_or_else(|| {
            RpcError::invalid_params(format!("unknown format {:?}", cut(format_name)))
        })?;
        let output = p
            .str("output")?
            .map(|o| absolute(o, "output"))
            .transpose()?;
        let request = ReportRequest {
            show: p.tiers("show")?,
            sarif_include: p.tiers("sarif_include")?,
            limit: p
                .count("limit")?
                .map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
            include_tests: p.bool("include_tests")?.unwrap_or(false),
            routes: p.bool("routes")?.unwrap_or(false),
        };
        let max_chars = p.count("max_chars")?;
        // Text and Markdown reports end with the route inventory's section, and JSON and SARIF
        // carry it; a run recorded without an inventory has none.
        let routes = self.inventory_if_kept(&scan_id)?;
        let run = self.run(&scan_id)?;
        let findings = run.findings();
        let ledger = run.ledger(&findings);
        let objections = claims::objections(&scan_id, &run.scanned, &run.evidence, &run.judgements);
        if let Some(path) = output {
            refuse_own_file(&path, "report")?;
            // Straight to the file: a large report is never whole in memory.
            let threads = std::thread::available_parallelism().map_or(1, usize::from);
            let (written, bytes) = reports::write_report_with(&path, |out| {
                let mut out = reports::Counted { out, bytes: 0 };
                let written = reports::write_with_judgements(
                    format,
                    &findings,
                    &ledger,
                    &run.evidence.meta,
                    &request,
                    routes.as_deref(),
                    &objections,
                    threads,
                    &mut out,
                )?;
                Ok((written, out.bytes))
            })
            .map_err(|e| match e {
                ReportError::Write(e) => {
                    RpcError::output_failed(format!("the report could not be written: {e}"))
                }
                e => RpcError::internal(format!("the report could not be rendered: {e}")),
            })?;
            return Ok(json!({
                "scan_id": scan_id,
                "format": format.as_str(),
                "path": path.to_string_lossy(),
                "bytes": bytes,
                "findings": written.listed,
            }));
        }
        let rendered = reports::render_with_judgements(
            format,
            &findings,
            &ledger,
            &run.evidence.meta,
            &request,
            routes.as_deref(),
            &objections,
        )
        .map_err(|e| RpcError::internal(format!("the report could not be rendered: {e}")))?;
        let listed = rendered.listed;
        let (content, truncated) = match (format, max_chars) {
            (ReportFormat::Text | ReportFormat::Markdown, Some(n)) => {
                evidence::cut_chars(&rendered.output, usize::try_from(n).unwrap_or(usize::MAX))
            }
            _ => (rendered.output, false),
        };
        if content.len() > MAX_INLINE_REPORT {
            return Err(RpcError::output_failed(
                "the report is too large to return in one message; give an output path",
            ));
        }
        Ok(json!({
            "scan_id": scan_id,
            "format": format.as_str(),
            "bytes": content.len(),
            "content": content,
            "truncated": truncated,
            "findings": listed,
        }))
    }
}

/// Graph queries (`docs/rpc.md`, sections 3.11 to 3.14).
impl Server {
    /// The run with this scan id and its graph, loaded (and kept for later requests).
    fn graph_run(&mut self, scan_id: &str) -> Result<(&LoadedRun, Arc<RunGraph>), RpcError> {
        self.run(scan_id)?;
        let run = self
            .cache
            .last()
            .ok_or_else(|| RpcError::internal("the run cache is empty"))?;
        let cached = self
            .graphs
            .iter()
            .find(|(id, _)| id == scan_id)
            .map(|(_, g)| g.clone());
        let graph = match cached {
            Some(g) => g,
            None => {
                let g = Arc::new(graph::load(&run.run).map_err(|e| match e {
                    GraphError::Missing => RpcError::not_applicable(
                        "this scan was recorded without its graph (by an earlier engine \
                         version); scan again to query it",
                    ),
                    GraphError::Damaged(m) => {
                        RpcError::internal(format!("the run state cannot be used: {m}"))
                    }
                })?);
                self.graphs.push((scan_id.to_string(), g.clone()));
                if self.graphs.len() > CACHED_RUNS {
                    self.graphs.remove(0);
                }
                g
            }
        };
        Ok((run, graph))
    }

    fn expand(&mut self, p: &Params) -> Result<Value, RpcError> {
        p.only(&["scan_id", "node", "max_chars"])?;
        let scan_id = p.req_str("scan_id")?.to_string();
        let node = p
            .id("node")?
            .ok_or_else(|| RpcError::invalid_params("node is required"))?;
        let max_chars = p.text_chars()?;
        let (run, graph) = self.graph_run(&scan_id)?;
        graph_queries::expand(run, &graph, node, max_chars)
    }

    fn callers(&mut self, p: &Params) -> Result<Value, RpcError> {
        p.only(&[
            "scan_id",
            "node",
            "function",
            "offset",
            "limit",
            "max_chars",
        ])?;
        let scan_id = p.req_str("scan_id")?.to_string();
        let of = match (p.id("node")?, p.id("function")?) {
            (Some(n), None) => CallersOf::Node(n),
            (None, Some(f)) => CallersOf::Function(f),
            _ => {
                return Err(RpcError::invalid_params(
                    "give exactly one of node and function",
                ));
            }
        };
        let offset = p
            .count("offset")?
            .map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX));
        let limit = p.limit(
            "limit",
            graph_queries::DEFAULT_CALLERS,
            graph_queries::MAX_CALLERS,
        )?;
        let max_chars = p.text_chars()?;
        let (run, graph) = self.graph_run(&scan_id)?;
        graph_queries::callers(run, &graph, of, offset, limit, max_chars)
    }

    fn guards(&mut self, p: &Params) -> Result<Value, RpcError> {
        p.only(&["scan_id", "node", "max_chars"])?;
        let scan_id = p.req_str("scan_id")?.to_string();
        let node = p
            .id("node")?
            .ok_or_else(|| RpcError::invalid_params("node is required"))?;
        let max_chars = p.text_chars()?;
        let (run, graph) = self.graph_run(&scan_id)?;
        graph_queries::guards(run, &graph, node, max_chars)
    }

    fn list_validated(&mut self, p: &Params) -> Result<Value, RpcError> {
        p.only(&["scan_id", "offset", "limit", "max_chars"])?;
        let scan_id = p.req_str("scan_id")?.to_string();
        let offset = p
            .count("offset")?
            .map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX));
        let limit = p.limit(
            "limit",
            graph_queries::DEFAULT_VALIDATED,
            graph_queries::MAX_VALIDATED,
        )?;
        let max_chars = p.text_chars()?;
        let run = self.run(&scan_id)?;
        graph_queries::list_validated(run, offset, limit, max_chars)
    }
}

/// Review records and verify bundles (`docs/rpc.md`, sections 3.15 to 3.21).
impl Server {
    fn root_param(p: &Params) -> Result<PathBuf, RpcError> {
        absolute(p.req_str("root")?, "root")
    }

    fn confirmation(p: &Params) -> Result<Confirmation, RpcError> {
        let value = p.req_str("confirmation")?;
        Confirmation::parse(value).ok_or_else(|| {
            RpcError::invalid_params(
                "confirmation must be terminal or ci-yes: a person confirms a review record on a \
                 terminal, or with --yes on a run without one",
            )
        })
    }

    fn page(p: &Params) -> Result<(usize, usize), RpcError> {
        let offset = p
            .count("offset")?
            .map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX));
        let limit = p.limit("limit", review::DEFAULT_PAGE, review::MAX_PAGE)?;
        Ok((offset, limit))
    }

    fn dismiss(&mut self, p: &Params) -> Result<Value, RpcError> {
        p.only(&["root", "id", "scan_id", "reason", "author", "confirmation"])?;
        let root = Self::root_param(p)?;
        let req = review::DismissRequest {
            root: &root,
            reference: p.req_str("id")?,
            scan_id: p.str("scan_id")?,
            reason: p.req_str("reason")?,
            author: p.req_str("author")?,
            confirmation: Self::confirmation(p)?,
        };
        let outcome = review::dismiss(&self.engine()?.state, &req).map_err(|e| e.to_rpc())?;
        to_json(&outcome)
    }

    fn remove_dismissal(&mut self, p: &Params) -> Result<Value, RpcError> {
        p.only(&["root", "id", "scan_id", "author"])?;
        let root = Self::root_param(p)?;
        let outcome = review::remove_dismissal(
            &self.engine()?.state,
            &root,
            p.req_str("id")?,
            p.str("scan_id")?,
            p.req_str("author")?,
        )
        .map_err(|e| e.to_rpc())?;
        to_json(&outcome)
    }

    fn list_dismissals(&mut self, p: &Params) -> Result<Value, RpcError> {
        p.only(&["root", "scan_id", "offset", "limit"])?;
        let root = Self::root_param(p)?;
        let (offset, limit) = Self::page(p)?;
        let list = review::list_dismissals(
            &self.engine()?.state,
            &root,
            p.str("scan_id")?,
            offset,
            limit,
        )
        .map_err(|e| e.to_rpc())?;
        to_json(&list)
    }

    fn write_baseline(&mut self, p: &Params) -> Result<Value, RpcError> {
        p.only(&["root", "scan_id", "author", "confirmation"])?;
        let root = Self::root_param(p)?;
        let req = review::BaselineRequest {
            root: &root,
            scan_id: p.str("scan_id")?,
            author: p.req_str("author")?,
            confirmation: Self::confirmation(p)?,
        };
        let outcome =
            review::write_baseline(&self.engine()?.state, &req).map_err(|e| e.to_rpc())?;
        to_json(&outcome)
    }

    fn read_baseline(&mut self, p: &Params) -> Result<Value, RpcError> {
        p.only(&["root", "scan_id", "offset", "limit"])?;
        let root = Self::root_param(p)?;
        let (offset, limit) = Self::page(p)?;
        let list = review::show_baseline(
            &self.engine()?.state,
            &root,
            p.str("scan_id")?,
            offset,
            limit,
        )
        .map_err(|e| e.to_rpc())?;
        to_json(&list)
    }

    fn bundle(&mut self, p: &Params) -> Result<Value, RpcError> {
        p.only(&["scan_id", "output"])?;
        let scan_id = p.req_str("scan_id")?.to_string();
        let output = p
            .str("output")?
            .map(|o| absolute(o, "output"))
            .transpose()?;
        let run = self.run(&scan_id)?;
        let bundle = verify::bundle_of_run(run).map_err(verify_error)?;
        let bytes = bundle.to_bytes().map_err(RpcError::internal)?;
        if let Some(path) = output {
            write_output(&path, "bundle", &bytes)?;
            return Ok(json!({
                "scan_id": scan_id,
                "path": path.to_string_lossy(),
                "bytes": bytes.len(),
                "digest": bundle.digest,
            }));
        }
        if bytes.len() > MAX_INLINE_REPORT {
            return Err(RpcError::output_failed(
                "the bundle is too large to return in one message; give an output path",
            ));
        }
        Ok(json!({
            "scan_id": scan_id,
            "bytes": bytes.len(),
            "digest": bundle.digest,
            "bundle": to_json(&bundle)?,
        }))
    }

    fn verify(&mut self, p: &Params) -> Result<Value, RpcError> {
        p.only(&[
            "bundle",
            "scan_id",
            "root",
            "policy_file",
            "trusted",
            "max_chars",
            "git",
        ])?;
        let root = Self::root_param(p)?;
        let max_chars = p.text_chars()?;
        let trusted = p.bool("trusted")?.unwrap_or(false);
        let git = git_program(p)?;
        let policy_file = p
            .str("policy_file")?
            .map(|f| absolute(f, "policy_file"))
            .transpose()?;
        let bundle = match (p.str("bundle")?, p.str("scan_id")?) {
            (Some(path), None) => {
                let path = absolute(path, "bundle")?;
                verify::read_bundle_file(&path).map_err(verify_error)?
            }
            (None, Some(id)) => {
                let id = id.to_string();
                let run = self.run(&id)?;
                verify::bundle_of_run(run).map_err(verify_error)?
            }
            _ => {
                return Err(RpcError::invalid_params(
                    "give exactly one of bundle and scan_id",
                ));
            }
        };
        let out = self.out.clone();
        let pacer = Pacer::new(move |u: &Update| {
            out.send(&rpc::notification(
                "progress",
                json!({"scan_id": u.scan_id, "phase": u.phase.as_str(), "done": u.done, "total": u.total}),
            ));
        });
        let result = verify::verify_with_git(
            self.engine()?,
            &bundle,
            &root,
            policy_file.as_deref(),
            trusted,
            git.as_deref(),
            &pacer,
        );
        pacer.finish();
        let (outcome, rescan) = result.map_err(verify_error)?;
        self.remember(LoadedRun::from_outcome(rescan));
        let (text, truncated) = verify::outcome_text(&outcome, max_chars);
        let mut value = to_json(&outcome)?;
        value["text"] = Value::String(text);
        value["truncated"] = Value::Bool(truncated);
        Ok(value)
    }
}

fn verify_error(e: VerifyError) -> RpcError {
    match e {
        VerifyError::Missing => RpcError::not_applicable(e.to_string()),
        VerifyError::Invalid(m) => RpcError::invalid_params(m),
        VerifyError::Damaged(m) => RpcError::internal(format!("the run state cannot be used: {m}")),
        VerifyError::ScanRefused(m) | VerifyError::ScanFailed(m) => RpcError::scan_failed(m),
    }
}

/// The `scope` of `findings`: every finding, the findings a diff scan selected, or the selected
/// findings that count as new (the ones `--fail-on` counts). For a full scan all three are every
/// finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SelectionScope {
    All,
    Selected,
    New,
}

impl SelectionScope {
    fn parse(value: Option<&str>) -> Result<SelectionScope, RpcError> {
        match value {
            None | Some("all") => Ok(SelectionScope::All),
            Some("selected") => Ok(SelectionScope::Selected),
            Some("new") => Ok(SelectionScope::New),
            Some(other) => Err(RpcError::invalid_params(format!(
                "scope: unknown scope {:?}; use all, selected or new",
                cut(other)
            ))),
        }
    }

    fn holds(self, f: &hunterkai_core::record::Finding, diff: Option<&DiffScope>) -> bool {
        match (self, diff) {
            (SelectionScope::All, _) | (_, None) => true,
            (SelectionScope::Selected, Some(d)) => d.selection(&f.occurrence_id).is_some(),
            (SelectionScope::New, Some(d)) => gate::counts_as_new(f, Some(d)),
        }
    }
}

/// The `diff` parameter of `scan` (`docs/rpc.md`, section 3.2): exactly one of `base` (a Git
/// revision, with an optional absolute `git` program) and `changed_files` (an absolute path),
/// and optionally `base_results` (an absolute path).
fn diff_request(p: &Params) -> Result<Option<DiffRequest>, RpcError> {
    let Some(value) = p.get("diff") else {
        return Ok(None);
    };
    let Value::Object(map) = value else {
        return Err(RpcError::invalid_params("diff must be an object"));
    };
    let d = Params(map.clone());
    d.only(&["base", "changed_files", "git", "base_results"])?;
    let base = match (d.str("base")?, d.str("changed_files")?) {
        (Some(base), None) => {
            hunterkai_universe::changes::check_revision(base)
                .map_err(|e| RpcError::invalid_params(format!("diff.base: {e}")))?;
            DiffBase::Git {
                base: base.to_string(),
                git: d.str("git")?.map(|g| absolute(g, "diff.git")).transpose()?,
            }
        }
        (None, Some(list)) => {
            if d.get("git").is_some() {
                return Err(RpcError::invalid_params(
                    "diff.git applies only with diff.base",
                ));
            }
            DiffBase::ChangedFiles(absolute(list, "diff.changed_files")?)
        }
        _ => {
            return Err(RpcError::invalid_params(
                "diff needs exactly one of base and changed_files",
            ));
        }
    };
    let base_results = d
        .str("base_results")?
        .map(|b| absolute(b, "diff.base_results"))
        .transpose()?;
    Ok(Some(DiffRequest { base, base_results }))
}

/// The route inventory and the route policy (`docs/rpc.md`, sections 3.22 to 3.24).
impl Server {
    /// The route inventory of a run, loaded (and kept for later requests); `None` for a run
    /// recorded without one.
    fn inventory_if_kept(
        &mut self,
        scan_id: &str,
    ) -> Result<Option<Arc<RouteInventory>>, RpcError> {
        if let Some((_, inv)) = self.inventories.iter().find(|(id, _)| id == scan_id) {
            return Ok(Some(inv.clone()));
        }
        let run = self.run(scan_id)?;
        let inventory = match inventory_store::load(&run.run) {
            Ok(inv) => Arc::new(inv),
            Err(InventoryError::Missing) => return Ok(None),
            Err(InventoryError::Damaged(m)) => {
                return Err(RpcError::internal(format!(
                    "the run state cannot be used: {m}"
                )));
            }
        };
        self.inventories
            .push((scan_id.to_string(), inventory.clone()));
        if self.inventories.len() > CACHED_RUNS {
            self.inventories.remove(0);
        }
        Ok(Some(inventory))
    }

    /// The route inventory of a run; `not_applicable` for a run recorded without one.
    fn inventory_of(&mut self, scan_id: &str) -> Result<Arc<RouteInventory>, RpcError> {
        self.inventory_if_kept(scan_id)?.ok_or_else(|| {
            RpcError::not_applicable(
                "this scan was recorded without a route inventory (by an earlier engine \
                 version); scan again to query it",
            )
        })
    }

    fn inventory(&mut self, p: &Params) -> Result<Value, RpcError> {
        p.only(&["scan_id", "offset", "limit", "pointers", "max_chars"])?;
        let scan_id = p.req_str("scan_id")?.to_string();
        let offset = p
            .count("offset")?
            .map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX));
        let limit = p.limit(
            "limit",
            inventory_store::DEFAULT_ROUTES,
            inventory_store::MAX_ROUTES,
        )?;
        let pointers = p.limit(
            "pointers",
            inventory_store::DEFAULT_POINTERS,
            inventory_store::MAX_POINTERS,
        )?;
        let max_chars = p.text_chars()?;
        let failures = hunterkai_report::scan_failures(&self.run(&scan_id)?.scanned_ledger);
        let inventory = self.inventory_of(&scan_id)?;
        Ok(inventory_store::query(
            &scan_id, &failures, &inventory, offset, limit, pointers, max_chars,
        ))
    }

    fn policy_draft(&mut self, p: &Params) -> Result<Value, RpcError> {
        p.only(&["scan_id"])?;
        let scan_id = p.req_str("scan_id")?.to_string();
        // Routes that a failed stage left out would be missing from the draft without a word.
        let failures = hunterkai_report::scan_failures(&self.run(&scan_id)?.scanned_ledger);
        if !failures.is_empty() {
            return Err(RpcError::not_applicable(format!(
                "no route policy was drafted from scan {scan_id}, because it is not complete. {}",
                failures.join(" ")
            )));
        }
        let inventory = self.inventory_of(&scan_id)?;
        let d = crate::inventory::draft::draft(&inventory, &scan_id);
        Ok(json!({
            "scan_id": scan_id,
            "content": d.content,
            "rules": d.rules,
            "routes": d.routes,
            "rules_omitted": d.rules_omitted,
            "routes_unwritable": d.routes_unwritable,
        }))
    }

    fn policy_check(&mut self, p: &Params) -> Result<Value, RpcError> {
        p.only(&["root", "trusted", "policy_file", "max_chars"])?;
        let root = absolute(p.req_str("root")?, "root")?;
        let canonical = std::fs::canonicalize(&root)
            .map_err(|e| RpcError::invalid_params(format!("root cannot be opened: {e}")))?;
        if !canonical.is_dir() {
            return Err(RpcError::invalid_params("root is not a directory"));
        }
        let trusted = p.bool("trusted")?.unwrap_or(false);
        let policy_file = p
            .str("policy_file")?
            .map(|f| absolute(f, "policy_file"))
            .transpose()?;
        let max_chars = p.text_chars()?;
        Ok(crate::inventory::policy::check(
            &canonical,
            trusted,
            policy_file.as_deref(),
            max_chars,
        ))
    }
}

/// Refuse to write to an open file of this process: they are not the client's, and its standard
/// output carries the answers to the client.
fn refuse_own_file(path: &Path, what: &str) -> Result<(), RpcError> {
    let own = matches!(
        reports::destination(path),
        Ok(Destination::StandardOutput | Destination::Descriptor)
    );
    if own {
        return Err(RpcError::output_failed(format!(
            "the {what} could not be written: output names an open file of the engine process; \
             leave it out to get the {what} in the answer"
        )));
    }
    Ok(())
}

fn write_output(path: &Path, what: &str, content: &[u8]) -> Result<(), RpcError> {
    refuse_own_file(path, what)?;
    reports::write_report(path, content)
        .map_err(|e| RpcError::output_failed(format!("the {what} could not be written: {e}")))
}

fn run_error(e: RunError) -> RpcError {
    match e {
        RunError::Unknown(m) => RpcError::unknown_scan(&m),
        RunError::Damaged(m) => RpcError::internal(format!("the run state cannot be used: {m}")),
    }
}

/// Reject configurations no scan can run with.
pub fn check_config(c: &ScanConfig) -> Result<(), String> {
    if c.max_file_bytes == 0 {
        return Err("config.max_file_bytes must be at least 1".into());
    }
    if c.threads == Some(0) {
        return Err("config.threads must be at least 1".into());
    }
    if c.max_depth == 0 {
        return Err("config.max_depth must be at least 1".into());
    }
    if c.policy_file
        .as_deref()
        .is_some_and(|f| f.is_empty() || !Path::new(f).is_absolute())
    {
        return Err("config.policy_file must be an absolute path".into());
    }
    if c.max_source_bytes == 0 {
        return Err("config.max_source_bytes must be at least 1".into());
    }
    let ceiling = hunterkai_flow::MAX_PROGRAM_VALUES;
    if c.max_program_values.is_some_and(|n| n == 0 || n > ceiling) {
        return Err(format!(
            "config.max_program_values must be between 1 and {ceiling}"
        ));
    }
    Ok(())
}
