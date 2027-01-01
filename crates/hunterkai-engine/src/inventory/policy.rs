//! Route policies: which routes need authentication or a role, and which objects need an
//! ownership check, as a project's people state it. A policy counts only once a person accepted
//! it, and only while it is unchanged.
//!
//! # The file
//!
//! ```yaml
//! version: 1
//! draft: true                    # a draft counts for nothing (`hunterkai policy init` writes one)
//! default: authentication        # optional: what a route no rule matches requires
//! routes:                        # the first rule that matches a route decides
//!   - path: "/staff/**"          # `*` matches within one path segment, `**` any number of them
//!     require: role              # authentication, role or public
//!   - path: "/health"
//!     methods: [GET]
//!     require: public
//!   - action: true               # endpoints without a path of their own (Server Actions)
//!     require: authentication
//!   - handler: "billing.views.*" # the handler's qualified name; `*` matches any run
//!     require: authentication
//! objects:
//!   - model: Invoice             # as the inventory names it; `*` matches any run
//!     require: ownership
//!     except: ["/staff/**"]      # routes that may read any object of the model
//! checks:                        # project functions that check, which the spec packs cannot know
//!   - function: "app.security.require_admin"
//!     kind: role                 # authentication, role or ownership
//! ```
//!
//! A route rule matches a route when every matcher it gives matches: `path` (the route's URL
//! path pattern as the inventory prints it; a route whose path is not a constant, or an action,
//! matches no `path`), `methods` (a route that answers every method matches any list),
//! `handler`, `action` and `framework` (the spec pack, such as `python/flask`). A rule gives at
//! least one matcher. Unknown fields, unknown values and malformed patterns make the whole
//! policy invalid: a policy is never half read.
//!
//! # Where it is read, and trust
//!
//! * In the tree: `.hunterkai/policy.yaml`, read only in a trusted scan, like every in-tree
//!   record. An untrusted scan lists it as a coverage-ledger `config` row in state
//!   `ignored-untrusted` and reads nothing of it.
//! * Outside the tree: the scan configuration's `policy_file` (the CLI keeps one per repository
//!   in the user's configuration directory). The tree cannot write it, so untrusted scans read it
//!   too. A `policy_file` that lies inside the scanned tree counts as an in-tree file. While a
//!   `policy_file` is set, the in-tree policy is not read (`ignored-overridden`).
//!
//! Files are read without following symbolic links, up to [`MAX_POLICY_BYTES`].
//!
//! # Acceptance
//!
//! A person accepts a policy at a terminal (`hunterkai policy accept`), which writes an
//! acceptance record beside it, `<stem>-acceptance.json` (`.hunterkai/policy-acceptance.json`
//! for the in-tree policy): who, when, and the hash of the policy's bytes (`blake3-` and BLAKE3
//! of the LF-normalised bytes, as [`policy_hash`] computes it). The policy is in force only when
//! it is valid, not a draft, and its current hash is the one the record names. A draft, an
//! unaccepted, a changed or an invalid policy counts for nothing: no finding and no declared
//! check comes from it.
//!
//! # Violations
//!
//! For each route of the inventory, the first matching route rule (or `default`) says what it
//! requires. A route that requires authentication without an authentication or role check, or a
//! role without a role check, violates the policy. For each `objects` rule, a route that reads a
//! matching model by a key the request supplies, with no ownership filter or check, and whose
//! path no `except` pattern matches, violates it once per model. [`super::findings`] turns each
//! violation into a finding held at Plausible (`policy-pilot`).

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use hunterkai_core::hash::content_hash;
use hunterkai_core::inventory::{
    Ownership, PolicyState, PolicySummary, Route, RouteCheckKind, RouteInventory,
};
use hunterkai_core::ledger::ConfigRow;
use hunterkai_ledger::in_tree::{IN_TREE_DIR, state};
use hunterkai_misuse::mask_known_secrets;
use hunterkai_report::escape::is_unsafe_char;
use hunterkai_specs::routes::is_http_method;
use serde::{Deserialize, Serialize};

use super::{DeclaredCheck, glob_match};

/// File name of the in-tree policy, inside `.hunterkai/`.
pub const POLICY_FILE: &str = "policy.yaml";

/// File name of the in-tree policy's acceptance record, inside `.hunterkai/`.
pub const ACCEPTANCE_FILE: &str = "policy-acceptance.json";

/// The policy format this engine reads.
pub const POLICY_VERSION: u32 = 1;

/// The acceptance record format this engine reads.
pub const ACCEPTANCE_VERSION: u32 = 1;

/// Largest policy file read.
pub const MAX_POLICY_BYTES: u64 = 1024 * 1024;

/// Largest acceptance record read.
pub const MAX_ACCEPTANCE_BYTES: u64 = 64 * 1024;

/// Most rules (route, object and check rules together) in one policy.
pub const MAX_POLICY_RULES: usize = 2_000;

/// Longest pattern or name in a policy, in characters.
pub const MAX_PATTERN_CHARS: usize = 1_024;

/// Most `/`-separated segments of a path pattern.
pub const MAX_PATTERN_SEGMENTS: usize = 64;

/// A route path with more segments than this matches no path pattern.
pub const MAX_PATH_SEGMENTS: usize = 512;

/// Longest `accepted_by` of an acceptance record, in characters.
pub const MAX_ACCEPTED_BY_CHARS: usize = 128;

/// Ledger state of an in-tree policy that is a draft, not accepted, or changed since it was
/// accepted (the inventory's policy summary says which).
pub const IGNORED_UNACCEPTED: &str = "ignored-unaccepted";

/// Ledger state of an acceptance record whose policy changed after it was accepted.
pub const LAPSED_POLICY_CHANGED: &str = "lapsed-policy-changed";

/// Ledger state of an in-tree policy (and its acceptance record) not read because the scan
/// configuration names a policy outside the tree.
pub const IGNORED_OVERRIDDEN: &str = "ignored-overridden";

/// How the summary names a policy read from outside the tree (its path is the user's own and
/// stays out of the run's records).
pub const OUTSIDE_SOURCE: &str = "configuration outside the tree";

/// What a route requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Requirement {
    /// The caller is signed in (a role check also authenticates).
    Authentication,
    /// The caller holds a role, permission or scope.
    Role,
    /// Anyone may call it.
    Public,
}

impl Requirement {
    /// The id, as written in a policy.
    pub fn id(self) -> &'static str {
        match self {
            Requirement::Authentication => "authentication",
            Requirement::Role => "role",
            Requirement::Public => "public",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ObjectRequirement {
    Ownership,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum CheckKindDoc {
    Authentication,
    Role,
    Ownership,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDoc {
    version: u32,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    default: Option<Requirement>,
    #[serde(default)]
    routes: Vec<RouteRuleDoc>,
    #[serde(default)]
    objects: Vec<ObjectRuleDoc>,
    #[serde(default)]
    checks: Vec<CheckDoc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteRuleDoc {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    methods: Vec<String>,
    #[serde(default)]
    handler: Option<String>,
    #[serde(default)]
    action: Option<bool>,
    #[serde(default)]
    framework: Option<String>,
    require: Requirement,
    #[serde(default)]
    #[allow(dead_code)]
    note: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObjectRuleDoc {
    model: String,
    #[allow(dead_code)]
    require: ObjectRequirement,
    #[serde(default)]
    except: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    note: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckDoc {
    function: String,
    kind: CheckKindDoc,
    #[serde(default)]
    #[allow(dead_code)]
    note: Option<String>,
}

/// A route rule of a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutePolicyRule {
    /// 1-based position among the route rules.
    pub number: usize,
    pub path: Option<String>,
    /// Upper-case HTTP methods; empty matches every method.
    pub methods: Vec<String>,
    pub handler: Option<String>,
    pub action: Option<bool>,
    pub framework: Option<String>,
    pub require: Requirement,
}

/// An object rule of a policy: reads of the model by a request key need an ownership check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectPolicyRule {
    /// 1-based position among the object rules.
    pub number: usize,
    pub model: String,
    /// Path patterns of the routes that may read any object of the model.
    pub except: Vec<String>,
}

/// A parsed, valid policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub draft: bool,
    pub default: Option<Requirement>,
    pub routes: Vec<RoutePolicyRule>,
    pub objects: Vec<ObjectPolicyRule>,
    pub checks: Vec<DeclaredCheck>,
}

impl Policy {
    /// Route, object and check rules, plus the default when there is one.
    pub fn rule_count(&self) -> u32 {
        let n = self.routes.len()
            + self.objects.len()
            + self.checks.len()
            + usize::from(self.default.is_some());
        u32::try_from(n).unwrap_or(u32::MAX)
    }
}

/// An acceptance record (`<stem>-acceptance.json`), as `hunterkai policy accept` writes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acceptance {
    pub version: u32,
    /// [`policy_hash`] of the policy that was accepted.
    pub policy_hash: String,
    /// Who accepted it, as they gave their name.
    pub accepted_by: String,
    /// When, in RFC 3339 (UTC).
    pub accepted_at: String,
}

/// The hash an acceptance record names: `blake3-` and BLAKE3 of the LF-normalised bytes.
pub fn policy_hash(bytes: &[u8]) -> String {
    format!("blake3-{}", content_hash(bytes))
}

/// The acceptance record's path for a policy file: `<stem>-acceptance.json` beside it.
pub fn acceptance_path(policy: &Path) -> PathBuf {
    policy.with_file_name(acceptance_name(
        &policy
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
    ))
}

/// The acceptance record's file name for a policy file name.
fn acceptance_name(policy_name: &str) -> String {
    let stem = policy_name.rsplit_once('.').map_or(policy_name, |(s, _)| s);
    format!("{stem}-acceptance.json")
}

/// A repository-relative path with its file name replaced by the acceptance record's.
fn acceptance_rel(policy_rel: &str) -> String {
    match policy_rel.rsplit_once('/') {
        Some((dir, name)) => format!("{dir}/{}", acceptance_name(name)),
        None => acceptance_name(policy_rel),
    }
}

/// Text for an error message: secrets masked, cut to a few hundred characters.
fn short(s: &str) -> String {
    let masked = mask_known_secrets(s);
    let mut out: String = masked.chars().take(300).collect();
    if masked.chars().count() > 300 {
        out.push('…');
    }
    out
}

fn check_text(what: &str, s: &str, max: usize) -> Result<(), String> {
    if s.is_empty() {
        return Err(format!("{what} is empty"));
    }
    if s.chars().count() > max {
        return Err(format!("{what} is longer than {max} characters"));
    }
    if s.chars().any(|c| c.is_control() || is_unsafe_char(c)) {
        return Err(format!("{what} holds a control or invisible character"));
    }
    Ok(())
}

fn check_path_pattern(what: &str, p: &str) -> Result<(), String> {
    check_text(what, p, MAX_PATTERN_CHARS)?;
    if !p.starts_with('/') {
        return Err(format!("{what} must start with `/`"));
    }
    if p.split('/').count() > MAX_PATTERN_SEGMENTS {
        return Err(format!(
            "{what} has more than {MAX_PATTERN_SEGMENTS} segments"
        ));
    }
    if p.split('/').any(|seg| seg.contains("**") && seg != "**") {
        return Err(format!(
            "{what}: `**` stands for whole segments only (write `/a/**`, not `/a**`)"
        ));
    }
    Ok(())
}

/// True when `p` may be written as a policy's path pattern.
pub fn valid_path_pattern(p: &str) -> bool {
    check_path_pattern("", p).is_ok()
}

/// True when `s` may be written as a policy's handler or function pattern.
pub fn valid_name_pattern(s: &str) -> bool {
    check_text("", s, MAX_PATTERN_CHARS).is_ok()
}

/// True when `s` may be written as a policy's model name.
pub fn valid_model(s: &str) -> bool {
    check_text("", s, MAX_MODEL_CHARS).is_ok()
}

/// Longest model name in a policy, in characters.
pub const MAX_MODEL_CHARS: usize = 256;

/// Parse and check a policy's bytes. The error says what is wrong, without the policy's text
/// beyond a short excerpt of the parser's message.
pub fn parse(bytes: &[u8]) -> Result<Policy, String> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| "the policy is not UTF-8 text".to_string())?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.trim().is_empty() {
        return Err("the policy is empty".to_string());
    }
    let doc: PolicyDoc = serde_yaml_ng::from_str(text)
        .map_err(|e| format!("not a valid policy: {}", short(&e.to_string())))?;
    if doc.version != POLICY_VERSION {
        return Err(format!(
            "version {} is not supported (this engine reads version {POLICY_VERSION})",
            doc.version
        ));
    }
    let total = doc.routes.len() + doc.objects.len() + doc.checks.len();
    if total > MAX_POLICY_RULES {
        return Err(format!(
            "the policy has {total} rules; at most {MAX_POLICY_RULES} are read"
        ));
    }
    let mut routes = Vec::with_capacity(doc.routes.len());
    for (i, r) in doc.routes.into_iter().enumerate() {
        let number = i + 1;
        let what = |field: &str| format!("route rule {number}: `{field}`");
        if let Some(p) = &r.path {
            check_path_pattern(&what("path"), p)?;
        }
        if let Some(h) = &r.handler {
            check_text(&what("handler"), h, MAX_PATTERN_CHARS)?;
        }
        if let Some(f) = &r.framework {
            check_text(&what("framework"), f, 128)?;
        }
        let mut methods = Vec::with_capacity(r.methods.len());
        for m in &r.methods {
            let upper = m.to_ascii_uppercase();
            if !is_http_method(&upper) || upper == "ANY" {
                return Err(format!(
                    "route rule {number}: `{}` is not an HTTP method (leave `methods` out to \
                     match every method)",
                    short(m)
                ));
            }
            methods.push(upper);
        }
        methods.sort();
        methods.dedup();
        if r.path.is_none()
            && r.handler.is_none()
            && r.action.is_none()
            && r.framework.is_none()
            && methods.is_empty()
        {
            return Err(format!(
                "route rule {number} gives nothing to match (`path`, `methods`, `handler`, \
                 `action` or `framework`); use `default` for every other route"
            ));
        }
        routes.push(RoutePolicyRule {
            number,
            path: r.path,
            methods,
            handler: r.handler,
            action: r.action,
            framework: r.framework,
            require: r.require,
        });
    }
    let mut objects = Vec::with_capacity(doc.objects.len());
    for (i, o) in doc.objects.into_iter().enumerate() {
        let number = i + 1;
        check_text(
            &format!("object rule {number}: `model`"),
            &o.model,
            MAX_MODEL_CHARS,
        )?;
        for e in &o.except {
            check_path_pattern(&format!("object rule {number}: an `except` pattern"), e)?;
        }
        objects.push(ObjectPolicyRule {
            number,
            model: o.model,
            except: o.except,
        });
    }
    let mut checks = Vec::with_capacity(doc.checks.len());
    for (i, c) in doc.checks.into_iter().enumerate() {
        check_text(
            &format!("check {}: `function`", i + 1),
            &c.function,
            MAX_PATTERN_CHARS,
        )?;
        checks.push(DeclaredCheck {
            function: c.function,
            kind: match c.kind {
                CheckKindDoc::Authentication => RouteCheckKind::Authentication,
                CheckKindDoc::Role => RouteCheckKind::Role,
                CheckKindDoc::Ownership => RouteCheckKind::Ownership,
            },
        });
    }
    Ok(Policy {
        draft: doc.draft,
        default: doc.default,
        routes,
        objects,
        checks,
    })
}

/// True for the form of a policy hash: `blake3-` and 64 lowercase hexadecimal characters.
pub fn is_policy_hash(s: &str) -> bool {
    s.strip_prefix("blake3-").is_some_and(|h| {
        h.len() == 64
            && h.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    })
}

/// Parse and check an acceptance record.
pub fn parse_acceptance(bytes: &[u8]) -> Result<Acceptance, String> {
    let a: Acceptance = serde_json::from_slice(bytes)
        .map_err(|e| format!("not a valid acceptance record: {}", short(&e.to_string())))?;
    if a.version != ACCEPTANCE_VERSION {
        return Err(format!(
            "acceptance record version {} is not supported (this engine reads version \
             {ACCEPTANCE_VERSION})",
            a.version
        ));
    }
    if !is_policy_hash(&a.policy_hash) {
        return Err("the acceptance record's policy_hash is not a policy hash".to_string());
    }
    check_text(
        "the acceptance record's accepted_by",
        &a.accepted_by,
        MAX_ACCEPTED_BY_CHARS,
    )?;
    let time_ok = !a.accepted_at.is_empty()
        && a.accepted_at.len() <= 64
        && a.accepted_at
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '-' | ':' | 'T' | 'Z' | '.' | '+'));
    if !time_ok {
        return Err("the acceptance record's accepted_at is not an RFC 3339 time".to_string());
    }
    Ok(a)
}

/// Why a file was not read.
enum ReadProblem {
    /// Not a regular file (a directory, a symbolic link, a device).
    NotRegular,
    /// Larger than the limit.
    TooLarge,
    /// The read failed.
    Io(String),
}

/// Read a regular file (never through a symbolic link) of at most `limit` bytes; `Ok(None)` when
/// it does not exist.
fn read_regular(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, ReadProblem> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ReadProblem::Io(e.to_string())),
    };
    if !meta.file_type().is_file() {
        return Err(ReadProblem::NotRegular);
    }
    if meta.len() > limit {
        return Err(ReadProblem::TooLarge);
    }
    let file = fs::File::open(path).map_err(|e| ReadProblem::Io(e.to_string()))?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| ReadProblem::Io(e.to_string()))?;
    if bytes.len() as u64 > limit {
        return Err(ReadProblem::TooLarge);
    }
    Ok(Some(bytes))
}

/// True when something (of any kind) exists at `path`, without following a link.
fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Where a scan looks for its route policy.
#[derive(Clone, Copy, Debug)]
pub struct PolicyInput<'a> {
    /// The scan root (canonical).
    pub root: &'a Path,
    pub trusted: bool,
    /// The scan configuration's `policy_file`.
    pub policy_file: Option<&'a Path>,
}

/// A route policy as a scan found it.
#[derive(Clone, Debug, Default)]
pub struct LoadedPolicy {
    pub summary: PolicySummary,
    /// The parsed policy whatever its state; absent when there is none or it is not valid.
    pub policy: Option<Policy>,
    /// Coverage-ledger `config` rows for in-tree policy files. They stand for any path the
    /// trust rows also name.
    pub rows: Vec<ConfigRow>,
}

impl LoadedPolicy {
    /// The policy in force: valid, not a draft, accepted and unchanged.
    pub fn in_force(&self) -> Option<&Policy> {
        if self.summary.state == PolicyState::Accepted {
            self.policy.as_ref().filter(|p| !p.draft)
        } else {
            None
        }
    }

    /// The checks the policy in force declares (none without one).
    pub fn declared_checks(&self) -> Vec<DeclaredCheck> {
        self.in_force()
            .map(|p| p.checks.clone())
            .unwrap_or_default()
    }
}

fn row(path: &str, state: &str) -> ConfigRow {
    ConfigRow {
        path: path.to_string(),
        state: state.to_string(),
    }
}

/// The repository-relative path of `p` when it lies inside `root`, with forward slashes.
fn inside(root: &Path, p: &Path) -> Option<String> {
    let canonical_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    // A path that does not exist yet is compared by its parent directory.
    let candidate = fs::canonicalize(p).ok().or_else(|| {
        let parent = fs::canonicalize(p.parent()?).ok()?;
        Some(parent.join(p.file_name()?))
    })?;
    let rel = candidate.strip_prefix(&canonical_root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Some(parts.join("/"))
}

/// Find, read and judge the route policy of a scan. Never fails: every problem is a state of
/// the summary and, for in-tree files, a ledger row.
pub fn load(input: &PolicyInput<'_>) -> LoadedPolicy {
    let in_tree = input.root.join(IN_TREE_DIR).join(POLICY_FILE);
    let in_tree_rel = format!("{IN_TREE_DIR}/{POLICY_FILE}");
    let in_tree_dir_real =
        fs::symlink_metadata(input.root.join(IN_TREE_DIR)).is_ok_and(|m| m.file_type().is_dir());
    match input.policy_file {
        Some(p) if !p.is_absolute() => LoadedPolicy {
            summary: PolicySummary {
                state: PolicyState::Invalid,
                source: Some(OUTSIDE_SOURCE.to_string()),
                detail: Some("the configured policy file is not an absolute path".to_string()),
                ..PolicySummary::default()
            },
            ..LoadedPolicy::default()
        },
        Some(p) => match inside(input.root, p) {
            Some(_) if !exists(p) => LoadedPolicy {
                summary: PolicySummary {
                    detail: Some("the configured policy file does not exist".to_string()),
                    ..PolicySummary::default()
                },
                ..LoadedPolicy::default()
            },
            Some(rel) if !input.trusted => untrusted(p, &rel),
            Some(rel) => judge(p, Some(&rel)),
            None => {
                let mut out = judge(p, None);
                if out.summary.state == PolicyState::None {
                    out.summary.detail =
                        Some("the configured policy file does not exist".to_string());
                }
                if input.trusted && in_tree_dir_real && exists(&in_tree) {
                    out.rows.push(row(&in_tree_rel, IGNORED_OVERRIDDEN));
                    if exists(&acceptance_path(&in_tree)) {
                        out.rows
                            .push(row(&acceptance_rel(&in_tree_rel), IGNORED_OVERRIDDEN));
                    }
                }
                out
            }
        },
        None => {
            if !in_tree_dir_real || !exists(&in_tree) {
                return LoadedPolicy::default();
            }
            if !input.trusted {
                return untrusted(&in_tree, &in_tree_rel);
            }
            judge(&in_tree, Some(&in_tree_rel))
        }
    }
}

/// An in-tree policy in an untrusted scan: listed (with its acceptance record, when there is
/// one), never read.
fn untrusted(path: &Path, rel: &str) -> LoadedPolicy {
    let mut rows = vec![row(rel, state::IGNORED_UNTRUSTED)];
    if exists(&acceptance_path(path)) {
        rows.push(row(&acceptance_rel(rel), state::IGNORED_UNTRUSTED));
    }
    LoadedPolicy {
        summary: PolicySummary {
            state: PolicyState::IgnoredUntrusted,
            source: Some(mask_known_secrets(rel)),
            ..PolicySummary::default()
        },
        policy: None,
        rows,
    }
}

/// Read a policy file and its acceptance record, and decide the policy's state. `rel` is the
/// file's repository-relative path when it lies in the tree (rows are written only then).
fn judge(path: &Path, rel: Option<&str>) -> LoadedPolicy {
    let source = rel.map_or_else(|| OUTSIDE_SOURCE.to_string(), mask_known_secrets);
    let acc_rel = rel.map(acceptance_rel);
    let mut out = LoadedPolicy {
        summary: PolicySummary {
            source: Some(source),
            ..PolicySummary::default()
        },
        ..LoadedPolicy::default()
    };
    let mut rows: Vec<(Option<&str>, &str)> = Vec::new();
    let bytes = match read_regular(path, MAX_POLICY_BYTES) {
        Ok(Some(b)) => b,
        Ok(None) => {
            out.summary.source = None;
            return out;
        }
        Err(problem) => {
            let (detail, row_state) = match problem {
                ReadProblem::NotRegular => (
                    "the policy is not a regular file (symbolic links are not followed)"
                        .to_string(),
                    state::IGNORED_INVALID,
                ),
                ReadProblem::TooLarge => (
                    format!("the policy is larger than {MAX_POLICY_BYTES} bytes"),
                    state::IGNORED_CAPPED,
                ),
                ReadProblem::Io(e) => (
                    format!("the policy could not be read: {}", short(&e)),
                    state::IGNORED_INVALID,
                ),
            };
            out.summary.state = PolicyState::Invalid;
            out.summary.detail = Some(detail);
            rows.push((rel, row_state));
            out.rows = finish_rows(&rows);
            return out;
        }
    };
    out.summary.hash = Some(policy_hash(&bytes));
    let policy = match parse(&bytes) {
        Ok(p) => p,
        Err(e) => {
            out.summary.state = PolicyState::Invalid;
            out.summary.detail = Some(e);
            rows.push((rel, state::IGNORED_INVALID));
            out.rows = finish_rows(&rows);
            return out;
        }
    };
    out.summary.rules = policy.rule_count();
    let acceptance = read_regular(&acceptance_path(path), MAX_ACCEPTANCE_BYTES);
    if policy.draft {
        out.summary.state = PolicyState::Draft;
        rows.push((rel, IGNORED_UNACCEPTED));
        if matches!(acceptance, Ok(Some(_)) | Err(_)) {
            rows.push((acc_rel.as_deref(), IGNORED_UNACCEPTED));
        }
    } else {
        match acceptance {
            Ok(None) => {
                out.summary.state = PolicyState::Unaccepted;
                rows.push((rel, IGNORED_UNACCEPTED));
            }
            Err(_) => {
                out.summary.state = PolicyState::Unaccepted;
                out.summary.detail = Some(
                    "the acceptance record is not a regular file of at most 64 KiB".to_string(),
                );
                rows.push((rel, IGNORED_UNACCEPTED));
                rows.push((acc_rel.as_deref(), state::IGNORED_INVALID));
            }
            Ok(Some(acc_bytes)) => match parse_acceptance(&acc_bytes) {
                Err(e) => {
                    out.summary.state = PolicyState::Unaccepted;
                    out.summary.detail = Some(e);
                    rows.push((rel, IGNORED_UNACCEPTED));
                    rows.push((acc_rel.as_deref(), state::IGNORED_INVALID));
                }
                Ok(acc) if Some(&acc.policy_hash) != out.summary.hash.as_ref() => {
                    out.summary.state = PolicyState::Changed;
                    out.summary.detail = Some(
                        "the policy's bytes changed after it was accepted; accept it again \
                         (hunterkai policy accept)"
                            .to_string(),
                    );
                    rows.push((rel, IGNORED_UNACCEPTED));
                    rows.push((acc_rel.as_deref(), LAPSED_POLICY_CHANGED));
                }
                Ok(acc) => {
                    out.summary.state = PolicyState::Accepted;
                    out.summary.accepted_by = Some(mask_known_secrets(&acc.accepted_by));
                    out.summary.accepted_at = Some(acc.accepted_at);
                    rows.push((rel, state::HONOURED));
                    rows.push((acc_rel.as_deref(), state::HONOURED));
                }
            },
        }
    }
    out.policy = Some(policy);
    out.rows = finish_rows(&rows);
    out
}

fn finish_rows(rows: &[(Option<&str>, &str)]) -> Vec<ConfigRow> {
    rows.iter()
        .filter_map(|(p, s)| p.map(|p| row(p, s)))
        .collect()
}

/// A policy value for a text: secrets masked, unsafe characters escaped, length capped.
fn esc(s: &str) -> String {
    hunterkai_report::escape::term_inline(&mask_known_secrets(s), 300)
}

/// The policy's state as a sentence, escaped.
pub fn state_text(summary: &PolicySummary) -> String {
    let why = summary
        .detail
        .as_deref()
        .map(|d| format!(": {}", esc(d)))
        .unwrap_or_default();
    match summary.state {
        PolicyState::None => format!("no route policy found{why}"),
        PolicyState::IgnoredUntrusted => "not read: in-tree records are read only for a \
                                          repository you trust (hunterkai trust)"
            .to_string(),
        PolicyState::Invalid => format!("not valid, so it counts for nothing{why}"),
        PolicyState::Draft => "a draft: it counts for nothing until a person reviews it, deletes \
                               the `draft: true` line and accepts it"
            .to_string(),
        PolicyState::Unaccepted => {
            format!("not accepted: it counts for nothing until a person accepts it{why}")
        }
        PolicyState::Changed => "changed after it was accepted: it counts for nothing until it \
                                 is accepted again"
            .to_string(),
        PolicyState::Accepted => format!(
            "accepted{}{}; in force",
            summary
                .accepted_by
                .as_deref()
                .map(|b| format!(" by {}", esc(b)))
                .unwrap_or_default(),
            summary
                .accepted_at
                .as_deref()
                .map(|t| format!(" at {}", esc(t)))
                .unwrap_or_default()
        ),
    }
}

/// A policy and its rules as text lines, for a person to review: every policy string escaped.
pub fn describe(loaded: &LoadedPolicy) -> String {
    use std::fmt::Write as _;
    let s = &loaded.summary;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "route policy {}{}: {}",
        s.source.as_deref().map(esc).unwrap_or_default(),
        s.hash
            .as_deref()
            .map(|h| format!(" ({})", esc(h)))
            .unwrap_or_default(),
        state_text(s)
    );
    let Some(p) = &loaded.policy else {
        return out;
    };
    let _ = writeln!(
        out,
        "{} route rules, {} object rules, {} declared checks{}",
        p.routes.len(),
        p.objects.len(),
        p.checks.len(),
        if p.default.is_some() {
            ", and a default"
        } else {
            ""
        }
    );
    for r in &p.routes {
        let mut matchers: Vec<String> = Vec::new();
        if let Some(path) = &r.path {
            matchers.push(format!("path {}", esc(path)));
        }
        if !r.methods.is_empty() {
            matchers.push(format!("methods {}", r.methods.join(", ")));
        }
        if let Some(h) = &r.handler {
            matchers.push(format!("handler {}", esc(h)));
        }
        if let Some(a) = r.action {
            matchers.push(if a {
                "actions".to_string()
            } else {
                "routes that are not actions".to_string()
            });
        }
        if let Some(f) = &r.framework {
            matchers.push(format!("framework {}", esc(f)));
        }
        let _ = writeln!(
            out,
            "  route rule {}: {} require {}",
            r.number,
            matchers.join("; "),
            r.require.id()
        );
    }
    if let Some(d) = p.default {
        let _ = writeln!(out, "  default: every other route requires {}", d.id());
    }
    for o in &p.objects {
        let except = if o.except.is_empty() {
            String::new()
        } else {
            format!(
                " (except routes matching {})",
                o.except
                    .iter()
                    .map(|e| esc(e))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        let _ = writeln!(
            out,
            "  object rule {}: reads of {} by a request key need an ownership check{except}",
            o.number,
            esc(&o.model)
        );
    }
    for (i, c) in p.checks.iter().enumerate() {
        let _ = writeln!(
            out,
            "  check {}: {} is {} check",
            i + 1,
            esc(&c.function),
            match c.kind {
                RouteCheckKind::Authentication => "an authentication",
                RouteCheckKind::Role => "a role",
                RouteCheckKind::Ownership => "an ownership",
                RouteCheckKind::Unclassified => "a",
            }
        );
    }
    out
}

/// What the `policy_check` method answers (`docs/rpc.md`, section 3.24): the policy as a scan
/// of `root` would find it, and its rules described for a person to review before accepting it.
pub fn check(
    root: &Path,
    trusted: bool,
    policy_file: Option<&Path>,
    max_chars: usize,
) -> serde_json::Value {
    let loaded = load(&PolicyInput {
        root,
        trusted,
        policy_file,
    });
    let (text, truncated) = crate::evidence::cut_chars(&describe(&loaded), max_chars);
    let rules = loaded.policy.as_ref().map(|p| {
        serde_json::json!({
            "routes": p.routes.len(),
            "objects": p.objects.len(),
            "checks": p.checks.len(),
            "default": p.default.map(Requirement::id),
        })
    });
    serde_json::json!({
        "policy": loaded.summary,
        "draft": loaded.policy.as_ref().is_some_and(|p| p.draft),
        "rules": rules,
        "text": text,
        "truncated": truncated,
    })
}

/// `*` matches a run of characters within one path segment and `**` any number of whole
/// segments; everything else matches itself. A path of more than [`MAX_PATH_SEGMENTS`]
/// segments matches nothing.
pub fn path_glob(pattern: &str, path: &str) -> bool {
    let pat: Vec<&str> = pattern.split('/').collect();
    let text: Vec<&str> = path.split('/').collect();
    if text.len() > MAX_PATH_SEGMENTS || pat.len() > MAX_PATTERN_SEGMENTS {
        return false;
    }
    // reach[j]: the pattern segments so far match the first j path segments.
    let mut reach = vec![false; text.len() + 1];
    reach[0] = true;
    for seg in &pat {
        let mut next = vec![false; text.len() + 1];
        if *seg == "**" {
            let mut any = false;
            for (j, slot) in next.iter_mut().enumerate() {
                any |= reach[j];
                *slot = any;
            }
        } else {
            for (j, t) in text.iter().enumerate() {
                if reach[j] && glob_match(seg, t) {
                    next[j + 1] = true;
                }
            }
        }
        reach = next;
    }
    reach[text.len()]
}

/// Which rule decided a route's requirement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleRef {
    /// A route rule, by 1-based number.
    Route(usize),
    /// The policy's `default`.
    Default,
    /// An object rule, by 1-based number.
    Object(usize),
}

impl RuleRef {
    /// How messages name the rule (`route rule 3`, `the default`, `object rule 1`).
    pub fn text(self) -> String {
        match self {
            RuleRef::Route(n) => format!("route rule {n}"),
            RuleRef::Default => "the default".to_string(),
            RuleRef::Object(n) => format!("object rule {n}"),
        }
    }

    /// A stable key for ids and signatures (`routes.3`, `default`, `objects.1`).
    pub fn key(self) -> String {
        match self {
            RuleRef::Route(n) => format!("routes.{n}"),
            RuleRef::Default => "default".to_string(),
            RuleRef::Object(n) => format!("objects.{n}"),
        }
    }
}

fn rule_matches(r: &RoutePolicyRule, route: &Route) -> bool {
    if let Some(p) = &r.path {
        match &route.path {
            Some(rp) if !route.action => {
                if !path_glob(p, rp) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    if !r.methods.is_empty() && route.method != "ANY" && !r.methods.contains(&route.method) {
        return false;
    }
    if let Some(h) = &r.handler
        && !glob_match(h, &route.handler.name)
    {
        return false;
    }
    if let Some(a) = r.action
        && a != route.action
    {
        return false;
    }
    if let Some(f) = &r.framework
        && f != &route.framework
    {
        return false;
    }
    true
}

/// What a route requires under a policy, and which rule says so: the first route rule that
/// matches, else the default. `None` when the policy says nothing about the route.
pub fn requirement_of(policy: &Policy, route: &Route) -> Option<(Requirement, RuleRef)> {
    policy
        .routes
        .iter()
        .find(|r| rule_matches(r, route))
        .map(|r| (r.require, RuleRef::Route(r.number)))
        .or_else(|| policy.default.map(|d| (d, RuleRef::Default)))
}

/// What a violation is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ViolationKind {
    /// The route requires authentication and carries no authentication or role check.
    MissingAuthentication,
    /// The route requires a role and carries no role check.
    MissingRole,
    /// The route reads an object of a model that needs an ownership check by a request key,
    /// without one.
    MissingOwnership,
}

/// One violation of a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    pub kind: ViolationKind,
    /// Index of the route in the inventory.
    pub route: usize,
    pub rule: RuleRef,
    /// Index of the first unchecked object read in the route (ownership violations).
    pub read: Option<usize>,
}

/// The violations of a policy by the routes of an inventory, in route order, and the work
/// spent (rule matches).
pub fn violations(inventory: &RouteInventory, policy: &Policy) -> (Vec<Violation>, u64) {
    let mut out = Vec::new();
    let mut work = 0u64;
    for (i, route) in inventory.routes.iter().enumerate() {
        work = work.saturating_add(policy.routes.len() as u64 + 1);
        match requirement_of(policy, route) {
            Some((Requirement::Authentication, rule))
                if !route.has_check(RouteCheckKind::Authentication) =>
            {
                out.push(Violation {
                    kind: ViolationKind::MissingAuthentication,
                    route: i,
                    rule,
                    read: None,
                });
            }
            Some((Requirement::Role, rule)) if !route.has_check(RouteCheckKind::Role) => {
                out.push(Violation {
                    kind: ViolationKind::MissingRole,
                    route: i,
                    rule,
                    read: None,
                });
            }
            _ => {}
        }
        for rule in &policy.objects {
            work = work.saturating_add(route.object_reads.len() as u64);
            let excepted = route
                .path
                .as_deref()
                .is_some_and(|p| !route.action && rule.except.iter().any(|e| path_glob(e, p)));
            if excepted {
                continue;
            }
            let first = route.object_reads.iter().position(|o| {
                o.request_key
                    && o.ownership == Ownership::Unchecked
                    && glob_match(&rule.model, &o.model)
            });
            if let Some(read) = first {
                out.push(Violation {
                    kind: ViolationKind::MissingOwnership,
                    route: i,
                    rule: RuleRef::Object(rule.number),
                    read: Some(read),
                });
            }
        }
    }
    (out, work)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::inventory::{
        CheckBasis, ObjectRead, RouteCheck, RouteCheckVia, RouteHandler,
    };
    use hunterkai_core::record::Location;

    const POLICY: &str = r#"
version: 1
default: authentication
routes:
  - path: "/staff/**"
    require: role
  - path: "/health"
    methods: [get]
    require: public
  - action: true
    require: authentication
  - handler: "public.*"
    require: public
objects:
  - model: Invoice
    require: ownership
    except: ["/staff/**"]
checks:
  - function: "app.security.require_admin"
    kind: role
"#;

    fn route(method: &str, path: Option<&str>, checks: &[RouteCheckKind]) -> Route {
        Route {
            id: "rt1-0000000000000000".into(),
            method: method.into(),
            path: path.map(str::to_string),
            action: false,
            rule: "r".into(),
            framework: "python/x".into(),
            registration: Location::default(),
            handler: RouteHandler {
                name: "app.views.h".into(),
                location: Location::default(),
            },
            group: "g".into(),
            checks: checks
                .iter()
                .map(|&kind| RouteCheck {
                    kind,
                    via: RouteCheckVia::Decorator,
                    basis: CheckBasis::Spec,
                    name: "x".into(),
                    rule: None,
                    location: None,
                })
                .collect(),
            reads_principal: false,
            object_reads: vec![],
        }
    }

    fn read(model: &str, request_key: bool, ownership: Ownership) -> ObjectRead {
        ObjectRead {
            model: model.into(),
            call: "m.get".into(),
            rule: "r".into(),
            location: Location::default(),
            request_key,
            ownership,
            ownership_location: None,
        }
    }

    #[test]
    fn a_policy_parses_with_its_rules_numbered() {
        let p = parse(POLICY.as_bytes()).unwrap();
        assert!(!p.draft);
        assert_eq!(p.default, Some(Requirement::Authentication));
        assert_eq!(p.routes.len(), 4);
        assert_eq!(p.routes[1].methods, vec!["GET".to_string()]);
        assert_eq!(p.routes[3].number, 4);
        assert_eq!(p.objects[0].except, vec!["/staff/**".to_string()]);
        assert_eq!(p.checks[0].kind, RouteCheckKind::Role);
        assert_eq!(p.rule_count(), 7);
        // A byte-order mark and CRLF line endings are fine.
        let crlf = format!("\u{feff}{}", POLICY.replace('\n', "\r\n"));
        assert_eq!(parse(crlf.as_bytes()).unwrap(), p);
    }

    #[test]
    fn malformed_policies_are_rejected_whole() {
        for (text, message) in [
            ("", "empty"),
            ("version: 2\n", "version 2 is not supported"),
            (
                "version: 1\nroutes: [{path: x, require: role}]\n",
                "must start with `/`",
            ),
            (
                "version: 1\nroutes: [{path: /a, require: admin}]\n",
                "not a valid policy",
            ),
            (
                "version: 1\nroutes: [{path: /a, require: role, colour: red}]\n",
                "unknown field",
            ),
            (
                "version: 1\nroutes: [{require: role}]\n",
                "gives nothing to match",
            ),
            (
                "version: 1\nroutes: [{methods: [FETCH], require: role}]\n",
                "not an HTTP method",
            ),
            (
                "version: 1\nroutes: [{methods: [ANY], require: role}]\n",
                "not an HTTP method",
            ),
            (
                "version: 1\nroutes: [{path: /a**, require: role}]\n",
                "whole segments",
            ),
            (
                "version: 1\nobjects: [{model: '', require: ownership}]\n",
                "empty",
            ),
            (
                "version: 1\nobjects: [{model: Invoice, require: deletion}]\n",
                "not a valid policy",
            ),
            (
                "version: 1\nchecks: [{function: \"a\\u202eb\", kind: role}]\n",
                "invisible",
            ),
            ("- pears\n- plums\n", "not a valid policy"),
        ] {
            let err = parse(text.as_bytes()).unwrap_err();
            assert!(err.contains(message), "{text:?}: {err}");
        }
        assert!(parse(&[0xff, 0xfe, 0x00]).unwrap_err().contains("UTF-8"));
        let deep = format!(
            "version: 1\nroutes: {}{}\n",
            "[".repeat(5000),
            "]".repeat(5000)
        );
        assert!(parse(deep.as_bytes()).is_err());
        let mut many = String::from("version: 1\nroutes:\n");
        for i in 0..=MAX_POLICY_RULES {
            many.push_str(&format!("  - {{path: /r{i}, require: role}}\n"));
        }
        assert!(parse(many.as_bytes()).unwrap_err().contains("at most"));
        // Aliases that would expand into billions of rules are refused, quickly.
        let mut bomb = String::from(
            "version: 1\nchecks: &c0 [{function: a, kind: role}, {function: b, kind: role}]\n",
        );
        for level in 1..=30 {
            let prev = level - 1;
            bomb.push_str(&format!(
                "x{level}: &c{level} [*c{prev}, *c{prev}, *c{prev}, *c{prev}]\n"
            ));
        }
        let started = std::time::Instant::now();
        assert!(parse(bomb.as_bytes()).is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn path_patterns_match_segments() {
        assert!(path_glob("/staff/**", "/staff"));
        assert!(path_glob("/staff/**", "/staff/"));
        assert!(path_glob("/staff/**", "/staff/invoices/<int:id>"));
        assert!(!path_glob("/staff/**", "/staffing"));
        assert!(path_glob("/notes/*/", "/notes/<int:pk>/"));
        assert!(!path_glob("/notes/*", "/notes/<int:pk>/"));
        assert!(path_glob("/api/*/items", "/api/v1/items"));
        assert!(!path_glob("/api/*/items", "/api/v1/v2/items"));
        assert!(path_glob("/**/edit", "/a/b/c/edit"));
        assert!(path_glob("/**", "/"));
        assert!(path_glob(
            "/projects/{project_id}",
            "/projects/{project_id}"
        ));
        assert!(path_glob("/api/projects/[id]", "/api/projects/[id]"));
        assert!(path_glob("/v*/users", "/v2/users"));
        let long = "/a".repeat(MAX_PATH_SEGMENTS + 1);
        assert!(!path_glob("/**", &long));
        // Many `**` stay cheap: the match is a table over segments.
        let pattern = "/**".repeat(MAX_PATTERN_SEGMENTS - 1);
        assert!(path_glob(&pattern, &"/x".repeat(400)));
    }

    #[test]
    fn the_first_matching_rule_decides() {
        let p = parse(POLICY.as_bytes()).unwrap();
        let staff = route("GET", Some("/staff/export"), &[]);
        assert_eq!(
            requirement_of(&p, &staff),
            Some((Requirement::Role, RuleRef::Route(1)))
        );
        let health = route("GET", Some("/health"), &[]);
        assert_eq!(
            requirement_of(&p, &health).map(|r| r.0),
            Some(Requirement::Public)
        );
        // A POST to /health is not matched by the GET rule: the default applies.
        let post = route("POST", Some("/health"), &[]);
        assert_eq!(
            requirement_of(&p, &post),
            Some((Requirement::Authentication, RuleRef::Default))
        );
        // A route answering every method matches a rule that lists methods.
        let any = route("ANY", Some("/health"), &[]);
        assert_eq!(
            requirement_of(&p, &any).map(|r| r.0),
            Some(Requirement::Public)
        );
        let mut action = route("POST", None, &[]);
        action.action = true;
        assert_eq!(
            requirement_of(&p, &action),
            Some((Requirement::Authentication, RuleRef::Route(3)))
        );
        let mut public = route("GET", Some("/x"), &[]);
        public.handler.name = "public.page".into();
        assert_eq!(
            requirement_of(&p, &public).map(|r| r.0),
            Some(Requirement::Public)
        );
        let mut flask = route("GET", Some("/x"), &[]);
        flask.framework = "python/flask".into();
        let only_flask =
            parse(b"version: 1\nroutes: [{framework: python/flask, require: role}]\n" as &[u8])
                .unwrap();
        assert!(requirement_of(&only_flask, &flask).is_some());
        assert!(requirement_of(&only_flask, &route("GET", Some("/x"), &[])).is_none());
    }

    #[test]
    fn violations_follow_the_requirements() {
        let p = parse(POLICY.as_bytes()).unwrap();
        let mut inv = RouteInventory::empty();
        inv.routes = vec![
            route(
                "GET",
                Some("/staff/export"),
                &[RouteCheckKind::Authentication],
            ),
            route("GET", Some("/staff/all"), &[RouteCheckKind::Role]),
            route("POST", Some("/billing/void"), &[]),
            route("GET", Some("/billing/list"), &[RouteCheckKind::Role]),
            route("GET", Some("/health"), &[]),
        ];
        inv.routes[3].object_reads = vec![
            read("Invoice", true, Ownership::Filtered),
            read("Invoice", false, Ownership::Unchecked),
            read("Invoice", true, Ownership::Unchecked),
            read("Invoice", true, Ownership::Unchecked),
            read("Note", true, Ownership::Unchecked),
        ];
        // An excepted route may read any invoice.
        inv.routes[1].object_reads = vec![read("Invoice", true, Ownership::Unchecked)];
        let (v, work) = violations(&inv, &p);
        assert!(work > 0);
        let got: Vec<(ViolationKind, usize, RuleRef, Option<usize>)> = v
            .iter()
            .map(|x| (x.kind, x.route, x.rule, x.read))
            .collect();
        assert_eq!(
            got,
            vec![
                (ViolationKind::MissingRole, 0, RuleRef::Route(1), None),
                (
                    ViolationKind::MissingAuthentication,
                    2,
                    RuleRef::Default,
                    None
                ),
                (
                    ViolationKind::MissingOwnership,
                    3,
                    RuleRef::Object(1),
                    Some(2)
                ),
            ]
        );
    }

    fn write(dir: &Path, rel: &str, bytes: &[u8]) -> PathBuf {
        let p = dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, bytes).unwrap();
        p
    }

    fn accept(policy: &Path, bytes: &[u8]) {
        let record = Acceptance {
            version: 1,
            policy_hash: policy_hash(bytes),
            accepted_by: "Ada Reviewer".into(),
            accepted_at: "2026-11-29T10:00:00Z".into(),
        };
        fs::write(
            acceptance_path(policy),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
    }

    fn states(l: &LoadedPolicy) -> Vec<(String, String)> {
        l.rows
            .iter()
            .map(|r| (r.path.clone(), r.state.clone()))
            .collect()
    }

    #[test]
    fn an_in_tree_policy_counts_only_trusted_accepted_and_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let input = |trusted| PolicyInput {
            root,
            trusted,
            policy_file: None,
        };
        assert_eq!(load(&input(true)).summary.state, PolicyState::None);
        let p = write(root, ".hunterkai/policy.yaml", POLICY.as_bytes());

        // Untrusted: listed, never read.
        let l = load(&input(false));
        assert_eq!(l.summary.state, PolicyState::IgnoredUntrusted);
        assert!(l.policy.is_none() && l.summary.hash.is_none());
        assert!(l.rows.iter().all(|r| r.state == "ignored-untrusted"));

        // Trusted but not accepted.
        let l = load(&input(true));
        assert_eq!(l.summary.state, PolicyState::Unaccepted);
        assert!(l.in_force().is_none());
        assert!(l.declared_checks().is_empty());
        assert_eq!(l.summary.rules, 7);
        assert_eq!(
            states(&l),
            vec![(".hunterkai/policy.yaml".into(), "ignored-unaccepted".into())]
        );

        // Accepted.
        accept(&p, POLICY.as_bytes());
        let l = load(&input(true));
        assert_eq!(l.summary.state, PolicyState::Accepted);
        assert_eq!(l.summary.accepted_by.as_deref(), Some("Ada Reviewer"));
        assert_eq!(l.declared_checks().len(), 1);
        assert_eq!(
            states(&l),
            vec![
                (".hunterkai/policy.yaml".into(), "honoured".into()),
                (
                    ".hunterkai/policy-acceptance.json".into(),
                    "honoured".into()
                ),
            ]
        );
        // Still nothing in an untrusted scan.
        assert_eq!(
            load(&input(false)).summary.state,
            PolicyState::IgnoredUntrusted
        );

        // Changed after acceptance: counts for nothing.
        let edited = POLICY.replace("require: role", "require: public");
        fs::write(&p, &edited).unwrap();
        let l = load(&input(true));
        assert_eq!(l.summary.state, PolicyState::Changed);
        assert!(l.in_force().is_none());
        assert!(states(&l).contains(&(
            ".hunterkai/policy-acceptance.json".into(),
            "lapsed-policy-changed".into()
        )));

        // Line endings alone do not change the hash.
        fs::write(&p, POLICY.replace('\n', "\r\n")).unwrap();
        assert_eq!(load(&input(true)).summary.state, PolicyState::Accepted);

        // A draft never counts, even with a matching acceptance record.
        let draft = format!("{POLICY}draft: true\n");
        fs::write(&p, &draft).unwrap();
        accept(&p, draft.as_bytes());
        let l = load(&input(true));
        assert_eq!(l.summary.state, PolicyState::Draft);
        assert!(l.in_force().is_none());

        // An invalid policy.
        fs::write(&p, "version: 1\nroutes: oops\n").unwrap();
        let l = load(&input(true));
        assert_eq!(l.summary.state, PolicyState::Invalid);
        assert!(l.summary.detail.is_some());
        assert_eq!(
            states(&l),
            vec![(".hunterkai/policy.yaml".into(), "ignored-invalid".into())]
        );

        // A malformed acceptance record.
        fs::write(&p, POLICY).unwrap();
        fs::write(acceptance_path(&p), b"{\"version\": 1}").unwrap();
        let l = load(&input(true));
        assert_eq!(l.summary.state, PolicyState::Unaccepted);
        assert!(states(&l).contains(&(
            ".hunterkai/policy-acceptance.json".into(),
            "ignored-invalid".into()
        )));
    }

    #[test]
    fn a_policy_outside_the_tree_is_read_in_untrusted_scans() {
        let tree = tempfile::tempdir().unwrap();
        let config = tempfile::tempdir().unwrap();
        let outside = write(
            config.path(),
            "policies/repo/policy.yaml",
            POLICY.as_bytes(),
        );
        accept(&outside, POLICY.as_bytes());
        write(tree.path(), ".hunterkai/policy.yaml", b"version: 1\n");
        let l = load(&PolicyInput {
            root: tree.path(),
            trusted: false,
            policy_file: Some(&outside),
        });
        assert_eq!(l.summary.state, PolicyState::Accepted);
        assert_eq!(l.summary.source.as_deref(), Some(OUTSIDE_SOURCE));
        // The user's own path never enters the run's records.
        assert!(l.rows.is_empty());
        // Trusted: the in-tree policy is overridden, and says so.
        let l = load(&PolicyInput {
            root: tree.path(),
            trusted: true,
            policy_file: Some(&outside),
        });
        assert_eq!(l.summary.state, PolicyState::Accepted);
        assert_eq!(
            states(&l),
            vec![(".hunterkai/policy.yaml".into(), "ignored-overridden".into())]
        );
        // A configured file inside the tree follows the in-tree rules.
        let inner = write(tree.path(), "config/route-policy.yaml", POLICY.as_bytes());
        accept(&inner, POLICY.as_bytes());
        let l = load(&PolicyInput {
            root: tree.path(),
            trusted: false,
            policy_file: Some(&inner),
        });
        assert_eq!(l.summary.state, PolicyState::IgnoredUntrusted);
        assert_eq!(
            states(&l),
            vec![
                (
                    "config/route-policy.yaml".into(),
                    "ignored-untrusted".into()
                ),
                (
                    "config/route-policy-acceptance.json".into(),
                    "ignored-untrusted".into()
                ),
            ]
        );
        let l = load(&PolicyInput {
            root: tree.path(),
            trusted: true,
            policy_file: Some(&inner),
        });
        assert_eq!(l.summary.state, PolicyState::Accepted);
        // A relative or missing configured file.
        let l = load(&PolicyInput {
            root: tree.path(),
            trusted: true,
            policy_file: Some(Path::new("policy.yaml")),
        });
        assert_eq!(l.summary.state, PolicyState::Invalid);
        let missing = config.path().join("none.yaml");
        let l = load(&PolicyInput {
            root: tree.path(),
            trusted: true,
            policy_file: Some(&missing),
        });
        assert_eq!(l.summary.state, PolicyState::None);
        assert!(l.summary.detail.is_some());
    }

    #[test]
    fn oversized_and_linked_policies_are_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let big = vec![b'#'; usize::try_from(MAX_POLICY_BYTES).unwrap() + 1];
        write(root, ".hunterkai/policy.yaml", &big);
        let l = load(&PolicyInput {
            root,
            trusted: true,
            policy_file: None,
        });
        assert_eq!(l.summary.state, PolicyState::Invalid);
        assert_eq!(l.rows[0].state, "ignored-capped");
        fs::remove_file(root.join(".hunterkai/policy.yaml")).unwrap();
        fs::create_dir(root.join(".hunterkai/policy.yaml")).unwrap();
        let l = load(&PolicyInput {
            root,
            trusted: true,
            policy_file: None,
        });
        assert_eq!(l.summary.state, PolicyState::Invalid);
        assert_eq!(l.rows[0].state, "ignored-invalid");
    }

    #[test]
    fn acceptance_records_are_read_strictly() {
        let good = Acceptance {
            version: 1,
            policy_hash: policy_hash(b"x"),
            accepted_by: "Ada".into(),
            accepted_at: "2026-11-29T10:00:00.123Z".into(),
        };
        let bytes = serde_json::to_vec(&good).unwrap();
        assert_eq!(parse_acceptance(&bytes).unwrap(), good);
        for bad in [
            r#"{"version":2,"policy_hash":"blake3-00","accepted_by":"a","accepted_at":"2026"}"#,
            r#"{"version":1,"policy_hash":"sha256-00","accepted_by":"a","accepted_at":"2026"}"#,
            r#"{"version":1,"policy_hash":"blake3-0000000000000000000000000000000000000000000000000000000000000000","accepted_by":"","accepted_at":"2026"}"#,
            r#"{"version":1,"policy_hash":"blake3-0000000000000000000000000000000000000000000000000000000000000000","accepted_by":"a\u001b[31m","accepted_at":"2026"}"#,
            r#"{"version":1,"policy_hash":"blake3-0000000000000000000000000000000000000000000000000000000000000000","accepted_by":"a","accepted_at":"<script>"}"#,
            r#"{"version":1,"policy_hash":"blake3-0000000000000000000000000000000000000000000000000000000000000000","accepted_by":"a","accepted_at":"2026","extra":1}"#,
            "not json",
        ] {
            assert!(parse_acceptance(bad.as_bytes()).is_err(), "{bad}");
        }
        assert_eq!(
            acceptance_path(Path::new("/x/.hunterkai/policy.yaml")),
            Path::new("/x/.hunterkai/policy-acceptance.json")
        );
        assert_eq!(acceptance_rel("a/b.c.yml"), "a/b.c-acceptance.json");
        assert_eq!(acceptance_rel("policy"), "policy-acceptance.json");
    }
}
