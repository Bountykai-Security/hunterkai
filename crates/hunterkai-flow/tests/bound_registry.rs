//! The bound registry (`hunterkai_flow::bounds`) against the source text.
//!
//! Every `const MAX_*` of the flow, misuse, IR, JavaScript and Python crates, every `WorkBounds`
//! field the flow crate reads (`bounds.<field>`) and every integer `FlowOptions` field it reads
//! (`opts.<field>`, a limit such as `k_max`), with its file, must be listed in exactly one of
//! `REGISTERED`, `EXEMPT` (with a reason) and `PENDING` (with its owner, the change that will
//! register it, described in words), and no entry may name a bound that is gone.
//!
//! Every `Bound` is written one way: noted as `Bound::<Variant>` outside `bounds.rs`, or named
//! by a literal `caps.hit("<stage>", "<name>", ...)` row of the flow crate's `lib.rs`, never
//! both, since the two would add up in one row. Every `Bound` but an assumption is the row of
//! exactly one registered entry.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use hunterkai_flow::bounds::{
    Bound, EXEMPT, Effect, Exempt, PENDING, Pending, REGISTERED, Registered, Row,
};

/// The crates whose source the registry covers.
const CRATES: [&str; 5] = [
    "hunterkai-flow",
    "hunterkai-misuse",
    "hunterkai-ir",
    "hunterkai-javascript",
    "hunterkai-python",
];
const OPTIONS: &str = "crates/hunterkai-flow/src/options.rs";
const FLOW_LIB: &str = "crates/hunterkai-flow/src/lib.rs";
const BOUNDS: &str = "crates/hunterkai-flow/src/bounds.rs";

/// A bound found in the source: its file (from the workspace root) and its name.
type Item = (String, String);

/// One source file: its path from the workspace root and its text.
#[derive(Clone)]
struct Source {
    file: String,
    text: String,
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every `.rs` file under `dir`, sorted, with its path from `root`.
fn rust_files(root: &Path, dir: &Path, out: &mut Vec<Source>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()))
        .map(|e| e.expect("a directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(root, &path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            let rel = path
                .strip_prefix(root)
                .expect("a file under the workspace root")
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
            out.push(Source { file: rel, text });
        }
    }
}

fn sources() -> Vec<Source> {
    let root = workspace_root()
        .canonicalize()
        .expect("the workspace root exists");
    let mut out = Vec::new();
    for c in CRATES {
        rust_files(&root, &root.join("crates").join(c).join("src"), &mut out);
    }
    out
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn ident(s: &str) -> &str {
    let end = s.find(|c: char| !is_ident(c)).unwrap_or(s.len());
    &s[..end]
}

/// The text without its comment lines (`//`, `///`, `//!`).
fn code_lines(text: &str) -> String {
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The `const MAX_*` items a file defines, at any visibility and nesting.
fn constants(file: &str, text: &str) -> Vec<Item> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut rest = line.trim_start();
        if rest.starts_with("//") {
            continue;
        }
        if let Some(r) = rest.strip_prefix("pub") {
            let r = match r.strip_prefix('(') {
                Some(inner) => match inner.find(')') {
                    Some(i) => &inner[i + 1..],
                    None => continue,
                },
                None => r,
            };
            if !r.starts_with(char::is_whitespace) {
                continue;
            }
            rest = r.trim_start();
        }
        let Some(r) = rest.strip_prefix("const") else {
            continue;
        };
        if !r.starts_with(char::is_whitespace) {
            continue;
        }
        let name = ident(r.trim_start());
        if name.starts_with("MAX_") {
            out.push((file.to_string(), name.to_string()));
        }
    }
    out
}

/// The fields of `pub struct <name>` in `text`, with their types.
fn struct_fields(text: &str, name: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        let t = line.trim();
        if !inside {
            inside = t
                .strip_prefix("pub struct ")
                .is_some_and(|r| ident(r) == name);
            continue;
        }
        if t.starts_with('}') {
            break;
        }
        if let Some((field, ty)) = t.strip_prefix("pub ").and_then(|r| r.split_once(':')) {
            let ty = ty.trim().trim_end_matches(',').trim_end();
            out.push((field.trim().to_string(), ty.to_string()));
        }
    }
    out
}

/// The fields of `pub struct WorkBounds` in the text of `options.rs`: each is a work bound.
fn work_bounds_fields(text: &str) -> Vec<String> {
    struct_fields(text, "WorkBounds")
        .into_iter()
        .map(|(field, _)| field)
        .collect()
}

/// The integer fields of `pub struct FlowOptions` in the text of `options.rs`: a limit such as
/// `k_max`, or a count. A file that reads one may cut its work at it.
fn option_limit_fields(text: &str) -> Vec<String> {
    const INTEGERS: [&str; 5] = ["u8", "u16", "u32", "u64", "usize"];
    struct_fields(text, "FlowOptions")
        .into_iter()
        .filter(|(_, ty)| INTEGERS.contains(&ty.as_str()))
        .map(|(field, _)| field)
        .collect()
}

/// The `fields` a file reads as `<holder>.<field>` (also across lines): `bounds` for the
/// `WorkBounds` fields, `opts` for the `FlowOptions` fields.
fn field_reads(file: &str, text: &str, holder: &str, fields: &[String]) -> Vec<Item> {
    let code = code_lines(text);
    let mut found = BTreeSet::new();
    let mut rest = code.as_str();
    while let Some(i) = rest.find(holder) {
        let before = rest[..i].chars().next_back();
        rest = &rest[i + holder.len()..];
        if before.is_some_and(is_ident) {
            continue;
        }
        let Some(after) = rest.trim_start().strip_prefix('.') else {
            continue;
        };
        let name = ident(after.trim_start());
        if fields.iter().any(|f| f == name) {
            found.insert(name.to_string());
        }
    }
    found
        .into_iter()
        .map(|name| (file.to_string(), name))
        .collect()
}

/// Every bound the registry must classify, sorted.
fn items(sources: &[Source]) -> Vec<Item> {
    let options = sources
        .iter()
        .find(|s| s.file == OPTIONS)
        .expect("the flow crate's options.rs");
    let fields = work_bounds_fields(&options.text);
    assert!(
        !fields.is_empty(),
        "no WorkBounds fields found in {OPTIONS}: update the registry test"
    );
    let limits = option_limit_fields(&options.text);
    assert!(
        !limits.is_empty(),
        "no integer FlowOptions fields found in {OPTIONS}: update the registry test"
    );
    let mut out = Vec::new();
    for s in sources {
        out.extend(constants(&s.file, &s.text));
        // The options and the registry itself name the fields without reading them.
        if s.file.starts_with("crates/hunterkai-flow/") && s.file != OPTIONS && s.file != BOUNDS {
            out.extend(field_reads(&s.file, &s.text, "bounds", &fields));
            out.extend(field_reads(&s.file, &s.text, "opts", &limits));
        }
    }
    for f in &fields {
        assert!(
            out.iter().any(|(_, n)| n == f),
            "the WorkBounds field {f} is read nowhere as `bounds.{f}`"
        );
    }
    out.sort();
    out
}

/// What the registry lists, as the check reads it.
struct Registry<'a> {
    registered: &'a [Registered],
    exempt: &'a [Exempt],
    pending: &'a [Pending],
}

const REGISTRY: Registry<'static> = Registry {
    registered: REGISTERED,
    exempt: EXEMPT,
    pending: PENDING,
};

/// Every problem of the registry against the bounds found: a bound in no list or in two, an
/// entry for a bound that is gone, an entry without its reason, owner or row, and an owner
/// named as an identifier rather than described in words.
fn problems(found: &[Item], reg: &Registry<'_>) -> Vec<String> {
    let mut lists: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
    let mut out = Vec::new();
    for r in reg.registered {
        lists
            .entry((r.file, r.name))
            .or_default()
            .push("REGISTERED");
        match r.row {
            Row::Flow([]) => {
                out.push(format!(
                    "{}: {} is registered with no bound",
                    r.file, r.name
                ));
            }
            Row::Own(text) if text.trim().is_empty() => {
                out.push(format!(
                    "{}: {} does not say which row it writes",
                    r.file, r.name
                ));
            }
            Row::Flow(_) | Row::Own(_) => {}
        }
    }
    for e in reg.exempt {
        lists.entry((e.file, e.name)).or_default().push("EXEMPT");
        if e.reason.trim().is_empty() {
            out.push(format!("{}: {} is exempt without a reason", e.file, e.name));
        }
    }
    for p in reg.pending {
        lists.entry((p.file, p.name)).or_default().push("PENDING");
        if p.owner.trim().is_empty() {
            out.push(format!(
                "{}: {} is pending without an owner",
                p.file, p.name
            ));
        } else if !p.owner.trim().contains(' ') {
            out.push(format!(
                "{}: {} names its owner as an identifier ({}): describe the change that will \
                 register it in words",
                p.file, p.name, p.owner
            ));
        }
    }
    let found_set: BTreeSet<(&str, &str)> = found
        .iter()
        .map(|(f, n)| (f.as_str(), n.as_str()))
        .collect();
    for &(file, name) in &found_set {
        match lists.get(&(file, name)).map(Vec::as_slice) {
            None => out.push(format!(
                "{file}: {name} is a work bound in no list: register it (a Bound noted where \
                 it is reached), exempt it with a reason, or list it as pending with an owner"
            )),
            Some([_]) => {}
            Some(more) => out.push(format!("{file}: {name} is listed {}", more.join(" and "))),
        }
    }
    for (&(file, name), in_lists) in &lists {
        if !found_set.contains(&(file, name)) {
            out.push(format!(
                "{file}: {name} is listed in {} but is no longer in the source",
                in_lists.join(" and ")
            ));
        }
    }
    out
}

/// The pending entries by owner, sorted.
fn pending_by_owner(pending: &[Pending]) -> BTreeMap<&'static str, Vec<String>> {
    let mut out: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for p in pending {
        out.entry(p.owner)
            .or_default()
            .push(format!("{}: {}", p.file, p.name));
    }
    for v in out.values_mut() {
        v.sort();
    }
    out
}

/// One string literal at the start of `s`, and the text after it.
fn string_literal(s: &str) -> Option<(&str, &str)> {
    let r = s.strip_prefix('"')?;
    let end = r.find('"')?;
    Some((&r[..end], &r[end + 1..]))
}

/// The (stage, name) rows of the `caps.hit("<stage>", "<name>", ...)` calls of `text`.
fn literal_rows(text: &str) -> Result<Vec<(String, String)>, String> {
    const CALL: &str = "caps.hit(";
    let code = code_lines(text);
    let mut out = Vec::new();
    let mut rest = code.as_str();
    while let Some(i) = rest.find(CALL) {
        rest = &rest[i + CALL.len()..];
        let pair = string_literal(rest.trim_start()).and_then(|(stage, after)| {
            let after = after.trim_start().strip_prefix(',')?;
            let (name, _) = string_literal(after.trim_start())?;
            Some((stage.to_string(), name.to_string()))
        });
        match pair {
            Some(p) => out.push(p),
            None => {
                let call: String = rest.chars().take(60).collect();
                return Err(format!(
                    "a caps.hit call without literal stage and name: caps.hit({call}"
                ));
            }
        }
    }
    Ok(out)
}

/// True when `text` names `Bound::<variant>` as a whole path.
fn names_variant(text: &str, variant: &str) -> bool {
    let needle = format!("Bound::{variant}");
    let mut rest = text;
    while let Some(i) = rest.find(&needle) {
        let before = rest[..i].chars().next_back();
        rest = &rest[i + needle.len()..];
        if !before.is_some_and(is_ident) && !rest.starts_with(is_ident) {
            return true;
        }
    }
    false
}

/// Whether a bound must be the row of a registered entry: every bound but an assumption, which
/// bounds no constant or field of the source.
fn needs_entry(effect: Effect) -> bool {
    match effect {
        Effect::Stops | Effect::Truncates | Effect::Coarser => true,
        Effect::Assumes => false,
    }
}

/// Problems of the flow bounds against the `entries` registered and the source: a bound that
/// is the row of no entry or of two, a bound nothing writes, a bound written both by a note
/// and by a literal row of `lib.rs`, and a literal row that names no bound.
fn row_problems(entries: &[Registered], sources: &[Source]) -> Vec<String> {
    let mut out = Vec::new();
    let mut registered: BTreeMap<Bound, usize> = BTreeMap::new();
    for r in entries {
        if let Row::Flow(bounds) = r.row {
            for &b in bounds {
                *registered.entry(b).or_default() += 1;
            }
        }
    }
    for &b in Bound::ALL {
        match registered.get(&b).copied().unwrap_or(0) {
            0 if needs_entry(b.effect()) => out.push(format!(
                "Bound::{b:?} ({}) is the row of no registered entry: register the constant or \
                 field it bounds with it",
                b.layer()
            )),
            0 | 1 => {}
            n => out.push(format!("Bound::{b:?} is the row of {n} registered entries")),
        }
    }
    let lib = sources
        .iter()
        .find(|s| s.file == FLOW_LIB)
        .expect("the flow crate's lib.rs");
    let rows = match literal_rows(&lib.text) {
        Ok(rows) => rows,
        Err(e) => {
            out.push(e);
            Vec::new()
        }
    };
    let code: Vec<String> = sources
        .iter()
        .filter(|s| s.file.starts_with("crates/hunterkai-flow/") && s.file != BOUNDS)
        .map(|s| code_lines(&s.text))
        .collect();
    for &b in Bound::ALL {
        let variant = format!("{b:?}");
        let noted = code.iter().any(|t| names_variant(t, &variant));
        let literal = rows
            .iter()
            .any(|(stage, name)| *stage == b.row_stage() && name == b.name());
        match (noted, literal) {
            (false, false) => out.push(format!(
                "Bound::{variant} ({}) is never noted and no caps.hit row names it",
                b.layer()
            )),
            (true, true) => out.push(format!(
                "Bound::{variant} ({}) is noted and also written by a literal caps.hit row: its \
                 row would count twice",
                b.layer()
            )),
            (true, false) | (false, true) => {}
        }
    }
    for (stage, name) in &rows {
        let layer = format!("{stage}:{name}");
        if !Bound::ALL.iter().any(|b| b.layer() == layer) {
            out.push(format!("the row {layer} of {FLOW_LIB} is no Bound"));
        }
    }
    out
}

#[test]
fn every_work_bound_is_registered_exempt_or_pending() {
    let sources = sources();
    let found = items(&sources);
    let problems = problems(&found, &REGISTRY);
    let mut per_crate: BTreeMap<&str, usize> = BTreeMap::new();
    for (file, _) in &found {
        let krate = CRATES
            .iter()
            .find(|c| file.starts_with(&format!("crates/{c}/")))
            .copied()
            .unwrap_or("?");
        *per_crate.entry(krate).or_default() += 1;
    }
    println!(
        "{} work bounds: {per_crate:?}; {} registered, {} exempt, {} pending",
        found.len(),
        REGISTERED.len(),
        EXEMPT.len(),
        PENDING.len()
    );
    for (owner, entries) in pending_by_owner(PENDING) {
        println!("pending, {owner} ({}):", entries.len());
        for e in entries {
            println!("  {e}");
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn every_bound_is_written_once_and_every_literal_row_is_a_bound() {
    let problems = row_problems(REGISTERED, &sources());
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

// The check itself, on synthetic source text.

const SAMPLE: &str = "\
//! A module.
/// Most widgets kept.
const MAX_WIDGETS: usize = 4;
pub(crate) const MAX_GADGETS: u32 = 8;
pub const MAX_PARTS: usize = 2;
const LIMIT: usize = 3;
pub const fn max_items() -> usize { 1 }
fn f() {
    const MAX_LOCAL: usize = 1;
    // const MAX_COMMENTED: usize = 1;
}
";

fn sample_items() -> Vec<Item> {
    constants("crates/sample/src/lib.rs", SAMPLE)
}

#[test]
fn the_scanner_finds_max_constants_at_any_visibility_and_nesting() {
    let names: Vec<String> = sample_items().into_iter().map(|(_, n)| n).collect();
    assert_eq!(
        names,
        ["MAX_WIDGETS", "MAX_GADGETS", "MAX_PARTS", "MAX_LOCAL"]
    );
}

#[test]
fn the_scanner_finds_field_reads_also_split_over_lines() {
    let fields = work_bounds_fields(
        "pub struct WorkBounds {\n    /// Steps.\n    pub max_steps: u64,\n    \
         pub max_depth: u32,\n}\nstruct Other {\n    pub max_other: u32,\n}\n",
    );
    assert_eq!(fields, ["max_steps", "max_depth"]);
    let text = "let a = env.opts.bounds.max_steps;\nlet b = self\n    .opts\n    .bounds\n    \
                .max_depth;\n// opts.bounds.max_other\nlet c = my_bounds.max_steps;\n";
    let reads = field_reads("crates/sample/src/a.rs", text, "bounds", &fields);
    let names: Vec<&str> = reads.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(names, ["max_depth", "max_steps"]);
}

#[test]
fn an_unregistered_constant_fails() {
    let found = sample_items();
    let empty = Registry {
        registered: &[],
        exempt: &[],
        pending: &[],
    };
    let problems = problems(&found, &empty);
    assert_eq!(problems.len(), 4, "{problems:?}");
    assert!(
        problems
            .iter()
            .all(|p| p.contains("is a work bound in no list"))
    );
}

const FILE: &str = "crates/sample/src/lib.rs";

const SAMPLE_REGISTERED: [Registered; 1] = [Registered {
    file: FILE,
    name: "MAX_WIDGETS",
    row: Row::Own("a capped row of the sample stage"),
}];

const SAMPLE_EXEMPT: [Exempt; 1] = [Exempt {
    file: FILE,
    name: "MAX_GADGETS",
    reason: "the length of displayed text",
}];

const SAMPLE_PENDING: [Pending; 2] = [
    Pending {
        file: FILE,
        name: "MAX_PARTS",
        owner: "parts rows",
    },
    Pending {
        file: FILE,
        name: "MAX_LOCAL",
        owner: "local rows",
    },
];

#[test]
fn a_classified_constant_passes_and_pending_lists_by_owner() {
    let reg = Registry {
        registered: &SAMPLE_REGISTERED,
        exempt: &SAMPLE_EXEMPT,
        pending: &SAMPLE_PENDING,
    };
    assert_eq!(problems(&sample_items(), &reg), Vec::<String>::new());
    let by_owner = pending_by_owner(&SAMPLE_PENDING);
    assert_eq!(
        by_owner.into_iter().collect::<Vec<_>>(),
        [
            ("local rows", vec![format!("{FILE}: MAX_LOCAL")]),
            ("parts rows", vec![format!("{FILE}: MAX_PARTS")]),
        ]
    );
}

#[test]
fn an_exemption_needs_a_reason_and_an_entry_needs_its_bound() {
    let blank = [Exempt {
        file: FILE,
        name: "MAX_GADGETS",
        reason: " ",
    }];
    let gone = [Pending {
        file: FILE,
        name: "MAX_REMOVED",
        owner: "removed rows",
    }];
    let twice = [Pending {
        file: FILE,
        name: "MAX_WIDGETS",
        owner: "widget rows",
    }];
    let found: Vec<Item> = sample_items()
        .into_iter()
        .filter(|(_, n)| n == "MAX_WIDGETS" || n == "MAX_GADGETS")
        .collect();
    let p = problems(
        &found,
        &Registry {
            registered: &SAMPLE_REGISTERED,
            exempt: &blank,
            pending: &gone,
        },
    );
    assert!(
        p.iter()
            .any(|m| m.contains("MAX_GADGETS is exempt without a reason")),
        "{p:?}"
    );
    assert!(
        p.iter()
            .any(|m| m.contains("MAX_REMOVED is listed in PENDING but is no longer"))
    );
    let p = problems(
        &found,
        &Registry {
            registered: &SAMPLE_REGISTERED,
            exempt: &SAMPLE_EXEMPT,
            pending: &twice,
        },
    );
    assert_eq!(
        p,
        [format!(
            "{FILE}: MAX_WIDGETS is listed REGISTERED and PENDING"
        )]
    );
}

#[test]
fn literal_rows_and_bound_notes_are_read_from_source() {
    let text = r#"caps.hit("binding", "max_nodes", n);
    caps.hit(
        "witness",
        "max_witness_steps",
        s,
    );
    // caps.hit(stage, name, 1);
    caps.hit_bound(Bound::Nodes, 1);
"#;
    assert_eq!(
        literal_rows(text),
        Ok(vec![
            ("binding".to_string(), "max_nodes".to_string()),
            ("witness".to_string(), "max_witness_steps".to_string()),
        ])
    );
    assert!(literal_rows("caps.hit(stage, \"x\", 1);").is_err());
    assert!(names_variant("hits.note(Bound::Nodes, v);", "Nodes"));
    assert!(!names_variant("hits.note(Bound::NodesSeen, v);", "Nodes"));
    assert!(!names_variant("hits.note(OtherBound::Nodes, v);", "Nodes"));
}

const SAMPLE_FLOW: &str = "crates/hunterkai-flow/src/sample.rs";

/// One registered entry whose row is every bound.
const EVERY_BOUND: [Registered; 1] = [Registered {
    file: FILE,
    name: "MAX_SAMPLE",
    row: Row::Flow(Bound::ALL),
}];

fn source(file: &str, text: &str) -> Source {
    Source {
        file: file.to_string(),
        text: text.to_string(),
    }
}

/// A file of the flow crate that notes every bound.
fn noting_every_bound() -> Source {
    let text: String = Bound::ALL
        .iter()
        .map(|b| format!("hits.note(Bound::{b:?}, unit);\n"))
        .collect();
    source(SAMPLE_FLOW, &text)
}

#[test]
fn a_bound_noted_and_also_written_by_a_literal_row_fails() {
    let lib = source(
        FLOW_LIB,
        "caps.hit(\"served-paths\", \"max_served_roots\", roots_left_out);\n",
    );
    assert_eq!(
        row_problems(&EVERY_BOUND, &[lib, noting_every_bound()]),
        [
            "Bound::ServedRoots (served-paths:max_served_roots) is noted and also written by a \
             literal caps.hit row: its row would count twice"
        ]
    );
    let lib = source(FLOW_LIB, "");
    assert_eq!(
        row_problems(&EVERY_BOUND, &[lib.clone(), noting_every_bound()]),
        Vec::<String>::new()
    );
    let never = row_problems(&EVERY_BOUND, &[lib]);
    assert_eq!(never.len(), Bound::ALL.len(), "{never:?}");
    assert!(
        never
            .iter()
            .all(|m| m.contains("is never noted and no caps.hit row names it"))
    );
}

#[test]
fn a_bound_that_is_the_row_of_no_entry_or_of_two_fails() {
    let sources = [source(FLOW_LIB, ""), noting_every_bound()];
    let none = row_problems(&[], &sources);
    let with_entries = Bound::ALL
        .iter()
        .filter(|b| needs_entry(b.effect()))
        .count();
    assert_eq!(none.len(), with_entries, "{none:?}");
    assert!(
        none.iter()
            .all(|m| m.contains("is the row of no registered entry"))
    );
    let twice = [
        EVERY_BOUND[0],
        Registered {
            file: FILE,
            name: "MAX_OTHER",
            row: Row::Flow(&[Bound::Nodes]),
        },
    ];
    assert_eq!(
        row_problems(&twice, &sources),
        ["Bound::Nodes is the row of 2 registered entries"]
    );
}

#[test]
fn only_an_assumption_bounds_no_registered_entry() {
    assert!(needs_entry(Effect::Stops));
    assert!(needs_entry(Effect::Truncates));
    assert!(needs_entry(Effect::Coarser));
    assert!(!needs_entry(Effect::Assumes));
}

#[test]
fn the_scanner_finds_integer_option_reads() {
    let options = "pub struct FlowOptionsDraft {\n    pub k_draft: u32,\n}\n\
                   pub struct FlowOptions {\n    /// Labels.\n    \
                   pub enabled_labels: Vec<SourceLabel>,\n    pub k_max: u32,\n    \
                   pub bounds: WorkBounds,\n    #[serde(default)]\n    \
                   pub max_items: usize,\n}\n";
    let limits = option_limit_fields(options);
    assert_eq!(limits, ["k_max", "max_items"]);
    let text = "let n = env.opts.k_max as usize + 1;\nlet b = opts.bounds.max_steps;\n\
                let m = self\n    .opts\n    .max_items;\nlet t = env.opts.thread_count();\n\
                // opts.k_other\nlet u = my_opts.k_max;\n";
    let reads = field_reads("crates/sample/src/a.rs", text, "opts", &limits);
    let names: Vec<&str> = reads.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(names, ["k_max", "max_items"]);
}

#[test]
fn a_pending_owner_is_described_in_words() {
    let named = [Pending {
        file: FILE,
        name: "MAX_PARTS",
        owner: "parts-rows",
    }];
    let found: Vec<Item> = vec![(FILE.to_string(), "MAX_PARTS".to_string())];
    let reg = Registry {
        registered: &[],
        exempt: &[],
        pending: &named,
    };
    assert_eq!(
        problems(&found, &reg),
        [format!(
            "{FILE}: MAX_PARTS names its owner as an identifier (parts-rows): describe the \
             change that will register it in words"
        )]
    );
}
