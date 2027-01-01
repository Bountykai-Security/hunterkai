//! A flow rule held for review for the findings that pass through several functions
//! (`held_for_review: through-functions`), in both languages: which findings it holds, and that
//! neither the way the witness shows, nor the order of the files, nor the number of threads
//! decides. Every program is scanned with each value of the mark. The library and the programs are
//! made up.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use common::Tree;
use hunterkai_core::config::ScanConfig;
use hunterkai_core::record::{AtomRole, Finding, StepKind};
use hunterkai_core::{BlockingCause, Tier};
use hunterkai_core::{FileKind, ledger::CoverageLedger};
use hunterkai_engine::explain::{ExplainOptions, explain};
use hunterkai_engine::program_facts::ProgramFacts;
use hunterkai_engine::records::{self, FileTexts};
use hunterkai_engine::reports::{self, ReportFormat, ReportRequest};
use hunterkai_engine::tiering::HeldRules;
use hunterkai_flow::{FlowOptions, WorkBounds};
use hunterkai_ir::Module;
use hunterkai_report::ScanMeta;
use hunterkai_specs::{SpecSet, parse_pack};

/// A library that reads the thermometer of a kiln, copies a value and fires the kiln, for either
/// language. `{mark}` is the place of the mark.
const SPECS: &str = r#"
pack: {family}/kilns
family: {family}
version: 1
sources:
  - id: {prefix}.kilns.reading
    path: kilns.reading()
    tests: {must_flow: x, must_not_flow: y}
  - id: {prefix}.kilns.order
    path: kilns.order()
    tests: {must_flow: x, must_not_flow: y}
sinks:
  - id: {prefix}.kilns.fire
    path: kilns.fire
    class: command-injection
    fix_note: command-no-shell
    tests: {must_flow: x, must_not_flow: y}
  - id: {prefix}.kilns.glaze-colour
    path: kilns.glaze
    args: [0]
    class: command-injection
    fix_note: command-no-shell
    tests: {must_flow: x, must_not_flow: y}
  - id: {prefix}.kilns.glaze-layers
    path: kilns.glaze
    args: [1]
    class: command-injection
    fix_note: command-no-shell
    tests: {must_flow: x, must_not_flow: y}
  - id: {prefix}.kilns.start
    path: kilns.start
    args: [0]
    field: heat
    class: command-injection
    fix_note: command-no-shell
    tests: {must_flow: x, must_not_flow: y}
  - id: {prefix}.kilns.report
    path: kilns.report
    args: [0]
    field: address
    position: url-host
    class: ssrf
    fix_note: ssrf-allowlist
    tests: {must_flow: x, must_not_flow: y}
propagators:
  - id: {prefix}.kilns.copy
    path: kilns.copy
    from: [0]
    tests: {must_flow: x, must_not_flow: y}
  - id: {prefix}.kilns.get
    path: "**.get"
    from: [receiver, 1]
    key: {arg: 0}
    tests: {must_flow: x, must_not_flow: y}
{mark}
"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Python,
    Js,
}

impl Family {
    fn specs(self, mark: &str) -> SpecSet {
        let (family, prefix) = match self {
            Family::Python => ("python", "py"),
            Family::Js => ("js", "js"),
        };
        let mark = match mark {
            "" => String::new(),
            value => format!(
                "flow_rules:\n  - {{id: {prefix}.command-injection, held_for_review: {value}}}"
            ),
        };
        let text = SPECS
            .replace("{family}", family)
            .replace("{prefix}", prefix)
            .replace("{mark}", &mark);
        SpecSet::new(vec![parse_pack("kilns.yaml", &text).unwrap()]).unwrap()
    }

    fn path(self, name: &str) -> String {
        match self {
            Family::Python => format!("workshop/{name}.py"),
            Family::Js => format!("workshop/{name}.js"),
        }
    }

    fn lower(self, path: &str, code: &str) -> Module {
        let kind = FileKind::from_path(path);
        let depth = ScanConfig::default().max_depth;
        let units = hunterkai_parse::parse_file(kind, code.as_bytes(), depth).unwrap();
        match self {
            Family::Python => hunterkai_python::lower(&units[0], code.as_bytes(), path),
            Family::Js => hunterkai_javascript::lower(&units, code.as_bytes(), path),
        }
    }
}

/// The findings of these files (name and code), made as a scan makes them, with the rule's mark at
/// `mark`, and the bounds the analysis reached.
fn scan(
    family: Family,
    files: &[(&str, &str)],
    mark: &str,
    options: &FlowOptions,
) -> (Vec<Finding>, Vec<String>) {
    let specs = family.specs(mark);
    let tree = Tree::new();
    let mut modules = Vec::new();
    for (name, code) in files {
        let path = family.path(name);
        tree.write(&path, code);
        modules.push(family.lower(&path, code));
    }
    let universe = hunterkai_universe::enumerate(tree.path(), &ScanConfig::default()).unwrap();
    let (flow, _) =
        hunterkai_engine::inventory::analyse(&modules, &specs, options, &Default::default())
            .expect("the analysis runs");
    let secrets = BTreeMap::new();
    let texts = FileTexts::new(&universe, &secrets);
    let facts = ProgramFacts::default();
    let mut drafts: Vec<records::Draft> = flow
        .candidates
        .iter()
        .enumerate()
        .map(|(i, c)| records::flow_draft(i, c, false, &facts, &texts))
        .collect();
    records::assign_occurrence_ids(&mut drafts);
    let findings = records::number(drafts, &HeldRules::of(&specs, &[])).0;
    let capped = flow.capped.iter();
    let capped = capped.map(|c| format!("{}:{}", c.stage, c.bound)).collect();
    (findings, capped)
}

/// The findings of [`scan`].
fn findings(
    family: Family,
    files: &[(&str, &str)],
    mark: &str,
    options: &FlowOptions,
) -> Vec<Finding> {
    scan(family, files, mark, options).0
}

const LISTED: (Tier, Option<BlockingCause>) = (Tier::Candidate, None);
const HELD: (Tier, Option<BlockingCause>) = (Tier::Plausible, Some(BlockingCause::HeldRule));

/// The place of each finding, with whether its rule holds it.
fn answers(found: &[Finding]) -> Vec<(String, (Tier, Option<BlockingCause>))> {
    let mut out: Vec<_> = found
        .iter()
        .map(|f| (f.location.path.clone(), (f.tier, f.blocking_cause)))
        .collect();
    out.sort();
    out
}

/// Whether the witness hands the value to a function.
fn shows_a_parameter(f: &Finding) -> bool {
    f.witness.iter().any(|s| s.kind == StepKind::Param)
}

/// A program with one finding.
struct Case {
    name: &'static str,
    code: &'static str,
    /// The value reaches the sink on a way that hands it to no function.
    direct: bool,
    /// The witness shows a way that hands it to one.
    shows_a_parameter: bool,
}

const fn case(name: &'static str, direct: bool, code: &'static str) -> Case {
    Case {
        name,
        code,
        direct,
        shows_a_parameter: !direct,
    }
}

/// A program with ways of both kinds, whose witness shows the one that hands the value over.
const fn both(name: &'static str, code: &'static str) -> Case {
    Case {
        name,
        code,
        direct: true,
        shows_a_parameter: true,
    }
}

const PYTHON: &[Case] = &[
    case(
        "in_place",
        true,
        r#"import kilns

def heat():
    value = kilns.reading()
    kilns.fire("set " + value)
"#,
    ),
    case(
        "one_function",
        false,
        r#"import kilns

def heat(value):
    kilns.fire("set " + value)

def start():
    heat(kilns.reading())
"#,
    ),
    case(
        "one_method",
        false,
        r#"import kilns

class Kiln:
    def heat(self, value):
        kilns.fire("set " + value)

def start():
    Kiln().heat(kilns.reading())
"#,
    ),
    case(
        "handed_back",
        false,
        r#"import kilns

def rounded(value):
    return value

def start():
    kilns.fire(rounded(kilns.reading()))
"#,
    ),
    case(
        "constructor",
        false,
        r#"import kilns

class Kiln:
    def __init__(self, value):
        self.value = value

    def heat(self):
        kilns.fire(self.value)

def start():
    Kiln(kilns.reading()).heat()
"#,
    ),
    case(
        "decorated",
        false,
        r#"import functools
import kilns

def timed(run):
    @functools.wraps(run)
    def wrapper(value):
        return run(value)
    return wrapper

@timed
def heat(value):
    kilns.fire("set " + value)

def start():
    heat(kilns.reading())
"#,
    ),
    case(
        "named_value",
        false,
        r#"import kilns

def heat(options):
    kilns.fire(options["value"])

def start():
    heat({"value": kilns.reading()})
"#,
    ),
    case(
        "named_value_asked_for",
        false,
        r#"import kilns

def heat(options):
    kilns.fire(options.get("value"))

def start():
    heat({"value": kilns.reading()})
"#,
    ),
    case(
        "helper_reads",
        true,
        r#"import kilns

def latest():
    return kilns.reading()

def heat():
    kilns.fire(latest())
"#,
    ),
    case(
        "callback_gets",
        false,
        r#"import kilns

def with_reading(run):
    run(kilns.reading())

def start():
    with_reading(lambda value: kilns.fire(value))
"#,
    ),
    case(
        "callback_reads",
        true,
        r#"import kilns

def again(read):
    return read()

def heat():
    kilns.fire(again(lambda: kilns.reading()))
"#,
    ),
    case(
        "closure",
        true,
        r#"import kilns

def heat():
    value = kilns.reading()

    def run():
        kilns.fire(value)

    run()
"#,
    ),
    case(
        "closure_returns",
        true,
        r#"import kilns

def heat():
    value = kilns.reading()

    def latest():
        return value

    kilns.fire(latest())
"#,
    ),
    case(
        "closure_made_elsewhere",
        false,
        r#"import kilns

def made(value):
    def latest():
        return value

    return latest

def heat():
    latest = made(kilns.reading())
    kilns.fire(latest())
"#,
    ),
    both(
        "both_ways",
        r#"import kilns

def rounded(value):
    return value

def heat(fast):
    value = kilns.reading()
    if fast:
        text = rounded(value)
    else:
        text = kilns.copy(value)
        text = kilns.copy(text)
        text = kilns.copy(text)
        text = kilns.copy(text)
        text = kilns.copy(text)
    kilns.fire(text)
"#,
    ),
    both(
        "both_ways_turned",
        r#"import kilns

def heat(slow):
    value = kilns.reading()
    if slow:
        text = kilns.copy(value)
        text = kilns.copy(text)
        text = kilns.copy(text)
        text = kilns.copy(text)
        text = kilns.copy(text)
    else:
        text = rounded(value)
    kilns.fire(text)

def rounded(value):
    return value
"#,
    ),
    case(
        "both_ways_shorter",
        true,
        r#"import kilns

def rounded(value):
    text = kilns.copy(value)
    text = kilns.copy(text)
    return kilns.copy(text)

def heat(fast):
    value = kilns.reading()
    if fast:
        text = rounded(value)
    else:
        text = value
    kilns.fire(text)
"#,
    ),
    // Two places read the value: one hands it over, the other does not.
    both(
        "two_places",
        r#"import kilns

def rounded(value):
    return value

def heat(fast):
    if fast:
        text = rounded(kilns.reading())
    else:
        text = kilns.copy(kilns.reading())
        text = kilns.copy(text)
        text = kilns.copy(text)
        text = kilns.copy(text)
        text = kilns.copy(text)
    kilns.fire(text)
"#,
    ),
];

const JS: &[Case] = &[
    case(
        "in_place",
        true,
        r#"import kilns from "kilns";

export function heat() {
  const value = kilns.reading();
  kilns.fire("set " + value);
}
"#,
    ),
    case(
        "one_function",
        false,
        r#"import kilns from "kilns";

function heat(value) {
  kilns.fire("set " + value);
}

export function start() {
  heat(kilns.reading());
}
"#,
    ),
    case(
        "one_method",
        false,
        r#"import kilns from "kilns";

class Kiln {
  heat(value) {
    kilns.fire("set " + value);
  }
}

export function start() {
  new Kiln().heat(kilns.reading());
}
"#,
    ),
    case(
        "handed_back",
        false,
        r#"import kilns from "kilns";

const rounded = (value) => value;

export function start() {
  kilns.fire(rounded(kilns.reading()));
}
"#,
    ),
    case(
        "constructor",
        false,
        r#"import kilns from "kilns";

class Kiln {
  constructor(value) {
    this.value = value;
  }

  heat() {
    kilns.fire(this.value);
  }
}

export function start() {
  new Kiln(kilns.reading()).heat();
}
"#,
    ),
    case(
        "named_value",
        false,
        r#"import kilns from "kilns";

function heat({ value }) {
  kilns.fire(value);
}

export function start() {
  heat({ value: kilns.reading() });
}
"#,
    ),
    case(
        "named_value_read_later",
        false,
        r#"import kilns from "kilns";

function heat(options) {
  kilns.fire("set " + options.value);
}

export function start() {
  heat({ value: kilns.reading() });
}
"#,
    ),
    case(
        "helper_reads",
        true,
        r#"import kilns from "kilns";

function latest() {
  return kilns.reading();
}

export function heat() {
  kilns.fire(latest());
}
"#,
    ),
    case(
        "callback_gets",
        false,
        r#"import kilns from "kilns";

function withReading(run) {
  run(kilns.reading());
}

export function start() {
  withReading((value) => kilns.fire(value));
}
"#,
    ),
    case(
        "callback_reads",
        true,
        r#"import kilns from "kilns";

function again(read) {
  return read();
}

export function heat() {
  kilns.fire(again(() => kilns.reading()));
}
"#,
    ),
    case(
        "closure",
        true,
        r#"import kilns from "kilns";

export function heat() {
  const value = kilns.reading();
  const run = () => kilns.fire(value);
  run();
}
"#,
    ),
    case(
        "closure_returns",
        true,
        r#"import kilns from "kilns";

export function heat() {
  const value = kilns.reading();
  const latest = () => value;
  kilns.fire(latest());
}
"#,
    ),
    case(
        "closure_made_elsewhere",
        false,
        r#"import kilns from "kilns";

function made(value) {
  return () => value;
}

export function heat() {
  const latest = made(kilns.reading());
  kilns.fire(latest());
}
"#,
    ),
    both(
        "both_ways",
        r#"import kilns from "kilns";

const rounded = (value) => value;

export function heat(fast) {
  const value = kilns.reading();
  let text;
  if (fast) {
    text = rounded(value);
  } else {
    text = kilns.copy(value);
    text = kilns.copy(text);
    text = kilns.copy(text);
    text = kilns.copy(text);
    text = kilns.copy(text);
  }
  kilns.fire(text);
}
"#,
    ),
    both(
        "both_ways_turned",
        r#"import kilns from "kilns";

export function heat(slow) {
  const value = kilns.reading();
  let text;
  if (slow) {
    text = kilns.copy(value);
    text = kilns.copy(text);
    text = kilns.copy(text);
    text = kilns.copy(text);
    text = kilns.copy(text);
  } else {
    text = rounded(value);
  }
  kilns.fire(text);
}

const rounded = (value) => value;
"#,
    ),
    case(
        "both_ways_shorter",
        true,
        r#"import kilns from "kilns";

const rounded = (value) => {
  let text = kilns.copy(value);
  text = kilns.copy(text);
  return kilns.copy(text);
};

export function heat(fast) {
  const value = kilns.reading();
  let text = value;
  if (fast) {
    text = rounded(value);
  }
  kilns.fire(text);
}
"#,
    ),
    both(
        "two_places",
        r#"import kilns from "kilns";

const rounded = (value) => value;

export function heat(fast) {
  let text;
  if (fast) {
    text = rounded(kilns.reading());
  } else {
    text = kilns.copy(kilns.reading());
    text = kilns.copy(text);
    text = kilns.copy(text);
    text = kilns.copy(text);
    text = kilns.copy(text);
  }
  kilns.fire(text);
}
"#,
    ),
];

const FAMILIES: [(Family, &[Case]); 2] = [(Family::Python, PYTHON), (Family::Js, JS)];

#[test]
fn a_mark_holds_every_finding_or_those_through_functions_or_none() {
    let mut problems: Vec<String> = Vec::new();
    for (family, cases) in FAMILIES {
        for c in cases {
            let with = |mark: &str| {
                let found = findings(family, &[(c.name, c.code)], mark, &FlowOptions::default());
                assert_eq!(found.len(), 1, "{family:?} {}: one finding", c.name);
                found.into_iter().next().unwrap()
            };
            let plain = with("");
            if shows_a_parameter(&plain) != c.shows_a_parameter {
                problems.push(format!("{family:?} {}: {:?}", c.name, plain.witness));
            }
            for (mark, expected) in [
                ("", LISTED),
                ("false", LISTED),
                ("true", HELD),
                ("through-functions", if c.direct { LISTED } else { HELD }),
            ] {
                let f = with(mark);
                if (f.tier, f.blocking_cause) != expected {
                    let (got, name) = (f.tier, c.name);
                    problems.push(format!("{family:?} {name}, held: {mark:?}: {got:?}"));
                }
                // The mark decides the tier and its cause, and nothing else of the finding.
                let unmarked = Finding {
                    tier: plain.tier,
                    blocking_cause: plain.blocking_cause,
                    ..f
                };
                assert_eq!(unmarked, plain, "{family:?} {}, held: {mark:?}", c.name);
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// All programs in one scan, their files in either order and under names that turn the order of the
/// paths round, on one thread and on many.
#[test]
fn the_order_of_files_and_threads_changes_no_answer() {
    for (family, cases) in FAMILIES {
        let last = cases.len();
        for turned in [false, true] {
            let names: Vec<String> = (0..last)
                .map(|i| format!("kiln_{:02}", if turned { last - i } else { i }))
                .collect();
            let mut files: Vec<(&str, &str)> = names
                .iter()
                .zip(cases)
                .map(|(name, c)| (name.as_str(), c.code))
                .collect();
            let mut expected: Vec<_> = files
                .iter()
                .zip(cases)
                .map(|((name, _), c)| (family.path(name), if c.direct { LISTED } else { HELD }))
                .collect();
            expected.sort();
            for reversed in [false, true] {
                if reversed {
                    files.reverse();
                }
                let mut first: Option<Vec<Finding>> = None;
                for threads in [1, 2, 4, 16] {
                    let options = FlowOptions {
                        threads,
                        ..FlowOptions::default()
                    };
                    let found = findings(family, &files, "through-functions", &options);
                    assert_eq!(answers(&found), expected, "{family:?}, {threads} threads");
                    assert_eq!(first.get_or_insert_with(|| found.clone()), &found);
                }
            }
        }
    }
}

/// A way belongs to the finding of its own source: what an order brings to the kiln directly says
/// nothing about the reading that a helper rounds.
#[test]
fn a_direct_way_from_another_source_is_no_way_of_the_finding() {
    let python = r#"import kilns

def rounded(value):
    return value

def heat(fast):
    if fast:
        text = rounded(kilns.reading())
    else:
        text = kilns.order()
    kilns.fire(text)
"#;
    let js = r#"import kilns from "kilns";

const rounded = (value) => value;

export function heat(fast) {
  kilns.fire(fast ? rounded(kilns.reading()) : kilns.order());
}
"#;
    for (family, code) in [(Family::Python, python), (Family::Js, js)] {
        let files = [("two_sources", code)];
        let found = findings(family, &files, "through-functions", &FlowOptions::default());
        let mut by_source: Vec<_> = found
            .iter()
            .map(|f| {
                let source = f.atoms.iter().find(|a| a.role == AtomRole::Source).unwrap();
                let id = source.id.rsplit('.').next().unwrap();
                (id, (f.tier, f.blocking_cause))
            })
            .collect();
        by_source.sort();
        assert_eq!(
            by_source,
            [("order", LISTED), ("reading", HELD)],
            "{family:?}"
        );
    }
}

/// Two dangerous arguments of one call that get the same data make one finding, whichever of them
/// it names: it is direct when either gets the data directly.
#[test]
fn a_direct_way_into_another_argument_of_the_call_is_a_way_of_the_finding() {
    let program = |family: Family, arguments: &str| match family {
        Family::Python => format!(
            "import kilns\n\ndef rounded(value):\n    return value\n\ndef heat():\n    value = \
             kilns.reading()\n    kilns.glaze({arguments})\n"
        ),
        Family::Js => format!(
            "import kilns from \"kilns\";\n\nconst rounded = (value) => value;\n\nexport function \
             heat() {{\n  const value = kilns.reading();\n  kilns.glaze({arguments});\n}}\n"
        ),
    };
    for family in [Family::Python, Family::Js] {
        for (arguments, expected) in [
            ("value, rounded(value)", LISTED),
            ("rounded(value), value", LISTED),
            ("rounded(value), rounded(value)", HELD),
            ("rounded(value), 3", HELD),
            ("3, value", LISTED),
        ] {
            let code = program(family, arguments);
            let files = [("glazing", code.as_str())];
            let found = findings(family, &files, "through-functions", &FlowOptions::default());
            let answer = (family.path("glazing"), expected);
            assert_eq!(answers(&found), [answer], "{family:?}: glaze({arguments})");
        }
    }
}

/// Programs that hand an object with the reading in the field `field` to `call`, as `first` in one
/// branch and as `second` in the other, with `helper` beside them.
fn either_object(
    family: Family,
    (call, field): (&str, &str),
    helper: &str,
    (first, second): (&str, &str),
) -> Vec<String> {
    let forms: &[&str] = match family {
        Family::Python => &[
            "    kilns.CALL(FIRST if fast else SECOND)\n",
            "    if fast:\n        chosen = FIRST\n    else:\n        chosen = SECOND\n    kilns.CALL(chosen)\n",
            "    chosen = FIRST\n    if fast:\n        chosen = SECOND\n    kilns.CALL(chosen)\n",
            "    chosen = fast and FIRST or SECOND\n    kilns.CALL(chosen)\n",
            "    try:\n        chosen = FIRST\n    except ValueError:\n        chosen = SECOND\n    kilns.CALL(chosen)\n",
        ],
        Family::Js => &[
            "  kilns.CALL(fast ? FIRST : SECOND);\n",
            "  let chosen;\n  if (fast) {\n    chosen = FIRST;\n  } else {\n    chosen = SECOND;\n  }\n  kilns.CALL(chosen);\n",
            "  let chosen = FIRST;\n  if (fast) {\n    chosen = SECOND;\n  }\n  kilns.CALL(chosen);\n",
            "  const chosen = (fast && FIRST) || SECOND;\n  kilns.CALL(chosen);\n",
            "  let chosen;\n  try {\n    chosen = FIRST;\n  } catch {\n    chosen = SECOND;\n  }\n  kilns.CALL(chosen);\n",
        ],
    };
    let (start, end) = match family {
        Family::Python => (
            format!(
                "import kilns\n\n{helper}\ndef heat(fast):\n    options = {{\"FIELD\": \
                 kilns.reading(), \"kiln\": 3}}\n"
            ),
            "",
        ),
        Family::Js => (
            format!(
                "import kilns from \"kilns\";\n\n{helper}\nexport function heat(fast) {{\n  \
                 const options = {{ FIELD: kilns.reading(), kiln: 3 }};\n"
            ),
            "}\n",
        ),
    };
    let program = |form: &&str| {
        format!("{start}{form}{end}")
            .replace("FIRST", first)
            .replace("SECOND", second)
            .replace("CALL", call)
            .replace("FIELD", field)
    };
    forms.iter().map(program).collect()
}

/// Helpers that give back the object they get, one of them with another field written into it.
fn same_object(family: Family) -> [&'static str; 2] {
    match family {
        Family::Python => [
            "def ready(options):\n    return options\n",
            "def ready(options):\n    options[\"shelf\"] = 5\n    return options\n",
        ],
        Family::Js => [
            "const ready = (options) => options;\n",
            "function ready(options) {\n  options.shelf = 5;\n  return options;\n}\n",
        ],
    }
}

/// A call that reads one field of an object gets the same object directly in one branch and from a
/// helper in the other: the finding is direct whichever branch comes first, and held when both go
/// through the helper.
#[test]
fn an_object_that_a_helper_gives_back_hides_no_direct_way() {
    let mut problems: Vec<String> = Vec::new();
    for family in [Family::Python, Family::Js] {
        for helper in same_object(family) {
            for (branches, expected) in [
                (("ready(options)", "options"), LISTED),
                (("options", "ready(options)"), LISTED),
                (("ready(options)", "ready(options)"), HELD),
            ] {
                for code in either_object(family, ("start", "heat"), helper, branches) {
                    for (mark, expected) in [("", LISTED), ("through-functions", expected)] {
                        let files = [("options", code.as_str())];
                        let found = findings(family, &files, mark, &FlowOptions::default());
                        let answer = (family.path("options"), expected);
                        if answers(&found) != [answer] {
                            let got = answers(&found);
                            problems.push(format!("held: {mark:?}: {got:?}\n{code}"));
                        }
                    }
                }
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The same for a field that has to be an address: what a helper gives back as a whole is none, so
/// the object itself has to be found, whichever branch comes first.
#[test]
fn an_object_that_a_helper_gives_back_hides_no_finding() {
    let mut problems: Vec<String> = Vec::new();
    for family in [Family::Python, Family::Js] {
        for helper in same_object(family) {
            for branches in [("ready(options)", "options"), ("options", "ready(options)")] {
                for code in either_object(family, ("report", "address"), helper, branches) {
                    let files = [("options", code.as_str())];
                    let found = findings(family, &files, "", &FlowOptions::default());
                    if answers(&found) != [(family.path("options"), LISTED)] {
                        problems.push(format!("{:?}\n{code}", answers(&found)));
                    }
                }
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The same object comes by a parameter and by a closure that captures it, itself or from another
/// closure that gives it back: the way without the parameter counts whichever comes first.
#[test]
fn an_object_that_comes_by_a_parameter_too_hides_no_direct_way() {
    let program = |family: Family, first: &str, second: &str| match family {
        Family::Python => format!(
            "import kilns\n\ndef heat(fast):\n    options = {{\"heat\": kilns.reading()}}\n\n    \
             def made():\n        return options\n\n    def run(given):\n        \
             kilns.start({first} if fast else {second})\n\n    run(options)\n"
        ),
        Family::Js => format!(
            "import kilns from \"kilns\";\n\nexport function heat(fast) {{\n  const options = {{ \
             heat: kilns.reading() }};\n  const made = () => options;\n  const run = (given) => \
             kilns.start(fast ? {first} : {second});\n  run(options);\n}}\n"
        ),
    };
    for family in [Family::Python, Family::Js] {
        for (first, second, expected) in [
            ("given", "options", LISTED),
            ("options", "given", LISTED),
            ("given", "made()", LISTED),
            ("made()", "given", LISTED),
            ("given", "given", HELD),
        ] {
            let code = program(family, first, second);
            let files = [("options", code.as_str())];
            let found = findings(family, &files, "through-functions", &FlowOptions::default());
            let answer = (family.path("options"), expected);
            assert_eq!(answers(&found), [answer], "{family:?}:\n{code}");
        }
    }
}

/// The words a report has for the steps of a witness name no row of a rule file, however a value
/// enters a function.
#[test]
fn reports_tell_the_steps_into_a_function_without_ids() {
    for (family, cases) in FAMILIES {
        for c in cases {
            let found = findings(family, &[(c.name, c.code)], "", &FlowOptions::default());
            for step in found.iter().flat_map(|f| &f.witness) {
                let words = hunterkai_report::step_text(step);
                assert!(!words.contains('`'), "{family:?} {}: {words}", c.name);
                if step.kind == StepKind::Param {
                    let told = words.contains("function") && !words.ends_with(' ');
                    assert!(told, "{family:?} {}: {words}", c.name);
                }
            }
        }
    }
}

/// A witness that shows a call of a helper as one step, since a bound left out the steps inside the
/// helper, tells it as a value that enters the helper too.
#[test]
fn a_call_told_as_one_step_still_hands_the_value_over() {
    let options = FlowOptions {
        bounds: WorkBounds {
            max_expansion_depth: 0,
            ..WorkBounds::default()
        },
        ..FlowOptions::default()
    };
    for (family, cases) in FAMILIES {
        for c in cases {
            let found = findings(family, &[(c.name, c.code)], "through-functions", &options);
            let expected = if c.direct { LISTED } else { HELD };
            let answer = (family.path(c.name), expected);
            assert_eq!(answers(&found), [answer], "{family:?} {}", c.name);
            let shown = shows_a_parameter(&found[0]);
            assert_eq!(shown, c.shows_a_parameter, "{family:?} {}", c.name);
        }
    }
}

/// Past the bound of the walks nobody has looked for a direct way: the finding stays, held, and the
/// ledger says that the bound was reached. The findings whose witness is direct need no walk, and
/// neither do those of a rule that is held as a whole or not at all.
#[test]
fn a_finding_whose_ways_were_not_all_followed_is_held() {
    const ROW: &str = "coarser:witness:max_direct_way_steps";
    let options = FlowOptions {
        bounds: WorkBounds {
            max_direct_way_steps: 1,
            ..WorkBounds::default()
        },
        ..FlowOptions::default()
    };
    for (family, cases) in FAMILIES {
        for c in cases {
            for (mark, expected) in [
                ("", LISTED),
                ("true", HELD),
                (
                    "through-functions",
                    if c.shows_a_parameter { HELD } else { LISTED },
                ),
            ] {
                let (found, capped) = scan(family, &[(c.name, c.code)], mark, &options);
                let answer = (family.path(c.name), expected);
                assert_eq!(answers(&found), [answer], "{family:?} {}: {mark:?}", c.name);
                let walked = mark == "through-functions" && c.shows_a_parameter;
                let rows: &[&str] = if walked { &[ROW] } else { &[] };
                assert_eq!(capped, rows, "{family:?} {}: {mark:?}", c.name);
            }
        }
    }
}

fn report(format: ReportFormat, findings: &[Finding], meta: &ScanMeta, show: &[Tier]) -> String {
    let tiers = Some(show.iter().copied().collect());
    let request = ReportRequest {
        show: tiers.clone(),
        sarif_include: tiers,
        ..ReportRequest::default()
    };
    let ledger = CoverageLedger::default();
    let rendered = reports::render(format, findings, &ledger, meta, &request).unwrap();
    // Markdown escapes the hyphens and dots of a sentence.
    rendered.output.replace('\\', "")
}

#[test]
fn reports_say_that_a_rule_is_held_for_findings_through_functions() {
    const LINE: &str = "Held for review: 1 finding of a rule that still raises more false alarms \
                        than real findings of this kind on ordinary code (1 py.command-injection). \
                        It is held for findings that pass through several functions.";
    let files = [
        ("in_place", PYTHON[0].code),
        ("one_function", PYTHON[1].code),
    ];
    let options = FlowOptions::default();
    let found = findings(Family::Python, &files, "through-functions", &options);
    let specs = Family::Python.specs("through-functions");
    let meta = ScanMeta {
        held_through_functions: HeldRules::of(&specs, &[]).through_functions(),
        ..ScanMeta::default()
    };
    let reason = BlockingCause::HELD_THROUGH_FUNCTIONS;
    for format in [ReportFormat::Text, ReportFormat::Markdown] {
        let out = report(format, &found, &meta, &[Tier::Candidate]);
        assert!(out.contains(LINE), "{out}");
        assert!(out.contains("workshop/in_place.py"), "{out}");
        assert!(!out.contains("workshop/one_function.py"), "{out}");
        let out = report(format, &found, &meta, &[Tier::Candidate, Tier::Plausible]);
        assert!(out.contains("workshop/one_function.py"), "{out}");
        assert!(out.contains(reason), "{out}");
    }
    let out = report(ReportFormat::Sarif, &found, &meta, &[Tier::Plausible]);
    assert!(
        out.contains(&format!("\"hk.tier_reason\": \"{reason}\"")),
        "{out}"
    );
    let held = found.iter().find(|f| f.tier == Tier::Plausible).unwrap();
    let text = explain(
        held,
        &[],
        ExplainOptions {
            held_through_functions: &meta.held_through_functions,
            ..ExplainOptions::default()
        },
    );
    assert!(text.contains(reason), "{text}");
}
