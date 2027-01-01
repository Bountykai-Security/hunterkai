//! Request data that one request stores in a module-level object and another reads back is at most
//! Plausible. The same query may get data of its own request as well, and then it is listed.

use hunterkai_conformance::pipeline;
use hunterkai_core::{BlockingCause, LangFamily};
use hunterkai_flow::FlowOptions;
use hunterkai_specs::SpecSet;

const JS: &str = "const { source, sink } = require(\"hunterkai_test\");\n";
const PYTHON: &str = "from hunterkai_test import source, sink\n";

/// The cause of the one finding of `body`.
fn cause(family: LangFamily, body: &str) -> Option<BlockingCause> {
    let specs = SpecSet::builtin_with_test_pack().expect("the built-in spec packs load");
    let head = if family == LangFamily::Js { JS } else { PYTHON };
    let text = format!("{head}{body}");
    let scan = pipeline::with_analysis_stack(|| {
        pipeline::scan_snippet(family, &text, &specs, &FlowOptions::default())
    })
    .expect("the analysis thread runs");
    let found = &scan.flow.candidates;
    assert_eq!(found.len(), 1, "{text}\n{found:?}");
    found[0].blocking_cause
}

/// Each program: what every request reads, what stores request data in the shared object, and the
/// call that brings data of its own request.
const PROGRAMS: [(LangFamily, &str, &str, &str); 5] = [
    (
        LangFamily::Python,
        r#"
VIEW = {"order": "name", "size": 20}


def shelf(view):
    sink("SELECT * FROM shelf ORDER BY " + view["order"])


def show_default():
    shelf(VIEW)
"#,
        r#"

def remember():
    VIEW["order"] = source()
"#,
        r#"

def show():
    shelf({"size": 20, "order": source()})
"#,
    ),
    (
        LangFamily::Python,
        r#"
current = None


def shelf(order, size):
    def rows():
        return sink(f"SELECT * FROM shelf ORDER BY {order} LIMIT {size}")

    return rows()


def show_current():
    return shelf(current or "name", 20)
"#,
        r#"

def remember():
    global current
    current = source()
"#,
        r#"

def show():
    order = source()
    chosen = [order, "name"]
    return shelf(chosen[0], 20)
"#,
    ),
    (
        LangFamily::Js,
        r#"
const view = { order: "name", size: 20 };

function shelf({ order, size }) {
  sink(`SELECT * FROM shelf ORDER BY ${order} LIMIT ${Number(size)}`);
}

function showDefault() {
  shelf(view);
}
"#,
        r#"
function remember() {
  view.order = source();
}
"#,
        r#"
function show() {
  shelf({ size: 20, order: source() });
}
"#,
    ),
    (
        LangFamily::Js,
        r#"
let lastOrder = "name";

const shelf = (order) => {
  const text = ["SELECT * FROM shelf", "ORDER BY " + order].join(" ");
  return sink(text);
};

const showLast = () => shelf(lastOrder);
"#,
        r#"
const remember = () => {
  lastOrder = source();
};
"#,
        r#"
const show = () => {
  const options = { order: source() };
  const { order } = { ...options };
  return shelf(order);
};
"#,
    ),
    (
        LangFamily::Js,
        r#"
const seen = {};

class Shelf {
  list(order) {
    sink("SELECT * FROM shelf ORDER BY " + order);
  }

  listSeen(name) {
    this.list(seen[name]);
  }
}
"#,
        r#"
function remember(name) {
  seen[name] = source();
}
"#,
        r#"
function show() {
  const order = source().toLowerCase().trim();
  new Shelf().list(order);
}
"#,
    ),
];

#[test]
fn data_of_the_own_request_is_not_hidden_by_what_another_one_stored() {
    for (family, reads, stores, brings) in PROGRAMS {
        assert_eq!(
            cause(family, &format!("{reads}{stores}{brings}")),
            None,
            "{brings}"
        );
        assert_eq!(
            cause(family, &format!("{brings}{stores}{reads}")),
            None,
            "{brings}"
        );
        assert_eq!(cause(family, &format!("{reads}{brings}")), None, "{brings}");
    }
}

#[test]
fn stored_data_alone_stays_plausible() {
    for (family, reads, stores, _) in PROGRAMS {
        assert_eq!(
            cause(family, &format!("{reads}{stores}")),
            Some(BlockingCause::SharedState),
            "{stores}"
        );
    }
}
