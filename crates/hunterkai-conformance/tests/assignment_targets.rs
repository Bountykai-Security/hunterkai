//! Assignments whose targets the grammar reads in an unusual way keep their values.

mod marked_snippets;

use hunterkai_core::LangFamily;
use marked_snippets::check;

/// `with (a as b):` binds `b` like `with a as b:`.
#[test]
fn the_target_of_a_with_statement_in_parentheses() {
    check(
        LangFamily::Python,
        "from hunterkai_test import source, sink\n",
        &[
            (
                "one item",
                r#"
def one(raw):
    with (source() as raw):
        sink(raw)  # flows


def replaced(raw):
    raw = source()
    with (open("a") as raw):
        sink(raw)  # clean
"#,
            ),
            (
                "one item with a comma",
                r#"
def one():
    with (
        source() as raw,
    ):
        sink(raw)  # flows
"#,
            ),
            (
                "several items",
                r#"
def several():
    with (open("a") as first, source() as raw):
        sink(raw)  # flows
        sink(first)  # clean
"#,
            ),
        ],
    );
}

/// `type(x).name = value` starts like the statement of a type alias.
#[test]
fn a_target_that_starts_with_a_call_of_type() {
    check(
        LangFamily::Python,
        "from hunterkai_test import source, sink\n",
        &[
            (
                "what the target and the value run",
                r#"
class Job:
    def start(self):
        type(self).size = sink(source())  # flows
        type(self).sizes["a"] = sink(source())  # flows
        type(self).count: int = sink(source())  # flows
        type(sink(source())).other = 1  # flows
        type(self).other = sink("a")  # clean
"#,
            ),
            (
                "a variable bound in the value",
                r#"
def start(job):
    type(job).size = (raw := source())
    sink(raw)  # flows


def stop(job, raw):
    raw = source()
    type(job).size = (raw := "a")
    sink(raw)  # clean
"#,
            ),
            (
                "aliases of types",
                r#"
type Row = list[str]
type Pair[T] = tuple[T, T]


def show(row: Row):
    sink("a")  # clean
"#,
            ),
        ],
    );
}
