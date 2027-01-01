//! What operators pass on: the result of a comparison holds nothing of what was compared, that of
//! arithmetic in JavaScript is a number, and what a branch chooses stays what it is.

mod marked_snippets;

use hunterkai_core::LangFamily;
use marked_snippets::check;

const JS: &str = "const { source, sink } = require(\"hunterkai_test\");\n";
const PYTHON: &str = "from hunterkai_test import source, sink\n";

#[test]
fn an_answer_about_a_value_holds_nothing_of_it() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "each operator",
                r#"
const q = source();
sink(q);  // flows
sink(q !== undefined);  // clean
sink(q != null);  // clean
sink(q === "yes");  // clean
sink(q == 1);  // clean
sink(q > 5);  // clean
sink(q <= "m");  // clean
sink("q" in q);  // clean
sink(q in { a: 1 });  // clean
sink(q instanceof Array);  // clean
sink(!q);  // clean
sink(!!q);  // clean
sink(typeof q);  // clean
sink(void q);  // clean
sink(delete q.name);  // clean
"#,
            ),
            (
                "answers that go on",
                r#"
function isSet(value) {
  return value !== undefined && value !== null;
}

class Report {
  constructor(raw) {
    this.isFull = raw === "full";
    this.raw = raw;
  }

  run() {
    sink(this.isFull);  // clean
    sink(this.raw);  // flows
  }
}

const raw = source();
const options = { verbose: raw === "yes", name: raw };
const { verbose, name } = options;
sink(options.verbose);  // clean
sink(options.name);  // flows
sink(verbose);  // clean
sink(name);  // flows
sink(options);  // flows
sink([raw > 1, !raw]);  // clean
sink([raw > 1, raw]);  // flows
sink(isSet(raw));  // clean
sink(raw === "a" || raw === "b");  // clean
sink(raw !== undefined && raw.length > 3);  // clean
sink(`verbose=${raw === "1"}`);  // clean
sink("verbose=" + (raw === "1"));  // clean
sink(["a", "b"].map((x) => x === raw));  // clean
new Report(raw).run();

let seen = "a";
seen = typeof seen === typeof raw;
sink(seen);  // clean
let wanted = false;
wanted ||= raw === "1";
sink(wanted);  // clean
"#,
            ),
            (
                "what a branch gives",
                r#"
const q = source();
sink(q === "yes" ? q : "x");  // flows
sink(q === undefined ? "x" : q);  // flows
sink(q === "yes" ? "y" : "x");  // clean
sink(q || "x");  // flows
sink(q && q.name);  // flows
sink(q ?? "x");  // flows
sink(q !== undefined && q);  // flows
sink(!q || q);  // flows
sink((q > 1, q));  // flows

function pick(value) {
  if (value === undefined) {
    return "x";
  }
  return value;
}
sink(pick(q));  // flows
let kept = "x";
if (q !== "x") {
  kept = q;
}
sink(kept);  // flows
"#,
            ),
        ],
    );
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "each operator",
                r#"
q = source()
sink(q)  # flows
sink(q is not None)  # clean
sink(q is None)  # clean
sink(not q)  # clean
sink(not not q)  # clean
sink("q" in q)  # clean
sink("q" not in q)  # clean
sink(q in ("a", "b"))  # clean
sink(None is not q is not False)  # clean
"#,
            ),
            (
                "answers that go on",
                r#"
def is_set(value):
    return value is not None and value not in ("", "-")


class Report:
    def __init__(self, raw):
        self.is_full = "full" in raw
        self.raw = raw

    def run(self):
        sink(self.is_full)  # clean
        sink(self.raw)  # flows


raw = source()
options = {"verbose": raw is not None, "name": raw}
sink(options["verbose"])  # clean
sink(options["name"])  # flows
sink(options)  # flows
sink([not raw, "a" in raw])  # clean
sink([not raw, raw])  # flows
sink(is_set(raw))  # clean
sink(f"verbose={raw is not None}")  # clean
sink("verbose=%s" % (raw is not None))  # clean
sink([x in raw for x in ("a", "b")])  # clean
Report(raw).run()
"#,
            ),
            (
                "what a branch gives",
                r#"
q = source()
sink(q if q is not None else "x")  # flows
sink("y" if q is not None else "x")  # clean
sink(q or "x")  # flows
sink("x" and q)  # flows
sink(q is not None and q)  # flows
sink(not q or q)  # flows


def pick(value):
    if value is None:
        return "x"
    return value


sink(pick(q))  # flows
"#,
            ),
        ],
    );
}

/// A class of Python may answer `==` or `<` with an object that holds the other side. `is`, `in`
/// and `not` ask no class for more than a truth value.
#[test]
fn a_condition_of_a_mapped_class_holds_the_value() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "columns",
                r#"
from shop.models import Order


def listed(owner):
    condition = Order.owner == owner
    sink(condition)  # flows
    sink(str(condition.compile(compile_kwargs={"literal_binds": True})))  # flows
    late = Order.placed < owner
    sink(late)  # flows
    sink(owner in Order.owner)  # clean
    sink(Order.owner is owner)  # clean


listed(source())
"#,
            ),
            (
                "a class of the program",
                r#"
class Column:
    def __init__(self, name):
        self.name = name

    def __eq__(self, other):
        return f"{self.name} = '{other}'"


owner = Column("owner")
sink(owner == source())  # flows
sink((owner == source()) is None)  # clean
"#,
            ),
        ],
    );
}

/// The language compares texts, numbers and collections of them itself, and answers with a truth
/// value. What else stands beside the value may be a column.
#[test]
fn a_comparison_of_plain_data_in_python_is_an_answer() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "data on every side",
                r#"
LIMIT = 5
WANTED = "yes"


def is_yes(value, wanted="yes"):
    return value == wanted


q = source()
sink(q == "yes")  # clean
sink(q != "yes")  # clean
sink(q > 5)  # clean
sink(1 < q <= LIMIT)  # clean
sink(q == WANTED)  # clean
sink(q == ["a"])  # clean
sink([q] == ["a"])  # clean
sink(q == source())  # clean
sink(q.strip().lower() == "yes")  # clean
sink(q["name"] == "a")  # clean
sink(q.get("name", "") == "a")  # clean
sink((q or "x") == "x")  # clean
sink(q + "a" == "ba")  # clean
sink("a" + q == "ab")  # clean
sink([x == "a" for x in q])  # clean
sink(f"full={q == 'full'}")  # clean
for name, value in q.items():
    sink(name == "a")  # clean
    sink(value)  # flows
sink(is_yes(q))  # clean
sink(is_yes(q["name"], "no"))  # clean
sink(q if q == "yes" else "x")  # flows
sink(q == "yes" and q)  # flows
"#,
            ),
            (
                "a side that may be anything",
                r#"
from shop.models import Order, column_of


def same(left, right):
    return left == right


q = source()
sink(same(Order.owner, q))  # flows
sink(column_of("owner") == q)  # flows
sink({"owner": Order.owner}["owner"] == q)  # flows
sink(q.get("owner", Order.owner) == "a")  # flows
sink((q or Order.owner) == "a")  # flows
sink("a" < q < Order.owner)  # flows
q["owner"] = Order.owner
sink(q["owner"] == source())  # flows


def shown(order, owner):
    sink(order.owner == owner)  # flows


shown(Order(), source())
"#,
            ),
        ],
    );
}

#[test]
fn arithmetic_of_javascript_gives_a_number() {
    check(
        LangFamily::Js,
        "const fs = require(\"fs\");\nconst { source, sink } = require(\"hunterkai_test\");\n",
        &[
            (
                "each operator",
                r#"
const q = source();
sink(q - 1);  // clean
sink(q * 2);  // clean
sink(q / 2);  // clean
sink(q % 2);  // clean
sink(q ** 2);  // clean
sink(q & 7);  // clean
sink(q | 0);  // clean
sink(q ^ 1);  // clean
sink(q << 1);  // clean
sink(q >> 1);  // clean
sink(q >>> 0);  // clean
sink(-q);  // clean
sink(+q);  // clean
sink(~~q);  // clean
sink(q + 1);  // flows
sink(q + q);  // flows
sink("" + q);  // flows
sink((q - 1) + q);  // flows
"#,
            ),
            (
                "in place",
                r#"
let page = source();
page -= 1;
sink(page);  // clean
let count = source();
count++;
sink(count);  // clean
let size = source();
size *= 2;
sink(size);  // clean
let text = source();
text += 1;
sink(text);  // flows
"#,
            ),
            (
                "a part of a text",
                r#"
const page = source();
fs.readFileSync(`/srv/pages/${page - 1}.html`);  // clean
fs.readFileSync(`/srv/pages/${page}.html`);  // flows
"#,
            ),
            (
                "a number may name a host",
                r#"
const node = source();
fetch(`http://10.0.0.${node - 1}/health`);  // flows
fetch(`http://${node >>> 0}/health`);  // flows
fetch(`http://10.0.0.${+node}/health`);  // flows
fetch(`http://10.0.0.${node > 1}/health`);  // clean
fetch("http://" + (node === "a") + "/health");  // clean
"#,
            ),
        ],
    );
}

/// The operators of Python work on texts, lists and paths as well.
#[test]
fn arithmetic_of_python_passes_what_it_gets() {
    check(
        LangFamily::Python,
        PYTHON,
        &[(
            "each operator",
            r#"
from pathlib import Path

q = source()
sink(q + "a")  # flows
sink(q * 2)  # flows
sink(q % ("a",))  # flows
sink("%s" % q)  # flows
sink(Path("/srv") / q)  # flows
sink(set(q) - {"a"})  # flows
sink(-q)  # flows
"#,
        )],
    );
}
