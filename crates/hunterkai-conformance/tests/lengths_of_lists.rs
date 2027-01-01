//! The length of a text or a list is a number, whatever it holds. An object of a request holds
//! under `length` what the client wrote there.

mod marked_snippets;

use hunterkai_core::LangFamily;
use marked_snippets::{check, check_with_rows};

const JS: &str = "const { source, sink } = require(\"hunterkai_test\");\n";

/// What `push` and `unshift` are given is in the list from then on.
const LISTS_THAT_GROW: &str = r#"
pack: js/lists-that-grow
family: js
version: 1
propagators:
  - id: test.list-push
    paths: ["**.{push,unshift}"]
    from: ["*"]
    to: receiver
    tests: {must_flow: x, must_not_flow: y}
"#;

#[test]
fn a_text_or_a_list_has_a_number_for_a_length() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "texts",
                r#"
const q = source();
sink(String(q));  // flows
sink(String(q).length);  // clean
sink(`${q}`.length);  // clean
sink(("a" + q).length);  // clean
sink(q.trim().length);  // clean
sink(q.toString().length);  // clean
sink(JSON.stringify(q).length);  // clean
sink(String(q)["length"]);  // clean
const { length } = String(q);
sink(length);  // clean
sink("size: " + String(q).length);  // clean
sink(new URLSearchParams(q).get("name").length);  // clean
"#,
            ),
            (
                "lists",
                r#"
const q = source();
sink([q, "b"].length);  // clean
sink([...q, "b"].length);  // clean
sink(q.split(",").length);  // clean
sink(q.split(",").map((x) => x.trim()).filter(Boolean).length);  // clean
sink(q.map((x) => x.name).length);  // clean
sink(q.slice(1).length);  // clean
sink(q.filter((x) => x.id).length);  // clean
sink([].concat(q).length);  // clean
sink(Object.keys(q).length);  // clean
sink(Object.values(q).length);  // clean
sink(Object.entries(q).length);  // clean
const parts = q.split(",");
sink(parts[parts.length - 1]);  // flows
sink(parts.length - 1);  // clean
sink(parts.length + 1);  // clean
"#,
            ),
            (
                "on the way",
                r#"
const q = source();

function sizeOf(list) {
  return list.length;
}
sink(sizeOf(q.split(",")));  // clean

function parts(text) {
  if (!text) {
    return [];
  }
  return text.split(",");
}
sink(parts(q).length);  // clean
sink(parts(q)[0]);  // flows

function rest(first, ...others) {
  sink(others.length);  // clean
  sink(others[0]);  // flows
}
rest("a", q);

class Basket {
  constructor(text) {
    this.names = text.split(",");
  }

  size() {
    return this.names.length;
  }
}
sink(new Basket(q).size());  // clean

let names = [];
if (q) {
  names = q.split(",");
}
const count = () => names.length;
sink(count());  // clean
sink(names.join(" "));  // flows
const { chosen } = { chosen: names };
sink(chosen.length);  // clean
"#,
            ),
        ],
    );
}

#[test]
fn an_object_of_a_request_has_the_length_the_client_wrote() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "what the client sent",
                r#"
const q = source();
sink(q.length);  // flows
const { length } = q;
sink(length);  // flows
sink(q.ids.length);  // flows
sink((q.ids || []).length);  // flows
sink(JSON.parse(q).length);  // flows
sink(structuredClone(q).length);  // flows
sink(Object.assign({}, q).length);  // flows
sink({ ...q }.length);  // flows
sink({ length: q }.length);  // flows
"#,
            ),
            (
                "an element of a list",
                r#"
const q = source();
sink(Object.values(q)[0].length);  // flows
sink([...q.slice(1), "b"][0].length);  // flows
sink(q.find((x) => x.id).length);  // flows
sink(q.map((x) => x.size).pop().length);  // flows
sink([q].reduce((a, b) => b, {}).length);  // flows
for (const one of [q]) {
  sink(one.length);  // flows
}
const [first] = q.map((x) => x);
sink(first.length);  // flows
"#,
            ),
            (
                "an object of the program",
                r#"
const q = source();
const box = {};
box.length = q;
sink(box.length);  // flows

function resize(target, size) {
  target.length = size;
}
const crate = {};
resize(crate, q);
sink(crate.length);  // flows

class Rope {
  constructor(length) {
    this.length = length;
  }
}
sink(new Rope(q).length);  // flows

const chosen = Math.random() > 0.5 ? [] : { length: q };
sink(chosen.length);  // flows
const settings = { names: [] };
Object.assign(settings, q);
sink(settings.names.length);  // flows
"#,
            ),
            (
                "one function for lists and objects",
                r#"
const q = source();
function sizeOf(list) {
  return list.length;
}
sizeOf(["a", q]);
sink(sizeOf(q));  // flows
"#,
            ),
        ],
    );
}

#[test]
fn a_query_counts_its_placeholders_by_its_values() {
    let numbered = [
        (
            "the length after the value is added",
            r#"
const q = source();
const where = [];
const values = [];
if (q.title) {
  values.push(q.title);
  where.push(`title = $${values.length}`);
}
if (q.pages) {
  values.push(q.pages);
  where.push(`pages > $${values.length}`);
}
sink(`SELECT * FROM books WHERE ${where.join(" AND ")}`);  // clean
"#,
        ),
        (
            "the length before it, what push gives, and a counter",
            r#"
const q = source();
const where = [];
const values = ["draft"];
let at = 1;
where.push(`title = $${values.length + 1}`);
values.push(q.title);
where.push(`pages > $${values.push(q.pages)}`);
where.push(`shelf = $${at++}`);
where.push(`state <> $${++at}`);
sink(where.join(" AND "));  // clean
"#,
        ),
        (
            "a text that grows",
            r#"
const q = source();
const values = [];
let text = "SELECT * FROM books WHERE true";
for (const title of [].concat(q.title)) {
  values.push(title);
  text += ` AND title <> $${values.length}`;
}
sink(text);  // clean
"#,
        ),
        (
            "functions that add",
            r#"
function add(where, values, column, value) {
  values.push(value);
  where.push(`${column} = $${values.length}`);
}

const q = source();
const where = [];
const values = [];
add(where, values, "title", q.title);
add(where, values, "pages", q.pages);
const also = (column, value) => {
  values.push(value);
  where.push(`${column} = $${values.length}`);
};
also("shelf", q.shelf);
sink(where.join(" AND "));  // clean
"#,
        ),
        (
            "an object with the text and its values",
            r#"
function byTitle(filters) {
  const where = [];
  const values = [];
  values.push(filters.title);
  where.push(`title = $${values.length}`);
  return { text: `SELECT * FROM books WHERE ${where.join(" AND ")}`, values };
}

const query = byTitle(source());
sink(query.text);  // clean
sink(`${query.text} LIMIT $${query.values.length + 1}`);  // clean
const { text, values } = query;
sink(text);  // clean
"#,
        ),
        (
            "a class",
            r#"
class Filter {
  constructor() {
    this.where = [];
    this.values = [];
  }

  add(column, value) {
    this.values.push(value);
    this.where.push(`${column} = $${this.values.length}`);
    return this;
  }

  text() {
    return this.where.join(" AND ");
  }
}

const q = source();
sink(new Filter().add("title", q.title).add("pages", q.pages).text());  // clean
"#,
        ),
    ];
    check(LangFamily::Js, JS, &numbered);
    check_with_rows(LISTS_THAT_GROW, LangFamily::Js, JS, &numbered);
    // The same queries with the value itself in the text.
    check_with_rows(
        LISTS_THAT_GROW,
        LangFamily::Js,
        JS,
        &[
            (
                "a value in quotes",
                r#"
const q = source();
const where = [];
const values = [];
values.push(q.title);
where.push(`title = '${q.title}'`);
sink(`SELECT * FROM books WHERE ${where.join(" AND ")}`);  // flows
"#,
            ),
            (
                "the last value of the list",
                r#"
const q = source();
const where = [];
const values = [];
values.push(q.title);
where.push(`title = '${values[values.length - 1]}'`);
sink(where.join(" AND "));  // flows
"#,
            ),
            (
                "a function that adds it",
                r#"
function add(where, values, column, value) {
  values.push(value);
  where.push(`${column} = '${value}' AND at < ${values.length}`);
}

const where = [];
add(where, [], "title", source());
sink(where.join(" AND "));  // flows
"#,
            ),
        ],
    );
}
