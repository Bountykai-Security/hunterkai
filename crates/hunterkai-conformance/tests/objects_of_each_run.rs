//! A function that makes an object makes another one whenever it runs: the names that one caller
//! writes into its own are not in the one of another. An object that something keeps is the same
//! for all of them.

mod marked_snippets;

use hunterkai_core::LangFamily;
use marked_snippets::check;

const JS: &str = "const { source } = require(\"hunterkai_test\");\n\
                  const shelves = new Map();\n\
                  const shelf = shelves.get(1);\n";
const PYTHON: &str = "from flask_sqlalchemy import SQLAlchemy\n\
                      from hunterkai_test import source\n\
                      db = SQLAlchemy()\n\
                      class Member(db.Model):\n    pass\n\
                      member = Member.query.filter_by(id=1)\n";

#[test]
fn what_another_caller_writes_into_its_own_object_is_not_in_this_one() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "a function",
                r#"
function summary(body) {
  return { title: body.title, pages: body.pages };
}

function add() {
  const made = summary(source());
  Object.assign(shelf, made);  // clean
  Object.assign(shelf, summary(source()));  // clean
}

function named() {
  const own = summary(source());
  own[source()] = 1;
  Object.assign(shelf, own);  // flows
}

function merged() {
  const own = summary(source());
  Object.assign(own, source());
  Object.assign(shelf, own);  // flows
}

function fill(target, extra) {
  for (const name of Object.keys(extra)) {
    target[name] = extra[name];
  }
  return target;
}

function filled() {
  Object.assign(shelf, fill(summary(source()), source()));  // flows
}
"#,
            ),
            (
                "a method, awaited",
                r#"
class GuestBook {
  async greeting(guest) {
    if (!guest.from) {
      return { from: "somebody" };
    }
    return { from: guest.from, words: { ...guest.words } };
  }
}
const lobby = new GuestBook();

async function sign() {
  Object.assign(shelf, await lobby.greeting(source()));  // clean
}

async function scribble() {
  const line = await lobby.greeting(source());
  const same = line;
  same[source()] = "x";
  Object.assign(shelf, line);  // flows
}
"#,
            ),
            (
                "one of several objects, by way of other functions",
                r#"
const summary = (body) => {
  if (!body.title) {
    return { title: "none", pages: body.pages };
  }
  let made = { title: body.title };
  if (body.pages) {
    made = { title: body.title, pages: body.pages };
  }
  made.kind = body.kind;
  return made;
};
const checked = (body) => {
  const made = summary(body);
  return body.draft ? null : made;
};

function add() {
  Object.assign(shelf, checked(source()));  // clean
}

function named() {
  const own = checked(source());
  own[source()] = 1;
  Object.assign(shelf, own);  // flows
}
"#,
            ),
        ],
    );
}

#[test]
fn an_object_that_something_keeps_is_the_same_for_every_caller() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "a module-level name",
                r#"
let last = null;

function summary(body) {
  if (!last) {
    last = { title: body.title };
  }
  return last;
}

function add() {
  Object.assign(shelf, summary(source()));  // flows
}

function named() {
  summary(source())[source()] = 1;
}
"#,
            ),
            (
                "a field of the class",
                r#"
class Porch {
  leave(body) {
    const parcel = { title: body.title };
    this.latest = parcel;
    return parcel;
  }

  label(name, text) {
    this.latest[name] = text;
  }
}

const porch = new Porch();

function add() {
  const parcel = porch.leave(source());
  porch.label(source(), "fragile");
  Object.assign(shelf, parcel);  // flows
}
"#,
            ),
        ],
    );
}

#[test]
fn names_that_the_function_itself_takes_from_the_request_count() {
    check(
        LangFamily::Js,
        JS,
        &[(
            "each way",
            r#"
const spread = (body) => ({ ...body, kind: "book" });
Object.assign(shelf, spread(source()));  // flows

const computed = (body) => ({ [body.name]: body.value });
Object.assign(shelf, computed(source()));  // flows

const pairs = (body) => Object.fromEntries(Object.entries(body));
Object.assign(shelf, pairs(source()));  // flows

function looped(body) {
  const made = { kind: "book" };
  for (const name of Object.keys(body)) {
    made[name] = body[name];
  }
  return made;
}
Object.assign(shelf, looped(source()));  // flows

function merged(body) {
  const made = { kind: "book" };
  Object.assign(made, body);
  return made;
}
Object.assign(shelf, merged(source()));  // flows
"#,
        )],
    );
}

/// Whatever else gets the object may write a name from the request into it, and hand it on in ways
/// that the program does not show: whose object another caller writes into is not looked at then.
#[test]
fn an_object_that_anything_else_gets_is_not_told_apart() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "a function outside the scan",
                r#"
const { fill, put, log } = require("shelf-tools");
const summary = (body) => ({ title: body.title });

function named() {
  const own = summary(source());
  own[source()] = 1;
  Object.assign(shelf, own);  // flows
}

function filled() {
  const made = summary(source());
  fill(made, source());
  Object.assign(shelf, made);  // flows
}

function put_by_name() {
  const made = summary(source());
  put(made, source().name, 1);
  Object.assign(shelf, made);  // flows
}

function logged() {
  const made = summary(source());
  log(made);
  Object.assign(shelf, made);  // flows
}
"#,
            ),
            (
                "one function of the scan and one outside it",
                r#"
const tools = require("shelf-tools");
const nothing = (one) => one;
const summary = (body) => ({ title: body.title });

function named() {
  const own = summary(source());
  own[source()] = 1;
  return own;
}

function either() {
  const made = summary(source());
  (tools.fill || nothing)(made, source());
  Object.assign(shelf, made);  // flows
}

function by_default(fill = nothing) {
  const made = summary(source());
  fill(made, source());
  Object.assign(shelf, made);  // flows
}
"#,
            ),
            (
                "a list, an object, a map, a field",
                r#"
const summary = (body) => ({ title: body.title });

function named() {
  const own = summary(source());
  own[source()] = 1;
  return own;
}

function in_a_list() {
  const made = summary(source());
  [made].filter(Boolean).forEach((one) => Object.assign(one, source()));
  Object.assign(shelf, made);  // flows
}

function in_an_object() {
  const made = summary(source());
  const both = { made, other: {} };
  Object.assign(both[source()], source());
  Object.assign(shelf, made);  // flows
}

function in_a_map() {
  const made = summary(source());
  const all = new Map([["first", made]]);
  for (const one of all.values()) {
    Object.assign(one, source());
  }
  Object.assign(shelf, made);  // flows
}

function in_a_field() {
  const made = summary(source());
  const row = {};
  row.first = made;
  for (const name in row) {
    Object.assign(row[name], source());
  }
  Object.assign(shelf, made);  // flows
}

async function in_a_promise() {
  const made = summary(source());
  const [one] = await Promise.all([made]);
  Object.assign(one, source());
  Object.assign(shelf, made);  // flows
}
"#,
            ),
            (
                "the object that is returned",
                r#"
function build(body) {
  return { ok: true, fields: { title: body.title, pages: body.pages } };
}

function add() {
  const { fields } = build(source());
  Object.assign(shelf, fields);  // flows
}

function named() {
  const built = build(source());
  built.fields[source()] = 1;
  Object.assign(shelf, built.fields);  // flows
}
"#,
            ),
            (
                "a function inside, an accessor, a generator",
                r#"
const summary = (body) => ({ title: body.title });

function named() {
  const own = summary(source());
  own[source()] = 1;
  return own;
}

function closed_over() {
  const made = summary(source());
  const box = {
    get only() {
      return made;
    },
  };
  Object.assign(box.only, source());
  Object.assign(shelf, made);  // flows
}

function* handed_out() {
  const made = summary(source());
  yield made;
  Object.assign(shelf, made);  // flows
}

function widen() {
  for (const one of handed_out()) {
    Object.assign(one, source());
  }
}
"#,
            ),
        ],
    );
    check(
        LangFamily::Python,
        PYTHON,
        &[(
            "each way",
            r#"
try:
    from shelf_tools import fill
except ImportError:
    def fill(one, data):
        return one


def fields_of(data):
    return {"nickname": data["nickname"]}


def extend():
    fields = fields_of(source())
    fields[source()] = 1
    member.update(fields)  # flows


def add_missing():
    fields = fields_of(source())
    fields.setdefault(source(), 1)
    member.update(fields)  # flows


def by_the_name_of_a_method():
    fields = fields_of(source())
    put = fields.update
    put(source())
    member.update(fields)  # flows


def by_either_function():
    fields = fields_of(source())
    fill(fields, source())
    member.update(fields)  # flows


def in_a_list():
    fields = fields_of(source())
    for one in [fields, {}]:
        one.update(source())
    member.update(fields)  # flows


def in_a_dict():
    fields = fields_of(source())
    kept = {"first": fields}
    kept[source()].update(source())
    member.update(fields)  # flows


def closed_over():
    fields = fields_of(source())
    current = lambda: fields
    current().update(source())
    member.update(fields)  # flows
"#,
        )],
    );
}

/// Reading a value, writing one under a name of the program, another name for the object and a copy
/// of it put no name of the request into it.
#[test]
fn an_object_that_is_only_read_and_copied_is_told_apart() {
    check(
        LangFamily::Js,
        JS,
        &[(
            "each use",
            r#"
const summary = (body) => ({ title: body.title, pages: body.pages });

function named() {
  const own = summary(source());
  own[source()] = 1;
  return own;
}

function add() {
  const made = summary(source());
  if (!made.title || typeof made.pages !== "string") {
    return null;
  }
  made.kind = "book";
  delete made.pages;
  const same = made || {};
  Object.assign(shelf, { ...same, label: `${made.title}` });  // clean
  return same;
}
"#,
        )],
    );
    check(
        LangFamily::Python,
        PYTHON,
        &[(
            "each use",
            r#"
def fields_of(data):
    return {"nickname": data["nickname"]}


def extend():
    fields = fields_of(source())
    fields[source()] = 1
    return fields


def rename():
    fields = fields_of(source())
    if "nickname" in fields and fields["nickname"]:
        fields["seen"] = True
        same = fields
        member.update({**same, "kind": "guest"})  # clean
    return fields
"#,
        )],
    );
}

/// The engine cannot tell which names request data writes into a copy by a computed name, so the
/// objects of the function are not told apart there, and what other callers write counts.
#[test]
fn a_copy_that_names_of_the_request_are_written_into_counts() {
    check(
        LangFamily::Js,
        JS,
        &[(
            "each way",
            r#"
const summary = (body) => ({ title: body.title, pages: body.pages });

function named() {
  const own = summary(source());
  own[source()] = 1;
  return own;
}

function in_a_loop() {
  const label = { ...summary(source()), kind: "book" };
  for (const [name, value] of Object.entries(source())) {
    label[name] = value;
  }
  Object.assign(shelf, label);  // flows
}

function by_one_name() {
  const label = { ...summary(source()) };
  label[source().name] = "book";
  Object.assign(shelf, label);  // flows
}

function by_a_function_inside() {
  const label = { ...summary(source()) };
  Object.keys(source()).forEach((name) => {
    label[name] = "book";
  });
  Object.assign(shelf, label);  // flows
}

function by_another_function() {
  const label = { ...summary(source()) };
  put_all(label, source());
  Object.assign(shelf, label);  // flows
}

function put_all(target, extra) {
  for (const name of Object.keys(extra)) {
    target[name] = extra[name];
  }
}

function under_names_of_the_program() {
  const label = { ...summary(source()), kind: "book" };
  label.seen = true;
  Object.assign(shelf, label);  // clean
}
"#,
        )],
    );
}

#[test]
fn a_copy_of_a_dict_that_names_of_the_request_are_written_into_counts() {
    check(
        LangFamily::Python,
        PYTHON,
        &[(
            "each way",
            r#"
def fields_of(data):
    return {"nickname": data["nickname"]}


def extend():
    fields = fields_of(source())
    fields[source()] = 1
    return fields


def rename():
    fields = {**fields_of(source()), "kind": "guest"}
    for name, value in source().items():
        fields[name] = value
    member.update({**fields})  # flows


def rename_one():
    fields = {**fields_of(source())}
    fields[source()["name"]] = "guest"
    member.update(fields)  # flows


def rename_under_names_of_the_program():
    fields = {**fields_of(source()), "kind": "guest"}
    fields["seen"] = True
    member.update({**fields})  # clean
"#,
        )],
    );
}

/// The call gets the elements of a list one after the other, each as an argument of its own.
#[test]
fn every_object_of_a_list_that_is_spread_into_the_call_counts() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "a list literal",
                r#"
const summary = (body) => ({ title: body.title });
const more = source();
Object.assign(shelf, ...[summary(source()), more]);  // flows
Object.assign(shelf, ...[{ kind: "book" }, more]);  // flows
Object.assign(shelf, ...[more, { kind: "book" }]);  // flows
Object.assign(shelf, ...[summary(source()), { kind: "book" }]);  // clean
Object.assign(shelf, { kind: "book" }, ...[summary(source()), more]);  // flows
Object.assign(shelf, { kind: "book" }, ...[summary(source())]);  // clean
Object.assign(shelf, ...[summary(source())], more);  // flows
Object.assign(shelf, ...[summary(source())], { pages: more.pages });  // clean
"#,
            ),
            (
                "an argument after the list",
                r#"
const { exec, spawn } = require("child_process");
const program = () => ["git"];
exec(...[], source());  // flows
exec(...[source()], { cwd: "/srv" });  // flows
exec(...["ls"], { cwd: source() });  // clean
spawn(...["git"], [source()]);  // clean
spawn(...program(), [source()]);  // clean
"#,
            ),
            (
                "a list that others may fill before the call",
                r#"
const { spawn } = require("child_process");
const program = () => ["git"];
const put_first = (list) => list.unshift("git");

function filled_here() {
  const line = [];
  line.push("git");
  spawn(...line, [source()]);  // clean
}

function filled_by_another_function() {
  const line = [];
  put_first(line);
  spawn(...line, [source()]);  // clean
}

function filled_by_a_function_inside() {
  const line = [];
  const put = (word) => line.push(word);
  put("git");
  spawn(...line, [source()]);  // clean
}

function filled_from_another_list() {
  spawn(...[...program()], [source()]);  // clean
}
"#,
            ),
        ],
    );
}

/// Such a library may write a related record by the names in an object that the request puts
/// under `card`, which nothing in the program tells.
#[test]
fn a_library_that_does_not_say_how_it_stores_an_object_keeps_its_findings() {
    check(
        LangFamily::Js,
        JS,
        &[(
            "nested writes",
            r#"
const { PrismaClient } = require("@prisma/client");
const prisma = new PrismaClient();

const summary = (body) => ({ name: body.name, card: body.card });

async function add() {
  await prisma.reader.create({ data: summary(source()) });  // flows
}

function named() {
  const own = summary(source());
  own[source()] = 1;
  return own;
}
"#,
        )],
    );
}

/// A function inside may write into a variable that holds the object only later, or for a while.
#[test]
fn a_function_inside_that_does_more_than_read_may_change_the_object() {
    check(
        LangFamily::Js,
        JS,
        &[(
            "a variable that holds it for a while",
            r#"
const summary = (body) => ({ title: body.title });

function named() {
  const own = summary(source());
  own[source()] = 1;
  return own;
}

function widened() {
  let made = null;
  const widen = (extra) => {
    if (made) {
      Object.assign(made, extra);
    }
  };
  made = summary(source());
  widen(source());
  Object.assign(shelf, made);  // flows
  made = null;
}

function widened_by_a_later_function() {
  let made = summary(source());
  widen(source());
  Object.assign(shelf, made);  // flows
  made = null;

  function widen(extra) {
    Object.assign(made, extra);
  }
}

function widened_in_turn(titles) {
  let made = {};
  for (const title of titles) {
    const widen = (extra) => Object.assign(made, extra);
    made = summary(source());
    widen(source());
    Object.assign(shelf, made);  // flows
    made = {};
  }
}

function widened_before_it_returns(is_open) {
  let made = {};
  const widen = (extra) => Object.assign(made, extra);
  if (is_open) {
    made = summary(source());
    widen(source());
    Object.assign(shelf, made);  // flows
    return true;
  }
  return false;
}

function widened_by_a_class() {
  let made = {};
  class Desk {
    widen(extra) {
      Object.assign(made, extra);
    }
  }
  made = summary(source());
  new Desk().widen(source());
  Object.assign(shelf, made);  // flows
  made = {};
}

let known_to_all = null;
const widen_it = (extra) => Object.assign(known_to_all, extra);
known_to_all = summary(source());
widen_it(source());
Object.assign(shelf, known_to_all);  // flows
known_to_all = null;

function read() {
  const known = { title: "none" };
  const made = summary(source());
  const titles = [1, 2].map((n) => `${n} ${known.title}`);
  Object.assign(shelf, made);  // clean
  return titles;
}

function beside_another_object() {
  const pages = {};
  const count = (title) => {
    pages[title] = (pages[title] || 0) + 1;
    return title.length > 9 ? count(title.slice(1)) : pages;
  };
  count("a tide table");
  const made = summary(source());
  Object.assign(shelf, made, { pages });  // clean
}
"#,
        )],
    );
    check(
        LangFamily::Python,
        PYTHON,
        &[(
            "a variable that holds it later",
            r#"
def fields_of(data):
    return {"nickname": data["nickname"]}


def extend():
    fields = fields_of(source())
    fields[source()] = 1
    return fields


def rename():
    fields = {}

    def put(name, value):
        fields[name] = value

    fields = fields_of(source())
    for name, value in source().items():
        put(name, value)
    member.update(fields)  # flows


def rename_and_go(is_open):
    fields = {}

    def put():
        fields.update(source())

    if is_open:
        fields = fields_of(source())
        put()
        member.update(fields)  # flows
        return True
    return False


known_to_all = {}


def put_into_it():
    known_to_all.update(source())


known_to_all = fields_of(source())
put_into_it()
member.update(known_to_all)  # flows
known_to_all = {}
"#,
        )],
    );
}

/// A document of Mongoose saves the fields of an object that it gets under a name, so an object of
/// the request under `address` names what is written, and an entity of TypeORM may do so. A plain
/// object only holds it.
#[test]
fn what_a_document_gets_under_a_name_counts() {
    let program = |import: &str, mark: &str| {
        format!(
            r#"
{import}
const reader = (body) => ({{ name: body.name, address: body.address }});

async function move_house(readers) {{
  const known = await readers.findOne({{ card: 7 }});
  Object.assign(known, reader(source()));  // {mark}
  await known.save();
}}

function preview() {{
  const own = reader(source());
  own[source()] = "x";
  return own;
}}
"#
        )
    };
    let modules = [
        ("const mongoose = require(\"mongoose\");", "flows"),
        ("import { InjectModel } from \"@nestjs/mongoose\";", "flows"),
        ("const lodash = require(\"lodash\");", "clean"),
    ];
    for (import, mark) in modules {
        check(
            LangFamily::Js,
            JS,
            &[(import, program(import, mark).as_str())],
        );
    }
    check(
        LangFamily::Js,
        "import { getRepository } from \"typeorm\";\n\
         import { source } from \"hunterkai_test\";\n\
         import { Reader } from \"./reader\";\n",
        &[(
            "an entity",
            r#"
const readers = getRepository(Reader);
const reader = (body) => ({ name: body.name, address: body.address });

async function move_house(shown) {
  const known = await readers.findOneBy({ card: 7 });
  Object.assign(known, reader(source()));  // flows
  await readers.save(known);
  Object.assign(shown, reader(source()));  // clean
}

function preview() {
  const own = reader(source());
  own[source()] = "x";
  return own;
}
"#,
        )],
    );
}

#[test]
fn dicts_of_a_helper_are_told_apart_in_python_too() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "a function",
                r#"
def fields_of(data):
    return {"nickname": data["nickname"]}


def rename():
    member.update(fields_of(source()))  # clean


def rename_one():
    one = Member.query.filter_by(id=source()["id"])
    one.update(fields_of(source()))  # clean


def extend():
    fields = fields_of(source())
    fields[source()] = 1
    member.update(fields)  # flows
"#,
            ),
            (
                "a function whose results are kept",
                r#"
from functools import lru_cache


@lru_cache
def fields_of(data):
    return {"nickname": data["nickname"]}


def rename():
    member.update(fields_of(source()))  # flows


def extend():
    fields = fields_of(source())
    fields[source()] = 1
    member.update(fields)  # flows
"#,
            ),
        ],
    );
}
