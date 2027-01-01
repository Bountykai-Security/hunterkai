//! Writes that set one property per name, end to end through the binary: a mapping whose names
//! the request chooses is reported, and one whose names the code writes is not, however it is
//! built and wherever it is handed.
//!
//! One synthetic application per language holds every case, each in a file of its own.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, finding_rows, json_scan};

/// A case: its file name, its code after the head, and whether it is reported: at the line that
/// ends in `here` when one does, anywhere in the file otherwise.
type Case = (&'static str, &'static str, bool);

/// The head every Python case starts with.
const PYTHON: &str = r#"from flask import Blueprint, request
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
notes = Blueprint("notes", __name__)
EDITABLE = ("title", "body")


class Note(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String)
    body = db.Column(db.String)
    owner = db.Column(db.String)


"#;

const PYTHON_CASES: &[Case] = &[
    (
        "whole.py",
        r#"
@notes.route("/notes")
def add():
    return Note(**request.get_json()).title
"#,
        true,
    ),
    (
        "values.py",
        r#"
@notes.route("/notes")
def add():
    data = request.get_json()
    return Note(**{"title": data["title"], "body": data["body"]}).title
"#,
        false,
    ),
    // A mapping merged into a literal brings its names along.
    (
        "merged.py",
        r#"
@notes.route("/notes")
def add():
    return Note(**{"owner": "guest", **(request.get_json() or {})}).title
"#,
        true,
    ),
    (
        "merged_values.py",
        r#"
@notes.route("/notes")
def add():
    data = request.get_json()
    fields = {"title": data["title"]}
    return Note(**{"owner": "guest", **fields}).title
"#,
        false,
    ),
    // Keyword arguments a helper collects: the caller wrote the names, or spread a mapping.
    (
        "collected.py",
        r#"
def create(**fields):
    return Note(**fields)


@notes.route("/notes")
def add():
    return create(**request.get_json()).title
"#,
        true,
    ),
    (
        "collected_names.py",
        r#"
def create(**fields):
    return Note(**fields)


@notes.route("/notes")
def add():
    data = request.get_json()
    return create(title=data["title"], body=data["body"]).title
"#,
        false,
    ),
    // The names a loop lists of them.
    (
        "listed.py",
        r#"
def change(note, **fields):
    for name, value in fields.items():
        setattr(note, name, value)


@notes.route("/notes")
def edit():
    change(Note.query.first(), **request.get_json())
    return "saved"
"#,
        true,
    ),
    (
        "listed_names.py",
        r#"
def change(note, **fields):
    for name, value in sorted(fields.items()):
        setattr(note, name, value)
    for name in fields:
        setattr(note, name, fields[name])


@notes.route("/notes")
def edit():
    data = request.get_json()
    change(Note.query.first(), title=data["title"])
    return "saved"
"#,
        false,
    ),
    // A name written later, from the request, among names the caller wrote.
    (
        "written_name.py",
        r#"
def create(**fields):
    for name in request.form:
        fields[name] = request.form[name]
    return Note(**fields)


@notes.route("/notes")
def add():
    return create(title=request.args["title"]).title
"#,
        true,
    ),
    (
        "written_then_listed.py",
        r#"
@notes.route("/notes")
def edit():
    note = Note.query.first()
    changes = {"title": request.args["title"]}
    for name in request.form:
        changes[name] = request.form[name]
    for name, value in changes.items():
        setattr(note, name, value)
    return "saved"
"#,
        true,
    ),
    (
        "literal_then_listed.py",
        r#"
@notes.route("/notes")
def edit():
    note = Note.query.first()
    changes = {"title": request.args["title"]}
    changes["body"] = request.args["body"]
    for name, value in changes.items():
        setattr(note, name, value)
    return "saved"
"#,
        false,
    ),
    // What a function returns.
    (
        "returned.py",
        r#"
def fields_of(data):
    return {"owner": "guest", **data}


@notes.route("/notes")
def add():
    return Note(**fields_of(request.get_json())).title
"#,
        true,
    ),
    (
        "returned_values.py",
        r#"
def fields_of(data):
    return {"owner": "guest", "title": data["title"]}


@notes.route("/notes")
def add():
    return Note(**fields_of(request.get_json())).title
"#,
        false,
    ),
    (
        "returned_after_writes.py",
        r#"
def fields_of(form):
    fields = {}
    for name in form:
        fields[name] = form[name]
    return fields


@notes.route("/notes")
def add():
    return Note(**fields_of(request.form)).title
"#,
        true,
    ),
    (
        "returned_after_listed_writes.py",
        r#"
def fields_of(form):
    fields = {}
    for name in EDITABLE:
        fields[name] = form.get(name)
    return fields


@notes.route("/notes")
def add():
    return Note(**fields_of(request.form)).title
"#,
        false,
    ),
    // Copies and calls that add entries.
    (
        "copied.py",
        r#"
@notes.route("/notes")
def add():
    fields = dict(request.get_json(), owner="guest")
    return Note(**fields.copy()).title
"#,
        true,
    ),
    (
        "copied_names.py",
        r#"
@notes.route("/notes")
def add():
    data = request.get_json()
    fields = dict(title=data["title"], owner="guest")
    return Note(**fields.copy()).title
"#,
        false,
    ),
    (
        "updated.py",
        r#"
@notes.route("/notes")
def add():
    fields = {"owner": "guest"}
    fields.update(request.get_json())
    return Note(**fields).title
"#,
        true,
    ),
    (
        "updated_names.py",
        r#"
@notes.route("/notes")
def add():
    data = request.get_json()
    fields = {"owner": "guest"}
    fields.update(title=data["title"])
    fields.update({"body": data["body"]})
    return Note(**fields).title
"#,
        false,
    ),
    // Comprehensions: every entry of the request, the fields the code lists, or the names a
    // condition lets through.
    (
        "every_entry.py",
        r#"
@notes.route("/notes")
def add():
    data = request.get_json()
    return Note(**{name: value for name, value in data.items() if value is not None}).title
"#,
        true,
    ),
    (
        "listed_fields.py",
        r#"
@notes.route("/notes")
def add():
    data = request.get_json()
    return Note(**{name: data.get(name) for name in EDITABLE}).title
"#,
        false,
    ),
    (
        "allowed_entries.py",
        r#"
@notes.route("/notes")
def add():
    data = request.get_json()
    return Note(**{name: value for name, value in data.items() if name in EDITABLE}).title
"#,
        false,
    ),
    // A condition that denies some names lets every other one through, wherever it is written.
    (
        "all_but_one.py",
        r#"
def chosen(data):
    return {name: value for name, value in data.items() if name != "id"}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json())).title
"#,
        true,
    ),
    (
        "all_but_some_listed.py",
        r#"
@notes.route("/notes")
def edit():
    note = Note.query.first()
    data = request.get_json()
    changes = {name: value for name, value in data.items() if name not in ("id", "token")}
    for name, value in changes.items():
        setattr(note, name, value)
    return "saved"
"#,
        true,
    ),
    (
        "all_but_one_at_the_call.py",
        r#"
@notes.route("/notes")
def add():
    data = request.get_json()
    return Note(**{name: value for name, value in data.items() if name != "id"}).title
"#,
        true,
    ),
    (
        "all_but_private.py",
        r#"
def chosen(data):
    return {name: value for name, value in data.items() if not name.startswith("_")}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json())).title
"#,
        true,
    ),
    (
        "all_but_empty.py",
        r#"
def chosen(data):
    return {name: value for name, value in data.items() if name and value is not None}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json())).title
"#,
        true,
    ),
    (
        "either_side.py",
        r#"
def chosen(data, everything):
    return {name: value for name, value in data.items() if everything or name in EDITABLE}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json(), request.args.get("all"))).title
"#,
        true,
    ),
    // The names of the model, or of a list HunterKai cannot read, may hold any field of it.
    (
        "any_attribute.py",
        r#"
def chosen(data):
    return {name: value for name, value in data.items() if hasattr(Note, name)}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json())).title
"#,
        true,
    ),
    (
        "own_columns.py",
        r#"
def chosen(data):
    return {name: value for name, value in data.items() if name in Note.__table__.columns.keys()}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json())).title
"#,
        true,
    ),
    (
        "extended_list.py",
        r#"
shown = ["title"]
shown.extend(Note.__table__.columns.keys())


def chosen(data):
    return {name: value for name, value in data.items() if name in shown}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json())).title
"#,
        true,
    ),
    (
        "requested_list.py",
        r#"
def chosen(data, shown):
    return {name: value for name, value in data.items() if name in shown}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json(), request.args.getlist("show"))).title
"#,
        true,
    ),
    // A condition that lets only names through that the code wrote, however it lists them.
    (
        "allowed_by_a_helper.py",
        r#"
def chosen(data):
    return {name: value for name, value in data.items() if name in EDITABLE}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json())).title
"#,
        false,
    ),
    (
        "allowed_with_a_value.py",
        r#"
def chosen(data):
    return {name: value for name, value in data.items() if value is not None and name in EDITABLE}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json())).title
"#,
        false,
    ),
    (
        "allowed_on_both_sides.py",
        r#"
def chosen(data):
    return {name: value for name, value in data.items() if name in EDITABLE or name == "summary"}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json())).title
"#,
        false,
    ),
    (
        "allowed_by_a_double_negative.py",
        r#"
def chosen(data):
    return {name: value for name, value in data.items() if not (name not in EDITABLE)}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json())).title
"#,
        false,
    ),
    (
        "allowed_by_argument.py",
        r#"
def chosen(data, shown=None):
    return {name: value for name, value in data.items() if name in shown}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json(), EDITABLE)).title
"#,
        false,
    ),
    (
        "allowed_by_arguments.py",
        r#"
def chosen(data, *shown):
    return {name: value for name, value in data.items() if name in shown}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json(), "title", "body")).title
"#,
        false,
    ),
    (
        "allowed_by_an_attribute.py",
        r#"
class Form:
    shown = {"title", "body"}


def chosen(data):
    return {name: value for name, value in data.items() if name in Form.shown}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json())).title
"#,
        false,
    ),
    (
        "allowed_by_a_built_list.py",
        r#"
shown = set(EDITABLE) | {"summary"}


def chosen(data):
    return {name: value for name, value in data.items() if name in shown}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json())).title
"#,
        false,
    ),
    (
        "allowed_by_a_function.py",
        r#"
def shown():
    return [*EDITABLE, "summary"]


def chosen(data):
    return {name: value for name, value in data.items() if name in shown()}


@notes.route("/notes")
def add():
    return Note(**chosen(request.get_json())).title
"#,
        false,
    ),
    // One name of the request, alone or behind text of the code.
    (
        "computed_name.py",
        r#"
@notes.route("/notes")
def add():
    return Note(**{request.args["field"]: request.args["value"]}).title
"#,
        true,
    ),
    (
        "prefixed_name.py",
        r#"
@notes.route("/notes")
def add():
    return Note(**{f"answer_{request.args['number']}": request.args["value"]}).title
"#,
        false,
    ),
    (
        "submitted_names.py",
        r#"
@notes.route("/notes")
def edit():
    note = Note.query.first()
    names = [name for name in request.form if name != "token"]
    for name in names:
        setattr(note, name, request.form[name])
    return "saved"
"#,
        true,
    ),
    // What later writes put into a mapping: those a call merges, in this function or in one
    // the mapping is passed to.
    (
        "joined.py",
        r#"
def joined(first, second):
    both = first.copy()
    both.update(second)
    return both


@notes.route("/notes")
def add():
    return Note(**joined({"owner": "guest"}, request.get_json())).title
"#,
        true,
    ),
    (
        "joined_values.py",
        r#"
def joined(first, second):
    both = first.copy()
    both.update(second)
    return both


@notes.route("/notes")
def add():
    fields = {"title": request.args["title"], "body": request.args["body"]}
    return Note(**joined({"owner": "guest"}, fields)).title
"#,
        false,
    ),
    (
        "filled_values_by_a_helper.py",
        r#"
def fill(fields, data):
    fields.update(title=data["title"])
    fields.update({"summary": data["summary"]})
    fields["body"] = data["body"]


def create(fields):
    return Note(**fields)


@notes.route("/notes")
def add():
    fields = {"owner": "guest"}
    fill(fields, request.get_json())
    return create(fields).title
"#,
        false,
    ),
    (
        "named_values_by_a_helper.py",
        r#"
def fill(fields, name, value):
    fields[name] = value


def create(fields):
    return Note(**fields)


@notes.route("/notes")
def add():
    fields = {"owner": "guest"}
    fill(fields, "title", request.args["title"])
    return create(fields).title
"#,
        false,
    ),
    (
        "collected_then_filled.py",
        r#"
def create(**fields):
    fields.update(request.form)
    return Note(**fields)


@notes.route("/notes")
def add():
    return create(title=request.args["title"]).title
"#,
        true,
    ),
    (
        "collected_then_filled_values.py",
        r#"
def create(**fields):
    fields.update(body=request.form["body"])
    return Note(**fields)


@notes.route("/notes")
def add():
    return create(title=request.args["title"]).title
"#,
        false,
    ),
    // A mapping that an object holds counts as a whole: the object may give it to code that
    // writes into it unseen, as a property does.
    (
        "held_then_filled.py",
        r#"
class Draft:
    def __init__(self, title):
        self.fields = {"title": title}

    def save(self, values):
        self.fields.update(values)
        return Note(**self.fields)


@notes.route("/notes")
def add():
    return Draft(request.args["title"]).save(request.get_json()).title
"#,
        true,
    ),
    (
        "held_behind_a_property.py",
        r#"
class Draft:
    def __init__(self, title):
        self._fields = {"title": title}

    @property
    def fields(self):
        return self._fields

    def save(self):
        return Note(**self._fields)  # here


@notes.route("/notes")
def add():
    draft = Draft(request.args["title"])
    draft.fields.update(request.get_json())
    return draft.save().title
"#,
        true,
    ),
    (
        "held_and_named.py",
        r#"
class Draft:
    def __init__(self, title):
        self.fields = {"title": title}

    def save(self):
        self.fields["owner"] = "guest"
        return Note(**self.fields)  # here


@notes.route("/notes")
def add():
    return Draft(request.args["title"]).save().title
"#,
        true,
    ),
    (
        "collected_and_held.py",
        r#"
class Draft:
    def __init__(self, **fields):
        self.fields = fields

    def fill(self, values):
        self.fields.update(values)

    def save(self):
        return Note(**self.fields)


@notes.route("/notes")
def add():
    draft = Draft(title=request.args["title"])
    draft.fill(request.get_json())
    return draft.save().title
"#,
        true,
    ),
    // So does one that was written into by name, once a list holds it.
    (
        "listed_then_filled.py",
        r#"
def start():
    return {"owner": "guest"}


@notes.route("/notes")
def add():
    fields = start()
    fields["title"] = request.args["title"]
    for each in [fields]:
        each.update(request.get_json())
    return Note(**fields).title  # here
"#,
        true,
    ),
];

/// The head every JavaScript case starts with.
const JAVASCRIPT: &str = r#"const express = require("express");
const { DataTypes, Model, Sequelize } = require("sequelize");

const sequelize = new Sequelize("sqlite::memory:");
class Note extends Model {}
Note.init({ title: DataTypes.STRING, owner: DataTypes.STRING }, { sequelize });

const app = express();
app.use(express.json());
"#;

const JAVASCRIPT_CASES: &[Case] = &[
    (
        "whole.js",
        r#"
app.get("/notes", async (req, res) => {
  res.json(await Note.create(req.query));
});
"#,
        true,
    ),
    (
        "values.js",
        r#"
app.get("/notes", async (req, res) => {
  res.json(await Note.create({ title: req.query.title }));
});
"#,
        false,
    ),
    (
        "spread.js",
        r#"
app.get("/notes", async (req, res) => {
  res.json(await Note.create({ ...req.query, owner: "guest" }));
});
"#,
        true,
    ),
    (
        "spread_values.js",
        r#"
app.get("/notes", async (req, res) => {
  const fields = { title: req.query.title };
  res.json(await Note.create({ ...fields, owner: "guest" }));
});
"#,
        false,
    ),
    (
        "defaulted_spread.js",
        r#"
app.get("/notes", async (req, res) => {
  res.json(await Note.create({ ...(req.query || {}), owner: "guest" }));
});
"#,
        true,
    ),
    // The request decides whether the entry is there, not its name.
    (
        "conditional_spread.js",
        r#"
app.get("/notes", async (req, res) => {
  const { owner, title } = req.query;
  res.json(await Note.create({ title, ...(owner && title && { owner: "guest" }) }));
});
"#,
        false,
    ),
    (
        "handed_on.js",
        r#"
function add(fields) {
  return Note.create(fields);
}

app.get("/notes", async (req, res) => {
  res.json(await add({ ...req.query, owner: "guest" }));
});
"#,
        true,
    ),
    (
        "handed_on_values.js",
        r#"
function add(fields) {
  return Note.create(fields);
}

app.get("/notes", async (req, res) => {
  res.json(await add({ title: req.query.title, owner: "guest" }));
});
"#,
        false,
    ),
    (
        "assigned.js",
        r#"
app.get("/notes", async (req, res) => {
  res.json(await Note.create(Object.assign({}, req.query, { owner: "guest" })));
});
"#,
        true,
    ),
    (
        "assigned_values.js",
        r#"
app.get("/notes", async (req, res) => {
  const fields = Object.assign({}, { title: req.query.title }, { owner: "guest" });
  res.json(await Note.create(fields));
});
"#,
        false,
    ),
    (
        "returned.js",
        r#"
async function fieldsOf(query) {
  return { ...query, owner: "guest" };
}

app.get("/notes", async (req, res) => {
  res.json(await Note.create(await fieldsOf(req.query)));
});
"#,
        true,
    ),
    (
        "returned_values.js",
        r#"
async function fieldsOf(query) {
  return { title: query.title, owner: "guest" };
}

app.get("/notes", async (req, res) => {
  res.json(await Note.create(await fieldsOf(req.query)));
});
"#,
        false,
    ),
    (
        "computed_name.js",
        r#"
app.get("/notes", async (req, res) => {
  res.json(await Note.create({ [req.query.field]: req.query.value }));
});
"#,
        true,
    ),
    (
        "prefixed_name.js",
        r#"
app.get("/notes", async (req, res) => {
  res.json(await Note.create({ [`answer_${req.query.number}`]: req.query.value }));
});
"#,
        false,
    ),
    (
        "listed.js",
        r#"
app.get("/notes/:id", async (req, res) => {
  const note = await Note.findByPk(req.params.id);
  for (const [name, value] of Object.entries(req.query)) {
    note.set(name, value);
  }
  res.json(await note.save());
});
"#,
        true,
    ),
    (
        "listed_names.js",
        r#"
app.get("/notes/:id", async (req, res) => {
  const note = await Note.findByPk(req.params.id);
  for (const [name, value] of Object.entries({ title: req.query.title })) {
    note.set(name, value);
  }
  res.json(await note.save());
});
"#,
        false,
    ),
    // What later writes put into an object: those a call copies into it, in this function or in
    // one the object is passed to. Here two tabs of a page take over what the other one holds.
    (
        "shared.js",
        r#"
const tabs = new Map();

function share(one, other) {
  Object.assign(one, other);
  Object.assign(other, one);
}

app.get("/notes", (req, res) => {
  const left = tabs.get("left") || { title: req.query.title };
  share(left, req.query);
  res.json(left);
});
"#,
        true,
    ),
    (
        "shared_values.js",
        r#"
const tabs = new Map();

function share(one, other) {
  Object.assign(one, other);
  Object.assign(other, one);
}

app.get("/notes", (req, res) => {
  const left = tabs.get("left") || { title: req.query.title };
  share(left, { body: req.query.body });
  res.json(left);
});
"#,
        false,
    ),
    (
        "shared_spread.js",
        r#"
const tabs = new Map();

function share(one, other) {
  Object.assign(one, other);
  Object.assign(other, one);
}

function write(tab, fields) {
  share(tab, { body: "", ...fields });
}

app.get("/notes", (req, res) => {
  const left = tabs.get("left") || { title: req.query.title };
  write(left, req.query);
  res.json(left);
});
"#,
        true,
    ),
    (
        "shared_without_one.js",
        r#"
const tabs = new Map();

function share(one, other) {
  Object.assign(one, other);
  Object.assign(other, one);
}

app.get("/notes", (req, res) => {
  const left = tabs.get("left") || { title: req.query.title };
  const typed = { ...req.query };
  delete typed.owner;
  share(left, typed);
  res.json(left);
});
"#,
        true,
    ),
    (
        "shared_rest.js",
        r#"
const tabs = new Map();

function share(one, other) {
  Object.assign(one, other);
  Object.assign(other, one);
}

app.get("/notes", (req, res) => {
  const left = tabs.get("left") || { title: req.query.title };
  const { owner, ...typed } = req.query;
  share(left, typed);
  res.json({ left, owner });
});
"#,
        true,
    ),
    (
        "shared_computed_name.js",
        r#"
const tabs = new Map();

function share(one, other) {
  Object.assign(one, other);
  Object.assign(other, one);
}

app.get("/notes", (req, res) => {
  const left = tabs.get("left") || { title: req.query.title };
  share(left, { [req.query.field]: "typed" });
  share(left, { [req.query.field]: req.query.value });
  res.json(left);
});
"#,
        true,
    ),
    (
        "filled_by_a_helper.js",
        r#"
function fill(fields, query, times) {
  if (times > 1) fill(fields, query, times - 1);
  Object.assign(fields, query);
}

function add(fields) {
  return Note.create(fields);
}

app.get("/notes", async (req, res) => {
  const fields = { title: req.query.title };
  fill(fields, req.query, 2);
  res.json(await add(fields));
});
"#,
        true,
    ),
    (
        "filled_values_by_a_helper.js",
        r#"
function fill(fields, query, times) {
  if (times > 1) fill(fields, query, times - 1);
  Object.assign(fields, { title: query.title });
  fields.body = query.body;
}

function add(fields) {
  return Note.create(fields);
}

app.get("/notes", async (req, res) => {
  const fields = { owner: "guest" };
  fill(fields, req.query, 2);
  res.json(await add(fields));
});
"#,
        false,
    ),
    (
        "named_values_by_a_helper.js",
        r#"
function fill(fields, name, value) {
  fields[name] = value;
}

function add(fields) {
  return Note.create(fields);
}

app.get("/notes", async (req, res) => {
  const fields = { owner: "guest" };
  fill(fields, "title", req.query.title);
  res.json(await add(fields));
});
"#,
        false,
    ),
    // An object a function returned, filled afterwards.
    (
        "returned_then_filled.js",
        r#"
function start(title) {
  return { title, owner: "guest" };
}

app.get("/notes", async (req, res) => {
  const fields = start(req.query.title);
  Object.assign(fields, req.query);
  res.json(await Note.create(fields));
});
"#,
        true,
    ),
    (
        "returned_then_filled_by_a_helper.js",
        r#"
function start(title) {
  return { title, owner: "guest" };
}

function fill(fields, query) {
  Object.assign(fields, query);
}

app.get("/notes", async (req, res) => {
  const fields = start(req.query.title);
  fill(fields, req.query);
  res.json(await Note.create(fields));
});
"#,
        true,
    ),
    (
        "returned_then_filled_values.js",
        r#"
function start(title) {
  return { title, owner: "guest" };
}

app.get("/notes", async (req, res) => {
  const fields = start(req.query.title);
  Object.assign(fields, { body: req.query.body });
  res.json(await Note.create(fields));
});
"#,
        false,
    ),
    // An object of unknown origin the request has no part in, but for one field.
    (
        "loaded_then_filled.js",
        r#"
const store = require("./store");

app.get("/notes", async (req, res) => {
  const fields = await store.defaults();
  Object.assign(fields, req.query);
  res.json(await Note.create(fields));
});
"#,
        true,
    ),
    (
        "loaded_then_filled_values.js",
        r#"
const store = require("./store");

app.get("/notes", async (req, res) => {
  const fields = await store.defaults();
  fields.title = req.query.title;
  Object.assign(fields, { body: req.query.body });
  res.json(await Note.create(fields));
});
"#,
        false,
    ),
    (
        "loaded_by_a_value_of_the_request.js",
        r#"
const store = require("./store");

app.get("/notes", async (req, res) => {
  const fields = await store.read(req.query);
  fields.title = req.query.title;
  res.json(await Note.create(fields));
});
"#,
        true,
    ),
    // An object that another one holds counts as a whole: the holder may give it to code that
    // writes into it unseen, as a getter or a computed name does.
    (
        "held_then_filled.js",
        r#"
class Draft {
  constructor(title) {
    this.fields = { title };
  }

  save(values) {
    Object.assign(this.fields, values);
    return Note.create(this.fields); // here
  }
}

app.get("/notes", async (req, res) => {
  res.json(await new Draft(req.query.title).save(req.query));
});
"#,
        true,
    ),
    (
        "held_then_filled_elsewhere.js",
        r#"
class Draft {
  constructor(title) {
    this.fields = { title };
  }

  fill(values) {
    copy(this.fields, values);
    return this;
  }

  save() {
    return Note.create(this.fields); // here
  }
}

function copy(target, values) {
  Object.assign(target, values);
}

app.get("/notes", async (req, res) => {
  res.json(await new Draft(req.query.title).fill(req.query).save());
});
"#,
        true,
    ),
    (
        "held_behind_a_getter.js",
        r#"
class Draft {
  #fields;

  constructor(title) {
    this.#fields = { title };
  }

  get fields() {
    return this.#fields;
  }

  save() {
    return Note.create(this.#fields); // here
  }
}

app.get("/notes", async (req, res) => {
  const draft = new Draft(req.query.title);
  Object.assign(draft.fields, req.query);
  res.json(await draft.save());
});
"#,
        true,
    ),
    (
        "held_and_read_by_a_computed_name.js",
        r#"
class Draft {
  constructor(title) {
    this.fields = { title };
  }

  fill(part, values) {
    Object.assign(this[part], values);
  }

  save() {
    return Note.create(this.fields); // here
  }
}

app.get("/notes", async (req, res) => {
  const draft = new Draft(req.query.title);
  draft.fill("fields", req.query);
  res.json(await draft.save());
});
"#,
        true,
    ),
    (
        "held_and_named.js",
        r#"
class Draft {
  constructor(title) {
    this.fields = { title };
  }

  save() {
    this.fields.owner = "guest";
    return Note.create(this.fields); // here
  }
}

app.get("/notes", async (req, res) => {
  res.json(await new Draft(req.query.title).save());
});
"#,
        true,
    ),
    // So does one that was written into by name, once an object or a list holds it, or a library
    // call gets it with the query.
    (
        "boxed_then_filled.js",
        r#"
function start() {
  return { owner: "guest" };
}

app.get("/notes", async (req, res) => {
  const fields = start();
  fields.title = req.query.title;
  const box = { fields };
  Object.assign(box.fields, req.query);
  res.json(await Note.create(fields)); // here
});
"#,
        true,
    ),
    (
        "listed_then_filled.js",
        r#"
function start() {
  return { owner: "guest" };
}

app.get("/notes", async (req, res) => {
  const fields = start();
  fields.title = req.query.title;
  for (const each of [fields]) Object.assign(each, req.query);
  res.json(await Note.create(fields)); // here
});
"#,
        true,
    ),
    (
        "collected_then_filled.js",
        r#"
function start() {
  return { owner: "guest" };
}

const drafts = new Map();

app.get("/notes", async (req, res) => {
  const fields = start();
  fields.title = req.query.title;
  drafts.set(req.query.id, fields);
  Object.assign(drafts.get(req.query.id), req.query);
  res.json(await Note.create(fields)); // here
});
"#,
        true,
    ),
    (
        "filled_by_a_library.js",
        r#"
const { blend } = require("blender");

function start() {
  return { owner: "guest" };
}

app.get("/notes", async (req, res) => {
  const fields = start();
  fields.title = req.query.title;
  blend(fields, req.query);
  res.json(await Note.create(fields)); // here
});
"#,
        true,
    ),
    (
        "given_back_then_filled.js",
        r#"
function start() {
  return { owner: "guest" };
}

app.get("/notes", async (req, res) => {
  const fields = start();
  const named = Object.assign(fields, { title: req.query.title });
  Object.assign(named, req.query);
  res.json(await Note.create(fields)); // here
});
"#,
        true,
    ),
    // A literal that is only made for the answer holds nothing for the program.
    (
        "answered_values.js",
        r#"
function start() {
  return { owner: "guest" };
}

app.get("/notes", async (req, res) => {
  const fields = start();
  fields.title = req.query.title;
  await Note.create(fields);
  res.json({ fields });
});
"#,
        false,
    ),
];

/// The head every case of a MongoDB model starts with.
const MONGOOSE: &str = r#"const express = require("express");
const mongoose = require("mongoose");

const Note = mongoose.model("Note", new mongoose.Schema({ title: String, owner: String }));

const app = express();
"#;

const MONGOOSE_CASES: &[Case] = &[
    // The document of an update operator names the fields to write, wherever it is built.
    (
        "set_whole.js",
        r#"
app.get("/notes/:id", async (req, res) => {
  res.json(await Note.updateOne({ _id: req.params.id }, { $set: req.query }));
});
"#,
        true,
    ),
    (
        "set_values.js",
        r#"
app.get("/notes/:id", async (req, res) => {
  res.json(await Note.updateOne({ _id: req.params.id }, { $set: { title: req.query.title } }));
});
"#,
        false,
    ),
    (
        "set_by_a_helper.js",
        r#"
function changes(fields) {
  return { $set: fields, $inc: { version: 1 } };
}

app.get("/notes/:id", async (req, res) => {
  res.json(await Note.updateOne({ _id: req.params.id }, changes(req.query)));
});
"#,
        true,
    ),
    (
        "set_values_by_a_helper.js",
        r#"
function changes(fields) {
  return { $set: { title: fields.title }, $inc: { version: 1 } };
}

app.get("/notes/:id", async (req, res) => {
  res.json(await Note.updateOne({ _id: req.params.id }, changes(req.query)));
});
"#,
        false,
    ),
    (
        "set_later.js",
        r#"
function changes(fields) {
  const update = {};
  update.$set = fields;
  return update;
}

app.get("/notes/:id", async (req, res) => {
  res.json(await Note.findByIdAndUpdate(req.params.id, changes(req.query)));
});
"#,
        true,
    ),
    (
        "set_values_later.js",
        r#"
function changes(fields) {
  const update = {};
  update.$set = { title: fields.title };
  return update;
}

app.get("/notes/:id", async (req, res) => {
  res.json(await Note.findByIdAndUpdate(req.params.id, changes(req.query)));
});
"#,
        false,
    ),
    (
        "set_in_a_spread.js",
        r#"
function changes(fields) {
  return { $setOnInsert: { owner: "guest", ...fields } };
}

app.get("/notes/:id", async (req, res) => {
  const update = { $inc: { version: 1 }, ...changes(req.query) };
  res.json(await Note.updateOne({ _id: req.params.id }, update, { upsert: true }));
});
"#,
        true,
    ),
    (
        "set_values_in_a_spread.js",
        r#"
function changes(fields) {
  return { $setOnInsert: { owner: "guest", title: fields.title } };
}

app.get("/notes/:id", async (req, res) => {
  const update = { $inc: { version: 1 }, ...changes(req.query) };
  res.json(await Note.updateOne({ _id: req.params.id }, update, { upsert: true }));
});
"#,
        false,
    ),
];

/// The head every case of a client that takes the fields in an option starts with.
const PRISMA: &str = r#"const express = require("express");
const { PrismaClient } = require("@prisma/client");

const prisma = new PrismaClient();
const app = express();
"#;

const PRISMA_CASES: &[Case] = &[
    // The fields to write are those of the `data` the arguments hold.
    (
        "whole_data.js",
        r#"
function change(id, fields) {
  return { where: { id }, data: fields };
}

app.get("/notes/:id", async (req, res) => {
  res.json(await prisma.note.update(change(req.params.id, req.query)));
});
"#,
        true,
    ),
    (
        "data_values.js",
        r#"
function change(id, fields) {
  return { where: { id }, data: { title: fields.title } };
}

app.get("/notes/:id", async (req, res) => {
  res.json(await prisma.note.update(change(req.params.id, req.query)));
});
"#,
        false,
    ),
    (
        "data_in_a_spread.js",
        r#"
app.get("/notes/:id", async (req, res) => {
  const fields = { data: { ...req.query, owner: "guest" } };
  res.json(await prisma.note.update({ where: { id: req.params.id }, ...fields }));
});
"#,
        true,
    ),
    (
        "data_values_in_a_spread.js",
        r#"
app.get("/notes/:id", async (req, res) => {
  const fields = { data: { title: req.query.title, owner: "guest" } };
  res.json(await prisma.note.update({ where: { id: req.params.id }, ...fields }));
});
"#,
        false,
    ),
];

/// The cases of one application whose outcome is not the expected one.
fn unexpected(head: &str, cases: &[Case]) -> Vec<String> {
    let tree = Tree::new();
    for (file, code, _) in cases {
        tree.write(&format!("notes/{file}"), &format!("{head}{code}"));
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    let mut wrong = Vec::new();
    for (file, code, reported) in cases {
        let path = format!("notes/{file}");
        let text = format!("{head}{code}");
        let here = text.lines().position(|l| l.ends_with(" here"));
        let found = rows.iter().any(|(c, p, line, _)| {
            c == "mass-assignment" && *p == path && here.is_none_or(|i| i as u64 + 1 == *line)
        });
        if found != *reported {
            let what = if *reported { "missing" } else { "reported" };
            wrong.push(format!("{path}: {what}"));
        }
    }
    wrong
}

/// A helper two routes call, one with a field it names and one with the whole request.
const SHARED_HELPER: &str = r#"
def create(**fields):
    return Note(**fields)


@notes.route("/notes/quick")
def quick():
    return create(title=request.args["title"]).title


@notes.route("/notes")
def add():
    return create(**request.get_json()).title
"#;

#[test]
fn the_finding_starts_where_the_names_come_from() {
    let tree = Tree::new();
    tree.write("notes/shared.py", &format!("{PYTHON}{SHARED_HELPER}"));
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let sources: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["class"] == "mass-assignment")
        .map(|f| f["source"]["snippet"].as_str().unwrap())
        .collect();
    assert_eq!(sources, vec!["request.get_json()"]);
}

#[test]
fn only_names_a_request_chooses_count_in_python() {
    let wrong = unexpected(PYTHON, PYTHON_CASES);
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn only_names_a_request_chooses_count_in_javascript() {
    let wrong = unexpected(JAVASCRIPT, JAVASCRIPT_CASES);
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A helper that puts what stands on one tag onto another, with notes (`NOTES`), called with a tag
/// that the route makes and with one that is looked up by a value of the request.
const TAGS: &str = r#"import express from "express";
import wardrobe from "./wardrobe";

const app = express();
app.use(express.json());

function copyTag(tag: object, onto: object, notes: object) {
  Object.assign(onto, tag, notes);
}

app.post("/costumes", async (req, res) => {
  const spare = await wardrobe.tag("spare");
  copyTag({ size: req.body.size, owner: "house" }, spare, { size: "unknown" });
  res.json(spare);
});

app.put("/costumes/:id/double", async (req, res) => {
  const costume = await wardrobe.tag(req.params.id);
  const double = await wardrobe.tag("double");
  copyTag(costume, double, NOTES);
  res.json(double);
});
"#;

/// The tiers of the mass-assignment findings of [`TAGS`] with these notes.
fn tag_tiers(notes: &str) -> Vec<String> {
    tiers_in("wardrobe/routes.ts", &TAGS.replace("NOTES", notes))
}

/// The tiers of the mass-assignment findings in a tree of the one file `name`.
fn tiers_in(name: &str, text: &str) -> Vec<String> {
    let tree = Tree::new();
    tree.write(name, text);
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let mut tiers: Vec<String> = finding_rows(&report)
        .into_iter()
        .filter(|(class, ..)| class == "mass-assignment")
        .map(|(.., tier)| tier)
        .collect();
    tiers.sort();
    tiers
}

#[test]
fn an_object_that_is_copied_onto_another_brings_its_own_names() {
    // Whether the id chooses what is found under it is not known: that call is not resolved.
    // The fields the code names are no reason to list the write.
    assert_eq!(tag_tiers("{ size: \"large\" }"), ["plausible"]);
    assert_eq!(tag_tiers("{ size: req.body.size }"), ["plausible"]);
    for whole in [
        "req.body",
        "{ ...req.body }",
        "{ ...req.body, owner: undefined }",
        "{ [req.body.field]: req.body.value }",
    ] {
        let tiers = tag_tiers(whole);
        assert!(tiers.iter().any(|t| t == "candidate"), "{whole}: {tiers:?}");
    }
}

#[test]
fn only_names_a_request_chooses_count_at_a_field_of_the_argument() {
    let mut wrong = unexpected(MONGOOSE, MONGOOSE_CASES);
    wrong.extend(unexpected(PRISMA, PRISMA_CASES));
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// An object read from a store by an id of the request, changed by a statement (`WRITE`) and
/// then saved as a new record.
const LOADED: &str = r#"const express = require("express");
const mongoose = require("mongoose");
const store = require("./store");

const Note = mongoose.model("Note", new mongoose.Schema({ title: String, owner: String }));
const app = express();
app.use(express.json());

function rename(fields, title) {
  Object.assign(fields, { title });
}

app.post("/notes/:id/copies", async (req, res) => {
  const fields = store.read(req.params.id);
  WRITE
  res.json(await Note.create(fields));
});
"#;

#[test]
fn a_field_written_by_name_does_not_choose_the_names_of_what_was_loaded() {
    let tiers = |write: &str| tiers_in("notes/routes.js", &LOADED.replace("WRITE", write));
    // Only the id may choose names, by way of a call that is not resolved.
    for write in [
        "",
        "fields.title = req.body.title;",
        "rename(fields, req.body.title);",
        "Object.assign(fields, { title: req.body.title });",
    ] {
        assert_eq!(tiers(write), ["plausible"], "{write}");
    }
    for write in [
        "fields[req.body.name] = req.body.value;",
        "for (const name of Object.keys(req.body)) fields[name] = req.body[name];",
        "fields.title = req.body.title; Object.assign(fields, req.body);",
    ] {
        let tiers = tiers(write);
        assert!(tiers.iter().any(|t| t == "candidate"), "{write}: {tiers:?}");
    }
}

#[test]
fn a_long_chain_of_helpers_that_write_fields_by_name_chooses_no_names() {
    // More helpers than the walk has steps for: it must not end in a finding.
    let count = 300;
    let mut text = LOADED.replace("store.read(req.params.id)", "{ owner: \"guest\" }");
    for i in 0..count {
        let next = i + 1;
        text += &format!(
            "\nfunction fill{i}(fields, value) {{\n  fields.f{i} = value;\n  fill{next}(fields, value);\n}}\n"
        );
    }
    text += &format!("\nfunction fill{count}() {{}}\n");
    let text = text.replace("WRITE", "fill0(fields, req.body.title);");
    assert_eq!(tiers_in("notes/routes.js", &text), Vec::<String>::new());
}

/// A copy of a value (`COPIED`) with one field written by its name, saved as a new record.
const COPIED: &str = r#"const express = require("express");
const mongoose = require("mongoose");

const Note = mongoose.model("Note", new mongoose.Schema({ title: String, owner: String }));
const app = express();
app.use(express.json());

app.post("/notes", async (req, res) => {
  const fields = structuredClone(COPIED);
  fields.title = req.body.title;
  res.json(await Note.create(fields));
});
"#;

#[test]
fn a_deep_copy_has_the_names_of_what_it_copies() {
    let tiers = |copied: &str| tiers_in("notes/routes.js", &COPIED.replace("COPIED", copied));
    assert_eq!(tiers("req.body"), ["candidate"]);
    let named = "{ title: \"\", owner: req.body.owner }";
    assert_eq!(tiers(named), Vec::<String>::new());
}
