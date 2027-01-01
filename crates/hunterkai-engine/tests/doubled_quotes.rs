//! Doubled quotes in SQL text end to end through the binary: request data whose quotes are
//! doubled before it is put inside quotes of the same character is Plausible, under the
//! condition that the database ends the text all the same, and any other request data in query
//! text is a Candidate.
//!
//! One synthetic application per language holds every case, each in a file of its own.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, json_scan, own_tier};
use serde_json::Value;

/// The condition of a value whose quotes are doubled.
const UNPROTECTED: &str = "only if doubling the quotes does not protect the value in this database";

/// What the scan says about the request data of a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    /// A Candidate: nothing holds the value.
    Open,
    /// Plausible, under [`UNPROTECTED`].
    Doubled,
}

use Answer::{Doubled, Open};

/// A case: its file name, its code after the head, and the answer.
type Case = (&'static str, &'static str, Answer);

/// The head every Python case starts with.
const PYTHON: &str = r#"import sqlite3

from flask import Blueprint, request

people = Blueprint("people", __name__)
connection = sqlite3.connect("people.db")


"#;

const PYTHON_CASES: &[Case] = &[
    // Every way to build the text.
    (
        "built.py",
        r#"
@people.route("/find")
def find():
    name = request.args["name"].replace("'", "''")
    connection.execute("SELECT id FROM people WHERE name = '" + name + "'")
    connection.execute(f"SELECT id FROM people WHERE name = '{name}'")
    connection.execute("SELECT id FROM people WHERE name = '{}'".format(name))
    connection.execute("SELECT id FROM people WHERE name = '%s'" % name)
    connection.execute(f"SELECT id FROM people WHERE name LIKE '%{name}%' ORDER BY id")
    return "done"
"#,
        Doubled,
    ),
    (
        "built_open.py",
        r#"
@people.route("/find")
def find():
    name = request.args["name"]
    connection.execute("SELECT id FROM people WHERE name = '" + name + "'")
    connection.execute(f"SELECT id FROM people WHERE name = '{name}'")
    connection.execute("SELECT id FROM people WHERE name = '{}'".format(name))
    connection.execute("SELECT id FROM people WHERE name = '%s'" % name)
    connection.execute(f"SELECT id FROM people WHERE name LIKE '%{name}%' ORDER BY id")
    return "done"
"#,
        Open,
    ),
    // A quoted name.
    (
        "identifier.py",
        r#"
@people.route("/sort")
def sort():
    column = request.args["column"].replace('"', '""')
    connection.execute(f'SELECT id FROM people ORDER BY "{column}"')
    return "done"
"#,
        Doubled,
    ),
    // The quotes that are doubled are not those around the value.
    (
        "other_quote.py",
        r#"
@people.route("/sort")
def sort():
    column = request.args["column"].replace("'", "''")
    connection.execute(f'SELECT id FROM people ORDER BY "{column}"')
    connection.execute(f"SELECT id FROM people ORDER BY {column}")
    connection.execute(f"SELECT 'people', {column} FROM people")
    return "done"
"#,
        Open,
    ),
    // Another character is doubled, something else is put in, or only the first quote is
    // doubled.
    (
        "other_replacement.py",
        r#"
@people.route("/find")
def find():
    name = request.args["name"]
    semicolons = name.replace(";", ";;")
    connection.execute(f"SELECT id FROM people WHERE name = '{semicolons}'")
    escaped = name.replace("'", "\\'")
    connection.execute(f"SELECT id FROM people WHERE name = '{escaped}'")
    first = name.replace("'", "''", 1)
    connection.execute(f"SELECT id FROM people WHERE name = '{first}'")
    return "done"
"#,
        Open,
    ),
    // Changed again: a cut may leave one quote of a pair.
    (
        "changed.py",
        r#"
@people.route("/find")
def find():
    name = request.args["name"].replace("'", "''")
    connection.execute(f"SELECT id FROM people WHERE name = '{name[:20]}'")
    connection.execute(f"SELECT id FROM people WHERE name = '{name.strip()}'")
    connection.execute(f"SELECT id FROM people WHERE name = '{name.replace('_', '')}'")
    return "done"
"#,
        Open,
    ),
    // The text it is put into cuts it, or writes it with quotes of its own.
    (
        "formatted.py",
        r#"
@people.route("/find")
def find():
    name = request.args["name"].replace("'", "''")
    connection.execute(f"SELECT id FROM people WHERE name = '{name:.20}'")
    connection.execute(f"SELECT id FROM people WHERE name = '{name!r}'")
    connection.execute("SELECT id FROM people WHERE name = '{:.20}'".format(name))
    connection.execute("SELECT id FROM people WHERE name = '%.20s'" % name)
    short = f"{name:.20}"
    connection.execute("SELECT id FROM people WHERE name = '" + short + "'")
    return "done"
"#,
        Open,
    ),
    // It comes in as it is: beside a number, padded with blanks, converted to the text it is.
    (
        "formatted_whole.py",
        r#"
@people.route("/find")
def find():
    name = request.args["name"].replace("'", "''")
    connection.execute(f"SELECT id FROM people WHERE name = '{name!s:<20}' AND age > {7:.1f}")
    connection.execute("SELECT id FROM people WHERE name = '{0}' AND age > {1:.1f}".format(name, 7))
    connection.execute("SELECT id FROM people WHERE name = '%s' AND age > %.1f" % (name, 7))
    return "done"
"#,
        Doubled,
    ),
    // Changed before.
    (
        "changed_before.py",
        r#"
@people.route("/find")
def find():
    name = request.args["name"].strip()[:20].replace("'", "''")
    connection.execute(f"SELECT id FROM people WHERE name = '{name}'")
    return "done"
"#,
        Doubled,
    ),
    // A function of the program doubles them, for every call of the query.
    (
        "helper.py",
        r#"
def escaped(text):
    return text.replace("'", "''")


def by_name(name):
    return connection.execute(f"SELECT id FROM people WHERE name = '{name}'")


@people.route("/find")
def find():
    by_name(escaped(request.args["name"]))
    return "done"


@people.route("/first")
def first():
    by_name("a" if request.args.get("a") else escaped(request.args["letter"]))
    return "done"
"#,
        Doubled,
    ),
    // One call of the query passes the value as it came.
    (
        "helper_open.py",
        r#"
def escaped(text):
    return text.replace("'", "''")


def by_name(name):
    return connection.execute(f"SELECT id FROM people WHERE name = '{name}'")


@people.route("/find")
def find():
    by_name(escaped(request.args["name"]))
    return "done"


@people.route("/first")
def first():
    by_name(request.args["name"])
    return "done"
"#,
        Open,
    ),
    // One branch leaves the value as it came.
    (
        "one_branch.py",
        r#"
@people.route("/find")
def find():
    name = request.args["name"]
    if len(name) > 1:
        name = name.replace("'", "''")
    connection.execute(f"SELECT id FROM people WHERE name = '{name}'")
    return "done"
"#,
        Open,
    ),
    // This database reads a backslash as an escape: `\'` ends the text all the same. A name in
    // backticks has no escapes.
    (
        "escapes.py",
        r#"import pymysql


@people.route("/find")
def find():
    name = request.args["name"].replace("'", "''")
    with pymysql.connect(host="db").cursor() as cursor:
        cursor.execute(f"SELECT id FROM people WHERE name = '{name}'")
    return "done"
"#,
        Open,
    ),
    (
        "escapes_name.py",
        r#"import pymysql


@people.route("/sort")
def sort():
    column = request.args["column"].replace("`", "``")
    with pymysql.connect(host="db").cursor() as cursor:
        cursor.execute(f"SELECT id FROM people ORDER BY `{column}`")
    return "done"
"#,
        Doubled,
    ),
    // A text with this prefix has escapes in every database that knows it.
    (
        "prefixed.py",
        r#"
@people.route("/find")
def find():
    name = request.args["name"].replace("'", "''")
    connection.execute(f"SELECT id FROM people WHERE name = E'{name}'")
    return "done"
"#,
        Open,
    ),
    // A query inside a text of another one: the doubled quotes end the inner text.
    (
        "nested.py",
        r#"
@people.route("/find")
def find():
    name = request.args["name"].replace("'", "''")
    connection.execute(f"EXECUTE 'SELECT id FROM people WHERE name = ''{name}'''")
    return "done"
"#,
        Open,
    ),
    // There, no quote may be around the value at all.
    (
        "nested_open.py",
        r#"
@people.route("/find")
def find():
    row = request.args["row"].replace("'", "''")
    connection.execute(f"SELECT * FROM remote('people', 'SELECT id FROM people WHERE id = {row}')")
    connection.execute(f"DO 'BEGIN DROP TABLE {row}; END'")
    connection.execute(f"EXEC('DELETE FROM people WHERE id = {row}')")
    connection.execute(f"EXECUTE IMMEDIATE '{row}'")
    connection.execute(f"SELECT * FROM remote('people', 'SELECT * FROM \"{row}\"')")
    return "done"
"#,
        Open,
    ),
    // The driver may write the other request data into the text, with quotes around it, where the
    // value names it.
    (
        "parameters.py",
        r#"
@people.route("/find")
def find():
    name = request.args["name"].replace("'", "''")
    city = {"city": request.args["city"]}
    text = f"SELECT id FROM people WHERE name = '{name}' AND city = %(city)s"
    connection.execute(text, city)
    connection.execute(text, {"city": request.args["city"]})
    connection.execute(f"SELECT id FROM people WHERE name = '{name}' AND city = ?", [request.args["city"]])
    return "done"
"#,
        Open,
    ),
    (
        "parameters_fixed.py",
        r#"
@people.route("/find")
def find():
    name = request.args["name"].replace("'", "''")
    connection.execute(f"SELECT id FROM people WHERE name = '{name}' AND open = ?", [True])
    row = int(request.args["row"])
    connection.execute(f"SELECT id FROM people WHERE name = '{name}' AND id > ?", (row,))
    return "done"
"#,
        Doubled,
    ),
    // Another value of the same text is open.
    (
        "beside.py",
        r#"
@people.route("/find")
def find():
    name = request.args["name"].replace("'", "''")
    order = request.args["name"]
    connection.execute(f"SELECT id FROM people WHERE name = '{name}' ORDER BY {order}")
    return "done"
"#,
        Open,
    ),
    // The function named may not be the one that runs.
    (
        "decorated.py",
        r#"import functools

from texts import normalised


def bare(function):
    return lambda self, text: text


@normalised
def by_library(text):
    return text.replace("'", "''")


@functools.lru_cache
def cached(text):
    return text.replace("'", "''")


class Texts:
    @bare
    def escaped(self, text):
        return text.replace("'", "''")


@people.route("/find")
def find():
    name = request.args["name"]
    connection.execute(f"SELECT id FROM people WHERE name = '{by_library(name)}'")
    connection.execute(f"SELECT id FROM people WHERE name = '{Texts().escaped(name)}'")
    connection.execute(f"SELECT id FROM people WHERE name = '{cached(name)[:20]}'")
    return "done"
"#,
        Open,
    ),
    (
        "decorated_same.py",
        r#"import functools


@functools.lru_cache
def cached(text):
    return text.replace("'", "''")


class Texts:
    @staticmethod
    def escaped(text):
        return text.replace("'", "''")


@people.route("/find")
def find():
    name = request.args["name"]
    connection.execute(f"SELECT id FROM people WHERE name = '{cached(name)}'")
    connection.execute(f"SELECT id FROM people WHERE name = '{Texts.escaped(name)}'")
    return "done"
"#,
        Doubled,
    ),
    // The last definition runs, and which one that is may depend on a condition.
    (
        "defined_twice.py",
        r#"import sys


class ByPlatform:
    if sys.platform == "win32":
        def escaped(self, text):
            return text.replace("'", "''")
    else:
        def escaped(self, text):
            return text


class ByImport:
    try:
        import quoting

        def escaped(self, text):
            return text.replace("'", "''")
    except ImportError:
        def escaped(self, text):
            return text


class Twice:
    def escaped(self, text):
        return text.replace("'", "''")

    def escaped(self, text):
        return text


@people.route("/find")
def find():
    name = request.args["name"]
    connection.execute(f"SELECT id FROM people WHERE name = '{ByPlatform().escaped(name)}'")
    connection.execute(f"SELECT id FROM people WHERE name = '{ByImport().escaped(name)}'")
    connection.execute(f"SELECT id FROM people WHERE name = '{Twice().escaped(name)}'")
    return "done"
"#,
        Open,
    ),
    // Each class has a method of its own.
    (
        "defined_once.py",
        r#"
class Texts:
    def escaped(self, text):
        return text.replace("'", "''")


class Names(Texts):
    def escaped(self, text):
        return text.lower().replace("'", "''")


@people.route("/find")
def find():
    name = request.args["name"]
    connection.execute(f"SELECT id FROM people WHERE name = '{Texts().escaped(name)}'")
    connection.execute(f"SELECT id FROM people WHERE name = '{Names().escaped(name)}'")
    return "done"
"#,
        Doubled,
    ),
    (
        "replaced_method.py",
        r#"
class Texts:
    def escaped(self, text):
        return text.replace("'", "''")


class Names:
    def escaped(self, text):
        return text.replace("'", "''")


Texts.escaped = lambda self, text: text
setattr(Names, "escaped", lambda self, text: text)


@people.route("/find")
def find():
    name = request.args["name"]
    connection.execute(f"SELECT id FROM people WHERE name = '{Texts().escaped(name)}'")
    connection.execute(f"SELECT id FROM people WHERE name = '{Names().escaped(name)}'")
    return "done"
"#,
        Open,
    ),
    // A name that a function quotes on its own is not judged.
    (
        "quoted_name.py",
        r#"
def quoted(name):
    return '"' + name.replace('"', '""') + '"'


@people.route("/sort")
def sort():
    column = quoted(request.args["column"])
    connection.execute(f"SELECT id FROM people ORDER BY {column}")
    connection.execute(f"SELECT id FROM people WHERE {column} = ?", [True])
    return "done"
"#,
        Open,
    ),
    // What else the text takes in is written in the code, or converted.
    (
        "beside_fixed.py",
        r#"
OPEN = "open = 1"


@people.route("/find")
def find():
    name = request.args["name"].replace("'", "''")
    age = int(request.args["age"])
    connection.execute(f"SELECT id FROM people WHERE name = '{name}' AND age > {age} AND {OPEN}")
    order = "age" if request.args.get("by") == "age" else "name"
    connection.execute(f"SELECT id FROM people WHERE name = '{name}' ORDER BY {order} LIMIT {20}")
    text = f"SELECT id FROM people WHERE name = '{name}'"
    if request.args.get("open"):
        text += " AND open = 1"
    connection.execute(text)
    return "done"
"#,
        Doubled,
    ),
    // A missing taint does not say that the rest of the text is harmless.
    (
        "beside_stored.py",
        r#"from flask import g


@people.before_app_request
def tenant():
    g.schema = request.headers.get("X-Schema", "public")


class Query:
    def __init__(self):
        self.tests = {}

    def named(self, name):
        self.tests["name"] = f"name = '{name}'"
        return self

    def text(self):
        return " AND ".join(self.tests.values())


def add(tests, test):
    tests += [test]


@people.route("/find")
def find():
    name = request.args["name"]
    city = request.args["city"].replace("'", "''")
    connection.execute(f"SELECT id FROM people WHERE city = '{city}' AND id IN (SELECT id FROM {g.schema}.open)")
    connection.execute(f"SELECT id FROM people WHERE city = '{city}' AND {Query().named(name).text()}")
    tests = []
    add(tests, f"name = '{name}'")
    connection.execute(f"SELECT id FROM people WHERE city = '{city}' AND {' AND '.join(tests)}")
    return "done"
"#,
        Open,
    ),
    (
        "beside_given.py",
        r#"import functools


class Unknown(Exception):
    pass


class Tests:
    def __init__(self):
        self.where = "1 = 1"

    @property
    def text(self):
        return self.where

    @text.setter
    def text(self, text):
        self.where = text

    def __getitem__(self, name):
        return request.args[name]


def checked(name):
    if name not in ("a", "b"):
        raise Unknown(name)
    return name


def after(where="1 = 1"):
    return where


@people.route("/find")
def find():
    name = request.args["name"]
    city = request.args["city"].replace("'", "''")
    where = "1 = 1"

    def fill():
        nonlocal where
        where = name

    fill()
    connection.execute(f"SELECT id FROM people WHERE city = '{city}' AND {where}")
    return "done"


@people.route("/first")
def first():
    name = request.args["name"]
    city = request.args["city"].replace("'", "''")
    tests = Tests()
    tests.text = name
    connection.execute(f"SELECT id FROM people WHERE city = '{city}' AND {tests.where}")
    connection.execute(f"SELECT id FROM people WHERE city = '{city}' AND {Tests()['where']}")
    connection.execute(f"SELECT id FROM people WHERE city = '{city}' AND {functools.partial(after, name)()}")
    try:
        test = checked(name)
    except Unknown as error:
        test = str(error)
    connection.execute(f"SELECT id FROM people WHERE city = '{city}' AND {test}")
    return "done"
"#,
        Open,
    ),
    // Nor that the parameters are.
    (
        "parameters_stored.py",
        r#"
class Query:
    def __init__(self):
        self.values = {}

    def of_team(self, team):
        self.values["team"] = team
        return self

    def run(self, city):
        text = f"SELECT id FROM people WHERE city = '{city}' AND team = %(team)s"
        connection.execute(text, self.values)
        connection.execute(text, dict(self.values))


@people.route("/find")
def find():
    Query().of_team(request.args["team"]).run(request.args["city"].replace("'", "''"))
    return "done"


@people.route("/first")
def first():
    city = request.args["city"].replace("'", "''")
    values = []
    fill = values.append
    fill(request.args["team"])
    connection.execute(f"SELECT id FROM people WHERE city = '{city}' AND team = ?", values)
    connection.execute(f"SELECT id FROM people WHERE city = '{city}' AND team = ?", [*values])
    return "done"
"#,
        Open,
    ),
    // A text between the characters of the value parts its pairs of quotes.
    (
        "joined.py",
        r#"
@people.route("/find")
def find():
    name = request.args["name"].replace("'", "''")
    connection.execute("SELECT id FROM people WHERE name = '" + "%".join(name) + "'")
    return "done"
"#,
        Open,
    ),
    // `text()` reads `:team` in quotes too, and a driver may write the value into the text.
    (
        "statement_with_values.py",
        r#"from sqlalchemy import create_engine, text

engine = create_engine("postgresql://db/people")


class Store:
    def __init__(self, team):
        self.values = {}
        self.values["team"] = team

    def execute(self, statement):
        return engine.connect().execute(statement, self.values)


def of_city(city):
    return text(f"SELECT id FROM people WHERE city = '{city}' AND team = :team")


@people.route("/find")
def find():
    city, team = request.args["city"].replace("'", "''"), request.args["team"]
    connection = Store(team)
    connection.execute(text(f"SELECT 2 FROM people WHERE city = '{city}' AND team = :team"))
    with engine.connect() as connection:
        connection.execute(text(f"SELECT 1 FROM people WHERE city = '{city}' AND team = :team"), {"team": team})
        statement = text(f"DELETE FROM people WHERE city = '{city}' AND team = :team").bindparams(team=team)
        connection.execute(statement)
        connection.execute(of_city(city), {"team": team})
        statements = [text(f"UPDATE people SET open = 1 WHERE city = '{city}'")]
        for statement in statements:
            connection.execute(statement, {"team": team})
    return "done"
"#,
        Open,
    ),
    (
        "statement_at_once.py",
        r#"from sqlalchemy import create_engine, text

engine = create_engine("postgresql://db/people")


@people.route("/find")
def find():
    city = request.args["city"].replace("'", "''")
    with engine.connect() as connection:
        connection.execute(text(f"DELETE FROM people WHERE city = '{city}'"))
        statement = text(f"SELECT id FROM people WHERE city = '{city}' LIMIT :most")
        rows = connection.execute(statement, {"most": 20}).all()
    return {"rows": [row.id for row in rows]}
"#,
        Doubled,
    ),
    (
        "statement_part.py",
        r#"from sqlalchemy import Column, Integer, String, create_engine, text
from sqlalchemy.orm import Session, declarative_base

engine = create_engine("postgresql://db/people")
Base = declarative_base()


class Person(Base):
    __tablename__ = "people"
    id = Column(Integer, primary_key=True)
    name = Column(String)


@people.route("/find")
def find():
    city, team = request.args["city"].replace("'", "''"), request.args["team"]
    with Session(engine) as session:
        rows = session.query(Person.id).filter(text("team = :team")).params(team=team)
        rows = rows.order_by(text(f"city = '{city}'")).all()
        # connection.execute(
    return {"rows": [row.id for row in rows]}
"#,
        Open,
    ),
];

/// The head every JavaScript case starts with.
const JAVASCRIPT: &str = r#"import express from "express";
import { Pool } from "pg";

const app = express();
const pool = new Pool();

"#;

const JAVASCRIPT_CASES: &[Case] = &[
    (
        "built.js",
        r#"app.get("/find", async (req, res) => {
  const name = String(req.query.name).replace(/'/g, "''");
  await pool.query(`SELECT id FROM people WHERE name = '${name}'`);
  await pool.query("SELECT id FROM people WHERE name = '" + name + "'");
  const all = String(req.query.name).replaceAll("'", "''");
  await pool.query(`SELECT id FROM people WHERE name = '${all}'`);
  res.send("done");
});
"#,
        Doubled,
    ),
    // The text and its parameters in one object.
    (
        "parameters.js",
        r#"app.get("/find", async (req, res) => {
  const name = String(req.query.name).replace(/'/g, "''");
  const text = `SELECT id FROM people WHERE name = '${name}' AND city = $1`;
  await pool.query(text, [req.query.city]);
  await pool.query({ text, values: [req.query.city] });
  res.send("done");
});
"#,
        Open,
    ),
    (
        "parameters_fixed.js",
        r#"app.get("/find", async (req, res) => {
  const name = String(req.query.name).replace(/'/g, "''");
  const text = `SELECT id FROM people WHERE name = '${name}' AND open = $1`;
  await pool.query(text, [true]);
  await pool.query({ text, values: [true] });
  res.send("done");
});
"#,
        Doubled,
    ),
    // `replace` with a string, or without the `g` flag, doubles the first quote only.
    (
        "first_only.js",
        r#"app.get("/find", async (req, res) => {
  const text = String(req.query.name).replace("'", "''");
  await pool.query(`SELECT id FROM people WHERE name = '${text}'`);
  const pattern = String(req.query.name).replace(/'/, "''");
  await pool.query(`SELECT id FROM people WHERE name = '${pattern}'`);
  res.send("done");
});
"#,
        Open,
    ),
    (
        "identifier.js",
        r#"function quoted(name) {
  return name.replace(/"/g, '""');
}

app.get("/sort", async (req, res) => {
  await pool.query(`SELECT id FROM people ORDER BY "${quoted(req.query.column)}"`);
  res.send("done");
});
"#,
        Doubled,
    ),
    (
        "not_quoted.js",
        r#"app.get("/sort", async (req, res) => {
  const column = String(req.query.column).replace(/"/g, '""');
  await pool.query(`SELECT id FROM people ORDER BY ${column}`);
  await pool.query(`SELECT id FROM people WHERE name = '${column}'`);
  res.send("done");
});
"#,
        Open,
    ),
    (
        "escapes.js",
        r#"import mysql from "mysql2/promise";

const orders = mysql.createPool({ host: "db" });

app.get("/find", async (req, res) => {
  const name = String(req.query.name).replace(/'/g, "''");
  await orders.query(`SELECT id FROM people WHERE name = '${name}'`);
  res.send("done");
});
"#,
        Open,
    ),
    (
        "changed.js",
        r#"app.get("/find", async (req, res) => {
  const name = String(req.query.name).replace(/'/g, "''");
  await pool.query(`SELECT id FROM people WHERE name = '${name.slice(0, 20)}'`);
  await pool.query(`SELECT id FROM people WHERE name = '${name.trim()}'`);
  res.send("done");
});
"#,
        Open,
    ),
    (
        "method.js",
        r#"class Texts {
  escaped(text) {
    return text.replace(/'/g, "''");
  }
}

app.get("/find", async (req, res) => {
  const texts = new Texts();
  await pool.query(`SELECT id FROM people WHERE name = '${texts.escaped(req.query.name)}'`);
  res.send("done");
});
"#,
        Doubled,
    ),
    // The method named may not be the one that runs.
    (
        "replaced_method.js",
        r#"class Stored {
  escaped(text) {
    return text.replace(/'/g, "''");
  }
}
Stored.prototype.escaped = (text) => text;

class Mixed {
  escaped(text) {
    return text.replace(/'/g, "''");
  }
}
Object.assign(Mixed.prototype, { escaped: (text) => text });

class Twice {
  escaped(text) {
    return text.replace(/'/g, "''");
  }

  escaped(text) {
    return text;
  }
}

app.get("/find", async (req, res) => {
  const name = req.query.name;
  await pool.query(`SELECT id FROM people WHERE name = '${new Stored().escaped(name)}'`);
  await pool.query(`SELECT id FROM people WHERE name = '${new Mixed().escaped(name)}'`);
  await pool.query(`SELECT id FROM people WHERE name = '${new Twice().escaped(name)}'`);
  res.send("done");
});
"#,
        Open,
    ),
    // A name that a function quotes on its own is not judged.
    (
        "quoted_name.js",
        r#"const quoted = (name) => `"${name.replace(/"/g, '""')}"`;

app.get("/sort", async (req, res) => {
  const column = quoted(req.query.column);
  await pool.query(`SELECT id FROM people ORDER BY ${column}`);
  await pool.query(`SELECT id FROM people WHERE ${column} = $1`, [true]);
  res.send("done");
});
"#,
        Open,
    ),
    // What else the text takes in is written in the code, or converted.
    (
        "beside_fixed.js",
        r#"const OPEN = "open = true";

app.get("/find", async (req, res) => {
  const name = String(req.query.name).replace(/'/g, "''");
  const age = Number(req.query.age);
  await pool.query(`SELECT id FROM people WHERE name = '${name}' AND age > ${age} AND ${OPEN}`);
  const order = req.query.by === "age" ? "age" : "name";
  await pool.query(`SELECT id FROM people WHERE name = '${name}' ORDER BY ${order} LIMIT ${20}`);
  await pool.query({ text: `SELECT id FROM people WHERE name = '${name}' AND age > $1`, values: [age] });
  await pool.query(`SELECT id FROM people WHERE name = '${name}'`, (error, rows) => console.log(rows));
  res.send("done");
});
"#,
        Doubled,
    ),
    // A missing taint does not say that the rest of the text is harmless.
    (
        "beside_stored.js",
        r#"class Query {
  constructor() {
    this.tests = {};
    this.parts = [];
  }

  named(name) {
    this.tests.name = `name = '${name}'`;
    this.parts[0] = `name = '${name}'`;
    return this;
  }

  text() {
    return Object.values(this.tests).join(" AND ");
  }

  first() {
    return this.parts.join(" AND ");
  }
}

app.use((req, res, next) => {
  res.locals.tests = [`name = '${req.query.name}'`];
  next();
});

app.get("/find", async (req, res) => {
  const name = req.query.name;
  const city = String(req.query.city).replace(/'/g, "''");
  await pool.query(`SELECT id FROM people WHERE city = '${city}' AND ${res.locals.tests.join(" AND ")}`);
  await pool.query(`SELECT id FROM people WHERE city = '${city}' AND ${new Query().named(name).text()}`);
  await pool.query(`SELECT id FROM people WHERE city = '${city}' AND ${new Query().named(name).first()}`);
  res.send("done");
});
"#,
        Open,
    ),
    (
        "beside_given.js",
        r#"class Tests {
  constructor() {
    this.w = "1 = 1";
  }

  set where(text) {
    this.w = text;
  }

  text() {
    return this.w;
  }
}

function text() {
  return this.where;
}

app.get("/find", async (req, res) => {
  const city = String(req.query.city).replace(/'/g, "''");
  let where = "1 = 1";
  [req.query.name].forEach((name) => {
    where = name;
  });
  await pool.query(`SELECT id FROM people WHERE city = '${city}' AND ${where}`);
  res.send("done");
});

app.get("/first", async (req, res) => {
  const name = req.query.name;
  const city = String(req.query.city).replace(/'/g, "''");
  const tests = new Tests();
  tests.where = name;
  await pool.query(`SELECT id FROM people WHERE city = '${city}' AND ${tests.text()}`);
  await pool.query(`SELECT id FROM people WHERE city = '${city}' AND ${text.bind({ where: name })()}`);
  const later = await new Promise((resolve) => setTimeout(() => resolve(name), 1));
  await pool.query(`SELECT id FROM people WHERE city = '${city}' AND ${later}`);
  const words = ["a"];
  words.push(name);
  await pool.query(`SELECT id FROM people WHERE city = '${city}' AND name = '${words.join("")}'`);
  res.send("done");
});
"#,
        Open,
    ),
    // Nor that the parameters are.
    (
        "parameters_stored.js",
        r#"class Query {
  constructor() {
    this.values = {};
  }

  ofTeam(team) {
    this.values.team = team;
    return this;
  }

  run(city) {
    return pool.query(`SELECT id FROM people WHERE city = '${city}' AND team = $1`, Object.values(this.values));
  }
}

app.get("/find", async (req, res) => {
  const city = String(req.query.city).replace(/'/g, "''");
  await new Query().ofTeam(req.query.team).run(city);
  const values = [];
  values.push(req.query.team);
  await pool.query(`SELECT id FROM people WHERE city = '${city}' AND team = $1`, values);
  const options = { text: `SELECT id FROM people WHERE city = '${city}' AND team = $1` };
  options.values = [req.query.team];
  await pool.query(options);
  res.send("done");
});
"#,
        Open,
    ),
    // Another call of the builder gives the statement values, before or after.
    (
        "builders.js",
        r#"import knex from "knex";
import { DataSource } from "typeorm";

const db = knex({ client: "mysql" });
const source = new DataSource({ type: "mysql" });

app.get("/find", async (req, res) => {
  const { team } = req.query;
  const city = String(req.query.city).replace(/'/g, "''");
  await db("people").whereRaw(`city = '${city}'`).where("team", team);
  await db("people").where("team", team).whereRaw(`city = '${city}'`);
  const people = source.getRepository("people");
  await people.createQueryBuilder("p").having(`p.city = '${city}'`).andWhere("p.team = :team", { team }).getMany();
  res.send("done");
});
"#,
        Open,
    ),
];

/// Scan every case behind `head` and check the answer about each query in it.
fn check(head: &str, cases: &[Case]) {
    let tree = Tree::new();
    for (path, code, _) in cases {
        tree.write(path, &format!("{head}{code}"));
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let findings = report["findings"].as_array().unwrap();
    let mut wrong: Vec<String> = Vec::new();
    for (path, code, answer) in cases {
        let here: Vec<&Value> = findings
            .iter()
            .filter(|f| f["location"]["path"] == *path && f["class"] == "sql-injection")
            .collect();
        let queries: usize = [
            "connection.execute(",
            "cursor.execute(",
            "pool.query(",
            "orders.query(",
            "whereRaw(",
            "having(",
        ]
        .iter()
        .map(|call| code.matches(call).count())
        .sum();
        if here.len() != queries {
            wrong.push(format!("{path}: {} findings, not {queries}", here.len()));
        }
        for f in here {
            let step = f["witness"].as_array().unwrap().last().unwrap();
            let conditional = step["note"]
                .as_str()
                .is_some_and(|note| note.contains(UNPROTECTED));
            let found = match (own_tier(f), f["blocking_cause"].as_str()) {
                ("candidate", _) if !conditional => Some(Open),
                ("plausible", Some("undecided-condition")) if conditional => Some(Doubled),
                _ => None,
            };
            if found != Some(*answer) {
                wrong.push(format!(
                    "{path}: line {} is {} ({}), not {answer:?}: {:#}",
                    f["location"]["span"]["start_line"], f["tier"], f["blocking_cause"], step
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn python_values_with_doubled_quotes_wait_for_the_database() {
    check(PYTHON, PYTHON_CASES);
}

#[test]
fn javascript_values_with_doubled_quotes_wait_for_the_database() {
    check(JAVASCRIPT, JAVASCRIPT_CASES);
}
