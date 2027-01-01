//! Operators in database queries end to end through the binary: an operator is an object, so a
//! value of a request injects one only where the program gets an object for the text it expects,
//! or where the client chooses a name in the query. Headers, addresses, route parameters, values
//! checked against the type `str` and texts the program builds are texts. Text the code parses is
//! not. In a pattern a text chooses what the query finds, unless the program escaped it.
//!
//! One synthetic application holds every case, each in a file of its own, and one scan reports
//! them all.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, finding_rows, json_scan};

/// A file, the statements of a handler, and the tier of the finding there, if there is one.
type Case = (&'static str, &'static str, Option<&'static str>);

const EXPRESS: &[Case] = &[
    // What a request holds.
    (
        "header",
        r#"rooms.find({ code: req.get("X-Code") });"#,
        None,
    ),
    (
        "header_by_name",
        r#"rooms.find({ code: req.headers["x-code"] });"#,
        None,
    ),
    (
        "header_kept",
        r#"const { headers } = req; const code = headers["x-code"]; rooms.find({ code });"#,
        None,
    ),
    ("address", "rooms.find({ path: req.originalUrl });", None),
    (
        "route_parameter",
        "rooms.find({ code: req.params.code });",
        None,
    ),
    (
        "query_parameter",
        "rooms.find({ code: req.query.code });",
        Some("candidate"),
    ),
    (
        "body_value",
        "rooms.find({ code: req.body.code });",
        Some("candidate"),
    ),
    (
        "json_cookie",
        "rooms.find({ code: req.cookies.code });",
        Some("candidate"),
    ),
    // The names of the headers are the client's too.
    (
        "headers_as_filter",
        "rooms.find({ ...req.headers });",
        Some("candidate"),
    ),
    // Texts the program builds.
    (
        "template_literal",
        "rooms.find({ path: `/rooms/${req.body.path}` });",
        None,
    ),
    (
        "concatenation",
        r#"rooms.find({ path: "/rooms/" + req.body.path });"#,
        None,
    ),
    (
        "methods_of_a_string",
        r#"rooms.find({ code: req.body.code.trim().toLowerCase().replace("-", "") });"#,
        None,
    ),
    (
        "built_and_not",
        r#"rooms.find({ path: "/rooms/" + req.body.path, code: req.body.code });"#,
        Some("candidate"),
    ),
    // Text the code makes an object of.
    (
        "parsed_header",
        r#"rooms.find(JSON.parse(req.get("X-Filter")));"#,
        Some("candidate"),
    ),
    (
        "parsed_template",
        r#"rooms.find(JSON.parse(`{"code": ${req.body.code}}`));"#,
        Some("candidate"),
    ),
    (
        "parsed_by_helper",
        r#"rooms.find({ size: read(req.get("X-Size").trim()) });"#,
        Some("candidate"),
    ),
    (
        "parsed_into_argument",
        r#"const filter = {}; addSize(filter, req.get("X-Size")); rooms.find(filter);"#,
        Some("candidate"),
    ),
    (
        "parsed_by_constructor",
        r#"rooms.find(new Filter(req.get("X-Size")).size);"#,
        Some("candidate"),
    ),
    (
        "read_by_a_library",
        r#"rooms.find(shorthand.read(req.get("X-Filter")));"#,
        Some("plausible"),
    ),
    // The library may give an object for the text, and another value is the text as it is.
    (
        "given_to_a_library_too",
        r#"const code = req.get("X-Code"); rooms.find({ code, name: shorthand.read(code) });"#,
        Some("plausible"),
    ),
    (
        "built_and_given_to_a_library",
        r#"const path = "/rooms/" + req.body.path; rooms.find({ path, name: shorthand.read(path) });"#,
        Some("plausible"),
    ),
    (
        "sent_as_it_is_too",
        r#"const { path } = req.body; rooms.find({ path, name: shorthand.read("/rooms/" + path) });"#,
        Some("candidate"),
    ),
    // An identifier of the database is made of a text of one form, or not at all.
    (
        "identifier_of_a_route_parameter",
        "rooms.find({ _id: new ObjectId(req.params.code) });",
        None,
    ),
    (
        "identifier_of_a_body_value",
        "rooms.find({ _id: { $in: [new ObjectId(req.body.id)] } });",
        None,
    ),
    (
        "identifier_beside_a_pattern",
        "rooms.find({ _id: new ObjectId(req.params.code), code: { $regex: req.params.code } });",
        Some("candidate"),
    ),
    // A computed name is the program's own until a request chooses it.
    (
        "own_computed_name",
        r#"const name = process.env.BY || "code"; rooms.find({ [name]: req.get("X-Code") });"#,
        None,
    ),
    (
        "own_computed_store",
        r#"const filter = {}; for (const name of ["code", "floor"]) filter[name] = req.get("X-" + name); rooms.find(filter);"#,
        None,
    ),
    (
        "store_under_a_parameter",
        r#"const filter = {}; filter[req.params.code] = req.get("X-Code"); rooms.find(filter);"#,
        Some("candidate"),
    ),
    // A name in the query that the client chooses.
    (
        "name_from_header",
        r#"rooms.find({ [req.get("X-Field")]: req.get("X-Value") });"#,
        Some("candidate"),
    ),
    (
        "name_stored_from_header",
        r#"const filter = {}; filter[req.get("X-Field")] = req.get("X-Value"); rooms.find(filter);"#,
        Some("candidate"),
    ),
    // A name of the program's own under which the database runs a text.
    (
        "script_by_helper",
        "rooms.find(by('$where', `this.code == '${req.query.code}'`));",
        Some("candidate"),
    ),
    (
        "script_of_a_route_parameter",
        "rooms.find(by('$where', `this.code == '${req.params.code}'`));",
        Some("candidate"),
    ),
    (
        "script_from_a_list",
        "const filter = {}; for (const name of ['$where']) filter[name] = req.get('X-Rule'); rooms.find(filter);",
        Some("candidate"),
    ),
    (
        "script_by_joined_name",
        "const word = req.get('X-Rule'); rooms.find({ ['$' + 'where']: word });",
        Some("candidate"),
    ),
    (
        "comparison_by_helper",
        "rooms.find({ code: by('$eq', req.get('X-Code')) });",
        None,
    ),
    // A pattern is a text and no operator, and `.*` finds every room.
    (
        "pattern_of_a_text",
        r#"rooms.find({ code: { $regex: "^" + req.body.code } });"#,
        Some("candidate"),
    ),
    (
        "pattern_of_a_route_parameter",
        "rooms.find({ code: { $regex: req.params.code, $options: 'i' } });",
        Some("candidate"),
    ),
    (
        "pattern_stored_later",
        "const code = {}; code.$regex = req.params.code; rooms.find({ code });",
        Some("candidate"),
    ),
    (
        "pattern_by_helper",
        "rooms.find({ code: by('$regex', req.params.code) });",
        Some("candidate"),
    ),
    (
        "expression_of_a_text",
        r#"rooms.find({ code: new RegExp(req.get("X-Code"), "i") });"#,
        Some("candidate"),
    ),
    (
        "expression_in_a_list",
        r#"rooms.find({ $or: [{ code: RegExp("^" + req.params.code + "$", "i") }, { floor: 1 }] });"#,
        Some("candidate"),
    ),
    (
        "expression_of_a_checked_address",
        r#"const { contact } = req.body; if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contact)) return; rooms.find({ contact: new RegExp("^" + contact + "$", "i") });"#,
        Some("candidate"),
    ),
    (
        "expression_not_in_a_query",
        r#"const code = req.get("X-Code"); if (new RegExp(code).test("north")) rooms.find({ code });"#,
        None,
    ),
    // Escaped, the text finds itself.
    (
        "escaped_pattern",
        r#"rooms.find({ code: { $regex: "^" + literal(req.params.code) + "$", $options: "i" } });"#,
        None,
    ),
    (
        "escaped_expression",
        r#"rooms.find({ code: new RegExp(literal(req.get("X-Code")), "i") });"#,
        None,
    ),
    (
        "escaped_words",
        r#"const words = req.get("X-Words").split(" "); rooms.find({ name: { $regex: words.map((word) => literal(word)).join("|") } });"#,
        None,
    ),
    (
        "letters_alone",
        r#"const code = req.get("X-Code").replace(/[^a-z0-9]/gi, ""); rooms.find({ code: { $regex: code } });"#,
        None,
    ),
    // An escape that leaves one character out, that is undone, or that is made for one of two.
    (
        "escaped_but_the_dot",
        r#"const code = req.params.code.replace(/[*+?^${}()|[\]\\]/g, "\\$&"); rooms.find({ code: { $regex: code } });"#,
        Some("candidate"),
    ),
    // A backslash before a letter makes a sign of it that stands for many characters.
    (
        "backslash_before_capital_letters",
        r#"const code = req.params.code.replace(/[^a-z0-9]/g, "\\$&"); rooms.find({ code: { $regex: code } });"#,
        Some("candidate"),
    ),
    (
        "backslash_before_every_character",
        r#"const code = req.params.code.replace(/./g, "\\$&"); rooms.find({ code: { $regex: code } });"#,
        Some("candidate"),
    ),
    (
        "backslash_before_other_characters",
        r#"const code = req.params.code.replace(/[^a-z0-9]/gi, "\\$&"); rooms.find({ code: { $regex: code } });"#,
        None,
    ),
    (
        "escaped_once",
        r#"const code = req.params.code.replace(/[.*+?^${}()|[\]\\]/, "\\$&"); rooms.find({ code: { $regex: code } });"#,
        Some("candidate"),
    ),
    (
        "escaped_and_undone",
        r#"const code = literal(req.params.code).replaceAll("\\", ""); rooms.find({ code: { $regex: code } });"#,
        Some("candidate"),
    ),
    (
        "escaped_beside_another",
        "rooms.find({ code: { $regex: literal(req.params.code) }, name: { $regex: req.params.name } });",
        Some("candidate"),
    ),
    // An escaped text under a name that runs it.
    (
        "escaped_in_a_script",
        "rooms.find({ $where: `this.code.match('${literal(req.params.code)}')` });",
        Some("candidate"),
    ),
    (
        "pattern_of_a_value",
        "rooms.find({ code: { $regex: req.body.code } });",
        Some("candidate"),
    ),
    (
        "field_of_an_expression",
        r#"rooms.find({ $expr: { $eq: ["$owner", req.get("X-Owner")] } });"#,
        Some("candidate"),
    ),
    // A conversion to a string makes a text of any value, and the text is one like the others.
    (
        "string_of_a_value",
        "rooms.find({ code: String(req.body.code), name: req.query.name.toString() });",
        None,
    ),
    (
        "string_in_a_pattern",
        r#"rooms.find({ code: new RegExp(String(req.query.code), "i") });"#,
        Some("candidate"),
    ),
    (
        "string_as_a_name",
        "rooms.find({ [String(req.body.field)]: 'north' });",
        Some("candidate"),
    ),
    (
        "parsed_string",
        r#"rooms.find(JSON.parse(String(req.get("X-Filter"))));"#,
        Some("candidate"),
    ),
    (
        "parsed_string_of_header",
        r#"const filter = JSON.parse(req.headers["x-filter"].toString()); rooms.find(filter);"#,
        Some("candidate"),
    ),
    (
        "parsed_string_of_part",
        "rooms.find(JSON.parse(String(req.query.filter.trim())));",
        Some("candidate"),
    ),
    (
        "parsed_string_of_template",
        r#"rooms.find(JSON.parse(String(`{"code": ${req.body.code}}`)));"#,
        Some("candidate"),
    ),
    (
        "parsed_after_decoding",
        r#"rooms.find(JSON.parse(Buffer.from(req.get("X-Filter"), "base64").toString("utf8")));"#,
        Some("plausible"),
    ),
];

/// The same handlers, asked for a finding of a text that the database may run as JavaScript. A
/// filter whose names nobody sees may hold `$where`, and the finding of its operators says so.
const EXPRESS_CODE: &[Case] = &[
    (
        "parsed_and_run",
        r#"rooms.find(JSON.parse(String(req.get("X-Filter"))));"#,
        None,
    ),
    (
        "text_as_filter",
        r#"rooms.find(req.get("X-Filter"));"#,
        None,
    ),
    (
        "string_under_a_name",
        r#"const filter = {}; filter.code = String(req.get("X-Code")); rooms.find(filter);"#,
        None,
    ),
];

const FASTAPI_CODE: &[Case] = &[(
    "string_under_a_name",
    "code: str\n    query = {}\n    query['code'] = str(code)\n    return list(rooms.find(query))",
    None,
)];

const FASTAPI: &[Case] = &[
    (
        "text_parameter",
        "code: str\n    return list(rooms.find({'code': code}))",
        None,
    ),
    (
        "optional_text_parameter",
        "code: Optional[str] = None\n    return list(rooms.find({'code': code}))",
        None,
    ),
    (
        "list_of_texts",
        "codes: List[str] = Query()\n    return list(rooms.find({'code': {'$in': codes}}))",
        None,
    ),
    (
        "header_parameter",
        "code: Annotated[str, Header()]\n    return list(rooms.find({'code': code}))",
        None,
    ),
    (
        "object_parameter",
        "code: dict = Body()\n    return list(rooms.find({'code': code}))",
        Some("candidate"),
    ),
    (
        "any_parameter",
        "code: Any = Body()\n    return list(rooms.find({'code': code}))",
        Some("candidate"),
    ),
    (
        "text_or_object_parameter",
        "code: Union[str, dict] = Body()\n    return list(rooms.find({'code': code}))",
        Some("candidate"),
    ),
    (
        "text_field",
        "booking: Booking\n    return list(rooms.find({'code': booking.code}))",
        None,
    ),
    (
        "object_field",
        "booking: Booking\n    return list(rooms.find({'extras': booking.extras}))",
        Some("candidate"),
    ),
    (
        "any_field",
        "booking: Booking\n    return list(rooms.find({'remark': booking.remark}))",
        Some("candidate"),
    ),
    (
        "parsed_parameter",
        "filter: str\n    return list(rooms.find(json.loads(filter)))",
        Some("candidate"),
    ),
    (
        "names_of_a_query_string",
        "filter: str\n    return list(rooms.find(parse_qs(filter)))",
        Some("candidate"),
    ),
    (
        "name_from_parameter",
        "field: str, value: str\n    return list(rooms.find({field: value}))",
        Some("candidate"),
    ),
    (
        "name_stored_from_parameter",
        "field: str, value: str\n    query = {}\n    query[field] = value\n    return list(rooms.find(query))",
        Some("candidate"),
    ),
    (
        "query_filled_by_name",
        "code: str\n    query = {}\n    query['code'] = code\n    return list(rooms.find(query))",
        None,
    ),
    (
        "matching_stage",
        "code: str\n    return list(rooms.aggregate([{'$match': {'code': code}}, {'$limit': 5}]))",
        None,
    ),
    (
        "grouping_stage",
        "field: str\n    return list(rooms.aggregate([{'$group': {'_id': '$' + field}}]))",
        Some("candidate"),
    ),
    (
        "script_by_helper",
        "code: str\n    return list(rooms.find(by('$where', f\"this.code == '{code}'\")))",
        Some("candidate"),
    ),
    (
        "stage_by_helper",
        "archive: str\n    return list(rooms.aggregate([by('$unionWith', archive)]))",
        Some("candidate"),
    ),
    (
        "comparison_by_helper",
        "code: str\n    return list(rooms.find({'code': by('$eq', code)}))",
        None,
    ),
    // A text in a pattern chooses what the query finds, unless it is escaped.
    (
        "pattern_parameter",
        "name: str\n    return list(rooms.find({'name': {'$regex': name, '$options': 'i'}}))",
        Some("candidate"),
    ),
    (
        "compiled_parameter",
        "name: str\n    return list(rooms.find({'name': re.compile(f'^{name}$', re.IGNORECASE)}))",
        Some("candidate"),
    ),
    (
        "compiled_and_kept",
        "name: str\n    wanted = re.compile(name)\n    return [r for r in rooms.find({'name': name}) if wanted.match(r['name'])]",
        None,
    ),
    (
        "escaped_parameter",
        "name: str\n    return list(rooms.find({'name': {'$regex': '^' + re.escape(name)}}))",
        None,
    ),
    (
        "escaped_and_compiled_parameter",
        "name: str\n    return list(rooms.find({'name': re.compile(f'^{re.escape(name)}$', re.I)}))",
        None,
    ),
    (
        "escaped_alternatives",
        "names: List[str] = Query()\n    return list(rooms.find({'name': {'$regex': '|'.join(re.escape(name) for name in names)}}))",
        None,
    ),
    (
        "words_alone",
        "name: str\n    plain = re.sub(r'[^\\w ]', '', name)\n    return list(rooms.find({'name': {'$regex': plain}}))",
        None,
    ),
    (
        "words_and_dots",
        "name: str\n    plain = re.sub(r'[^\\w .*]', '', name)\n    return list(rooms.find({'name': {'$regex': plain}}))",
        Some("candidate"),
    ),
    (
        "escaped_and_cut",
        "name: str\n    plain = re.escape(name).replace('\\\\', '')\n    return list(rooms.find({'name': {'$regex': plain}}))",
        Some("candidate"),
    ),
    (
        "string_of_an_object",
        "body: dict = Body()\n    return list(rooms.find({'name': str(body['name'])}))",
        None,
    ),
    (
        "string_in_a_pattern",
        "body: dict = Body()\n    return list(rooms.find({'name': {'$regex': str(body['name'])}}))",
        Some("candidate"),
    ),
    (
        "parsed_string",
        "filter: str\n    return list(rooms.find(json.loads(str(filter))))",
        Some("candidate"),
    ),
    // The code replaces the text after the check.
    (
        "parsed_by_annotation",
        "filter: Annotated[str, AfterValidator(json.loads)]\n    return list(rooms.find(filter))",
        Some("candidate"),
    ),
    (
        "parsed_by_field_validator",
        "booking: Booking\n    return list(rooms.find({'rule': booking.rule}))",
        Some("candidate"),
    ),
    (
        "parsed_by_old_validator",
        "booking: Booking\n    return list(rooms.find({'plan': booking.plan}))",
        Some("candidate"),
    ),
    (
        "parsed_by_model_validator",
        "booking: Booking\n    return list(rooms.find({'terms': booking.terms}))",
        Some("candidate"),
    ),
    (
        "cleaned_by_validator",
        "booking: Booking\n    return list(rooms.find({'floor': booking.floor}))",
        None,
    ),
    (
        "parsed_before_the_check",
        "booking: Booking\n    return list(rooms.find({'wing': booking.wing}))",
        None,
    ),
    (
        "formatted_text",
        "extras: dict = Body()\n    return list(rooms.find({'path': f\"/rooms/{extras['path']}\"}))",
        None,
    ),
];

const FLASK: &[Case] = &[
    (
        "query_parameter",
        "return list(rooms.find({'code': request.args.get('code')}))",
        None,
    ),
    (
        "form_value",
        "form = request.form\n    return list(rooms.find({'code': form['code']}))",
        None,
    ),
    (
        "route_parameter",
        "return list(rooms.find({'building': building}))",
        None,
    ),
    (
        "pattern_of_the_address",
        "return list(rooms.find({'name': {'$regex': request.args.get('name', '')}}))",
        Some("candidate"),
    ),
    (
        "escaped_pattern_of_the_address",
        "return list(rooms.find({'name': {'$regex': re.escape(request.args.get('name', ''))}}))",
        None,
    ),
    // A backslash before a capital letter makes a sign of it that stands for many characters.
    (
        "pattern_with_a_backslash_before_capital_letters",
        r"name = re.sub(r'[^a-z0-9]', r'\\\g<0>', request.args.get('name', ''))
    return list(rooms.find({'name': {'$regex': name}}))",
        Some("candidate"),
    ),
    (
        "pattern_with_a_backslash_before_other_characters",
        r"name = re.sub(r'[^a-zA-Z0-9]', r'\\\g<0>', request.args.get('name', ''))
    return list(rooms.find({'name': {'$regex': name}}))",
        None,
    ),
    // An argument that dict() gets by its name is an entry of the mapping, as it is.
    (
        "escaped_pattern_as_a_named_entry",
        "name = request.args.get('name', '')
    rooms.find_one({'name': name})
    return list(rooms.find(dict(name=re.compile(re.escape(name), re.I))))",
        None,
    ),
    (
        "pattern_as_a_named_entry",
        "return list(rooms.find(dict(name=re.compile(request.args.get('name', '')))))",
        Some("candidate"),
    ),
    (
        "parsed_text_as_a_named_entry",
        "return list(rooms.find(dict(name=json.loads(request.args.get('name', '')))))",
        Some("candidate"),
    ),
    (
        "parsed_entries",
        "return list(rooms.find(dict(json.loads(request.args.get('filter', '')))))",
        Some("candidate"),
    ),
    (
        "query_as_filter",
        "return list(rooms.find(request.args.to_dict()))",
        Some("candidate"),
    ),
    (
        "query_as_mapping",
        "return list(rooms.find(dict(request.args)))",
        Some("candidate"),
    ),
    (
        "body_value",
        "return list(rooms.find({'code': request.json['code']}))",
        Some("candidate"),
    ),
    (
        "parsed_body",
        "return list(rooms.find({'code': json.loads(request.get_data())['code']}))",
        Some("candidate"),
    ),
    (
        "parsed_value",
        "return list(rooms.find({'size': json.loads(request.args.get('size'))}))",
        Some("candidate"),
    ),
    // The dictionary of the request converts the value it gives.
    (
        "converted_filter",
        "return list(rooms.find(request.args.get('filter', type=json.loads)))",
        Some("candidate"),
    ),
    (
        "converted_form_value",
        "return list(rooms.find({'code': request.form.get('code', type=json.loads)}))",
        Some("candidate"),
    ),
    (
        "converted_header",
        "return list(rooms.find({'code': request.headers.get('X-Code', type=json.loads)}))",
        Some("candidate"),
    ),
    (
        "converted_by_position",
        "return list(rooms.find(request.args.get('filter', {}, json.loads)))",
        Some("candidate"),
    ),
    (
        "converted_list",
        "return list(rooms.find({'$or': request.args.getlist('rule', type=json.loads)}))",
        Some("candidate"),
    ),
    (
        "converted_list_by_position",
        "return list(rooms.find({'$or': request.args.getlist('rule', json.loads)}))",
        Some("candidate"),
    ),
    (
        "converted_elsewhere",
        "form = request.form\n    return list(rooms.find({'code': value_of(form)}))",
        Some("candidate"),
    ),
    // Which function converts it is known at run time.
    (
        "converted_by_one_of_two",
        "reader = str if request.args.get('plain') else json.loads
    return list(rooms.find(request.args.get('filter', type=reader)))",
        Some("candidate"),
    ),
    (
        "converted_by_one_of_a_table",
        "readers = {'plain': str, 'json': json.loads}
    return list(rooms.find(request.args.get('filter', type=readers[request.args.get('as', 'json')])))",
        Some("candidate"),
    ),
    (
        "list_converted_by_one_of_two",
        "reader = str if request.args.get('plain') else json.loads
    return list(rooms.find({'$or': request.args.getlist('rule', type=reader)}))",
        Some("candidate"),
    ),
    (
        "converted_to_text_or_number",
        "reader = str if request.args.get('plain') else float
    return list(rooms.find({'size': request.args.get('size', type=reader)}))",
        None,
    ),
    (
        "converted_to_text",
        "return list(rooms.find({'code': request.args.get('code', type=str)}))",
        None,
    ),
    (
        "converted_to_lower_case",
        "return list(rooms.find({'code': request.args.get('code', '', str.lower)}))",
        None,
    ),
];

fn express_file(statements: &str) -> String {
    format!(
        r#"const express = require("express");
const {{ MongoClient, ObjectId }} = require("mongodb");
const shorthand = require("filter-shorthand");

const app = express();
const rooms = new MongoClient(process.env.DATABASE_URL).db("hotel").collection("rooms");

function read(text) {{
  return JSON.parse(text);
}}

function addSize(filter, text) {{
  filter.size = JSON.parse(text);
}}

function by(name, value) {{
  return {{ [name]: value }};
}}

function literal(text) {{
  return text.replace(/[.*+?^${{}}()|[\]\\]/g, "\\$&");
}}

class Filter {{
  constructor(text) {{
    this.size = JSON.parse(text);
  }}
}}

app.post("/rooms/:code", async (req, res) => {{
  {statements}
  res.end();
}});
"#
    )
}

fn fastapi_file(rest: &str) -> String {
    let (parameters, body) = rest.split_once("\n    ").unwrap();
    format!(
        r#"import json
import re
from typing import Annotated, Any, List, Optional, Union
from urllib.parse import parse_qs

from fastapi import APIRouter, Body, Header, Query
from pydantic import AfterValidator, BaseModel, field_validator, model_validator, validator
from pymongo import MongoClient

router = APIRouter()
rooms = MongoClient("mongodb://localhost:27017").hotel.rooms


class Booking(BaseModel):
    code: str
    extras: dict
    remark: Any
    rule: str
    plan: str
    terms: str
    floor: str
    wing: str

    @field_validator("rule")
    @classmethod
    def read_rule(cls, value):
        return json.loads(value)

    @validator("plan")
    def read_plan(cls, value):
        return json.loads(value)

    @model_validator(mode="after")
    def read_terms(self):
        self.terms = json.loads(self.terms)
        return self

    @field_validator("floor")
    @classmethod
    def clean_floor(cls, value: str) -> str:
        if not value:
            raise ValueError("a floor is needed")
        return value.strip().lower()

    @field_validator("wing", mode="before")
    @classmethod
    def read_wing(cls, value):
        return json.loads(value)


def by(name, value):
    return {{name: value}}


@router.post("/rooms")
def find_rooms({parameters}):
    {body}
"#
    )
}

fn flask_file(statements: &str) -> String {
    format!(
        r#"import json
import re

from flask import Blueprint, request
from pymongo import MongoClient

pages = Blueprint("pages", __name__)
rooms = MongoClient("mongodb://localhost:27017").hotel.rooms


def value_of(form):
    return form.get("code", type=json.loads)


@pages.route("/<building>/rooms", methods=["POST"])
def find_rooms(building):
    {statements}
"#
    )
}

/// A folder, the ending of its files, the cases and the file around each.
type Suite = (
    &'static str,
    &'static str,
    &'static [Case],
    fn(&str) -> String,
);

/// Scan the suites as one application, and compare the findings of one class.
fn check(class: &str, suites: &[Suite]) {
    let tree = Tree::new();
    let mut expected: Vec<(String, Option<&str>)> = Vec::new();
    for &(framework, extension, cases, file) in suites {
        for &(name, statements, tier) in cases {
            let path = format!("{framework}/{name}.{extension}");
            tree.write(&path, &file(statements));
            expected.push((path, tier));
        }
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    let mut wrong: Vec<String> = Vec::new();
    for (path, tier) in &expected {
        let mut found: Vec<&str> = rows
            .iter()
            .filter(|(c, p, _, _)| c == class && p == path)
            .map(|(_, _, _, tier)| tier.as_str())
            .collect();
        found.dedup();
        let expected: Vec<&str> = tier.iter().copied().collect();
        if found != expected {
            wrong.push(format!("{path}: found {found:?}, expected {expected:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_text_is_an_operator_only_where_the_code_makes_an_object_of_it() {
    check(
        "nosql-injection",
        &[
            ("express", "js", EXPRESS, express_file),
            ("fastapi", "py", FASTAPI, fastapi_file),
            ("flask", "py", FLASK, flask_file),
        ],
    );
}

/// Handlers that put one text into several queries. Each line says how its query is reported.
const EXPRESS_SHARED: &[(&str, &str)] = &[
    (
        "pattern_and_value",
        r#"const code = req.get("X-Code");
  rooms.find({ code: { $regex: code, $options: "i" } }); // candidate
  rooms.find({ code }); // quiet
  rooms.find({ $or: [{ code: { $in: [code] } }, { floor: 1 }] }); // quiet
  rooms.find({ code, name: new RegExp(code) }); // candidate"#,
    ),
    (
        "pattern_written_by_a_function",
        r#"const code = req.get("X-Code").trim();
  const narrow = (filter, text) => { Object.assign(filter, { code: { $regex: text } }); };
  const filter = { floor: 1 };
  narrow(filter, code);
  rooms.find(filter); // candidate
  rooms.find({ code }); // quiet"#,
    ),
    (
        "pattern_of_an_object",
        r#"const code = req.get("X-Code");
  class Wanted { constructor(text) { this.code = { $regex: text }; } }
  const wanted = new Wanted(code);
  rooms.find({ code: wanted.code }); // candidate
  rooms.find({ code }); // quiet"#,
    ),
    (
        "object_beside_its_text",
        r#"const { code } = req.body;
  rooms.find({ code: new RegExp(String(code), "i") }); // candidate
  rooms.find({ code: String(code) }); // quiet
  rooms.find({ code }); // candidate
  rooms.find({ name: String(code), code }); // candidate"#,
    ),
    (
        "text_for_an_unknown_function",
        r#"const code = req.get("X-Code");
  rooms.find({ code: { $regex: code } }); // candidate
  rooms.find({ code: shorthand(code) }); // plausible
  rooms.find({ code }); // plausible"#,
    ),
    // The code shows no way of the pattern into the second query, and none out of the function.
    (
        "pattern_for_an_unknown_function",
        r#"const code = req.get("X-Code");
  rooms.find({ code: { $regex: code } }); // candidate
  const room = shorthand({ code: { $regex: code } });
  room.label = "room " + code;
  rooms.find({ label: room.label }); // plausible"#,
    ),
    (
        "pattern_or_value",
        r#"const code = req.get("X-Code");
  const room = { label: { $regex: code } };
  if (req.get("X-Exact")) { room.label = "room " + code; }
  rooms.find({ label: room.label }); // candidate"#,
    ),
];

const FASTAPI_SHARED: &[(&str, &str)] = &[
    (
        "pattern_and_value",
        "name: str\n    rooms.find({'name': {'$regex': name}})  # candidate
    rooms.find({'name': name})  # quiet
    return list(rooms.find({'name': re.compile(name)}))  # candidate",
    ),
    // The program chose what its own pattern matches.
    (
        "text_found_by_a_pattern",
        "name: str\n    rooms.find({'name': {'$regex': name}})  # candidate
    found = re.compile(r'[A-Z]+[0-9]+').search(name)
    rooms.find({'code': found.group(0)})  # quiet
    wanted = re.compile(name)
    return list(rooms.find({'code': wanted}))  # candidate",
    ),
];

#[test]
fn a_text_does_harm_only_in_the_queries_that_take_it_for_a_pattern() {
    let express = EXPRESS_SHARED
        .iter()
        .map(|(name, statements)| (format!("express/{name}.js"), express_file(statements)));
    let fastapi = FASTAPI_SHARED
        .iter()
        .map(|(name, rest)| (format!("fastapi/{name}.py"), fastapi_file(rest)));
    let files: Vec<(String, String)> = express.chain(fastapi).collect();
    let tree = Tree::new();
    for (path, text) in &files {
        tree.write(path, text);
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    let mut wrong: Vec<String> = Vec::new();
    for (path, text) in &files {
        for (i, line) in text.lines().enumerate() {
            let Some(wanted) = ["candidate", "plausible", "quiet"]
                .into_iter()
                .find(|w| line.ends_with(w))
            else {
                continue;
            };
            let found = rows.iter().find(|(class, p, at, _)| {
                class == "nosql-injection" && p == path && *at == i as u64 + 1
            });
            let found = found.map_or("quiet", |(_, _, _, tier)| tier.as_str());
            if found != wanted {
                wrong.push(format!("{path}: {found}: `{}`", line.trim()));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn an_object_of_one_source_is_no_harm_of_the_text_of_another() {
    let tree = Tree::new();
    let statements = r#"const { size } = req.body;
  const label = req.get("X-Label");
  rooms.find({ label: { $regex: label } }); // one
  rooms.find({ size, label }); // one
  const text = String(req.body.label);
  rooms.find({ size, label: text }); // one
  rooms.find({ size, label: { $regex: label } }); // both"#;
    let file = express_file(statements);
    tree.write("rooms.js", &file);
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    for (i, line) in file.lines().enumerate() {
        let wanted = match line.rsplit_once("// ") {
            Some((_, "one")) => 1,
            Some((_, "both")) => 2,
            _ => continue,
        };
        let here = rows.iter().filter(|(class, _, at, tier)| {
            class == "nosql-injection" && tier == "candidate" && *at == i as u64 + 1
        });
        assert_eq!(here.count(), wanted, "{}", line.trim());
    }
}

/// Logins that ask for a badge and a code. The badge is a text, and another query takes it for a
/// pattern or a name. The code comes out of the body through a helper or an object that no spec
/// describes, so nothing shows that it is a text: `{"code": {"$ne": null}}` opens the watch.
const LOGINS: &[(&str, &str)] = &[
    (
        "watch.js",
        r#"const express = require("express");
const { MongoClient } = require("mongodb");

const harbour = express.Router();
const pilots = new MongoClient(process.env.DATABASE_URL).db("harbour").collection("pilots");

function codeOf(request) {
  return request.body.code;
}

harbour.post("/watch", async (req, res) => {
  const badge = `${req.body.badge}`;
  const alike = await pilots.countDocuments({ badge: { $regex: badge } }); // listed
  const pilot = await pilots.findOne({ badge, code: codeOf(req) }); // listed
  if (pilot) req.session.pilot = pilot._id;
  res.json({ alike, open: Boolean(pilot) });
});

module.exports = harbour;
"#,
    ),
    (
        "watch.ts",
        r#"import { Router, type Request, type Response } from "express";
import { Schema, model } from "mongoose";

const Pilot = model("Pilot", new Schema({ badge: String, code: String }));

const codeOf = (req: Request): string => req.body.code;

export const harbour = Router();

harbour.post("/watch", async (req: Request, res: Response) => {
  const badge = String(req.body.badge);
  const alike = await Pilot.countDocuments({ badge: { $regex: badge } }); // listed
  const pilot = await Pilot.findOne({ badge, code: codeOf(req) }); // listed
  return res.status(pilot ? 200 : 403).json({ alike });
});
"#,
    ),
    (
        "watch.py",
        r#"from types import SimpleNamespace

from flask import Blueprint, jsonify, request, session
from pymongo import MongoClient

harbour = Blueprint("harbour", __name__)
port = MongoClient("mongodb://localhost:27017").harbour


@harbour.post("/watch")
def begin_watch():
    sent = SimpleNamespace(**request.get_json())
    badge = request.args["badge"]
    berths = port.berths.count_documents({f"pilots.{badge}": True})  # listed
    pilot = port.pilots.find_one({"badge": badge, "code": sent.code})  # listed
    if pilot:
        session["pilot"] = str(pilot["_id"])
    return jsonify(berths=berths, open=bool(pilot))
"#,
    ),
];

#[test]
fn a_login_stays_listed_when_only_its_badge_is_seen_to_be_a_text() {
    let tree = Tree::new();
    for (path, text) in LOGINS {
        tree.write(path, text);
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    for (path, text) in LOGINS {
        let mut listed = 0;
        for (i, line) in text.lines().enumerate() {
            if !line.ends_with(" listed") {
                continue;
            }
            listed += 1;
            let found = rows.iter().any(|(class, p, at, tier)| {
                class == "nosql-injection"
                    && tier == "candidate"
                    && p == path
                    && *at == i as u64 + 1
            });
            assert!(found, "{path}: `{}` in {rows:?}", line.trim());
        }
        assert_eq!(listed, 2, "{path}");
    }
}

#[test]
fn a_filter_of_a_request_gives_no_finding_of_its_own_for_code() {
    check(
        "code-injection",
        &[
            ("express", "js", EXPRESS_CODE, express_file),
            ("fastapi", "py", FASTAPI_CODE, fastapi_file),
        ],
    );
}
