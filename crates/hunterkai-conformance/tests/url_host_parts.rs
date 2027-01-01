//! Request data in a URL, from source text to candidates: it is request forgery or an open
//! redirect only where it can choose the scheme or the host.
//!
//! Each snippet marks its sink calls. A line ending in `reported` must be the sink of a
//! candidate and a line ending in `clean` must not, so the `reported` lines are the ones that
//! keep a real finding from being lost. Where the source a finding names matters too, comments
//! mark source lines with `source: <name>` and sink lines with `from: <names>`.

use std::collections::{BTreeMap, BTreeSet};

use hunterkai_conformance::pipeline;
use hunterkai_core::LangFamily;
use hunterkai_core::ledger::FileStatus;
use hunterkai_flow::{FlowCandidate, FlowOptions};
use hunterkai_specs::SpecSet;

/// The candidates of a snippet.
fn candidates(family: LangFamily, name: &str, text: &str) -> Vec<FlowCandidate> {
    let specs = SpecSet::builtin_with_test_pack().expect("the built-in spec packs load");
    let scan = pipeline::with_analysis_stack(|| {
        pipeline::scan_snippet(family, text, &specs, &FlowOptions::default())
    })
    .expect("the analysis thread runs");
    assert_eq!(scan.status, FileStatus::Analysed, "{name}: {text}");
    scan.flow.candidates
}

/// Check every marked line of each snippet (a name and its text), each after the lines `head`.
fn check(family: LangFamily, head: &str, snippets: &[(&str, &str)]) {
    let mut failures = Vec::new();
    for (name, body) in snippets {
        let text = format!("{head}{body}");
        let reported: BTreeSet<u32> = candidates(family, name, &text)
            .iter()
            .map(|c| c.sink.span.start_line)
            .collect();
        let mut marked = 0;
        for (i, line) in text.lines().enumerate() {
            let wanted = match line.rsplit(' ').next() {
                Some("reported") => true,
                Some("clean") => false,
                _ => continue,
            };
            marked += 1;
            if reported.contains(&(i as u32 + 1)) != wanted {
                failures.push(format!("{name}: `{}`", line.trim()));
            }
        }
        assert!(marked > 0, "{name} marks no line");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Check every marked line of the first of `files`, each a path and its text, in a project of them.
fn check_tree(name: &str, files: &[(&str, &str)]) {
    let dir = tempfile::tempdir().expect("a directory for the project");
    for (path, text) in files {
        std::fs::write(dir.path().join(path), text).expect("the file is written");
    }
    let specs = SpecSet::builtin_with_test_pack().expect("the built-in spec packs load");
    let scan = pipeline::with_analysis_stack(|| {
        pipeline::scan_directory(dir.path(), &specs, &FlowOptions::default())
    })
    .expect("the analysis thread runs")
    .expect("the project is scanned");
    let (first, text) = files[0];
    let sinks = scan.flow.candidates.iter().map(|c| &c.sink);
    let reported: BTreeSet<u32> = sinks
        .filter(|sink| sink.path == first)
        .map(|sink| sink.span.start_line)
        .collect();
    let mut failures = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let wanted = line.ends_with(" reported");
        if (wanted || line.ends_with(" clean")) && reported.contains(&(i as u32 + 1)) != wanted {
            failures.push(format!("{name}: `{}`", line.trim()));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Check that the findings at every line marked `from: <names>` name just the sources of the
/// lines marked `source: <name>`.
fn check_sources(family: LangFamily, snippets: &[(&str, &str)]) {
    let mut failures = Vec::new();
    for (name, text) in snippets {
        let marked = |word: &str| -> BTreeMap<u32, String> {
            text.lines()
                .enumerate()
                .filter_map(|(i, line)| {
                    let (_, names) = line.rsplit_once(&format!(" {word}: "))?;
                    Some((i as u32 + 1, names.to_string()))
                })
                .collect()
        };
        let (sources, sinks) = (marked("source"), marked("from"));
        assert!(!sinks.is_empty(), "{name} marks no sink");
        let found = candidates(family, name, text);
        for (line, wanted) in &sinks {
            let names: BTreeSet<&str> = found
                .iter()
                .filter(|c| c.sink.span.start_line == *line)
                .map(|c| {
                    let at = &c.source.span.start_line;
                    sources.get(at).map_or("an unmarked line", String::as_str)
                })
                .collect();
            let wanted: BTreeSet<&str> = wanted.split(' ').collect();
            if names != wanted {
                failures.push(format!("{name}: line {line}: {names:?}, not {wanted:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Check under which condition the findings of every marked line are: at least one is under none
/// at a line ending in `listed`, and each is under one at a line ending in `undecided`.
fn check_conditions(family: LangFamily, head: &str, snippets: &[(&str, &str)]) {
    let mut failures = Vec::new();
    for (name, body) in snippets {
        let text = format!("{head}{body}");
        let found = candidates(family, name, &text);
        let mut marked = 0;
        for (i, line) in text.lines().enumerate() {
            let listed = match line.rsplit(' ').next() {
                Some("listed") => true,
                Some("undecided") => false,
                _ => continue,
            };
            marked += 1;
            let here = found.iter();
            let here: Vec<bool> = here
                .filter(|c| c.sink.span.start_line == i as u32 + 1)
                .map(|c| c.undecided_condition.is_none())
                .collect();
            if here.is_empty() || here.contains(&true) != listed {
                failures.push(format!("{name}: `{}`: {here:?}", line.trim()));
            }
        }
        assert!(marked > 0, "{name} marks no line");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

const JS: &str = "import { source } from \"hunterkai_test\";\n";
const PYTHON: &str = "import requests\nfrom hunterkai_test import source\n";

#[test]
fn a_helper_or_a_branch_places_its_part_by_the_text_around_it_in_javascript() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "a helper builds the URL and more text follows",
                r#"
const itemUrl = (id) => `https://api.example.com/items/${id}`;
const hostUrl = (host) => `https://${host}/items`;
fetch(`${itemUrl(source())}?full=1`); // clean
fetch(itemUrl(source()) + "&page=" + source()); // clean
fetch(`${hostUrl(source())}?full=1`); // reported
"#,
            ),
            (
                "a helper builds the path after an origin",
                r#"
const ORIGIN = "https://api.example.com";
function itemPath(id) {
  return "/items/" + id;
}
function anyPath(path) {
  return path;
}
fetch(ORIGIN + itemPath(source())); // clean
fetch(`${process.env.API}${itemPath(source())}`); // clean
fetch(ORIGIN + anyPath(source())); // reported
fetch(ORIGIN + source()); // reported
fetch(`${process.env.API}${anyPath(source())}`); // reported
"#,
            ),
            (
                "a slash after a host that constant text begins",
                r#"
const PORT = process.env.PORT;
const HOST = process.env.HOST;
fetch(`http://localhost:${PORT}/${source()}`); // clean
fetch(`http://localhost:${PORT}${source()}`); // reported
fetch(`http://localhost:${source()}/items`); // reported
fetch(`https://${HOST}:${PORT}/${source()}`); // clean
fetch(`https://${HOST}:8080/${source()}`); // clean
fetch(`https://${HOST}:${PORT}@${source()}/items`); // reported
fetch(`https://${HOST}/${source()}`); // reported
fetch(`https:/${HOST}/${source()}`); // reported
fetch(`${HOST}:${PORT}/${source()}`); // reported
fetch(`//${HOST}/${source()}`); // reported
fetch(`/${HOST}/${source()}`); // reported
"#,
            ),
            (
                "text built apart comes right after an origin",
                r#"
const PORT = process.env.PORT;
const atApi = (rest) => "https://api.example.com" + rest;
const atPort = (rest) => `http://localhost:${PORT}${rest}`;
fetch(atApi(source() + "/items")); // reported
fetch(atApi(source() + source())); // reported
fetch(atApi(`${PORT}${source()}`)); // reported
fetch(atApi(`${PORT}/${source()}`)); // clean
fetch(`https://api.example.com${source() + source()}`); // reported
fetch(`https://api.example.com${PORT ? source() + "/items" : ""}`); // reported
fetch(atPort(source() + "/items")); // reported
fetch(atPort("/" + source())); // clean
"#,
            ),
            (
                "a slash after an origin a branch chooses or a helper returns",
                r#"
const LIVE = process.env.LIVE;
const origin = LIVE ? "https://api.example.com" : "http://localhost:3000";
const local = LIVE ? "" : "http://localhost:3000";
const configured = process.env.API || "http://localhost:3000";
const regionOrigin = (region) => `https://${region}.example.com`;
const anyOrigin = (name) => (name ? "https://api.example.com" : process.env.API);
fetch(`${origin}/${source()}`); // clean
fetch(`${origin}${source()}`); // reported
fetch(`${local}/${source()}`); // reported
fetch(`${configured}/${source()}`); // reported
fetch(`https://${LIVE ? "api.example.com" : "eu.example.com"}/${source()}`); // clean
fetch(`https://${LIVE ? "api.example.com" : ""}/${source()}`); // reported
fetch(regionOrigin(LIVE) + "/" + source()); // clean
fetch(regionOrigin(source()) + "/" + LIVE); // reported
fetch(anyOrigin(LIVE) + "/" + source()); // reported
"#,
            ),
            (
                "a slash in a loop",
                r#"
let url = "https://api.example.com";
for (const part of source().split(",")) url += "/" + part;
fetch(url); // clean
let host = "https://api.example.com";
for (const part of source().split(",")) host += part + "/";
fetch(host); // reported
let scheme = "https:";
for (const part of source().split(",")) scheme += "/" + part;
fetch(scheme); // reported
let labels = "https://api";
while (labels.length < 40) labels += process.env.LABEL;
fetch(labels + "/" + source()); // clean
fetch(labels + source()); // reported
"#,
            ),
            (
                "a helper returns the base",
                r#"
const apiRoot = () => "https://api.example.com/v1/";
const apiOrigin = () => "https://api.example.com";
const configured = () => `${process.env.API}/v1/`;
fetch(apiRoot() + source()); // clean
fetch(configured() + source()); // clean
fetch(apiOrigin() + source()); // reported
fetch(process.env.API + source()); // reported
"#,
            ),
            (
                "a parameter that begins the path",
                r#"
const ORIGIN = "https://api.example.com";
function get(path, query) {
  return fetch(ORIGIN + path + "?" + query); // clean
}
function open(path) {
  return fetch(ORIGIN + path); // reported
}
get("/items/" + source(), source());
open("/items/" + source());
open(source());
"#,
            ),
            (
                "parameters added step by step",
                r#"
let url = "https://api.example.com/items?sort=asc";
if (process.env.FULL) url += `&q=${source()}`;
if (process.env.PAGED) url += `&page=${source()}`;
for (const tag of source().split(",")) {
  url += "&tag=" + tag;
}
fetch(url); // clean

let origin = "https://api.example.com";
for (const part of source().split(",")) {
  origin += part;
}
fetch(origin); // reported

let start = process.env.LOCAL ? "http://localhost" : "https://api.example.com/";
start += source();
fetch(start); // reported
"#,
            ),
            (
                "an optional query after an origin",
                r#"
const q = source();
const query = q ? "?q=" + q : "";
fetch(process.env.API + "/items" + query); // clean
const suffix = q ? q : "";
fetch(process.env.API + "/items" + suffix); // reported
"#,
            ),
            (
                "a URL a closure sends or assigns",
                r#"
async function read(retry) {
  const url = "https://api.example.com/items/" + source();
  const open = "https://" + source() + "/items";
  await retry(() => fetch(url)); // clean
  await retry(() => fetch(open)); // reported
  let next = "https://api.example.com/items";
  await retry((page) => {
    next = "https://api.example.com/items?page=" + source();
  });
  await fetch(next); // clean
  let target = "https://api.example.com/items/" + source();
  await retry(() => {
    target = source();
  });
  await fetch(target); // reported
}
"#,
            ),
            (
                "a helper that calls itself, and one that hands on what it gets",
                r#"
function grow(url, parts) {
  return parts.length ? grow(url + parts[0], parts.slice(1)) : url;
}
function keep(url) {
  return url;
}
fetch(grow("https://api.example.com", source().split(","))); // reported
fetch(keep(keep("https://api.example.com/items/" + source()))); // clean
fetch(keep(keep("https://api.example.com" + source()))); // reported
"#,
            ),
            (
                "a default a caller leaves out",
                r#"
function read(url = source()) {
  return fetch(url); // reported
}
read("https://api.example.com/items/" + source());
read();
"#,
            ),
        ],
    );
}

#[test]
fn a_helper_or_a_branch_places_its_part_by_the_text_around_it_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "a helper builds the URL and more text follows",
                r#"
def item_url(item):
    return f"https://api.example.com/items/{item}"


def host_url(host):
    return f"https://{host}/items"


requests.get(item_url(source()) + "?full=1", timeout=5)  # clean
requests.get(f"{item_url(source())}&page={source()}", timeout=5)  # clean
requests.get(host_url(source()) + "?full=1", timeout=5)  # reported
"#,
            ),
            (
                "a helper builds the query and an operator joins it",
                r#"
from settings import API_URL


def query(value):
    if value:
        return "?" + value
    return ""


def anything(value):
    return value


url = API_URL + query(source())
requests.get(url, timeout=5)  # clean
url = API_URL
url += query(source())
requests.get(url, timeout=5)  # clean
requests.get(API_URL + anything(source()), timeout=5)  # reported
requests.get(API_URL % anything(source()), timeout=5)  # reported
"#,
            ),
            (
                "a slash after a host that constant text begins",
                r#"
import os

PORT = os.environ["PORT"]
HOST = os.environ["HOST"]
ORIGIN = "https://api.example.com" if os.environ.get("LIVE") else "http://localhost:8000"


def region_origin(region):
    return f"https://{region}.example.com"


def at_api(rest):
    return "https://api.example.com" + rest


requests.get(f"http://localhost:{PORT}/{source()}", timeout=5)  # clean
requests.get("http://127.0.0.1:%s/%s" % (PORT, source()), timeout=5)  # clean
requests.get("http://127.0.0.1:{}{}".format(PORT, source()), timeout=5)  # reported
requests.get(f"https://{HOST}:{PORT}/{source()}", timeout=5)  # clean
requests.get(f"https://{HOST}:{PORT}@{source()}/items", timeout=5)  # reported
requests.get(f"https://{HOST}/{source()}", timeout=5)  # reported
requests.get(f"https:/{HOST}/{source()}", timeout=5)  # reported
requests.get(f"{HOST}:{PORT}/{source()}", timeout=5)  # reported
requests.get(at_api(source() + "/items"), timeout=5)  # reported
requests.get(at_api(f"{HOST}{source()}"), timeout=5)  # reported
requests.get(at_api(f"{HOST}/{source()}"), timeout=5)  # clean
requests.get(f"{ORIGIN}/{source()}", timeout=5)  # clean
requests.get(f"{ORIGIN}{source()}", timeout=5)  # reported
requests.get(region_origin(HOST) + "/" + source(), timeout=5)  # clean
requests.get(region_origin(source()) + "/" + HOST, timeout=5)  # reported
"#,
            ),
            (
                "a helper returns the base",
                r#"
import os


def api_root():
    return "https://api.example.com/v1/"


def configured():
    return os.environ["API"] + "/v1/"


def api_origin():
    return "https://api.example.com"


requests.get(api_root() + source(), timeout=5)  # clean
requests.get(configured() + source(), timeout=5)  # clean
requests.get(api_origin() + source(), timeout=5)  # reported
"#,
            ),
            (
                "parameters added step by step",
                r#"
url = "https://api.example.com/items?sort=asc"
if len(url) > 3:
    url += f"&q={source()}"
for tag in source().split(","):
    url += "&tag=" + tag
requests.get(url, timeout=5)  # clean

origin = "https://api.example.com"
for part in source().split(","):
    origin += part
requests.get(origin, timeout=5)  # reported
"#,
            ),
            (
                "a base URL a module builds",
                r#"
import os

API = os.environ["API_HOST"] + "/api/v1/"
HOST = os.environ["API_HOST"]


def read(item):
    requests.get(API + item, timeout=5)  # clean
    requests.get(HOST + item, timeout=5)  # reported


read(source())
"#,
            ),
        ],
    );
}

#[test]
fn only_plus_joins_its_operands_in_order_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "a format that is not written where it is filled in",
                r#"
import os

ITEMS = "https://%s/items"
NAMED = "https://%(host)s/items"
REGION = "https://%s.example.com/items"
LINK = "https://%s/%s"


def items_format():
    return "https://%s/items"


def region_format(europe):
    if europe:
        return "https://%s.eu.example.com/items"
    return "https://%s.example.com/items"


def read():
    requests.get(ITEMS % source(), timeout=5)  # reported
    requests.get(ITEMS % (source(),), timeout=5)  # reported
    requests.get(NAMED % {"host": source()}, timeout=5)  # reported
    requests.get(LINK % ("api.example.com", source()) + "/x", timeout=5)  # clean
    chosen = ITEMS if os.environ.get("EUROPE") else REGION
    requests.get(chosen % source(), timeout=5)  # reported
    requests.get(chosen % source() + "?full=1", timeout=5)  # reported
    requests.get(items_format() % source(), timeout=5)  # reported
    requests.get(region_format(os.environ.get("EUROPE")) % source(), timeout=5)  # reported
    built = "https://" + os.environ["PREFIX"]
    requests.get((built + "%s/items") % source(), timeout=5)  # reported
    requests.get((built + "/items/%s") % source(), timeout=5)  # reported
    url = ITEMS
    url %= source()
    requests.get(url, timeout=5)  # reported
"#,
            ),
            (
                "a format in the path of a known host",
                r#"
ITEM = "items/%s"
API = "https://api.example.com/"


def read():
    requests.get(API + ITEM % source(), timeout=5)  # clean
    requests.get("https://api.example.com/" + ITEM % (source(),), timeout=5)  # clean
    requests.get("https://api.example.com/items/%s" % source(), timeout=5)  # clean
"#,
            ),
            (
                "text that is repeated, and a path whose last part may be absolute",
                r#"
from pathlib import PurePosixPath

from flask import redirect


def show():
    if source():
        return redirect("/" * 2 + source())  # reported
    if source():
        return redirect(str(PurePosixPath("/items") / source()))  # reported
    return redirect(2 * source())  # reported
"#,
            ),
            (
                "values joined by plus",
                r#"
import os

V1 = "https://api.example.com/v1/"
V2 = "https://api.example.com/v2/"


def read():
    base = V1 if os.environ.get("V1") else V2
    requests.get(base + source(), timeout=5)  # clean
    requests.get(base + (source() + os.environ["SUFFIX"]), timeout=5)  # clean
    requests.get(source() + base, timeout=5)  # reported
    url = base
    url += source()
    requests.get(url, timeout=5)  # clean
"#,
            ),
        ],
    );
}

#[test]
fn a_text_filled_in_away_from_where_it_is_written_places_its_arguments() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "a text of the module",
                r#"
ITEMS = "https://api.example.com/items/{}"
SEARCH = "https://api.example.com/search?q={query}&sort={order}"
NUMBERED = "https://api.example.com/{1}/{0}"
LINK = "https://{host}/{item}"
BRACES = "https://api.example.com/{{all}}/{}"
OPEN = "https://api.example.com{}"
HOST = "https://{}/items"
PORT = "https://api.example.com:{}/items"
USER = "https://{}@api.example.com/items"
SCHEME = "{}://api.example.com/items"
PATH = "/{}"


def read():
    requests.get(ITEMS.format(source()), timeout=5)  # clean
    requests.get(ITEMS.format(source()) + "&page=" + source(), timeout=5)  # clean
    requests.get(f"{ITEMS.format(source())}&page={source()}", timeout=5)  # clean
    requests.get(SEARCH.format(query=source(), order="name"), timeout=5)  # clean
    requests.get(NUMBERED.format(source(), "items"), timeout=5)  # clean
    requests.get(LINK.format(host="api.example.com", item=source()), timeout=5)  # clean
    requests.get(LINK.format(host=source(), item="1"), timeout=5)  # reported
    requests.get(BRACES.format(source()), timeout=5)  # clean
    requests.get(OPEN.format(source()), timeout=5)  # reported
    requests.get(OPEN.format("/items") + source(), timeout=5)  # clean
    requests.get(HOST.format(source()), timeout=5)  # reported
    requests.get(PORT.format(source()), timeout=5)  # reported
    requests.get(USER.format(source()), timeout=5)  # reported
    requests.get(SCHEME.format(source()), timeout=5)  # reported
    requests.get(PATH.format(source()), timeout=5)  # reported
"#,
            ),
            (
                "one of a few texts",
                r#"
import os

ITEMS = "https://api.example.com/items/{id}"
ORDERS = "https://orders.example.com/v1/{id}"
PAGES = "https://pages.example.com/{0}"
OPEN = "https://api.example.com{id}"


def fetch(url):
    return requests.get(url, timeout=5)  # clean


def fetch_any(url):
    return requests.get(url, timeout=5)  # reported


def read(kind):
    url = ITEMS if kind == "item" else ORDERS
    requests.get(url.format(id=source()), timeout=5)  # clean
    fetch(url.format(id=source()))
    match kind:
        case "order":
            url = ORDERS
        case _:
            url = ITEMS
    requests.get(url.format(id=source()), timeout=5)  # clean
    page, seconds = PAGES, 5
    requests.get(page.format(source()), timeout=seconds)  # clean
    # A list may be changed before it is unpacked.
    both = [ITEMS, OPEN]
    both.reverse()
    template, last = both
    requests.get(template.format(id=source()), timeout=5)  # reported
    url = ITEMS if kind == "item" else OPEN
    requests.get(url.format(id=source()), timeout=5)  # reported
    fetch_any(url.format(id=source()))
    url = ITEMS if kind == "item" else os.environ["ORDERS_URL"]
    requests.get(url.format(id=source()), timeout=5)  # reported


read(os.environ["KIND"])
"#,
            ),
            (
                "a text joined from others, and one of an enclosing function",
                r#"
import os

API = "https://api.example.com"
ITEMS = API + "/items/{}"
HOST = API + ".{}/items"


def read():
    requests.get(ITEMS.format(source()), timeout=5)  # clean
    requests.get(HOST.format(source()), timeout=5)  # reported
    requests.get((API + "/orders/{}").format(source()), timeout=5)  # clean


def reader():
    template = API + "/orders/{}"

    def read_later():
        requests.get(template.format(source()), timeout=5)  # reported

    template = os.environ["ORDERS_URL"]
    return read_later


reader()()
"#,
            ),
            (
                "an attribute, which something else may set",
                r#"
import os


class Buoy:
    def __init__(self):
        self.chart = "https://api.example.com/buoys/{}"

    def tow(self, port):
        self.chart = "https://api.example.com:" + port + "/buoys/{}"

    def ring(self, bell):
        requests.get(self.chart.format(bell), timeout=5)  # reported


class Moored:
    def __init__(self, chart="https://api.example.com/buoys/{}"):
        self.chart = chart

    def ring(self, bell):
        requests.get(self.chart.format(bell), timeout=5)  # reported


class Adrift:
    chart = "https://api.example.com/buoys/{}"

    def __init__(self):
        setattr(self, "chart", os.environ["BUOYS_URL"])

    def ring(self, bell):
        requests.get(self.chart.format(bell), timeout=5)  # reported


buoy = Buoy()
buoy.tow(source())
buoy.ring(source())
Moored(os.environ["BUOYS_URL"]).ring(source())
Adrift().ring(source())
"#,
            ),
            (
                "a text that is not known",
                r#"
import os

ITEMS = "https://api.example.com/items/{}"
SETTING = os.environ.get("ITEMS_URL", "https://api.example.com/items/{}")
CHANGED = "https://api.example.com/items/{}"
TEXTS = {"items": "https://api.example.com/items/{}"}


def configure(url):
    global CHANGED
    CHANGED = url


def read(url, given):
    requests.get(SETTING.format(source()), timeout=5)  # reported
    requests.get(CHANGED.format(source()), timeout=5)  # reported
    requests.get(TEXTS[given].format(source()), timeout=5)  # reported
    requests.get(url.format(source()), timeout=5)  # reported
    requests.get(source().format("items"), timeout=5)  # reported
    requests.get((ITEMS + source()).format("items"), timeout=5)  # reported


configure(os.environ["ITEMS_URL"])
read(os.environ["ITEMS_URL"], os.environ["KIND"])
"#,
            ),
            (
                "a field that is no plain one, and arguments that are not written out",
                r#"
ATTRIBUTE = "https://api.example.com/items/{0.id}"
PADDED = "https://api.example.com/items/{:>8}"
ITEMS = "https://api.example.com/items/{}"
NAMED = "https://api.example.com/items/{item}"


def read():
    requests.get(ATTRIBUTE.format(source()), timeout=5)  # reported
    requests.get(PADDED.format(source()), timeout=5)  # reported
    requests.get(ITEMS.format(*source()), timeout=5)  # reported
    requests.get(NAMED.format(**source()), timeout=5)  # reported
    requests.get(NAMED.format_map(source()), timeout=5)  # reported
"#,
            ),
            (
                "a method of the program with the same name",
                r#"
class Link:
    def format(self, item):
        return item


ITEMS = Link()


def read():
    requests.get(ITEMS.format(source()), timeout=5)  # reported
"#,
            ),
        ],
    );
}

#[test]
fn a_text_the_percent_operator_fills_in_places_its_arguments() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "a text of the module",
                r#"
ITEMS = "https://api.example.com/items/%s"
PAGES = "https://api.example.com/shelves/%d?sort=%s"
LINK = "https://%s/items/%s"
NAMED = "https://%(host)s/items/%(item)s"
ESCAPED = "https://api.example.com/a%%2Fb/%s"
OPEN = "https://api.example.com%s"
HOST = "https://%s.example.com/items"
PORT = "https://api.example.com:%s/items"
USER = "https://%s@api.example.com/items"
SCHEME = "%s://api.example.com/items"
PATH = "/%s"


def read():
    requests.get(ITEMS % source(), timeout=5)  # clean
    requests.get(ITEMS % (source(),), timeout=5)  # clean
    requests.get(ITEMS % source() + "?page=" + source(), timeout=5)  # clean
    requests.get(f"{ITEMS % source()}?page={source()}", timeout=5)  # clean
    requests.get(PAGES % (1, source()), timeout=5)  # clean
    requests.get(LINK % ("api.example.com", source()), timeout=5)  # clean
    requests.get(LINK % (source(), "1"), timeout=5)  # reported
    requests.get(NAMED % {"host": "api.example.com", "item": source()}, timeout=5)  # clean
    requests.get(NAMED % {"host": source(), "item": "1"}, timeout=5)  # reported
    requests.get(NAMED % {"host": "a", "item": "1", "host": source()}, timeout=5)  # reported
    requests.get(ESCAPED % source(), timeout=5)  # clean
    requests.get(OPEN % source(), timeout=5)  # reported
    requests.get(OPEN % "/items/" + source(), timeout=5)  # clean
    requests.get(HOST % source(), timeout=5)  # reported
    requests.get(PORT % source(), timeout=5)  # reported
    requests.get(USER % source(), timeout=5)  # reported
    requests.get(SCHEME % source(), timeout=5)  # reported
    requests.get(PATH % source(), timeout=5)  # reported
"#,
            ),
            (
                "a text that is repeated, maybe not once",
                r#"
import os

ITEMS = "https://api.example.com/items/%s"
BASE = "https://api.example.com/"


def read(count):
    requests.get(BASE * 0 + source(), timeout=5)  # reported
    requests.get(BASE * count + source(), timeout=5)  # reported
    requests.get(BASE * bool(count) + source(), timeout=5)  # reported
    requests.get(f"{BASE * count}{source()}", timeout=5)  # reported
    requests.get(ITEMS * count + source(), timeout=5)  # reported
    # With a tuple, a dict or a text on its right side the operator can only be `%`.
    requests.get(ITEMS % (count,) + source(), timeout=5)  # clean
    requests.get(ITEMS % "1" + source(), timeout=5)  # clean
    requests.get(ITEMS % f"{count}/" + source(), timeout=5)  # clean
    requests.get(ITEMS % count + source(), timeout=5)  # reported


read(os.environ.get("COUNT"))
"#,
            ),
            (
                "an operator that the right side brings",
                r#"
from pathlib import PurePosixPath

from flask import redirect

ITEMS = "/items"


def show():
    if source():
        return redirect(str(ITEMS / PurePosixPath(source())))  # reported
    if source():
        return redirect(str("/items" / PurePosixPath(source())))  # reported
    last = PurePosixPath(source())
    return redirect(f"{ITEMS / last}")  # reported
"#,
            ),
            (
                "one of a few texts, and a URL that a function is given",
                r#"
import os

ITEMS = "https://api.example.com/items/%s"
ORDERS = "https://orders.example.com/%s"
SITE = "https://%s/items"


def fetch(url):
    return requests.get(url, timeout=5)  # clean


def fetch_any(url):
    return requests.get(url, timeout=5)  # reported


def read(kind):
    url = ITEMS if kind else ORDERS
    requests.get(url % source(), timeout=5)  # clean
    fetch(url % source())
    fetch_any(ITEMS % source())
    fetch_any(SITE % source())
    url = ITEMS if kind else SITE
    requests.get(url % source(), timeout=5)  # reported


read(os.environ.get("KIND"))
"#,
            ),
            (
                "arguments that are held by a name",
                r#"
LINK = "https://%s/piers/%s/%s"
PATHS = "https://api.example.com/%s/%s"
NAMED = "https://%(host)s/items/%(item)s"
NAMED_PATHS = "https://api.example.com/%(kind)s/%(item)s"


def read(kind):
    berth = ("api.example.com", "north", source())
    requests.get(LINK % berth, timeout=5)  # clean
    berth = (source(), "north", "1") if kind else ("api.example.com", "south", "2")
    requests.get(LINK % berth, timeout=5)  # reported
    requests.get(PATHS % source(), timeout=5)  # clean
    requests.get(LINK % source(), timeout=5)  # reported
    requests.get(LINK % (*source(),), timeout=5)  # reported
    fields = {"kind": "books", "item": source()}
    requests.get(NAMED_PATHS % fields, timeout=5)  # clean
    requests.get(NAMED_PATHS % source(), timeout=5)  # clean
    requests.get(NAMED % source(), timeout=5)  # reported
    requests.get(NAMED % {"host": "api.example.com", **source()}, timeout=5)  # reported
    # What was stored into the dict since is not one of the entries it was made with.
    fields = {"host": "api.example.com", "item": "1"}
    fields["host"] = source()
    requests.get(NAMED % fields, timeout=5)  # reported
    fields = {"host": "api.example.com", "item": "1"}
    fields.update(source())
    requests.get(NAMED % fields, timeout=5)  # reported


read("item")
"#,
            ),
            (
                "a text that is not known, and a field that is no plain one",
                r#"
import os

SETTING = os.environ["ITEMS_URL"]
CUT = "https://api.example.com/items/%.8s"
QUOTED = "https://api.example.com/items/%r"
PADDED = "https://api.example.com/items/%*d"


def read():
    requests.get(SETTING % source(), timeout=5)  # reported
    requests.get(source() % "items", timeout=5)  # reported
    requests.get(CUT % source(), timeout=5)  # reported
    requests.get(QUOTED % source(), timeout=5)  # reported
    requests.get(PADDED % (8, source()), timeout=5)  # reported
"#,
            ),
        ],
    );
}

/// Something may give a name of a module another text without a statement that shows it.
#[test]
fn a_text_of_the_module_that_something_else_may_change_is_not_read() {
    let snippet = |change: &str, end: &str| {
        format!(
            r#"
import importlib
import os
import sys

ITEMS = "https://api.example.com/items/{{}}"
{change}


def read():
    requests.get(ITEMS.format(source()), timeout=5)  # {end}
"#
        )
    };
    check(
        LangFamily::Python,
        PYTHON,
        &[("unchanged", &snippet("", "clean"))],
    );
    for change in [
        "from local_settings import *",
        "globals()['ITEMS'] = os.environ['ITEMS']",
        "for name in os.environ: globals()[name] = os.environ[name]",
        "globals().update(os.environ)",
        "locals().update(os.environ)",
        "vars().update(os.environ)",
        "exec(open('local_settings.py').read())",
        "sys.modules[__name__].ITEMS = os.environ['ITEMS']",
        "sys.modules[__name__].__dict__['ITEMS'] = os.environ['ITEMS']",
        "sys.modules[__name__].__dict__.update(os.environ)",
        "vars(sys.modules[__name__]).update(os.environ)",
        "setattr(sys.modules[__name__], 'ITEMS', os.environ['ITEMS'])",
        "for name in os.environ: setattr(sys.modules[__name__], name, os.environ[name])",
        "importlib.import_module(__name__).ITEMS = os.environ['ITEMS']",
        "for name in os.environ: setattr(importlib.import_module(__name__), name, os.environ[name])",
    ] {
        check(
            LangFamily::Python,
            PYTHON,
            &[(change, &snippet(change, "reported"))],
        );
    }
}

/// The same for a text that another module of the project holds, read by a name of its own and
/// through the module.
#[test]
fn a_text_of_another_module_is_read_unless_something_else_may_change_it() {
    let read = |own: &str, through: &str| {
        format!(
            r#"import links
import requests
from hunterkai_test import source
from links import ITEMS


def read():
    requests.get(ITEMS.format(source()), timeout=5)  # {own}
    requests.get(links.ITEMS.format(source()), timeout=5)  # {through}
"#
        )
    };
    let links = "ITEMS = \"https://api.example.com/items/{}\"\n";
    let started = |change: &str, own: &str, through: &str| {
        let start = format!("import importlib\nimport os\nimport sys\n\n{change}\n");
        let files = [
            ("app.py", read(own, through)),
            ("links.py", links.to_string()),
            ("start.py", start),
        ];
        let files = files.each_ref().map(|(path, text)| (*path, text.as_str()));
        check_tree(change, &files);
    };
    started("", "clean", "clean");
    for change in [
        "import links\nlinks.ITEMS = os.environ['ITEMS']",
        "import links\nsetattr(links, 'ITEMS', os.environ['ITEMS'])",
        "import links\nfor name in os.environ: setattr(links, name, os.environ[name])",
        "import links\nlinks.__dict__['ITEMS'] = os.environ['ITEMS']",
        "import links\nlinks.__dict__.update(os.environ)",
        "import links\nvars(links).update(os.environ)",
        "import links\nfrom library import configure\nconfigure(links)",
        "importlib.import_module('links').ITEMS = os.environ['ITEMS']",
        "def put(module, name, value): setattr(module, name, value)\n\
         for name in os.environ: put(sys.modules['links'], name, os.environ[name])",
        "import library\nsys.modules['links'] = library.links",
        "import library\nsys.modules.update(links=library.links)",
        "from app import read\nread.__globals__.update(os.environ)",
    ] {
        started(change, "reported", "reported");
    }
    // The names that the module with the request has for them.
    started(
        "import app\napp.ITEMS = os.environ['ITEMS']",
        "reported",
        "clean",
    );
    started(
        "import app, library\napp.links = library.links",
        "clean",
        "reported",
    );
    let local = format!("{links}from local_links import *\n");
    check_tree(
        "a star import",
        &[
            ("app.py", &read("reported", "reported")),
            ("links.py", &local),
        ],
    );
}

/// The analysis does not read a field of an object at the start of a URL: these are the ways in
/// which it may hold another address than the one that is written there.
#[test]
fn an_address_that_an_object_holds_may_be_another_one_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "a URL kept in an attribute",
                r#"
class Moved:
    def __init__(self, item):
        self.url = "https://api.example.com/items/" + item

    def move(self, url):
        self.url = url

    def read(self):
        requests.get(self.url, timeout=5)  # reported


class Filled:
    def __init__(self, item):
        self.url = "https://api.example.com/items/" + item

    def read(self):
        requests.get(self.url, timeout=5)  # reported


class Page:
    def __init__(self, item):
        self.item = item
        self.url = "https://api.example.com/items/" + item

    def read(self):
        requests.get(self.url, timeout=5)  # reported


class Mirror(Page):
    @property
    def url(self):
        return "https://" + self.item

    @url.setter
    def url(self, value):
        pass


moved = Moved(source())
moved.move(source())
moved.read()
filled = Filled(source())
for name, value in source().items():
    setattr(filled, name, value)
filled.read()
Mirror(source()).read()
"#,
            ),
            (
                "an address that is chosen later",
                r#"
import os

from settings_library import configure


class Chosen:
    base = "https://api.example.com/"

    def __init__(self, base):
        if base:
            self.base = base

    def read(self):
        requests.get(self.base + source(), timeout=5)  # reported


class Copied:
    base = "https://api.example.com/"

    def __init__(self, options):
        self.__dict__.update(options)

    def read(self):
        requests.get(self.base + source(), timeout=5)  # reported


class Handed:
    base = "https://api.example.com/"

    def __init__(self):
        configure(self)

    def read(self):
        requests.get(self.base + source(), timeout=5)  # reported


class Client:
    base = "https://api.example.com/"

    def read(self):
        requests.get(self.base + source(), timeout=5)  # reported


CLIENTS = {"first": Client()}
for name, client in CLIENTS.items():
    client.base = os.environ[name]
ADDRESSES = {"items": "https://api.example.com/items/"}
for name in ADDRESSES:
    ADDRESSES[name] = os.environ[name]


def read():
    requests.get(ADDRESSES["items"] + source(), timeout=5)  # reported
    CLIENTS["first"].read()


Chosen(os.environ["API_URL"]).read()
Copied(os.environ).read()
Handed().read()
read()
"#,
            ),
        ],
    );
}

#[test]
fn an_address_that_an_object_holds_may_be_another_one_in_javascript() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "a URL kept in a field",
                r#"
class Moved {
  constructor(id) {
    this.url = "https://api.example.com/items/" + id;
  }

  move(url) {
    this.url = url;
  }

  read() {
    fetch(this.url); // reported
  }
}

const copy = (target, values) => {
  for (const name of Object.keys(values)) target[name] = values[name];
};
const page = { url: "https://api.example.com/items/" + source() };
copy(page, source());

const moved = new Moved(source());
moved.move(source());
moved.read();
fetch(page.url); // reported
"#,
            ),
            (
                "an address that is chosen later",
                r#"
import settings from "./settings.json";
import { configure } from "settings-library";

class Assigned {
  constructor(options) {
    this.base = "https://api.example.com/";
    Object.assign(this, options);
  }

  read() {
    fetch(this.base + source()); // reported
  }
}

class Client {
  constructor() {
    this.base = "https://api.example.com/";
  }

  read() {
    fetch(this.base + source()); // reported
  }
}

class Sibling {
  constructor(base = "https://api.example.com/") {
    this.base = base;
  }

  static at(base) {
    return new this(base);
  }

  read() {
    fetch(this.base + source()); // reported
  }
}

const clients = [new Client()];
clients.forEach((client) => {
  client.base = settings.base;
});
const handed = { base: "https://api.example.com/" };
configure(handed);

new Assigned(settings).read();
clients[0].read();
new Sibling().read();
Sibling.at(settings.base).read();
fetch(handed.base + source()); // reported
"#,
            ),
        ],
    );
    check_tree(
        "local settings merged into what a module exports",
        &[
            (
                "app.js",
                r#"const { source } = require("hunterkai_test");
const config = require("./config");

fetch(config.base + source()); // reported
"#,
            ),
            (
                "config.js",
                r#"module.exports = { base: "https://api.example.com/" };
Object.assign(module.exports, require("./local"));
"#,
            ),
        ],
    );
    check_tree(
        "settings of the machine written over what a module exports",
        &[
            (
                "app.js",
                r#"const { source } = require("hunterkai_test");
const service = require("./service");
const store = require("./store");

fetch(service.base + source()); // reported
fetch(store.base + source()); // reported
"#,
            ),
            (
                "service.js",
                r#"module.exports = { base: "https://api.example.com/" };
Object.assign(module.exports, { base: process.env.SERVICE_BASE });
"#,
            ),
            (
                "store.js",
                r#"exports.base = "https://store.example.com/";
for (const name of Object.keys(process.env)) exports[name] = process.env[name];
"#,
            ),
        ],
    );
}

#[test]
fn a_slash_after_an_address_of_the_operator_leaves_a_request_undecided_in_python() {
    check_conditions(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "a setting and a slash",
                r#"
import os

API = os.environ["API_URL"]
HOST = os.getenv("API_HOST", "api.example.com")
ITEMS = f"{API}/"


def read():
    requests.get(API + "/" + source(), timeout=5)  # undecided
    requests.get(f"{API}/{source()}", timeout=5)  # undecided
    requests.get(f"{API}/items-{source()}", timeout=5)  # undecided
    requests.get("{}/{}".format(API, source()), timeout=5)  # undecided
    requests.get(f"https://{HOST}/{source()}", timeout=5)  # undecided
    requests.get(ITEMS + source(), timeout=5)  # undecided
"#,
            ),
            (
                "a setting that an object, a class or a caller hands on",
                r#"
import os

from django.conf import settings
from flask import current_app
from pydantic_settings import BaseSettings


class Relay(BaseSettings):
    api: str = "https://api.example.com"


class Client:
    def __init__(self, base):
        self.base = base.rstrip("/")

    def item(self, name):
        return requests.get(f"{self.base}/{name}", timeout=5)  # undecided


def item(base, name):
    return requests.get(f"{base}/{name}", timeout=5)  # undecided


relay = Relay()
regions = {"eu": os.environ["EU_API"], "us": os.environ["US_API"]}
requests.get(f"{settings.API_URL}/{source()}", timeout=5)  # undecided
requests.get(f"{relay.api}/{source()}", timeout=5)  # undecided
requests.get(f"{current_app.config['API_URL']}/{source()}", timeout=5)  # undecided
requests.get(f"{regions[source()]}/{source()}", timeout=5)  # undecided
Client(os.environ["API_URL"]).item(source())
item(settings.API_URL, source())
"#,
            ),
            (
                "an address that somebody may have saved",
                r#"
import os

from flask import session
from pydantic_settings import BaseSettings

FALLBACK = os.environ["API_URL"]


class Mirror(BaseSettings):
    address: str = "https://mirror.example.com"


mirror = Mirror()


class Station:
    def __init__(self, row):
        self.address = row["address"]

    def ping(self, name):
        requests.get(f"{self.address}/{name}", timeout=5)  # listed


def ping(cursor, station, name):
    cursor.execute("SELECT address FROM stations")
    row = cursor.fetchone()
    requests.get(f"{row[0]}/{source()}", timeout=5)  # listed
    requests.get(f"https://{row[0]}/{source()}", timeout=5)  # listed
    requests.get(f"{row[0] or FALLBACK}/{source()}", timeout=5)  # listed
    requests.get(f"{FALLBACK}{row[0]}/{source()}", timeout=5)  # listed
    requests.get(f"{row[0].rstrip('/')}/{source()}", timeout=5)  # listed
    requests.get(f"{session['server']}/{source()}", timeout=5)  # listed
    requests.get(f"{station.address}/{source()}", timeout=5)  # listed
    requests.get(f"{os.getenv('API', row[0])}/{source()}", timeout=5)  # listed
    mirror.address = row[0]
    requests.get(f"{mirror.address}/{source()}", timeout=5)  # listed
    Station(row).ping(source())
"#,
            ),
            (
                "a settings object that a framework hands in, and what a parameter keeps",
                r#"
import os
from typing import Annotated

from fastapi import Depends
from pydantic_settings import BaseSettings

QUAY = os.environ["QUAY_URL"]
BERTHS = [{"api": "https://north.example.com"}, {"api": os.environ["SOUTH_URL"]}]


class Quay(BaseSettings):
    api: str = "https://quay.example.com"


def quay():
    return Quay()


def of_default(own: Quay = Depends(quay)):
    requests.get(f"{own.api}/{source()}", timeout=5)  # undecided


def of_type(own: Annotated[Quay, Depends(quay)]):
    requests.get(f"{own.api}/{source()}", timeout=5)  # undecided


class Pilot:
    def __init__(self, base=QUAY):
        self.base = base

    def guide(self):
        requests.get(f"{self.base}/{source()}", timeout=5)  # undecided


def moor(name, base=QUAY):
    requests.get(f"{base}/{name}", timeout=5)  # undecided


Pilot().guide()
moor(source())
for berth in BERTHS:
    requests.get(f"{berth['api']}/{source()}", timeout=5)  # undecided
"#,
            ),
            (
                "a parameter that keeps its default at one call of several",
                r#"
import os

QUAY = os.environ["QUAY_URL"]


class Pilot:
    def __init__(self, base=QUAY):
        self.base = base

    @classmethod
    def of(cls, row):
        return cls(row["address"])

    def guide(self):
        requests.get(f"{self.base}/{source()}", timeout=5)  # listed


def moor(name, base=QUAY):
    requests.get(f"{base}/{name}", timeout=5)  # listed


def tow(name, base=QUAY):
    requests.get(f"{base}/{name}", timeout=5)  # listed


def visit(cursor):
    row = cursor.fetchone()
    Pilot().guide()
    Pilot.of(row).guide()
    moor(source())
    moor(source(), row["address"])
    tow(source())
    tow(source(), **{"base": row["address"]})
"#,
            ),
            (
                "an object of the program on one way, a saved one on another",
                r#"
import os

from django.conf import settings
from pydantic_settings import BaseSettings

QUAY = {"api": "https://quay.example.com"}
SHARED = {"api": "https://shared.example.com"}
KEYED = {"api": "https://keyed.example.com"}
BERTHS = [{"api": "https://north.example.com"}]


class Quay(BaseSettings):
    api: str = "https://quay.example.com"


quay = Quay()


class Pilot:
    def __init__(self, holder):
        self.holder = holder

    def guide(self):
        requests.get(f"{self.holder.api}/{source()}", timeout=5)  # listed


def guide(holder):
    requests.get(f"{holder['api']}/{source()}", timeout=5)  # listed


def choose(row):
    return row or quay


def visit(cursor):
    row = cursor.fetchone()
    holder = row or QUAY
    requests.get(f"{holder['api']}/{source()}", timeout=5)  # listed
    requests.get(f"{(row or quay).api}/{source()}", timeout=5)  # listed
    requests.get(f"{(row or settings).QUAY_URL}/{source()}", timeout=5)  # listed
    requests.get(f"{choose(row).api}/{source()}", timeout=5)  # listed
    joined = {"api": "https://quay.example.com", **row}
    requests.get(f"{joined['api']}/{source()}", timeout=5)  # listed
    SHARED.update(row)
    requests.get(f"{SHARED['api']}/{source()}", timeout=5)  # listed
    for name, value in row.items():
        KEYED[name] = value
    requests.get(f"{KEYED['api']}/{source()}", timeout=5)  # listed
    BERTHS.append(row)
    for berth in BERTHS:
        requests.get(f"{berth['api']}/{source()}", timeout=5)  # listed
    guide(QUAY)
    guide(row)
    Pilot(quay).guide()
    Pilot(row).guide()
"#,
            ),
            (
                "an address that an inner function takes from a saved row",
                r#"
import os


def visit(rows, wanted):
    base = None

    def take(row):
        nonlocal base
        if row["name"] == wanted:
            base = row["address"]

    for row in rows:
        take(row)
    requests.get(f"{base}/{source()}", timeout=5)  # listed


def tow(rows, wanted):
    base = os.environ["QUAY_URL"]

    def take(row):
        nonlocal base
        base = row["address"]

    def call():
        requests.get(f"{base}/{source()}", timeout=5)  # listed

    for row in rows:
        take(row)
    call()
    requests.get(f"{base}/{source()}", timeout=5)  # listed
"#,
            ),
            (
                "an address that an inner function only reads",
                r#"
import os


def quays():
    base = os.environ["QUAY_URL"]
    fixed = "https://quay.example.com/v1"
    regions = {"north": os.environ["NORTH_URL"]}

    def call(name):
        requests.get(f"{base}/{name}", timeout=5)  # undecided
        requests.get(f"{fixed}/{name}", timeout=5)  # undecided
        requests.get(f"{regions['north']}/{name}", timeout=5)  # undecided

    return call


quays()(source())
"#,
            ),
            (
                "what an object in the settings gives, and settings with other fields",
                r#"
import os

from flask import current_app
from pydantic_settings import BaseSettings


class Quay(BaseSettings):
    api: str = "https://quay.example.com"


quay = Quay()


def visit(cursor):
    row = cursor.fetchone()
    saved = current_app.config["STORE"].get("address")
    requests.get(f"{saved}/{source()}", timeout=5)  # listed
    first = current_app.config["DATABASE"].execute("SELECT address FROM quays").fetchone()
    requests.get(f"{first[0]}/{source()}", timeout=5)  # listed
    changed = quay.model_copy(update={"api": row["address"]})
    requests.get(f"{changed.api}/{source()}", timeout=5)  # listed
    copied = quay.copy(update={"api": row["address"]})
    requests.get(f"{copied.api}/{source()}", timeout=5)  # listed


def tow():
    api = current_app.config.get("API_URL")
    requests.get(f"{api.strip().rstrip('/')}/{source()}", timeout=5)  # undecided
    first = os.environ["API_URLS"].split(",")[0]
    requests.get(f"{first}/{source()}", timeout=5)  # undecided
    copied = quay.model_copy()
    requests.get(f"{copied.api}/{source()}", timeout=5)  # undecided
"#,
            ),
            (
                "fields that are set under a name the code does not write",
                r#"
import os

from pydantic_settings import BaseSettings


class Quay:
    api = os.environ["QUAY_URL"]


class Pilot:
    api = os.environ["PILOT_URL"]

    def __init__(self, **options):
        for name, value in options.items():
            setattr(self, name, value)

    def guide(self):
        requests.get(f"{self.api}/{source()}", timeout=5)  # listed


class Harbour(BaseSettings):
    api: str = "https://harbour.example.com"


class Mole:
    api = os.environ["MOLE_URL"]
    lamps = 3


quay = Quay()
harbour = Harbour()
mole = Mole()


def visit(cursor):
    for name, value in cursor.execute("SELECT name, value FROM settings"):
        setattr(quay, name, value)
        setattr(harbour, name, value)
    setattr(mole, "lamps", cursor.fetchone()[0])
    requests.get(f"{quay.api}/{source()}", timeout=5)  # listed
    requests.get(f"{harbour.api}/{source()}", timeout=5)  # listed
    requests.get(f"{mole.api}/{source()}", timeout=5)  # undecided
    Pilot(**cursor.fetchone()).guide()
"#,
            ),
            (
                "an address in an object that a function returns or that is spread into another",
                r#"
import os

HOME = {"api": os.environ["QUAY_URL"], "lamps": 3}


def saved(cursor, name):
    cursor.execute("SELECT address FROM quays WHERE name = %s", (name,))
    row = cursor.fetchone()
    if row is None:
        return None
    return {"api": row[0], "lamps": 2}


def taken(row):
    chart = {"lamps": 2}
    chart["api"] = row[0]
    return chart


def night():
    return {"api": os.environ["NIGHT_URL"], "lamps": 9}


def lamps_of(row):
    return {"lamps": row[1]}


class Pilot:
    def __init__(self, options):
        self.chart = {"api": os.environ["PILOT_URL"], "lamps": 1, **options}

    def guide(self):
        requests.get(f"{self.chart['api']}/{source()}", timeout=5)  # listed


class Mole:
    def __init__(self, options):
        self.chart = {"api": os.environ["MOLE_URL"], "lamps": 1, **options}

    def moor(self):
        requests.get(f"{self.chart['api']}/{source()}", timeout=5)  # undecided


def tow(chart=HOME):
    requests.get(f"{chart['api']}/{source()}", timeout=5)  # listed


def berth(chart=HOME):
    requests.get(f"{chart['api']}/{source()}", timeout=5)  # undecided


def visit(cursor, name):
    found = saved(cursor, name) or HOME
    requests.get(f"{found['api']}/{source()}", timeout=5)  # listed
    chosen = saved(cursor, name)
    if chosen is None:
        chosen = HOME
    requests.get(f"{chosen['api']}/{source()}", timeout=5)  # listed
    either = night() if name else HOME
    requests.get(f"{either['api']}/{source()}", timeout=5)  # undecided

    joined = {"api": os.environ["MOLE_URL"], **saved(cursor, name)}
    requests.get(f"{joined['api']}/{source()}", timeout=5)  # listed
    built = {"api": os.environ["MOLE_URL"], **taken(cursor.fetchone())}
    requests.get(f"{built['api']}/{source()}", timeout=5)  # listed
    lit = {"api": os.environ["MOLE_URL"], **lamps_of(cursor.fetchone())}
    requests.get(f"{lit['api']}/{source()}", timeout=5)  # undecided
    fixed = {**saved(cursor, name), "api": os.environ["MOLE_URL"]}
    requests.get(f"{fixed['api']}/{source()}", timeout=5)  # undecided
    for api in [os.environ["QUAY_URL"], *[row[0] for row in cursor.fetchall()]]:
        requests.get(f"{api}/{source()}", timeout=5)  # listed
    for api in [os.environ["QUAY_URL"], *["https://quay.example.com"]]:
        requests.get(f"{api}/{source()}", timeout=5)  # undecided

    Pilot({"api": cursor.fetchone()[0]}).guide()
    Mole({"lamps": cursor.fetchone()[1]}).moor()
    tow()
    tow(saved(cursor, name))
    berth()
    berth(night())
"#,
            ),
            (
                "a path that callers start with a slash",
                r#"
import os

from flask import Flask

app = Flask(__name__)
app.config["API_URL"] = os.environ["API_URL"]


def call(path):
    return requests.get(app.config["API_URL"] + path, timeout=5)  # undecided


def call_any(path):
    return requests.get(app.config["API_URL"] + path, timeout=5)  # listed


call("/" + source())
call("/items/" + source())
call_any("/" + source())
call_any(source())
"#,
            ),
            (
                "no slash, or two",
                r#"
import os

API = os.environ["API_URL"]

requests.get(API + source(), timeout=5)  # listed
requests.get(f"{API}{source()}/items", timeout=5)  # listed
requests.get(f"{API}//{source()}", timeout=5)  # listed
requests.get(f"{API}.{source()}/items", timeout=5)  # listed
requests.get(f"{API}:{source()}", timeout=5)  # listed
requests.get(f"{source()}/{source()}", timeout=5)  # listed
requests.get(f"{API}{source()}/{source()}", timeout=5)  # listed
"#,
            ),
            (
                "an address that the program itself may leave out",
                r#"
import os


def read(lang, secure):
    base = os.environ["API_URL"] or ""
    requests.get(f"{base}/{source()}", timeout=5)  # listed
    prefix = "/de" if lang == "de" else ""
    requests.get(f"{prefix}/{source()}", timeout=5)  # listed
    scheme = "https:" if secure else "http:"
    requests.get(f"{scheme}/{source()}", timeout=5)  # listed
    host = "" if secure else os.environ["HOST"]
    requests.get(f"https://{host}/{source()}", timeout=5)  # listed
"#,
            ),
            (
                "a path that is joined to a base",
                r#"
import os
from urllib.parse import urljoin

API = os.environ["API_URL"]
PREFIX = os.environ.get("API_START", "")
SECTION = os.environ["API_SECTION"]


def item_path():
    return f"{PREFIX}/{source()}"


requests.get(urljoin("https://api.example.com", f"{PREFIX}/{source()}"), timeout=5)  # listed
requests.get(urljoin(API, SECTION + "/" + source()), timeout=5)  # listed
requests.get(urljoin(API, item_path()), timeout=5)  # listed
requests.get(urljoin(f"{API}/{source()}", "items"), timeout=5)  # undecided
"#,
            ),
            (
                "one way of several is certain",
                r#"
import os

API = os.environ["API_URL"]


def read(whole):
    url = f"{API}/{source()}"
    if whole:
        url = source()
    requests.get(url, timeout=5)  # listed
"#,
            ),
        ],
    );
}

#[test]
fn a_slash_after_an_address_of_the_operator_leaves_a_request_undecided_in_javascript() {
    check_conditions(
        LangFamily::Js,
        JS,
        &[
            (
                "a setting and a slash",
                r#"
const base = process.env.API_URL;
fetch(`${base}/${source()}`); // undecided
fetch(base + "/" + source()); // undecided
fetch(`${base.replace(/\/$/, "")}/${source()}`); // undecided
fetch(`${base || "http://localhost:3000"}/${source()}`); // undecided
fetch(`https://${process.env.API_HOST}/${source()}`); // undecided
fetch(new URL(`${base}/${source()}`)); // undecided

const call = (path) => fetch(`${base}${path}`); // undecided
call(`/items/${source()}`);
call(`/${source()}`);
"#,
            ),
            (
                "a setting that an object, a class or a caller hands on",
                r##"
import config from "config";
import { ConfigService } from "@nestjs/config";

const settings = { api: process.env.API_URL, regions: ["https://eu.example.com"] };
fetch(`${settings.api}/${source()}`); // undecided
fetch(`${settings.regions[Number(source())]}/${source()}`); // undecided
fetch(`${config.get("api.url")}/${source()}`); // undecided

class Client {
  #base;
  constructor(base) { this.#base = base; }
  item(name) { return fetch(`${this.#base}/${name}`); } // undecided
}
new Client(process.env.API_URL).item(source());

export class Items {
  private readonly base: string;
  constructor(private readonly config: ConfigService) {
    this.base = config.getOrThrow("API_URL");
  }
  item() { return fetch(`${this.base}/${source()}`); } // undecided
  part() { return fetch(`${this.config.get("API_URL")}/${source()}`); } // undecided
}

const item = (base, name) => fetch(`${base}/${name}`); // undecided
item(settings.api, source());
"##,
            ),
            (
                "an address that somebody may have saved",
                r#"
import { Pool } from "pg";

const pool = new Pool();
const settings = { api: process.env.API_URL };

export async function ping(req, stations, name) {
  const { rows } = await pool.query("SELECT address, token FROM stations");
  await fetch(`${rows[0].address}/${source()}`); // listed
  await fetch(`https://${rows[0].address}/${source()}`); // listed
  await fetch(`${rows[0].address || settings.api}/${source()}`); // listed
  await fetch(`${rows[0].address.replace(/\/$/, "")}/${source()}`); // listed
  await fetch(`${req.session.server}/${source()}`); // listed
  const station = await stations.findOne({ name });
  await fetch(`${station.address}/${source()}`); // listed
  const { address } = await stations.load(name);
  await fetch(`${address}/${source()}`); // listed
  for (const row of rows) await fetch(`${row.address}/${source()}`); // listed
  rows.forEach((row) => fetch(`${row.address}/${source()}`)); // listed
}

export function relay(base, name) {
  return fetch(`${base}/${source()}`); // listed
}

const changed = { api: "https://api.example.com" };
export const choose = (row) => { changed.api = row.address; };
export const send = () => fetch(`${changed.api}/${source()}`); // listed
"#,
            ),
            (
                "an object that the program makes, and what a parameter keeps",
                r#"
const quay = { api: process.env.QUAY_URL };
const defaults = { api: "https://quay.example.com", retries: 3 };
const joined = { ...defaults, api: process.env.QUAY_URL || defaults.api };
const berths = [{ api: "https://north.example.com" }, { api: process.env.SOUTH_URL }];

const guide = (name, holder = quay) => fetch(`${holder.api}/${name}`); // undecided
guide(source());

class Pilot {
  constructor(base = process.env.QUAY_URL) { this.base = base; }
  guide() { return fetch(`${this.base}/${source()}`); } // undecided
}
new Pilot().guide();

const chosen = globalThis.location ? quay : joined;
fetch(`${chosen.api}/${source()}`); // undecided
fetch(`${joined.api}/${source()}`); // undecided
fetch(`${berths[Number(source())].api}/${source()}`); // undecided
for (const berth of berths) fetch(`${berth.api}/${source()}`); // undecided
"#,
            ),
            (
                "an object of the program on one way, a saved one on another",
                r#"
import config from "config";
import { Pool } from "pg";

const pool = new Pool();
const quay = { api: process.env.QUAY_URL };
const shared = { api: process.env.QUAY_URL };
const keyed = { api: process.env.QUAY_URL };

class Pilot {
  api = process.env.QUAY_URL;
  constructor(row) { Object.assign(this, row); }
  guide() { return fetch(`${this.api}/${source()}`); } // listed
}

const guide = (holder) => fetch(`${holder.api}/${source()}`); // listed
const tow = (name, holder = quay) => fetch(`${holder.api}/${name}`); // listed

export async function visit() {
  const { rows } = await pool.query("SELECT api FROM berths");
  const [row] = rows;
  const holder = row || quay;
  await fetch(`${holder.api}/${source()}`); // listed
  const { api } = row ?? quay;
  await fetch(`${api}/${source()}`); // listed
  const chosen = row || config.get("quay");
  await fetch(`${chosen.api}/${source()}`); // listed
  await fetch(`${(row ?? process.env).QUAY_URL}/${source()}`); // listed
  const joined = { api: process.env.QUAY_URL, ...row };
  await fetch(`${joined.api}/${source()}`); // listed
  Object.assign(shared, row);
  await fetch(`${shared.api}/${source()}`); // listed
  for (const [name, value] of Object.entries(row)) keyed[name] = value;
  await fetch(`${keyed.api}/${source()}`); // listed
  await guide(quay);
  await guide(row);
  await tow(source());
  await tow(source(), row);
  await new Pilot(row).guide();
}
"#,
            ),
            (
                "an address that an inner function takes from a saved row",
                r#"
import config from "config";
import { Pool } from "pg";

const pool = new Pool();

export async function visit(wanted) {
  const { rows } = await pool.query("SELECT name, address FROM quays");
  let base = process.env.QUAY_URL || "https://quay.example.com";
  rows.forEach((row) => { if (row.name === wanted) base = row.address; });
  await fetch(`${base}/${source()}`); // listed

  let found = null;
  rows.some((row) => { found = row.address; return row.name === wanted; });
  await fetch(`${found ?? "https://quay.example.com"}/${source()}`); // listed

  let trimmed = config.get("quay.url").trim();
  const take = (row) => { trimmed = row.address; };
  if (wanted) trimmed = process.env.QUAY_URL;
  rows.forEach(take);
  await fetch(`${trimmed}/${source()}`); // listed

  let holder = { api: process.env.QUAY_URL };
  rows.forEach((row) => { holder = row; });
  await fetch(`${holder.api}/${source()}`); // listed

  let last = null;
  const call = () => fetch(`${last}/${source()}`); // listed
  rows.forEach((row) => { last = row.address; });
  await call();
}
"#,
            ),
            (
                "an address that an inner function only reads",
                r#"
export function quays() {
  const base = process.env.QUAY_URL;
  const fixed = "https://quay.example.com/v1";
  const settings = { api: process.env.QUAY_URL };
  const call = (name) => fetch(`${base}/${name}`); // undecided
  const tow = (name) => fetch(`${fixed}/${name}`); // undecided
  const guide = (name) => fetch(`${settings.api}/${name}`); // undecided
  return [call(source()), tow(source()), guide(source())];
}
quays();
"#,
            ),
            (
                "what an object in the settings gives",
                r#"
import config from "config";

export async function visit() {
  const saved = await config.get("store").get("address");
  await fetch(`${saved}/${source()}`); // listed
  const api = config.get("api.url").trim().toLowerCase();
  await fetch(`${api.endsWith("/") ? api.slice(0, -1) : api}/${source()}`); // undecided
  await fetch(`${process.env.API_URLS.split(",")[0]}/${source()}`); // undecided
}
"#,
            ),
            (
                "fields that are set under a name the code does not write",
                r#"
import { Pool } from "pg";

const pool = new Pool();
const quay = { api: process.env.QUAY_URL };
const mole = { api: process.env.MOLE_URL, lamps: 3 };

export async function visit() {
  const { rows } = await pool.query("SELECT name, value FROM settings");
  for (const row of rows) Reflect.set(quay, row.name, row.value);
  Reflect.set(mole, "lamps", rows.length);
  await fetch(`${quay.api}/${source()}`); // listed
  await fetch(`${mole.api}/${source()}`); // undecided
}
"#,
            ),
            (
                "an address in an object that a function returns or that is spread into another",
                r#"
import { Pool } from "pg";

const pool = new Pool();
const HOME = { api: process.env.QUAY_URL, lamps: 3 };

async function saved(name) {
  const { rows } = await pool.query("SELECT address FROM quays WHERE name = $1", [name]);
  return rows.length ? { api: rows[0].address, lamps: 2 } : null;
}
const night = () => ({ api: process.env.NIGHT_URL, lamps: 9 });
const lampsOf = (row) => ({ lamps: row.lamps });

class Buoy {
  constructor(row) {
    this.api = row.address;
  }
}

class Pilot {
  constructor(options) {
    this.chart = { api: process.env.PILOT_URL, lamps: 1, ...options };
  }
  guide(item) {
    return fetch(`${this.chart.api}/${item}`); // listed
  }
}

class Mole {
  constructor(options) {
    this.chart = { api: process.env.MOLE_URL, lamps: 1, ...options };
  }
  moor(item) {
    return fetch(`${this.chart.api}/${item}`); // undecided
  }
}

function tow(item, chart = HOME) {
  return fetch(`${chart.api}/${item}`); // listed
}

function berth(item, chart = HOME) {
  return fetch(`${chart.api}/${item}`); // undecided
}

export async function visit(name) {
  const { rows } = await pool.query("SELECT address, lamps FROM quays");
  const found = (await saved(name)) ?? HOME;
  await fetch(`${found.api}/${source()}`); // listed
  let chosen = HOME;
  if (name) chosen = await saved(name);
  await fetch(`${chosen.api}/${source()}`); // listed
  const either = name ? night() : HOME;
  await fetch(`${either.api}/${source()}`); // undecided

  const own = name ? { quay: { api: rows[0].address } } : {};
  const inner = { quay: { api: process.env.QUAY_URL }, ...own };
  await fetch(`${inner.quay.api}/${source()}`); // listed
  const taken = { lamps: 2 };
  if (name) taken.api = rows[0].address;
  const built = { api: process.env.MOLE_URL, ...taken };
  await fetch(`${built.api}/${source()}`); // listed
  const buoy = { api: process.env.MOLE_URL, ...new Buoy(rows[0]) };
  await fetch(`${buoy.api}/${source()}`); // listed
  const fixed = { ...(await saved(name)), api: process.env.MOLE_URL };
  await fetch(`${fixed.api}/${source()}`); // undecided
  const lamps = name ? { quay: { api: process.env.NIGHT_URL, lamps: rows[0].lamps } } : {};
  const lit = { quay: { api: process.env.QUAY_URL }, ...lamps };
  await fetch(`${lit.quay.api}/${source()}`); // undecided

  for (const api of [process.env.QUAY_URL, ...[rows[0].address]]) {
    await fetch(`${api}/${source()}`); // listed
  }
  for (const api of [process.env.QUAY_URL, ...["https://quay.example.com"]]) {
    await fetch(`${api}/${source()}`); // undecided
  }
  const later = [process.env.NIGHT_URL, rows[0].address];
  const quays = [process.env.QUAY_URL, ...later, process.env.MOLE_URL];
  await fetch(`${quays[2]}/${source()}`); // listed

  await new Pilot({ api: rows[0].address }).guide(source());
  await new Mole({ lamps: rows[0].lamps }).moor(source());
  await tow(source());
  await tow(source(), await saved(name));
  await berth(source());
  await berth(source(), lampsOf(rows[0]));
}
"#,
            ),
            (
                "no slash, or two",
                r#"
const base = process.env.API_URL;
fetch(`${base}${source()}`); // listed
fetch(`${base}//${source()}`); // listed
fetch(`${base}.${source()}/items`); // listed
fetch(`${source()}/${source()}`); // listed
fetch(`${base}${source()}/${source()}`); // listed
"#,
            ),
            (
                "an address that the program itself may leave out",
                r#"
const base = process.env.API_URL;
fetch(`${base || ""}/${source()}`); // listed
fetch(`${base ?? ""}/${source()}`); // listed
const locale = globalThis.locale === "de" ? "/de" : "";
fetch(`${locale}/${source()}`); // listed
"#,
            ),
            (
                "a host written after the URL is made",
                r#"
const url = new URL(`${process.env.API_URL}/${source()}`);
url.host = source();
fetch(url); // listed
"#,
            ),
            (
                "a redirect",
                r#"
import express from "express";

const app = express();

app.get("/leave", (req, res) => {
  res.redirect(`${process.env.SITE_URL}/${req.query.next}`); // listed
});
"#,
            ),
        ],
    );
}

#[test]
fn a_part_is_placed_only_by_a_call_that_gives_what_its_functions_return_in_javascript() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "a helper that may be another function",
                r#"
const plugin = require(process.env.PLUGIN);
const API = "https://api.example.com";
const itemPath = (id) => "/items/" + id;
const chosen = plugin.path || itemPath;
let assigned = itemPath;
if (process.env.PLUGIN) assigned = plugin.path;
fetch(API + itemPath(source())); // clean
fetch(API + chosen(source())); // reported
fetch(API + assigned(source())); // reported
const read = async (paths) => {
  const { path = itemPath } = plugin;
  await fetch(API + path(source())); // reported
  let late = itemPath;
  const replace = () => { late = plugin.path; };
  replace();
  await fetch(API + late(source())); // reported
  await fetch(API + (paths.path ?? itemPath)(source())); // reported
  await fetch(API + itemPath(source())); // clean
};
const passed = (id, path = itemPath) => fetch(API + path(id)); // reported
passed(source(), plugin.path);
const known = (id, path = itemPath) => fetch(API + path(id)); // clean
known(source());
known(source(), (id) => "/orders/" + id);
"#,
            ),
            (
                "a helper that may be a function of a library",
                r#"
const shared = require("shared-paths");
const { build } = require("shared-paths");
const API = "https://api.example.com";
const itemPath = (id) => "/items/" + id;
const chosen = shared.build ?? itemPath;
const named = build || itemPath;
const text = process.env.RAW ? String : itemPath;
const joined = process.env.RAW ? "".concat.bind("") : itemPath;
const optional = process.env.OFF ? undefined : itemPath;
class Reader {
  constructor() { this.build = shared.build || itemPath; }
  read(id) { return fetch(API + this.build(id)); } // reported
}
fetch(API + chosen(source())); // reported
fetch(API + named(source())); // reported
fetch(API + text(source())); // reported
fetch(API + joined(source())); // reported
fetch(API + optional(source())); // clean
new Reader().read(source());
"#,
            ),
            (
                "a helper of an object that another object may replace",
                r#"
const plugin = require(process.env.PLUGIN);
const API = "https://api.example.com";
const path = (id) => "/items/" + id;
const replaced = { path, ...plugin };
const own = { ...plugin, path };
const filled = { path };
Object.assign(filled, plugin);
const keyed = { path };
keyed[process.env.NAME] = plugin.path;
const computed = { path, [process.env.NAME]: plugin.path };
const stored = { path };
stored.path = (id) => id;
const nested = { items: { path } };
fetch(API + replaced.path(source())); // reported
fetch(API + own.path(source())); // clean
fetch(API + filled.path(source())); // reported
fetch(API + keyed.path(source())); // reported
fetch(API + computed.path(source())); // reported
fetch(API + stored.path(source())); // reported
fetch(API + nested.items.path(source())); // clean
"#,
            ),
            (
                "a method that may be replaced",
                r#"
const plugin = require(process.env.PLUGIN);
const API = "https://api.example.com";
class Reader {
  path(id) { return "/items/" + id; }
  read(id) { return fetch(API + this.path(id)); } // clean
}
class Bound {
  constructor() { this.path = this.path.bind(this); }
  path(id) { return "/items/" + id; }
  read(id) { return fetch(API + this.path(id)); } // clean
}
class Field {
  path = (id) => "/items/" + id;
  read(id) { return fetch(API + this.path(id)); } // clean
}
class Given {
  constructor(path) { this.path = path; }
  read(id) { return fetch(API + this.path(id)); } // reported
}
class Filled {
  constructor(options) { Object.assign(this, options); }
  path(id) { return "/items/" + id; }
  read(id) { return fetch(API + this.path(id)); } // reported
}
class Patched {
  path(id) { return "/items/" + id; }
  read(id) { return fetch(API + this.path(id)); } // reported
}
Patched.prototype.path = (id) => id;
new Reader().read(source());
new Bound().read(source());
new Field().read(source());
new Given((id) => "/items/" + id).read(source());
new Given(plugin.path).read(source());
new Filled(plugin).read(source());
new Patched().read(source());
"#,
            ),
            (
                "a method that a class outside the scan may give",
                r#"
const { Base } = require("shared-paths");
const API = "https://api.example.com";
const itemPath = (id) => "/items/" + id;
class Reader extends Base {
  path(id) { return "/items/" + id; }
  read(id) { return fetch(API + this.path(id)); } // clean
  chosen(id) { return fetch(API + (this.build || itemPath)(id)); } // reported
  inherited(id) { return fetch(API + (super.build || itemPath)(id)); } // reported
}
class Outline extends Base {
  read(id) { return fetch(API + this.path(id)); } // reported
}
class Outlined extends Outline {
  path(id) { return "/items/" + id; }
}
class OwnOutline {
  read(id) { return fetch(API + this.path(id)); } // clean
}
class OwnOutlined extends OwnOutline {
  path(id) { return "/items/" + id; }
}
class Keyed {
  constructor(options) {
    for (const name of Object.keys(options)) this[name] = options[name];
  }
  path(id) { return "/items/" + id; }
  read(id) { return fetch(API + this.path(id)); } // reported
}
new Reader().read(source());
new Reader().chosen(source());
new Reader().inherited(source());
new Outline().read(source());
new Outlined().read(source());
new OwnOutlined().read(source());
new Keyed(process.env).read(source());
"#,
            ),
            (
                "a helper that a function returns",
                r#"
const plugin = require(process.env.PLUGIN);
const API = "https://api.example.com";
class Client { path(id) { return "/items/" + id; } }
const itemPath = (id) => "/items/" + id;
const paths = () => ({ path: itemPath });
const mixed = () => ({ path: itemPath, ...plugin });
const client = () => new Client();
const later = async () => new Client();
const either = () => plugin.path || itemPath;
const cut = (build) => (id) => build(id).slice(1);
const shared = client();
fetch(API + paths().path(source())); // clean
fetch(API + mixed().path(source())); // reported
fetch(API + client().path(source())); // clean
fetch(API + shared.path(source())); // clean
fetch(API + either()(source())); // reported
fetch(API + cut(itemPath)(source())); // reported
const read = async () => {
  const { path } = paths();
  const reader = await later();
  await fetch(API + path(source())); // clean
  await fetch(API + reader.path(source())); // clean
};
"#,
            ),
            (
                "the origin comes from a helper that may be another function",
                r#"
const plugin = require(process.env.PLUGIN);
const root = () => "https://api.example.com/";
const chosen = plugin.root || root;
fetch(root() + source()); // clean
fetch(chosen() + source()); // reported
fetch(`${root()}${source()}`); // clean
fetch(`${chosen()}${source()}`); // reported
"#,
            ),
        ],
    );
}

#[test]
fn a_part_is_placed_only_by_a_call_that_gives_what_its_functions_return_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "a decorator around a helper",
                r#"
import functools

API = "https://api.example.com"


def without_slash(build):
    @functools.wraps(build)
    def short(item):
        return build(item)[1:]
    return short


def without_first(count):
    def wrap(build):
        return lambda item: build(item)[count:]
    return wrap


class Reader:
    @functools.lru_cache(maxsize=None)
    def kept(self, item):
        return "/items/" + item

    @without_first(1)
    def cut(self, item):
        return "/" + item

    @staticmethod
    def fixed(item):
        return "/items/" + item

    def read(self, item):
        requests.get(API + self.kept(item), timeout=5)  # clean
        requests.get(API + self.fixed(item), timeout=5)  # clean
        requests.get(API + self.cut(item), timeout=5)  # reported


@functools.lru_cache(maxsize=None)
def cached(item):
    return "/items/" + item


@without_slash
def wrapped(item):
    return "/" + item


@without_first(1)
def cut(item):
    return "/" + item


@functools.lru_cache(maxsize=None)
@without_slash
def cached_and_wrapped(item):
    return "/" + item


def plain(item):
    return "/" + item


plain_and_short = without_slash(plain)

requests.get(API + cached(source()), timeout=5)  # clean
requests.get(API + wrapped(source()), timeout=5)  # reported
requests.get(API + cut(source()), timeout=5)  # reported
requests.get(API + cached_and_wrapped(source()), timeout=5)  # reported
requests.get(API + plain(source()), timeout=5)  # clean
requests.get(API + plain_and_short(source()), timeout=5)  # reported
Reader().read(source())
"#,
            ),
            (
                "a helper that may be another function",
                r#"
import importlib
import os

API = "https://api.example.com"
plugin = importlib.import_module(os.environ["PLUGIN"])

try:
    from fast_paths import item_path
except ImportError:
    def item_path(item):
        return "/items/" + item


def order_path(item):
    return "/orders/" + item


chosen = getattr(plugin, "path", None) or order_path
PATHS = {"order": order_path, **plugin.PATHS}
OWN = {**plugin.PATHS, "order": order_path}
FILLED = {"order": order_path}
FILLED.update(plugin.PATHS)

requests.get(API + item_path(source()), timeout=5)  # reported
requests.get(API + order_path(source()), timeout=5)  # clean
requests.get(API + chosen(source()), timeout=5)  # reported
requests.get(API + PATHS["order"](source()), timeout=5)  # reported
requests.get(API + OWN["order"](source()), timeout=5)  # clean
requests.get(API + FILLED["order"](source()), timeout=5)  # reported


def read():
    late = order_path

    def replace():
        nonlocal late
        late = plugin.path

    replace()
    requests.get(API + late(source()), timeout=5)  # reported
"#,
            ),
            (
                "a helper that a library may give",
                r#"
import dataclasses
import os

import shared_paths

API = "https://api.example.com"


def order_path(item):
    return "/orders/" + item


chosen = shared_paths.build or order_path
formatted = "{}".format if os.environ.get("RAW") else order_path


class Reader(shared_paths.Base):
    def path(self, item):
        return "/items/" + item

    def read(self, item):
        requests.get(API + self.path(item), timeout=5)  # clean
        requests.get(API + (self.build or order_path)(item), timeout=5)  # reported
        requests.get(API + (super().build or order_path)(item), timeout=5)  # reported


class Outline(shared_paths.Base):
    def read(self, item):
        requests.get(API + self.path(item), timeout=5)  # reported


class Outlined(Outline):
    def path(self, item):
        return "/items/" + item


def replaced(cls):
    return shared_paths.replace(cls)


@replaced
class Replaced:
    def path(self, item):
        return "/items/" + item


@dataclasses.dataclass
class Kept:
    def path(self, item):
        return "/items/" + item


requests.get(API + chosen(source()), timeout=5)  # reported
requests.get(API + formatted(source()), timeout=5)  # reported
requests.get(API + Replaced().path(source()), timeout=5)  # reported
requests.get(API + Kept().path(source()), timeout=5)  # clean
Reader().read(source())
Outlined().read(source())
"#,
            ),
            (
                "a method, and a function kept in an object",
                r#"
import os

API = "https://api.example.com"


def order_path(item):
    return "/orders/" + item


class Reader:
    def __init__(self, path=None):
        self.build = path or order_path

    def __enter__(self):
        return self

    def __exit__(self, *error):
        return False

    def path(self, item):
        return "/items/" + item

    def read(self, item):
        requests.get(API + self.path(item), timeout=5)  # clean
        requests.get(API + self.build(item), timeout=5)  # reported


class Patched:
    def path(self, item):
        return "/items/" + item

    def read(self, item):
        requests.get(API + self.path(item), timeout=5)  # reported


Patched.path = lambda self, item: item


def reader() -> Reader:
    return Reader()


shared = reader()
Reader(os.environ.get).read(source())
Patched().read(source())
requests.get(API + shared.path(source()), timeout=5)  # clean
requests.get(API + reader().path(source()), timeout=5)  # clean
with Reader() as entered:
    requests.get(API + entered.path(source()), timeout=5)  # clean
"#,
            ),
        ],
    );
}

#[test]
fn a_function_that_a_call_may_replace_places_no_part_in_javascript() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "a call that is given the object, a name and a function",
                r#"
const { install } = require("shared-paths");
const plugin = require(process.env.PLUGIN);
const API = "https://api.example.com";
const path = (id) => "/items/" + id;
const bare = (id) => id;
const defined = { path };
Object.defineProperty(defined, "path", { value: bare });
const described = { path };
Object.defineProperty(described, "path", plugin.descriptor);
const several = { path, order: path, size: path };
Object.defineProperties(several, { path: { value: bare }, size: { enumerable: false } });
const installed = { path, order: path };
install(installed, "path", bare);
const computed = { path };
install(computed, process.env.NAME, bare);
const mixed = { path, order: path };
install(mixed, { order: bare });
const extended = { path };
install(extended, { [process.env.NAME]: bare });
const listed = { path };
install(listed, [bare]);
const given = { path };
install(given, bare);
fetch(API + defined.path(source())); // reported
fetch(API + described.path(source())); // reported
fetch(API + several.path(source())); // reported
fetch(API + several.order(source())); // clean
fetch(API + several.size(source())); // clean
fetch(API + installed.path(source())); // reported
fetch(API + installed.order(source())); // clean
fetch(API + computed.path(source())); // reported
fetch(API + mixed.path(source())); // clean
fetch(API + mixed.order(source())); // reported
fetch(API + extended.path(source())); // reported
fetch(API + listed.path(source())); // reported
fetch(API + given.path(source())); // reported
"#,
            ),
            (
                "a call that is given the object and no function for it",
                r#"
const { register, run, wrap } = require("shared-paths");
const API = "https://api.example.com";
const path = (id) => "/items/" + id;
const log = (error) => console.error(error);
const counted = { path };
Object.defineProperty(counted, "size", { get: () => 3 });
Object.defineProperty(counted, "kind", { value: "items" });
const frozen = { path };
Object.freeze(frozen);
const listening = { path };
register(listening, "change", log);
const passed = { path };
run(log, passed);
const configured = { path };
wrap(configured, { retries: 3, name: "path" });
const plain = { path };
wrap(plain, "path");
const kept = { path };
const other = { path };
Object.defineProperty(other, "path", { value: (id) => id });
fetch(API + counted.path(source())); // clean
fetch(API + frozen.path(source())); // clean
fetch(API + listening.path(source())); // clean
fetch(API + passed.path(source())); // clean
fetch(API + configured.path(source())); // clean
fetch(API + plain.path(source())); // clean
fetch(API + kept.path(source())); // clean
"#,
            ),
            (
                "a method that a call replaces",
                r#"
const { install } = require("shared-paths");
const API = "https://api.example.com";
const bare = (id) => id;
class Defined {
  path(id) { return "/items/" + id; }
  read(id) { return fetch(API + this.path(id)); } // reported
}
Object.defineProperty(Defined.prototype, "path", { value: bare });
class Own {
  constructor() { install(this, "path", bare); }
  path(id) { return "/items/" + id; }
  read(id) { return fetch(API + this.path(id)); } // reported
}
class Given {
  path(id) { return "/items/" + id; }
  read(id) { return fetch(API + this.path(id)); } // reported
}
class Counted {
  constructor() { install(this, "size", () => 3); }
  path(id) { return "/items/" + id; }
  read(id) { return fetch(API + this.path(id)); } // clean
}
class Sized {
  path(id) { return "/items/" + id; }
  read(id) { return fetch(API + this.path(id)); } // clean
}
Object.defineProperty(Sized.prototype, "size", { get: () => 3 });
new Defined().read(source());
new Own().read(source());
const given = new Given();
install(given, { path: bare });
given.read(source());
new Counted().read(source());
new Sized().read(source());
"#,
            ),
        ],
    );
}

#[test]
fn a_function_that_a_call_may_replace_places_no_part_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "a method that a call replaces",
                r#"
import os

import plugin
from shared_paths import install, submit

API = "https://api.example.com"


def bare(item):
    return item


class First:
    def path(self, item):
        return "/items/" + item


class Second:
    def path(self, item):
        return "/items/" + item

    def order(self, item):
        return "/orders/" + item


class Third:
    def path(self, item):
        return "/items/" + item


class Fourth:
    def path(self, item):
        return "/items/" + item


class Fifth:
    def path(self, item):
        return "/items/" + item


class Sixth:
    def __init__(self, path):
        setattr(self, "path", path)

    def path(self, item):
        return "/items/" + item


class Seventh:
    def path(self, item):
        return "/items/" + item

    def order(self, item):
        return "/orders/" + item


first, second, third, fourth, fifth = First(), Second(), Third(), Fourth(), Fifth()
seventh = Seventh()
setattr(first, "path", bare)
setattr(Second, "path", plugin.path)
setattr(third, os.environ["NAME"], bare)
install(fourth, "path", bare)
submit(bare, fifth, "path")
setattr(fifth, "timeout", 5)
setattr(fifth, "retry", bare)
install(seventh, order=bare)
requests.get(API + first.path(source()), timeout=5)  # reported
requests.get(API + second.path(source()), timeout=5)  # reported
requests.get(API + second.order(source()), timeout=5)  # clean
requests.get(API + third.path(source()), timeout=5)  # reported
requests.get(API + fourth.path(source()), timeout=5)  # reported
requests.get(API + fifth.path(source()), timeout=5)  # clean
requests.get(API + Sixth(bare).path(source()), timeout=5)  # reported
requests.get(API + seventh.path(source()), timeout=5)  # clean
requests.get(API + seventh.order(source()), timeout=5)  # reported
"#,
            ),
            (
                "an object that is read by name or handed to a function",
                r#"
from concurrent.futures import ThreadPoolExecutor

API = "https://api.example.com"


class Client:
    def path(self, item):
        return "/items/" + item


def read(client, item):
    return client.path(item)


client = Client()
pool = ThreadPoolExecutor()
pool.submit(read, client, "7")
if hasattr(client, "path"):
    build = getattr(client, "path")
    requests.get(API + client.path(source()), timeout=5)  # clean
"#,
            ),
        ],
    );
}

#[test]
fn a_helper_that_may_give_nothing_ends_no_host_in_javascript() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "the end of the body is reached",
                r#"
const API = "https://api.example.com";
const kind = process.env.KIND;
function onlyItems(kind) {
  if (kind === "items") return "/items/";
}
function known(kind) {
  switch (kind) {
    case "items":
      return "/items/";
    case "users":
      return "/users/";
  }
}
function given(kind) {
  if (!kind) return;
  return "/items/";
}
function first(kinds) {
  for (const kind of kinds) {
    if (kind) return "/items/";
  }
}
function tried(kind) {
  try {
    return kind.trim() ? "/items/" : "/users/";
  } catch (error) {
    console.error(error);
  }
}
const arrow = (kind) => {
  if (kind === "items") return "/items/";
};
class Paths {
  item(kind) {
    if (kind === "items") return "/items/";
  }
}
const nested = (kind) => {
  const inner = () => {
    if (kind === "items") return "/items/";
  };
  return inner();
};
const loaded = async (kind) => {
  if (kind === "items") return "/items/";
};
fetch(API + onlyItems(kind) + source()); // reported
fetch(`${API}${known(kind)}${source()}`); // reported
fetch(API + given(kind) + source()); // reported
fetch(API + first([kind]) + source()); // reported
fetch(API + tried(kind) + source()); // reported
fetch(API + arrow(kind) + source()); // reported
fetch(API + new Paths().item(kind) + source()); // reported
fetch(API + nested(kind) + source()); // reported
(async () => fetch(API + (await loaded(kind)) + source()))(); // reported
fetch(API + onlyItems(kind) + "/" + source()); // clean
"#,
            ),
            (
                "each way through the body returns text or throws",
                r#"
const API = "https://api.example.com";
const kind = process.env.KIND;
function either(kind) {
  if (kind === "items") return "/items/";
  else return "/users/";
}
function defaulted(kind) {
  switch (kind) {
    case "items":
      return "/items/";
    default:
      return "/users/";
  }
}
function checked(kind) {
  if (kind === "items") return "/items/";
  throw new Error("unknown kind");
}
function tried(kind) {
  try {
    return kind.trim() ? "/items/" : "/users/";
  } catch {
    return "/items/";
  }
}
function retried(next) {
  while (true) {
    if (next()) return "/items/";
  }
}
fetch(API + either(kind) + source()); // clean
fetch(`${API}${defaulted(kind)}${source()}`); // clean
fetch(API + checked(kind) + source()); // clean
fetch(API + tried(kind) + source()); // clean
fetch(API + retried(() => kind) + source()); // clean
"#,
            ),
            (
                "a base the client names is used when the endpoint is missing",
                r#"
const kind = process.env.KIND;
function known(kind) {
  if (kind === "items") return "https://api.example.com/items";
}
function any(kind) {
  if (kind === "items") return "https://api.example.com/items";
  return "https://api.example.com/users";
}
fetch(new URL(known(kind), source())); // reported
fetch(new URL(any(kind), source())); // clean
"#,
            ),
            (
                "an optional chain gives undefined when a link is missing",
                r#"
const API = "https://api.example.com";
const client = process.env.FEATURE ? { path: () => "/items/" } : undefined;
const helper = process.env.FEATURE ? () => "/items/" : undefined;
const steps = { item: () => "/items/" };
fetch(API + client?.path() + source()); // reported
fetch(API + helper?.() + source()); // reported
fetch(`${API}${client?.path?.()}${source()}`); // reported
fetch(API + client.path() + source()); // clean
fetch(API + helper() + source()); // clean
fetch(API + steps.item() + source()); // clean
fetch(API + (client?.path() ?? "/users") + "/" + source()); // clean
const known = process.env.FEATURE ? () => "https://api.example.com/items" : undefined;
fetch(new URL(known?.(), source())); // reported
fetch(new URL(known(), source())); // clean
"#,
            ),
            (
                "a part of a URL object that may be missing",
                r#"
const API = "https://api.example.com";
export function read(from?: URL) {
  fetch(API + from?.pathname + source()); // reported
}
export function reread(from: URL) {
  fetch(API + from.pathname + source()); // clean
}
"#,
            ),
        ],
    );
}

#[test]
fn a_helper_that_may_give_nothing_ends_no_host_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "the end of the body is reached",
                r#"
import os

API = "https://api.example.com"
KIND = os.environ.get("KIND")


def only_items(kind):
    if kind == "items":
        return "/items/"


def chosen(kind):
    if kind == "items":
        return "/items/"
    elif kind == "users":
        return "/users/"


def known(kind):
    match kind:
        case "items":
            return "/items/"
        case "users":
            return "/users/"


def given(kind):
    if not kind:
        return
    return "/items/"


def first(kinds):
    for kind in kinds:
        if kind:
            return "/items/"


def tried(kind):
    try:
        return "/items/" if int(kind) else "/users/"
    except ValueError:
        print("no number")


class Paths:
    def item(self, kind):
        if kind == "items":
            return "/items/"


requests.get(f"{API}{only_items(KIND)}{source()}", timeout=5)  # reported
requests.get(f"{API}{chosen(KIND)}{source()}", timeout=5)  # reported
requests.get(f"{API}{known(KIND)}{source()}", timeout=5)  # reported
requests.get(f"{API}{given(KIND)}{source()}", timeout=5)  # reported
requests.get(f"{API}{first([KIND])}{source()}", timeout=5)  # reported
requests.get(f"{API}{tried(KIND)}{source()}", timeout=5)  # reported
requests.get(f"{API}{Paths().item(KIND)}{source()}", timeout=5)  # reported
requests.get(f"{API}{only_items(KIND)}/{source()}", timeout=5)  # clean
"#,
            ),
            (
                "each way through the body returns text or raises",
                r#"
import os

API = "https://api.example.com"
KIND = os.environ.get("KIND")


def either(kind):
    if kind == "items":
        return "/items/"
    else:
        return "/users/"


def defaulted(kind):
    match kind:
        case "items":
            return "/items/"
        case _:
            return "/users/"


def checked(kind):
    if kind == "items":
        return "/items/"
    raise ValueError(kind)


def held(path):
    with open(path):
        return "/items/"


requests.get(f"{API}{either(KIND)}{source()}", timeout=5)  # clean
requests.get(f"{API}{defaulted(KIND)}{source()}", timeout=5)  # clean
requests.get(f"{API}{checked(KIND)}{source()}", timeout=5)  # clean
requests.get(f"{API}{held(KIND)}{source()}", timeout=5)  # clean
"#,
            ),
            (
                "a base the client names is used when the endpoint is missing",
                r#"
import os
from urllib.parse import urljoin

KIND = os.environ.get("KIND")


def known(kind):
    if kind == "items":
        return "https://api.example.com/items"


def either(kind):
    if kind == "items":
        return "https://api.example.com/items"
    return "https://api.example.com/users"


requests.get(urljoin(source(), known(KIND)), timeout=5)  # reported
requests.get(urljoin(source(), either(KIND)), timeout=5)  # clean
"#,
            ),
        ],
    );
}

#[test]
fn a_url_handed_on_in_another_form_keeps_its_parts() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "text of a URL object, and text made text again",
                r#"
const BASE = "https://api.example.com/v1/";
const path = new URL("items/" + source(), BASE);
fetch(path.toString()); // clean
fetch(String(path)); // clean
fetch(`${path}&full=1`); // clean
fetch(path.toString() + "?q=" + source()); // clean
fetch(encodeURI("https://api.example.com/items/" + source())); // clean
const whole = new URL(source(), BASE);
fetch(whole.toString()); // reported
fetch(String(whole)); // reported
fetch(`${whole}?full=1`); // reported
fetch(encodeURI(source())); // reported
fetch(String(["https://" + source()])); // reported
"#,
            ),
            (
                "an absolute reference ignores its base",
                r#"
const HOME = "https://www.example.com";
const base = source();
fetch(new URL(HOME, base)); // clean
fetch(new URL("https://www.example.com/items/" + source(), base)); // clean
fetch(new URL(`https://${source()}/items`, base)); // reported
fetch(new URL("/items", base)); // reported
fetch(new URL("items?q=" + source(), base)); // reported
fetch(new URL("//cdn.example.com/x", base)); // reported
fetch(new URL("https:items", base)); // reported
const page = (name) => new URL(name, base);
fetch(page("https://www.example.com/a")); // clean
fetch(page("/a")); // reported
"#,
            ),
            (
                "a second URL over an address the first one took whole",
                r#"
const BASE = "https://www.example.com";
const first = new URL(source(), BASE);
fetch(new URL(first.toString(), BASE)); // reported
fetch(new URL(first, BASE)); // reported
fetch(new URL("/items", first)); // reported
fetch(new URL(new URL("/items/" + source(), BASE), BASE)); // clean
"#,
            ),
            (
                "characters that URL parsers drop",
                r#"
const BASE = "https://api.example.com/v1/";
fetch(new URL("/\t/" + source(), BASE)); // reported
fetch(new URL(" //" + source(), BASE)); // reported
fetch(new URL("\r\n/\n/" + source(), BASE)); // reported
fetch("/\t/" + source()); // reported
fetch(new URL("\t/items/" + source(), BASE)); // clean
fetch(new URL("/ /" + source(), BASE)); // clean
fetch("\n  https://api.example.com/items/" + source()); // clean
"#,
            ),
            (
                "a method of that name on something else",
                r#"
class Link {
  constructor(target) {
    this.target = target;
  }
  toString() {
    return this.target;
  }
}
const link = new Link(source());
fetch(link.toString()); // reported
"#,
            ),
        ],
    );
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "a URL taken apart and put together again",
                r#"
from urllib.parse import urljoin, urlparse, urlsplit, urlunparse, urlunsplit

path = "https://api.example.com/items/" + source()
requests.get(urlparse(path).geturl(), timeout=5)  # clean
requests.get(urlunsplit(urlsplit(path)), timeout=5)  # clean
requests.get(str(path), timeout=5)  # clean
whole = source()
requests.get(urlparse(whole).geturl(), timeout=5)  # reported
requests.get(urlunparse(urlparse(whole)), timeout=5)  # reported
requests.get(str(whole), timeout=5)  # reported
"#,
            ),
            (
                "an absolute reference ignores its base",
                r#"
from urllib.parse import urljoin

base = source()
requests.get(urljoin(base, "https://www.example.com/items"), timeout=5)  # clean
requests.get(urljoin(base, url="https://www.example.com/"), timeout=5)  # clean
requests.get(urljoin(base, "/items"), timeout=5)  # reported
requests.get(urljoin(base, "https:///items"), timeout=5)  # reported
requests.get(urljoin("https://www.example.com/", "/items/" + source()), timeout=5)  # clean
"#,
            ),
            (
                "characters that URL parsers drop",
                r#"
from urllib.parse import urljoin

BASE = "https://api.example.com/v1/"
requests.get(urljoin(BASE, "/\t/" + source()), timeout=5)  # reported
requests.get(urljoin(BASE, "\n//" + source()), timeout=5)  # reported
requests.get(urljoin(BASE, "/items/\t" + source()), timeout=5)  # clean
"#,
            ),
        ],
    );
}

#[test]
fn a_part_of_a_url_object_stays_in_its_part_in_javascript() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "writes to the path, query and fragment",
                r##"
const target = new URL("https://api.example.com/");
target.pathname = "/items/" + source();
target.search = "?q=" + source();
target.hash = source();
target.searchParams.set("page", source());
target.searchParams.append("tag", source());
target.searchParams.delete(source());
target.searchParams.sort();
fetch(target); // clean
fetch(target.href); // clean
fetch(target.toString()); // clean
fetch(`${target}`); // clean
fetch(target + "&full=1"); // clean
fetch(target.origin + "/status"); // clean
fetch(`${target.protocol}//${target.host}/status`); // clean
"##,
            ),
            (
                "writes that choose the host",
                r#"
const at = () => new URL("https://api.example.com/items");
const a = at();
a.href = source();
fetch(a); // reported
const b = at();
b.host = source();
fetch(b); // reported
const c = at();
c.hostname = source();
fetch(c.toString()); // reported
const d = at();
d.port = source();
fetch(d); // reported
const e = at();
e.protocol = source();
fetch(e); // reported
const f = at();
f.username = source();
fetch(f); // reported
const g = at();
g.password = source();
fetch(g); // reported
const h = at();
h[source()] = source();
fetch(h); // reported
const i = at();
Object.assign(i, { pathname: source() });
fetch(i); // reported
"#,
            ),
            (
                "a host written before the path",
                r#"
const target = new URL("https://api.example.com/");
target.hostname = source();
target.pathname = "/items/" + source();
fetch(target); // reported
fetch(target.href); // reported
fetch(target.origin); // reported
"#,
            ),
            (
                "what is read back from a part is only text",
                r#"
const BASE = "https://api.example.com";
const target = new URL(BASE);
target.pathname = source();
target.search = source();
fetch(target.pathname); // reported
fetch(new URL(target.pathname, BASE)); // reported
fetch(target.searchParams.get("next")); // reported
fetch(BASE + target.pathname); // clean
fetch(BASE + target.pathname + source()); // clean
fetch(BASE + target.search); // clean
fetch(BASE + target.search + source()); // reported
fetch(target.search); // clean
fetch(`${process.env.API}/items${target.search}`); // clean
fetch(BASE + target.searchParams); // reported
"#,
            ),
            (
                "a URL the request chose, taken apart",
                r#"
const target = new URL(source());
fetch(target.pathname); // reported
fetch("https://api.example.com" + target.pathname); // reported
fetch("https://api.example.com" + target.search); // clean
fetch(target.origin); // reported
fetch(`https://${target.host}/status`); // reported
target.pathname = "/status";
fetch(target); // reported
"#,
            ),
            (
                "one of several objects, a helper and a closure",
                r#"
function withPage(url, page) {
  url.search = "?page=" + page;
  return url;
}
function withHost(url, host) {
  url.host = host;
  return url;
}
let target = new URL("https://api.example.com/items");
if (process.env.LOCAL) target = new URL("http://localhost:8080/items");
target.pathname = "/items/" + source();
fetch(target); // clean
const read = async (retry) => {
  const url = new URL("https://api.example.com/items");
  url.pathname = source();
  await retry(() => fetch(url)); // clean
};
let either = new URL("https://api.example.com/items");
if (process.env.LOCAL) either = new URL(source());
either.pathname = "/items";
fetch(either); // reported
fetch(withPage(new URL("https://api.example.com/"), source())); // clean
fetch(withHost(new URL("https://api.example.com/"), source())); // reported
"#,
            ),
            (
                "a URL object with another name",
                r##"
const at = () => new URL("https://api.example.com/items/" + source());
const same = (url) => url;
const merged = at();
const either = process.env.MIRROR ? merged : new URL("https://mirror.example.com/");
either.host = source();
fetch(merged); // reported
const captured = at();
const point = () => { captured.hostname = source(); };
point();
fetch(captured); // reported
const handed = at();
["eu", "us"].forEach((zone) => { handed.host = zone + source(); });
fetch(handed); // reported
const returned = at();
same(returned).port = source();
fetch(returned); // reported
const kept = at();
const options = { target: kept };
options.target.host = source();
fetch(kept); // reported
const turned = at();
const turn = () => { turned.search = "?page=" + source(); };
turn();
const turning = process.env.MIRROR ? turned : new URL("https://mirror.example.com/");
turning.pathname = "/items/" + source();
turning.searchParams.set("tag", source());
fetch(turned); // clean
fetch(turning); // clean
const first = at();
const copy = new URL(first);
copy.host = source();
fetch(first); // clean
fetch(copy); // reported
"##,
            ),
            (
                "a URL object read past a check",
                r#"
const checked = new URL("https://api.example.com/items/" + source());
if (checked.searchParams.has("page")) checked.searchParams.set("page", source());
if (checked.pathname !== "/items/") checked.hash = source();
fetch(checked); // clean
const moved = new URL("https://api.example.com/items/" + source());
const target = { url: moved };
if (moved.port) target.url.host = source();
fetch(moved); // reported
"#,
            ),
            (
                "a function that writes into the URL it is given",
                r#"
function setPage(url, page) {
  url.search = "?page=" + page;
}
function setItem(url, item, page) {
  url.pathname = "/items/" + item;
  setPage(url, page);
}
function setHost(url, host) {
  url.hostname = host;
}
function setAll(url, values) {
  Object.assign(url, values);
}
const page = new URL("https://api.example.com/items");
setItem(page, source(), source());
fetch(page); // clean
const host = new URL("https://api.example.com/items");
setItem(host, source(), source());
setHost(host, source());
fetch(host); // reported
const all = new URL("https://api.example.com/items");
setAll(all, { search: source() });
fetch(all); // reported
"#,
            ),
            (
                "a function that reads by itself what it writes into the URL it is given",
                r#"
const at = () => new URL("https://api.example.com/items/" + source());
function point(url) {
  url.host = source();
}
function open(url) {
  point(url);
  return url;
}
function setPage(url) {
  url.search = "?page=" + source();
}
const pointed = at();
point(pointed);
fetch(pointed); // reported
const opened = at();
open(opened);
fetch(opened); // reported
fetch(open(at())); // reported
const paged = at();
setPage(paged);
fetch(paged); // clean
class Zone {
  constructor() {
    this.name = source();
  }
  move(url) {
    url.hostname = this.name + ".example.com";
  }
  mark(url) {
    url.hash = this.name;
  }
}
const zone = new Zone();
const zoned = at();
zone.move(zoned);
fetch(zoned); // reported
const noted = at();
zone.mark(noted);
fetch(noted); // clean
const change = (url, step) => step(url);
const changed = at();
change(changed, (url) => { url.port = source(); });
fetch(changed); // reported
"#,
            ),
            (
                "a function that several calls give a host",
                r#"
const at = () => new URL("https://api.example.com/items/" + source());
function setHost(url, host) {
  url.host = host;
}
function setZone(url, zone) {
  if (zone) setHost(url, `${zone}.example.com`);
}
function repeat(url, host, times) {
  if (times > 0) repeat(url, host, times - 1);
  url.host = host;
}
const chosen = at();
setHost(chosen, source());
fetch(chosen); // reported
const zoned = at();
setZone(zoned, source());
fetch(zoned); // reported
const repeated = at();
repeat(repeated, source(), 2);
fetch(repeated); // reported
const known = at();
setHost(known, "eu.example.com");
fetch(known); // clean
const near = at();
setZone(near, "eu");
fetch(near); // clean
"#,
            ),
            (
                "an annotated parameter",
                r#"
export function read(url: URL, item: string) {
  url.pathname = "/items/" + item;
  return fetch(url); // clean
}
export function move(url: URL, host: string) {
  url.host = host;
  return fetch(url); // reported
}
read(new URL("https://api.example.com/"), source());
move(new URL("https://api.example.com/"), source());
"#,
            ),
            (
                "a rewrite of the request's own address",
                r#"
import { NextRequest, NextResponse } from "next/server";
export default function middleware(request: NextRequest) {
  const berth = request.nextUrl.clone();
  berth.searchParams.set("from", request.nextUrl.pathname);
  if (request.cookies.has("ferry")) {
    berth.pathname = "/timetable";
    return NextResponse.rewrite(berth); // clean
  }
  berth.pathname = "/harbours/" + request.headers.get("host");
  return NextResponse.rewrite(berth); // clean
}
export function regional(request: NextRequest) {
  const url = request.nextUrl.clone();
  url.host = request.headers.get("x-region") + ".example.com";
  return NextResponse.rewrite(url); // reported
}
"#,
            ),
        ],
    );
}

#[test]
fn a_url_object_keeps_its_host_only_where_no_write_can_go_unseen() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "a parameter or a merge given a part here and a host elsewhere",
                r#"
const at = () => new URL("https://api.example.com/items");
function point(url) {
  url.host = source();
}
function byFunction(url) {
  url.pathname = "/items/" + source();
  point(url);
  return fetch(url); // reported
}
function byClosure(url) {
  url.pathname = "/items/" + source();
  const move = () => { url.host = source(); };
  move();
  return fetch(url); // reported
}
function byEntry(url) {
  url.search = source();
  const options = { target: url };
  options.target.host = source();
  return fetch(options.target.href); // reported
}
function byMerge(url) {
  const target = process.env.MIRROR ? url : new URL("https://mirror.example.com/");
  target.hash = source();
  point(target);
  return fetch(target); // reported
}
function partsOnly(url) {
  const target = process.env.MIRROR ? url : new URL("https://mirror.example.com/");
  target.pathname = "/items/" + source();
  target.search = source();
  return fetch(target); // clean
}
byFunction(at());
byClosure(at());
byEntry(at());
byMerge(at());
partsOnly(at());
"#,
            ),
            (
                "an object that only the function it is passed to knows",
                r#"
const helpers = require("some-helpers");
function page(url, number) {
  url.search = "?page=" + number;
}
page(new URL("https://api.example.com/items"), 1);
const moved = helpers.address();
page(moved, source());
const move = () => { moved.host = source(); };
move();
fetch(moved); // reported
const routed = helpers.address();
page(routed, source());
helpers.route(routed);
fetch(routed); // reported
const paged = helpers.address();
page(paged, source());
fetch(paged); // clean
"#,
            ),
            (
                "a function of the scan that nothing resolves",
                r#"
const { EventEmitter } = require("events");
const _ = require("lodash");
const makeLog = require("some-logger");
const BASE = "https://api.example.com/items/";
const at = () => new URL(BASE + source());
function point(url) {
  url.host = source();
}
const called = at();
point.call(null, called);
fetch(called); // reported
const applied = at();
point.apply(null, [applied]);
fetch(applied); // reported
const bound = at();
point.bind(null, bound)();
fetch(bound); // reported
const stepped = at();
[point].forEach((step) => step(stepped));
fetch(stepped); // reported
const found = at();
new Map([["host", point]]).get("host")(found);
fetch(found); // reported
const once = at();
_.once(point)(once);
fetch(once); // reported
const heard = at();
const events = new EventEmitter();
events.on("request", point);
events.emit("request", heard);
fetch(heard); // reported
const logged = at();
const log = makeLog("items");
log("calling", logged);
log.child({ step: 1 }).info(logged);
fetch(logged); // clean
"#,
            ),
            (
                "a library call",
                r#"
const _ = require("lodash");
const app = require("express")();
const helpers = require("some-helpers");
const BASE = "https://api.example.com/items/";
const at = () => new URL(BASE + source());
const set = at();
_.set(set, "host", source());
fetch(set); // reported
const merged = at();
_.merge(merged, source());
fetch(merged); // reported
const helped = at();
helpers.setHost(helped, source());
fetch(helped); // reported
app.get("/items", async (req, res) => {
  const routed = new URL(BASE + req.query.item);
  helpers.route(routed, req);
  await fetch(routed); // reported
  const noted = new URL(BASE + req.query.item);
  console.log("calling", noted);
  helpers.log({ url: noted, item: req.query.item }, "calling");
  await fetch(noted); // clean
  res.json({ url: noted, item: req.query.item });
  const inner = async (url) => {
    helpers.route(url, req);
    await fetch(url); // reported
  };
  await inner(new URL(BASE + req.query.item));
});
const given = new URL(BASE);
given.pathname = source();
helpers.sign(given);
fetch(given); // reported
const read = new URL(BASE);
read.pathname = source();
helpers.log(read.href, read.pathname);
fetch(read); // clean
"#,
            ),
            (
                "the console, next to request data",
                r#"
const helpers = require("some-helpers");
const BASE = "https://api.example.com/items/";
const logged = new URL(BASE + source());
console.log("calling", logged, source());
window.console.warn(logged, { by: source() });
fetch(logged); // clean
const searched = new URL(BASE);
searched.search = source();
console.error("failed", searched, new Error(source()));
fetch(searched); // clean
const other = new URL(BASE + source());
helpers.console.log("calling", other, source());
fetch(other); // reported
"#,
            ),
            (
                "a list, a map, an options object and a promise that hold it",
                r#"
const BASE = "https://api.example.com/items/";
const at = () => new URL(BASE + source());
const looped = at();
for (const url of [looped]) url.host = source();
fetch(looped); // reported
const passed = at();
[passed].forEach((url) => { url.host = source(); });
fetch(passed); // reported
const pushed = at();
const urls = [];
urls.push(pushed);
for (const url of urls) url.host = source();
fetch(pushed); // reported
const kept = at();
const byName = new Map();
byName.set("a", kept);
byName.get("a").host = source();
fetch(kept); // reported
const promised = at();
Promise.resolve(promised).then((url) => { url.host = source(); });
fetch(promised); // reported
const chosen = at();
const target = { url: chosen, headers: {} };
target.url.host = source();
fetch(chosen); // reported
const plain = at();
const options = { url: plain, headers: {} };
options.headers.authorization = source();
fetch(plain, { headers: options.headers }); // clean
const listed = at();
for (const url of [listed]) url.searchParams.set("page", source());
[listed].forEach((url) => { url.search = source(); });
Promise.resolve(listed).then((url) => { url.hash = source(); });
fetch(listed); // clean
const read = at();
const texts = [read].map((url) => url.href);
fetch(read); // clean
const sent = at();
const send = (request) => fetch(request.url.href);
send({ url: sent, method: "GET" });
fetch(sent); // clean
"#,
            ),
            (
                "a list that a method puts it into, read at a position",
                r#"
const BASE = "https://api.example.com/items/";
const at = () => new URL(BASE + source());
const pushed = at();
const urls = [];
urls.push(pushed);
urls[0].host = source();
fetch(pushed); // reported
const inner = at();
const jobs = [];
jobs.push({ url: inner });
jobs[0].url.host = source();
fetch(inner); // reported
const field = at();
const batch = { urls: [] };
batch.urls.push(field);
batch.urls[0].host = source();
fetch(field); // reported
const last = at();
const lasts = [];
lasts.push(last);
lasts.at(-1).host = source();
fetch(last); // reported
const passed = at();
const passes = [];
passes.push(passed);
function pointFirst(list, host) {
  list[0].host = host;
}
pointFirst(passes, source());
fetch(passed); // reported
const added = at();
const adds = [];
function add(list, url) {
  list.push(url);
}
add(adds, added);
adds[0].host = source();
fetch(added); // reported
const queue = [];
const queued = at();
queue.push(queued);
function pointQueue(host) {
  queue[0].host = host;
}
pointQueue(source());
fetch(queued); // reported
const given = at();
function listOf(url) {
  const list = [];
  list.push(url);
  return list;
}
const gives = listOf(given);
gives[0].host = source();
fetch(given); // reported
const wrapped = at();
const wraps = [wrapped].map((url) => ({ url }));
wraps[0].url.host = source();
fetch(wrapped); // reported
const paged = at();
const pages = [];
pages.push(paged);
pages[0].search = source();
fetch(paged); // clean
const counted = at();
const names = [{}];
const counts = [];
counts.push(counted);
names[0].host = source();
fetch(counted, { count: counts.length }); // clean
"#,
            ),
            (
                "a list or an object that a store puts it into",
                r#"
const helpers = require("some-helpers");
const BASE = "https://api.example.com/items/";
const at = () => new URL(BASE + source());
const looped = at();
const urls = [];
urls[0] = looped;
for (const url of urls) url.host = source();
fetch(looped); // reported
const copied = at();
const firsts = [];
firsts[0] = copied;
const copy = ["", ...firsts];
copy[1].host = source();
fetch(copied); // reported
const valued = at();
const byName = {};
byName[source()] = valued;
Object.values(byName).forEach((url) => { url.host = source(); });
fetch(valued); // reported
const spread = at();
const options = {};
options.url = spread;
const request = { ...options, method: "GET" };
request.url.host = source();
fetch(spread); // reported
const given = at();
const target = {};
target.url = given;
function point(settings) {
  settings.url.host = source();
}
point(target);
fetch(given); // reported
const paged = at();
const pages = [];
pages[0] = paged;
for (const url of pages) url.search = source();
fetch(paged); // clean
const counted = at();
const counts = [];
counts[0] = counted;
helpers.log(counts.length, source());
fetch(counted); // clean
const headed = at();
const init = { headers: {} };
init.url = headed;
init.headers.host = source();
helpers.send(init);
fetch(headed); // clean
"#,
            ),
            (
                "a copy of what holds it that a function is given or gives back",
                r#"
const BASE = "https://api.example.com/items/";
const at = () => new URL(BASE + source());
function point(options) {
  options.url.host = source();
}
function pointInner(options) {
  options.target.url.host = source();
}
function pointSecond(urls) {
  urls[1].host = source();
}
function page(options) {
  options.url.search = source();
}
const withMethod = (options) => ({ ...options, method: "GET" });
const withAgent = (options) => ({ ...options, agent: false });
const withHeaders = (options) => ({ ...options, headers: {} });
const flat = at();
const options = { url: flat };
point({ ...options, method: "GET" });
fetch(flat); // reported
const nested = at();
const settings = { target: { url: nested } };
pointInner({ ...settings });
fetch(nested); // reported
const listed = at();
const list = [listed];
pointSecond(["", ...list]);
fetch(listed); // reported
const returned = at();
const request = withMethod({ url: returned });
request.url.host = source();
fetch(returned); // reported
const paged = at();
const paging = { url: paged };
page({ ...paging, method: "GET" });
withAgent(paging).url.search = source();
fetch(paged); // clean
const headed = at();
const heading = withHeaders({ url: headed });
heading.headers.host = source();
fetch(headed); // clean
"#,
            ),
            (
                "a function that gives it back",
                r#"
const BASE = "https://api.example.com/items/";
const at = () => new URL(BASE + source());
class Client {
  constructor(url) { this.url = url; }
  address() { return this.url; }
}
let current;
const setCurrent = (url) => { current = url; };
const getCurrent = () => current;
const firstOf = (urls) => urls[0];
const addressOf = ({ url }) => url;
function* each(urls) { for (const url of urls) yield url; }
let queued;
function* queue() { yield queued; }
const kept = at();
new Client(kept).address().host = source();
fetch(kept); // reported
const shared = at();
setCurrent(shared);
getCurrent().host = source();
fetch(shared); // reported
const listed = at();
firstOf([listed]).host = source();
fetch(listed); // reported
const named = at();
const options = { url: named, retries: 2 };
const address = addressOf(options);
address.host = source();
fetch(named); // reported
const yielded = at();
for (const url of each([yielded])) url.host = source();
fetch(yielded); // reported
const waiting = at();
queued = waiting;
for (const url of queue()) url.host = source();
fetch(waiting); // reported
const mapped = at();
[1].map(() => mapped)[0].host = source();
fetch(mapped); // reported
const assigned = at();
Object.assign(assigned, { hash: "" }).host = source();
fetch(assigned); // reported
const added = at();
const all = [];
const getAll = () => all;
getAll().push(added);
all[0].host = source();
fetch(added); // reported
"#,
            ),
            (
                "a function that gives back it or another one",
                r#"
const BASE = "https://api.example.com/items/";
const at = () => new URL(BASE + source());
class Client {
  constructor(url, target) { this.url = url; this.target = target; }
  address() { return this.url; }
  settings() { return this.target; }
}
const firstOf = (urls) => urls[0];
const addressOf = ({ url }) => url;
const same = (url) => url;
const kept = at();
const client = new Client(kept, {});
client.address().search = source();
client.settings().host = source();
fetch(kept); // clean
const other = at();
addressOf({ url: other }).hash = source();
addressOf({ url: new URL(BASE), target: other }).host = source();
fetch(other); // clean
const second = at();
firstOf([new URL(BASE), second]).host = source();
same(second).pathname = "/items/" + source();
same(new URL(BASE)).host = source();
fetch(second); // clean
"#,
            ),
            (
                "an object that a function makes around it",
                r#"
const PATH = "/items/";
const at = () => new URL(PATH + source(), "https://api.example.com");
const describe = (url) => ({ url, headers: {} });
const partsOf = (url) => ({ path: url.pathname, query: url.search });
const copyOf = (url) => new URL(url);
const sent = at();
const request = describe(sent);
request.headers = { "x-by": source() };
request.body = source();
fetch(sent); // clean
const listed = at();
const urls = [listed];
const first = describe(urls[0]);
first.body = source();
fetch(listed); // clean
const taken = at();
const parts = partsOf(taken);
parts.host = source();
fetch(taken); // clean
const copied = at();
copyOf(copied).host = source();
fetch(copied); // clean
const moved = at();
const described = describe(moved);
described.url.host = source();
fetch(moved); // reported
"#,
            ),
            (
                "a list that a library call makes of it",
                r#"
const helpers = require("some-helpers");
const BASE = "https://api.example.com/items/";
const at = () => new URL(BASE + source());
const joined = at();
const list = [].concat(joined);
list[0].host = source();
fetch(joined); // reported
const added = at();
const firsts = [];
firsts.concat("first", added).forEach((url) => { url.host = source(); });
fetch(added); // reported
const paged = at();
const pages = [].concat(paged);
pages[0].search = source();
fetch(paged); // clean
const printed = at();
helpers.log("calling ".concat(printed), source());
fetch(printed); // clean
"#,
            ),
            (
                "an object of a library that keeps it in a field",
                r#"
const app = require("express")();
const helpers = require("some-helpers");
const session = require("some-session");
const BASE = "https://api.example.com/items/";
const at = () => new URL(BASE + source());
function pointHanded(res) {
  res.locals.handed.hostname = source();
}
app.get("/items", async (req, res) => {
  const direct = at();
  req.direct = direct;
  req.direct.hostname = source();
  await fetch(direct); // reported
  const handed = at();
  res.locals.handed = handed;
  pointHanded(res);
  await fetch(handed); // reported
  const { locals } = res;
  const named = at();
  locals.named = named;
  const { named: other } = res.locals;
  other.host = source();
  await fetch(named); // reported
  const nested = at();
  res.locals.context = { url: nested };
  res.locals.context.url.host = source();
  await fetch(nested); // reported
  const pushed = at();
  session.urls.push(pushed);
  for (const url of session.urls) url.host = source();
  await fetch(pushed); // reported
  const keyed = at();
  session.pages[req.params.id] = keyed;
  session.pages[req.params.id].host = source();
  await fetch(keyed); // reported
  const plain = at();
  req.plain = plain;
  req.user.name = source();
  res.locals.tenant = source();
  helpers.run(req, source());
  helpers.log(req.get("user-agent"), source());
  helpers.log({ req, by: source() });
  await fetch(plain); // clean
  const paged = at();
  res.locals.paged = paged;
  res.locals.paged.search = source();
  await fetch(paged); // clean
  const read = at();
  req.read = read;
  helpers.log(req.read.pathname, source());
  await fetch(read); // clean
});
app.get("/computed", async (req, res) => {
  const computed = at();
  req.context[req.params.name] = computed;
  req.context.report.host = source();
  await fetch(computed); // reported
});
app.get("/logged", async (req, res) => {
  const logged = at();
  req.log.info(logged);
  req.log.fields.host = source();
  const child = req.log.child({ by: source() });
  helpers.run(child, source());
  await fetch(logged); // clean
});
"#,
            ),
            (
                "a parameter that collects arguments, and a list whose entries are arguments",
                r#"
const BASE = "https://api.example.com/items/";
const at = () => new URL(BASE + source());
function pointAll(...urls) {
  for (const url of urls) url.host = source();
}
function pointSecond(...urls) {
  urls[1].host = source();
}
function point(url) {
  url.host = source();
}
function pageAll(...urls) {
  for (const url of urls) url.search = source();
}
const collected = at();
pointAll(collected);
fetch(collected); // reported
const second = at();
pointSecond("", second);
fetch(second); // reported
const spread = at();
const list = [spread];
point(...list);
fetch(spread); // reported
const pushed = at();
const pushes = [];
pushes.push(...[pushed]);
pushes[0].host = source();
fetch(pushed); // reported
const paged = at();
pageAll(paged);
fetch(paged); // clean
"#,
            ),
            (
                "an entry next to the one that holds it, given to a function",
                r#"
const BASE = "https://api.example.com/items/";
const url = new URL(BASE + source());
function sign({ target, headers }) {
  headers.host = source();
  return target.href.length;
}
sign({ target: url, headers: {} });
fetch(url); // clean
const listed = new URL(BASE + source());
function signSecond(list) {
  list[1].host = source();
}
signSecond([listed, {}]);
fetch(listed); // clean
"#,
            ),
            (
                "a copy of it",
                r#"
const first = new URL("https://api.example.com/");
first.pathname = "/items/" + source();
const second = new URL(first);
fetch(first); // clean
fetch(second); // clean
"#,
            ),
            (
                "an instance that keeps it and writes into it",
                r#"
class Pages {
  constructor(url) {
    this.url = url;
  }
  page(query) {
    this.url.search = query;
  }
}
class Mirrors {
  constructor(url) {
    this.url = url;
  }
  move(host) {
    this.url.host = host;
  }
}
const paged = new URL("https://api.example.com/items/" + source());
new Pages(paged).page(source());
fetch(paged); // clean
const moved = new URL("https://api.example.com/items/" + source());
new Mirrors(moved).move(source());
fetch(moved); // reported
"#,
            ),
        ],
    );
    check(
        LangFamily::Python,
        PYTHON,
        &[(
            "an object nothing can change",
            r#"
import helpers
import httpx
import yarl
from urllib.parse import urlsplit

BASE = "https://api.example.com/items/"
target = httpx.URL(BASE + source())
helpers.audit(target, source())
httpx.get(target, timeout=5)  # clean
page = yarl.URL(BASE + source())
for step in helpers.steps():
    step({"url": page, "by": source()})
requests.get(str(page), timeout=5)  # clean
parts = urlsplit(BASE + source())
helpers.audit([parts], source())
requests.get(parts.geturl(), timeout=5)  # clean
moved = httpx.URL(BASE + source()).copy_with(host=source())
httpx.get(moved, timeout=5)  # reported
"#,
        )],
    );
}

#[test]
fn the_page_and_the_request_lead_to_their_own_site_in_javascript() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "a reload",
                r##"
window.location.href = window.location.href; // clean
window.location = window.location.href; // clean
location.href = location.href; // clean
location.assign(location.href); // clean
location.replace(window.location.href.toString()); // clean
location.href = document.URL; // clean
const here = window.location.href;
if (here.includes("#")) window.location.href = here; // clean
const page = window.location;
page.href = page.href; // clean
window.location.href = window.location.href + "?tab=" + source(); // clean
window.location.href = window.location.search; // clean
window.location.href = window.location.hash; // clean
window.location.href = window.location.pathname; // reported
window.location.href = window.location.pathname + window.location.search; // reported
window.location.href = window.location.hash.slice(1); // reported
window.location.href = document.referrer; // reported
"##,
            ),
            (
                "parts of the address after an origin",
                r#"
const { pathname, search, hash } = window.location;
location.href = "https://www.example.com" + pathname; // clean
location.href = `https://www.example.com${pathname}${search}${hash}`; // clean
location.href = window.location.origin + window.location.pathname; // clean
location.href = `${window.location.origin}/login${search}`; // clean
location.href = "https://" + window.location.host + pathname; // clean
location.href = `${process.env.SITE}${pathname}`; // clean
const site = process.env.SITE ? window.location.origin : "https://www.example.com";
location.href = site + "/" + source(); // clean
location.href = site + source(); // reported
location.href = "https://" + pathname; // reported
location.href = "https:" + pathname; // reported
location.href = "/" + pathname; // reported
location.href = "https://www.example.com" + hash.slice(1); // reported
location.href = "https://www.example.com" + source(); // reported
"#,
            ),
            (
                "the page's address changed",
                r#"
const next = new URL(window.location.href);
next.searchParams.set("page", source());
next.pathname = source();
window.location.href = next.toString(); // clean
window.location.href = next.origin + "/items"; // clean
const away = new URL(window.location.href);
away.host = source();
window.location.href = away.href; // reported
const target = new URL(source(), window.location.href);
window.location.href = target.href; // reported
const stored = window.location;
stored.href = source();
window.location.assign(stored.href); // reported
"#,
            ),
            (
                "a redirect to the request's own site",
                r#"
import { NextRequest, NextResponse } from "next/server";
export function middleware(request: NextRequest) {
  const next = request.nextUrl.searchParams.get("next");
  if (!next) return NextResponse.redirect(new URL("/login", request.url)); // clean
  const login = new URL("/login", request.url);
  login.searchParams.set("next", next);
  if (next === "/a") return NextResponse.redirect(login); // clean
  if (next === "/b") return NextResponse.redirect(`${new URL(request.url).origin}/login?next=${next}`); // clean
  if (next === "/c") return NextResponse.redirect(request.url); // clean
  if (next === "/d") return NextResponse.redirect(new URL("https://www.example.com", request.url)); // clean
  if (next === "/e") return NextResponse.redirect(new URL(next, request.url)); // reported
  if (next === "/f") return NextResponse.redirect(`${new URL(request.url).origin}${next}`); // reported
  const base = request.cookies.get("site")?.value;
  if (next === "/g") return NextResponse.redirect(new URL("/login", `https://${base}`)); // reported
  if (next === "/h") return NextResponse.redirect(new URL("/login", request.nextUrl.searchParams.get("site"))); // reported
  return NextResponse.rewrite(new URL("/status", request.url)); // reported
}
export async function GET(request: Request) {
  const { origin, searchParams } = new URL(request.url);
  if (searchParams.has("status")) await fetch(`${origin}/api/status`); // reported
  if (searchParams.has("local")) await fetch(new URL("/api/status", request.url)); // reported
  return Response.redirect(`${origin}/login`);
}
"#,
            ),
        ],
    );
}

#[test]
fn a_path_after_a_prefix_that_may_be_empty_may_name_a_host() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "a prefix that is empty for some languages",
                r#"
const { pathname } = window.location;
const lang = document.documentElement.lang;
const prefix = lang === "de" ? "/de" : "";
let version = "";
if (lang === "de") version = "/v2";
const prefixes = { en: "", de: "/de" };
const settings = { prefix: "", nested: { prefix: "" }, prefixes };
const both = ["", "/de"];
function prefixFor(lang) {
  return lang === "en" ? "" : "/" + lang;
}
function go(prefix) {
  location.href = prefix + pathname; // reported
}
function show(path, prefix = "") {
  location.href = prefix + path; // reported
}
function choose(table) {
  location.href = table[lang] + pathname; // reported
}
location.href = prefix + pathname; // reported
location.href = `${version}${pathname}`; // reported
location.href = prefixes[lang] + pathname; // reported
location.href = prefixes.en + pathname; // reported
location.href = settings.prefix + pathname; // reported
location.href = settings.nested.prefix + pathname; // reported
location.href = settings.prefixes[lang] + pathname; // reported
location.href = both[Number(lang)] + pathname; // reported
location.href = prefixFor(lang) + pathname; // reported
for (const one of both) location.href = one + pathname; // reported
go(prefix);
show(pathname);
choose(prefixes);
class Links {
  constructor() {
    this.prefix = lang === "de" ? "/de" : "";
  }
  open() {
    location.href = this.prefix + pathname; // reported
  }
}
new Links().open();
location.href = prefix + "/" + pathname; // reported
location.href = prefix + "/home" + pathname; // clean
"#,
            ),
            (
                "a prefix that is only a scheme, or a part of the page's address",
                r#"
const { pathname } = window.location;
location.href = (window.isSecureContext ? "https:" : "http:") + pathname; // reported
location.href = window.location.protocol + pathname; // reported
location.href = window.location.search + pathname; // reported
location.href = "?from=" + pathname; // clean
"#,
            ),
            (
                "a prefix that is a base URL, a host or a path",
                r#"
const { pathname } = window.location;
const lang = document.documentElement.lang;
const sites = { en: "https://www.example.com", de: "https://www.example.de" };
const secure = window.isSecureContext;
location.href = sites[lang] + pathname; // clean
location.href = (secure ? "/de" : "/en") + pathname; // clean
location.href = (secure ? process.env.SITE : "https://www.example.com") + pathname; // clean
location.href = window.siteSettings.root + pathname; // clean
location.href = (secure ? "https" : "http") + "://" + window.location.host + pathname; // clean
location.href = "https://" + (secure ? "www.example.com" : window.location.host) + pathname; // clean
location.href = "https://" + (secure ? "www.example.com" : "") + pathname; // reported
"#,
            ),
            (
                "a path read back from the URL of a request",
                r#"
import express from "express";
const app = express();
const API = "https://api.example.com";
app.get("/go/*", (req, res) => {
  const url = new URL("https://www.example.com/" + req.params[0]);
  const prefix = req.query.lang === "de" ? "/de" : "";
  if (req.query.go) return res.redirect(prefix + url.pathname); // reported
  if (req.query.stay) return res.redirect("/de" + url.pathname); // clean
  fetch(new URL(prefix + url.pathname, API)); // reported
  fetch(API + prefix + url.pathname); // clean
});
"#,
            ),
        ],
    );
}

#[test]
fn the_address_of_a_request_whose_host_was_written_leads_elsewhere() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "the host is written under the name the address is read by",
                r#"
import { NextRequest, NextResponse } from "next/server";
export function middleware(request: NextRequest) {
  const url = request.nextUrl;
  url.hostname = `${url.searchParams.get("tenant")}.example.com`;
  if (url.pathname === "/a") return NextResponse.redirect(url.href); // reported
  if (url.pathname === "/b") return NextResponse.redirect(`${url.href}?again=1`); // reported
  if (url.pathname === "/c") return NextResponse.redirect(new URL("/login", url.href)); // reported
  const { href } = url;
  return NextResponse.redirect(href); // reported
}
"#,
            ),
            (
                "the object is read from the request again",
                r#"
import { NextRequest, NextResponse } from "next/server";
export function middleware(request: NextRequest) {
  request.nextUrl.host = request.nextUrl.searchParams.get("site");
  return NextResponse.redirect(request.nextUrl.href); // reported
}
"#,
            ),
            (
                "a function that is given the request writes the host",
                r#"
import { NextRequest, NextResponse } from "next/server";
function choose(req) {
  req.nextUrl.hostname = req.nextUrl.searchParams.get("tenant");
}
function answer(req) {
  return NextResponse.redirect(req.nextUrl.href); // reported
}
export function middleware(request: NextRequest) {
  choose(request);
  return answer(request);
}
"#,
            ),
            (
                "another name of the object is written into",
                r#"
import { NextRequest, NextResponse } from "next/server";
export function middleware(request: NextRequest) {
  const url = request.nextUrl;
  const target = url.pathname === "/a" ? url : new URL("https://www.example.com/");
  target.port = url.searchParams.get("port");
  return NextResponse.redirect(url.href); // reported
}
"#,
            ),
            (
                "only its path, query and fragment are written",
                r#"
import { NextRequest, NextResponse } from "next/server";
export function middleware(request: NextRequest) {
  const url = request.nextUrl;
  url.pathname = `/sites/${url.searchParams.get("tenant")}`;
  url.searchParams.set("page", url.searchParams.get("page"));
  url.hash = url.search;
  return NextResponse.redirect(url.href); // clean
}
"#,
            ),
            (
                "its host is written without what the client sends",
                r#"
import { NextRequest, NextResponse } from "next/server";
export function middleware(request: NextRequest) {
  const url = request.nextUrl;
  url.hostname = "www.example.com";
  url.port = process.env.PORT;
  return NextResponse.redirect(url.href); // clean
}
"#,
            ),
        ],
    );
}

#[test]
fn the_request_leads_to_its_own_site_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "Flask",
                r#"
from urllib.parse import urljoin, urlsplit

from flask import Flask, redirect, request

app = Flask(__name__)


@app.route("/upload")
def upload():
    if source():
        return redirect(request.url)  # clean
    if source():
        return redirect(urljoin(request.host_url, "/login"))  # clean
    if source():
        return redirect(request.base_url + "?page=" + source())  # clean
    here = urlsplit(request.url)
    if source():
        return redirect(f"{here.scheme}://{here.netloc}/login?next={source()}")  # clean
    if source():
        return redirect(here._replace(query="a=1").geturl())  # clean
    if source():
        return redirect(here._replace(scheme="", netloc="").geturl())  # reported
    if source():
        return redirect(here.path)  # reported
    if source():
        return redirect(urljoin(request.host_url, source()))  # reported
    if source():
        return redirect(urljoin(request.args["base"], "/login"))  # reported
    if source():
        return redirect(request.full_path)  # reported
    return requests.get(urljoin(request.host_url, "/status"), timeout=5).text  # reported
"#,
            ),
            (
                "Django",
                r#"
from django.shortcuts import redirect
from django.urls import path, reverse


def reload(request):
    if source():
        return redirect(request.build_absolute_uri())  # clean
    if source():
        return redirect(request.build_absolute_uri(reverse("login")))  # clean
    if source():
        return redirect(request.build_absolute_uri(request.GET["next"]))  # reported
    return requests.get(request.build_absolute_uri("/status"), timeout=5)  # reported


urlpatterns = [path("reload/", reload)]
"#,
            ),
            (
                "Django: text after a location",
                r#"
from django.conf import settings
from django.shortcuts import redirect
from django.urls import path

SIGN_IN = "https://login.example.com"


def leave(request):
    to = request.GET["next"]
    if source():
        return redirect(request.build_absolute_uri("/items/") + to)  # clean
    if source():
        return redirect(request.build_absolute_uri("items") + to)  # clean
    if source():
        return redirect(request.build_absolute_uri(location="/items/") + to)  # clean
    if source():
        return redirect(request.build_absolute_uri(None) + to)  # clean
    if source():
        return redirect(request.build_absolute_uri(SIGN_IN + "/next/") + to)  # clean
    if source():
        return redirect(request.build_absolute_uri(SIGN_IN) + to)  # reported
    if source():
        return redirect(request.build_absolute_uri(location=SIGN_IN) + to)  # reported
    if source():
        return redirect(request.build_absolute_uri("//login.example.com") + to)  # reported
    if source():
        return redirect(request.build_absolute_uri(settings.SIGN_IN) + to)  # reported
    return redirect(f"{request.build_absolute_uri(SIGN_IN)}{to}")  # reported


urlpatterns = [path("leave/", leave)]
"#,
            ),
        ],
    );
}

#[test]
fn the_parts_of_a_url_given_one_by_one_stay_in_their_part() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "tuples and lists",
                r#"
from urllib.parse import urlencode, urlparse, urlsplit, urlunparse, urlunsplit

HOST = "api.example.com"


def split_parts(settings):
    q = source()
    site = urlsplit(settings.site_url)
    requests.get(urlunsplit(("https", HOST, "/items/" + q, "", "")))  # clean
    requests.get(urlunsplit(("https", HOST, q, "", "")))  # clean
    requests.get(urlunsplit((site.scheme, site.netloc, "/items", "q=" + q, q)))  # clean
    requests.get(urlunsplit((site.scheme, site.netloc, q, "", "")))  # clean
    requests.get(urlunsplit([site.scheme, site.netloc, "/items", urlencode({"q": q}), ""]))  # clean
    requests.get(urlunsplit(("https", q, "/items", "", "")))  # reported
    requests.get(urlunsplit((q, HOST, "/items", "", "")))  # reported
    requests.get(urlunsplit(("https", q + ".example.com", "/items", "", "")))  # reported
    requests.get(urlunsplit(("https", f"{q}@{HOST}", "/items", "", "")))  # reported
    requests.get(urlunsplit(("https", "", q, "", "")))  # reported
    requests.get(urlunsplit(("https", "/", q, "", "")))  # reported
    requests.get(urlunsplit(("", "", settings.scheme + "://" + q, "", "")))  # reported
    requests.get(urlunsplit(("https", "", "/" + settings.folder + "/" + q, "", "")))  # reported
    local = urlsplit("/items")
    requests.get(urlunsplit(("https", local.netloc, q, "", "")))  # reported
    requests.get(urlunsplit(("https", local.netloc, "/items", q, "")))  # clean
    full = urlsplit("https://api.example.com/v1")
    requests.get(urlunsplit((full.scheme, full.netloc, q, "", "")))  # clean
    requests.get(urlunsplit(("https", HOST, *q)))  # reported
    parts = ["https", HOST, "/items", "", ""]
    parts[1] = q
    requests.get(urlunsplit(parts))  # reported


def parsed_parts(url):
    q = source()
    given = urlparse(url)
    requests.get(urlunparse((given.scheme, given.netloc, "/items", q, q, q)))  # clean
    requests.get(urlunparse(given._replace(query=q)))  # clean
    requests.get(urlunparse((given.scheme, q, "/items", "", "", "")))  # reported
    own = urlparse(q)
    requests.get(urlunparse(("https", HOST, own.path, own.params, own.query, "")))  # clean
    requests.get(urlunparse(("https", own.netloc, own.path, "", "", "")))  # reported
    requests.get(urlunparse((own.scheme, own.netloc, "/items", "", "", "")))  # reported
"#,
            ),
            (
                "a host that is empty for some values",
                r#"
from urllib.parse import urlsplit, urlunsplit

HOST = "api.example.com"
LOCAL = ""


def host_for(region):
    if region:
        return f"{region}.example.com"
    return ""


def eu_host(region):
    if region:
        return f"{region}.eu.example.com"
    return HOST


def merged(app):
    q = source()
    requests.get(urlunsplit(("https", HOST if app.remote else "eu.example.com", q, "", "")))  # clean
    requests.get(urlunsplit(("https", HOST if app.remote else "", q, "", "")))  # reported
    requests.get(urlunsplit(("https", HOST if app.remote else None, q, "", "")))  # reported
    requests.get(urlunsplit(("https", LOCAL if app.debug else HOST, q, "", "")))  # reported
    requests.get(urlunsplit(("https", HOST if app.remote else "", "/items", q, "")))  # clean
    requests.get(urlunsplit(("https", HOST if app.remote else "", "/items/" + q, "", "")))  # clean
    requests.get(urlunsplit(("https", HOST if app.remote else "", "/" + q, "", "")))  # reported
    requests.get(urlunsplit(("https", HOST if app.remote else "", "/items" + q, "", "")))  # reported
    requests.get(urlunsplit(("https", HOST if app.remote else "", q + "/items/", "", "")))  # reported
    host = ""
    if app.remote:
        host = HOST
    requests.get(urlunsplit(("https", host, q, "", "")))  # reported
    if not app.remote:
        host = "eu.example.com"
    requests.get(urlunsplit(("https", host, q, "", "")))  # reported
    scheme, name = ("https", HOST) if app.remote else ("", "")
    requests.get(urlunsplit((scheme, name, q, "", "")))  # reported
    scheme, name = ("https", HOST) if app.remote else ("http", "eu.example.com")
    requests.get(urlunsplit((scheme, name, q, "", "")))  # clean


def from_a_helper(app):
    q = source()
    requests.get(urlunsplit(("https", host_for(app.region), q, "", "")))  # reported
    requests.get(urlunsplit(("https", eu_host(app.region), q, "", "")))  # clean
    requests.get(urlunsplit(("https", host_for(app.region) or HOST, q, "", "")))  # clean
    requests.get(urlunsplit(("https", f"{host_for(app.region)}", q, "", "")))  # reported
    site = urlsplit("https://api.example.com/v1")
    requests.get(site._replace(netloc=host_for(app.region), path=q).geturl())  # reported
    requests.get(site._replace(netloc=eu_host(app.region), path=q).geturl())  # clean
"#,
            ),
            (
                "a host a helper is given, or takes its default for",
                r#"
from urllib.parse import urlsplit, urlunsplit


def item_url(path, host=""):
    return urlunsplit(("https" if host else "", host, path, "", ""))


def site_url(path, host=None):
    host = host or "api.example.com"
    return urlunsplit(("https", host, path, "", ""))


def api_url(path, host=None):
    if host is None:
        host = "api.example.com"
    return urlunsplit(("https", host, path, "", ""))


def on(base="", path="/"):
    return urlsplit(base)._replace(path=path).geturl()


def fetch_item(path, host=""):
    return requests.get(urlunsplit(("https", host, path, "", "")))  # reported


def fetch_from(path, host):
    return requests.get(urlunsplit(("https", host, path, "", "")))  # clean


requests.get(item_url(source()))  # reported
requests.get(item_url(source(), ""))  # reported
requests.get(item_url(source(), "api.example.com"))  # clean
requests.get(site_url(source()))  # clean
requests.get(site_url(source(), "eu.example.com"))  # clean
requests.get(api_url(source()))  # clean
requests.get(on(path=source()))  # reported
requests.get(on("/v1", source()))  # reported
requests.get(on("https://api.example.com", source()))  # clean
fetch_item(source())
fetch_from(source(), "api.example.com")
fetch_from(source(), "eu.example.com")
"#,
            ),
            (
                "a host further away than the analysis follows it",
                r#"
from urllib.parse import urlsplit, urlunsplit


def region_host_1(region):
    if region:
        return f"{region}.example.com"
    return ""


def region_host_2(region):
    return region_host_1(region)


def region_host_3(region):
    return region_host_2(region)


def region_host_4(region):
    return region_host_3(region)


def region_host_5(region):
    return region_host_4(region)


def region_host_6(region):
    return region_host_5(region)


def region_host_7(region):
    return region_host_6(region)


def region_host_8(region):
    return region_host_7(region)


def region_host_9(region):
    return region_host_8(region)


def region_host_10(region):
    return region_host_9(region)


def region_host_11(region):
    return region_host_10(region)


def fetch(app):
    q = source()
    requests.get(urlunsplit(("https", region_host_2(app.region), q, "", "")))  # reported
    requests.get(urlunsplit(("https", region_host_11(app.region), q, "", "")))  # reported
    requests.get(urlunsplit(("https", region_host_11(app.region), "/items/" + q, "", "")))  # clean
"#,
            ),
            (
                "a URL a loop or a recursive function hands on",
                r#"
from urllib.parse import urljoin, urlsplit


def each(paths):
    site = urlsplit("https://api.example.com/")
    for _ in paths:
        site = site._replace(path=source())
    requests.get(site.geturl())  # clean
    local = urlsplit("/items")
    for _ in paths:
        local = local._replace(path=source())
    requests.get(local.geturl())  # reported
    bare = urlsplit("")
    for _ in paths:
        bare = bare._replace(path=source())
    requests.get(bare.geturl())  # reported
    page = "https://api.example.com/"
    for _ in paths:
        page = urljoin(page, "next")
    requests.get(urlsplit(page)._replace(path=source()).geturl())  # clean


def retried(site, path, tries=3):
    if not tries:
        return None
    requests.get(urlsplit(site)._replace(path=path).geturl())  # clean
    return retried(site, path, tries - 1)


def retried_locally(site, path, tries=3):
    if not tries:
        return None
    requests.get(urlsplit(site)._replace(path=path).geturl())  # reported
    return retried_locally(site, path, tries - 1)


retried("https://api.example.com", source())
retried_locally("/items", source())
"#,
            ),
            (
                "a host of the module",
                r#"
from urllib.parse import urlunsplit

HOST = None
LOCAL = ""


def set_up(app):
    global HOST, LOCAL
    HOST = app.config["HOST"]
    if app.remote:
        LOCAL = "api.example.com"


def fetch():
    requests.get(urlunsplit(("https", HOST, source(), "", "")))  # clean
    requests.get(urlunsplit(("https", LOCAL, source(), "", "")))  # reported
"#,
            ),
            (
                "a redirect",
                r#"
from urllib.parse import urlsplit, urlunsplit

from flask import redirect


def to_the_pier(app):
    asked = urlsplit(source())
    if app.debug:
        return redirect(urlunsplit(("", "", "/piers", asked.query, "pier-" + asked.fragment)))  # clean
    if app.testing:
        return redirect(urlunsplit(("", "", asked.path, "", asked.fragment)))  # reported
    return redirect(urlunsplit(("https", "www.example.com", asked.path, "", "north")))  # clean
"#,
            ),
        ],
    );
}

#[test]
fn a_finding_names_the_source_that_chooses_the_host_in_javascript() {
    check_sources(
        LangFamily::Js,
        &[
            (
                "built text",
                r#"
import express from "express";
const app = express();
app.post("/items/:item", async (req, res) => {
  const host = req.query.host; // source: host
  const item = req.params.item; // source: item
  const note = req.body.note; // source: note
  await fetch(`https://${host}/items/${item}?note=${note}`); // from: host
  await fetch(`https://${host}.example.com:${item}/?note=${note}`); // from: host item
  await fetch(`https://${host}/` + "items/" + item + "?note=" + note); // from: host
  await fetch(note ? `https://api.example.com/${item}` : host); // from: host
  const target = (base, id) => `${base}/items/${id}`;
  await fetch(target(host, item)); // from: host
  await fetch(target(target(note, item), host)); // from: note
  const url = new URL(host);
  url.pathname = item;
  url.searchParams.set("note", note);
  await fetch(url); // from: host
  res.redirect(new URL(note, `https://www.example.com/${item}`).href); // from: note
});
"#,
            ),
            (
                "a helper that other callers give harmless URLs",
                r#"
import express from "express";
const app = express();
const API = "https://api.example.com";
async function read(url) {
  const answer = await fetch(url); // from: address
  return answer.json();
}
app.get("/items/:item", async (req, res) => res.json(await read(`${API}/items/${req.params.item}`)));
app.get("/search", async (req, res) => res.json(await read(`${API}/search?q=${req.query.q}`)));
app.post("/import", async (req, res) => {
  const address = req.body.address; // source: address
  res.json(await read(address));
});
"#,
            ),
            (
                "the parts of a URL object written one by one",
                r#"
import express from "express";
const app = express();
app.get("/items/:item", async (req, res) => {
  const item = req.params.item; // source: item
  const zone = req.query.zone; // source: zone
  const note = req.get("X-Note"); // source: note
  const url = new URL("https://api.example.com/");
  url.pathname = item;
  url.searchParams.set("note", note);
  url.hostname = `${zone}.example.com`;
  await fetch(url); // from: zone
  const given = new URL(zone);
  given.pathname = item;
  given.port = note;
  await fetch(given.href); // from: zone note
  const twice = new URL("https://api.example.com/");
  twice.pathname = zone;
  twice.host = zone;
  twice.hash = item;
  await fetch(twice); // from: zone
});
"#,
            ),
            (
                "a host written under another name of the URL",
                r#"
import express from "express";
const app = express();
app.get("/items/:item", async (req, res) => {
  const item = req.params.item; // source: item
  const zone = req.query.zone; // source: zone
  const host = req.query.host; // source: host
  const captured = new URL(`https://api.example.com/${item}`);
  const point = () => { captured.hostname = `${zone}.example.com`; };
  point();
  await fetch(captured); // from: zone
  const merged = new URL(`https://api.example.com/${item}`);
  const either = zone ? merged : new URL("https://mirror.example.com/");
  either.host = host;
  await fetch(merged); // from: host
  const passed = new URL(`https://api.example.com/${item}`);
  const move = (name) => { passed.hostname = name; };
  move(host);
  await fetch(passed); // from: host
});
"#,
            ),
            (
                "a host written by a function that reads the request itself",
                r#"
import express from "express";
const app = express();
const API = "https://api.example.com/";
function setHost(url, host) {
  url.host = host;
}
function point(url, req) {
  url.host = req.query.host; // source: host
}
function pointZone(url, req) {
  const zone = req.get("x-zone"); // source: zone
  setHost(url, `${zone}.example.com`);
}
app.get("/items/:item", async (req, res) => {
  const item = req.params.item; // source: item
  const pointed = new URL(API + item);
  point(pointed, req);
  await fetch(pointed); // from: host
  const zoned = new URL(API + item);
  pointZone(zoned, req);
  await fetch(zoned); // from: zone
});
"#,
            ),
            (
                "the request's own URL as the base",
                r#"
import { NextRequest, NextResponse } from "next/server";
export function middleware(request: NextRequest) {
  const target = request.nextUrl.searchParams.get("next") ?? "/login"; // source: next
  return NextResponse.redirect(new URL(target, request.url)); // from: next
}
"#,
            ),
        ],
    );
}

#[test]
fn a_host_only_another_request_may_write_is_not_proved() {
    let handler = |write: &str| {
        format!(
            r#"
import express from "express";
const app = express();
let last;
app.get("/items/:item", async (req, res) => {{
  const url = new URL("https://api.example.com/items/" + req.params.item);
  last = url;
  {write}
  await fetch(url);
}});
app.post("/zones", (req, res) => {{
  last.host = req.query.host;
}});
"#
        )
    };
    // The state every request shares: the finding is about the URL, and stays plausible.
    let shared = candidates(LangFamily::Js, "a shared URL", &handler(""));
    let [c] = shared.as_slice() else {
        panic!("one finding, not {}", shared.len());
    };
    assert_eq!((c.source.span.start_line, c.sink.span.start_line), (6, 9));
    assert!(c.blocking_cause.is_some());
    // The same request writes the host as well: that is proved, and named.
    let own = candidates(
        LangFamily::Js,
        "a URL of the request",
        &handler("const point = () => { url.host = req.query.host; }; point();"),
    );
    let [c] = own.as_slice() else {
        panic!("one finding, not {}", own.len());
    };
    assert_eq!((c.source.span.start_line, c.sink.span.start_line), (8, 9));
    assert_eq!(c.blocking_cause, None);
}

#[test]
fn a_finding_names_the_source_that_chooses_the_host_in_python() {
    check_sources(
        LangFamily::Python,
        &[(
            "built text and the parts of a URL",
            r#"
from urllib.parse import urlencode, urljoin, urlsplit, urlunsplit

import requests
from flask import Flask, redirect, request

app = Flask(__name__)


def item_url(base, item):
    return f"{base}/items/{item}"


@app.route("/items/<item>")
def show(item):  # source: item
    host = request.args["host"]  # source: host
    note = request.cookies["note"]  # source: note
    requests.get(f"https://{host}/items/{item}?note={note}")  # from: host
    requests.get(item_url(host, item))  # from: host
    requests.get(item_url(item_url(note, item), host))  # from: note
    requests.get(urljoin(host, "/items/" + item))  # from: host
    requests.get(urlunsplit(("https", host, item, urlencode({"note": note}), "")))  # from: host
    requests.get(urlsplit(host)._replace(query=item).geturl())  # from: host
    requests.get(urlsplit("https://api.example.com")._replace(netloc=note, path=item).geturl())  # from: note
    return redirect(urljoin(request.url, note))  # from: note
"#,
        )],
    );
}

#[test]
fn the_evidence_runs_on_from_that_source_to_the_sink() {
    let text = r#"
import express from "express";
import { isAllowed } from "./hosts";
const app = express();
const itemUrl = (base, item) => `${base}/items/${item}`;
app.get("/items/:item", async (req, res) => {
  const target = itemUrl(req.query.base, req.params.item);
  if (!isAllowed(target)) return res.sendStatus(400);
  await fetch(target);
});
"#;
    let found = candidates(LangFamily::Js, "a checked URL", text);
    let [c] = found.as_slice() else {
        panic!("one finding, not {}", found.len());
    };
    assert_eq!(c.source.span.start_line, 7);
    let notes: Vec<(&str, u32)> = c
        .witness
        .iter()
        .map(|s| (s.note.as_str(), s.location.span.start_line))
        .collect();
    let steps: Vec<(&str, u32)> = vec![
        ("enters a parameter of the called function", 5),
        ("built into a string", 5),
        ("returned to the caller", 7),
    ];
    let runs_on = notes.windows(steps.len()).any(|w| w == steps.as_slice());
    assert!(runs_on, "{notes:?}");
    // The check of the finished URL is on the way from the source to the sink.
    assert!(
        c.guards_on_chop.iter().any(|g| g.contains("isAllowed")),
        "{:?}",
        c.guards_on_chop
    );
}

#[test]
fn a_part_of_a_library_url_stays_in_its_part_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "clients",
                r#"
import aiohttp
import httpx
from yarl import URL


async def with_httpx(base):
    q = source()
    api = httpx.URL("https://api.example.com/v1/")
    httpx.get(api.copy_with(path="/items/" + q))  # clean
    httpx.get(api.copy_with(query=q.encode()))  # clean
    httpx.get(api.join("items/" + q))  # clean
    httpx.get(api.join("items").copy_with(fragment=q))  # clean
    httpx.get(str(api.copy_with(path=q)))  # clean
    httpx.get(api.copy_with(host=q))  # reported
    httpx.get(api.join(q))  # reported
    httpx.get(httpx.URL(q).join("items"))  # reported
    httpx.get(httpx.URL(q).copy_with(path="/items"))  # reported
    httpx.get(httpx.URL("").copy_with(path=q))  # reported
    httpx.get("/".join(["https:/", q]))  # reported
    httpx.get("https://" + httpx.URL(q).path)  # reported


async def with_yarl(session: aiohttp.ClientSession):
    q = source()
    api = URL("https://api.example.com/v1/")
    await session.get(api.with_path(q))  # clean
    await session.get(api.joinpath("items", q))  # clean
    await session.get(api.with_query(q=q).with_fragment(q))  # clean
    await session.get(api.join(URL("items").with_query({"q": q})))  # clean
    await session.get(api.update_query(q).with_name("items"))  # clean
    await session.get(api.with_host(q))  # reported
    await session.get(api.with_scheme(q))  # reported
    await session.get(api.join(URL(q)))  # reported
    await session.get(URL(q).with_query(page=1))  # reported
"#,
            ),
            (
                "Starlette",
                r#"
import httpx
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from starlette.datastructures import URL

app = FastAPI()


@app.get("/items")
async def items(request: Request, after: str):
    if after == "1":
        return RedirectResponse(request.url.include_query_params(after=after))  # clean
    if after == "2":
        return RedirectResponse(str(request.url.replace(scheme="https")))  # clean
    if after == "3":
        return RedirectResponse(request.base_url.replace(path="/items/" + after))  # clean
    if after == "4":
        return RedirectResponse(str(URL("/items").replace_query_params(after=after)))  # clean
    if after == "5":
        return RedirectResponse(request.url.replace(hostname=after))  # reported
    if after == "6":
        return RedirectResponse(URL(after).remove_query_params("page"))  # reported
    if after == "7":
        return RedirectResponse(URL("").replace(path=after))  # reported
    if after == "9":
        return RedirectResponse(URL("/a").include_query_params(b=1).replace(netloc=after))  # reported
    if after == "8":
        return RedirectResponse(request.url.path)  # reported
    return httpx.get(str(request.url.replace(path="/status"))).json()  # reported
"#,
            ),
        ],
    );
}

#[test]
fn a_part_of_a_url_object_stays_in_its_part_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "parts replaced in a URL taken apart",
                r#"
from urllib.parse import urlencode, urlparse, urlsplit, urlunparse, urlunsplit

base = urlparse("https://api.example.com/items")
requests.get(base._replace(query=urlencode({"q": source()})).geturl(), timeout=5)  # clean
requests.get(base._replace(path="/items/" + source()).geturl(), timeout=5)  # clean
requests.get(base._replace(path=source(), fragment=source()).geturl(), timeout=5)  # clean
requests.get(base._replace(params=source())._replace(query="a=1").geturl(), timeout=5)  # clean
requests.get(urlunparse(base._replace(path=source())), timeout=5)  # clean
requests.get(f"{base.scheme}://{base._replace(path=source()).netloc}/status", timeout=5)  # clean
requests.get(base._replace(netloc=source()).geturl(), timeout=5)  # reported
requests.get(base._replace(scheme=source()).geturl(), timeout=5)  # reported
requests.get(base._replace(netloc=source(), path="/x").geturl(), timeout=5)  # reported
requests.get(base._replace(**{"query": source()}).geturl(), timeout=5)  # reported
"#,
            ),
            (
                "a URL of the module",
                r#"
from urllib.parse import urlsplit

SITE = urlsplit("https://api.example.com/items")


def with_path(value):
    return requests.get(SITE._replace(path=value).geturl(), timeout=5)  # clean


def with_query(value):
    return requests.get(SITE._replace(query=value).geturl(), timeout=5)  # clean


def with_host(value):
    return requests.get(SITE._replace(netloc=value).geturl(), timeout=5)  # reported


with_path(source())
with_query(source())
with_host(source())
"#,
            ),
            (
                "a path of a URL without a host",
                r#"
from urllib.parse import urlsplit

from settings import API_URL


def sorted_by(field):
    return "?sort=" + field


def items_of(region):
    return f"https://{region}.example.com/items?sort=asc"


local = urlsplit("/items?sort=asc")
requests.get(local._replace(path=source()).geturl(), timeout=5)  # reported
requests.get(local._replace(path="/items/" + source()).geturl(), timeout=5)  # clean
requests.get(local._replace(path="/items/" + source(), scheme=source()).geturl(), timeout=5)  # reported
requests.get(local._replace(query=source()).geturl(), timeout=5)  # clean
site = urlsplit("https://api.example.com/items")
requests.get(site._replace(scheme="", netloc="", path=source()).geturl(), timeout=5)  # reported
requests.get(local._replace(netloc="api.example.com", path=source()).geturl(), timeout=5)  # clean
requests.get(urlsplit(API_URL)._replace(path=source()).geturl(), timeout=5)  # clean
secure = urlsplit("https:")
requests.get(secure._replace(path=source()).geturl(), timeout=5)  # reported
requests.get(urlsplit("//?tag=" + source())._replace(path=source()).geturl(), timeout=5)  # reported
requests.get(urlsplit(f"&next={API_URL}")._replace(path=source()).geturl(), timeout=5)  # reported
requests.get(urlsplit(sorted_by("name") + "&page=2")._replace(path=source()).geturl(), timeout=5)  # reported
requests.get(urlsplit(items_of("eu") + "&page=2")._replace(path=source()).geturl(), timeout=5)  # clean
requests.get(secure._replace(netloc="api.example.com", path=source()).geturl(), timeout=5)  # clean
"#,
            ),
            (
                "a URL the request chose, taken apart",
                r#"
from urllib.parse import urljoin, urlsplit

target = urlsplit(source())
requests.get(target.path, timeout=5)  # reported
requests.get("https://api.example.com" + target.path, timeout=5)  # reported
requests.get("https://api.example.com/?" + target.query, timeout=5)  # clean
requests.get(target._replace(query="").geturl(), timeout=5)  # reported
requests.get(target.netloc, timeout=5)  # reported
requests.get(urljoin("https://api.example.com/", target.path), timeout=5)  # reported
"#,
            ),
        ],
    );
}
