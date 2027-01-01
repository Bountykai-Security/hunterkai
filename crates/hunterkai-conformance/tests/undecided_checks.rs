//! Flows behind a check the engine cannot work out, scanned from source text: which checks hold
//! a finding at Plausible and which leave it listed. Every source is written for this test.

use hunterkai_conformance::pipeline;
use hunterkai_core::BlockingCause;
use hunterkai_flow::bounds::{Bound, Effect};
use hunterkai_flow::{FlowCandidate, FlowOptions, FlowResult};
use hunterkai_specs::SpecSet;

const FLASK: &str = "\
import os
import re
import logging
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote, urljoin, urlparse

import requests
from flask import Flask, abort, redirect, request

app = Flask(__name__)
log = logging.getLogger(__name__)
BASE = \"/srv/files\"
NAMES = {\"summary\", \"totals\"}
HOSTS = [\"one.example.net\", \"two.example.net\"]
";

const EXPRESS: &str = "\
const express = require('express');
const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');
const app = express();
const BASE = '/srv/files';
const NAMES = ['summary', 'totals'];
const HOSTS = new Set(['one.example.net', 'two.example.net']);
";

/// The flow analysis of a program: a header and what follows it. A line `=== urls.py` begins
/// another file of the program, which gets no header.
fn analysed(specs: &SpecSet, file: &str, text: &str, opts: &FlowOptions) -> FlowResult {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let header = if file.ends_with(".py") {
        FLASK
    } else {
        EXPRESS
    };
    let mut files = text.split("\n=== ");
    let main = files.next().unwrap_or_default();
    std::fs::write(dir.path().join(file), format!("{header}\n{main}\n")).expect("written");
    for other in files {
        let (name, text) = other
            .split_once('\n')
            .expect("a file has a name and a text");
        std::fs::write(dir.path().join(name), text).expect("written");
    }
    pipeline::with_analysis_stack(|| pipeline::scan_directory(dir.path(), specs, opts))
        .expect("analysis thread")
        .expect("the directory scans")
        .flow
}

/// The flow candidates of a program.
fn candidates(specs: &SpecSet, file: &str, text: &str) -> Vec<FlowCandidate> {
    analysed(specs, file, text, &FlowOptions::default()).candidates
}

/// Held by a check: a name, the program and the check's text.
type Held = (&'static str, &'static str, &'static str);
/// Listed all the same, with every finding: a name and the program.
type Listed = (&'static str, &'static str);

fn problems(file: &str, held: &[Held], listed: &[Listed]) -> Vec<String> {
    let specs = SpecSet::builtin().expect("the built-in spec packs load");
    let mut out = Vec::new();
    for (name, text, check) in held {
        let found = candidates(&specs, file, text);
        if found.is_empty() {
            out.push(format!("{name}: no flow"));
        }
        for c in &found {
            let condition = c.undecided_condition.as_deref().unwrap_or("none");
            let expected = format!("only if the check {check} ({file}:");
            if c.blocking_cause != Some(BlockingCause::UndecidedCondition)
                || !condition.starts_with(&expected)
                || !condition.ends_with(") lets a harmful value through")
            {
                out.push(format!(
                    "{name}: {} listed or held by another check: {:?}, {condition}",
                    c.class, c.blocking_cause
                ));
            }
        }
    }
    for (name, text) in listed {
        let found = candidates(&specs, file, text);
        let held = |c: &FlowCandidate| c.blocking_cause == Some(BlockingCause::UndecidedCondition);
        if !found.iter().any(|c| c.blocking_cause.is_none()) || found.iter().any(held) {
            let why: Vec<_> = found
                .iter()
                .map(|c| (c.class, c.blocking_cause, c.undecided_condition.clone()))
                .collect();
            out.push(format!("{name}: not listed: {why:?}"));
        }
    }
    out
}

const PY_HELD: &[Held] = &[
    (
        "a function finds the title in a list, and the title is written another way later",
        r#"
def on_the_shelf(title):
    shelf = [entry.name for entry in os.scandir(BASE)]
    return title in shelf

@app.route("/read")
def read():
    title = request.args["title"]
    if not on_the_shelf(title):
        abort(404)
    with open(BASE + "/" + title.replace("+", " ")) as page:
        return page.read()
"#,
        "on_the_shelf(title)",
    ),
    (
        "a header, which a link cannot choose",
        r#"
@app.route("/go")
def go():
    target = request.args["next"]
    if urlparse(target).netloc != request.headers.get("X-Site"):
        abort(400)
    return redirect(target)
"#,
        "urlparse(target).netloc != request.headers.get(\"X-Site\")",
    ),
    (
        "a pattern for an expression of numbers",
        r#"
@app.route("/sum")
def total():
    text = request.args["text"]
    if not re.fullmatch(r"[0-9+*/ .()-]+", text):
        abort(400)
    return str(eval(text))
"#,
        "re.fullmatch(r\"...\", text)",
    ),
    (
        "a host without its port",
        r#"
@app.route("/fetch")
def fetch():
    url = request.args["url"]
    if urlparse(url).netloc.split(":")[0] not in HOSTS:
        abort(400)
    return requests.get(url).text
"#,
        "urlparse(url).netloc.split(\":\")[0] not in HOSTS",
    ),
    (
        "the host the request was sent to",
        r#"
def is_same_site(target):
    here = urlparse(request.host_url)
    there = urlparse(urljoin(request.host_url, target))
    return there.scheme in ("http", "https") and here.netloc == there.netloc


@app.route("/go")
def go():
    target = request.args["next"]
    if not is_same_site(target):
        abort(400)
    return redirect(target)
"#,
        "is_same_site(target)",
    ),
    (
        "the Host header of the request",
        r#"
@app.route("/go")
def go():
    target = request.args["next"]
    if urlparse(target).netloc != request.headers.get("Host"):
        abort(400)
    return redirect(target)
"#,
        "urlparse(target).netloc != request.headers.get(\"Host\")",
    ),
    (
        "a path checked behind its directory, and joined again to open it",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if not os.path.realpath(os.path.join(BASE, name)).startswith(BASE + os.sep):
        abort(404)
    return open(os.path.join(BASE, name)).read()
"#,
        "os.path.realpath(os.path.join(BASE, name)).startswith(BASE + os.sep)",
    ),
    (
        "a pattern that names a host to its end",
        r#"
@app.route("/fetch")
def fetch():
    url = request.args["url"]
    if not re.match(r"https://([a-z]+\.)?example\.net/", url):
        abort(400)
    return requests.get(url).text
"#,
        "re.match(r\"...\", url)",
    ),
    (
        "a function that answers with the problem, and a lookup",
        r#"
SHELVES = {"news": 1, "archive": 2}


def problem_with(name):
    if name and SHELVES.get(name):
        return None
    return "no such shelf"


@app.route("/show")
def show():
    name = request.args["name"]
    problem = problem_with(name)
    if problem is not None:
        return problem
    return open(BASE + "/" + name).read()
"#,
        "problem_with(name)",
    ),
    (
        "a library function that is only asked",
        r#"
import pathrules


def allowed(name):
    return pathrules.allows(name)


@app.route("/show")
def show():
    name = request.args["name"]
    ok = allowed(name)
    if not ok:
        abort(404)
    return open(name).read()
"#,
        "allowed(name)",
    ),
    (
        "a function of the program decides and leaves",
        r#"
def is_local(target):
    return urlparse(target).netloc == ""

@app.route("/go")
def go():
    target = request.args["next"]
    if not is_local(target):
        return "no"
    return redirect(target)
"#,
        "is_local(target)",
    ),
    (
        "a list of names, and abort",
        r#"
@app.route("/show")
def show():
    host = request.args["host"]
    if host not in HOSTS:
        abort(400)
    return requests.get(f"https://{host}/status").text
"#,
        "host not in HOSTS",
    ),
    (
        "the value in another letter case, and raise",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if name.lower() not in NAMES:
        raise ValueError(name)
    return open(name).read()
"#,
        "name.lower() not in NAMES",
    ),
    (
        "a type and a pattern",
        r#"
SAFE = re.compile(r"^[a-z]+$")

@app.route("/show")
def show():
    name = request.args.get("name")
    if not isinstance(name, str) or not SAFE.match(name):
        return "no"
    return open(os.path.join(BASE, name)).read()
"#,
        "SAFE.match(name)",
    ),
    (
        "the directory of a path",
        r#"
@app.route("/show")
def show():
    path = os.path.normpath(os.path.join(BASE, request.args["name"]))
    if os.path.dirname(path) != BASE:
        return "no"
    return open(path).read()
"#,
        "os.path.dirname(path) != BASE",
    ),
    (
        "a resolved path inside a directory",
        r#"
@app.route("/show")
def show():
    path = Path(BASE, request.args["name"]).resolve()
    if not path.is_relative_to(BASE):
        abort(404)
    return open(path).read()
"#,
        "path.is_relative_to(BASE)",
    ),
    (
        "the parent of a resolved path",
        r#"
@app.route("/show")
def show():
    path = Path(BASE) / request.args["name"]
    if path.resolve().parent != Path(BASE).resolve():
        abort(404)
    return open(path).read()
"#,
        "path.resolve().parent != Path(BASE).resolve()",
    ),
    (
        "a function that answers with the problem",
        r#"
def problem_with(url):
    if urlparse(url).hostname not in HOSTS:
        return "unknown host"
    return None

@app.route("/show")
def show():
    url = request.args["url"]
    problem = problem_with(url)
    if problem is not None:
        return problem
    return requests.get(url).text
"#,
        "problem_with(url)",
    ),
    (
        "a conditional expression",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    chosen = name if re.fullmatch("[a-z]+", name) else "summary"
    return open(chosen).read()
"#,
        "re.fullmatch(\"[a-z]+\", name)",
    ),
    (
        "in the branch",
        r#"
@app.route("/go")
def go():
    target = request.args["next"]
    if target in app.config["PAGES"]:
        return redirect(target)
    return "no"
"#,
        "target in app.config[\"PAGES\"]",
    ),
    (
        "a call that raises",
        r#"
def refuse_unknown(name):
    if name not in NAMES:
        raise ValueError("unknown name")

@app.route("/show")
def show():
    name = request.args["name"]
    refuse_unknown(name)
    return open(name).read()
"#,
        "refuse_unknown(name)",
    ),
    (
        "a call that raises, caught by a handler that leaves",
        r#"
def refuse_unknown(name):
    if name not in NAMES:
        raise ValueError("unknown name")

@app.route("/show")
def show():
    name = request.args["name"]
    try:
        refuse_unknown(name)
    except ValueError:
        return "no"
    return open(name).read()
"#,
        "refuse_unknown(name)",
    ),
    (
        "the value is replaced",
        r#"
def is_local(target):
    return target.startswith("/") and not target.startswith("//")

@app.route("/go")
def go():
    target = request.args["next"]
    if not is_local(target):
        target = "/"
    return redirect(target)
"#,
        "is_local(target)",
    ),
    (
        "a library function answers",
        r#"
from filerules import is_shared

@app.route("/read")
def read():
    name = request.args["name"]
    if not is_shared(name):
        return "no"
    return open(name).read()
"#,
        "is_shared(name)",
    ),
    (
        "before the call into the function with the sink",
        r#"
def load(name):
    return open(name).read()

@app.route("/show")
def show():
    name = request.args["name"]
    if name in app.config["REPORTS"]:
        return load(name)
    return "no"
"#,
        "name in app.config[\"REPORTS\"]",
    ),
    (
        "inside the function with the sink",
        r#"
def load(name):
    if name not in app.config["REPORTS"]:
        return None
    return open(name).read()

@app.route("/show")
def show():
    return load(request.args["name"])
"#,
        "name not in app.config[\"REPORTS\"]",
    ),
    (
        "inside a function that gives the value back",
        r#"
def known(name):
    if name in app.config["REPORTS"]:
        return name
    return "summary"

@app.route("/show")
def show():
    return open(known(request.args["name"])).read()
"#,
        "name in app.config[\"REPORTS\"]",
    ),
    (
        "two tests that close a way together",
        r#"
@app.route("/go")
def go():
    target = request.args["next"]
    if not target.startswith("/") or target.startswith("//"):
        return "no"
    return redirect(target)
"#,
        "target.startswith(\"/\")",
    ),
    (
        "no separator of any system in a name",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if "/" in name or "\\" in name:
        return "no"
    return open(os.path.join(BASE, name)).read()
"#,
        "\"/\" in name",
    ),
    (
        "no parent directory in a name appended to a directory",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if ".." in name:
        return "no"
    return open(BASE + "/" + name).read()
"#,
        "\"..\" in name",
    ),
    (
        "a number",
        r#"
@app.route("/show")
def show():
    page = request.get_json()["page"]
    if not isinstance(page, int):
        abort(400)
    return open(f"{BASE}/{page}.txt").read()
"#,
        "isinstance(page, int)",
    ),
    (
        "a loop that goes on to the next value",
        r#"
@app.route("/show")
def show():
    out = []
    for name in request.args.getlist("name"):
        if name not in app.config["REPORTS"]:
            continue
        out.append(open(name).read())
    return "".join(out)
"#,
        "name not in app.config[\"REPORTS\"]",
    ),
    (
        "a name that is its own last part",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if os.path.basename(name) != name:
        abort(404)
    return open(os.path.join(BASE, name)).read()
"#,
        "os.path.basename(name) != name",
    ),
    (
        "the directories of a resolved path",
        r#"
@app.route("/show")
def show():
    path = Path(BASE, request.args["name"]).resolve()
    if Path(BASE) not in path.parents:
        abort(404)
    return open(path).read()
"#,
        "Path(BASE) not in path.parents",
    ),
    (
        "the common directory of a resolved path",
        r#"
@app.route("/show")
def show():
    path = os.path.realpath(os.path.join(BASE, request.args["name"]))
    if os.path.commonpath([BASE, path]) != BASE:
        abort(404)
    return open(path).read()
"#,
        "os.path.commonpath([BASE, path]) != BASE",
    ),
    (
        "a function with a check on every way",
        r#"
def is_known(url):
    host = urlparse(url).hostname
    if host is None:
        return False
    if host in HOSTS:
        return True
    return host.endswith(".example.net")

@app.route("/show")
def show():
    url = request.args["url"]
    if not is_known(url):
        return "no"
    return requests.get(url).text
"#,
        "is_known(url)",
    ),
    (
        "a check two functions deep",
        r#"
def is_known(url):
    return urlparse(url).hostname in HOSTS


def refuse_unknown(url):
    if not is_known(url):
        raise ValueError("unknown host")

@app.route("/show")
def show():
    url = request.args["url"]
    refuse_unknown(url)
    return requests.get(url).text
"#,
        "refuse_unknown(url)",
    ),
    (
        "a check in a wrapper around the function with the sink",
        r#"
def read(name):
    return open(name).read()


def load(name):
    if name not in app.config["REPORTS"]:
        abort(404)
    return read(name)

@app.route("/show")
def show():
    return load(request.args["name"])
"#,
        "name not in app.config[\"REPORTS\"]",
    ),
    (
        "a function that gives the host",
        r#"
def host_of(url):
    return urlparse(url).hostname

@app.route("/show")
def show():
    url = request.args["url"]
    if host_of(url) not in HOSTS:
        abort(400)
    return requests.get(url).text
"#,
        "host_of(url) not in HOSTS",
    ),
    (
        "a function that gives the host, or nothing",
        r#"
def host_of(url):
    if not url:
        return None
    return urlparse(url).hostname

@app.route("/show")
def show():
    url = request.args["url"]
    if host_of(url) not in HOSTS:
        abort(400)
    return requests.get(url).text
"#,
        "host_of(url) not in HOSTS",
    ),
    (
        "a function that gives the last part of a path, compared with the path",
        r#"
def file_of(name):
    return os.path.basename(name)

@app.route("/show")
def show():
    name = request.args["name"]
    if file_of(name) != name:
        abort(400)
    return open(os.path.join(BASE, name)).read()
"#,
        "file_of(name) != name",
    ),
    (
        "a prefix of the settings",
        r#"
MIRROR = os.environ["MIRROR"]

@app.route("/show")
def show():
    url = request.args["url"]
    if not url.startswith(MIRROR):
        abort(400)
    return requests.get(url).text
"#,
        "url.startswith(MIRROR)",
    ),
    (
        "a prefix in a class that ends its host",
        r#"
class Fetcher:
    START = "https://one.example.net/"

    def fetch(self, url):
        if not url.startswith(self.START):
            raise ValueError(url)
        return requests.get(url).text

@app.route("/show")
def show():
    return Fetcher().fetch(request.args["url"])
"#,
        "url.startswith(self.START)",
    ),
    (
        "a pattern of another module that names a host to its end",
        r#"
import patterns

@app.route("/show")
def show():
    url = request.args["url"]
    if not patterns.OUR_URL.match(url):
        abort(400)
    return requests.get(url).text

=== patterns.py
import re

OUR_URL = re.compile(r"^https://one\.example\.net/")
"#,
        "patterns.OUR_URL.match(url)",
    ),
    (
        "a mapping is read again behind a call that does not change it",
        r#"
def is_known(url):
    return urlparse(url).hostname in HOSTS

def note(options):
    log.info("shown")
    return len(options)

@app.route("/show")
def show():
    options = {"url": request.args["url"]}
    if not is_known(options["url"]):
        abort(400)
    note(options)
    return requests.get(options["url"]).text
"#,
        r#"is_known(options["url"])"#,
    ),
    (
        "a function behind a cache",
        r#"
import functools

@functools.lru_cache(maxsize=100)
def is_known(url):
    return urlparse(url).hostname in HOSTS

@app.route("/show")
def show():
    url = request.args["url"]
    if not is_known(url):
        abort(400)
    return requests.get(url).text
"#,
        "is_known(url)",
    ),
    (
        "a function of a class",
        r#"
class Hosts:
    @staticmethod
    def has(url):
        return urlparse(url).hostname in HOSTS

    @classmethod
    def refuse_unknown(cls, url):
        if not cls.has(url):
            raise ValueError(url)

@app.route("/show")
def show():
    url = request.args["url"]
    Hosts.refuse_unknown(url)
    return requests.get(url).text
"#,
        "Hosts.refuse_unknown(url)",
    ),
    (
        "a list that holds the host once",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if HOSTS.count(urlparse(url).hostname) != 1:
        abort(400)
    return requests.get(url).text
"#,
        "HOSTS.count(urlparse(url).hostname)",
    ),
    (
        "a function that answers with an object of the program",
        r#"
class Problem(Exception):
    pass

def problems_of(url):
    if urlparse(url).hostname not in HOSTS:
        return Problem("host")
    return None

@app.route("/show")
def show():
    url = request.args["url"]
    if problems_of(url):
        abort(400)
    return requests.get(url).text
"#,
        "problems_of(url)",
    ),
    (
        "a path put together with an operator, resolved in the test",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    path = Path(BASE) / name
    if not path.resolve().is_relative_to(BASE):
        abort(404)
    return open(path).read()
"#,
        "path.resolve().is_relative_to(BASE)",
    ),
    (
        "the last part of a path object is the name",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if Path(name).name != name:
        abort(400)
    return open(os.path.join(BASE, name)).read()
"#,
        "Path(name).name != name",
    ),
    (
        "a pattern that looks ahead and leaves no parent directory",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if not re.match(r"^(?!.*\.\.)[\w.-]+$", name):
        abort(400)
    return open(os.path.join(BASE, name)).read()
"#,
        r#"re.match(r"...", name)"#,
    ),
    (
        "a pattern for file names without directories",
        r#"
from fnmatch import fnmatch

@app.route("/show")
def show():
    url = request.args["url"]
    if not fnmatch(urlparse(url).hostname, "*.example.net"):
        abort(400)
    return requests.get(url).text
"#,
        r#"fnmatch(urlparse(url).hostname, "...")"#,
    ),
    (
        "a setting, or a prefix that ends its host",
        r#"
MIRROR = os.getenv("MIRROR", "https://one.example.net/")

@app.route("/show")
def show():
    url = request.args["url"]
    if not url.startswith(MIRROR):
        abort(400)
    return requests.get(url).text
"#,
        "url.startswith(MIRROR)",
    ),
    (
        "prefixes that end their hosts, and one of the settings",
        r#"
PREFIXES = ("https://one.example.net/", "https://two.example.net/")

@app.route("/show")
def show():
    url = request.args["url"]
    if not url.startswith((*PREFIXES, os.environ["MIRROR"])):
        abort(400)
    return requests.get(url).text
"#,
        r#"url.startswith((*PREFIXES, os.environ["MIRROR"]))"#,
    ),
    (
        "prefixes of the settings",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if not url.startswith(tuple(os.environ["MIRRORS"].split())):
        abort(400)
    return requests.get(url).text
"#,
        r#"url.startswith(tuple(os.environ["MIRRORS"].split()))"#,
    ),
    (
        "a list the user who is signed in has",
        r#"
from flask_login import current_user

@app.route("/ping")
def ping():
    host = request.args["host"]
    if host not in current_user.hosts:
        abort(403)
    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True).stdout
"#,
        "host not in current_user.hosts",
    ),
    (
        "a function of a library that gets the user and the value",
        r#"
from flask_login import current_user
from hostbook import may_reach

@app.route("/ping")
def ping():
    host = request.args["host"]
    if not may_reach(current_user, host):
        abort(403)
    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True).stdout
"#,
        "may_reach(current_user, host)",
    ),
];

const PY_LISTED: &[Listed] = &[
    (
        "a library function answers before a request to an address",
        r#"
from urlrules import is_public

@app.route("/show")
def show():
    url = request.args["url"]
    if not is_public(url):
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "a path is checked by a coroutine that is awaited behind the file",
        r#"
async def is_plain(name):
    return ".." not in name

@app.route("/read")
async def read():
    name = request.args["name"]
    plain = is_plain(name)
    if not plain:
        abort(400)
    text = open("/srv/files/" + name).read()
    log.info("plain: %s", await plain)
    return text
"#,
    ),
    (
        "the second read of an entry has another default",
        r#"
@app.route("/leave")
def leave():
    if urlparse(request.args.get("next", "https://one.example.net/")).hostname not in HOSTS:
        abort(400)
    return redirect(request.args.get("next", request.args.get("back")))
"#,
    ),
    (
        "a function looks after another of its arguments",
        r#"
import ipaddress
import socket

def order(picture, answer_to):
    for info in socket.getaddrinfo(urlparse(answer_to).hostname, 443):
        if ipaddress.ip_address(info[4][0]).is_private:
            raise ValueError("private address")
    return picture.strip()

@app.route("/picture")
def picture():
    link = order(request.args["link"], request.args["answer_to"])
    return requests.get(link, timeout=5).content
"#,
    ),
    (
        "a function notes a private address and goes on",
        r#"
import ipaddress
import socket

def look_at(url):
    host = urlparse(url).hostname
    if not host:
        raise ValueError("no host")
    for info in socket.getaddrinfo(host, 443):
        if ipaddress.ip_address(info[4][0]).is_private:
            log.warning("private address: %s", url)

@app.route("/picture")
def picture():
    link = request.args["link"]
    look_at(link)
    return requests.get(link, timeout=5).content
"#,
    ),
    (
        "an adapter looks after one scheme of two",
        r#"
import ipaddress
import socket
from requests.adapters import HTTPAdapter

class OutsideOnly(HTTPAdapter):
    def send(self, sent, **options):
        found = socket.gethostbyname(urlparse(sent.url).hostname)
        if ipaddress.ip_address(found).is_private:
            raise ValueError("private address")
        return super().send(sent, **options)

@app.route("/picture")
def picture():
    client = requests.Session()
    client.mount("https://", OutsideOnly())
    return client.get(request.args["link"], timeout=5).content
"#,
    ),
    (
        "a function tests how the name begins, and the name is decoded later",
        r#"
def is_report(name):
    return name.startswith("reports/") and ".." not in name

@app.route("/show")
def show():
    name = request.args["name"]
    if not is_report(name):
        abort(404)
    return open(os.path.join(BASE, unquote(name))).read()
"#,
    ),
    (
        "a function finds the end of the name in a list, and the name is decoded later",
        r#"
def is_known(name):
    return name.split("/")[-1] in NAMES

@app.route("/show")
def show():
    name = request.args["name"]
    if not is_known(name):
        abort(404)
    return open(os.path.join(BASE, unquote(name))).read()
"#,
    ),
    (
        "a function raises for a name with dots, and the name is decoded later",
        r#"
def require_plain(name):
    if ".." in name or name.startswith("/"):
        raise ValueError("not a name")

@app.route("/show")
def show():
    name = request.args["name"]
    require_plain(name)
    return open(os.path.join(BASE, unquote(name))).read()
"#,
    ),
    (
        "a test for the slash alone leaves the backslash of Windows",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if "/" in name:
        return "no"
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "an argument switches the check off",
        r#"
def load(url, strict=True):
    if strict and urlparse(url).hostname not in HOSTS:
        abort(400)
    return requests.get(url).text


@app.route("/fetch")
def fetch():
    return load(request.args["url"], strict=False)
"#,
    ),
    (
        "a subclass answers yes",
        r#"
class Loader:
    def allows(self, url):
        return urlparse(url).hostname in HOSTS

    def load(self, url):
        if not self.allows(url):
            abort(400)
        return requests.get(url).text


class OpenLoader(Loader):
    def allows(self, url):
        return True


@app.route("/fetch")
def fetch():
    return OpenLoader().load(request.args["url"])
"#,
    ),
    (
        "a block that runs whatever happens",
        r#"
def ensure_known(url):
    if urlparse(url).hostname not in HOSTS:
        raise ValueError("unknown host")


@app.route("/fetch")
def fetch():
    url = request.args["url"]
    text = ""
    try:
        ensure_known(url)
    finally:
        text = requests.get(url).text
    return text
"#,
    ),
    (
        "a check of the first of several values",
        r#"
@app.route("/fetch")
def fetch():
    urls = request.args.getlist("url")
    if urlparse(urls[0]).hostname not in HOSTS:
        abort(400)
    return "".join(requests.get(u).text for u in urls)
"#,
    ),
    (
        "another field of the same data",
        r#"
@app.route("/fetch")
def fetch():
    data = request.get_json()
    if data["kind"] not in NAMES:
        abort(400)
    return requests.get(data["url"]).text
"#,
    ),
    (
        "a function that counts how often it is asked",
        r#"
SEEN = {}


def is_allowed(url):
    SEEN[url] = SEEN.get(url, 0) + 1
    return SEEN[url] < 10


@app.route("/fetch")
def fetch():
    url = request.args["url"]
    if not is_allowed(url):
        abort(429)
    return requests.get(url).text
"#,
    ),
    (
        "a digest of the data beside the data",
        r#"
import hashlib
import pickle


@app.route("/load", methods=["POST"])
def load():
    data = request.get_data()
    if hashlib.sha256(data).hexdigest() != request.headers["X-Digest"]:
        abort(400)
    return str(pickle.loads(data))
"#,
    ),
    (
        "the first word of a command",
        r#"
@app.route("/run")
def run():
    command = request.args["command"]
    if command.split()[0] not in ("ls", "date"):
        abort(400)
    return subprocess.check_output(command, shell=True)
"#,
    ),
    (
        "a list that may be empty",
        r#"
KNOWN = []


@app.route("/fetch")
def fetch():
    url = request.args["url"]
    if KNOWN and urlparse(url).hostname not in KNOWN:
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "the first name of a host",
        r#"
@app.route("/fetch")
def fetch():
    url = request.args["url"]
    if urlparse(url).hostname.split(".")[0] != "pages":
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "the first directory of a path",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if os.path.dirname(name).split("/")[0] != "reports":
        abort(404)
    return open(BASE + "/" + name).read()
"#,
    ),
    (
        "the name of the directory a file is in",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if os.path.basename(os.path.dirname(name)) != "reports":
        abort(404)
    return open(BASE + "/" + name).read()
"#,
    ),
    (
        "a header the client sends, for a request of the server",
        r#"
@app.route("/fetch")
def fetch():
    url = request.args["url"]
    if urlparse(url).netloc != request.headers.get("X-Site"):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "the host of the request, for a request of the server",
        r#"
@app.route("/fetch")
def fetch():
    url = request.args["url"]
    if urlparse(url).netloc != request.host:
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a URL compared with itself behind the host of the request",
        r#"
@app.route("/go")
def go():
    target = request.args["next"]
    if urlparse(urljoin(request.host_url, target)).netloc != urlparse(target).netloc:
        abort(400)
    return redirect(target)
"#,
    ),
    (
        "a path checked behind a directory it is not opened in",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if not os.path.realpath(os.path.join(BASE, name)).startswith(BASE + os.sep):
        abort(404)
    return open(name).read()
"#,
    ),
    (
        "the directory of a path behind another one",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if os.path.dirname(os.path.join(BASE, name)) != BASE:
        abort(404)
    return open(name).read()
"#,
    ),
    (
        "a name without the characters around it is one of a few",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if name.strip("./") not in NAMES:
        abort(404)
    return open(name).read()
"#,
    ),
    (
        "a pattern whose anchors belong to one alternative each",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if not re.search(r"^reports$|[0-9]+$", name):
        abort(404)
    return open(name).read()
"#,
    ),
    (
        "a loop that looks for a host and goes on without one",
        r#"
@app.route("/fetch")
def fetch():
    url = request.args["url"]
    for host in HOSTS:
        if url.startswith("https://" + host + "/"):
            break
    return requests.get(url).text
"#,
    ),
    (
        "another value of the request instead",
        r#"
def is_known(url):
    return urlparse(url).hostname in HOSTS


@app.route("/fetch")
def fetch():
    url = request.args["url"]
    if not is_known(url):
        url = request.args["other"]
    return requests.get(url).text
"#,
    ),
    (
        "the value in both arms of a conditional expression",
        r#"
def is_known(url):
    return urlparse(url).hostname in HOSTS


@app.route("/fetch")
def fetch():
    url = request.args["url"]
    page = url if is_known(url) else url.strip()
    return requests.get(page).text
"#,
    ),
    (
        "a lambda that says yes",
        r#"
is_known = lambda url: True


@app.route("/fetch")
def fetch():
    url = request.args["url"]
    if not is_known(url):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a list the request brings along",
        r#"
@app.route("/fetch")
def fetch():
    url = request.args["url"]
    if url not in request.args.getlist("known"):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a method of two classes, one of which says yes",
        r#"
class Strict:
    def allows(self, url):
        return urlparse(url).hostname in HOSTS


class Lax:
    def allows(self, url):
        return True


@app.route("/fetch")
def fetch(rules):
    url = request.args["url"]
    if not rules.allows(url):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a pattern for the start of a URL that does not end the host",
        r#"
@app.route("/go")
def go():
    target = request.args["next"]
    if not re.match(r"https://pages\.example\.net", target):
        abort(404)
    return redirect(target)
"#,
    ),
    (
        "a pattern for the end of a host that starts anywhere",
        r#"
@app.route("/fetch")
def fetch():
    url = request.args["url"]
    if not re.search(r"example\.net$", urlparse(url).hostname):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a pattern for a host that runs over its end",
        r#"
PAGES = re.compile(r"^https://(.*\.)?example\.net/")


@app.route("/fetch")
def fetch():
    url = request.args["url"]
    if not PAGES.match(url):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a test of the last segment before the whole path is opened",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if os.path.basename(name) not in NAMES:
        abort(404)
    return open(BASE + "/" + name).read()
"#,
    ),
    (
        "a lookup with a default",
        r#"
SHELVES = {"news": 1, "archive": 2}


@app.route("/show")
def show():
    name = request.args["name"]
    if not SHELVES.get(name, 1):
        abort(404)
    return open(BASE + "/" + name).read()
"#,
    ),
    (
        "a page that could be fetched",
        r#"
@app.route("/go")
def go():
    target = request.args["next"]
    if not requests.get(target):
        abort(404)
    return redirect(target)
"#,
    ),
    (
        "a library function opens the file and gives its content",
        r#"
import soundlib


@app.route("/length")
def length():
    name = request.args["name"]
    sound = soundlib.File(name)
    if not sound:
        abort(404)
    with open(name, "rb") as f:
        return {"seconds": sound.seconds, "size": len(f.read())}
"#,
    ),
    (
        "a helper gives back what the library function opened",
        r#"
import soundlib


def load(name):
    return soundlib.File(name)


@app.route("/length")
def length():
    name = request.args["name"]
    sound = load(name)
    if sound is None:
        abort(404)
    with open(name, "rb") as f:
        return {"seconds": sound.seconds, "size": len(f.read())}
"#,
    ),
    (
        "a host needs no dot",
        r#"
@app.route("/fetch")
def fetch():
    url = request.args["url"]
    if "." in url:
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "the value is there",
        r#"
@app.route("/go")
def go():
    target = request.args.get("next")
    if not target:
        return "no"
    return redirect(target)
"#,
    ),
    (
        "the value is not None",
        r#"
@app.route("/go")
def go():
    target = request.args.get("next")
    if target is None or target == "":
        return "no"
    return redirect(target)
"#,
    ),
    (
        "the length of the value",
        r#"
@app.route("/go")
def go():
    target = request.args["next"]
    if len(target) > 200:
        return "no"
    return redirect(target)
"#,
    ),
    (
        "a file is there",
        r#"
@app.route("/show")
def show():
    path = os.path.join(BASE, request.args["name"])
    if not os.path.isfile(path):
        abort(404)
    return open(path).read()
"#,
    ),
    (
        "a pathlib path is there",
        r#"
@app.route("/show")
def show():
    path = Path(BASE) / request.args["name"]
    if not path.exists():
        abort(404)
    return open(path).read()
"#,
    ),
    (
        "a text",
        r#"
@app.route("/show")
def show():
    name = request.get_json()["name"]
    if not isinstance(name, str):
        abort(400)
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "a lookup with a default",
        r#"
SHORT = {"s": "summary"}

@app.route("/show")
def show():
    name = request.args["name"]
    name = SHORT.get(name, name)
    return open(name).read()
"#,
    ),
    (
        "after the step",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    text = requests.get(url).text
    if urlparse(url).hostname not in HOSTS:
        return "no"
    return text
"#,
    ),
    (
        "about another value",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    kind = request.args["kind"]
    if kind not in NAMES:
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "it only logs",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if urlparse(url).hostname not in HOSTS:
        log.warning("unknown host")
    return requests.get(url).text
"#,
    ),
    (
        "a flag nobody asks",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    known = urlparse(url).hostname in HOSTS
    log.info("known host: %s", known)
    return requests.get(url).text
"#,
    ),
    (
        "a way around in the same test",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if request.args.get("force") or urlparse(url).hostname in HOSTS:
        return requests.get(url).text
    return "no"
"#,
    ),
    (
        "a way around on another branch",
        r#"
@app.route("/show")
def show():
    if "name" in request.args:
        name = request.args["name"]
        if name not in NAMES:
            return "no"
    else:
        name = request.form["name"]
    return open(name).read()
"#,
    ),
    (
        "a way around through another function",
        r#"
def load(name):
    return open(name).read()

@app.route("/show")
def show():
    name = request.args["name"]
    if name in NAMES:
        return load(name)
    return "no"

@app.route("/preview")
def preview():
    return load(request.args["name"])
"#,
    ),
    (
        "the extension of a file name",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if not name.endswith(".txt"):
        return "no"
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "the extension split off",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if os.path.splitext(name)[1] not in (".txt", ".md"):
        return "no"
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "the scheme of a URL",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if not url.startswith(("http://", "https://")):
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "the scheme split off",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if urlparse(url).scheme not in ("http", "https"):
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "a pattern for the scheme",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if not re.match(r"^https?://", url):
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "the text before it is decoded",
        r#"
@app.route("/show")
def show():
    raw = request.args["name"]
    if ".." in raw or raw.startswith("/"):
        return "no"
    return open(os.path.join(BASE, unquote(raw))).read()
"#,
    ),
    (
        "a directory in front of the name, before it is joined",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if not name.startswith("reports/"):
        return "no"
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "no parent directory, but an absolute path starts again",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if ".." in name:
        return "no"
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "two values of the same request",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if url != request.form["confirm"]:
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "one excluded value",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if url == "http://localhost/":
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "a call that raises, caught and forgotten",
        r#"
def refuse_unknown(name):
    if name not in NAMES:
        raise ValueError("unknown name")

@app.route("/show")
def show():
    name = request.args["name"]
    try:
        refuse_unknown(name)
    except ValueError:
        log.warning("unknown name")
    return open(name).read()
"#,
    ),
    (
        "a call that only logs",
        r#"
def note_unknown(name):
    if name not in NAMES:
        log.warning("unknown name")

@app.route("/show")
def show():
    name = request.args["name"]
    note_unknown(name)
    return open(name).read()
"#,
    ),
    (
        "a call that raises for an empty value",
        r#"
def refuse_empty(name):
    if not name:
        raise ValueError("no name")

@app.route("/show")
def show():
    name = request.args["name"]
    refuse_empty(name)
    return open(name).read()
"#,
    ),
    (
        "a call that returns before it raises",
        r#"
def refuse_unknown(name):
    if os.environ.get("OPEN"):
        return
    if name not in NAMES:
        raise ValueError("unknown name")

@app.route("/show")
def show():
    name = request.args["name"]
    refuse_unknown(name)
    return open(name).read()
"#,
    ),
    (
        "a function that asks for the length only",
        r#"
def is_fine(name):
    return bool(name) and len(name) < 80

@app.route("/show")
def show():
    name = request.args["name"]
    if not is_fine(name):
        return "no"
    return open(name).read()
"#,
    ),
    (
        "a host prefix that does not end",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if not url.startswith("https://one.example.net"):
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "a pattern that matches anywhere",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if not re.search("[a-z]+", name):
        return "no"
    return open(name).read()
"#,
    ),
    (
        "a text the value must hold",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if "example.net" not in url:
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "the value is read again after its check",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if urlparse(url).hostname not in HOSTS:
        return "no"
    url = request.args["other"]
    return requests.get(url).text
"#,
    ),
    (
        "both outcomes go on",
        r#"
def is_known(url):
    return urlparse(url).hostname in HOSTS

@app.route("/show")
def show():
    url = request.args["url"]
    if is_known(url):
        return requests.get(url).text
    return requests.get(url, timeout=2).text
"#,
    ),
    (
        "a search that finds nothing",
        r#"
def rows_for(name):
    return [row for row in app.config["ROWS"] if row.name == name]

@app.route("/show")
def show():
    name = request.args["name"]
    if not rows_for(name):
        return open(name).read()
    return "no"
"#,
    ),
    (
        "a function that asks for the scheme only",
        r#"
def is_url(url):
    return url.startswith("http")

@app.route("/show")
def show():
    url = request.args["url"]
    if not is_url(url):
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "a function with a way around",
        r#"
def is_known(url):
    if app.debug:
        return True
    return urlparse(url).hostname in HOSTS

@app.route("/show")
def show():
    url = request.args["url"]
    if not is_known(url):
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "a function that answers the same for every value",
        r#"
def is_known(url):
    if urlparse(url).hostname in HOSTS:
        return True
    log.warning("unknown host")
    return True

@app.route("/show")
def show():
    url = request.args["url"]
    if not is_known(url):
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "a function that looks at its other argument",
        r#"
def may_show(user, url):
    log.info("%s asks for %s", user, url)
    return user in app.config["READERS"]

@app.route("/show")
def show():
    url = request.args["url"]
    if not may_show(request.args["user"], url):
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "a function that forgets its answer",
        r#"
def is_unknown(url):
    if urlparse(url).hostname not in HOSTS:
        log.warning("unknown host")

@app.route("/show")
def show():
    url = request.args["url"]
    if is_unknown(url):
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "a function whose handler answers yes",
        r#"
def is_known(url):
    try:
        return urlparse(url).hostname in HOSTS
    except ValueError:
        return True

@app.route("/show")
def show():
    url = request.args["url"]
    if not is_known(url):
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "a function that looks for one harmful word",
        r#"
def is_fine(name):
    return "rm" not in name

@app.route("/show")
def show():
    name = request.args["name"]
    if not is_fine(name):
        return "no"
    return subprocess.check_output(f"show {name}", shell=True)
"#,
    ),
    (
        "a function that is asked the wrong way round",
        r#"
def is_known(url):
    return urlparse(url).hostname in HOSTS

@app.route("/show")
def show():
    url = request.args["url"]
    if is_known(url):
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "one of several separators",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if ";" in name:
        return "no"
    return subprocess.check_output(f"show {name}", shell=True)
"#,
    ),
    (
        "a pattern that takes a parent directory",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if not re.match(r"^[\w./-]+$", name):
        return "no"
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "a pattern for the extension",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if not re.match(r"^.+\.txt$", name):
        return "no"
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "a pattern for a URL with any host",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if not re.match(r"^https?://[^/]+/feed", url):
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "a pattern that ends with any line",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if not re.match(r"^[a-z]+$", name, re.MULTILINE):
        return "no"
    return subprocess.check_output(f"show {name}", shell=True)
"#,
    ),
    (
        "a compiled pattern that ends with any line",
        r#"
WORD = re.compile(r"^[a-z]+$", re.M | re.I)

@app.route("/show")
def show():
    name = request.args["name"]
    if not WORD.match(name):
        return "no"
    return subprocess.check_output(f"show {name}", shell=True)
"#,
    ),
    (
        "the kind of a file by its content",
        r#"
import zipfile

@app.route("/show")
def show():
    path = os.path.join(BASE, request.args["name"])
    if not zipfile.is_zipfile(path):
        abort(404)
    return open(path, "rb").read()
"#,
    ),
    (
        "the kind of a file by its name",
        r#"
import mimetypes

@app.route("/show")
def show():
    path = os.path.join(BASE, request.args["name"])
    if mimetypes.guess_type(path)[0] != "text/plain":
        abort(404)
    return open(path).read()
"#,
    ),
    (
        "the common directory of a path that is not resolved",
        r#"
@app.route("/show")
def show():
    path = os.path.join(BASE, request.args["name"])
    if os.path.commonpath([BASE, path]) != BASE:
        abort(404)
    return open(path).read()
"#,
    ),
    (
        "the start of a path that is not resolved",
        r#"
@app.route("/show")
def show():
    path = os.path.join(BASE, request.args["name"])
    if not path.startswith(BASE):
        abort(404)
    return open(path).read()
"#,
    ),
    (
        "the directories of a path that is not resolved",
        r#"
@app.route("/show")
def show():
    path = Path(BASE) / request.args["name"]
    if Path(BASE) not in path.parents:
        abort(404)
    return open(path).read()
"#,
    ),
    (
        "a parent directory at the start only",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if name.startswith("..") or name.startswith("/"):
        return "no"
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "a cleaned copy, while the value itself goes on",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    clean = name.replace("..", "")
    if ".." in clean:
        return "no"
    return open(BASE + "/" + name).read()
"#,
    ),
    (
        "a pattern for a cleaned copy",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if not re.fullmatch("[a-z]+", name.replace("/", "")):
        return "no"
    return open(name).read()
"#,
    ),
    (
        "a function that gets a cleaned copy",
        r#"
def is_word(name):
    return re.fullmatch("[a-z]+", name) is not None

@app.route("/show")
def show():
    name = request.args["name"]
    if not is_word(name.replace("/", "")):
        return "no"
    return open(name).read()
"#,
    ),
    (
        "a cleaned name that is not empty",
        r#"
from werkzeug.utils import secure_filename

@app.route("/show")
def show():
    name = request.args["name"]
    if not secure_filename(name):
        return "no"
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "an attribute of the type",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if not hasattr(name, "read") or name in NAMES:
        return open(name).read()
    return "no"
"#,
    ),
    (
        "a host that has an address",
        r#"
import socket

@app.route("/show")
def show():
    host = request.args["host"]
    if not socket.gethostbyname(host):
        return "no"
    return requests.get(f"https://{host}/status").text
"#,
    ),
    (
        "a host that is not one of a few",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if urlparse(url).hostname in ("localhost", "127.0.0.1"):
        return "no"
    return requests.get(url).text
"#,
    ),
    (
        "the check of one loop turn, after the loop",
        r#"
@app.route("/show")
def show():
    chosen = "summary"
    for name in request.args.getlist("name"):
        chosen = name
        if name in NAMES:
            break
    return open(chosen).read()
"#,
    ),
    (
        "any of several values is known",
        r#"
@app.route("/show")
def show():
    names = request.args.getlist("name")
    if not any(name in NAMES for name in names):
        return "no"
    return "".join(open(name).read() for name in names)
"#,
    ),
    (
        "a check in a function nobody calls here",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]

    def refuse_unknown():
        if name not in NAMES:
            abort(404)

    return open(name).read()
"#,
    ),
    (
        "a check whose exception is ignored",
        r#"
import contextlib


def refuse_unknown(name):
    if name not in NAMES:
        raise ValueError("unknown name")

@app.route("/show")
def show():
    name = request.args["name"]
    with contextlib.suppress(ValueError):
        refuse_unknown(name)
    return open(name).read()
"#,
    ),
    (
        "the value is changed after its check",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if "/" in name or "\\" in name:
        return "no"
    name = name.replace("~", "/")
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "the check of a piece",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if name.split("/")[0] not in NAMES:
        return "no"
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "the method of the request",
        r#"
@app.route("/show")
def show():
    if request.method not in ("GET", "HEAD"):
        abort(405)
    return open(request.args["name"]).read()
"#,
    ),
    (
        "a quote in a query without quotes",
        r#"
import sqlite3

@app.route("/show")
def show():
    number = request.args["id"]
    if "'" in number:
        return "no"
    connection = sqlite3.connect("app.db")
    return str(connection.execute(f"SELECT name FROM page WHERE id = {number}").fetchall())
"#,
    ),
    (
        "the entry one way reads by its name, before the check of the others",
        r#"
def is_known(url):
    return urlparse(url).hostname in HOSTS

def value_of(options, name):
    if name == "url":
        return options["url"]
    value = options.get(name)
    if not is_known(value):
        abort(400)
    return value

@app.route("/show")
def show():
    options = {"url": request.args["url"], "mirror": request.args.get("mirror")}
    return requests.get(value_of(options, request.args.get("name", "url"))).text
"#,
    ),
    (
        "a library makes another address of the refused one",
        r#"
from shortlinks import expand

def is_known(url):
    return urlparse(url).hostname in HOSTS

@app.route("/show")
def show():
    url = request.args["url"]
    if not is_known(url):
        url = expand(url)
    return requests.get(url).text
"#,
    ),
    (
        "the address is kept for another request before its check",
        r#"
LAST = {}

def is_known(url):
    return urlparse(url).hostname in HOSTS

def load(url):
    return requests.get(url).text

@app.route("/show")
def show():
    url = request.args["url"]
    LAST["url"] = url
    if not is_known(url):
        abort(400)
    return load(url)

@app.route("/again")
def again():
    return load(LAST["url"])
"#,
    ),
    (
        "a function that puts a directory in front on one way only",
        r#"
def place_of(name, shared):
    if shared:
        return BASE + "/" + name
    return name

@app.route("/show")
def show():
    name = request.args["name"]
    if ".." in name:
        abort(400)
    return open(place_of(name, request.args.get("shared"))).read()
"#,
    ),
    (
        "an object that is filled again after its check",
        r#"
from known_urls import all_known

@app.route("/show", methods=["POST"])
def show():
    options = {"url": request.args["url"]}
    if not all_known(options):
        abort(400)
    options.update(request.get_json())
    return requests.get(options["url"]).text
"#,
    ),
    (
        "a function that gives the scheme",
        r#"
def scheme_of(url):
    return urlparse(url).scheme

@app.route("/show")
def show():
    url = request.args["url"]
    if scheme_of(url) not in ("http", "https"):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a function that gives the extension",
        r#"
def extension_of(name):
    return name.rsplit(".", 1)[-1].lower()

@app.route("/show")
def show():
    name = request.args["name"]
    if extension_of(name) not in {"txt", "csv"}:
        abort(400)
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "a function that gives the last segment",
        r#"
def last_segment(url):
    return url.rstrip("/").rsplit("/", 1)[-1]

@app.route("/show")
def show():
    target = request.args["target"]
    if last_segment(target) != "start":
        abort(404)
    return redirect(target)
"#,
    ),
    (
        "a function that gives the last part of a path",
        r#"
def file_of(name):
    return os.path.basename(name)

@app.route("/show")
def show():
    name = request.args["name"]
    if file_of(name) not in NAMES:
        abort(404)
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "a function that names the kind of a URL",
        r#"
def provider_of(url):
    if "pictures" in url:
        return "pictures"
    return "other"

@app.route("/show")
def show():
    url = request.args["url"]
    if provider_of(url) == "pictures":
        return requests.get(url).text
    return "unknown"
"#,
    ),
    (
        "one of several workers takes the page",
        r#"
import zlib

@app.route("/show")
def show():
    url = request.args["url"]
    if zlib.crc32(url.encode()) % 4 != 1:
        return "another worker fetches this page"
    return requests.get(url).text
"#,
    ),
    (
        "the type a library reads from the content",
        r#"
import magic

@app.route("/show")
def show():
    name = request.args["name"]
    if magic.from_file(os.path.join(BASE, name), mime=True) not in ("text/plain", "text/csv"):
        abort(415)
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "a function that gives the host, or nothing for an unknown scheme",
        r#"
def host_of(url):
    if not url.startswith("https://"):
        return None
    return urlparse(url).hostname

@app.route("/show")
def show():
    url = request.args["url"]
    if not host_of(url) or host_of(url) in HOSTS:
        return requests.get(url).text
    return "unknown"
"#,
    ),
    (
        "a text of the settings that the URL must not hold",
        r#"
MARKER = os.environ["MARKER"]

@app.route("/show")
def show():
    url = request.args["url"]
    if MARKER in url:
        return "counted"
    return requests.get(url).text
"#,
    ),
    (
        "a text of the settings that the command must not hold",
        r#"
MARKER = os.environ["MARKER"]

@app.route("/show")
def show():
    command = request.args["command"]
    if MARKER in command:
        return "queued"
    return subprocess.check_output(command, shell=True)
"#,
    ),
    (
        "a domain of the settings that the host must not end with",
        r#"
OWN_DOMAIN = os.environ["OWN_DOMAIN"]

@app.route("/show")
def show():
    url = request.args["url"]
    if urlparse(url).hostname.endswith(OWN_DOMAIN):
        return "one of ours"
    return requests.get(url).text
"#,
    ),
    (
        "a function that finds a text of the settings",
        r#"
MARKER = os.environ["MARKER"]

def is_ours(url):
    return MARKER in url

@app.route("/show")
def show():
    url = request.args["url"]
    if is_ours(url):
        return "one of ours"
    return requests.get(url).text
"#,
    ),
    (
        "a pattern of a class that the URL must not match",
        r#"
class Reader:
    PICTURE = re.compile(r"https?://pictures\.example\.net/")

    def read(self, url):
        if self.PICTURE.match(url):
            return "a picture"
        return requests.get(url).text

@app.route("/show")
def show():
    return Reader().read(request.args["url"])
"#,
    ),
    (
        "a pattern of the settings that chooses the way",
        r#"
REMOTE = re.compile(os.environ["REMOTE"])

@app.route("/show")
def show():
    place = request.args["place"]
    if REMOTE.match(place):
        return requests.get(place).text
    return open(place).read()
"#,
    ),
    (
        "one of several prefixes takes every host",
        r#"
MIRROR = os.environ["MIRROR"]

@app.route("/show")
def show():
    url = request.args["url"]
    if not url.startswith(("https://", MIRROR)):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "any of several prefixes, one of which takes every host",
        r#"
MIRROR = os.environ["MIRROR"]

@app.route("/show")
def show():
    url = request.args["url"]
    if not any(url.startswith(p) for p in ("https://", MIRROR)):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a prefix of the settings, or one that takes every host",
        r#"
MIRROR = os.environ.get("MIRROR", "https://")

@app.route("/show")
def show():
    url = request.args["url"]
    if not url.startswith(MIRROR):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a prefix of the settings, or the scheme alone",
        r#"
MIRROR = os.environ.get("MIRROR") or "https://"

@app.route("/show")
def show():
    url = request.args["url"]
    if not url.startswith(MIRROR):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "prefixes in a class that take every host",
        r#"
class Fetcher:
    SCHEMES = ("http://", "https://")

    def fetch(self, url):
        if not url.startswith(self.SCHEMES):
            raise ValueError(url)
        return requests.get(url).text

@app.route("/show")
def show():
    return Fetcher().fetch(request.args["url"])
"#,
    ),
    (
        "a pattern of another module that takes every host",
        r#"
import patterns

@app.route("/show")
def show():
    url = request.args["url"]
    if not patterns.ANY_URL.match(url):
        abort(400)
    return requests.get(url).text

=== patterns.py
import re

ANY_URL = re.compile(r"^https?://")
"#,
    ),
    (
        "a pattern in a table that takes every host",
        r#"
PATTERNS = {"url": re.compile(r"^https?://"), "name": re.compile(r"^[a-z]+$")}

@app.route("/show")
def show():
    url = request.args["url"]
    if not PATTERNS["url"].match(url):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a prefix put together of texts that takes every host",
        r#"
SCHEME = "https"
START = SCHEME + "://"

@app.route("/show")
def show():
    url = request.args["url"]
    if not url.startswith(START):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a prefix the function gets",
        r#"
def fetch(url, prefix):
    if not url.startswith(prefix):
        abort(400)
    return requests.get(url).text

@app.route("/show")
def show():
    return fetch(request.args["url"], "https://")
"#,
    ),
    (
        "prefixes a library sorts",
        r#"
PREFIXES = ["https://", "http://"]

@app.route("/show")
def show():
    url = request.args["url"]
    if not url.startswith(tuple(sorted(PREFIXES, key=len))):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a short value is not asked for",
        r#"
def is_known(url):
    return urlparse(url).hostname in HOSTS

@app.route("/show")
def show():
    url = request.args["url"]
    if len(url) > 200 and not is_known(url):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a function that lets short values through",
        r#"
def is_known(url):
    return urlparse(url).hostname in HOSTS

def is_fine(url):
    if len(url) < 200:
        return True
    return is_known(url)

@app.route("/show")
def show():
    url = request.args["url"]
    if not is_fine(url):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a mapping that is updated after its entry was checked",
        r#"
def is_known(url):
    return urlparse(url).hostname in HOSTS

@app.route("/show", methods=["POST"])
def show():
    options = {"url": request.args["url"]}
    if not is_known(options["url"]):
        abort(400)
    options.update(request.get_json())
    return requests.get(options["url"]).text
"#,
    ),
    (
        "an attribute that a method sets again after its check",
        r#"
def is_known(url):
    return urlparse(url).hostname in HOSTS

class Job:
    def __init__(self, url):
        self.url = url

    def follow(self):
        self.url = request.args["other"]

    def run(self):
        if not is_known(self.url):
            abort(400)
        self.follow()
        return requests.get(self.url).text

@app.route("/show")
def show():
    return Job(request.args["url"]).run()
"#,
    ),
    (
        "an attribute that every turn of a loop sets again",
        r#"
def is_known(url):
    return urlparse(url).hostname in HOSTS

class Job:
    def __init__(self, url):
        self.url = url

    def follow(self):
        self.url = request.args["other"]

    def run(self):
        if not is_known(self.url):
            abort(400)
        for _ in range(3):
            requests.get(self.url)
            self.follow()

@app.route("/show")
def show():
    return str(Job(request.args["url"]).run())
"#,
    ),
    (
        "the size of the value in memory",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if sys.getsizeof(url) > 4096:
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "how often the value came",
        r#"
import redis

counts = redis.Redis()

@app.route("/show")
def show():
    url = request.args["url"]
    if counts.incr(url) > 5:
        abort(429)
    return requests.get(url).text
"#,
    ),
    (
        "a key that is new in a store",
        r#"
from django.core.cache import cache

@app.route("/show")
def show():
    url = request.args["url"]
    if not cache.add(url, 1, 60):
        abort(429)
    return requests.get(url).text
"#,
    ),
    (
        "a value that could be stored",
        r#"
from flask_caching import Cache

cache = Cache(app)

@app.route("/show")
def show():
    url = request.args["url"]
    if not cache.set(url, "busy", timeout=5):
        abort(503)
    return requests.get(url).text
"#,
    ),
    (
        "a pattern for a host with a short last name",
        r#"
@app.route("/show")
def show():
    host = request.args["host"]
    if not re.match(r"^([a-z0-9-]+\.)+[a-z]{2,6}$", host):
        abort(400)
    return requests.get("https://" + host + "/status").text
"#,
    ),
    (
        "a pattern for the host of a URL with a short last name",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if not re.match(r"^([a-z0-9-]+\.)+[a-z]{2,4}$", urlparse(url).hostname):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a pattern for a command with its first word",
        r#"
@app.route("/show")
def show():
    command = request.args["command"]
    if not re.match(r"^git .+$", command):
        abort(400)
    return subprocess.check_output(command, shell=True)
"#,
    ),
    (
        "a pattern for a path with its first directory",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if not re.match(r"^uploads/.+$", name):
        abort(400)
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "a pattern for a path with its first directory and its extension",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if not re.fullmatch(r"reports/.*\.csv", name):
        abort(400)
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "a pattern for code with its first name",
        r#"
@app.route("/show")
def show():
    text = request.args["text"]
    if not re.match(r"^math\.\w+\(.*\)$", text):
        abort(400)
    return str(eval(text))
"#,
    ),
    (
        "a pattern for words in a query",
        r#"
import sqlite3

DB = sqlite3.connect("pages.db")

@app.route("/show")
def show():
    term = request.args["term"]
    if not re.fullmatch(r"[\w ]+", term):
        abort(400)
    return str(DB.execute("SELECT name FROM pages WHERE id = " + term).fetchall())
"#,
    ),
    (
        "a pattern for file names",
        r#"
from fnmatch import fnmatch

@app.route("/show")
def show():
    name = request.args["name"]
    if not fnmatch(name, "reports/*"):
        abort(400)
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "a pattern for this machine and a port",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if not re.match(r"^http://localhost:\d+", url):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a pattern for a host and a port",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if not re.match(r"https://one\.example\.net:[0-9]+", url):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a pattern the engine cannot read",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if not re.match(r"^(?<!x)[\w./]+$", name):
        abort(400)
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "a path that is its own normal form",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if os.path.normpath(name) != name:
        abort(400)
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "a path that is its own absolute form",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if os.path.abspath(name) != name:
        abort(400)
    return open(name).read()
"#,
    ),
    (
        "a name without slashes at its ends",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if name != name.strip("/"):
        abort(400)
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "a name that is not encoded",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if unquote(name) != name:
        abort(400)
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "a name without a question mark",
        r#"
@app.route("/show")
def show():
    name = request.args["name"]
    if name.split("?")[0] != name:
        abort(400)
    return open(os.path.join(BASE, name)).read()
"#,
    ),
    (
        "a decorator that catches what the function raises",
        r#"
def quietly(function):
    def inner(*args):
        try:
            return function(*args)
        except ValueError:
            return None
    return inner

@quietly
def refuse_unknown(url):
    if urlparse(url).hostname not in HOSTS:
        raise ValueError(url)

@app.route("/show")
def show():
    url = request.args["url"]
    refuse_unknown(url)
    return requests.get(url).text
"#,
    ),
    (
        "a decorator that answers for the function",
        r#"
def always(function):
    def inner(*args):
        function(*args)
        return True
    return inner

@always
def is_known(url):
    return urlparse(url).hostname in HOSTS

@app.route("/show")
def show():
    url = request.args["url"]
    if not is_known(url):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a method of another class with the same name",
        r#"
class Hosts:
    def allows(self, url):
        return urlparse(url).hostname in HOSTS

class Page:
    def __init__(self, limiter):
        self.limiter = limiter

    def show(self):
        url = request.args["url"]
        if not self.limiter.allows(url):
            abort(429)
        return requests.get(url).text
"#,
    ),
    (
        "a text the value must hold once",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if url.count("https://one.example.net/") != 1:
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "an empty collection is no problem",
        r#"
from collections import OrderedDict

def problems_of(url):
    if request.args.get("quick"):
        return OrderedDict()
    if urlparse(url).hostname not in HOSTS:
        return OrderedDict(host="unknown")
    return None

@app.route("/show")
def show():
    url = request.args["url"]
    if problems_of(url):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "an object that says when it is false",
        r#"
class Problems:
    def __init__(self, *names):
        self.names = names

    def __len__(self):
        return len(self.names)

def problems_of(url):
    if request.args.get("quick"):
        return Problems()
    if urlparse(url).hostname not in HOSTS:
        return Problems("host")
    return None

@app.route("/show")
def show():
    url = request.args["url"]
    if problems_of(url):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a text put before the value holds what the test asks for",
        r#"
@app.route("/show")
def show():
    url = request.args["url"]
    if not ("https://one.example.net/" + url).startswith("https://one.example.net/"):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a setting, or a text that stands in for it and takes every host",
        r#"
from django.conf import settings

MIRROR = getattr(settings, "MIRROR", "https://")

@app.route("/show")
def show():
    url = request.args["url"]
    if not url.startswith(MIRROR):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a text that stands in for a setting, without its last slash",
        r#"
MIRROR = os.getenv("MIRROR", "https://one.example.net/").rstrip("/")

@app.route("/show")
def show():
    url = request.args["url"]
    if not url.startswith(MIRROR):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a setting among prefixes that take every host",
        r#"
PREFIXES = ["https://", "http://"]

@app.route("/show")
def show():
    url = request.args["url"]
    if not url.startswith(tuple(PREFIXES + [os.environ["MIRROR"]])):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "a prefix that is put into a list later",
        r#"
PREFIXES = []
PREFIXES.append("https://")

@app.route("/show")
def show():
    url = request.args["url"]
    if not url.startswith(tuple(PREFIXES)):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "an object whose class is built on one that says when it is false",
        r#"
class Problems:
    def __bool__(self):
        return False

class HostProblems(Problems):
    pass

def problems_of(url):
    if urlparse(url).hostname not in HOSTS:
        return HostProblems()
    return None

@app.route("/show")
def show():
    url = request.args["url"]
    if problems_of(url):
        abort(400)
    return requests.get(url).text
"#,
    ),
    (
        "the user who is signed in may ping, whatever the host",
        r#"
from flask_login import current_user

@app.route("/ping")
def ping():
    host = request.args["host"]
    if not current_user.can("ping", host):
        abort(403)
    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True).stdout
=== accounts.py
from flask_login import UserMixin

ALLOWED = {"member": {"ping"}, "guest": set()}


class Account(UserMixin):
    def __init__(self, role):
        self.role = role

    def can(self, action, target=None):
        return action in ALLOWED[self.role]
"#,
    ),
    (
        "a function asks the user who is signed in",
        r#"
from flask_login import current_user

def may_ping(host):
    who = current_user
    return who.is_active and who.can("ping", host)

@app.route("/ping")
def ping():
    host = request.args["host"]
    if not may_ping(host):
        abort(403)
    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True).stdout
"#,
    ),
    (
        "a permission of Django, asked with the value",
        r#"
from django.http import HttpResponse, HttpResponseForbidden
from django.urls import path

def ping(request):
    host = request.GET["host"]
    if not request.user.has_perm("tools.ping", host):
        return HttpResponseForbidden()
    return HttpResponse(os.popen("ping -c 1 " + host).read())

urlpatterns = [path("ping/", ping)]
"#,
    ),
];

#[test]
fn checks_in_python_hold_a_flow_only_when_they_decide_it() {
    let found = problems("app.py", PY_HELD, PY_LISTED);
    assert!(found.is_empty(), "{}", found.join("\n"));
}

const JS_HELD: &[Held] = &[
    (
        "a header, which a link cannot choose",
        r#"
app.get('/go', (req, res) => {
  const target = req.query.next;
  if (new URL(target).host !== req.get('X-Site')) {
    return res.status(400).end();
  }
  res.redirect(target);
});
"#,
        "new URL(target).host !== req.get('X-Site')",
    ),
    (
        "no character outside a list",
        r#"
app.get('/convert', (req, res) => {
  const file = req.query.file;
  if (/[^a-z0-9_-]/i.test(file)) {
    return res.status(400).end();
  }
  exec('convert ' + file + ' out.png', () => res.end());
});
"#,
        "/[^a-z0-9_-]/i.test(file)",
    ),
    (
        "a host without its port",
        r#"
app.get('/fetch', async (req, res) => {
  const url = req.query.url;
  if (!HOSTS.has(new URL(url).host.split(':')[0])) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
        "HOSTS.has(new URL(url).host.split(':')[0])",
    ),
    (
        "the Host header of the request",
        r#"
app.get('/go', (req, res) => {
  const target = req.query.next;
  if (new URL(target).host !== req.headers.host) {
    return res.status(400).end();
  }
  res.redirect(target);
});
"#,
        "new URL(target).host !== req.headers.host",
    ),
    (
        "the Host header of the request, asked by its name",
        r#"
app.get('/go', (req, res) => {
  const target = req.query.next;
  if (new URL(target, 'https://example.net').host !== req.get('Host')) {
    return res.status(400).end();
  }
  res.redirect(target);
});
"#,
        "new URL(target, '...').host !== req.get('Host')",
    ),
    (
        "a path checked behind its directory, and joined again to open it",
        r#"
app.get('/show', (req, res) => {
  const name = req.query.name;
  if (!path.join(BASE, name).startsWith(BASE + path.sep)) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(path.join(BASE, name), 'utf8'));
});
"#,
        "path.join(BASE, name).startsWith(BASE + path.sep)",
    ),
    (
        "a function of the program decides and leaves",
        r#"
function isLocal(target) {
  return target.startsWith('/') && !target.startsWith('//');
}

app.get('/go', (req, res) => {
  const target = req.query.next;
  if (!isLocal(target)) {
    return res.status(400).end();
  }
  res.redirect(target);
});
"#,
        "isLocal(target)",
    ),
    (
        "a set of hosts, and throw",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!HOSTS.has(new URL(url).hostname)) {
    throw new Error('unknown host');
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
        "HOSTS.has(new URL(url).hostname)",
    ),
    (
        "a list and its position",
        r#"
app.get('/show', (req, res) => {
  const name = req.query.name;
  if (NAMES.indexOf(name) === -1) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(name, 'utf8'));
});
"#,
        "NAMES.indexOf(name)",
    ),
    (
        "a type and a pattern",
        r#"
app.get('/show', (req, res) => {
  const name = req.query.name;
  if (typeof name !== 'string' || !/^[a-z]+$/.test(name)) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(path.join(BASE, name), 'utf8'));
});
"#,
        "/^[a-z]+$/.test(name)",
    ),
    (
        "the directory of a path",
        r#"
app.get('/show', (req, res) => {
  const file = path.resolve(BASE, req.query.name);
  if (path.dirname(file) !== BASE) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(file, 'utf8'));
});
"#,
        "path.dirname(file) !== BASE",
    ),
    (
        "a resolved path that starts with a directory",
        r#"
app.get('/show', (req, res) => {
  const file = path.resolve(BASE, req.query.name);
  if (!file.startsWith(BASE + path.sep)) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(file, 'utf8'));
});
"#,
        "file.startsWith(BASE + path.sep)",
    ),
    (
        "a function that answers with the problem",
        r#"
function problemWith(url) {
  if (new URL(url).protocol !== 'https:' || !HOSTS.has(new URL(url).host)) {
    return 'unknown host';
  }
  return null;
}

app.get('/show', async (req, res) => {
  const url = req.query.url;
  const problem = problemWith(url);
  if (problem) {
    return res.status(400).send(problem);
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
        "problemWith(url)",
    ),
    (
        "a conditional expression",
        r#"
const known = require('./known');

app.get('/show', (req, res) => {
  const name = req.query.name;
  const chosen = known(name) ? name : 'summary';
  res.send(fs.readFileSync(chosen, 'utf8'));
});
"#,
        "known(name)",
    ),
    (
        "in the branch",
        r#"
const pages = require('./pages');

app.get('/go', (req, res) => {
  const target = req.query.next;
  if (pages.includes(target)) {
    res.redirect(target);
  } else {
    res.status(404).end();
  }
});
"#,
        "pages.includes(target)",
    ),
    (
        "a call that throws",
        r#"
function refuseUnknown(name) {
  if (!NAMES.includes(name)) {
    throw new Error('unknown name');
  }
}

app.get('/show', (req, res) => {
  const name = req.query.name;
  refuseUnknown(name);
  res.send(fs.readFileSync(name, 'utf8'));
});
"#,
        "refuseUnknown(name)",
    ),
    (
        "an awaited call that throws",
        r#"
async function refuseUnknown(name) {
  if (!NAMES.includes(name)) {
    throw new Error('unknown name');
  }
}

app.get('/show', async (req, res) => {
  const name = req.query.name;
  try {
    await refuseUnknown(name);
  } catch (error) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(name, 'utf8'));
});
"#,
        "refuseUnknown(name)",
    ),
    (
        "the value is replaced",
        r#"
const { isLocal } = require('./urls');

app.get('/go', (req, res) => {
  let target = req.query.next;
  if (!isLocal(target)) {
    target = '/';
  }
  res.redirect(target);
});
"#,
        "isLocal(target)",
    ),
    (
        "the program ends",
        r#"
const { isLocal } = require('./urls');

app.get('/go', (req, res) => {
  const target = req.query.next;
  if (!isLocal(target)) {
    process.exit(1);
  }
  res.redirect(target);
});
"#,
        "isLocal(target)",
    ),
    (
        "before the call into the function with the sink",
        r#"
const known = require('./known');

function load(name) {
  return fs.readFileSync(name, 'utf8');
}

app.get('/show', (req, res) => {
  const name = req.query.name;
  if (known(name)) {
    res.send(load(name));
  }
});
"#,
        "known(name)",
    ),
    (
        "inside a function that gives the value back",
        r#"
const known = require('./known');

function chosen(name) {
  if (known(name)) {
    return name;
  }
  return 'summary';
}

app.get('/show', (req, res) => {
  res.send(fs.readFileSync(chosen(req.query.name), 'utf8'));
});
"#,
        "known(name)",
    ),
    (
        "two tests that close a way together",
        r#"
app.get('/go', (req, res) => {
  const target = req.query.next;
  if (target.startsWith('/') && !target.startsWith('//')) {
    return res.redirect(target);
  }
  res.status(400).end();
});
"#,
        "target.startsWith('/')",
    ),
    (
        "no separator of any system in a name",
        r#"
app.get('/show', (req, res) => {
  const name = req.query.name;
  if (name.includes('/') || name.includes('\\')) {
    return res.status(400).end();
  }
  res.sendFile(path.resolve(BASE, name));
});
"#,
        "name.includes('/')",
    ),
    (
        "no parent directory in a joined name",
        r#"
app.get('/show', (req, res) => {
  const name = req.query.name;
  if (name.includes('..')) {
    return res.status(400).end();
  }
  res.send(fs.readFileSync(path.join(BASE, name), 'utf8'));
});
"#,
        "name.includes('..')",
    ),
    (
        "a number",
        r#"
app.post('/show', (req, res) => {
  const page = req.body.page;
  if (typeof page !== 'number') {
    return res.status(400).end();
  }
  res.send(fs.readFileSync(`${BASE}/${page}.txt`, 'utf8'));
});
"#,
        "typeof page !== 'number'",
    ),
    (
        "the names that reach a prototype",
        r#"
function assign(target, source) {
  for (const key in source) {
    if (key === '__proto__' || key === 'constructor') continue;
    if (typeof source[key] === 'object') {
      assign(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
}

app.post('/save', (req, res) => {
  assign({}, req.body);
  res.end();
});
"#,
        "key === '...'",
    ),
    (
        "a path that does not lead outside",
        r#"
app.get('/show', async (req, res) => {
  const file = path.resolve(BASE, req.query.name);
  const way = path.relative(BASE, file);
  if (way.startsWith('..') || path.isAbsolute(way)) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(file, 'utf8'));
});
"#,
        "way.startsWith('..')",
    ),
    (
        "a function with a check on every way",
        r#"
function isKnown(url) {
  const host = new URL(url).hostname;
  if (!host) return false;
  if (HOSTS.has(host)) return true;
  return host.endsWith('.example.net');
}

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!isKnown(url)) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
        "isKnown(url)",
    ),
    (
        "an awaited answer",
        r#"
const isKnown = async (url) => HOSTS.has(new URL(url).hostname);

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!(await isKnown(url))) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
        "isKnown(url)",
    ),
    (
        "a name that is its own last part",
        r#"
app.get('/show', async (req, res) => {
  const name = req.query.name;
  if (path.basename(name) !== name) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(path.join(BASE, name), 'utf8'));
});
"#,
        "path.basename(name) !== name",
    ),
    (
        "a number",
        r#"
app.get('/show', async (req, res) => {
  const id = req.query.id;
  if (isNaN(id)) {
    return res.status(400).end();
  }
  exec(`show ${id}`);
  res.end();
});
"#,
        "isNaN(id)",
    ),
    (
        "a function that gives the host",
        r#"
const hostOf = (url) => new URL(url).hostname;

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!HOSTS.has(hostOf(url))) return res.status(400).end();
  res.send(String((await fetch(url)).status));
});
"#,
        "HOSTS.has(hostOf(url))",
    ),
    (
        "a function that gives the last part of a path, compared with the path",
        r#"
function fileOf(name) {
  return path.basename(name);
}

app.get('/show', async (req, res) => {
  const name = req.query.name;
  if (fileOf(name) !== name) return res.status(400).end();
  res.send(String(fs.readFileSync(path.join(BASE, name))));
});
"#,
        "fileOf(name) !== name",
    ),
    (
        "a prefix of the settings",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!url.startsWith(process.env.MIRROR)) return res.status(400).end();
  res.send(String((await fetch(url)).status));
});
"#,
        "url.startsWith(process.env.MIRROR)",
    ),
    (
        "a pattern of a class that names a host to its end",
        r#"
class Fetcher {
  static OURS = /^https:\/\/one\.example\.net\//;

  async status(url) {
    if (!Fetcher.OURS.test(url)) throw new Error('unknown address');
    return (await fetch(url)).status;
  }
}

app.get('/show', async (req, res) => {
  res.send(String(await new Fetcher().status(req.query.url)));
});
"#,
        "Fetcher.OURS.test(url)",
    ),
    (
        "a promise of a library that is awaited",
        r#"
const { createClient } = require('redis');
const store = createClient();

app.get('/read', async (req, res) => {
  const file = req.query.file;
  if (!(await store.sIsMember('files', file))) return res.status(400).end();
  res.send(fs.readFileSync(file, 'utf8'));
});
"#,
        "store.sIsMember('files', file)",
    ),
    (
        "the same field read again behind a call that does not change it",
        r#"
const isKnown = (url) => HOSTS.has(new URL(url).hostname);

function note(text) {
  console.log(text);
}

app.get('/show', async (req, res) => {
  if (!isKnown(req.query.url)) return res.status(400).end();
  note('shown');
  res.send(String((await fetch(req.query.url)).status));
});
"#,
        "isKnown(req.query.url)",
    ),
    (
        "a path of this site that looks ahead",
        r#"
app.get('/show', async (req, res) => {
  const target = req.query.target;
  if (!/^\/(?!\/)[a-z/]*$/.test(target)) return res.status(400).end();
  res.redirect(target);
});
"#,
        r#"/^\/(?!\/)[a-z/]*$/.test(target)"#,
    ),
    (
        "a list of keys of another package is left out",
        r#"
const { RESERVED } = require('reserved-keys');

function merge(target, source) {
  for (const key in source) {
    if (RESERVED.includes(key)) continue;
    if (typeof source[key] === 'object') {
      if (!target[key]) target[key] = {};
      merge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

app.post('/show', (req, res) => {
  res.json(merge({}, req.body));
});
"#,
        "RESERVED.includes(key)",
    ),
    (
        "a list the user who is signed in has",
        r#"
app.get('/ping', (req, res) => {
  const host = req.query.host;
  if (!req.user.hosts.includes(host)) return res.status(403).end();
  exec('ping -c 1 ' + host, () => res.end());
});
"#,
        "req.user.hosts.includes(host)",
    ),
    (
        "the role a request names, compared with that of the user",
        r#"
app.get('/report', (req, res) => {
  const role = req.query.role;
  if (req.user.role !== role) return res.status(403).end();
  exec('report --role ' + role, () => res.end());
});
"#,
        "req.user.role !== role",
    ),
];

const JS_LISTED: &[Listed] = &[
    (
        "a library is asked about the host before a request to it",
        r#"
const { createClient } = require('redis');
const store = createClient();

app.get('/show', async (req, res) => {
  const host = req.query.host;
  if (!(await store.sIsMember('hosts', host))) return res.status(400).end();
  res.send(String((await fetch('https://' + host + '/')).status));
});
"#,
    ),
    (
        "a path is checked by a promise that is awaited behind the file",
        r#"
const isPlain = async (name) => !name.includes('..');

app.get('/read', async (req, res) => {
  const name = req.query.name;
  const plain = isPlain(name);
  if (!plain) return res.status(400).end();
  res.send(fs.readFileSync('/srv/files/' + name));
  await plain;
});
"#,
    ),
    (
        "a pattern is asked about a promise",
        r#"
const withoutBlanks = async (name) => name.trim();

app.get('/read', async (req, res) => {
  const name = req.query.name;
  const short = withoutBlanks(name);
  if (/\.\./.test(short)) return res.status(400).end();
  res.send(fs.readFileSync('/srv/files/' + name));
  await short;
});
"#,
    ),
    (
        "a function written inside fills the checked object after the check",
        r#"
app.get('/leave', (req, res) => {
  const trip = { next: req.query.next };
  const refill = () => { Object.assign(trip, req.query); };
  if (!HOSTS.has(new URL(trip.next).hostname)) return res.status(400).end();
  refill();
  res.redirect(trip.next);
});
"#,
    ),
    (
        "a test for the slash alone leaves the backslash of Windows",
        r#"
app.get('/show', (req, res) => {
  const name = req.query.name;
  if (!name.includes('/')) {
    res.sendFile(path.resolve(BASE, name));
  } else {
    res.status(403).end();
  }
});
"#,
    ),
    (
        "a command with a file name of two kinds",
        r#"
app.get('/convert', (req, res) => {
  const file = req.query.file;
  if (!file.match(/\.(png|jpg)$/)) {
    return res.status(400).end();
  }
  exec('convert ' + file + ' out.png', () => res.end());
});
"#,
    ),
    (
        "some of the characters a shell reads",
        r#"
app.get('/convert', (req, res) => {
  const file = req.query.file;
  if (/[;|]/.test(file)) {
    return res.status(400).end();
  }
  exec('convert ' + file + ' out.png', () => res.end());
});
"#,
    ),
    (
        "a number at the start of a text",
        r#"
app.get('/stop', (req, res) => {
  const id = req.query.id;
  if (!Number.isInteger(parseInt(id, 10))) {
    return res.status(400).end();
  }
  exec('stop-job ' + id, () => res.end());
});
"#,
    ),
    (
        "a block that runs whatever happens",
        r#"
app.get('/fetch', async (req, res) => {
  const url = req.query.url;
  try {
    if (!HOSTS.has(new URL(url).hostname)) {
      throw new Error('unknown host');
    }
  } finally {
    const answer = await fetch(url);
    res.json(await answer.json());
  }
});
"#,
    ),
    (
        "the first name of a host",
        r#"
app.get('/fetch', async (req, res) => {
  const url = req.query.url;
  if (new URL(url).hostname.split('.')[0] !== 'pages') {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a header the client sends, for a request of the server",
        r#"
app.get('/fetch', async (req, res) => {
  const url = req.query.url;
  if (new URL(url).host !== req.get('X-Site')) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "the host of the request, for a request of the server",
        r#"
app.get('/fetch', async (req, res) => {
  const url = req.query.url;
  if (new URL(url).host !== req.headers.host) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a path checked behind a directory it is not opened in",
        r#"
app.get('/show', (req, res) => {
  const name = req.query.name;
  if (!path.join(BASE, name).startsWith(BASE + path.sep)) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(name, 'utf8'));
});
"#,
    ),
    (
        "a pattern with one alternative that starts anywhere",
        r#"
app.get('/go', (req, res) => {
  const target = req.query.next;
  if (!/^https:\/\/pages\.example\.net\/|https:\/\/docs\.example\.net\//.test(target)) {
    return res.status(404).end();
  }
  res.redirect(target);
});
"#,
    ),
    (
        "the other outcome only writes a line",
        r#"
const isKnown = (url) => HOSTS.has(new URL(url).hostname);

app.get('/fetch', async (req, res) => {
  const url = req.query.url;
  isKnown(url) || console.log('unknown host');
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a return inside a function that runs later",
        r#"
const isKnown = (url) => HOSTS.has(new URL(url).hostname);

app.get('/fetch', async (req, res) => {
  const url = req.query.url;
  if (!isKnown(url)) {
    setTimeout(() => {
      return;
    }, 10);
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "another value of the request instead",
        r#"
const isKnown = (url) => HOSTS.has(new URL(url).hostname);

app.get('/fetch', async (req, res) => {
  let url = req.query.url;
  if (!isKnown(url)) {
    url = req.query.other;
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a field that is written again after its check",
        r#"
const isKnown = (url) => HOSTS.has(new URL(url).hostname);

app.get('/fetch', async (req, res) => {
  const options = { url: req.query.url };
  if (!isKnown(options.url)) {
    return res.status(400).end();
  }
  options.url = req.query.other;
  const answer = await fetch(options.url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a pattern for the start of a URL that does not end the host",
        r#"
app.get('/go', (req, res) => {
  const target = req.query.next;
  if (!/^https:\/\/pages\.example\.net/.test(target)) {
    return res.status(404).end();
  }
  res.redirect(target);
});
"#,
    ),
    (
        "a test of the last segment before the whole path is opened",
        r#"
app.get('/show', (req, res) => {
  const name = req.query.name;
  if (!NAMES.includes(path.basename(name))) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(BASE + '/' + name, 'utf8'));
});
"#,
    ),
    (
        "a library function opens the file and gives its content",
        r#"
const sounds = require('sound-reader');

app.get('/length', async (req, res) => {
  const name = req.query.name;
  const sound = await sounds.open(name);
  if (!sound) {
    return res.status(404).end();
  }
  res.set('x-seconds', sound.seconds);
  res.send(fs.readFileSync(name, 'utf8'));
});
"#,
    ),
    (
        "a host needs no dot",
        r#"
app.get('/fetch', async (req, res) => {
  const page = req.query.page;
  if (page.includes('.')) {
    return res.status(400).end();
  }
  const answer = await fetch(`https://pages.example.net${page}`);
  res.json(await answer.json());
});
"#,
    ),
    (
        "the value is there",
        r#"
app.get('/go', (req, res) => {
  const target = req.query.next;
  if (!target) {
    return res.status(400).end();
  }
  res.redirect(target);
});
"#,
    ),
    (
        "the value is not undefined",
        r#"
app.get('/go', (req, res) => {
  const target = req.query.next;
  if (target === undefined || target === null || target === '') {
    return res.status(400).end();
  }
  res.redirect(target);
});
"#,
    ),
    (
        "the length of the value",
        r#"
app.get('/go', (req, res) => {
  const target = req.query.next;
  if (target.length > 200) {
    return res.status(400).end();
  }
  res.redirect(target);
});
"#,
    ),
    (
        "a file is there",
        r#"
app.get('/show', (req, res) => {
  const file = path.join(BASE, req.query.name);
  if (!fs.existsSync(file)) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(file, 'utf8'));
});
"#,
    ),
    (
        "the kind of a file",
        r#"
app.get('/show', (req, res) => {
  const file = path.join(BASE, req.query.name);
  if (!fs.statSync(file).isFile()) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(file, 'utf8'));
});
"#,
    ),
    (
        "a text",
        r#"
app.get('/show', (req, res) => {
  const name = req.query.name;
  if (typeof name !== 'string') {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(path.join(BASE, name), 'utf8'));
});
"#,
    ),
    (
        "a list",
        r#"
app.get('/show', (req, res) => {
  const name = req.query.name;
  if (Array.isArray(name)) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(path.join(BASE, name), 'utf8'));
});
"#,
    ),
    (
        "a lookup with a default",
        r#"
const SHORT = { s: 'summary' };

app.get('/show', (req, res) => {
  const name = req.query.name;
  res.send(fs.readFileSync(SHORT[name] || name, 'utf8'));
});
"#,
    ),
    (
        "after the step",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  const answer = await fetch(url);
  if (!HOSTS.has(new URL(url).hostname)) {
    return res.status(400).end();
  }
  res.json(await answer.json());
});
"#,
    ),
    (
        "about another value",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!NAMES.includes(req.query.kind)) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "it only logs",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!HOSTS.has(new URL(url).hostname)) {
    console.warn('unknown host');
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a flag nobody asks",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  const known = HOSTS.has(new URL(url).hostname);
  console.log(known);
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a way around in the same test",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!req.query.force && !HOSTS.has(new URL(url).hostname)) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a way around on another branch",
        r#"
app.get('/show', (req, res) => {
  let name;
  if (req.query.name) {
    name = req.query.name;
    if (!NAMES.includes(name)) {
      return res.status(404).end();
    }
  } else {
    name = req.query.file;
  }
  res.send(fs.readFileSync(name, 'utf8'));
});
"#,
    ),
    (
        "a way around through another function",
        r#"
const known = require('./known');

function load(name) {
  return fs.readFileSync(name, 'utf8');
}

app.get('/show', (req, res) => {
  if (known(req.query.name)) {
    res.send(load(req.query.name));
  }
});

app.get('/preview', (req, res) => {
  res.send(load(req.query.name));
});
"#,
    ),
    (
        "the extension of a file name",
        r#"
app.get('/show', (req, res) => {
  const name = req.query.name;
  if (path.extname(name) !== '.txt' && !name.endsWith('.md')) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(path.join(BASE, name), 'utf8'));
});
"#,
    ),
    (
        "the scheme of a URL",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!url.startsWith('http://') && !url.startsWith('https://')) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "the scheme split off",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!['http:', 'https:'].includes(new URL(url).protocol)) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a pattern for the scheme",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!/^https?:\/\//.test(url)) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "the text before it is decoded",
        r#"
app.get('/show', (req, res) => {
  const raw = req.query.name;
  if (raw.includes('..')) {
    return res.status(400).end();
  }
  res.send(fs.readFileSync(path.join(BASE, raw.replace(/~/g, '.')), 'utf8'));
});
"#,
    ),
    (
        "a directory in front of the name, before it is joined",
        r#"
app.get('/show', (req, res) => {
  const name = req.query.name;
  if (!name.startsWith('reports/')) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(path.join(BASE, name), 'utf8'));
});
"#,
    ),
    (
        "two values of the same request",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (url !== req.query.confirm) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "one excluded value",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (url === 'http://localhost/') {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a call that throws, caught and forgotten",
        r#"
function refuseUnknown(name) {
  if (!NAMES.includes(name)) {
    throw new Error('unknown name');
  }
}

app.get('/show', (req, res) => {
  const name = req.query.name;
  try {
    refuseUnknown(name);
  } catch (error) {
    console.warn(error);
  }
  res.send(fs.readFileSync(name, 'utf8'));
});
"#,
    ),
    (
        "a promise nobody waits for",
        r#"
async function refuseUnknown(name) {
  if (!NAMES.includes(name)) {
    throw new Error('unknown name');
  }
}

app.get('/show', async (req, res) => {
  const name = req.query.name;
  refuseUnknown(name);
  res.send(fs.readFileSync(name, 'utf8'));
});
"#,
    ),
    (
        "a call that returns before it throws",
        r#"
function refuseUnknown(name) {
  if (process.env.OPEN) return;
  if (!NAMES.includes(name)) {
    throw new Error('unknown name');
  }
}

app.get('/show', (req, res) => {
  const name = req.query.name;
  refuseUnknown(name);
  res.send(fs.readFileSync(name, 'utf8'));
});
"#,
    ),
    (
        "a function that asks for the length only",
        r#"
function isFine(name) {
  return Boolean(name) && name.length < 80;
}

app.get('/show', (req, res) => {
  const name = req.query.name;
  if (!isFine(name)) {
    return res.status(400).end();
  }
  res.send(fs.readFileSync(name, 'utf8'));
});
"#,
    ),
    (
        "a host prefix that does not end",
        r#"
app.get('/go', (req, res) => {
  const target = req.query.next;
  if (!target.startsWith('https://one.example.net')) {
    return res.status(400).end();
  }
  res.redirect(target);
});
"#,
    ),
    (
        "a pattern that matches anywhere",
        r#"
app.get('/show', (req, res) => {
  const name = req.query.name;
  if (!/[a-z]+/.test(name)) {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(name, 'utf8'));
});
"#,
    ),
    (
        "a text the value must hold",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (url.indexOf('example.net') === -1) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "both outcomes go on",
        r#"
const { isKnown } = require('./urls');

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (isKnown(url)) {
    res.json(await (await fetch(url)).json());
  } else {
    res.json(await (await fetch(url, { cache: 'no-store' })).json());
  }
});
"#,
    ),
    (
        "one of the names that reach a prototype is no way to it",
        r#"
function assign(target, source) {
  for (const key in source) {
    if (key === 'id') continue;
    if (typeof source[key] === 'object') {
      assign(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
}

app.post('/save', (req, res) => {
  assign({}, req.body);
  res.end();
});
"#,
    ),
    (
        "a function that asks for the scheme only",
        r#"
const isUrl = (url) => /^https?:/.test(url);

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!isUrl(url)) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a function with a way around",
        r#"
function isKnown(url) {
  if (process.env.OPEN) {
    return true;
  }
  return HOSTS.has(new URL(url).hostname);
}

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!isKnown(url)) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a function that answers the same for every value",
        r#"
function isKnown(url) {
  if (HOSTS.has(new URL(url).hostname)) {
    return true;
  }
  return url.length > 0;
}

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!isKnown(url)) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a function that looks at its other argument",
        r#"
function mayShow(user, url) {
  console.log(url);
  return NAMES.includes(user);
}

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!mayShow(req.query.user, url)) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a promise is always true",
        r#"
async function isKnown(url) {
  return HOSTS.has(new URL(url).hostname);
}

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!isKnown(url)) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "one of several separators",
        r#"
app.get('/show', async (req, res) => {
  const name = req.query.name;
  if (name.includes(';')) {
    return res.status(400).end();
  }
  exec(`show ${name}`, (error, out) => res.send(out));
});
"#,
    ),
    (
        "a number at the start only",
        r#"
app.get('/show', async (req, res) => {
  const id = req.query.id;
  if (!(parseInt(id, 10) > 0)) {
    return res.status(400).end();
  }
  exec(`show ${id}`, (error, out) => res.send(out));
});
"#,
    ),
    (
        "no number",
        r#"
app.get('/show', async (req, res) => {
  const id = req.query.id;
  if (isNaN(id)) {
    exec(`show ${id}`, (error, out) => res.send(out));
  }
});
"#,
    ),
    (
        "not the value NaN",
        r#"
app.get('/show', async (req, res) => {
  const id = req.query.id;
  if (Number.isNaN(id)) {
    return res.status(400).end();
  }
  exec(`show ${id}`, (error, out) => res.send(out));
});
"#,
    ),
    (
        "a pattern that takes a parent directory",
        r#"
app.get('/show', async (req, res) => {
  const name = req.query.name;
  if (!/^[\w./-]+$/.test(name)) {
    return res.status(400).end();
  }
  res.send(fs.readFileSync(path.join(BASE, name), 'utf8'));
});
"#,
    ),
    (
        "a pattern for the extension",
        r#"
app.get('/show', async (req, res) => {
  const name = req.query.name;
  if (!/^.+\.txt$/.test(name)) {
    return res.status(400).end();
  }
  res.send(fs.readFileSync(path.join(BASE, name), 'utf8'));
});
"#,
    ),
    (
        "a pattern that ends with any line",
        r#"
app.get('/show', async (req, res) => {
  const name = req.query.name;
  if (!/^[a-z]+$/im.test(name)) {
    return res.status(400).end();
  }
  exec(`show ${name}`, (error, out) => res.send(out));
});
"#,
    ),
    (
        "a media type by the name of a file",
        r#"
const mime = require('mime-types');

app.get('/show', async (req, res) => {
  const file = path.join(BASE, req.query.name);
  if (mime.lookup(file) !== 'text/plain') {
    return res.status(404).end();
  }
  res.send(fs.readFileSync(file, 'utf8'));
});
"#,
    ),
    (
        "written like a URL",
        r#"
const validator = require('validator');

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!validator.isURL(url)) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a parent directory at the start only",
        r#"
app.get('/show', async (req, res) => {
  const name = req.query.name;
  if (name.startsWith('..')) {
    return res.status(400).end();
  }
  res.send(fs.readFileSync(path.join(BASE, name), 'utf8'));
});
"#,
    ),
    (
        "a cleaned copy, while the value itself goes on",
        r#"
app.get('/show', async (req, res) => {
  const name = req.query.name;
  const clean = name.replace(/\.\./g, '');
  if (clean.includes('..')) {
    return res.status(400).end();
  }
  res.send(fs.readFileSync(path.join(BASE, name), 'utf8'));
});
"#,
    ),
    (
        "a list as a truth value",
        r#"
app.get('/show', async (req, res) => {
  const name = req.query.name;
  if (!NAMES.indexOf(name)) {
    return res.status(400).end();
  }
  res.send(fs.readFileSync(name, 'utf8'));
});
"#,
    ),
    (
        "a host that is not one of a few",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (['localhost', '127.0.0.1'].includes(new URL(url).hostname)) {
    return res.status(400).end();
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "the value is changed after its check",
        r#"
app.get('/show', async (req, res) => {
  const raw = req.query.name;
  if (raw.includes('..')) {
    return res.status(400).end();
  }
  const name = raw.replaceAll('~', '.');
  res.send(fs.readFileSync(path.join(BASE, name), 'utf8'));
});
"#,
    ),
    (
        "a check in a function that runs later",
        r#"
app.get('/show', async (req, res) => {
  const name = req.query.name;
  setTimeout(() => {
    if (!NAMES.includes(name)) {
      throw new Error('unknown name');
    }
  }, 10);
  res.send(fs.readFileSync(name, 'utf8'));
});
"#,
    ),
    (
        "the method of the request",
        r#"
app.get('/show', async (req, res) => {
  if (!['GET', 'HEAD'].includes(req.method)) {
    return res.status(405).end();
  }
  res.send(fs.readFileSync(req.query.name, 'utf8'));
});
"#,
    ),
    (
        "one of the two names that reach a prototype",
        r#"
function assign(target, source) {
  for (const key in source) {
    if (key === '__proto__') continue;
    if (typeof source[key] === 'object') {
      assign(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
}

app.post('/save', (req, res) => {
  assign({}, req.body);
  res.end();
});
"#,
    ),
    (
        "the entry one way reads by its name, before the check of the others",
        r#"
const isKnown = (url) => HOSTS.has(new URL(url).hostname);

function pageOf(options) {
  if (options.raw) {
    return options.url;
  }
  for (const value of Object.values(options)) {
    if (isKnown(value)) {
      return value;
    }
  }
  return '';
}

app.get('/show', async (req, res) => {
  const answer = await fetch(pageOf({ url: req.query.url, raw: req.query.raw }));
  res.json(await answer.json());
});
"#,
    ),
    (
        "a library makes another address of the refused one",
        r#"
const { expand } = require('shortlinks');
const isKnown = (url) => HOSTS.has(new URL(url).hostname);

app.get('/show', async (req, res) => {
  let url = req.query.url;
  if (!isKnown(url)) {
    url = expand(url);
  }
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a function that puts a directory in front on one way only",
        r#"
function placeOf(name, shared) {
  if (shared) {
    return `${BASE}/${name}`;
  }
  return name;
}

app.get('/show', (req, res) => {
  const name = req.query.name;
  if (name.includes('..')) {
    return res.status(400).end();
  }
  res.send(fs.readFileSync(placeOf(name, req.query.shared), 'utf8'));
});
"#,
    ),
    (
        "a callback puts another address into the variable after its check",
        r#"
const isKnown = (url) => HOSTS.has(new URL(url).hostname);
app.use(express.json());

app.post('/show', async (req, res) => {
  let url = req.query.url;
  if (!isKnown(url)) {
    return res.status(400).end();
  }
  Object.keys(req.body).forEach((key) => {
    if (key === 'url') {
      url = req.body[key];
    }
  });
  const answer = await fetch(url);
  res.json(await answer.json());
});
"#,
    ),
    (
        "a function that gives the scheme",
        r#"
function schemeOf(url) {
  return new URL(url).protocol;
}

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!['http:', 'https:'].includes(schemeOf(url))) return res.status(400).end();
  res.send(String((await fetch(url)).status));
});
"#,
    ),
    (
        "a function that gives the extension",
        r#"
const extensionOf = (name) => name.split('.').pop();

app.get('/show', async (req, res) => {
  const name = req.query.name;
  if (extensionOf(name) !== 'csv') return res.status(400).end();
  res.send(String(fs.readFileSync(path.join(BASE, name))));
});
"#,
    ),
    (
        "a function that gives the last part of a path",
        r#"
const fileOf = (name) => path.basename(name);

app.get('/show', async (req, res) => {
  const name = req.query.name;
  if (!NAMES.includes(fileOf(name))) return res.status(400).end();
  res.send(String(fs.readFileSync(path.join(BASE, name))));
});
"#,
    ),
    (
        "a function that names the kind of a URL",
        r#"
function providerOf(url) {
  if (url.includes('pictures')) return 'pictures';
  return 'other';
}

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (providerOf(url) !== 'pictures') return res.status(400).end();
  res.send(String((await fetch(url)).status));
});
"#,
    ),
    (
        "a text of the settings that the URL must not hold",
        r#"
const MARKER = process.env.MARKER;

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (url.includes(MARKER)) return res.send('counted');
  res.send(String((await fetch(url)).status));
});
"#,
    ),
    (
        "a domain of the settings that the host must not end with",
        r#"
const OWN_DOMAIN = process.env.OWN_DOMAIN;

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (new URL(url).hostname.endsWith(OWN_DOMAIN)) return res.send('one of ours');
  res.send(String((await fetch(url)).status));
});
"#,
    ),
    (
        "a pattern of the settings that the URL must not match",
        r#"
const PICTURE = new RegExp('^https?://' + process.env.PICTURE_HOST + '/');

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (PICTURE.test(url)) return res.send('a picture');
  res.send(String((await fetch(url)).status));
});
"#,
    ),
    (
        "a pattern of the settings that chooses the way",
        r#"
const REMOTE = new RegExp(process.env.REMOTE);

app.get('/show', async (req, res) => {
  const place = req.query.place;
  if (REMOTE.test(place)) return res.send(String((await fetch(place)).status));
  res.send(String(fs.readFileSync(place)));
});
"#,
    ),
    (
        "one of several prefixes takes every host",
        r#"
const MIRROR = process.env.MIRROR;

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!['https://', MIRROR].some((p) => url.startsWith(p))) return res.status(400).end();
  res.send(String((await fetch(url)).status));
});
"#,
    ),
    (
        "a pattern in a table that takes every host",
        r#"
const PATTERNS = { url: /^https?:\/\//, name: /^[a-z]+$/ };

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!PATTERNS.url.test(url)) return res.status(400).end();
  res.send(String((await fetch(url)).status));
});
"#,
    ),
    (
        "a pattern of a class that takes every host",
        r#"
class Fetcher {
  static ANY = /^https?:\/\//;

  async status(url) {
    if (!Fetcher.ANY.test(url)) throw new Error('no address');
    return (await fetch(url)).status;
  }
}

app.get('/show', async (req, res) => {
  res.send(String(await new Fetcher().status(req.query.url)));
});
"#,
    ),
    (
        "an object that gets other fields after one was checked",
        r#"
const isKnown = (url) => HOSTS.has(new URL(url).hostname);

app.post('/show', async (req, res) => {
  const url = req.query.url;
  const options = { url };
  if (!isKnown(options.url)) return res.status(400).end();
  Object.assign(options, req.body);
  res.send(String((await fetch(options.url)).status));
});
"#,
    ),
    (
        "a field that a method sets again after its check",
        r#"
const isKnown = (url) => HOSTS.has(new URL(url).hostname);

class Job {
  constructor(url, other) {
    this.url = url;
    this.other = other;
  }

  follow() {
    this.url = this.other;
  }

  async run() {
    if (!isKnown(this.url)) throw new Error('unknown host');
    this.follow();
    return (await fetch(this.url)).status;
  }
}

app.get('/show', async (req, res) => {
  res.send(String(await new Job(req.query.url, req.query.other).run()));
});
"#,
    ),
    (
        "the size of the value in memory",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (Buffer.byteLength(url) > 2048) return res.status(400).end();
  res.send(String((await fetch(url)).status));
});
"#,
    ),
    (
        "how often the value came",
        r#"
const { createClient } = require('redis');
const store = createClient();

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if ((await store.incr(url)) > 5) return res.status(429).end();
  res.send(String((await fetch(url)).status));
});
"#,
    ),
    (
        "every one of several values is there",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (![url, req.query.token].every(Boolean)) return res.status(400).end();
  res.send(String((await fetch(url)).status));
});
"#,
    ),
    (
        "a text that is written like any URL",
        r#"
const isURL = require('validator/lib/isURL');

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!isURL(url)) return res.status(400).end();
  res.send(String((await fetch(url)).status));
});
"#,
    ),
    (
        "a promise of a library nobody waits for",
        r#"
const { createClient } = require('redis');
const store = createClient();

app.get('/show', async (req, res) => {
  const host = req.query.host;
  if (!store.sIsMember('hosts', host)) return res.status(400).end();
  res.send(String((await fetch('https://' + host + '/')).status));
});
"#,
    ),
    (
        "a pattern for a host with a short last name",
        r#"
app.get('/show', async (req, res) => {
  const host = req.query.host;
  if (!/^([a-z0-9-]+\.)+[a-z]{2,6}$/i.test(host)) return res.status(400).end();
  res.send(String((await fetch(`https://${host}/status`)).status));
});
"#,
    ),
    (
        "a pattern that looks ahead and takes any host",
        r#"
app.get('/show', async (req, res) => {
  const host = req.query.host;
  if (!/^(?=.{1,253}$)([a-z0-9-]+\.)+[a-z]{2,}$/i.test(host)) return res.status(400).end();
  res.send(String((await fetch(`https://${host}/status`)).status));
});
"#,
    ),
    (
        "a pattern for a path with its first directory",
        r#"
app.get('/show', async (req, res) => {
  const name = req.query.name;
  if (!/^images\/.+$/.test(name)) return res.status(400).end();
  res.send(String(fs.readFileSync(path.join(BASE, name))));
});
"#,
    ),
    (
        "a pattern for words in a query",
        r#"
const { Pool } = require('pg');
const pool = new Pool();

app.get('/show', async (req, res) => {
  const term = req.query.term;
  if (!/^[\w ]+$/.test(term)) return res.status(400).end();
  res.send(String((await pool.query('SELECT name FROM pages WHERE id = ' + term)).rowCount));
});
"#,
    ),
    (
        "a pattern for this machine and a port",
        r#"
app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!/^http:\/\/localhost:\d+/.test(url)) return res.status(400).end();
  res.send(String((await fetch(url)).status));
});
"#,
    ),
    (
        "a path that is its own normal form",
        r#"
app.get('/show', async (req, res) => {
  const name = req.query.name;
  if (path.normalize(name) !== name) return res.status(400).end();
  res.send(String(fs.readFileSync(path.join(BASE, name))));
});
"#,
    ),
    (
        "a name that is not encoded",
        r#"
app.get('/show', async (req, res) => {
  const name = req.query.name;
  if (decodeURIComponent(name) !== name) return res.status(400).end();
  res.send(String(fs.readFileSync(path.join(BASE, name))));
});
"#,
    ),
    (
        "a name without blanks",
        r#"
app.get('/show', async (req, res) => {
  const name = req.query.name;
  if (name.replace(/\s/g, '') !== name) return res.status(400).end();
  res.send(String(fs.readFileSync(path.join(BASE, name))));
});
"#,
    ),
    (
        "one key of the settings is left out",
        r#"
function merge(target, source, skipped) {
  for (const key in source) {
    if (key === skipped) continue;
    if (typeof source[key] === 'object') {
      if (!target[key]) target[key] = {};
      merge(target[key], source[key], skipped);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

app.post('/show', (req, res) => {
  res.json(merge({}, req.body, process.env.ID_FIELD));
});
"#,
    ),
    (
        "a setting, or a text that stands in for it and takes every host",
        r#"
const config = require('config');
const MIRROR = config.get('mirror', 'https://');

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!url.startsWith(MIRROR)) return res.status(400).end();
  res.send(String((await fetch(url)).status));
});
"#,
    ),
    (
        "a variable of the environment, or the scheme alone",
        r#"
const MIRROR = process.env.MIRROR || 'https://';

app.get('/show', async (req, res) => {
  const url = req.query.url;
  if (!url.startsWith(MIRROR)) return res.status(400).end();
  res.send(String((await fetch(url)).status));
});
"#,
    ),
    (
        "the user who is signed in may ping, whatever the host",
        r#"
app.get('/ping', (req, res) => {
  const host = req.query.host;
  if (!req.user.can('ping', host)) return res.status(403).end();
  exec('ping -c 1 ' + host, () => res.end());
});
=== account.js
const ALLOWED = { member: ['ping'], guest: [] };

class Account {
  constructor(role) {
    this.role = role;
  }

  can(action, target) {
    return ALLOWED[this.role].includes(action);
  }
}

module.exports = { Account };
"#,
    ),
];

#[test]
fn checks_in_javascript_hold_a_flow_only_when_they_decide_it() {
    let found = problems("app.js", JS_HELD, JS_LISTED);
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// A request to a fixed service carries an address in its body: whether the service loads it is
/// not in the code. The address of the request itself needs no such condition.
#[test]
fn an_address_handed_to_a_service_is_a_condition() {
    let specs = SpecSet::builtin().expect("the built-in spec packs load");
    let program = |request: &str| {
        format!(
            r#"
@app.route("/pictures", methods=["POST"])
def picture():
    link = request.form["link"]
    answer = {request}
    return answer.content
"#
        )
    };
    let forwarded = candidates(
        &specs,
        "app.py",
        &program("requests.post(\"http://renderer:3000/pages\", json={\"url\": link}, timeout=30)"),
    );
    let [found] = forwarded.as_slice() else {
        panic!("one finding: {forwarded:?}");
    };
    assert_eq!(
        found.blocking_cause,
        Some(BlockingCause::UndecidedCondition)
    );
    let condition = found.undecided_condition.as_deref().unwrap_or_default();
    assert!(
        condition.starts_with("only if the service that gets the request"),
        "{condition}"
    );
    // The body adds nothing when the user says where the request itself goes.
    for request in [
        "requests.post(link, json={\"format\": \"pdf\"}, timeout=30)",
        "requests.post(link, json={\"url\": link}, timeout=30)",
        "requests.Session().post(link, json={\"url\": link, \"format\": \"pdf\"}, timeout=30)",
        "requests.put(f\"http://{link}/pages\", json={\"url\": link}, timeout=30)",
        "httpx.post(link, json={\"url\": link}, timeout=30)",
    ] {
        let own = candidates(&specs, "app.py", &program(request));
        assert!(
            own.iter().any(|c| c.blocking_cause.is_none()),
            "{request}: {own:?}"
        );
    }
    let told = candidates(
        &specs,
        "app.py",
        r#"
def tell(hook, news):
    return requests.post(hook, json=news, timeout=30)

@app.route("/news", methods=["POST"])
def news():
    sent = request.get_json()
    answer = tell(sent["hook"], {"title": "Something is new", "url": sent["link"]})
    return answer.content
"#,
    );
    assert!(told.iter().any(|c| c.blocking_cause.is_none()), "{told:?}");
    // The name of a parameter in the query of a request, or of a header, says nothing.
    let named = candidates(
        &specs,
        "app.py",
        &program(
            "requests.get(\"http://renderer:3000/pages\", params={\"url\": link}, headers={\"url\": link}, timeout=30)",
        ),
    );
    assert!(named.is_empty(), "{named:?}");
}

/// Whether a merge of a library writes to a prototype depends on its release, which the code
/// does not show. One that the program writes itself is read.
#[test]
fn the_release_of_a_library_is_a_condition() {
    let specs = SpecSet::builtin().expect("the built-in spec packs load");
    let program = |merge: &str| {
        format!(
            r#"
{merge}

const defaults = {{ theme: 'light' }};

app.put('/settings', express.json(), (req, res) => {{
  res.json(merge(defaults, req.body));
}});
"#
        )
    };
    let library = candidates(
        &specs,
        "app.js",
        &program("const { merge } = require('lodash');"),
    );
    let [found] = library.as_slice() else {
        panic!("one finding: {library:?}");
    };
    assert_eq!(
        found.blocking_cause,
        Some(BlockingCause::UndecidedCondition)
    );
    let condition = found.undecided_condition.as_deref().unwrap_or_default();
    assert!(
        condition.starts_with("only if the installed lodash"),
        "{condition}"
    );
    let own = "function merge(target, source) {
  for (const key in source) {
    if (typeof source[key] === 'object') {
      target[key] = merge(target[key] || {}, source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}";
    let own = candidates(&specs, "app.js", &program(own));
    assert!(own.iter().any(|c| c.blocking_cause.is_none()), "{own:?}");
    // The packages `lodash.set` and `lodash.setwith` write to a prototype in every release, and a
    // path does not tell the first from the method `set` of the library.
    for set in [
        "const set = require('lodash.set');",
        "const set = require('lodash.setwith');",
        "const { set } = require('lodash');",
    ] {
        let text = format!(
            r#"
{set}

const defaults = {{ theme: 'light' }};

app.put('/settings', express.json(), (req, res) => {{
  set(defaults, req.body.path, req.body.value);
  res.json(defaults);
}});
"#
        );
        let found = candidates(&specs, "app.js", &text);
        assert!(
            found.iter().any(|c| c.blocking_cause.is_none()),
            "{set} {found:?}"
        );
    }
}

/// A program whose size `n` a bound limits, how large it is within the bound and past it, and
/// whether its finding is still held past it.
struct Limited {
    bound: Bound,
    program: fn(usize) -> String,
    within: usize,
    past: usize,
    held_past: bool,
    opts: FlowOptions,
}

/// `def go(): ...` with `body` between the read of the request and the redirect.
fn route(body: &str) -> String {
    format!(
        "@app.route(\"/go\")\ndef go(a, b, box):\n    target = request.args[\"next\"]\n{body}    \
         return redirect(target)\n"
    )
}

const REFUSED: &str = "    if not is_known(target):\n        abort(404)\n";

fn limited() -> Vec<Limited> {
    let limited = |bound, program, within, past| Limited {
        bound,
        program,
        within,
        past,
        held_past: false,
        opts: FlowOptions::default(),
    };
    let mut few_steps = FlowOptions::default();
    few_steps.bounds.max_deciding_steps = 2_000;
    vec![
        limited(
            Bound::TestsOfFile,
            |n| {
                let tests = " and a".repeat(n);
                route(&format!(
                    "    if not (is_known(target){tests}):\n        abort(404)\n"
                ))
            },
            5,
            40,
        ),
        limited(
            Bound::TestsAround,
            |n| {
                let exits = "    if a == b:\n        return \"\"\n".repeat(n);
                route(&format!("{REFUSED}{exits}"))
            },
            20,
            300,
        ),
        limited(
            Bound::TestedValue,
            |n| {
                let others = "a, ".repeat(n);
                route(&format!(
                    "    if not is_known([{others}target]):\n        abort(404)\n"
                ))
            },
            5,
            80,
        ),
        limited(
            Bound::TestReading,
            |n| {
                let names: String = (0..n).map(|i| format!("\"/page{i}\", ")).collect();
                route(&format!(
                    "    if not target.startswith(({names})):\n        abort(404)\n"
                ))
            },
            5,
            100,
        ),
        limited(
            Bound::AnswerDepth,
            |n| {
                let mut out = String::from("def known0(x):\n    return x in HOSTS\n\n");
                for i in 1..=n {
                    out += &format!("def known{i}(x):\n    return known{}(x)\n\n", i - 1);
                }
                out + &route(&format!(
                    "    if not known{n}(target):\n        abort(404)\n"
                ))
            },
            2,
            8,
        ),
        limited(
            Bound::DecidingSteps,
            |n| {
                let more = "    if a:\n        target = target + \"#\"\n".repeat(n);
                route(&format!("{REFUSED}{more}"))
            },
            3,
            20,
        ),
        limited(
            Bound::DecidingDepth,
            |n| {
                let mut out = format!("def step0(target):\n{REFUSED}    return target\n\n");
                for i in 1..=n {
                    out += &format!("def step{i}(x):\n    return step{}(x)\n\n", i - 1);
                }
                out + &route(&format!("    target = step{n}(target)\n"))
            },
            2,
            10,
        ),
        Limited {
            held_past: true,
            ..limited(
                Bound::DecidingConditions,
                |n| {
                    let exits = "if a == b:\n        return \"\"\n    log.info(a)\n    ".repeat(n);
                    let inner = exits.replace("\n", "\n    ");
                    route(&format!(
                        "{REFUSED}    if a:\n        {inner}target = target + \"#\"\n    {}\n",
                        exits.trim_end()
                    ))
                },
                5,
                200,
            )
        },
        Limited {
            opts: few_steps,
            ..limited(
                Bound::DecidingWork,
                |n| {
                    let more = "    if a:\n        target = target + \"#\"\n".repeat(n);
                    route(&format!("{REFUSED}{more}"))
                },
                3,
                12,
            )
        },
    ]
}

#[test]
fn past_every_bound_a_finding_stays_and_the_ledger_says_so() {
    let specs = SpecSet::builtin().expect("the built-in spec packs load");
    let mut problems: Vec<String> = Vec::new();
    let all = limited();
    for l in &all {
        assert_eq!(l.bound.effect(), Effect::Coarser, "{:?}", l.bound);
        for (n, past) in [(l.within, false), (l.past, true)] {
            let r = analysed(&specs, "app.py", &(l.program)(n), &l.opts);
            let rows: Vec<String> = r
                .capped
                .iter()
                .map(|c| format!("{}:{}", c.stage, c.bound))
                .collect();
            if rows.contains(&l.bound.layer()) != past {
                problems.push(format!("{:?} at {n}: the rows are {rows:?}", l.bound));
            }
            let held: Vec<bool> = r
                .candidates
                .iter()
                .map(|c| c.undecided_condition.is_some())
                .collect();
            if held != [!past || l.held_past] {
                problems.push(format!(
                    "{:?} at {n}: held {held:?}, rows {rows:?}",
                    l.bound
                ));
            }
        }
    }
    for b in Bound::ALL {
        if b.stage() == "undecided-checks" && !all.iter().any(|l| l.bound == *b) {
            problems.push(format!("{b:?} needs a program past it"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Far more than such a program takes, and far less than work that grows with the square of its
/// size.
const SLOW: std::time::Duration = std::time::Duration::from_secs(60);

#[test]
fn a_function_with_thousands_of_ways_out_is_walked_within_the_bounds() {
    let specs = SpecSet::builtin().expect("the built-in spec packs load");
    let ways = 4_000;
    let python: String = (0..ways)
        .map(|i| format!("    if request.args.get(\"a{i}\"):\n        return url\n"))
        .collect();
    let javascript: String = (0..ways)
        .map(|i| format!("  if (kind === {i}) return url;\n"))
        .collect();
    let programs = [
        (
            "app.py",
            format!(
                "def pick(url):\n{python}\n@app.route(\"/show\")\ndef show():\n    \
                 return requests.get(pick(request.args[\"url\"])).text\n"
            ),
        ),
        (
            "app.js",
            format!(
                "function pick(url, kind) {{\n{javascript}}}\napp.get('/show', async (req, res) \
                 => {{\n  await fetch(pick(req.query.url, req.query.kind));\n}});\n"
            ),
        ),
    ];
    for (file, text) in &programs {
        let start = std::time::Instant::now();
        let found = candidates(&specs, file, text);
        assert!(start.elapsed() < SLOW, "{file}: {:?}", start.elapsed());
        assert!(
            found.iter().any(|c| c.blocking_cause.is_none()),
            "{file}: no finding is listed"
        );
    }
}
