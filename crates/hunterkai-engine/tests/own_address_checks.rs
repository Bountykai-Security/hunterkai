//! Requests to an address that the data chooses, behind a check of the scanned program that refuses
//! internal addresses, end to end through the binary: complete or not, such a check holds no
//! finding, the finding names it, and a fixed list of allowed hosts or a signature over the
//! address still holds one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, json_scan, own_tier};
use serde_json::Value;

const FLASK: &str = r#"import asyncio
import base64
import functools
import hmac
import ipaddress
import secrets
import socket
from urllib.parse import urlsplit

import requests
from flask import Flask, abort, request

app = Flask(__name__)
PARTNERS = {"news.example.com", "maps.example.com"}
REGIONS = {"news.example.com": "north", "maps.example.com": "south"}
OWN_NAMES = {"localhost", "metadata"}
KEY = app.config["SIGNING_KEY"]


def code_of(text):
    return hmac.new(KEY, text.encode(), "sha256").hexdigest()


"#;

const EXPRESS: &str = r#"const crypto = require("node:crypto");
const dns = require("node:dns");
const express = require("express");
const ip = require("ip");
const ipaddr = require("ipaddr.js");
const _ = require("lodash");

const app = express();
const PARTNERS = new Set(["news.example.com", "maps.example.com"]);
const OWN_NAMES = ["localhost", "metadata"];
const FIRMS = ["news.example.com", "example.org"];
const REGIONS = { "news.example.com": "north", "maps.example.com": "south" };
const KEY = process.env.SIGNING_KEY;

function codeOf(text) {
  return crypto.createHmac("sha256", KEY).update(text).digest("hex");
}

"#;

/// What a program has before its request.
#[derive(Clone, Copy, PartialEq)]
enum Before {
    /// A check of its own that refuses internal addresses, also one that the engine cannot follow
    /// to its code: how the program asks it.
    OwnCheck(&'static str),
    /// A fixed list of allowed hosts.
    AllowedHosts,
    /// A signature over the address, or over what the program takes it from.
    Signature,
    /// Nothing, or a check of something else.
    Nothing,
}
use Before::{AllowedHosts, Nothing, OwnCheck, Signature};

/// A name, the program behind its header, and what stands before the request.
type Case = (&'static str, &'static str, Before);

const PYTHON: &[Case] = &[
    (
        "names_only.py",
        r#"def names_own_network(address):
    host = urlsplit(address).hostname or ""
    return host == "localhost" or host.endswith(".internal")


@app.get("/calendar")
def calendar():
    address = request.args["address"]
    if names_own_network(address):
        abort(400)
    return requests.get(address, timeout=3).text
"#,
        OwnCheck("names_own_network(address)"),
    ),
    (
        "every_address.py",
        r#"def require_public(address):
    for found in socket.getaddrinfo(urlsplit(address).hostname, None):
        if not ipaddress.ip_address(found[4][0]).is_global:
            raise ValueError("this address is refused")


@app.get("/calendar")
def calendar():
    address = request.args["address"]
    require_public(address)
    return requests.get(address, timeout=3, allow_redirects=False).text
"#,
        OwnCheck("require_public(address)"),
    ),
    (
        "without.py",
        r#"@app.get("/calendar")
def calendar():
    return requests.get(request.args["address"], timeout=3).text
"#,
        Nothing,
    ),
    (
        "other_entry.py",
        r#"def require_title(entry):
    if len(entry["title"]) > 80:
        raise ValueError("this title is too long")


@app.post("/calendar")
def calendar():
    entry = request.get_json()
    require_title(entry)
    return requests.get(entry["address"], timeout=3).text
"#,
        Nothing,
    ),
    (
        "in_a_thread.py",
        r#"def names_other_network(address):
    return urlsplit(address).hostname not in OWN_NAMES


@app.get("/calendar")
async def calendar():
    address = request.args["address"]
    if not await asyncio.to_thread(names_other_network, address):
        abort(400)
    return requests.get(address, timeout=3).text
"#,
        OwnCheck("asyncio.to_thread(names_other_network, address)"),
    ),
    (
        "prepared.py",
        r#"def is_none_of(names, address):
    return urlsplit(address).hostname not in names


names_other_network = functools.partial(is_none_of, OWN_NAMES)


@app.get("/calendar")
def calendar():
    address = request.args["address"]
    if not names_other_network(address):
        abort(400)
    return requests.get(address, timeout=3).text
"#,
        OwnCheck("names_other_network(address)"),
    ),
    (
        "given_service.py",
        r#"@app.get("/calendar")
def calendar():
    address = request.args["address"]
    if not app.extensions["network"].allows(address):
        abort(400)
    return requests.get(address, timeout=3).text
"#,
        OwnCheck(r#"app.extensions["network"].allows(address)"#),
    ),
    (
        "refused_names.py",
        r#"@app.get("/calendar")
def calendar():
    address = request.args["address"]
    if not OWN_NAMES.isdisjoint({urlsplit(address).hostname}):
        abort(400)
    return requests.get(address, timeout=3).text
"#,
        OwnCheck("OWN_NAMES.isdisjoint({urlsplit(address).hostname})"),
    ),
    (
        "partners.py",
        r#"@app.get("/calendar")
def calendar():
    address = request.args["address"]
    if urlsplit(address).hostname not in PARTNERS:
        abort(400)
    return requests.get(address, timeout=3).text
"#,
        AllowedHosts,
    ),
    (
        "regions.py",
        r#"@app.get("/calendar")
def calendar():
    address = request.args["address"]
    if not REGIONS.get(urlsplit(address).hostname):
        abort(400)
    return requests.get(address, timeout=3).text
"#,
        AllowedHosts,
    ),
    (
        "partners_and_below.py",
        r#"@app.get("/calendar")
def calendar():
    address = request.args["address"]
    host = urlsplit(address).hostname
    if not any(host == name or host.endswith("." + name) for name in PARTNERS):
        abort(400)
    return requests.get(address, timeout=3).text
"#,
        AllowedHosts,
    ),
    (
        "none_below.py",
        r#"@app.get("/calendar")
def calendar():
    address = request.args["address"]
    host = urlsplit(address).hostname
    if any(host.endswith("." + name) for name in OWN_NAMES):
        abort(400)
    return requests.get(address, timeout=3).text
"#,
        OwnCheck(r#"host.endswith("." + name)"#),
    ),
    (
        "signed.py",
        r#"@app.get("/calendar")
def calendar():
    address = request.args["address"]
    if not hmac.compare_digest(code_of(address), request.args["code"]):
        abort(403)
    return requests.get(address, timeout=3).text
"#,
        Signature,
    ),
    (
        "signed_token.py",
        r#"@app.get("/calendar")
def calendar():
    written, code = request.args["token"].split(".")
    if not secrets.compare_digest(code_of(written), code):
        abort(403)
    address = base64.urlsafe_b64decode(written).decode()
    return requests.get(address, timeout=3).text
"#,
        Signature,
    ),
    (
        "signed_title.py",
        r#"@app.get("/calendar")
def calendar():
    if not hmac.compare_digest(code_of(request.args["title"]), request.args["code"]):
        abort(403)
    return requests.get(request.args["address"], timeout=3).text
"#,
        Nothing,
    ),
];

const JAVASCRIPT: &[Case] = &[
    (
        "names-only.js",
        r#"function namesOwnNetwork(address) {
  const { hostname } = new URL(address);
  return hostname === "localhost" || hostname.endsWith(".internal");
}

app.get("/calendar", async (req, res) => {
  const { address } = req.query;
  if (namesOwnNetwork(address)) return res.sendStatus(400);
  const answer = await fetch(address);
  res.send(await answer.text());
});
"#,
        OwnCheck("namesOwnNetwork(address)"),
    ),
    (
        "every-address.js",
        r#"async function requirePublic(address) {
  const found = await dns.promises.lookup(new URL(address).hostname, { all: true });
  if (found.some((one) => ipaddr.process(one.address).range() !== "unicast")) {
    throw new Error("this address is refused");
  }
}

app.get("/calendar", async (req, res) => {
  const { address } = req.query;
  await requirePublic(address);
  const answer = await fetch(address, { redirect: "error" });
  res.send(await answer.text());
});
"#,
        OwnCheck("requirePublic(address)"),
    ),
    (
        "without.js",
        r#"app.get("/calendar", async (req, res) => {
  const answer = await fetch(req.query.address);
  res.send(await answer.text());
});
"#,
        Nothing,
    ),
    (
        "other-entry.js",
        r#"function requireTitle(entry) {
  if (entry.title.length > 80) throw new Error("this title is too long");
}

app.post("/calendar", express.json(), async (req, res) => {
  const entry = req.body;
  requireTitle(entry);
  const answer = await fetch(entry.address);
  res.send(await answer.text());
});
"#,
        Nothing,
    ),
    (
        "remembered.js",
        r#"const namesOtherNetwork = _.memoize((address) => !OWN_NAMES.includes(new URL(address).hostname));

app.get("/calendar", async (req, res) => {
  const { address } = req.query;
  if (!namesOtherNetwork(address)) return res.sendStatus(400);
  const answer = await fetch(address);
  res.send(await answer.text());
});
"#,
        OwnCheck("namesOtherNetwork(address)"),
    ),
    (
        "given-service.ts",
        r#"interface NetworkRule {
  allows(address: string): boolean;
}

class OtherNetworks implements NetworkRule {
  allows(address: string): boolean {
    return !OWN_NAMES.includes(new URL(address).hostname);
  }
}

class Calendars {
  constructor(private readonly rule: NetworkRule) {}

  async read(address: string): Promise<string> {
    if (!this.rule.allows(address)) throw new Error("this address is refused");
    const answer = await fetch(address);
    return answer.text();
  }
}

const calendars = new Calendars(new OtherNetworks());

app.get("/calendar", async (req, res) => {
  res.send(await calendars.read(req.query.address));
});
"#,
        OwnCheck("this.rule.allows(address)"),
    ),
    (
        "asks-a-library.js",
        r#"function namesOtherNetwork(address) {
  return ip.isPublic(new URL(address).hostname);
}

app.get("/calendar", async (req, res) => {
  const { address } = req.query;
  if (!namesOtherNetwork(address)) return res.sendStatus(400);
  const answer = await fetch(address);
  res.send(await answer.text());
});
"#,
        OwnCheck("namesOtherNetwork(address)"),
    ),
    (
        "partners.js",
        r#"app.get("/calendar", async (req, res) => {
  const { address } = req.query;
  if (!PARTNERS.has(new URL(address).hostname)) return res.sendStatus(400);
  const answer = await fetch(address);
  res.send(await answer.text());
});
"#,
        AllowedHosts,
    ),
    (
        "regions.js",
        r#"app.get("/calendar", async (req, res) => {
  const { address } = req.query;
  const { hostname } = new URL(address);
  if (!Object.prototype.hasOwnProperty.call(REGIONS, hostname)) return res.sendStatus(400);
  const answer = await fetch(address);
  res.send(await answer.text());
});
"#,
        AllowedHosts,
    ),
    (
        "firms-and-below.js",
        r#"function isOfFirm(address) {
  const { hostname } = new URL(address);
  return FIRMS.some((name) => hostname === name || hostname.endsWith("." + name));
}

app.get("/calendar", async (req, res) => {
  const { address } = req.query;
  if (!isOfFirm(address)) return res.sendStatus(400);
  const answer = await fetch(address);
  res.send(await answer.text());
});
"#,
        AllowedHosts,
    ),
    (
        "no-firm.js",
        r#"app.get("/calendar", async (req, res) => {
  const { address } = req.query;
  const { hostname } = new URL(address);
  if (FIRMS.every((name) => name !== hostname)) return res.sendStatus(400);
  const answer = await fetch(address);
  res.send(await answer.text());
});
"#,
        AllowedHosts,
    ),
    (
        "ends-like-a-firm.js",
        r#"function endsLikeFirm(address) {
  const { hostname } = new URL(address);
  return FIRMS.some((name) => hostname.endsWith(name));
}

app.get("/calendar", async (req, res) => {
  const { address } = req.query;
  if (!endsLikeFirm(address)) return res.sendStatus(400);
  const answer = await fetch(address);
  res.send(await answer.text());
});
"#,
        OwnCheck("endsLikeFirm(address)"),
    ),
    (
        "growing-list.js",
        r#"const guests = ["example.org"];

app.post("/guests", (req, res) => {
  guests.push(req.query.name);
  res.end();
});

app.get("/calendar", async (req, res) => {
  const { address } = req.query;
  const { hostname } = new URL(address);
  if (!guests.some((name) => name === hostname)) return res.sendStatus(400);
  const answer = await fetch(address);
  res.send(await answer.text());
});
"#,
        Nothing,
    ),
    (
        "refused-names.js",
        r#"function isRefused(address) {
  const { hostname } = new URL(address);
  return OWN_NAMES.some((name) => hostname === name);
}

app.get("/calendar", async (req, res) => {
  const { address } = req.query;
  if (isRefused(address)) return res.sendStatus(400);
  const answer = await fetch(address);
  res.send(await answer.text());
});
"#,
        OwnCheck("isRefused(address)"),
    ),
    (
        "signed.js",
        r#"app.get("/calendar", async (req, res) => {
  const { address, code } = req.query;
  const wanted = Buffer.from(codeOf(address));
  if (!crypto.timingSafeEqual(wanted, Buffer.from(code))) return res.sendStatus(403);
  const answer = await fetch(address);
  res.send(await answer.text());
});
"#,
        Signature,
    ),
    (
        "signed-by-a-key.js",
        r#"app.get("/calendar", async (req, res) => {
  const { address, code } = req.query;
  const signature = Buffer.from(code, "base64");
  if (!crypto.verify("sha256", Buffer.from(address), KEY, signature)) return res.sendStatus(403);
  const answer = await fetch(address);
  res.send(await answer.text());
});
"#,
        Signature,
    ),
    (
        "signed-title.js",
        r#"app.get("/calendar", async (req, res) => {
  const { address, title, code } = req.query;
  const wanted = Buffer.from(codeOf(title));
  if (!crypto.timingSafeEqual(wanted, Buffer.from(code))) return res.sendStatus(403);
  const answer = await fetch(address);
  res.send(await answer.text());
});
"#,
        Nothing,
    ),
];

/// The words around the name of a check: the engine says that the code looks at the address, and
/// nothing about what the test is worth.
const LOOKS_AT: &str = "; before it, the code looks at the address with ";
const NOT_JUDGED: &str = ", and HunterKai does not judge whether that keeps internal addresses out";

/// The one request forgery of each case, by the name of its file.
fn findings(header: &str, cases: &[Case]) -> Vec<Value> {
    let tree = Tree::new();
    for (file, program, _) in cases {
        tree.write(file, &format!("{header}{program}"));
    }
    let (report, _) = json_scan(tree.path(), &State::new(), &[]);
    let all = report["findings"].as_array().unwrap();
    cases
        .iter()
        .map(|(file, ..)| {
            let mut found = all
                .iter()
                .filter(|f| f["class"] == "ssrf" && f["location"]["path"] == *file);
            let one = found.next().unwrap_or_else(|| panic!("{file}: no finding"));
            assert!(found.next().is_none(), "{file}: more than one finding");
            one.clone()
        })
        .collect()
}

#[test]
fn a_check_that_refuses_internal_addresses_holds_no_finding_and_is_named() {
    for (header, cases) in [(FLASK, PYTHON), (EXPRESS, JAVASCRIPT)] {
        for ((file, program, before), f) in cases.iter().zip(findings(header, cases)) {
            let steps = f["witness"].as_array().unwrap();
            let note = steps.last().unwrap()["note"].as_str().unwrap();
            let named = note.split_once(LOOKS_AT);
            if let OwnCheck(check) = before {
                let (sink, text) = named.unwrap_or_else(|| panic!("{file}: {note}"));
                let line = format!("{header}{program}")
                    .lines()
                    .position(|l| {
                        l.contains(check) && !l.starts_with("def ") && !l.contains("function ")
                    })
                    .unwrap()
                    + 1;
                assert!(
                    text.starts_with(&format!("{check} ({file}:{line}), ")),
                    "{note}"
                );
                assert!(!sink.contains("check"), "{file}: {note}");
                assert!(text.ends_with(NOT_JUDGED), "{file}: {note}");
            } else {
                assert!(named.is_none(), "{file}: {note}");
            }
            if matches!(before, AllowedHosts | Signature) {
                assert_eq!(f["tier"], "plausible", "{file}: {f}");
                assert_eq!(f["blocking_cause"], "undecided-condition", "{file}: {f}");
            } else {
                assert_eq!(own_tier(&f), "candidate", "{file}: {f}");
            }
        }
    }
}

/// Two requests in one program, the first behind a check and the second on a way without one, each
/// with a text of its line.
const TWO_WAYS: &[(&str, &str, &str, [&str; 2])] = &[
    (
        "other_branch.py",
        FLASK,
        r#"def names_own_network(address):
    return urlsplit(address).hostname in OWN_NAMES


@app.get("/calendar")
def calendar():
    address = request.args["address"]
    if request.args.get("kind") == "week":
        if names_own_network(address):
            abort(400)
        page = requests.get(address, timeout=3)
    else:
        page = requests.get(address, timeout=9)
    return page.text
"#,
        ["timeout=3", "timeout=9"],
    ),
    (
        "behind-a-branch.js",
        EXPRESS,
        r#"function namesOwnNetwork(address) {
  return OWN_NAMES.includes(new URL(address).hostname);
}

app.get("/calendar", async (req, res) => {
  const { address, kind } = req.query;
  if (kind === "week") {
    if (namesOwnNetwork(address)) throw new Error("this address is refused");
    const week = await fetch(address, { method: "GET" });
    return res.send(await week.text());
  }
  const month = await fetch(address, { method: "HEAD" });
  return res.send(month.status);
});
"#,
        ["GET", "HEAD"],
    ),
];

#[test]
fn a_check_on_another_way_than_the_request_is_not_named() {
    let tree = Tree::new();
    for (file, header, program, _) in TWO_WAYS {
        tree.write(file, &format!("{header}{program}"));
    }
    let (report, _) = json_scan(tree.path(), &State::new(), &[]);
    let all = report["findings"].as_array().unwrap();
    for (file, header, program, [behind, beside]) in TWO_WAYS {
        let note_at = |words: &str| {
            let line = format!("{header}{program}")
                .lines()
                .position(|l| l.contains("address") && l.contains(words))
                .unwrap()
                + 1;
            let f = all.iter().find(|f| {
                f["class"] == "ssrf"
                    && f["location"]["path"] == *file
                    && f["location"]["span"]["start_line"] == line
            });
            let f = f.unwrap_or_else(|| panic!("{file}:{line}: no finding"));
            assert_eq!(own_tier(f), "candidate", "{file}: {f}");
            let steps = f["witness"].as_array().unwrap();
            steps.last().unwrap()["note"].as_str().unwrap().to_owned()
        };
        assert!(note_at(behind).contains(LOOKS_AT), "{file}: {behind}");
        assert!(!note_at(beside).contains(LOOKS_AT), "{file}: {beside}");
    }
}
