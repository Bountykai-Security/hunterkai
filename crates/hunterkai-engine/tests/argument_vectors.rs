//! Argument vectors end to end through the binary: request data that certainly is the program a
//! process call runs is a Candidate, however the list is built, and request data that may be one
//! of the program's arguments is Plausible under the condition that it is the program. A text
//! that a shell in the list runs is a program too.
//!
//! One synthetic application per language holds every case, each in a file of its own.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, json_scan, own_tier};
use serde_json::Value;

/// The condition of a value that may be one of the arguments.
const PROGRAM_ONLY: &str =
    "only if the value is the program to run, the first element of the argument list";

/// What the scan says about the request data of a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    /// A Candidate: the value is the program, or a text a shell runs.
    Program,
    /// Plausible, under [`PROGRAM_ONLY`].
    Perhaps,
    /// No finding.
    Nothing,
}

use Answer::{Nothing, Perhaps, Program};

/// A case: its file name, its code after the head, and the answer.
type Case = (&'static str, &'static str, Answer);

/// The head every Python case starts with.
const PYTHON: &str = r#"import os
import shlex
import subprocess

from flask import Blueprint, request

jobs = Blueprint("jobs", __name__)
CONVERT = "/usr/bin/convert"


"#;

const PYTHON_CASES: &[Case] = &[
    // A list and what is added to it.
    (
        "added_list.py",
        r#"
@jobs.route("/run")
def run():
    cmd = [CONVERT]
    cmd += ["-i", request.args["picture"]]
    subprocess.run(cmd)
    return "done"
"#,
        Perhaps,
    ),
    (
        "added_list_program.py",
        r#"
@jobs.route("/run")
def run():
    cmd = [request.args["tool"]]
    cmd += ["-i", "in.png"]
    subprocess.run(cmd)
    return "done"
"#,
        Program,
    ),
    (
        "added_list_empty_start.py",
        r#"
@jobs.route("/run")
def run():
    cmd = []
    cmd += [request.args["tool"]]
    cmd += ["-i", "in.png"]
    subprocess.run(cmd)
    return "done"
"#,
        Program,
    ),
    // One element after the other.
    (
        "appended.py",
        r#"
@jobs.route("/run")
def run():
    cmd = [CONVERT] + ["-v"]
    cmd.append(request.args["picture"])
    subprocess.run(cmd)
    return "done"
"#,
        Perhaps,
    ),
    (
        "appended_second.py",
        r#"
@jobs.route("/run")
def run():
    cmd = []
    cmd.append(CONVERT)
    cmd.append(request.args["picture"])
    subprocess.run(cmd)
    return "done"
"#,
        Perhaps,
    ),
    (
        "appended_program.py",
        r#"
@jobs.route("/run")
def run():
    cmd = []
    cmd.append(request.args["tool"])
    cmd.append("-v")
    subprocess.run(cmd)
    return "done"
"#,
        Program,
    ),
    // An optional prefix that no call gives, or only an empty one.
    (
        "optional_prefix.py",
        r#"
def convert(tool, prefix=None):
    command = []
    if prefix:
        command.extend(prefix)
    command.append(tool)
    command.append("-v")
    subprocess.run(command)


def identify(tool, prefix=()):
    command = []
    command.extend(prefix)
    command.append(tool)
    subprocess.run(command)


def compare(tool, prefix):
    command = []
    for word in prefix:
        command.append(word)
    command.append(tool)
    subprocess.run(command)


@jobs.route("/run")
def run():
    convert(request.args["tool"])
    identify(request.args["tool"])
    compare(request.args["tool"], [])
    command = shlex.split(os.environ.get("WRAPPER", "")) + [request.args["tool"]]
    subprocess.run(command)
    return "done"
"#,
        Program,
    ),
    (
        "prefix.py",
        r#"
def convert(picture, prefix=(CONVERT,)):
    command = []
    command.extend(prefix)
    command.append(picture)
    subprocess.run(command)


def identify(picture, program):
    command = []
    command.append(program)
    command.append(picture)
    subprocess.run(command)


def compare(picture, words):
    command = []
    for word in words:
        command.append(word)
    command.append(picture)
    subprocess.run(command)


@jobs.route("/run")
def run():
    convert(request.args["picture"])
    identify(request.args["picture"], "identify")
    compare(request.args["picture"], [CONVERT, "-v"])
    return "done"
"#,
        Perhaps,
    ),
    // What a condition may leave out does not stand in front of what is added behind it.
    (
        "branches_program.py",
        r#"
@jobs.route("/run")
def run():
    command = []
    if request.args.get("convert"):
        command.append(CONVERT)
    else:
        command.append(request.form["tool"])
    command.append("-v")
    subprocess.run(command)
    slow = []
    if request.args.get("slow"):
        slow.append("nice")
    slow.append(request.args["tool"])
    subprocess.run(slow)
    chosen = []
    match request.args["kind"]:
        case "picture":
            chosen.append(CONVERT)
        case _:
            chosen.append(request.args["tool"])
    subprocess.run(chosen)
    return "done"
"#,
        Program,
    ),
    (
        "branches.py",
        r#"
@jobs.route("/run")
def run():
    chosen = []
    if request.args.get("convert"):
        chosen.append(CONVERT)
        chosen.append(request.args["picture"])
    subprocess.run(chosen)
    always = []
    always.append(CONVERT)
    if request.args.get("wide"):
        always.append(request.args["width"])
    else:
        always.append(request.args["picture"])
    subprocess.run(always)
    if request.args.get("quiet"):
        quiet = []
        quiet.append(CONVERT)
        quiet.append(request.args["picture"])
        subprocess.run(quiet)
    return "done"
"#,
        Perhaps,
    ),
    // Empty entries left out, by a condition in a comprehension or in a loop.
    (
        "kept_program.py",
        r#"
WRAPPER = None


@jobs.route("/run")
def run():
    parts = [WRAPPER, request.args["tool"], "-v"]
    subprocess.run([part for part in parts if part])
    subprocess.run([part for part in parts if part is not None])
    subprocess.run([str(part) for part in parts if part])
    given = []
    for part in parts:
        if part:
            given.append(part)
    subprocess.run(given)
    rest = []
    for part in parts:
        if not part:
            continue
        rest.append(part)
    subprocess.run(rest)
    subprocess.run([part for part in ["env", request.args["tool"]] if part != "env"])
    groups = [["nice"] if request.args.get("slow") else [], [request.args["tool"]]]
    subprocess.run([part for group in groups for part in group])
    options = {"tool": request.args["tool"], "flag": "-v"}
    subprocess.run(list(options.values()))
    return "done"
"#,
        Program,
    ),
    (
        "kept.py",
        r#"
@jobs.route("/run")
def run():
    parts = [CONVERT, request.args.get("size"), request.args["picture"]]
    subprocess.run([part for part in parts if part])
    subprocess.run([part for part in parts if part is not None])
    subprocess.run([str(part) for part in parts])
    groups = [[CONVERT], [request.args["picture"]]]
    subprocess.run([part for group in groups for part in group])
    return "done"
"#,
        Perhaps,
    ),
    // A slice from the end or backwards, and the elements in another order.
    (
        "moved_program.py",
        r#"
@jobs.route("/run")
def run():
    subprocess.run(["-v", request.args["tool"]][::-1])
    subprocess.run(["env", "-v", request.args["tool"]][-1:])
    subprocess.run(["env", request.args["tool"], "-v"][1:])
    cmd = ["env", request.args["tool"]]
    subprocess.run([cmd[-1]] + ["-v"])
    subprocess.run(list(reversed(["-v", request.args["tool"]])))
    subprocess.run(sorted(["-v", request.args["tool"]]))
    start = request.args.get("start", 0, type=int)
    subprocess.run((["env"] + [request.args["tool"], "-v"])[start:])
    return "done"
"#,
        Program,
    ),
    (
        "moved.py",
        r#"
@jobs.route("/run")
def run():
    subprocess.run([request.args["picture"], CONVERT][::-1])
    subprocess.run(["env", CONVERT, request.args["picture"]][-2:])
    subprocess.run(["env", CONVERT, request.args["picture"]][1:])
    cmd = [request.args["picture"], CONVERT]
    subprocess.run([cmd[-1]] + cmd[:1])
    return "done"
"#,
        Perhaps,
    ),
    (
        "added_in_front.py",
        r#"
from collections import deque


@jobs.route("/run")
def run():
    cmd = deque(["-v"])
    cmd.appendleft(request.args["tool"])
    subprocess.run([*cmd, "in.png"])
    return "done"
"#,
        Program,
    ),
    // A value put in front of the others.
    (
        "inserted.py",
        r#"
@jobs.route("/run")
def run():
    cmd = [CONVERT] + ["-v"]
    cmd.insert(1, request.args["picture"])
    subprocess.run(cmd)
    return "done"
"#,
        Perhaps,
    ),
    (
        "inserted_program.py",
        r#"
@jobs.route("/run")
def run():
    cmd = ["-n", "10"]
    cmd.insert(0, request.args["tool"])
    subprocess.run(cmd)
    copy = cmd[:]
    copy.insert(0, request.args["tool"])
    subprocess.run(copy)
    return "done"
"#,
        Program,
    ),
    // Several elements at once.
    (
        "extended.py",
        r#"
@jobs.route("/run")
def run():
    cmd = []
    cmd.extend([CONVERT, "-i"])
    cmd.extend([request.args["picture"]])
    subprocess.run(cmd)
    return "done"
"#,
        Perhaps,
    ),
    (
        "extended_program.py",
        r#"
@jobs.route("/run")
def run():
    cmd = []
    cmd.extend([request.args["tool"], "-v"])
    cmd.extend(["-i", "in.png"])
    subprocess.run(cmd)
    return "done"
"#,
        Program,
    ),
    // Two lists.
    (
        "joined.py",
        r#"
@jobs.route("/run")
def run():
    cmd = [CONVERT, request.args["picture"]]
    subprocess.run(["nice", "-n", "10"] + cmd)
    return "done"
"#,
        Perhaps,
    ),
    // The list in front may be empty.
    (
        "joined_program.py",
        r#"
@jobs.route("/run")
def run():
    cmd = [request.args["tool"], "-v"]
    prefix = ["nice", "-n", "10"] if request.args.get("slow") else []
    subprocess.run(prefix + cmd)
    return "done"
"#,
        Program,
    ),
    // A program behind another one is an argument of it.
    (
        "prefixed.py",
        r#"
@jobs.route("/run")
def run():
    cmd = [request.args["tool"], "-v"]
    subprocess.run(["nice", "-n", "10"] + cmd)
    return "done"
"#,
        Perhaps,
    ),
    // A list spread into another one.
    (
        "spread.py",
        r#"
def options():
    return [CONVERT] + ["-v"]


@jobs.route("/run")
def run():
    subprocess.run([*options(), request.args["picture"]])
    return "done"
"#,
        Perhaps,
    ),
    (
        "spread_program.py",
        r#"
@jobs.route("/run")
def run():
    subprocess.run([*request.args.getlist("command"), "-v"])
    return "done"
"#,
        Program,
    ),
    // Copies.
    (
        "copied.py",
        r#"
@jobs.route("/run")
def run():
    parts = [CONVERT, request.args["picture"]]
    subprocess.run([part for part in parts])
    subprocess.run([str(part) for part in parts])
    subprocess.run([f"{part}" for part in parts] + ["-v"])
    return "done"
"#,
        Perhaps,
    ),
    (
        "copied_program.py",
        r#"
@jobs.route("/run")
def run():
    parts = [request.args["tool"], "-v"]
    subprocess.run([part for part in parts])
    subprocess.run([str(part) for part in parts])
    subprocess.run([f"{part}" for part in parts] + ["-v"])
    return "done"
"#,
        Program,
    ),
    (
        "listed.py",
        r#"
@jobs.route("/run")
def run():
    parts = [CONVERT, request.args["picture"]]
    subprocess.run(list(parts))
    subprocess.run(parts.copy())
    subprocess.run(parts[:])
    return "done"
"#,
        Perhaps,
    ),
    (
        "listed_program.py",
        r#"
@jobs.route("/run")
def run():
    parts = [request.args["tool"], "-v"]
    subprocess.run(list(parts))
    subprocess.run(parts.copy())
    subprocess.run(parts[:])
    return "done"
"#,
        Program,
    ),
    // The rest of a list starts with its second element.
    (
        "sliced.py",
        r#"
@jobs.route("/run")
def run():
    parts = ["nice", CONVERT, request.args["picture"]]
    subprocess.run(parts[1:])
    return "done"
"#,
        Perhaps,
    ),
    (
        "sliced_program.py",
        r#"
@jobs.route("/run")
def run():
    parts = ["nice", request.args["tool"], "-v"]
    subprocess.run(parts[1:])
    return "done"
"#,
        Program,
    ),
    // A list a helper returns.
    (
        "returned.py",
        r#"
def convert(picture):
    cmd = [CONVERT]
    cmd += ["-i", picture]
    return cmd


@jobs.route("/run")
def run():
    subprocess.run(convert(request.args["picture"]))
    return "done"
"#,
        Perhaps,
    ),
    (
        "returned_program.py",
        r#"
def command(tool):
    cmd = [tool]
    cmd += ["-i", "in.png"]
    return cmd


@jobs.route("/run")
def run():
    subprocess.run(command(request.args["tool"]))
    return "done"
"#,
        Program,
    ),
    // The elements a generator yields.
    (
        "yielded.py",
        r#"
def convert(picture):
    yield CONVERT
    yield "-i"
    yield picture


@jobs.route("/run")
def run():
    subprocess.run(list(convert(request.args["picture"])))
    subprocess.run([*convert(request.args["picture"]), "-v"])
    return "done"
"#,
        Perhaps,
    ),
    (
        "yielded_program.py",
        r#"
def command(tool):
    yield tool
    yield "-v"


@jobs.route("/run")
def run():
    subprocess.run(list(command(request.args["tool"])))
    subprocess.run([*command(request.args["tool"]), "-v"])
    return "done"
"#,
        Program,
    ),
    // A list that comes in as a parameter.
    (
        "passed.py",
        r#"
def start(cmd):
    full = [part for part in cmd]
    subprocess.run(full)


@jobs.route("/run")
def run():
    start([CONVERT, request.args["picture"]])
    return "done"
"#,
        Perhaps,
    ),
    (
        "passed_program.py",
        r#"
def start(cmd):
    full = [part for part in cmd]
    subprocess.run(full)


@jobs.route("/run")
def run():
    start([request.args["tool"], "-v"])
    return "done"
"#,
        Program,
    ),
    // An entry of the argument.
    (
        "entry.py",
        r#"
def start(job):
    subprocess.run(job["cmd"] + ["-v"])


@jobs.route("/run")
def run():
    start({"cmd": [CONVERT, request.args["picture"]]})
    return "done"
"#,
        Perhaps,
    ),
    (
        "entry_program.py",
        r#"
def start(job):
    subprocess.run(job["cmd"] + ["-v"])


@jobs.route("/run")
def run():
    start({"cmd": [request.args["tool"], "in.png"]})
    return "done"
"#,
        Program,
    ),
    // One element replaced.
    (
        "replaced.py",
        r#"
@jobs.route("/run")
def run():
    cmd = [CONVERT, "{input}"]
    for i, part in enumerate(cmd):
        if part == "{input}":
            cmd[i] = request.args["picture"]
    subprocess.run(cmd)
    return "done"
"#,
        Perhaps,
    ),
    (
        "replaced_program.py",
        r#"
@jobs.route("/run")
def run():
    cmd = ["{tool}", "-v"]
    cmd[0] = request.args["tool"]
    subprocess.run(cmd)
    return "done"
"#,
        Program,
    ),
    // A list filled by a loop starts with what the loop starts with.
    (
        "filled.py",
        r#"
@jobs.route("/run")
def run():
    cmd = []
    for part in [CONVERT, request.args["picture"]]:
        cmd.append(part)
    subprocess.run(cmd)
    return "done"
"#,
        Perhaps,
    ),
    (
        "filled_program.py",
        r#"
@jobs.route("/run")
def run():
    cmd = []
    for part in request.args.getlist("command"):
        cmd.append(part)
    subprocess.run(cmd)
    return "done"
"#,
        Program,
    ),
    // A text names the program by its start.
    (
        "text.py",
        r#"
@jobs.route("/run")
def run():
    cmd = ["/srv/tools/" + request.args["tool"]]
    cmd += ["-v"]
    subprocess.run(cmd)
    return "done"
"#,
        Perhaps,
    ),
    (
        "text_program.py",
        r#"
@jobs.route("/run")
def run():
    cmd = [request.args["folder"] + "/bin/convert"]
    cmd += ["-v"]
    subprocess.run(cmd)
    return "done"
"#,
        Program,
    ),
    // A text split into a list starts with what the text starts with.
    (
        "split.py",
        r#"
@jobs.route("/run")
def run():
    subprocess.run(f"{CONVERT} -i {request.args['picture']}".split(" "))
    subprocess.run(shlex.split("convert " + request.args["picture"]))
    return "done"
"#,
        Perhaps,
    ),
    (
        "split_program.py",
        r#"
@jobs.route("/run")
def run():
    subprocess.run(f"{request.args['tool']} -v".split(" "))
    subprocess.run(shlex.split(request.args["command"]))
    subprocess.run(request.args["command"].split())
    return "done"
"#,
        Program,
    ),
    // The whole command, as one text or as one list.
    (
        "whole.py",
        r#"
@jobs.route("/run", methods=["POST"])
def run():
    subprocess.run(request.args["command"])
    subprocess.run(request.get_json()["command"])
    return "done"
"#,
        Program,
    ),
    // One branch is enough.
    (
        "one_branch.py",
        r#"
@jobs.route("/run")
def run():
    cmd = [CONVERT]
    if request.args.get("tool"):
        cmd = [request.args["tool"]]
    cmd += ["-i", request.args["picture"]]
    subprocess.run(cmd)
    return "done"
"#,
        Program,
    ),
    // A shell runs the argument behind its command option as a program text.
    (
        "shell.py",
        r#"
SHELL = ["/bin/bash", "-lc"]


@jobs.route("/run")
def run():
    subprocess.run(["sh", "-c"] + [request.args["script"]])
    subprocess.run(SHELL + ["ls " + request.args["folder"]])
    cmd = ["sh", "-c", request.args["script"]]
    subprocess.run(["nice", "-n", "10"] + cmd)
    subprocess.run([str(part) for part in cmd])
    subprocess.run(shlex.split("sh -c " + request.args["script"]))
    return "done"
"#,
        Program,
    ),
    // The text the shell runs is fixed, or no shell runs one.
    (
        "shell_argument.py",
        r#"
@jobs.route("/run")
def run():
    subprocess.run(["sh", "-c", 'ls "$1"', "sh"] + [request.args["folder"]])
    subprocess.run(["bash", "report.sh"] + [request.args["folder"]])
    subprocess.run(["ping", "-c"] + [request.args["count"], "localhost"])
    return "done"
"#,
        Perhaps,
    ),
    // The option in a group with others, a program that starts the shell of another user, and the
    // shells of Windows.
    (
        "shell_options.py",
        r#"
@jobs.route("/run")
def run():
    script = request.args["script"]
    subprocess.run(["/bin/sh", "-ce"] + [script])
    subprocess.run(["bash", "-ceuo", "pipefail"] + [script])
    subprocess.run(["su", "app", "-c"] + [script])
    subprocess.run(["cmd", "/c", "dir"] + [script])
    subprocess.run(["powershell", "-NoProfile"] + [script])
    return "done"
"#,
        Program,
    ),
    // The option belongs to another program in front of the shell.
    (
        "shell_behind.py",
        r#"
@jobs.route("/run")
def run():
    command = ["remote", "exec", "web-0"]
    command += ["-c", request.args["container"], "--", "sh", "/srv/report.sh"]
    subprocess.run(command)
    subprocess.run(["powershell", "-File", "report.ps1"] + [request.args["folder"]])
    return "done"
"#,
        Perhaps,
    ),
    // The shell comes from a parameter, its default or the environment.
    (
        "shell_parameter.py",
        r#"
import shutil


def start(program, args):
    subprocess.run([program] + args)


def start_shell(script, shell="/bin/bash"):
    subprocess.run([shell, "-c"] + [script])


class Runner:
    def __init__(self, shell):
        self.shell = shell

    def start(self, script):
        subprocess.run([self.shell, "-c"] + [script])


@jobs.route("/run")
def run():
    start("bash", ["-c", request.args["script"]])
    start_shell(request.args["script"])
    Runner("sh").start(request.args["script"])
    shell = os.environ.get("SHELL", "/bin/sh")
    subprocess.run([shell, "-c"] + [request.args["script"]])
    subprocess.run([os.getenv("SHELL", "/bin/bash"), "-c"] + [request.args["script"]])
    subprocess.run([os.environ["SHELL"], "-c"] + [request.args["script"]])
    subprocess.run([shutil.which("bash"), "-c"] + [request.args["script"]])
    return "done"
"#,
        Program,
    ),
    // Another call of the function starts a shell.
    (
        "shell_parameter_elsewhere.py",
        r#"
def start(program, args):
    subprocess.run([program] + args)


@jobs.route("/list")
def listing():
    start("sh", ["-c", "ls"])
    return "done"


@jobs.route("/run")
def run():
    start(CONVERT, [request.args["picture"]])
    return "done"
"#,
        Perhaps,
    ),
    (
        "shell_elsewhere.py",
        r#"
def start(cmd):
    return subprocess.run(["nice"] + cmd)


@jobs.route("/list")
def listing():
    start(["sh", "-c", "ls"])
    return "done"


@jobs.route("/run")
def run():
    start([CONVERT, request.args["picture"]])
    return "done"
"#,
        Perhaps,
    ),
    // A list literal at the call shows its places already.
    (
        "literal.py",
        r#"
@jobs.route("/run")
def run():
    subprocess.run([CONVERT, "-i", request.args["picture"]])
    return "done"
"#,
        Nothing,
    ),
];

/// The head every JavaScript case starts with.
const JAVASCRIPT: &str = r#"import express from "express";

const app = express();
const CONVERT = "/usr/bin/convert";

"#;

const JAVASCRIPT_CASES: &[Case] = &[
    (
        "joined.js",
        r#"app.get("/run", (req, res) => {
  const args = ["-i", req.query.picture];
  Bun.spawn([CONVERT].concat(args));
  res.send("done");
});
"#,
        Perhaps,
    ),
    (
        "joined_program.js",
        r#"app.get("/run", (req, res) => {
  const args = ["-i", "in.png"];
  Bun.spawn([req.query.tool].concat(args));
  Bun.spawn([].concat([req.query.tool], args));
  res.send("done");
});
"#,
        Program,
    ),
    (
        "copied.js",
        r#"app.get("/run", (req, res) => {
  const parts = [CONVERT, req.query.picture];
  Bun.spawn(parts.slice());
  Bun.spawn({ cmd: parts.flat() });
  res.send("done");
});
"#,
        Perhaps,
    ),
    (
        "copied_program.js",
        r#"app.get("/run", (req, res) => {
  const parts = [req.query.tool, "-v"];
  Bun.spawn(parts.slice());
  Bun.spawn({ cmd: parts.flat() });
  res.send("done");
});
"#,
        Program,
    ),
    (
        "returned.js",
        r#"function convert(picture) {
  return `${CONVERT} -i ${picture}`.split(" ");
}

app.get("/run", (req, res) => {
  Bun.spawn(convert(req.query.picture));
  res.send("done");
});
"#,
        Perhaps,
    ),
    (
        "returned_program.js",
        r#"function command(tool) {
  return `${tool} -v`.split(" ");
}

app.get("/run", (req, res) => {
  Bun.spawn(command(req.query.tool));
  res.send("done");
});
"#,
        Program,
    ),
    (
        "passed.js",
        r#"function start(cmd) {
  return Bun.spawn(["nice", "-n", "10"].concat(cmd));
}

app.get("/run", (req, res) => {
  start([CONVERT, req.query.picture]);
  res.send("done");
});
"#,
        Perhaps,
    ),
    (
        "passed_program.js",
        r#"function start(cmd) {
  return Bun.spawn(cmd.slice());
}

app.get("/run", (req, res) => {
  start([req.query.tool, "-v"]);
  res.send("done");
});
"#,
        Program,
    ),
    // A property of the argument.
    (
        "property.js",
        r#"function start({ cmd }) {
  return Bun.spawn(cmd);
}

app.get("/run", (req, res) => {
  start({ cmd: [CONVERT].concat([req.query.picture]) });
  res.send("done");
});
"#,
        Perhaps,
    ),
    (
        "property_program.js",
        r#"function start({ cmd }) {
  return Bun.spawn(cmd);
}

app.get("/run", (req, res) => {
  start({ cmd: [req.query.tool].concat(["-v"]) });
  res.send("done");
});
"#,
        Program,
    ),
    // What a callback returns for the first element is the first element.
    (
        "mapped.js",
        r#"const clean = (part) => part.trim();

app.get("/run", (req, res) => {
  const parts = [CONVERT, req.query.picture];
  Bun.spawn(parts.map(clean));
  Bun.spawn(parts.map((part) => `${part}`));
  Bun.spawn(parts.flatMap((part) => part.split(" ")));
  Bun.spawn(parts.reduce((all, part) => all.concat(part), []));
  res.send("done");
});
"#,
        Perhaps,
    ),
    (
        "mapped_program.js",
        r#"const clean = (part) => part.trim();

app.get("/run", (req, res) => {
  const parts = req.query.command.split(" ");
  Bun.spawn(parts.map(clean));
  Bun.spawn(parts.map((part) => `${part}`));
  Bun.spawn(parts.flatMap((part) => part.split(" ")));
  Bun.spawn(parts.reduce((all, part) => all.concat(part), []));
  res.send("done");
});
"#,
        Program,
    ),
    // A command in each round.
    (
        "each.js",
        r#"app.get("/run", (req, res) => {
  [CONVERT, "identify"].forEach((tool) => {
    Bun.spawn([tool].concat([req.query.picture]));
  });
  res.send("done");
});
"#,
        Perhaps,
    ),
    (
        "each_program.js",
        r#"app.get("/run", (req, res) => {
  req.query.commands.split(",").forEach((command) => {
    Bun.spawn(command.split(" "));
  });
  res.send("done");
});
"#,
        Program,
    ),
    (
        "yielded.js",
        r#"function* convert(picture) {
  yield CONVERT;
  yield picture;
}

app.get("/run", (req, res) => {
  Bun.spawn([...convert(req.query.picture)]);
  res.send("done");
});
"#,
        Perhaps,
    ),
    (
        "yielded_program.js",
        r#"function* command(tool) {
  yield tool;
  yield "-v";
}

app.get("/run", (req, res) => {
  Bun.spawn([...command(req.query.tool)]);
  res.send("done");
});
"#,
        Program,
    ),
    // A slice, and the elements in another order.
    (
        "sliced_program.js",
        r#"app.get("/run", (req, res) => {
  const parts = ["env", req.query.tool, "-v"];
  Bun.spawn(parts.slice(1));
  Bun.spawn(req.query.slow ? parts : parts.slice(1));
  Bun.spawn(["-v", req.query.tool].slice(-1));
  Bun.spawn(parts.slice(req.query.slow ? 0 : 1));
  Bun.spawn([req.query.tool, "-v"].slice());
  res.send("done");
});
"#,
        Program,
    ),
    (
        "sliced.js",
        r#"app.get("/run", (req, res) => {
  const parts = ["env", CONVERT, req.query.picture];
  Bun.spawn(parts.slice());
  Bun.spawn(parts.slice(0, 3));
  Bun.spawn([["env", CONVERT], req.query.picture].flat());
  Bun.spawn(parts.slice(1));
  res.send("done");
});
"#,
        Perhaps,
    ),
    (
        "moved_program.js",
        r#"app.get("/run", (req, res) => {
  const slow = process.argv.length > 3;
  Bun.spawn([slow && "nice", req.query.tool].filter(Boolean));
  Bun.spawn([slow ? ["nice"] : [], req.query.tool].flat());
  Bun.spawn([slow ? ["nice"] : [], [req.query.tool, "-v"]].flat());
  Bun.spawn(["-v", req.query.tool].reverse());
  res.send("done");
});
"#,
        Program,
    ),
    (
        "split.js",
        r#"app.get("/run", (req, res) => {
  Bun.spawn(("convert " + req.query.picture).split(" "));
  res.send("done");
});
"#,
        Perhaps,
    ),
    (
        "split_program.js",
        r#"app.get("/run", (req, res) => {
  Bun.spawn(req.query.command.split(" "));
  res.send("done");
});
"#,
        Program,
    ),
    (
        "shell.js",
        r#"app.get("/run", (req, res) => {
  const args = ["-c", req.query.script];
  Bun.spawn(["sh"].concat(args));
  Bun.spawn({ cmd: ["bash", "-c"].concat([req.query.script]) });
  Bun.spawn(["sh", "-ce"].concat([req.query.script]));
  Bun.spawn([process.env.SHELL, "-c"].concat([req.query.script]));
  res.send("done");
});
"#,
        Program,
    ),
    (
        "shell_parameter.js",
        r#"function start(program, ...args) {
  return Bun.spawn([program].concat(args));
}

app.get("/run", (req, res) => {
  start("bash", "-c", req.query.script);
  res.send("done");
});
"#,
        Program,
    ),
    (
        "shell_argument.js",
        r#"app.get("/run", (req, res) => {
  Bun.spawn(["sh", "-c", 'ls "$1"', "sh"].concat([req.query.folder]));
  res.send("done");
});
"#,
        Perhaps,
    ),
    (
        "whole.js",
        r#"app.get("/run", (req, res) => {
  Bun.spawn(req.query.command);
  res.send("done");
});
"#,
        Program,
    ),
    (
        "literal.js",
        r#"app.get("/run", (req, res) => {
  Bun.spawn([CONVERT, "-i", req.query.picture]);
  res.send("done");
});
"#,
        Nothing,
    ),
];

/// Scan every case behind `head` and check the answer about each process call in it.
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
            .filter(|f| f["location"]["path"] == *path)
            .collect();
        let calls = code.matches("subprocess.run(").count() + code.matches("Bun.spawn(").count();
        let expected = if *answer == Nothing { 0 } else { calls };
        if here.len() != expected {
            wrong.push(format!("{path}: {} findings, not {expected}", here.len()));
        }
        for f in here {
            let step = f["witness"].as_array().unwrap().last().unwrap();
            let conditional = step["note"]
                .as_str()
                .is_some_and(|note| note.contains(PROGRAM_ONLY));
            let found = match (own_tier(f), f["blocking_cause"].as_str()) {
                ("candidate", _) if !conditional => Program,
                ("plausible", Some("undecided-condition")) if conditional => Perhaps,
                _ => Nothing,
            };
            if found != *answer || f["class"] != "command-injection" {
                wrong.push(format!(
                    "{path}: line {} is {} ({}), not {answer:?}: {:#}",
                    f["location"]["span"]["start_line"],
                    f["tier"],
                    f["blocking_cause"],
                    f["witness"]
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn python_lists_built_in_steps_say_which_value_is_the_program() {
    check(PYTHON, PYTHON_CASES);
}

#[test]
fn javascript_lists_built_in_steps_say_which_value_is_the_program() {
    check(JAVASCRIPT, JAVASCRIPT_CASES);
}
