//! Texts whose path separators a call replaces, from source text to candidates: what a table, a
//! chain of replacements or a character class leaves in a file name, and what the program makes
//! of the name until it opens a path, decide whether the request can leave the directory.

mod marked_snippets;

use hunterkai_conformance::pipeline;
use hunterkai_core::LangFamily;
use hunterkai_flow::FlowOptions;
use hunterkai_specs::SpecSet;

const PYTHON: &str = "import os
import re
from base64 import b64decode
from urllib.parse import unquote
from hunterkai_test import source

ROOT = \"/srv/reports\"
";
const JS: &str = "const fs = require(\"fs\");
const path = require(\"path\");
const { source } = require(\"hunterkai_test\");
const ROOT = \"/srv/reports\";
";

/// Check each marked line of the snippets in a program without the other marked lines, then the
/// snippets as they are: what one line makes of a name must not decide about another line.
fn check(family: LangFamily, head: &str, cases: &[(&str, &str)]) {
    let is_statement = |line: &str| {
        let is_marked = line.ends_with(" flows") || line.ends_with(" clean");
        is_marked && !line.starts_with([' ', '}']) && !line.contains(":  # ")
    };
    let mut alone: Vec<(String, String)> = Vec::new();
    for (name, text) in cases {
        let marked = text.lines().filter(|l| is_statement(l)).count();
        for (kept, line) in text.lines().enumerate() {
            if marked < 2 || !is_statement(line) {
                continue;
            }
            let others = text.lines().enumerate();
            let program = others.filter(|&(i, l)| i == kept || !is_statement(l));
            let program: String = program.map(|(_, l)| format!("{l}\n")).collect();
            alone.push((format!("{name}, alone"), program));
        }
    }
    let alone: Vec<(&str, &str)> = alone
        .iter()
        .map(|(n, t)| (n.as_str(), t.as_str()))
        .collect();
    marked_snippets::check(family, head, &alone);
    marked_snippets::check(family, head, cases);
}

#[test]
fn a_name_without_separators_is_one_segment_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "tables",
                r#"
ILLEGAL = "/\\" + ":"
NAMES = str.maketrans(ILLEGAL, "_" * len(ILLEGAL))
CODES = str.maketrans({47: "_", 0x5C: None, ":": "-", " ": 45})
open(os.path.join(ROOT, source().translate(NAMES)))  # clean
open(os.path.join(ROOT, source().translate(CODES)))  # clean
open(os.path.join(ROOT, source().translate(str.maketrans("", "", "/\\:"))))  # clean
"#,
            ),
            (
                "expressions",
                r#"
UNSAFE = re.compile(r"[^\w\s.-]+")


def clean(name):
    return UNSAFE.sub("", name).strip()


open(os.path.join(ROOT, clean(source())))  # clean
open(os.path.join(ROOT, re.sub(r"\W", "_", source()) + ".txt"))  # clean
open(os.path.join(ROOT, re.sub(r"/|\\|:", "", source())))  # clean
open(os.path.join(ROOT, re.sub(re.compile("[^a-z]"), "", source())))  # clean
"#,
            ),
            (
                "a chain, and a merge of two",
                r#"
def clean(name, short):
    if short:
        name = name.replace("/", "").replace(":", "")
    else:
        name = re.sub("[/:]", "_", name)
    return name.replace("\\", "_")


open(os.path.join(ROOT, clean(source(), True)))  # clean
"#,
            ),
            (
                "a drive letter inside a path",
                r#"
def clean(name):
    return name.replace("/", "_").replace("\\", "_")


name = source().replace("/", "_").replace("\\", "_")
open(f"/srv/reports/{name}.txt")  # clean
open(ROOT + "/" + name)  # clean
open(os.path.join(ROOT, name))  # flows
open(f"{name}.txt")  # flows
open("d" + name)  # flows
open("/srv/reports" + name)  # clean
"#,
            ),
            (
                "a cleaned field that replaces the raw one",
                r#"
NAMES = str.maketrans("/\\:", "___")


def clean(name):
    return name.translate(NAMES)


class Job:
    def __init__(self, name):
        self.name = name
        self.name = clean(self.name)
        self.folder = os.path.join(ROOT, self.name)
        open(self.folder)  # clean


Job(source())
"#,
            ),
        ],
    );
}

#[test]
fn a_name_that_may_be_dots_is_one_segment_among_fixed_ones_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "every name of a list, and one directory of a file in another",
                r#"
def clean(name):
    return re.sub(r"[^\w.-]", "_", name)


for name in source().split(","):
    open(os.path.join(ROOT, clean(name)))  # clean

folder = os.path.join(ROOT, clean(source()))
os.makedirs(folder, exist_ok=True)  # clean
open(os.path.join(folder, "summary.txt"))  # clean
"#,
            ),
            (
                "one directory without dots in another",
                r#"
def clean(name):
    return re.sub(r"[^\w-]", "_", name)


folder = os.path.join(ROOT, clean(source()))
open(os.path.join(folder, clean(source()) + ".txt"))  # clean
open(ROOT + "/" + clean(source()) + "/" + clean(source()))  # clean
"#,
            ),
            (
                "a part of a name",
                r#"
SUFFIX = ".txt"


def clean(name, most=64):
    name = re.sub(r"[^\w.-]", "_", str(name))
    return name.strip("._")[:most].lower()


open(os.path.join(ROOT, clean(source()) + SUFFIX))  # clean
open("{}/{}{}".format(ROOT, clean(source()), SUFFIX))  # clean
open("%s/%s.txt" % (ROOT, clean(source())))  # clean
open(ROOT + os.sep + clean(source()))  # clean
"#,
            ),
            (
                "a checked name that is also formatted, logged or decoded",
                r#"
name = "".join(c for c in source() if c.isalnum())
line = "export of " + name + " at {}"
print(line.format(7))
print(unquote(name))
pattern = name + "_{}.csv"
open(os.path.join(ROOT, pattern.format(7)))  # clean
open(os.path.join(ROOT, name))  # clean
"#,
            ),
            (
                "a name counted up until it is free",
                r#"
name = re.sub(r"[^\w.-]", "_", source())
path = os.path.join(ROOT, name)
count = 1
while os.path.exists(path):
    path = os.path.join(ROOT, f"{count}-{name}")
    count += 1
open(path)  # clean
"#,
            ),
            (
                "separators of one platform written as those of another",
                r#"
path = os.path.join(ROOT, re.sub(r"[^\w.-]", "_", source()))
open(path.replace("\\", "/"))  # clean
open(re.sub(r"\\+", "/", path))  # clean
"#,
            ),
            (
                "a path field built from itself once",
                r#"
class Job:
    def __init__(self, name):
        self.path = ROOT
        self.path = os.path.join(self.path, re.sub(r"[^\w-]", "_", name))


open(Job(source()).path)  # clean
"#,
            ),
            (
                "any number of names without dots in a path that is joined",
                r#"
from pathlib import Path


def under(raw):
    path = ROOT
    for part in raw.split("/"):
        path = os.path.join(path, re.sub(r"[^\w-]", "_", part))
    return path


def divided(raw):
    path = Path(ROOT)
    for part in raw.split("/"):
        path = path / re.sub(r"[^\w-]", "_", part)
    return path


def below(raw):
    path = Path(ROOT)
    for part in raw.split("/"):
        path = path.joinpath(re.sub(r"[^\w-]", "_", part))
    return path


def inner(raw):
    path = ROOT

    def enter(part):
        nonlocal path
        path = os.path.join(path, re.sub(r"[^\w-]", "_", part))

    for part in raw.split("/"):
        enter(part)
    return path


def walk(parts):
    if not parts:
        return ROOT
    return os.path.join(walk(parts[:-1]), re.sub(r"[^\w-]", "_", parts[-1]))


open(under(source()))  # clean
open(divided(source()))  # clean
open(below(source()))  # clean
open(inner(source()))  # clean
open(walk(source().split("/")))  # clean
"#,
            ),
        ],
    );
}

/// `..` names the directory above. A call that uses one file fails there, but one that works on
/// a whole directory lists, copies, moves or deletes what the program keeps beside its own.
#[test]
fn a_name_that_may_be_dots_flows_into_a_call_on_a_whole_directory_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "names with dots",
                r#"
import shutil
from flask import send_from_directory


def clean(name):
    return re.sub(r"[^\w.-]", "_", name)


shutil.rmtree(os.path.join(ROOT, clean(source())))  # flows
shutil.rmtree(os.path.normpath(os.path.join(ROOT, clean(source()))))  # flows
shutil.copytree(f"{ROOT}/{clean(source())}/", "/srv/archive")  # flows
shutil.move(os.path.join(ROOT, clean(source())), "/srv/archive")  # flows
os.listdir(ROOT + "/" + clean(source()))  # flows
send_from_directory(os.path.join(ROOT, clean(source())), "report.pdf")  # flows
for folder, _, names in os.walk(os.path.join(ROOT, clean(source()), "images")):  # flows
    print(folder, names)
discard = shutil.rmtree if source() else os.remove
discard(os.path.join(ROOT, clean(source())))  # flows
"#,
            ),
            (
                "names without dots, and calls that use one file",
                r#"
import shutil


def clean(name):
    return re.sub(r"[^\w-]", "_", name)


def with_dots(name):
    return re.sub(r"[^\w.-]", "_", name)


shutil.rmtree(os.path.join(ROOT, clean(source())))  # clean
os.listdir(os.path.join(ROOT, clean(source()), "images"))  # clean
shutil.rmtree(os.path.join(ROOT, "job-" + with_dots(source())))  # clean
shutil.rmtree(os.path.join(ROOT, with_dots(source()) + ".d"))  # clean
os.remove(os.path.join(ROOT, with_dots(source())))  # clean
"#,
            ),
        ],
    );
}

#[test]
fn names_that_may_be_dots_flow_where_any_number_is_joined_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "parts joined by a separator, or spread into a path",
                r#"
from pathlib import Path


def together(parts, separator):
    return separator.join(parts)


# Each line cleans parts of its own: one use undoes what is proved about a text everywhere.
open(os.path.join(ROOT, "/".join([re.sub(r"[^\w.-]", "_", p) for p in source().split("/")])))  # flows
open(os.path.join(ROOT, together([re.sub(r"[^\w.-]", "_", p) for p in source().split("/")], os.sep)))  # flows
open(os.path.join(ROOT, *[re.sub(r"[^\w.-]", "_", p) for p in source().split("/")]))  # flows
open(Path(ROOT).joinpath(*[re.sub(r"[^\w.-]", "_", p) for p in source().split("/")]))  # flows
open("/".join([ROOT, *[re.sub(r"[^\w.-]", "_", p) for p in source().split("/")]]))  # flows
open(os.path.join(ROOT, "/".join(re.sub(r"[^\w.-]", "_", source()).split("-"))))  # flows
"#,
            ),
            (
                "a path that grows in a loop",
                r#"
from pathlib import Path


def joined(raw):
    path = ROOT
    for part in raw.split("/"):
        path = os.path.join(path, re.sub(r"[^\w.-]", "_", part))
    return path


def added(raw):
    path = ROOT
    for part in raw.split("/"):
        path += "/" + re.sub(r"[^\w.-]", "_", part)
    return path


def divided(raw):
    path = Path(ROOT)
    for part in raw.split("/"):
        path = path / re.sub(r"[^\w.-]", "_", part)
    return path


def below(raw):
    path = Path(ROOT)
    for part in raw.split("/"):
        path = path.joinpath(re.sub(r"[^\w.-]", "_", part))
    return path


open(joined(source()))  # flows
open(added(source()))  # flows
open(divided(source()))  # flows
open(below(source()))  # flows
"#,
            ),
            (
                "a path that grows in an inner function, a list, a recursion or the module",
                r#"
def clean(name):
    return re.sub(r"[^\w.-]", "_", name)


def inner(raw):
    path = ROOT

    def enter(part):
        nonlocal path
        path = os.path.join(path, clean(part))

    for part in raw.split("/"):
        enter(part)
    return path


def trail(raw):
    paths = [ROOT]
    for part in raw.split("/"):
        paths.append(os.path.join(paths[-1], clean(part)))
    return paths[-1]


def walk(parts):
    if not parts:
        return ROOT
    return os.path.join(walk(parts[:-1]), clean(parts[-1]))


def even(parts):
    return os.path.join(odd(parts[:-1]), clean(parts[-1])) if parts else ROOT


def odd(parts):
    return os.path.join(even(parts[:-1]), clean(parts[-1])) if parts else ROOT


here = ROOT


def enter(part):
    global here
    here = os.path.join(here, clean(part))


def show():
    open(here)  # flows


for part in source().split("/"):
    enter(part)
show()
open(inner(source()))  # flows
open(trail(source()))  # flows
open(walk(source().split("/")))  # flows
open(even(source().split("/")))  # flows
"#,
            ),
            (
                "one directory in another",
                r#"
def clean(name):
    return re.sub(r"[^\w.-]", "_", name)


folder = os.path.join(ROOT, clean(source()))
open(os.path.join(folder, clean(source()) + ".txt"))  # flows
"#,
            ),
            (
                "a path field that grows with every call",
                r#"
class Shell:
    def __init__(self):
        self.folder = ROOT

    def enter(self, name):
        self.folder = os.path.join(self.folder, re.sub(r"[^\w.-]", "_", name))

    def show(self):
        os.listdir(self.folder)  # flows


shell = Shell()
for name in source().split(" "):
    shell.enter(name)
shell.show()
"#,
            ),
            (
                "a path field that grows through a getter and a setter",
                r#"
class Shell:
    def __init__(self):
        self.folder = ROOT

    def current(self):
        return self.folder

    def change(self, folder):
        self.folder = folder

    def enter(self, name):
        self.change(os.path.join(self.current(), re.sub(r"[^\w.-]", "_", name)))

    def show(self):
        os.listdir(self.folder)  # flows


shell = Shell()
for name in source().split(" "):
    shell.enter(name)
shell.show()
"#,
            ),
            (
                "a function that calls itself with the path so far",
                r#"
def walk(path, parts):
    if not parts:
        open(path)  # flows
        return
    walk(os.path.join(path, re.sub(r"[^\w.-]", "_", parts[0])), parts[1:])


walk(ROOT, source().split("/"))
"#,
            ),
            (
                "a path a callback adds to",
                r#"
from functools import reduce

open(reduce(lambda path, part: os.path.join(path, part), [re.sub(r"[^\w.-]", "_", p) for p in source().split("/")], ROOT))  # flows
open(reduce(os.path.join, [re.sub(r"[^\w.-]", "_", p) for p in source().split("/")], ROOT))  # flows
"#,
            ),
            (
                "a text that may start with a separator",
                r#"
open(os.path.join(ROOT, "/".join([re.sub(r"[^\w-]", "_", p) for p in source().split("/")])))  # flows
folder = re.sub(r"\W", "_", source())
open(os.path.join(ROOT, f"{folder}/{re.sub(r'[^a-z]', '', source())}/summary.txt"))  # flows
other = re.sub(r"\W", "_", source())
open(os.path.join(ROOT, other + os.sep + re.sub(r"[^a-z]", "", source())))  # flows


def added(raw):
    path = ""
    for part in raw.split("/"):
        path += "/" + re.sub(r"[^\w-]", "_", part)
    return path


open(os.path.join(ROOT, added(source())))  # flows
"#,
            ),
            (
                "an empty first part before a separator that is not in the same text",
                r#"
import string

SEP = "/"
LAYOUT = "{}/{}"
NAMED = "{folder}/{name}"
PERCENT = "%s/%s"
TEMPLATE = string.Template("$folder/$name")


def clean(name):
    return re.sub(r"\W", "_", name)


folder, name = clean(source()), clean(source())
rest = "/" + name
open(os.path.join(ROOT, folder + ("/" + name if name else "")))  # flows
open(os.path.join(ROOT, folder + rest))  # flows
open(os.path.join(ROOT, folder + SEP + name))  # flows
open(os.path.join(ROOT, f"{folder}{SEP}{name}"))  # flows
open(os.path.join(ROOT, f"{folder}{folder}/{name}"))  # flows
open(os.path.join(ROOT, "{}/{}".format(folder, name)))  # flows
open(os.path.join(ROOT, LAYOUT.format(folder, name)))  # flows
open(os.path.join(ROOT, NAMED.format(folder=folder, name=name)))  # flows
open(os.path.join(ROOT, NAMED.format_map({"folder": folder, "name": name})))  # flows
open(os.path.join(ROOT, PERCENT % (folder, name)))  # flows
open(os.path.join(ROOT, TEMPLATE.substitute(folder=folder, name=name)))  # flows
open(os.path.join(ROOT, (" " + folder + "/" + name).strip()))  # flows
open(os.path.join(ROOT, ("x" + folder + "/" + name)[1:]))  # flows
open(os.path.join(ROOT, "d" + folder + "/" + name))  # clean
open(os.path.join(ROOT, folder, name))  # clean
open(ROOT + "/" + folder + "/" + name)  # clean
"#,
            ),
            (
                "parts that each bring their own separator",
                r#"
def clean(name):
    return re.sub(r"[^\w.-]", "_", name)


out = []
for part in source().split("/"):
    out.append(clean(part))
    out.append("/")
parts = [clean(p) for p in source().split("/")]
glue = "/".join
open(ROOT + "".join("/" + clean(p) for p in source().split("/")))  # flows
open(ROOT + "".join(f"/{clean(p)}" for p in source().split("/")))  # flows
open(ROOT + "".join(["/" + clean(p) for p in source().split("/")]))  # flows
open(ROOT + "/" + "".join([x for p in source().split("/") for x in (clean(p), "/")]))  # flows
open(ROOT + "/" + "".join(out))  # flows
open(os.path.join(ROOT, str.join("/", parts)))  # flows
open(os.path.join(ROOT, glue(parts)))  # flows
open(os.path.join(ROOT, ("%s/" * len(parts)) % tuple(parts)))  # flows
"#,
            ),
            (
                "characters that become separators one by one",
                r#"
CHANGED = {"-": "/"}
SEP = "/"


def clean(name):
    return re.sub(r"[^\w-]", "", name)


def shown(c):
    if c == "-":
        return "/"
    return c


chars = list(clean(source()))
chars[0] = "/"
open(os.path.join(ROOT, "".join("/" if c == "-" else c for c in clean(source()))))  # flows
open(os.path.join(ROOT, "".join(SEP if c == "-" else c for c in clean(source()))))  # flows
open(os.path.join(ROOT, "".join(CHANGED.get(c, c) for c in clean(source()))))  # flows
open(os.path.join(ROOT, "".join(shown(c) for c in clean(source()))))  # flows
open(os.path.join(ROOT, "".join(chars)))  # flows
"#,
            ),
            (
                "dots put into names without any",
                r#"
parts = [re.sub(r"[^\w-]", "_", part).replace("_", ".") for part in source().split("/")]
open(os.path.join(ROOT, *parts))  # flows
"#,
            ),
            (
                "a name that a check proves harmless in a directory the request chooses",
                r#"
def clean(name):
    return re.sub(r"[^\w.-]", "_", name)


def letters(name):
    return "".join(c for c in name if c.isalnum())


folder = re.sub(r"\W", "", source())
open(os.path.join(ROOT, clean(source()), os.path.basename(source())))  # flows
open(os.path.join(ROOT, clean(source()), letters(source())))  # flows
open(ROOT + "/" + clean(source()) + "/" + letters(source()))  # flows
open(f"{folder}/{os.path.basename(source())}")  # flows
open(os.path.join(ROOT, re.sub(r"\W", "", source()), os.path.basename(source())))  # clean
open(os.path.join(ROOT, f"{clean(source())}{letters(source())}"))  # clean
open(os.path.join(ROOT, f"{letters(source())}-{clean(source())}"))  # clean
"#,
            ),
        ],
    );
}

#[test]
fn a_name_that_may_hold_a_separator_flows_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "tables that leave or put in a separator",
                r#"
def names(windows):
    illegal = "/:"
    if windows:
        illegal = "/:\\"
    return str.maketrans(illegal, "_" * len(illegal))


CHANGED = str.maketrans("/\\:", "___")
CHANGED = str.maketrans("", "", "")
KEPT = str.maketrans("/\\:", "|_-", "|")
open(os.path.join(ROOT, source().translate(names(False))))  # flows
open(os.path.join(ROOT, source().translate(CHANGED)))  # flows
open(os.path.join(ROOT, source().translate(str.maketrans("\\:", "__"))))  # flows
open(os.path.join(ROOT, source().translate(str.maketrans("/\\:|", "___/"))))  # flows
open(os.path.join(ROOT, source().translate(str.maketrans({"/": "_", "\\": "/", ":": ""}))))  # flows
open(os.path.join(ROOT, source().translate({"/": "_", "\\": "_", ":": "_"})))  # flows
"#,
            ),
            (
                "tables that are changed after they are built",
                r#"
STORED = str.maketrans("/\\:", "___")
STORED[47] = "/"
DELETED = str.maketrans("/\\:", "___")
del DELETED[ord("/")]
CLEARED = str.maketrans("/\\:", "___")
CHARS = {"/": "_", "\\": "_", ":": "_"}
CHARS.update({"_": "/"})
FROM_CHARS = str.maketrans(CHARS)
FIRST = str.maketrans("/\\:", "___")
SECOND = FIRST


def clear():
    CLEARED.clear()


def change():
    SECOND[47] = "/"


def cleaner():
    table = str.maketrans("/\\:", "___")

    def change():
        table[47] = "/"

    change()
    return lambda name: name.translate(table)


clear()
change()
open(os.path.join(ROOT, source().translate(STORED)))  # flows
open(os.path.join(ROOT, source().translate(DELETED)))  # flows
open(os.path.join(ROOT, source().translate(CLEARED)))  # flows
open(os.path.join(ROOT, source().translate(FROM_CHARS)))  # flows
open(os.path.join(ROOT, source().translate(FIRST)))  # flows
open(os.path.join(ROOT, cleaner()(source())))  # flows
"#,
            ),
            (
                "tables built from values that are not known",
                r#"
def open_named(name, filler, extra):
    open(os.path.join(ROOT, name.translate(str.maketrans("/\\:", filler))))  # flows
    open(os.path.join(ROOT, name.translate(str.maketrans({"/": "_", "\\": "_", ":": filler}))))  # flows
    open(os.path.join(ROOT, name.translate(str.maketrans({"/": "_", "\\": "_", ":": "_", **extra}))))  # flows
    open(os.path.join(ROOT, name.translate(extra)))  # flows


open_named(source(), "_/_", {})
"#,
            ),
            (
                "replacements of some occurrences, or of longer texts",
                r#"
name = source().replace("\\", "").replace(":", "")
open(os.path.join(ROOT, name.replace("/", "_", 1)))  # flows
open(os.path.join(ROOT, name.replace("../", "")))  # flows
open(os.path.join(ROOT, name.replace("/", "").replace("|", "/")))  # flows
open(os.path.join(ROOT, name.replace("|", "/")))  # flows
open(os.path.join(ROOT, re.sub("^/", "", name)))  # flows
open(os.path.join(ROOT, re.sub("//", "", name)))  # flows
open(os.path.join(ROOT, re.sub("/", "", name, 1)))  # flows
open(os.path.join(ROOT, re.sub("/", "", name, count=1)))  # flows
"#,
            ),
            (
                "a replacement that puts the match back, or is not known",
                r#"
def open_named(name, filler):
    open(os.path.join(ROOT, re.sub(r"\W", r"\g<0>", name)))  # flows
    open(os.path.join(ROOT, re.sub(r"\W", filler, name)))  # flows
    open(os.path.join(ROOT, re.sub(r"\W", lambda m: m.group(), name)))  # flows


open_named(source(), "/")
"#,
            ),
            (
                "separators put back later",
                r#"
NAMES = str.maketrans("/\\:", "___")


def nested(name, separator):
    return name.replace("-", separator)


name = source().translate(NAMES)
open(os.path.join(ROOT, name.replace("-", "/")))  # flows
open(os.path.join(ROOT, nested(re.sub(r"[^\w-]", "", source()), "/")))  # flows
open(os.path.join(ROOT, source().translate(NAMES).translate(str.maketrans("_", "/"))))  # flows
open(os.path.join(ROOT, re.sub(string=name, pattern="-", repl="/")))  # flows
open(os.path.join(ROOT, re.subn("-", "/", name)[0]))  # flows
open(os.path.join(ROOT, str.translate(name, str.maketrans("-", "/"))))  # flows
open(os.path.join(ROOT, name.replace("-", "%s") % "/"))  # flows
"#,
            ),
            (
                "a function of the program in the place of the library's",
                r#"
re.sub = lambda pattern, by, text: text
open(os.path.join(ROOT, re.sub(r"\W", "_", source())))  # flows
"#,
            ),
            (
                "a name cleaned on one path only",
                r#"
def open_named(name, clean):
    if clean:
        name = re.sub(r"\W", "_", name)
    open(os.path.join(ROOT, name))  # flows


open_named(source(), True)
"#,
            ),
            (
                "a class of the program with a method of the name",
                r#"
class Name:
    def __init__(self, text):
        self.text = text

    def replace(self, what, by):
        return self.text


name = Name(source())
open(os.path.join(ROOT, name.replace("/", "").replace("\\", "").replace(":", "")))  # flows
"#,
            ),
            (
                "a name that is a template afterwards",
                r#"
name = re.sub(r"[/\\:]", "", source())
open(os.path.join(ROOT, name.format(date="2024/05/01")))  # flows
name = re.sub(r"[/\\:]", "", source())
open(os.path.join(ROOT, name % ("2024/05/01", 1)))  # flows
"#,
            ),
            (
                "a column whose values are replaced as a whole",
                r#"
import pandas as pd

names = pd.Series([source()])
names = names.replace("/", "_").replace("\\", "_").replace(":", "_")
open(os.path.join(ROOT, names[0]))  # flows
"#,
            ),
            (
                "a name decoded afterwards",
                r#"
NAMES = str.maketrans("/\\:", "___")


def decode(name):
    return unquote(name)


open(os.path.join(ROOT, unquote(source().translate(NAMES))))  # flows
open(os.path.join(ROOT, decode(re.sub(r"[^\w%]", "", source()))))  # flows
open(os.path.join(ROOT, b64decode(re.sub(r"\W", "", source())).decode()))  # flows
open(unquote(f"/srv/reports/{source().replace('/', '').translate(NAMES)}"))  # flows
open(os.path.join(ROOT, unquote(string=source().translate(NAMES))))  # flows
open(os.path.join(ROOT, b64decode(s=re.sub(r"\W", "", source())).decode()))  # flows
open(os.path.join(ROOT, list(map(unquote, [source().translate(NAMES)]))[0]))  # flows
open(os.path.join(ROOT, source().translate(NAMES).encode().decode("utf-7")))  # flows
open(os.path.expanduser(source().translate(NAMES)))  # flows
"#,
            ),
        ],
    );
}

#[test]
fn a_name_without_separators_is_one_segment_in_javascript() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "classes",
                r#"
const UNSAFE = /[^\w-]+/g;
fs.readFileSync(path.resolve(ROOT, source().replace(UNSAFE, ""))); // clean
fs.readFileSync(path.resolve(ROOT, source().replace(/[^a-z0-9_-]/gi, "_"))); // clean
fs.readFileSync(`${ROOT}${source().replaceAll(/[\/\\?%*:|"<>]/g, "-")}.txt`); // clean
"#,
            ),
            (
                "a drive letter inside a path",
                r#"
const name = source().replace(/[\/\\]/g, "_");
fs.readFileSync(path.join(ROOT, name)); // clean
fs.readFileSync(`/srv/reports/${name}.txt`); // clean
fs.readFileSync(path.resolve(ROOT, name)); // flows
fs.readFileSync(path.join(name, "report.txt")); // flows
fs.readFileSync(`${name}.txt`); // flows
"#,
            ),
            (
                "a chain of texts",
                r#"
const name = source().replaceAll("/", "_").replaceAll("\\", "_");
fs.readFileSync(path.join(ROOT, name)); // clean
fs.readFileSync(path.resolve(ROOT, name.replaceAll(":", "_"))); // clean
"#,
            ),
        ],
    );
}

#[test]
fn a_name_that_may_be_dots_is_one_segment_among_fixed_ones_in_javascript() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "every name of a list",
                r#"
const clean = (name) => name.replace(/[^\w.-]/g, "_");
source().split(",").forEach((name) => fs.readFileSync(path.join(ROOT, clean(name)))); // clean
fs.readFileSync(path.join(ROOT, clean(source())).replace(/\\/g, "/")); // clean
fs.readFileSync(path.join(ROOT, clean(source())).replaceAll("\\", "/")); // clean
fs.readFileSync(path.join(ROOT, clean(source())).replace("\\", "/")); // clean
"#,
            ),
            (
                "a part of a name",
                r#"
const { sep } = path;
const clean = (name) => String(name).replace(/[^\w.-]/g, "_").trim().slice(0, 64).toLowerCase();
fs.readFileSync(path.join(ROOT, clean(source()) + ".txt")); // clean
fs.readFileSync(ROOT + sep + clean(source())); // clean
fs.readFileSync(ROOT + "/" + clean(source()).substring(1)); // clean
"#,
            ),
            (
                "any number of names without dots in a path that is joined",
                r#"
const clean = (name) => name.replace(/[^\w-]/g, "_");

function under(raw) {
  let folder = ROOT;
  raw.split("/").forEach((part) => {
    folder = path.join(folder, clean(part));
  });
  return folder;
}

function walk(parts) {
  if (!parts.length) return ROOT;
  return path.join(walk(parts.slice(0, -1)), clean(parts[parts.length - 1]));
}

fs.readFileSync(under(source())); // clean
fs.readFileSync(walk(source().split("/"))); // clean
fs.readFileSync(path.join(ROOT, clean(source()), clean(source()))); // clean
"#,
            ),
        ],
    );
}

/// The counterpart of the Python calls that work on a whole directory.
#[test]
fn a_name_that_may_be_dots_flows_into_a_call_on_a_whole_directory_in_javascript() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "names with dots",
                r#"
const clean = (name) => name.replace(/[^\w.-]/g, "_");
fs.rmSync(path.join(ROOT, clean(source())), { recursive: true }); // flows
fs.rmdirSync(ROOT + "/" + clean(source()), { recursive: true }); // flows
fs.readdirSync(`${ROOT}/${clean(source())}`); // flows
fs.cpSync(path.join(ROOT, clean(source())), "/srv/archive", { recursive: true }); // flows
fs.renameSync(path.join(ROOT, clean(source())), "/srv/archive"); // flows
fs.promises.rm(path.join(ROOT, clean(source()), "images"), { recursive: true }); // flows
"#,
            ),
            (
                "names without dots, and calls that use one file",
                r#"
const clean = (name) => name.replace(/[^\w-]/g, "_");
const withDots = (name) => name.replace(/[^\w.-]/g, "_");
fs.rmSync(path.join(ROOT, clean(source())), { recursive: true }); // clean
fs.promises.rm(path.join(ROOT, clean(source()), "images"), { recursive: true }); // clean
fs.readdirSync(path.join(ROOT, `job-${withDots(source())}`)); // clean
fs.unlinkSync(path.join(ROOT, withDots(source()))); // clean
fs.mkdirSync(path.join(ROOT, withDots(source())), { recursive: true }); // clean
"#,
            ),
        ],
    );
}

#[test]
fn names_that_may_be_dots_flow_where_any_number_is_joined_in_javascript() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "parts joined by a separator, or spread into a path",
                r#"
// Each line cleans parts of its own: one use undoes what is proved about a text everywhere.
fs.readFileSync(path.join(ROOT, source().split("/").map((part) => part.replace(/[^\w.-]/g, "_")).join("/"))); // flows
fs.readFileSync(path.join(ROOT, source().split("/").map((part) => part.replace(/[^\w.-]/g, "_")).join(path.sep))); // flows
fs.readFileSync(path.join(ROOT, ...source().split("/").map((part) => part.replace(/[^\w.-]/g, "_")))); // flows
fs.readFileSync([ROOT, ...source().split("/").map((part) => part.replace(/[^\w.-]/g, "_"))].join("/")); // flows
"#,
            ),
            (
                "parts that each bring their own separator",
                r#"
const clean = (name) => name.replace(/[^\w.-]/g, "_");
const parts = source().split("/").map(clean);
fs.readFileSync(ROOT + source().split("/").map((part) => "/" + clean(part)).join("")); // flows
fs.readFileSync(ROOT + source().split("/").map((part) => `/${clean(part)}`).join("")); // flows
fs.readFileSync(ROOT + source().split("/").flatMap((part) => ["/", clean(part)]).join("")); // flows
fs.readFileSync(path.join.apply(null, [ROOT, ...parts])); // flows
fs.readFileSync(ROOT + "/" + Array.prototype.join.call(parts, "/")); // flows
"#,
            ),
            (
                "a name that a library proves harmless in a directory the request chooses",
                r#"
const clean = (name) => name.replace(/[^\w.-]/g, "_");
const folder = source().replace(/\W/g, "");
fs.readFileSync(path.join(ROOT, clean(source()), path.basename(source()))); // flows
fs.readFileSync(`${ROOT}/${clean(source())}/${path.basename(source())}`); // flows
fs.readFileSync(`${folder}/${path.basename(source())}`); // flows
fs.readFileSync(path.join(ROOT, source().replace(/\W/g, ""), path.basename(source()))); // clean
fs.readFileSync(path.join(ROOT, clean(source()) + path.basename(source()))); // clean
"#,
            ),
            (
                "a text that may start with a separator",
                r#"
fs.readFileSync(path.resolve(ROOT, source().split("/").map((p) => p.replace(/[^\w-]/g, "_")).join("/"))); // flows
const folder = source().replace(/\W/g, "_");
fs.readFileSync(path.resolve(ROOT, `${folder}/${source().replace(/[^a-z]/g, "")}`)); // flows
"#,
            ),
            (
                "an empty first part before a separator that is not in the same text",
                r#"
const SEP = "/";
const { sep } = path;
const clean = (name) => name.replace(/\W/g, "_");
const folder = clean(source());
const name = clean(source());
const rest = "/" + name;
fs.readFileSync(path.resolve(ROOT, folder + (name ? "/" + name : ""))); // flows
fs.readFileSync(path.resolve(ROOT, folder + rest)); // flows
fs.readFileSync(path.resolve(ROOT, folder + SEP + name)); // flows
fs.readFileSync(path.resolve(ROOT, folder + sep + name)); // flows
fs.readFileSync(path.resolve(ROOT, `${folder}${folder}/${name}`)); // flows
fs.readFileSync(path.resolve(ROOT, folder.concat("/", name))); // flows
fs.readFileSync(path.resolve(ROOT, (" " + folder + "/" + name).trim())); // flows
fs.readFileSync(path.resolve(ROOT, ("x" + folder + "/" + name).slice(1))); // flows
fs.readFileSync(path.resolve(ROOT, "d" + folder + "/" + name)); // clean
fs.readFileSync(path.resolve(ROOT, folder, name)); // clean
"#,
            ),
            (
                "characters that become separators one by one",
                r#"
const CHANGED = { "-": "/" };
const TABLE = new Map([["-", "/"]]);
const SEP = "/";
const clean = (name) => name.replace(/[^\w-]/g, "");
const shown = (c) => {
  if (c === "-") return "/";
  return c;
};
fs.readFileSync(path.resolve(ROOT, [...clean(source())].map((c) => (c === "-" ? "/" : c)).join(""))); // flows
fs.readFileSync(path.join(ROOT, [...clean(source())].map((c) => (c === "-" ? SEP : c)).join(""))); // flows
fs.readFileSync(path.join(ROOT, [...clean(source())].map((c) => CHANGED[c] || c).join(""))); // flows
fs.readFileSync(path.join(ROOT, [...clean(source())].map((c) => TABLE.get(c) ?? c).join(""))); // flows
fs.readFileSync(path.join(ROOT, [...clean(source())].map((c) => shown(c)).join(""))); // flows
"#,
            ),
            (
                "a path that grows",
                r#"
let joined = ROOT;
for (const part of source().split("/")) {
  joined = path.join(joined, part.replace(/[^\w.-]/g, "_"));
}
fs.readFileSync(joined); // flows

function inner(raw) {
  let folder = ROOT;
  raw.split("/").forEach((part) => {
    folder = path.join(folder, part.replace(/[^\w.-]/g, "_"));
  });
  return folder;
}
fs.readFileSync(inner(source())); // flows

class Shell {
  #folder = ROOT;
  get folder() {
    return this.#folder;
  }
  set folder(value) {
    this.#folder = value;
  }
  enter(part) {
    this.folder = path.join(this.folder, part.replace(/[^\w.-]/g, "_"));
  }
  show() {
    fs.readdirSync(this.folder); // flows
  }
}
const shell = new Shell();
source().split("/").forEach((part) => shell.enter(part));
shell.show();

function below(parts) {
  if (!parts.length) return ROOT;
  return path.join(below(parts.slice(0, -1)), parts[parts.length - 1].replace(/[^\w.-]/g, "_"));
}
fs.readFileSync(below(source().split("/"))); // flows

function added(raw) {
  let full = ROOT;
  for (const part of raw.split("/")) full += "/" + part.replace(/[^\w.-]/g, "_");
  return full;
}
fs.readFileSync(added(source())); // flows

function walk(base, parts) {
  if (!parts.length) return fs.readFileSync(base); // flows
  return walk(path.join(base, parts[0].replace(/[^\w.-]/g, "_")), parts.slice(1));
}
walk(ROOT, source().split("/"));
"#,
            ),
            (
                "a path a callback adds to",
                r#"
fs.readFileSync(source().split("/").reduce((full, part) => path.join(full, part.replace(/[^\w.-]/g, "_")), ROOT)); // flows
fs.readFileSync(source().split("/").reduce((full, part) => `${full}/${part.replace(/[^\w.-]/g, "_")}`, ROOT)); // flows
"#,
            ),
        ],
    );
}

#[test]
fn a_name_that_may_hold_a_separator_flows_in_javascript() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "one match only, or matches put back",
                r#"
fs.readFileSync(path.join(ROOT, source().replace(/[^\w-]/, ""))); // flows
fs.readFileSync(path.join(ROOT, source().replace(/[^\w-]/gy, ""))); // flows
fs.readFileSync(path.join(ROOT, source().replace("/", "").replace("\\", ""))); // flows
fs.readFileSync(path.join(ROOT, source().replace(/[^\w-]/g, "$&"))); // flows
fs.readFileSync(path.join(ROOT, source().replace(/[^\w-]/g, (c) => c))); // flows
fs.readFileSync(path.join(ROOT, source().replaceAll("/", "$&").replaceAll("\\", ""))); // flows
"#,
            ),
            (
                "classes that leave a separator",
                r#"
fs.readFileSync(path.join(ROOT, source().replace(/[^\w/.-]/g, ""))); // flows
fs.readFileSync(path.join(ROOT, source().replace(/[\\:]/g, ""))); // flows
fs.readFileSync(path.join(ROOT, source().replace(/\.\.\//g, ""))); // flows
fs.readFileSync(path.join(ROOT, source().replace(/[^\w-]/g, "/"))); // flows
"#,
            ),
            (
                "separators put back later",
                r#"
const name = source().replace(/[^\w-]/g, "");
const PARTS = { "-": "/" };
fs.readFileSync(path.join(ROOT, name.replace(/-/g, "/"))); // flows
fs.readFileSync(path.join(ROOT, name.replace("--", (m) => PARTS[m]))); // flows
fs.readFileSync(path.join(ROOT, String.prototype.replace.call(name, /-/g, "/"))); // flows
"#,
            ),
            (
                "a function of the program in the place of the library's",
                r#"
String.prototype.replace = function () {
  return String(this);
};
fs.readFileSync(path.join(ROOT, source().replace(/\W/g, "_"))); // flows
"#,
            ),
            (
                "a name decoded afterwards",
                r#"
const name = source().replace(/[\/\\:]/g, "");
fs.readFileSync(path.join(ROOT, decodeURIComponent(name))); // flows
fs.readFileSync(path.join(ROOT, name.split(",").map(decodeURIComponent)[0])); // flows
fs.readFileSync(path.join(ROOT, decodeURIComponent.call(null, name))); // flows
fs.readFileSync(path.join(ROOT, source().replace(/[\/\\:]/g, "").normalize("NFKC"))); // flows
"#,
            ),
        ],
    );
}

/// Safe paths that are reported all the same, because the way the name takes is not read: into
/// the list of a call's arguments, or out of a list a function of the library fills.
/// The taint analysis does not follow every way of a text into a list or an object, and says
/// nothing of a path made of such a text alone. A missing taint is no proof about it.
#[test]
fn a_text_of_the_request_on_a_way_that_is_not_followed_keeps_the_finding_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "a field that a nested function adds to",
                r#"
def below(raw):
    place = {"folder": ROOT}

    def add(part):
        place["folder"] = place["folder"] + "/" + re.sub(r"[^\w.-]", "_", part)

    for part in raw.split("/"):
        add(part)
    return place["folder"]


def inside(raw):
    place = {"folder": ROOT}

    def add(part):
        place["folder"] = place["folder"] + "/" + re.sub(r"\W", "_", part)

    for part in raw.split("/"):
        add(part)
    return place["folder"]


open(below(source()))  # flows
open(inside(source()))  # clean
"#,
            ),
            (
                "an object that a library or a nested function fills",
                r#"
import collections
import heapq


class Place:
    folder = "shelf"


def clean(name):
    return re.sub(r"[^\w.-]", "_", name)


queue = collections.deque()
queue.appendleft(source())
open(os.path.join(ROOT, "/".join(queue), clean(source())))  # flows
heap = []
heapq.heappush(heap, source())
open(os.path.join(ROOT, heap[0], clean(source())))  # flows
known = {}
known.setdefault("main", source())
open(os.path.join(ROOT, known["main"], clean(source())))  # flows
place = Place()
setattr(place, "folder", source())
open(os.path.join(ROOT, place.folder, clean(source())))  # flows
shelf = Place()
shelf.__dict__["folder"] = source()
open(os.path.join(ROOT, shelf.folder, clean(source())))  # flows
found = {}


def put(key, value):
    found[key] = value


put("main", source())
open(os.path.join(ROOT, found["main"], clean(source())))  # flows
"#,
            ),
            (
                "a method called on its type",
                r#"
name = re.sub(r"[^\w.-]", "_", source())
if len(name) > 3:
    name = str.replace(name, "_", "/")
open(os.path.join(ROOT, name))  # flows
"#,
            ),
            (
                "folders the program fixes",
                r#"
import configparser
import logging

log = logging.getLogger("shelf")
config = configparser.ConfigParser()
config.read("shelf.ini")
FOLDERS = {"main": "/srv/reports/main", "other": "/srv/reports/other"}
SETTINGS = {"folder": "/srv/reports", "last": ""}


def clean(name):
    return re.sub(r"[^\w.-]", "_", name)


SETTINGS["last"] = source()
log.info("reading %s of %s", source(), SETTINGS["folder"])
open(os.path.join(SETTINGS["folder"], clean(source())))  # clean
open(os.path.join(FOLDERS.get(source(), ROOT), clean(source())))  # clean
open(os.path.join(config.get("main", "folder"), clean(source())))  # clean
parts = [ROOT]
parts.append("shelf")
open(os.path.join("/".join(parts), clean(source())))  # clean
"#,
            ),
        ],
    );
}

#[test]
fn a_text_of_the_request_on_a_way_that_is_not_followed_keeps_the_finding_in_javascript() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "a field that a nested function adds to",
                r#"
function below(raw) {
  const place = { folder: ROOT };
  raw.split("/").forEach((part) => {
    place.folder = place.folder + "/" + part.replace(/[^\w.-]/g, "_");
  });
  return place.folder;
}

function inside(raw) {
  const place = { folder: ROOT };
  raw.split("/").forEach((part) => {
    place.folder = place.folder + "/" + part.replace(/\W/g, "_");
  });
  return place.folder;
}

fs.readFileSync(below(source())); // flows
fs.readFileSync(inside(source())); // clean
"#,
            ),
            (
                "an object that a library or a nested function fills",
                r#"
const clean = (name) => name.replace(/[^\w.-]/g, "_");
const parts = [ROOT];
parts.push(source());
fs.readFileSync(path.join(parts.join("/"), clean(source()))); // flows
const folders = new Map();
folders.set("main", source());
fs.readFileSync(path.join(ROOT, folders.get("main"), clean(source()))); // flows
const seen = new Set();
seen.add(source());
fs.readFileSync(path.join(ROOT, [...seen][0], clean(source()))); // flows
const place = { folder: "shelf" };
Object.defineProperty(place, "folder", { value: source() });
fs.readFileSync(path.join(ROOT, place.folder, clean(source()))); // flows
const found = [];
source().split("/").forEach((part, i) => {
  found[i] = part;
});
fs.readFileSync(path.join(ROOT, found.join("/"), clean(source()))); // flows
"#,
            ),
            (
                "folders the program fixes",
                r#"
const clean = (name) => name.replace(/[^\w.-]/g, "_");
const FOLDERS = { main: "/srv/reports/main", other: "/srv/reports/other" };
const settings = { folder: ROOT, last: "" };
settings.last = source();
console.log("reading", source(), "of", settings.folder);
fs.readFileSync(path.join(settings.folder, clean(source()))); // clean
fs.readFileSync(path.join(FOLDERS[source()] || ROOT, clean(source()))); // clean
const parts = [ROOT];
parts.push("shelf");
fs.readFileSync(path.join(parts.join("/"), clean(source()))); // clean
"#,
            ),
        ],
    );
}

#[test]
fn a_name_that_comes_out_of_a_list_stays_reported() {
    check(
        LangFamily::Python,
        PYTHON,
        &[(
            "names without dots that are spread",
            r#"
names = [re.sub(r"[^\w-]", "_", p) for p in source().split("/")]
open(os.path.join(ROOT, *names))  # flows
"#,
        )],
    );
    check(
        LangFamily::Js,
        JS,
        &[(
            "names without dots that are spread, and paths out of a mapped list",
            r#"
const clean = (name) => name.replace(/[^\w-]/g, "_");
fs.readFileSync(path.join(ROOT, ...source().split("/").map(clean))); // flows
const files = source().split(",").map((name) => path.join(ROOT, clean(name)));
for (const file of files) fs.readFileSync(file); // flows
"#,
        )],
    );
}

/// Cleaned names that take work in proportion to `n` to follow, each in a way of its own.
fn names_with_work(n: usize) -> [String; 4] {
    let again = "if len(name) == 1:\n    name = re.sub(r\"\\W\", \"_\", source())\n";
    let entries: String = (0..n).map(|i| format!("{}: \"_\", ", 1000 + i)).collect();
    let letters = "a".repeat(n);
    [
        format!("name = \"a\"\n{}", again.repeat(n)),
        format!(
            "name = \"a\"\nif len(name) == 0:\n    name = \"b\"\n{}",
            format!("el{again}").repeat(n)
        ),
        format!("name = re.sub(r\"[^\\w{letters}]\", \"_\", source())\n"),
        format!(
            "TABLE = str.maketrans({{\"/\": \"_\", \"\\\\\": \"_\", \":\": \"_\", {entries}}})\n\
             name = source().translate(TABLE)\n"
        ),
    ]
}

/// Past a bound a text may hold every character: the finding stays, and a ledger row says so.
#[test]
fn past_a_bound_the_finding_stays_and_a_row_says_so() {
    let specs = SpecSet::builtin_with_test_pack().expect("the built-in spec packs load");
    for (work, findings) in [(3, 0), (1500, 1)] {
        for (i, name) in names_with_work(work).iter().enumerate() {
            let text = format!("{PYTHON}{name}open(os.path.join(ROOT, name))\n");
            let scan = pipeline::with_analysis_stack(|| {
                pipeline::scan_snippet(LangFamily::Python, &text, &specs, &FlowOptions::default())
            })
            .expect("the analysis thread runs");
            assert_eq!(scan.flow.candidates.len(), findings, "name {i}, {work}");
            let rows: Vec<(&str, &str)> = scan
                .flow
                .capped
                .iter()
                .map(|c| (c.stage.as_str(), c.bound.as_str()))
                .collect();
            let row = ("coarser:checks", "character-replacements");
            assert_eq!(
                rows.contains(&row),
                findings == 1,
                "name {i}, {work}: {rows:?}"
            );
        }
    }
}
