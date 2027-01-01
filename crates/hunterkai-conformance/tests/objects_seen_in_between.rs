//! Code that gets hold of an object between two stores to one of its fields, where the
//! statements of the two stores do not show it.
//!
//! Every program keeps an object in a list, stores a raw text in its field `label` and replaces
//! it with what `run()` returns, which shows the last object of the list. Each way to keep the
//! object must bring the raw text to the sink, and comes with a twin that keeps no object: there
//! the raw text is gone.

mod marked_snippets;

use hunterkai_core::LangFamily;
use marked_snippets::{check, check_partly_read};

const PYTHON: &str = r#"
from hunterkai_test import source, sink

SEEN = []


def run():
    if SEEN:
        SEEN[-1].show()
    return "constant"


def keep(job):
    SEEN.append(job)
    return "kept"


"#;

const JS: &str = r#"
import { source, sink } from "hunterkai_test";

const seen: any[] = [];

function run() {
  seen.at(-1)?.show();
  return "constant";
}

"#;

/// Programs with a marked line: what it does, the text, and whether the raw text gets there.
#[derive(Default)]
struct Cases(Vec<(String, String)>);

impl Cases {
    /// `program` with each `(name, text)` of `parts` in its place, and `RESULT` as its mark.
    fn add(&mut self, name: &str, program: &str, parts: &[(&str, &str)], flows: bool) {
        let mut text = program.to_string();
        for (place, part) in parts {
            text = put(&text, place, part);
        }
        let mark = if flows { "flows" } else { "clean" };
        self.0
            .push((format!("{name}: {mark}"), text.replace("RESULT", mark)));
    }

    fn check(&self, family: LangFamily) {
        let head = match family {
            LangFamily::Python => PYTHON,
            LangFamily::Js => JS,
        };
        check(family, head, &self.texts());
    }

    fn texts(&self) -> Vec<(&str, &str)> {
        self.0
            .iter()
            .map(|(name, text)| (name.as_str(), text.as_str()))
            .collect()
    }
}

/// `text` with `part` for every line that is `place` alone, as far in as that line is, and for
/// every other `place`.
fn put(text: &str, place: &str, part: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        if line.trim() == place {
            let pad = line.len() - line.trim_start().len();
            for l in part.lines() {
                let pad = if l.is_empty() { 0 } else { pad };
                out.push_str(&" ".repeat(pad));
                out.push_str(l);
                out.push('\n');
            }
        } else {
            out.push_str(&line.replace(place, part));
            out.push('\n');
        }
    }
    out
}

/// What a function does with field `size` of object `OBJ`, in every place a statement has for
/// it.
const PYTHON_TOUCHES: [&str; 21] = [
    "OBJ.size = 1",
    "kind = OBJ.size",
    "OBJ.size += 1",
    "kind, OBJ.size = 1, 2",
    "print(OBJ.size)",
    "kind = name and OBJ.size",
    "kinds = [OBJ.size for part in parts]",
    "if name:\n    OBJ.size = 1",
    "try:\n    OBJ.size = len(name)\nfinally:\n    pass",
    "try:\n    OBJ.size += 1\nexcept ValueError:\n    pass",
    "try:\n    int(\"x\")\nexcept ValueError:\n    OBJ.size = 1",
    "try:\n    pass\nexcept ValueError:\n    pass\nelse:\n    OBJ.size = 1",
    "try:\n    pass\nfinally:\n    OBJ.size = 1",
    "with open(\"log\"):\n    OBJ.size = 1",
    "with open(\"log\") as OBJ.size:\n    pass",
    "for part in parts:\n    OBJ.size = part",
    "for OBJ.size in parts:\n    pass",
    "for part in parts:\n    pass\nelse:\n    OBJ.size = 1",
    "while parts:\n    OBJ.size = parts.pop()",
    "match parts:\n    case [part]:\n        OBJ.size = part",
    "assert OBJ.size",
];

/// A property that keeps the object, and the same field without one.
const PYTHON_FIELDS: [(&str, bool); 2] = [
    (
        r#"@property
def size(self):
    SEEN.append(self)
    return 1

@size.setter
def size(self, value):
    SEEN.append(self)
"#,
        true,
    ),
    ("size = 0", false),
];

#[test]
fn a_property_gets_the_object_wherever_it_is_touched_in_python() {
    let of_receiver = r#"
class Job:
    SIZE

    def __init__(self, name, parts):
        TOUCH
        self.label = name
        self.label = run()

    def show(self):
        sink(self.label)  # RESULT


Job(source(), [1])
"#;
    let of_built = r#"
class Job:
    SIZE

    def show(self):
        sink(self.label)  # RESULT


def build(name, parts):
    job = Job()
    TOUCH
    job.label = name
    job.label = run()


build(source(), [1])
"#;
    let mut cases = Cases::default();
    for touch in PYTHON_TOUCHES {
        for (field, flows) in PYTHON_FIELDS {
            for (program, object) in [(of_receiver, "self"), (of_built, "job")] {
                let parts = [("SIZE", field), ("TOUCH", touch), ("OBJ", object)];
                cases.add(&format!("{touch} of {object}"), program, &parts, flows);
            }
        }
    }
    // Where the twin keeps the store, too, or is no program.
    let property = PYTHON_FIELDS[0].0;
    let item = "def __setitem__(self, key, value):\n    SEEN.append(self)";
    for (touch, member) in [
        (
            "match name:\n    case OBJ.size:\n        pass\n    case _:\n        pass",
            property,
        ),
        ("OBJ[name] = 1", item),
        ("OBJ[1] = 1", item),
        ("for OBJ[name] in parts:\n    pass", item),
    ] {
        for (program, object) in [(of_receiver, "self"), (of_built, "job")] {
            let parts = [("SIZE", member), ("TOUCH", touch), ("OBJ", object)];
            cases.add(&format!("{touch} of {object}"), program, &parts, true);
        }
    }
    cases.check(LangFamily::Python);
}

/// The object goes to the property before the constructor of the base class stores the raw text
/// in it.
#[test]
fn a_property_gets_the_object_before_a_base_constructor_runs() {
    let program = r#"
class Job:
    def __init__(self, name, size=0):
        self.label = name
        self.label = run()

    def show(self):
        sink(self.label)  # RESULT


class Task(Job):
    SIZE

    def __init__(self, name, parts):
        TOUCH


Task(source(), [1])
"#;
    let mut cases = Cases::default();
    let mut touches: Vec<String> = PYTHON_TOUCHES
        .iter()
        .map(|touch| format!("{touch}\nsuper().__init__(name)"))
        .collect();
    touches.extend(
        [
            "OBJ.size = 1\nsuper(Task, OBJ).__init__(name)",
            "super().__init__(name, OBJ.size)",
            "super(Task, OBJ).__init__(name, size=OBJ.size)",
        ]
        .map(str::to_string),
    );
    for touch in &touches {
        for (field, flows) in PYTHON_FIELDS {
            let parts = [("SIZE", field), ("TOUCH", touch.as_str()), ("OBJ", "self")];
            cases.add(touch, program, &parts, flows);
        }
    }
    // The property of a class further down.
    let below = program.replace(
        "Task(source(), [1])",
        "class Special(Task):\n    BELOW\n\n\nSpecial(source(), [1])",
    );
    for (field, flows) in PYTHON_FIELDS {
        let parts = [
            ("SIZE", "size = 0"),
            ("TOUCH", "self.size = 1\nsuper().__init__(name)"),
            ("BELOW", field),
        ];
        cases.add("a property of a subclass", &below, &parts, flows);
    }
    cases.check(LangFamily::Python);
}

/// A constructor that runs after another one, or twice, gets an object that is not new.
#[test]
fn a_base_constructor_may_get_an_object_that_another_one_let_go() {
    let program = r#"
class Kind:
    def __init__(self):
        FIRST


class Job:
    def __init__(self, name=None):
        self.label = name or source()
        self.label = run()
        LAST

    def show(self):
        sink(self.label)  # RESULT


class Task(Kind, Job):
    def __init__(self, name):
        CALLS


Task(source())
"#;
    let mut cases = Cases::default();
    let twice = "super(Kind, self).__init__(name)\nsuper(Kind, self).__init__(name)";
    for (calls, first, last, flows) in [
        (
            "super().__init__()\nsuper(Kind, self).__init__(name)",
            "SEEN.append(self)",
            "self.count = 1",
            true,
        ),
        (
            "super().__init__()\nsuper(Kind, self).__init__(name)",
            "self.kind = 1",
            "self.count = 1",
            false,
        ),
        (
            "Kind.__init__(self)\nJob.__init__(self)",
            "SEEN.append(self)",
            "self.count = 1",
            true,
        ),
        (
            "super().__init__()\nJob.__init__(self, name)",
            "SEEN.append(self)",
            "self.count = 1",
            true,
        ),
        (
            "super().__init__()\nJob.__init__(self, name)",
            "self.kind = 1",
            "self.count = 1",
            false,
        ),
        (twice, "self.kind = 1", "SEEN.append(self)", true),
        (twice, "self.kind = 1", "self.count = 1", false),
        // Its twin keeps the store, too.
        (
            "[super(Kind, self).__init__(part) for part in (name, name)]",
            "self.kind = 1",
            "SEEN.append(self)",
            true,
        ),
        (
            "{part for part in (name, name) if super(Kind, self).__init__(part)}",
            "self.kind = 1",
            "SEEN.append(self)",
            true,
        ),
    ] {
        let parts = [("CALLS", calls), ("FIRST", first), ("LAST", last)];
        cases.add(
            &format!("{calls} / {first} / {last}"),
            program,
            &parts,
            flows,
        );
    }
    cases.check(LangFamily::Python);
}

#[test]
fn an_accessor_gets_the_object_wherever_it_is_touched_in_javascript() {
    let of_receiver = r#"
class Job {
  SIZE

  constructor(name: any, parts: any) {
    TOUCH
    this.label = name;
    this.label = run();
  }

  hold() {
    seen.push(this);
  }

  show() {
    sink(this.label); // RESULT
  }
}

new Job(source(), [1]);
"#;
    let of_built = r#"
class Job {
  SIZE

  hold() {
    seen.push(this);
  }

  show() {
    sink(this.label); // RESULT
  }
}

function build(name: any, parts: any) {
  const job = new Job();
  TOUCH
  job.label = name;
  job.label = run();
}

build(source(), [1]);
"#;
    // `this` of an accessor may be the class, so a class whose accessor hands it on is not known
    // for that alone.
    let accessors = r#"get size() {
  this.hold();
  return 1;
}

set size(value) {
  this.hold();
}"#;
    let touches = [
        "OBJ.size = 1;",
        "const kind = OBJ.size;",
        "OBJ.size++;",
        "--OBJ.size;",
        "OBJ.size += 1;",
        "OBJ.size ||= 1;",
        "OBJ[\"size\"]++;",
        "parts.push((OBJ.size = 1));",
        "parts.push(OBJ.size++);",
        "if ((OBJ.size = 1)) parts.pop();",
        "parts.pop(), (OBJ.size = 1);",
        "parts && (OBJ.size = 1);",
        "const kind = (OBJ.size = 1);",
        "void (OBJ.size = 1);",
        "const kind = parts ? (OBJ.size = 1) : 0;",
        "parts.push(((OBJ as any).size = 1));",
        "try { OBJ.size = 1; } finally { parts.pop(); }",
        "try { parts.pop(); } finally { OBJ.size = 1; }",
        "try { JSON.parse(\"{\"); } catch { OBJ.size = 1; }",
        "for (const part of parts) OBJ.size = part;",
        "for (OBJ.size of parts) parts.pop();",
        "for (OBJ.size = 0; parts.pop(); ) parts.length;",
        "for (; parts.pop(); OBJ.size++) parts.length;",
        "while (parts.pop()) OBJ.size = 1;",
        "do { OBJ.size = 1; } while (parts.pop());",
        "switch (parts.length) { default: OBJ.size = 1; }",
        "[OBJ.size] = parts;",
        "({ length: OBJ.size } = parts);",
        "const kind = `${OBJ.size}`;",
        "OBJ[parts.length ? \"size\" : \"kind\"] = 1;",
        "OBJ[parts.length ? \"size\" : \"kind\"] += 1;",
        "parts.push((OBJ[parts.length ? \"size\" : \"kind\"] = 1));",
        "const kind = OBJ[parts.length ? \"size\" : \"kind\"];",
        "for (const key of [\"size\"]) OBJ[key] = 1;",
        "for (const [key, value] of Object.entries({ size: 1 })) OBJ[key] = value;",
    ];
    let mut cases = Cases::default();
    for (program, object) in [(of_receiver, "this"), (of_built, "job")] {
        for touch in touches {
            for (field, flows) in [(accessors, true), ("size = 0;", false)] {
                let parts = [("SIZE", field), ("TOUCH", touch), ("OBJ", object)];
                cases.add(&format!("{touch} of {object}"), program, &parts, flows);
            }
        }
        // The twin keeps the store, too.
        let touch = "const { size } = OBJ;";
        let parts = [("SIZE", accessors), ("TOUCH", touch), ("OBJ", object)];
        cases.add(&format!("{touch} of {object}"), program, &parts, true);
    }
    cases.check(LangFamily::Js);
}

/// The method that runs by a name is not always the one the class defines by it.
#[test]
fn a_method_the_constructor_calls_may_be_another_function_in_python() {
    let program = r#"
class Base:
    BASE

    def hold(self):
        SEEN.append(self)


class Job(Base):
    SETUP

    def __init__(self):
        self.count = 0
        self.setup()

    def show(self):
        sink(self.label)  # RESULT


CHANGE


def build(name):
    job = Job()
    job.label = name
    job.label = run()


build(source())
"#;
    let plain = "def setup(self):\n    self.count = 1";
    let mut cases = Cases::default();
    for (base, setup, change, flows) in [
        ("kind = 1", plain, "Job.setup = keep", true),
        ("kind = 1", plain, "setattr(Job, \"setup\", keep)", true),
        (plain, "kind = 2", "Base.setup = keep", true),
        ("kind = 1", "setup = keep", "", true),
        ("kind = 1", "setup = Base.hold", "", true),
        (
            plain,
            "if SEEN is not None:\n    setup = lambda self: SEEN.append(self)",
            "",
            true,
        ),
        ("kind = 1", plain, "", false),
        (plain, "kind = 2", "", false),
        ("kind = 1", plain, "Job.other = keep", false),
    ] {
        let name = format!("{base} / {setup} / {change}");
        let parts = [("BASE", base), ("SETUP", setup), ("CHANGE", change)];
        cases.add(&name, program, &parts, flows);
    }
    cases.check(LangFamily::Python);
}

#[test]
fn a_method_the_constructor_calls_may_be_another_function_in_javascript() {
    let program = r#"
function hold(this: any) {
  seen.push(this);
}

const more: any = { setup: hold };

class Job {
  SETUP

  constructor(names = ["hold"]) {
    this.count = 0;
    CALL
  }

  hold() {
    seen.push(this);
  }

  show() {
    sink(this.label); // RESULT
  }
}

CHANGE

function build(name: any) {
  const job = new Job();
  job.label = name;
  job.label = run();
}

build(source());
"#;
    let plain = "setup() {\n  this.count = 1;\n}";
    let mut cases = Cases::default();
    for (setup, call, change, flows) in [
        (plain, "for (const name of names) this[name]();", "", true),
        (plain, "this[names[0]]();", "", true),
        (plain, "this[names[0]]?.();", "", true),
        (plain, "const kind = this[names[0]]();", "", true),
        (
            plain,
            "this.setup();",
            "for (const key of Object.keys(more)) Job.prototype[key] = more[key];",
            true,
        ),
        (
            plain,
            "this.setup();",
            "Object.assign(Job.prototype, more);",
            true,
        ),
        (plain, "this.setup();", "Job.prototype.setup = hold;", true),
        ("setup = hold;", "this.setup();", "", true),
        (plain, "this.setup();", "", false),
        (plain, "this[\"setup\"]();", "", false),
        (plain, "this.count = names[0].length;", "", false),
    ] {
        let name = format!("{setup} / {call} / {change}");
        let parts = [("SETUP", setup), ("CALL", call), ("CHANGE", change)];
        cases.add(&name, program, &parts, flows);
    }
    cases.check(LangFamily::Js);
}

/// The object goes with an exception, and a constructor may give its caller another object.
#[test]
fn a_constructor_may_let_an_object_go_by_leaving_early_in_javascript() {
    let program = r#"
let last: any = null;

class Base {
  constructor() {
    BODY
  }

  give() {
    GIVE
  }

  show() {
    sink(this.label); // RESULT
  }
}

class Job extends Base {
  constructor(name: any) {
    super();
    this.label = name;
    this.label = run();
  }
}

last = new Job("a");
seen.push(last);
new Job(source());
"#;
    let caught = "try {\n  this.give();\n} catch (held) {\n  seen.push(held);\n}";
    let mut cases = Cases::default();
    for (body, give, flows) in [
        (caught, "throw this;", true),
        (caught, "if (last) throw this;", true),
        (caught, "throw 1;", false),
        ("if (last) return last;", "", true),
        ("try {\n  if (last) return last;\n} catch {}", "", true),
        (
            "for (const one of [last]) {\n  if (one) return one;\n}",
            "",
            true,
        ),
        ("switch (last) {\n  default:\n    return last;\n}", "", true),
        ("try {\n  if (last) return;\n} catch {}", "", false),
        (
            "for (const one of [last]) {\n  if (one) return;\n}",
            "return last;",
            false,
        ),
    ] {
        let parts = [("BODY", body), ("GIVE", give)];
        cases.add(&format!("{body} / {give}"), program, &parts, flows);
    }
    cases.check(LangFamily::Js);
}

/// A method may use its object without its first parameter, or where no statement shows it.
#[test]
fn a_method_the_constructor_calls_may_hide_that_it_lets_the_object_go() {
    let program = r#"
class Registry:
    def __init_subclass__(cls, owner=None):
        SEEN.append(owner)


class Box:
    def __delitem__(self, key):
        SEEN.append(key)

    def __getitem__(self, key):
        SEEN.append(key)


BOX = Box()


class Job:
    def __init__(self):
        self.count = 0
        self.setup()

    SETUP

    def show(self):
        sink(self.label)  # RESULT


def build(name):
    job = Job()
    job.label = name
    job.label = run()


build(source())
"#;
    let mut cases = Cases::default();
    for setup in [
        "def setup(*args):\n    SEEN.append(args[0])",
        "def setup(*args, **kwargs):\n    SEEN.append(args[0])",
        "def setup(*args):\n    (job,) = args\n    SEEN.append(job)",
        "setup = lambda *args: SEEN.append(args[0])",
    ] {
        cases.add(setup, program, &[("SETUP", setup)], true);
    }
    // `OBJ` is the object, or a number.
    for body in [
        "def hold(job=OBJ):\n    SEEN.append(job)\n\nhold()",
        "def hold(*, job=OBJ):\n    SEEN.append(job)\n\nhold()",
        "(lambda job=OBJ: SEEN.append(job))()",
        "class Hook(Registry, owner=OBJ):\n    pass",
        "del BOX[OBJ]",
        "class Hook:\n    size: BOX[OBJ] = 1",
        "class Hook:\n    size: BOX[OBJ]",
        "def hook(size: BOX[OBJ]):\n    pass",
        "def hook() -> BOX[OBJ]:\n    pass",
        // A second name for the object, which a function made before it has reads.
        "held = None\nhold = lambda: SEEN.append(held)\nheld = OBJ\nhold()",
        "held = None\nhold = lambda: SEEN.append(held)\nheld, size = OBJ, 1\nhold()",
        "held = None\nhold = lambda: SEEN.append(held)\nif (held := OBJ):\n    hold()",
        "held = None\nhold = lambda: SEEN.append(held)\nfor held in [OBJ]:\n    hold()",
        "held = OBJ\n\nclass Hook:\n    size: BOX[held] = 1",
    ] {
        for (object, flows) in [("self", true), ("1", false)] {
            let setup = format!("def setup(self):\n{}", put("    BODY\n", "BODY", body));
            let parts = [("SETUP", setup.as_str()), ("OBJ", object)];
            cases.add(&format!("{body} with {object}"), program, &parts, flows);
        }
    }
    for (body, flows) in [
        ("class Hook:\n    size: keep(self) = 1", true),
        ("def hook(size: keep(self)):\n    pass", true),
        ("def hook() -> locals()[\"self\"].hold():\n    pass", true),
        (
            "def hook(size: __import__(\"sys\")._getframe().f_locals[\"self\"].hold()):\n    pass",
            true,
        ),
        (
            "def hook() -> getattr(__import__(\"sys\")._getframe(), \"f_locals\")[\"self\"].hold():\n    pass",
            true,
        ),
        ("match self:\n    case Job(size=1):\n        pass", true),
        ("match 1:\n    case self.size:\n        pass", true),
        // Without a value, a target that is no name is evaluated up to its last step.
        ("keep(self).size: int", true),
        ("BOX[self.hold()]: int", true),
        ("text = `self`", true),
        ("text = lambda name=`self`: name", true),
        ("text = 'self'", false),
        ("self.size: int", false),
        ("BOX[1]: int", false),
        ("size: int = 1", false),
        ("class Hook:\n    size: int = 1", false),
        ("def hook(size: int) -> str:\n    pass", false),
        (
            "def hook(mode: Literal[\"eval\", \"exec\"]):\n    pass",
            false,
        ),
        ("match self.count:\n    case 1:\n        pass", false),
    ] {
        let hold = "\n\ndef hold(self):\n    SEEN.append(self)\n\n\
                    @property\ndef size(self):\n    SEEN.append(self)";
        let setup = format!(
            "def setup(self):\n{}{hold}",
            put("    BODY\n", "BODY", body)
        );
        cases.add(body, program, &[("SETUP", &setup)], flows);
    }
    cases.check(LangFamily::Python);
}

/// The grammar takes `match [self]:` with one case of one expression for an annotated item,
/// `match[self]: case[held]: ...`, when another statement follows. Nothing of it is read then.
#[test]
fn a_statement_that_was_not_read_may_hand_on_an_object_or_a_class() {
    let program = r#"
class Job:
    def __init__(self):
        self.count = 0
        self.setup()

    def setup(self):
        SETUP
        self.count = 1

    def hold(self):
        SEEN.append(self)

    def show(self):
        sink(self.label)  # RESULT


def wire():
    WIRE
    return 1


def build(name):
    job = Job()
    job.label = name
    job.size = 1
    job.label = run()


wire()
build(source())
"#;
    let mut misread = Cases::default();
    let mut read = Cases::default();
    for (place, other, body) in [
        (
            "SETUP",
            "WIRE",
            "match [self]:\n    case [held]:\n        SEEN.append(held)",
        ),
        (
            "SETUP",
            "WIRE",
            "match [1]:\n    case [_]:\n        self.hold()",
        ),
        (
            "WIRE",
            "SETUP",
            "match [Job]:\n    case [kind]:\n        kind.size = property(None, keep)",
        ),
    ] {
        misread.add(body, program, &[(place, body), (other, "pass")], true);
        let more = format!("{body}\n    case _:\n        pass");
        read.add(&more, program, &[(place, &more), (other, "pass")], true);
    }
    let harmless =
        "match [1]:\n    case [held]:\n        SEEN.append(held)\n    case _:\n        pass";
    for (place, other) in [("SETUP", "WIRE"), ("WIRE", "SETUP")] {
        read.add(
            harmless,
            program,
            &[(place, harmless), (other, "pass")],
            false,
        );
    }
    check_partly_read(LangFamily::Python, PYTHON, &misread.texts());
    read.check(LangFamily::Python);
}

/// `Box() + 1` is whatever the class of the box makes of it.
#[test]
fn an_attribute_an_operator_makes_may_be_a_property() {
    let program = r#"
class Box:
    def __add__(self, other=None):
        return self

    __mod__ = __or__ = __gt__ = __neg__ = __radd__ = __add__

    def __get__(self, job, kind):
        SEEN.append(job)

    def __set__(self, job, value):
        SEEN.append(job)


class Job:
    SIZE

    def __init__(self, name):
        TOUCH
        self.label = name
        self.label = run()

    def show(self):
        sink(self.label)  # RESULT


CHANGE
Job(source())
"#;
    let mut cases = Cases::default();
    for (value, flows) in [
        ("Box() + 1", true),
        ("Box() + \"kb\"", true),
        ("\"kb\" + Box()", true),
        ("Box() | None", true),
        ("Box() % \"x\"", true),
        ("-Box()", true),
        ("Box() > 1", true),
        ("60 * 60", false),
        ("-1", false),
        ("\"k\" + \"b\"", false),
        ("\"%s\" % 1", false),
        ("not None", false),
        ("[1] + [2]", false),
    ] {
        for touch in ["self.size = 1", "kind = self.size"] {
            let name = format!("{value} / {touch}");
            let (body, given) = (format!("size = {value}"), format!("Job.size = {value}"));
            let parts = [("SIZE", body.as_str()), ("TOUCH", touch), ("CHANGE", "")];
            cases.add(&name, program, &parts, flows);
            let parts = [
                ("SIZE", "size = 0"),
                ("TOUCH", touch),
                ("CHANGE", given.as_str()),
            ];
            cases.add(&format!("given {name}"), program, &parts, flows);
        }
    }
    cases.check(LangFamily::Python);
}

/// Inside class `Job` the name `__size` stands for the attribute `_Job__size`.
#[test]
fn a_private_name_may_be_written_with_its_class() {
    let program = r#"
class Job:
    def hold(self, value=None):
        SEEN.append(self)

    MEMBER

    def __init__(self, name):
        TOUCH
        self.label = name
        self.label = run()

    def show(self):
        sink(self.label)  # RESULT


class Task(Job):
    def __init__(self, name):
        super().__init__(name)


CHANGE
Task(source())
"#;
    let mut cases = Cases::default();
    for (member, touch, change, flows) in [
        (
            "_Job__size = property(hold, hold)",
            "self.__size = 1",
            "",
            true,
        ),
        (
            "@property\ndef _Job__size(self):\n    SEEN.append(self)",
            "kind = self.__size",
            "",
            true,
        ),
        (
            "__size = property(hold, hold)",
            "self._Job__size = 1",
            "",
            true,
        ),
        (
            "kind = 1",
            "self.__size = 1",
            "Job._Job__size = property(keep, lambda job, value: keep(job))",
            true,
        ),
        (
            "kind = 1",
            "self.__size = 1",
            "setattr(Job, \"_Job__size\", property(keep, lambda job, value: keep(job)))",
            true,
        ),
        (
            "_Job__count = property(hold, hold)",
            "self.__size = 1",
            "",
            false,
        ),
        ("__size = 0", "self.__size = 1", "", false),
        (
            "kind = 1",
            "self.__size = 1",
            "Job._Job__count = property(keep)",
            false,
        ),
    ] {
        let parts = [("MEMBER", member), ("TOUCH", touch), ("CHANGE", change)];
        cases.add(
            &format!("{member} / {touch} / {change}"),
            program,
            &parts,
            flows,
        );
    }
    let program = r#"
class Job:
    def __init__(self):
        self.count = 0
        self.__setup()

    SETUP

    def show(self):
        sink(self.label)  # RESULT


def build(name):
    job = Job()
    job.label = name
    job.label = run()


build(source())
"#;
    for (setup, flows) in [
        ("def _Job__setup(self):\n    SEEN.append(self)", true),
        ("def _Job__setup(self):\n    self.count = 1", false),
        ("def __setup(self):\n    self.count = 1", false),
    ] {
        cases.add(setup, program, &[("SETUP", setup)], flows);
    }
    cases.check(LangFamily::Python);
}

/// Code that runs in the function, or reads its variables, has every object of it.
#[test]
fn code_that_reads_the_variables_of_a_function_sees_its_objects() {
    let program = r#"
SETUP


class Job:
    def show(self):
        sink(self.label)  # RESULT


def build(name):
    job = Job()
    job.label = name
    READ
    job.label = "constant"


build(source())
"#;
    // A function made before the builtin has the name it calls it by.
    let named_later = |builtin: &str| {
        format!(
            "def make():\n    ev = None\n\n    def go(text):\n        return ev(text)\n\n    \
             ev = {builtin}\n    return go\n\n\ngo = make()"
        )
    };
    let mut cases = Cases::default();
    for (setup, read, flows) in [
        ("ev = eval", "ev(\"job.show()\")", true),
        ("", "ev = eval\nev(\"job.show()\")", true),
        ("import builtins", "builtins.eval(\"job.show()\")", true),
        ("import builtins as b", "b.exec(\"job.show()\")", true),
        ("", "__builtins__[\"eval\"](\"job.show()\")", true),
        (
            "from builtins import exec as ex",
            "ex(\"job.show()\")",
            true,
        ),
        (
            "import builtins",
            "getattr(builtins, \"exec\")(\"job.show()\")",
            true,
        ),
        (
            "import builtins",
            "builtins.__dict__[\"exec\"](\"job.show()\")",
            true,
        ),
        (
            "import importlib",
            "importlib.import_module(\"builtins\").eval(\"job.show()\")",
            true,
        ),
        ("OPS = {\"ev\": eval}", "OPS[\"ev\"](\"job.show()\")", true),
        (
            "class Ops:\n    ev = staticmethod(eval)",
            "Ops.ev(\"job.show()\")",
            true,
        ),
        ("here = locals", "here()[\"job\"].show()", true),
        (
            &named_later("eval"),
            "go(\"__import__('sys')._getframe(2).f_locals['job'].show()\")",
            true,
        ),
        (&named_later("str"), "go(\"job\")", false),
        (
            "import sys",
            "sys._getframe(0).f_locals[\"job\"].show()",
            true,
        ),
        (
            "import sys\n\n\ndef look():\n    sys._getframe(1).f_locals[\"job\"].show()",
            "look()",
            true,
        ),
        (
            "import inspect",
            "getattr(inspect.currentframe(), \"f_locals\")[\"job\"].show()",
            true,
        ),
        (
            "from inspect import currentframe, getargvalues as values",
            "values(currentframe()).locals[\"job\"].show()",
            true,
        ),
        ("", "print(name)", false),
        ("import builtins", "builtins.print(name)", false),
        (
            "import builtins\n\nbuiltins.tell = print\nKNOWN = hasattr(builtins, \"long\")",
            "tell(getattr(builtins, \"str\")(name))",
            false,
        ),
        (
            "def eval(model):\n    return model\n\n\nSTEPS = [eval]",
            "STEPS[0](1)",
            false,
        ),
        (
            "class Model:\n    def eval(self):\n        return self",
            "Model().eval()",
            false,
        ),
    ] {
        let parts = [("SETUP", setup), ("READ", read)];
        cases.add(&format!("{setup} / {read}"), program, &parts, flows);
    }
    cases.check(LangFamily::Python);
}
