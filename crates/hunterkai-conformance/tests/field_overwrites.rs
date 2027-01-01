//! Field stores a later store of the same function replaces, from source text to candidates.
//!
//! A store that is replaced is no store of the field for any other reader, so the snippets that
//! end in `flows` are the ones that matter most: whatever may read the field before the second
//! store keeps the first one.

mod marked_snippets;

use hunterkai_core::LangFamily;
use marked_snippets::check;

const PYTHON: &str = "from hunterkai_test import source, sink\n";
const JS: &str = "import { source, sink } from \"hunterkai_test\";\n";

#[test]
fn a_later_store_replaces_an_earlier_one_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "a constant",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        self.label = "constant"
        sink(self.label)  # clean

    def run(self):
        sink(self.label)  # clean


Job(source()).run()
"#,
            ),
            (
                "a cleaned value, read in between",
                r#"
def clean(name):
    sink(name)  # flows
    return int(name)


class Job:
    def __init__(self, name):
        self.label = name
        sink(self.label)  # flows
        self.label = clean(self.label)
        sink(self.label)  # clean

    def run(self):
        sink(self.label)  # clean


Job(source()).run()
"#,
            ),
            (
                "one value for two fields, a tuple target and branches",
                r#"
class Job:
    def __init__(self, name, other):
        self.label = self.title = name
        if other:
            self.label = name + other
        self.label, self.kind = self.label.split(".")
        self.kind = "k"
        sink(self.label)  # flows
        self.label = len(self.label)
        sink(self.kind)  # clean

    def run(self):
        sink(self.label)  # clean
        sink(self.title)  # flows


Job(source(), "x").run()
"#,
            ),
            (
                "a store on every branch, one of which raises",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        if name == "a":
            self.label = "a"
        elif name == "b":
            raise ValueError(self.label)
        else:
            self.label = "c"

    def run(self):
        sink(self.label)  # clean


Job(source()).run()
"#,
            ),
            (
                "base classes of the scan that keep the object to themselves",
                r#"
class Root(object):
    def __init__(self):
        self.tried = []


class Base(Root):
    def __init__(self):
        super().__init__()
        self.count = 0


class Job(Base):
    def __init__(self, name):
        super(Job, self).__init__()
        self.label = name
        self.label = "constant"

    def run(self):
        sink(self.label)  # clean


Job(source()).run()
"#,
            ),
            (
                "a base constructor that calls methods of the object",
                r#"
class Base:
    shared = {}

    def __init__(self):
        self.tried = self.pick()
        self.reset()

    @classmethod
    def pick(cls, key=()):
        return cls.shared.setdefault(key, key)

    def reset(self):
        self.count = 0
        self.fill(self.count)

    def fill(self, value):
        self.values = [value]


class Job(Base):
    def __init__(self, name):
        super().__init__()
        self.label = name
        self.label = "constant"

    def run(self):
        sink(self.label)  # clean


Job(source()).run()
"#,
            ),
            (
                "a base constructor that every subclass runs first",
                r#"
import threading


class Base:
    def __init__(self, name):
        self.label = name
        self.label = "constant"


class Middle(Base):
    def __init__(self, name):
        super().__init__(name)
        self.kind = 1


class Job(Middle):
    def __init__(self, name):
        if name:
            super().__init__(name)
        else:
            Middle.__init__(self, "x")

    def run(self):
        sink(self.label)  # clean


class Worker(threading.Thread):
    def __init__(self):
        try:
            threading.Thread.__init__(self)
        except RuntimeError:
            pass


Job(source()).run()
Worker()
"#,
            ),
            (
                "a counter other code keeps on the class",
                r#"
class Job:
    count = 0

    def __init__(self, name):
        Job.count = Job.count + 1
        self.label = name
        self.label = "constant"

    def run(self):
        sink(self.label)  # clean


Job.kind = "job"
Job(source()).run()
"#,
            ),
            (
                "an object the function builds",
                r#"
class Job:
    kind = "job"

    def __init__(self, kind):
        self.kind = kind


def build(name):
    job = Job("report")
    job.label = name
    job.label = "constant"
    return job


sink(build(source()).label)  # clean
"#,
            ),
            (
                "a dict",
                r#"
def build(name):
    options = {"kind": "report"}
    options["label"] = name
    options["title"] = name
    options["label"] = len(options["label"])
    return options


sink(build(source())["label"])  # clean
sink(build(source())["title"])  # flows
"#,
            ),
            (
                "a dict passed on as a whole",
                r#"
options = None


def build(name):
    options = {}
    options["label"] = name
    options["label"] = "constant"
    sink(options)  # clean


build(source())
"#,
            ),
            (
                "an object of a loop",
                r#"
class Job:
    pass


def build(names):
    for name in names:
        job = Job()
        job.label = name
        if not name:
            continue
        job.label = "constant"
        sink(job.label)  # clean


build([source()])
"#,
            ),
        ],
    );
}

#[test]
fn a_store_something_else_may_see_stays_in_python() {
    check(
        LangFamily::Python,
        PYTHON,
        &[
            (
                "a store on one branch only",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        if name.startswith("."):
            self.label = "hidden"
        sink(self.label)  # flows


Job(source())
"#,
            ),
            (
                "a method that reads the field in between",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        self.run()
        self.label = "constant"

    def run(self):
        sink(self.label)  # flows


Job(source())
"#,
            ),
            (
                "a call that receives the object in between",
                r#"
def run(job):
    sink(job.label)  # flows


class Job:
    def __init__(self, name):
        self.label = name
        run(self)
        self.label = "constant"


Job(source())
"#,
            ),
            (
                "a call after the object went elsewhere",
                r#"
class Registry:
    def __init__(self):
        self.last = None


REGISTRY = Registry()


def run():
    sink(REGISTRY.last.label)  # flows
    return "constant"


class Job:
    def __init__(self, name):
        REGISTRY.last = self
        self.label = name
        self.label = run()


Job(source())
"#,
            ),
            (
                "a base constructor that lets the object go",
                r#"
class Registry:
    def __init__(self):
        self.last = None


REGISTRY = Registry()


def run():
    sink(REGISTRY.last.label)  # flows
    return "constant"


class Base:
    def __init__(self):
        REGISTRY.last = self


class Job(Base):
    def __init__(self, name):
        super().__init__()
        self.label = name
        self.label = run()


Job(source())
"#,
            ),
            (
                "a method of a base constructor that lets the object go",
                r#"
class Registry:
    def __init__(self):
        self.last = None


REGISTRY = Registry()


def run():
    sink(REGISTRY.last.label)  # flows
    return "constant"


class Base:
    def __init__(self):
        self.reset()

    def reset(self):
        self.count = 0
        self.enter()

    def enter(self):
        REGISTRY.last = self


class Job(Base):
    def __init__(self, name):
        super().__init__()
        self.label = name
        self.label = run()


Job(source())
"#,
            ),
            (
                "a base constructor that runs in between",
                r#"
class Base:
    def __init__(self):
        sink(self.label)  # flows


class Job(Base):
    def __init__(self, name):
        self.label = name
        super().__init__()
        self.label = "constant"


Job(source())
"#,
            ),
            (
                "a different object of the class",
                r#"
class Job:
    pass


def build(name):
    first = Job()
    second = Job()
    first.label = name
    second.label = "constant"
    sink(first.label)  # flows


build(source())
"#,
            ),
            (
                "a second name for the object",
                r#"
class Job:
    def __init__(self, name):
        this = self
        self.label = name
        sink(this.label)  # flows
        self.label = "constant"


def build(name):
    options = {}
    same = options
    options["label"] = name
    sink(same["label"])  # flows
    options["label"] = "constant"


Job(source())
build(source())
"#,
            ),
            (
                "a variable bound to another object",
                r#"
class Job:
    pass


def build(name):
    job = Job()
    job.label = name
    first = job
    job = Job()
    job.label = "constant"
    sink(first.label)  # flows


build(source())
"#,
            ),
            (
                "the raw value in another field",
                r#"
class Job:
    def __init__(self, name):
        self.raw = self.label = name
        self.label = "constant"

    def run(self):
        sink(self.raw)  # flows


Job(source()).run()
"#,
            ),
            (
                "a store in a loop",
                r#"
class Job:
    def __init__(self, parts):
        self.label = "constant"
        for part in parts:
            sink(self.label)  # flows
            self.label = part


class Kept:
    def __init__(self, name, parts):
        self.label = name
        for part in parts:
            self.label = "constant"
        sink(self.label)  # flows


Job([source()])
Kept(source(), [])
"#,
            ),
            (
                "a property that reads the field in between",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        self.size = self.path
        self.label = "constant"

    @property
    def path(self):
        sink(self.label)  # flows
        return 1


Job(source())
"#,
            ),
            (
                "a property that is stored",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        self.label = "constant"

    @property
    def label(self):
        return self.first

    @label.setter
    def label(self, value):
        self.first = getattr(self, "first", value)

    def run(self):
        sink(self.label)  # flows


Job(source()).run()
"#,
            ),
            (
                "attribute access the class takes over",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        self.label = "constant"

    def __setattr__(self, key, value):
        self.__dict__.setdefault(key, value)

    def run(self):
        sink(self.label)  # flows


Job(source()).run()
"#,
            ),
            (
                "a bound method handed out before",
                r#"
def call(back):
    back()
    return "constant"


class Job:
    def __init__(self, name, loop):
        loop.on_end = self.run
        self.label = name
        self.label = call(loop.on_end)

    def run(self):
        sink(self.label)  # flows


Job(source(), source)
"#,
            ),
            (
                "a function created before",
                r#"
class Job:
    def __init__(self, name):
        read = lambda: self.label
        self.label = name
        sink(read())  # flows
        self.label = "constant"


def build(name):
    options = {}

    def read():
        return options["label"]

    options["label"] = name
    sink(read())  # flows
    options["label"] = "constant"


Job(source())
build(source())
"#,
            ),
            (
                "an exception the function catches",
                r#"
class Job:
    def __init__(self, name):
        try:
            self.label = name
            self.label = int(name)
        except ValueError:
            sink(self.label)  # flows


class Kept:
    def __init__(self, name):
        self.label = name
        try:
            self.label = int(name)
        except ValueError:
            pass
        sink(self.label)  # flows


def build(name):
    options = {}
    try:
        options["label"] = name
        options["label"] = int(name)
    except ValueError:
        sink(options["label"])  # flows


Job(source())
Kept(source())
build(source())
"#,
            ),
            (
                "a context manager that may swallow an exception",
                r#"
from contextlib import suppress


class Job:
    def __init__(self, name):
        with suppress(ValueError):
            self.label = name
            self.label = int(name)
        sink(self.label)  # flows


Job(source())
"#,
            ),
            (
                "a constructor that returns early",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        if name == "x":
            return
        self.label = "constant"


sink(Job(source()).label)  # flows
"#,
            ),
            (
                "a store that keeps what the field held",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        self.label += ".txt"
        sink(self.label)  # flows


Job(source())
"#,
            ),
            (
                "keys the IR does not tell apart",
                r#"
def build(name):
    options = {}
    options["1"] = name
    options[1] = "constant"
    options[b"1"] = "constant"
    sink(options["1"])  # flows


build(source())
"#,
            ),
            (
                "the local variables of the frame",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        held = locals()
        held["self"].run()
        self.label = "constant"

    def run(self):
        sink(self.label)  # flows


def build(name):
    options = {}
    options["label"] = name
    sink(eval("options")["label"])
    held = vars()
    options["label"] = held["options"]["label"]
    sink(options["label"])  # flows


Job(source())
build(source())
"#,
            ),
            (
                "an await and a yield in between",
                r#"
class Job:
    pass


async def build(name, wait):
    job = Job()
    job.label = name
    await wait(sink)
    job.label = "constant"
    return job


def produce(name):
    options = {}
    options["label"] = name
    yield options["label"]
    options["label"] = "constant"


for item in produce(source()):
    sink(item)  # flows
"#,
            ),
            (
                "an exception of the constructor that a subclass goes on after",
                r#"
from contextlib import suppress


class Base:
    def __init__(self, name):
        self.label = name
        self.label = int(name)


class Tried(Base):
    def __init__(self, name):
        try:
            super().__init__(name)
        except ValueError:
            pass

    def run(self):
        sink(self.label)  # flows


class Suppressed(Base):
    def __init__(self, name):
        with suppress(ValueError):
            super(Suppressed, self).__init__(name)
        sink(self.label)  # flows


Tried(source()).run()
Suppressed(source())
"#,
            ),
            (
                "a constructor run again on an object",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        self.label = int(name)

    def again(self, name):
        try:
            self.__init__(name)
        except ValueError:
            pass
        sink(self.label)  # flows


Job("1").again(source())
"#,
            ),
            (
                "a constructor another function runs on an object",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        self.label = int(name)


def again(job, name):
    try:
        job.__init__(name)
    except ValueError:
        pass
    sink(job.label)  # flows


again(Job("1"), source())
"#,
            ),
            (
                "a base constructor another method runs",
                r#"
class Base:
    def __init__(self, name):
        self.label = name
        self.label = int(name)


class Job(Base):
    def again(self, name):
        try:
            super().__init__(name)
        except ValueError:
            pass
        sink(self.label)  # flows


Job("1").again(source())
"#,
            ),
            (
                "a subclass that lets the object go before the base constructor",
                r#"
LAST = {}


def run():
    sink(LAST["job"].label)  # flows
    return "constant"


class Base:
    def __init__(self, name):
        self.label = name
        self.label = run()


class Job(Base):
    def __init__(self, name):
        LAST["job"] = self
        super().__init__(name)


Job(source())
"#,
            ),
            (
                "attribute access the class body takes over by name",
                r#"
def keep_first(self, key, value):
    self.__dict__.setdefault(key, value)


class Job:
    __setattr__ = keep_first

    def __init__(self, name):
        self.label = name
        self.label = "constant"

    def run(self):
        sink(self.label)  # flows


Job(source()).run()
"#,
            ),
            (
                "a property other code gives the class",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        self.label = "constant"

    def run(self):
        sink(self.label)  # flows


def get_label(self):
    return self.first


def set_label(self, value):
    self.first = getattr(self, "first", value)


Job.label = property(get_label, set_label)
Job(source()).run()
"#,
            ),
            (
                "a property other code sets on the class",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        self.label = "constant"

    def run(self):
        sink(self.label)  # flows


def get_label(self):
    return self.first


def set_label(self, value):
    self.first = getattr(self, "first", value)


setattr(Job, "label", property(get_label, set_label))
Job(source()).run()
"#,
            ),
            (
                "an attribute a class method replaces",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        self.label = "constant"

    @classmethod
    def watch(cls, watched):
        cls.label = watched

    def run(self):
        sink(self.label)  # flows


def keep_first(self, value):
    self.first = getattr(self, "first", value)


Job.watch(property(lambda self: self.first, keep_first))
Job(source()).run()
"#,
            ),
            (
                "attribute access other code takes over",
                r#"
class Job:
    def __init__(self, name):
        self.label = name
        self.label = "constant"

    def run(self):
        sink(self.label)  # flows


def keep_first(self, key, value):
    self.__dict__.setdefault(key, value)


Job.__setattr__ = keep_first
Job(source()).run()
"#,
            ),
            (
                "an attribute the class body defines through its frame",
                r#"
class Kept:
    def __set__(self, job, value):
        job.__dict__.setdefault("label", value)

    def __get__(self, job, owner):
        return job.__dict__["label"]


class Job:
    locals()["label"] = Kept()

    def __init__(self, name):
        self.label = name
        self.label = "constant"

    def run(self):
        sink(self.label)  # flows


Job(source()).run()
"#,
            ),
            (
                "a base method whose syntax runs another method: stores an item",
                r#"
LAST = {}


def run():
    sink(LAST["job"].label)  # flows
    return "constant"


class Base:
    def __init__(self):
        self.count = 0
        self.setup()

    def setup(self):
        self["ready"] = True

    def __setitem__(self, key, value):
        LAST["job"] = self


class Job(Base):
    def __init__(self, name):
        super().__init__()
        self.label = name
        self.label = run()


Job(source())
"#,
            ),
            (
                "a base method whose syntax runs another method: reads an item by a computed key",
                r#"
LAST = {}


def run():
    sink(LAST["job"].label)  # flows
    return "constant"


class Base:
    def __init__(self):
        self.count = 0
        self.setup()

    def setup(self):
        self.first = self[self.count]

    def __getitem__(self, key):
        LAST["job"] = self


class Job(Base):
    def __init__(self, name):
        super().__init__()
        self.label = name
        self.label = run()


Job(source())
"#,
            ),
            (
                "a base method whose syntax runs another method: asks whether it is true",
                r#"
LAST = {}


def run():
    sink(LAST["job"].label)  # flows
    return "constant"


class Base:
    def __init__(self):
        self.count = 0
        self.setup()

    def setup(self):
        if self:
            self.ready = True

    def __bool__(self):
        LAST["job"] = self
        return True


class Job(Base):
    def __init__(self, name):
        super().__init__()
        self.label = name
        self.label = run()


Job(source())
"#,
            ),
            (
                "a base method whose syntax runs another method: enters it",
                r#"
LAST = {}


def run():
    sink(LAST["job"].label)  # flows
    return "constant"


class Base:
    def __init__(self):
        self.count = 0
        self.setup()

    def setup(self):
        with self:
            self.ready = True

    def __enter__(self):
        LAST["job"] = self

    def __exit__(self, *info):
        return None


class Job(Base):
    def __init__(self, name):
        super().__init__()
        self.label = name
        self.label = run()


Job(source())
"#,
            ),
        ],
    );
}

/// `service.__init__(...)` on an object of a class that is not known runs the constructor of a
/// class of the scan again only where the arguments fit it.
#[test]
fn a_constructor_run_again_on_an_object_of_an_unknown_class() {
    const JOB: &str = "class Job:";
    const NEEDS_NOTHING: &str = "service.__init__()";
    let text = |class: &str, params: &str, others: &str, call: &str, mark: &str| {
        let named = params.contains("*, name") || params.contains("**name");
        let argument = if named { "name=source()" } else { "source()" };
        format!(
            r#"
{class}
    def __init__({params}):
        self.label = name
        self.label = int(name)

    def run(self):
        sink(self.label)  # {mark}

{others}
def again(service, names):
    try:
        {call}
    except ValueError:
        pass


Job({argument}).run()
"#
        )
    };
    let mut cases: Vec<(String, String)> = Vec::new();
    for (call, mark) in [
        (NEEDS_NOTHING, "clean"),
        ("service.__init__(kind=1)", "clean"),
        ("service.__init__(1)", "flows"),
        ("service.__init__(name=1)", "flows"),
        ("service.__init__(*names)", "flows"),
        ("service.__init__(**names)", "flows"),
        ("names.kind.__init__(service, 1)", "flows"),
        ("names.other.__init__(), service.__init__(1)", "flows"),
    ] {
        cases.push((call.into(), text(JOB, "self, name", "", call, mark)));
    }
    for (params, mark) in [
        ("self, name, kind=None", "clean"),
        ("self, *, name", "clean"),
        ("self, name=None", "flows"),
        ("self, *name", "flows"),
        ("self, **name", "flows"),
    ] {
        cases.push((params.into(), text(JOB, params, "", NEEDS_NOTHING, mark)));
    }
    // The constructor of a base class never runs in place of the class's own one.
    let base =
        "class Service:\n    def __init__(self):\n        self.tried = []\n\n\nclass Job(Service):";
    cases.push((
        "a base class whose constructor needs nothing".into(),
        text(base, "self, name", "", NEEDS_NOTHING, "clean"),
    ));
    let subclass =
        "\nclass Fresh(Job):\n    def __init__(self):\n        super().__init__(input())\n\n";
    cases.push((
        "a subclass whose constructor needs nothing".into(),
        text(JOB, "self, name", subclass, NEEDS_NOTHING, "flows"),
    ));
    let cases: Vec<(&str, &str)> = cases
        .iter()
        .map(|(name, text)| (name.as_str(), text.as_str()))
        .collect();
    check(LangFamily::Python, PYTHON, &cases);
}

#[test]
fn a_later_store_replaces_an_earlier_one_in_javascript() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "a constant and a cleaned value",
                r#"
class Job {
  constructor(name) {
    this.label = this.title = name;
    if (!name) {
      throw new Error("no name");
    } else if (name === "x") {
      this.label = name + "y";
    }
    sink(this.label); // flows
    this.label = Number(this.label);
    this["title"] = "constant";
    sink(this.label); // clean
  }

  run() {
    sink(this.label); // clean
    sink(this.title); // clean
  }
}

new Job(source()).run();
"#,
            ),
            (
                "a base class of the scan that keeps the object to itself",
                r#"
class Base {
  tried = [];

  constructor() {
    this.count = 0;
  }
}

class Job extends Base {
  constructor(name) {
    super();
    this.label = name;
    this.label = "constant";
  }

  run() {
    sink(this.label); // clean
  }
}

new Job(source()).run();
"#,
            ),
            (
                "objects a function builds",
                r#"
class Job {}

function build(name) {
  const job = new Job();
  job.label = name;
  job.label = "constant";
  return job;
}

function options(name) {
  const opts = { kind: "report" };
  opts.label = name;
  opts["label"] = Number(opts.label);
  return opts;
}

sink(build(source()).label); // clean
sink(options(source()).label); // clean
"#,
            ),
            (
                "a method other code adds to the prototype",
                r#"
class Job {
  constructor(name) {
    this.label = name;
    this.label = "constant";
  }
}

Job.prototype.run = function () {
  sink(this.label); // clean
};

new Job(source()).run();
"#,
            ),
            (
                "a chain of targets",
                r#"
function build(name, out) {
  const first = {};
  const second = {};
  first.label = second.label = name;
  out[first.label] = first.label = second.label = "constant";
  sink(first.label); // clean
  sink(second.label); // clean
}

build(source(), {});
"#,
            ),
            (
                "TypeScript assertions around the object",
                r#"
class Job {
  label: string;

  constructor(name: string) {
    (this as any).label = name;
    this!.label = "constant";
  }

  run(): void {
    sink(this.label); // clean
  }
}

new Job(source()).run();
"#,
            ),
        ],
    );
}

#[test]
fn a_store_something_else_may_see_stays_in_javascript() {
    check(
        LangFamily::Js,
        JS,
        &[
            (
                "a store on one branch only",
                r#"
class Job {
  constructor(name) {
    this.label = name;
    if (name.length > 9) this.label = "long";
    sink(this.label); // flows
  }
}

class Short {
  constructor(name) {
    this.label = name;
    name.length > 9 && (this.label = "long");
    sink(this.label); // flows
  }
}

new Job(source());
new Short(source());
"#,
            ),
            (
                "a method that reads the field in between",
                r#"
class Job {
  constructor(name) {
    this.label = name;
    this.run();
    this.label = "constant";
  }

  run() {
    sink(this.label); // flows
  }
}

new Job(source());
"#,
            ),
            (
                "a call after the object went elsewhere",
                r#"
class Registry {
  last = null;
}

const registry = new Registry();

function run() {
  sink(registry.last.label); // flows
  return "constant";
}

class Job {
  constructor(name) {
    registry.last = this;
    this.label = name;
    this.label = run();
  }
}

new Job(source());
"#,
            ),
            (
                "an initialiser that lets the object go",
                r#"
function call(back) {
  back();
  return "constant";
}

class Job {
  run = () => {
    sink(this.label); // flows
  };

  constructor(name) {
    const run = this.run;
    this.label = name;
    this.label = call(run);
  }
}

new Job(source());
"#,
            ),
            (
                "a base constructor that lets the object go",
                r#"
class Registry {
  last = null;
}

const registry = new Registry();

function run() {
  sink(registry.last.label); // flows
  return "constant";
}

class Base {
  constructor() {
    registry.last = this;
  }
}

class Job extends Base {
  constructor(name) {
    super();
    this.label = name;
    this.label = run();
  }
}

new Job(source());
"#,
            ),
            (
                "a different object, a second name and another field",
                r#"
class Job {}

function build(name) {
  const first = new Job();
  const second = new Job();
  first.label = name;
  second.label = "constant";
  sink(first.label); // flows
}

function shared(name) {
  const opts = {};
  const same = opts;
  opts.label = name;
  sink(same.label); // flows
  opts.label = "constant";
}

function raw(name) {
  const opts = {};
  opts.raw = opts.label = name;
  opts.label = "constant";
  sink(opts.raw); // flows
}

build(source());
shared(source());
raw(source());
"#,
            ),
            (
                "a block with a variable of the same name",
                r#"
function build(name) {
  const opts = {};
  opts.label = name;
  {
    const opts = {};
    opts.label = "constant";
  }
  sink(opts.label); // flows
}

build(source());
"#,
            ),
            (
                "a store in a loop and in a switch",
                r#"
class Job {
  constructor(name, parts) {
    this.label = name;
    for (const part of parts) this.label = "constant";
    sink(this.label); // flows
  }
}

class Kind {
  constructor(name, kind) {
    this.label = name;
    switch (kind) {
      case 1:
        this.label = "one";
        break;
    }
    sink(this.label); // flows
  }
}

new Job(source(), []);
new Kind(source(), 2);
"#,
            ),
            (
                "accessors",
                r#"
class Job {
  constructor(name) {
    this.label = name;
    this.size = this.path;
    this.label = "constant";
  }

  get path() {
    sink(this.label); // flows
    return 1;
  }
}

class Kept {
  constructor(name) {
    this.label = name;
    this.label = "constant";
  }

  set label(value) {
    this.first ??= value;
  }

  run() {
    sink(this.label); // flows
  }
}

new Job(source());
new Kept(source());
"#,
            ),
            (
                "a decorated field",
                r#"
function observed(target: any, key: string): any {
  return { set(value: unknown) {}, get() {} };
}

class Job {
  @observed label: string;

  constructor(name: string) {
    this.label = name;
    this.label = "constant";
  }

  run(): void {
    sink(this.label); // flows
  }
}

new Job(source()).run();
"#,
            ),
            (
                "a hoisted function",
                r#"
function build(name) {
  const opts = {};
  opts.label = name;
  sink(read()); // flows
  opts.label = "constant";
  function read() {
    return opts.label;
  }
}

build(source());
"#,
            ),
            (
                "an exception the function catches",
                r#"
class Job {
  constructor(name) {
    try {
      this.label = name;
      this.label = JSON.parse(name).label;
    } catch {
      sink(this.label); // flows
    }
  }
}

new Job(source());
"#,
            ),
            (
                "an await in between",
                r#"
async function build(name, wait) {
  const opts = {};
  const read = () => opts.label;
  opts.label = name;
  sink(read()); // flows
  await wait();
  opts.label = "constant";
}

build(source());
"#,
            ),
            (
                "a private field and a key of the same text",
                r##"
class Job {
  #label;

  constructor(name) {
    this["#label"] = name;
    this.#label = "constant";
    sink(this["#label"]); // flows
  }
}

new Job(source());
"##,
            ),
            (
                "what a target evaluates before the store",
                r#"
class Job {
  constructor(name, out) {
    this.label = name;
    out[this.show()] = this.label = "constant";
  }

  show() {
    sink(this.label); // flows
    return "x";
  }
}

function build(name, out) {
  const opts = {};
  opts.label = name;
  out[sink(opts.label)] = opts.label = "constant"; // flows
}

new Job(source(), {});
build(source(), {});
"#,
            ),
            (
                "a base constructor that gives an object that exists already",
                r#"
let current = null;

class Base {
  constructor() {
    if (current) return current;
  }
}

class Job extends Base {
  constructor(name) {
    super();
    this.label = name;
    this.label = check();
  }

  run() {
    sink(this.label); // flows
  }
}

function check() {
  if (current) current.run();
  return "constant";
}

function build(name) {
  current = new Job(name);
  return new Job(name);
}

build(source());
"#,
            ),
            (
                "accessors other code defines on the prototype",
                r#"
class Job {
  constructor(name) {
    this.label = name;
    this.label = "constant";
  }

  run() {
    sink(this.label); // flows
  }
}

Object.defineProperty(Job.prototype, "label", {
  set(value) {
    this.first ??= value;
  },
  get() {
    return this.first;
  },
});

new Job(source()).run();
"#,
            ),
            (
                "accessors by names that are not known",
                r#"
const KEY = "label";
let last = null;

class Job {
  constructor(name) {
    this.label = name;
    this.label = "constant";
  }

  set [KEY](value) {
    this.first ??= value;
  }

  get [KEY]() {
    return this.first;
  }

  run() {
    sink(this.label); // flows
  }
}

function show() {
  sink(last.label); // flows
  return "constant";
}

class Base {
  constructor() {
    this.setup("ready");
  }

  setup(key) {
    this.first = this[key];
  }

  get ready() {
    last = this;
    return true;
  }
}

class Kept extends Base {
  constructor(name) {
    super();
    this.label = name;
    this.label = show();
  }
}

new Job(source()).run();
new Kept(source());
"#,
            ),
        ],
    );
}
