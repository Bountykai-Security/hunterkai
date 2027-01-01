//! What a program does with a class decides whether a replaced field store is left out.
//!
//! Every case adds its code to one program. The constructor of `Job` stores a raw text in
//! `label` and replaces it with what `run()` returns, after a store to `size`. As the class
//! statement stands, nothing can read the raw text. When other code makes `size` a property
//! that keeps the object, `run()` finds the object there and reads it, so the raw text must
//! reach `sink`. The cases that change nothing must not keep it.

mod marked_snippets;

use hunterkai_conformance::pipeline;
use hunterkai_core::LangFamily;
use hunterkai_flow::FlowOptions;
use hunterkai_specs::SpecSet;
use marked_snippets::{check, check_partly_read};

/// `wires` is a library: `keep` holds on to an object, `last` returns it, and `watch` makes
/// `size` a property of a class that keeps the object it is stored on.
const PYTHON: &str = r#"
from hunterkai_test import source, sink
from wires import keep, last, watch


def run():
    if last():
        last().show()
    return "constant"


class Base:
    pass


class Other(Base):
    pass


class Job(Base):
    LIMIT = 3

    def __init__(self, name):
        self.label = name
        self.size = 1
        self.label = run()

    def show(self):
        sink(self.label)  # RESULT


"#;

/// The same in JavaScript, where `size` describes the accessor.
const JS: &str = r#"
const { source, sink } = require("hunterkai_test");
const { keep, last, size, watch } = require("wires");

function run() {
  last()?.show();
  return "constant";
}

class Base {}

class Other extends Base {}

class Job extends Base {
  static LIMIT = 3;

  constructor(name) {
    super();
    this.label = name;
    this.size = 1;
    this.label = run();
  }

  show() {
    sink(this.label); // RESULT
  }
}

"#;

/// Run every case after the program of its language, whose marked line has result `result`.
fn check_all(family: LangFamily, result: &str, cases: &[(&str, &str)]) {
    let program = match family {
        LangFamily::Python => PYTHON,
        LangFamily::Js => JS,
    };
    check(family, &program.replace("RESULT", result), cases);
}

#[test]
fn a_class_other_code_may_change_keeps_its_stores_in_python() {
    check_all(
        LangFamily::Python,
        "flows",
        &[
            (
                "an attribute given by the class's name",
                "Job.size = property(None, keep)\nJob(source())\n",
            ),
            (
                "an attribute given to its base",
                "Base.size = property(None, keep)\nJob(source())\n",
            ),
            ("an argument", "watch(Job)\nJob(source())\n"),
            ("a keyword argument", "watch(kind=Job)\nJob(source())\n"),
            ("a spread argument", "watch(*[Job])\nJob(source())\n"),
            (
                "a second name",
                "Task = Job\nTask.size = property(None, keep)\nJob(source())\n",
            ),
            (
                "a second name that is an argument",
                "Task = Job\nwatch(Task)\nJob(source())\n",
            ),
            (
                "a name bound in an expression",
                "watch(kind := Job)\nJob(source())\n",
            ),
            (
                "a name chosen by a condition",
                "kind = Other if last() else Job\nwatch(kind)\nJob(source())\n",
            ),
            (
                "the items of a literal",
                "for kind in (Job, Other):\n    kind.size = property(None, keep)\nJob(source())\n",
            ),
            (
                "the items of two lists",
                "for kind in [Other] + [Job]:\n    watch(kind)\nJob(source())\n",
            ),
            (
                "an entry of a table",
                "KINDS = {\"job\": Job}\nKINDS[\"job\"].size = property(None, keep)\nJob(source())\n",
            ),
            (
                "the keys of a table",
                "KINDS = {Job: 1}\nfor kind in KINDS:\n    watch(kind)\nJob(source())\n",
            ),
            (
                "a key stored in a table",
                "KINDS = {}\nKINDS[Job] = 1\nfor kind in KINDS:\n    watch(kind)\nJob(source())\n",
            ),
            (
                "a returned value",
                "def pick():\n    return Job\n\n\npick().size = property(None, keep)\nJob(source())\n",
            ),
            (
                "what a lambda returns",
                "pick = lambda: Job\npick().size = property(None, keep)\nJob(source())\n",
            ),
            (
                "a yielded value",
                "def kinds():\n    yield Job\n\n\nfor kind in kinds():\n    watch(kind)\nJob(source())\n",
            ),
            (
                "the default of a parameter",
                "def wire(kind=Job):\n    watch(kind)\n\n\nwire()\nJob(source())\n",
            ),
            (
                "the annotation of a parameter",
                "def wire(kind: watch(Job)):\n    pass\n\n\nJob(source())\n",
            ),
            (
                "the annotation of what a function returns",
                "def wire() -> watch(kind=Job):\n    pass\n\n\nJob(source())\n",
            ),
            (
                "the annotation of a variable",
                "count: watch(Job) = 1\nJob(source())\n",
            ),
            (
                "the annotation of a variable of a class",
                "class Kinds:\n    job: list[watch(Job)]\n\n\nJob(source())\n",
            ),
            (
                "an annotation that runs a text",
                "def wire(kind: eval(\"watch(Job)\")):\n    pass\n\n\nJob(source())\n",
            ),
            (
                "an annotation that runs a text by a name in parentheses",
                "def wire(kind: (eval)(\"watch(Job)\")):\n    pass\n\n\nJob(source())\n",
            ),
            (
                "an annotation that runs a text by the module of the builtin",
                "import builtins\n\n\ndef wire(kind: builtins.eval(\"watch(Job)\")):\n    pass\n\n\n\
                 Job(source())\n",
            ),
            (
                "a variable of the function around",
                r#"
def wire():
    for kind in [Job]:

        def now():
            kind.size = property(None, keep)

        now()


wire()
Job(source())
"#,
            ),
            (
                "an attribute of another class",
                "class Kinds:\n    job = Job\n\n\nKinds.job.size = property(None, keep)\nJob(source())\n",
            ),
            (
                "an attribute of an object",
                r#"
class Kinds:
    def __init__(self, job):
        self.job = job


Kinds(Job).job.size = property(None, keep)
Job(source())
"#,
            ),
            (
                "the names of the module",
                "globals()[\"Job\"].size = property(None, keep)\nJob(source())\n",
            ),
            (
                "the names of the module in a loop",
                "for name, kind in list(vars().items()):\n    if name == \"Job\":\n        watch(kind)\nJob(source())\n",
            ),
            (
                "code in a text",
                "exec(\"Job.size = property(None, keep)\")\nJob(source())\n",
            ),
            (
                "the subclasses of its base",
                "for kind in Base.__subclasses__():\n    watch(kind)\nJob(source())\n",
            ),
            (
                "the bases of a class related to it",
                "Other.__bases__[0].size = property(None, keep)\nJob(source())\n",
            ),
            (
                "bases that are replaced",
                "class Kept(Base):\n    size = property(None, keep)\n\n\nJob.__bases__ = (Kept,)\nJob(source())\n",
            ),
            (
                "a class method",
                r#"
class Kind(Job):
    @classmethod
    def wire(cls):
        cls.size = property(None, keep)


Kind.wire()
Kind(source())
"#,
            ),
            (
                "a class method that hands its class on",
                r#"
class Kind(Job):
    @classmethod
    def wire(cls):
        watch(cls)


Kind.wire()
Kind(source())
"#,
            ),
            (
                "the class of the receiver",
                r#"
class Kind(Job):
    def wire(self):
        type(self).size = property(None, keep)


Kind("a").wire()
Kind(source())
"#,
            ),
            (
                "the class of the receiver in a nested function",
                r#"
class Kind(Job):
    def wire(self):
        def now():
            setattr(self.__class__, "size", property(None, keep))

        now()


Kind("a").wire()
Kind(source())
"#,
            ),
            (
                "the class of the receiver as an argument",
                r#"
class Kind(Job):
    def wire(self):
        watch(type(self))


Kind("a").wire()
Kind(source())
"#,
            ),
            (
                "the class around a method",
                r#"
class Kind(Job):
    def wire(self):
        watch(__class__)


Kind("a").wire()
Kind(source())
"#,
            ),
            (
                "a class method that names no parameter for its class",
                r#"
class Kind(Job):
    @classmethod
    def wire(*kinds):
        for kind in kinds:
            watch(kind)


Kind.wire()
Kind(source())
"#,
            ),
            (
                "the base of a class that extends the class of an object",
                "class Kind(type(Job(\"a\"))):\n    pass\n\n\nwatch(Kind.__bases__[0])\nJob(source())\n",
            ),
            (
                "a variable that a function writes",
                r#"
kind = Other


def choose(job):
    global kind
    kind = type(job)


choose(Job("a"))
kind.size = property(None, keep)
Job(source())
"#,
            ),
            (
                "a variable that a nested function writes",
                r#"
def wire(job):
    kind = Other

    def choose():
        nonlocal kind
        kind = type(job)

    choose()
    kind.size = property(None, keep)


wire(Job("a"))
Job(source())
"#,
            ),
            (
                "the class of an object in a variable of the function around",
                r#"
def wire():
    kind = type(Job("a"))

    def now():
        watch(kind)

    now()


wire()
Job(source())
"#,
            ),
            (
                "the class of an object in a variable of the module",
                r#"
KIND = Job("a").__class__ if Job.LIMIT else Other


def wire():
    watch(KIND)


wire()
Job(source())
"#,
            ),
            (
                "the class of an object",
                r#"
def wire(job):
    type(job).size = property(None, keep)


wire(Job("a"))
Job(source())
"#,
            ),
            (
                "the class of an object and a name that is not known",
                r#"
def wire(job, name):
    setattr(job.__class__, name, property(None, keep))


wire(Job("a"), "size")
Job(source())
"#,
            ),
            (
                "a class method made by a call",
                r#"
def wire(kind):
    watch(kind)


Base.wire = classmethod(wire)
Job.wire()
Job(source())
"#,
            ),
            (
                "a decorator that is given the class",
                r#"
def handles(kind):
    watch(kind)
    return lambda run: run


@handles(Job)
def handle():
    pass


Job(source())
"#,
            ),
            (
                "the owner a descriptor gets when it is read",
                r#"
class Wires:
    def __get__(self, job, owner):
        owner.size = property(None, keep)
        return 1


class Kind(Job):
    wires = Wires()


Kind("a").wires
Kind(source())
"#,
            ),
            (
                "the owner of a descriptor",
                r#"
class Wires:
    def __set_name__(self, owner, name):
        owner.size = property(None, keep)


class Kind(Job):
    wires = Wires()


Kind(source())
"#,
            ),
        ],
    );
}

#[test]
fn a_class_no_other_code_changes_loses_its_replaced_stores_in_python() {
    check_all(
        LangFamily::Python,
        "clean",
        &[
            (
                "calls, comparisons, texts and questions",
                r#"
job = Job("a")
known = isinstance(job, Job) and isinstance(job, (Job, str)) and issubclass(Job, Base)
text = f"{Job} {Job.__name__} {Job.LIMIT}" if known and Job is not Other else ""
Job(source())
"#,
            ),
            (
                "a second name that is called",
                "Task = Job\nTask(source())\n",
            ),
            (
                "a second name on one branch",
                r#"
Task = Job if Job.LIMIT else Other


def make(name):
    return Task(name)


make(source())
"#,
            ),
            (
                "a table that is only read to call an entry",
                r#"
def make(kind, name):
    return {"job": Job, "text": str}[kind](name)


make("job", "a")
Job(source())
"#,
            ),
            (
                "items that are only called",
                r#"
def make(name):
    return [kind(name) for kind in (Job, str)]


make("a")
Job(source())
"#,
            ),
            (
                "a class method that makes an object",
                r#"
class Kind(Job):
    @classmethod
    def make(cls, name):
        return cls(name)


Kind.make(source())
"#,
            ),
            (
                "the name of the class of the receiver",
                r#"
class Kind(Job):
    def tell(self):
        return "%s %s" % (type(self).__name__, self.__class__.LIMIT)


Kind(source()).tell()
"#,
            ),
            (
                "literals and other attributes",
                "Job.LIMIT = 4\nJob.other = property(None, keep)\nJob(source())\n",
            ),
            (
                "another class that is handed on",
                "print(Other)\nJob(source())\n",
            ),
            (
                "annotations that name it and one that Python does not run",
                r#"
def make(job: Job, jobs: list[Job] = None, size: print(3) = 1) -> dict[str, Job]:
    done: print(Job) = {"job": job}
    return done


Job(source())
"#,
            ),
        ],
    );
}

/// A constructor that may run on an object that exists already leaves the raw value in it when
/// it stops at an exception between the two stores.
/// A function has names of its own for classes. Code that uses the variables of a function
/// without showing them may use these too.
#[test]
fn a_function_may_hand_on_its_own_classes_without_naming_them() {
    let python = "
from hunterkai_test import source, sink
from wires import keep, last, watch


def run():
    if last():
        last().show()
    return \"constant\"


def build(name):
    class Local:
        def __init__(self, name):
            self.label = name
            self.size = 1
            self.label = run()

        def show(self):
            sink(self.label)  # RESULT

    USE
    return Local(name)


build(source())
";
    let js = "
const { source, sink } = require(\"hunterkai_test\");
const { last, watch } = require(\"wires\");

function run() {
  last()?.show();
  return \"constant\";
}

function build(name) {
  class Local {
    constructor(name) {
      this.label = name;
      this.size = 1;
      this.label = run();
    }

    show() {
      sink(this.label); // RESULT
    }
  }
  USE
  return new Local(name);
}

build(source());
";
    for (family, program, uses) in [
        (
            LangFamily::Python,
            python,
            &[
                ("exec(\"Local.size = property(None, keep)\")", "flows"),
                ("watch(locals())", "flows"),
                ("watch(vars())", "flows"),
                ("watch(globals())", "clean"),
                ("print(\"Local\")", "clean"),
            ][..],
        ),
        (
            LangFamily::Js,
            js,
            &[
                ("eval(\"watch(Local)\");", "flows"),
                ("[1].forEach(() => eval(\"watch(Local)\"));", "flows"),
                ("console.log(\"Local\");", "clean"),
            ][..],
        ),
    ] {
        let program = |(text, result): &(&'static str, &str)| {
            let built = program.replace("USE", text).replace("RESULT", result);
            (*text, built)
        };
        let cases: Vec<(&str, String)> = uses.iter().map(program).collect();
        let cases: Vec<(&str, &str)> = cases.iter().map(|(n, t)| (*n, t.as_str())).collect();
        check(family, "", &cases);
    }
    let misread = "def wire():
        match [Local]:
            case [kind]:
                watch(kind)
        return 1

    wire()";
    let text = python.replace("USE", misread).replace("RESULT", "flows");
    check_partly_read(LangFamily::Python, "", &[(misread, &text)]);
}

#[test]
fn a_constructor_that_may_run_again_keeps_its_stores() {
    let program = |body: &str, result: &str| {
        format!(
            r#"
import functools
import operator


def clean(text):
    if not text.isalnum():
        raise ValueError(text)
    return "constant"


def quiet(run, *args):
    try:
        run(*args)
    except ValueError:
        pass


class Job:
    def __init__(self, name):
        self.label = name
        self.label = clean(name)

    def show(self):
        sink(self.label)  # {result}
{body}"#
        )
    };
    let again = |call: &str| {
        format!(
            "\n\ndef again(job, name, kind):\n    {call}\n    job.show()\n\n\n\
             again(Job(\"a\"), source(), \"init\")\nJob(source())\n"
        )
    };
    let cases = [
        (
            "a second name in the class body",
            "\n    reset = __init__\n\n\njob = Job(\"a\")\ntry:\n    job.reset(source())\nexcept ValueError:\n    job.show()\n",
        ),
        (
            "an argument",
            "\n\ndef again(job, name):\n    quiet(job.__init__, name)\n    job.show()\n\n\nagain(Job(\"a\"), source())\n",
        ),
        (
            "an argument of a library function",
            "\n\ndef again(job, name):\n    quiet(functools.partial(job.__init__, name))\n    job.show()\n\n\nagain(Job(\"a\"), source())\n",
        ),
        (
            "a variable",
            "\n\ndef again(job, name):\n    start = job.__init__\n    quiet(start, name)\n    job.show()\n\n\nagain(Job(\"a\"), source())\n",
        ),
        (
            "its name in a text",
            "\n\ndef again(job, name):\n    quiet(getattr(job, \"__init__\"), name)\n    job.show()\n\n\nagain(Job(\"a\"), source())\nJob(source())\n",
        ),
    ];
    let mut texts: Vec<(&str, String)> = cases
        .map(|(name, body)| (name, program(body, "flows")))
        .into();
    for call in [
        "quiet(getattr(job, \"__\" + \"init\" + \"__\"), name)",
        "quiet(getattr(job, \"__%s__\" % \"init\"), name)",
        "quiet(getattr(job, \"__%s__\" % kind), name)",
        "quiet(getattr(job, f\"__{kind}__\"), name)",
        "quiet(getattr(job, \"__\" + kind + \"__\"), name)",
        "quiet(getattr(job, \"__in\" + kind[2:] + \"__\"), name)",
        "step = \"__init__\"\n    quiet(getattr(job, step), name)",
        "for step in (\"__init__\",):\n        quiet(getattr(job, step), name)",
        "steps = {\"first\": \"__init__\"}\n    quiet(getattr(job, steps[\"first\"]), name)",
        "quiet(operator.attrgetter(\"__class__.__init__\")(job), job, name)",
        "quiet(operator.methodcaller(\"__init__\", name), job)",
        "try:\n        [job.__init__][0](name)\n    except ValueError:\n        pass",
        "try:\n        {\"first\": job.__init__}[\"first\"](name)\n    except ValueError:\n        pass",
        "try:\n        (kind and job.__init__)(name)\n    except ValueError:\n        pass",
        "step = None\n    hook = lambda: step(name)\n    step = job.__init__\n    quiet(hook)",
        "def hook(size: quiet(job.__init__, name)):\n        pass",
        "step = None\n    hook = lambda: step(job, name)\n    step = Job.__init__\n    quiet(hook)",
    ] {
        texts.push((call, program(&again(call), "flows")));
    }
    // The object of `super` is another one than the receiver.
    for (name, body) in [
        (
            "the base class of an object of another class, in a method",
            "class Again:\n    def run(self, task, name):\n        quiet(super(Task, task).__init__, name)\n\n\n\
             Again().run(task, source())",
        ),
        (
            "the base class of an object of another class, called in a method",
            "class Again:\n    def run(self, task, name):\n        try:\n            super(Task, task).__init__(name)\n        except ValueError:\n            pass\n\n\n\
             Again().run(task, source())",
        ),
        (
            "the base class of an object of another class, in a constructor",
            "class Again:\n    def __init__(self, task, name):\n        quiet(super(Task, task).__init__, name)\n\n\n\
             Again(task, source())",
        ),
        (
            "the base class of another object of a related class",
            "class Again(Job):\n    def __init__(self, task, name):\n        super().__init__(\"a\")\n        quiet(super(Task, task).__init__, name)\n\n\n\
             Again(task, source())",
        ),
    ] {
        let body = format!(
            "\n\nclass Task(Job):\n    pass\n\n\ntask = Task(\"a\")\n\n\n{body}\ntask.show()\nJob(source())\n"
        );
        texts.push((name, program(&body, "flows")));
    }
    // A text or a class that runs no constructor again.
    for (name, body) in [
        (
            "comparisons with its name",
            "def tell(kind):\n    names = (\"__init__\", \"run\")\n    \
             return kind == \"__init__\" or kind in names or kind in [\"__init__\"] or kind.endswith(\".__init__\")\n\n\n\
             tell(\"run\")",
        ),
        (
            "texts that name something else",
            "def tell(job, kind):\n    \
             return getattr(job, \"sh\" + \"ow\"), getattr(job, \"_%s\" % kind, None), f\"{kind}__init__.py\"\n\n\n\
             tell(Job(\"a\"), \"run\")",
        ),
        (
            "a second name for another method",
            "def tell(job):\n    step = None\n    hook = lambda: step()\n    step = job.show\n    hook()\n\n\n\
             tell(Job(\"a\"))",
        ),
        (
            "a base constructor called with the class and the receiver",
            "class Task(Job):\n    def __init__(self, name):\n        super(Task, self).__init__(name)\n\n\n\
             Task(source()).show()",
        ),
    ] {
        let body = format!("\n\n{body}\nJob(source()).show()\n");
        texts.push((name, program(&body, "clean")));
    }
    let texts: Vec<(&str, &str)> = texts.iter().map(|(n, t)| (*n, t.as_str())).collect();
    check(
        LangFamily::Python,
        "from hunterkai_test import source, sink\n",
        &texts,
    );
}

#[test]
fn a_class_other_code_may_change_keeps_its_stores_in_javascript() {
    check_all(
        LangFamily::Js,
        "flows",
        &[
            ("an argument", "watch(Job);\nnew Job(source());\n"),
            (
                "the prototype in a variable",
                "const proto = Job.prototype;\nObject.defineProperty(proto, \"size\", size);\nnew Job(source());\n",
            ),
            (
                "the prototype in a variable of the module",
                "const proto = Job.prototype;\nconst wire = () => watch({ prototype: proto });\nwire();\nnew Job(source());\n",
            ),
            (
                "the class of an object in a variable of the function around",
                "function wire() {\n  const kind = new Job(\"a\").constructor;\n  const now = () => watch(kind);\n  now();\n}\n\nwire();\nnew Job(source());\n",
            ),
            (
                "the class of an object in a variable of the module",
                "const kind = Object.getPrototypeOf(new Job(\"a\")).constructor;\nconst wire = () => watch(kind);\nwire();\nnew Job(source());\n",
            ),
            (
                "the class of an object that a library gives",
                "watch(last([new Job(\"a\")]).constructor);\nnew Job(source());\n",
            ),
            (
                "the class of an object that a library gives, in a variable that a function writes",
                "let item = new Other(\"a\");\nfunction choose() {\n  item = last([new Job(\"a\")]);\n}\n\nchoose();\nwatch(item.constructor);\nnew Job(source());\n",
            ),
            (
                "the prototype of an object that a library gives",
                "const item = last([new Job(\"a\")]);\nwatch(Object.getPrototypeOf(item));\nnew Job(source());\n",
            ),
            (
                "the prototype of an object that a library gives, in a literal",
                "watch({ prototype: last([new Job(\"a\")]).__proto__ });\nnew Job(source());\n",
            ),
            (
                "a prototype of the prototype",
                "Object.setPrototypeOf(Job.prototype, { set size(v) { keep(this); } });\nnew Job(source());\n",
            ),
            (
                "a prototype of the prototype by its name",
                "Job.prototype.__proto__ = { set size(v) { keep(this); } };\nnew Job(source());\n",
            ),
            (
                "a setter defined on the prototype",
                "Job.prototype.__defineSetter__(\"size\", size.set);\nnew Job(source());\n",
            ),
            (
                "the items of a literal",
                "for (const kind of [Other, Job]) watch(kind);\nnew Job(source());\n",
            ),
            (
                "a method of a literal",
                "[Job].forEach(watch);\nnew Job(source());\n",
            ),
            (
                "a destructured item",
                "const [kind] = [Job];\nwatch(kind);\nnew Job(source());\n",
            ),
            (
                "the values of a table",
                "const kinds = { job: Job };\nObject.values(kinds).forEach(watch);\nnew Job(source());\n",
            ),
            (
                "the exports of the module",
                "module.exports = { Job };\nObject.values(module.exports).forEach(watch);\nnew Job(source());\n",
            ),
            (
                "a table that is exported, too",
                "const kinds = { Job };\nmodule.exports = kinds;\nObject.values(kinds).forEach(watch);\nnew Job(source());\n",
            ),
            (
                "what an arrow function returns",
                "const pick = () => Job;\nwatch(pick());\nnew Job(source());\n",
            ),
            (
                "the default of a parameter",
                "function wire(kind = Job) {\n  watch(kind);\n}\n\nwire();\nnew Job(source());\n",
            ),
            (
                "a function the class is given",
                "Job.wire = function () {\n  watch(this);\n};\nJob.wire();\nnew Job(source());\n",
            ),
            (
                "a function called on the class",
                "function wire() {\n  watch(this);\n}\n\nwire.call(Job);\nnew Job(source());\n",
            ),
            (
                "a value in a tagged template",
                "const tag = (parts, kind) => watch(kind);\ntag`${Job}`;\nnew Job(source());\n",
            ),
            (
                "code in a text",
                "eval(\"watch(Job)\");\nnew Job(source());\n",
            ),
            (
                "a static method",
                r#"
class Kind extends Job {
  static wire() {
    Object.defineProperty(this.prototype, "size", size);
  }
}

Kind.wire();
new Kind(source());
"#,
            ),
            (
                "a static block",
                r#"
class Kind extends Job {
  static {
    Object.defineProperty(this.prototype, "size", size);
  }
}

new Kind(source());
"#,
            ),
            (
                "the value of a static field",
                r#"
class Kind extends Job {
  static wired = watch(this);
}

new Kind(source());
"#,
            ),
            (
                "a static getter",
                r#"
class Kind extends Job {
  static get wired() {
    return watch(this);
  }
}

Kind.wired;
new Kind(source());
"#,
            ),
            (
                "an arrow function in a static method",
                r#"
class Kind extends Job {
  static wire() {
    [1].forEach(() => watch(this));
  }
}

Kind.wire();
new Kind(source());
"#,
            ),
            (
                "the class that `new` constructs",
                r#"
class Kind extends Job {
  constructor(name) {
    watch(new.target);
    super(name);
  }
}

new Kind(source());
"#,
            ),
            (
                "the class that `super` leads to",
                r#"
class Kind extends Job {
  static wire() {
    watch(super.prototype.constructor);
  }
}

Kind.wire();
new Job(source());
"#,
            ),
            (
                "the base of a class that extends the constructor of an object",
                "class Kind extends new Job(\"a\").constructor {}\nwatch(Object.getPrototypeOf(Kind));\nnew Job(source());\n",
            ),
            (
                "a variable that a function writes",
                r#"
let kind = Other;

function choose(job) {
  kind = job.constructor;
}

choose(new Job("a"));
Object.defineProperty(kind.prototype, "size", size);
new Job(source());
"#,
            ),
            (
                "a variable that a nested function writes",
                r#"
function wire(job) {
  let kind = Other;
  const choose = () => {
    kind = job.constructor;
  };
  choose();
  Object.defineProperty(kind.prototype, "size", size);
}

wire(new Job("a"));
new Job(source());
"#,
            ),
            (
                "a name of a `with` statement",
                "with ({ kind: Job }) watch(kind);\nnew Job(source());\n",
            ),
            (
                "the constructor of the receiver",
                r#"
class Kind extends Job {
  wire() {
    Object.defineProperty(this.constructor.prototype, "size", size);
  }
}

new Kind("a").wire();
new Kind(source());
"#,
            ),
            (
                "the prototype of the receiver in an arrow function",
                r#"
class Kind extends Job {
  wire() {
    const now = () => Object.defineProperty(Object.getPrototypeOf(this), "size", size);
    now();
  }
}

new Kind("a").wire();
new Kind(source());
"#,
            ),
            (
                "the prototype of an object",
                r#"
function wire(job) {
  Object.defineProperty(Object.getPrototypeOf(job), "size", size);
}

wire(new Job("a"));
new Job(source());
"#,
            ),
            (
                "the constructor of an object",
                r#"
function wire(job) {
  Object.defineProperty(job.constructor.prototype, "size", size);
}

wire(new Job("a"));
new Job(source());
"#,
            ),
            (
                "a setter defined on the prototype of an object",
                r#"
function wire(job) {
  job.__proto__.__defineSetter__("size", size.set);
}

wire(new Job("a"));
new Job(source());
"#,
            ),
            (
                "the prototype of every object",
                "Object.defineProperty(Object.prototype, \"size\", size);\nnew Job(source());\n",
            ),
            (
                "the prototype of every object by the name of the global object",
                "Object.defineProperty(globalThis.Object.prototype, \"size\", size);\nnew Job(source());\n",
            ),
            (
                "the prototype of every object in a variable",
                "const everything = Object.prototype;\nObject.defineProperty(everything, \"size\", size);\nnew Job(source());\n",
            ),
        ],
    );
}

#[test]
fn a_class_no_other_code_changes_loses_its_replaced_stores_in_javascript() {
    check_all(
        LangFamily::Js,
        "clean",
        &[
            (
                "calls, comparisons, texts and exports",
                r#"
const job = new Job("a");
const known = job instanceof Job && Job !== Other && typeof Job === "function";
module.exports = { Job, text: `${known} ${Job.name} ${Job.LIMIT}` };
module.exports.Task = Job;
exports.Kind = Job;
new Job(source());
"#,
            ),
            (
                "the whole of a module",
                "exports = module.exports = Job;\nnew Job(source());\n",
            ),
            (
                "a literal that is the whole of a module",
                "exports = module.exports = { Job };\nnew Job(source());\n",
            ),
            (
                "a table that is only read to call an entry",
                r#"
function make(kind, name) {
  return new { job: Job, text: String }[kind](name);
}

make("job", "a");
new Job(source());
"#,
            ),
            (
                "a text, a table and an arrow function the class is given",
                r#"
Job.label = "a";
Job.table = { a: 1 };
Job.make = (name) => new Job(name);
Job.make(source());
"#,
            ),
            (
                "a borrowed method",
                "Job.prototype.show.call({ label: \"a\" });\nnew Job(source());\n",
            ),
            (
                "questions about the class of an object that a library gives",
                r#"
const item = last([new Job("a")]);
const same = item.constructor === Job && Object.getPrototypeOf(item) !== Other.prototype;
module.exports = { same, text: `${item.constructor.name} ${item.constructor.LIMIT}` };
new item.constructor("b");
new Job(source());
"#,
            ),
            (
                "the name of the class of the receiver",
                r#"
class Kind extends Job {
  tell() {
    return this.constructor.name;
  }
}

new Kind(source()).tell();
"#,
            ),
            (
                "another class that is handed on",
                "console.log(Other);\nnew Job(source());\n",
            ),
        ],
    );
}

/// The name of a class may have a value that the program does not show (`pick` is a function of
/// the library), next to others that it does.
#[test]
fn a_class_with_a_base_that_is_not_shown_keeps_its_stores() {
    let kind = "\n\nclass Kind(Chosen, Job):\n    pass\n\n\nKind(source())\n";
    let cases = [
        (
            "a condition",
            "Chosen = pick([Watched]) if last else Other\n",
        ),
        (
            "a loop",
            "for Chosen in (Other, pick([Watched])):\n    pass\n",
        ),
        (
            "a function",
            "Chosen = Other\n\n\ndef choose():\n    global Chosen\n    Chosen = pick([Watched])\n\n\nchoose()\n",
        ),
    ];
    let cases = cases.map(|(name, text)| {
        (
            name,
            format!("from wires import Watched, pick\n\n{text}{kind}"),
        )
    });
    let cases = cases.each_ref().map(|(name, text)| (*name, text.as_str()));
    check_all(LangFamily::Python, "flows", &cases);
    check_all(
        LangFamily::Python,
        "clean",
        &[(
            "a base that is shown",
            "Chosen = Other\n\n\nclass Kind(Chosen, Job):\n    pass\n\n\nKind(source())\n",
        )],
    );
}

/// The members of a class that extends one the program does not name may belong to objects of
/// any class. The raw text goes to `Job` itself as well.
#[test]
fn a_class_that_extends_one_without_a_name_counts_for_every_class() {
    let use_both = "\n\nraw = source()\nJob(raw)\nWatched(raw)\n";
    let wire = |body: &str| {
        format!(
            "def wire(job):\n    class Watched(type(job)):\n        {body}\n\n    return Watched\n\n\nWatched = wire(Job(\"a\"))\n"
        )
    };
    let python = [
        (
            "the class of a parameter",
            "flows",
            wire("size = property(None, keep)"),
        ),
        (
            "a constructor that hands the object out first",
            "flows",
            wire(
                "def __init__(self, name):\n            keep(self)\n            super().__init__(name)",
            ),
        ),
        (
            "a property of another name",
            "clean",
            wire("other = property(None, keep)"),
        ),
        (
            "the class of an object the program shows",
            "flows",
            "job = Job(\"a\")\n\n\nclass Watched(type(job)):\n    size = property(None, keep)\n".into(),
        ),
        (
            "the class of the receiver",
            "flows",
            "class Maker(Job):\n    def make(self):\n        class Watched(type(self)):\n            size = property(None, keep)\n\n        return Watched\n\n\nWatched = Maker(\"a\").make()\n".into(),
        ),
    ];
    for (name, result, text) in python {
        let text = format!("{text}{use_both}");
        check_all(LangFamily::Python, result, &[(name, text.as_str())]);
    }
    let use_both = "\nconst raw = source();\nnew Job(raw);\nnew Watched(raw);\n";
    let wire = |body: &str| {
        format!(
            "function wire(job) {{\n  return class extends job.constructor {{\n    {body}\n  }};\n}}\n\nconst Watched = wire(new Job(\"a\"));\n"
        )
    };
    let js = [
        (
            "the class of a parameter",
            "flows",
            wire("set size(value) {\n      keep(this);\n    }"),
        ),
        (
            "an accessor of another name",
            "clean",
            wire("set other(value) {\n      keep(this);\n    }"),
        ),
        (
            "the class of an object the program shows",
            "flows",
            "const job = new Job(\"a\");\n\nclass Watched extends job.constructor {\n  set size(value) {\n    keep(this);\n  }\n}\n".into(),
        ),
    ];
    for (name, result, text) in js {
        let text = format!("{text}{use_both}");
        check_all(LangFamily::Js, result, &[(name, text.as_str())]);
    }
}

/// A class without a constructor, and one that makes `size` a property. Every case gives the
/// name `Kind` a value and builds an object by it.
const PYTHON_NOTES: &str = r#"
from hunterkai_test import source, sink
from wires import keep, last, pick


def run():
    if last():
        last().show()
    return "constant"


class Note:
    def show(self):
        sink(self.label)  # RESULT


class Page(Note):
    pass


class Kept(Note):
    size = property(None, keep)


"#;

/// The same in JavaScript.
const JS_NOTES: &str = r#"
const { source, sink } = require("hunterkai_test");
const { keep, last, pick } = require("wires");

function run() {
  last()?.show();
  return "constant";
}

class Note {
  show() {
    sink(this.label); // RESULT
  }
}

class Page extends Note {}

class Kept extends Note {
  set size(value) {
    keep(this);
  }
}

"#;

const PYTHON_BUILD: &str = r#"

def use():
    note = Kind()
    note.label = source()
    note.size = 1
    note.label = run()


use()
"#;

const JS_BUILD: &str = r#"
function use() {
  const note = new Kind();
  note.label = source();
  note.size = 1;
  note.label = run();
}

use();
"#;

/// Build an object by the name `Kind` after each case.
fn check_built(family: LangFamily, result: &str, cases: &[(&str, &str)]) {
    let (program, build) = match family {
        LangFamily::Python => (PYTHON_NOTES, PYTHON_BUILD),
        LangFamily::Js => (JS_NOTES, JS_BUILD),
    };
    let cases: Vec<(&str, String)> = cases
        .iter()
        .map(|(name, text)| (*name, format!("{text}{build}")))
        .collect();
    let cases: Vec<(&str, &str)> = cases.iter().map(|(n, t)| (*n, t.as_str())).collect();
    check(family, &program.replace("RESULT", result), &cases);
}

#[test]
fn an_object_of_a_class_that_is_not_shown_keeps_its_stores() {
    check_built(
        LangFamily::Python,
        "flows",
        &[
            ("a condition", "Kind = pick([Kept]) if run() else Note\n"),
            ("a loop", "for Kind in (Note, pick([Kept])):\n    pass\n"),
            (
                "a function",
                "Kind = Note\n\n\ndef choose():\n    global Kind\n    Kind = pick([Kept])\n\n\nchoose()\n",
            ),
            (
                "a nested function",
                r#"
def make(name):
    Kind = Note

    def choose():
        nonlocal Kind
        Kind = pick([Kept])

    choose()
    note = Kind()
    note.label = name
    note.size = 1
    note.label = run()


make(source())
Kind = Note
"#,
            ),
            (
                "a function that writes the name of the class",
                "def choose():\n    global Note\n    Note = Kept\n\n\nchoose()\nKind = Note\n",
            ),
            (
                "the names of the module",
                "Kind = Note\nglobals()[\"Kind\"] = Kept\n",
            ),
        ],
    );
    check_built(
        LangFamily::Python,
        "clean",
        &[
            ("one class", "Kind = Note\n"),
            (
                "a condition between two classes",
                "Kind = Note if run() else Page\n",
            ),
        ],
    );
    check_built(
        LangFamily::Js,
        "flows",
        &[
            ("a condition", "const Kind = last ? pick([Kept]) : Note;\n"),
            ("a loop", "let Kind;\nfor (Kind of [Note, pick([Kept])]);\n"),
            (
                "a function",
                "let Kind = Note;\nfunction choose() {\n  Kind = pick([Kept]);\n}\nchoose();\n",
            ),
            (
                "a nested function",
                r#"
function make(name) {
  let Kind = Note;
  const choose = () => {
    Kind = pick([Kept]);
  };
  choose();
  const note = new Kind();
  note.label = name;
  note.size = 1;
  note.label = run();
}

make(source());
const Kind = Note;
"#,
            ),
            (
                "a store into a table",
                "const kinds = { Kind: Note };\nkinds.Kind = pick([Kept]);\nconst Kind = kinds.Kind;\n",
            ),
        ],
    );
    check_built(
        LangFamily::Js,
        "clean",
        &[
            ("one class", "const Kind = Note;\n"),
            (
                "a condition between two classes",
                "const Kind = last ? Note : Page;\n",
            ),
        ],
    );
}

/// A name need not be written the way it is compared: `\u{ff53}ize` is `size` in Python, `s\u0069ze`
/// is in JavaScript, and `0x10` names the field `16`. A file with such a letter or escape counts as
/// partly read.
#[test]
fn names_that_are_written_in_another_way_keep_the_stores() {
    check_partly_read(
        LangFamily::Python,
        &PYTHON.replace("RESULT", "flows"),
        &[
            (
                "a member",
                "class Kind(Job):\n    \u{ff53}ize = property(None, keep)\n\n\nKind(source())\n",
            ),
            (
                "a variable",
                "\u{ff4a}ob = Job\nwatch(job)\nJob(source())\n",
            ),
        ],
    );
    check_all(
        LangFamily::Python,
        "clean",
        &[(
            "a letter with one form",
            "class Gr\u{f6}\u{df}e(Job):\n    \u{3bb} = 1\n\n\nGr\u{f6}\u{df}e(source())\n",
        )],
    );
    check_partly_read(
        LangFamily::Js,
        &JS.replace("RESULT", "flows"),
        &[
            (
                "a member",
                "class Kind extends Job {\n  set s\\u0069ze(value) {\n    keep(this);\n  }\n}\n\nnew Kind(source());\n",
            ),
            (
                "a variable",
                "const kin\\u0064 = Job;\nwatch(kind);\nnew Job(source());\n",
            ),
        ],
    );
    check(
        LangFamily::Js,
        "const { source, sink } = require(\"hunterkai_test\");\n",
        &[(
            "a number",
            r#"
class Note {
  constructor(name) {
    this.label = name;
    void this[16];
    this.label = "constant";
  }

  get 0x10() {
    return sink(this.label); // flows
  }
}

new Note(source());
"#,
        )],
    );
}

/// An object literal has the accessors code gives every object.
#[test]
fn an_accessor_of_every_object_keeps_the_stores_of_a_literal() {
    let program = |wire: &str, store: &str, result: &str| {
        format!(
            r#"
const {{ source, sink }} = require("hunterkai_test");

let last = null;

function run() {{
  if (last) sink(last.label); // {result}
  return "constant";
}}
{wire}
function build(name, key = "size") {{
  const job = {{}};
  {store}
  job.label = name;
  job.label = run();
  sink(job.label); // {result}
}}

build(source());
"#
        )
    };
    let wire = r#"
Object.defineProperty(Object.prototype, "size", {
  set() {
    last = this;
  },
});
"#;
    let mut cases: Vec<(String, String)> = Vec::new();
    for store in ["job.size = 1;", "job[key] = 1;", "job[key]++;"] {
        // Which object `last` holds is not followed, so only the read of the field shows the
        // store.
        let kept = program(wire, store, "flows").replacen(" // flows", "", 1);
        cases.push((format!("{store} with an accessor of every object"), kept));
        cases.push((
            format!("{store} with no accessor"),
            program("", store, "clean"),
        ));
    }
    let cases: Vec<(&str, &str)> = cases
        .iter()
        .map(|(name, text)| (name.as_str(), text.as_str()))
        .collect();
    check(LangFamily::Js, "", &cases);
}

/// A decorator of a member gets the prototype of the class (`watched` is one of the library).
#[test]
fn a_class_with_a_decorated_member_keeps_its_stores() {
    let program = |member: &str, result: &str| {
        let class = JS
            .replace("RESULT", result)
            .replace("size, watch }", "size, watch, watched }")
            .replace("  show() {", &format!("  {member}\n\n  show() {{"));
        format!("{class}new Job(source());\n")
    };
    let cases = [
        ("no decorator", "wire(name) {}", "clean"),
        ("a method", "@watched\n  wire() {}", "flows"),
        (
            "a getter",
            "@watched\n  get other() {\n    return 1;\n  }",
            "flows",
        ),
        (
            "a parameter of a method",
            "wire(@watched name: string) {}",
            "flows",
        ),
    ]
    .map(|(name, member, result)| (name, program(member, result)));
    let cases = cases.each_ref().map(|(name, text)| (*name, text.as_str()));
    check(LangFamily::Js, "", &cases);
}

type File<'t> = (&'t str, &'t str);

/// True when a scan of `files` reports the sink of the program.
fn reports_sink(specs: &SpecSet, files: &[File<'_>]) -> bool {
    let dir = tempfile::tempdir().expect("a directory for the program");
    for (path, text) in files {
        let path = dir.path().join(path);
        let parent = path.parent().expect("a directory of the program");
        std::fs::create_dir_all(parent).expect("the directory is made");
        std::fs::write(&path, text).expect("the file is written");
    }
    let scan = pipeline::with_analysis_stack(|| {
        pipeline::scan_directory(dir.path(), specs, &FlowOptions::default())
    })
    .expect("the analysis thread runs")
    .expect("the directory is scanned");
    scan.flow.candidates.iter().any(|c| {
        let text = files.iter().find(|(path, _)| *path == c.sink.path);
        let line = text.and_then(|(_, t)| t.lines().nth(c.sink.span.start_line as usize - 1));
        line.is_some_and(|l| l.contains("RESULT"))
    })
}

/// Check each case: its name, whether the raw text may be read, and the files besides the
/// program.
fn check_files(program: File<'_>, cases: &[(&str, bool, &[File<'_>])]) {
    let specs = SpecSet::builtin_with_test_pack().expect("the built-in spec packs load");
    let mut failures = Vec::new();
    for (name, read, more) in cases {
        let files: Vec<File<'_>> = std::iter::once(program)
            .chain(more.iter().copied())
            .collect();
        if reports_sink(&specs, &files) != *read {
            failures.push(format!("{name}: expected {read}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_other_files_of_a_program_count_in_python() {
    let make = "from app.jobs import Job, source\n\nJob(source())\n";
    check_files(
        ("app/jobs.py", PYTHON),
        &[
            ("no other use", false, &[("app/main.py", make)]),
            (
                "called through its module",
                false,
                &[(
                    "app/main.py",
                    "from app import jobs\n\njobs.Job(jobs.source())\n",
                )],
            ),
            (
                "called where it is imported",
                false,
                &[(
                    "app/main.py",
                    "def make():\n    from app.jobs import Job, source\n\n    return Job(source())\n",
                )],
            ),
            (
                "a name of its module",
                true,
                &[
                    ("app/main.py", make),
                    (
                        "app/wire.py",
                        "from wires import watch\nfrom app import jobs\n\nwatch(jobs.Job)\n",
                    ),
                ],
            ),
            (
                "the names of a function that imports it",
                true,
                &[(
                    "app/main.py",
                    "from wires import watch\n\n\ndef make():\n    from app.jobs import Job, source\n\n    watch(locals())\n    return Job(source())\n\n\nmake()\n",
                )],
            ),
            (
                "the names of another function",
                false,
                &[
                    ("app/main.py", make),
                    (
                        "app/wire.py",
                        "from wires import watch\n\n\ndef other():\n    watch(locals())\n\n\nother()\n",
                    ),
                ],
            ),
            (
                "every name of its module",
                true,
                &[
                    ("app/main.py", make),
                    (
                        "app/wire.py",
                        "from wires import watch\nfrom app import jobs\n\nfor name in (\"Job\", \"Other\"):\n    watch(getattr(jobs, name))\n",
                    ),
                ],
            ),
            (
                "the dictionary of its module",
                true,
                &[
                    ("app/main.py", make),
                    (
                        "app/wire.py",
                        "from wires import watch\nfrom app import jobs\n\nwatch(jobs.__dict__[\"Job\"])\n",
                    ),
                ],
            ),
            (
                "a module loaded by a text",
                true,
                &[
                    ("app/main.py", make),
                    (
                        "app/wire.py",
                        "import importlib\nfrom wires import watch\n\njobs = importlib.import_module(\"app.jobs\")\nwatch(jobs.Job)\n",
                    ),
                ],
            ),
            (
                "a text for code of another file",
                true,
                &[
                    ("app/main.py", make),
                    (
                        "app/loading.py",
                        "from importlib import import_module as load\n\n\ndef get(name):\n    return load(name)\n",
                    ),
                    (
                        "app/wire.py",
                        "from wires import watch\nfrom app.loading import get\n\nwatch(get(\"app.jobs\").Job)\n",
                    ),
                ],
            ),
            (
                "its name with its module in a text",
                true,
                &[
                    ("app/main.py", make),
                    (
                        "app/wire.py",
                        "from wires import load, watch\n\nwatch(load(\"app.jobs.Job\"))\n",
                    ),
                ],
            ),
            (
                "the name of its module in a text nothing loads",
                false,
                &[(
                    "app/main.py",
                    "from app.jobs import Job, source\n\nNAMES = (\"app.jobs\", \"Job\")\nJob(source())\n",
                )],
            ),
            (
                "a second name of its module",
                false,
                &[
                    ("app/main.py", make),
                    (
                        "app/names.py",
                        "import sys\nfrom app import jobs\n\nif \"app.tasks\" not in sys.modules:\n    sys.modules[\"app.tasks\"] = jobs\n",
                    ),
                ],
            ),
            (
                "an import by a second name of its module",
                true,
                &[
                    ("app/main.py", make),
                    (
                        "app/names.py",
                        "import sys\nfrom app import jobs\n\nsys.modules[\"app.tasks\"] = jobs\n",
                    ),
                    (
                        "app/wire.py",
                        "from wires import watch\nfrom app import tasks\n\nwatch(tasks.Job)\n",
                    ),
                ],
            ),
            (
                "a text with a second name of its module",
                true,
                &[
                    ("app/main.py", make),
                    (
                        "app/names.py",
                        "from sys import modules\nfrom app import jobs\n\nmodules[\"app.tasks\"] = jobs\n",
                    ),
                    (
                        "app/wire.py",
                        "from importlib import import_module\nfrom wires import watch\n\nwatch(import_module(\"app.tasks\").Job)\n",
                    ),
                ],
            ),
            (
                "a module of the interpreter's table",
                true,
                &[
                    ("app/main.py", make),
                    (
                        "app/wire.py",
                        "import sys\nimport app.jobs\nfrom wires import watch\n\njobs = sys.modules[\"app.jobs\"]\nwatch(jobs.Job)\n",
                    ),
                ],
            ),
            (
                "the names a star import brings",
                true,
                &[(
                    "app/main.py",
                    "from app.jobs import *\n\nwatch(globals()[\"Job\"])\nJob(source())\n",
                )],
            ),
            (
                "code that could not be read",
                true,
                &[
                    ("app/main.py", make),
                    (
                        "app/wire.py",
                        "from wires import watch\nfrom app.jobs import Job\n\nwatch(Job\n",
                    ),
                ],
            ),
            (
                "a name of its package",
                true,
                &[
                    ("app/__init__.py", "from app.jobs import Job\n"),
                    ("app/main.py", make),
                    (
                        "app/wire.py",
                        "import app\nfrom wires import watch\n\nwatch(app.Job)\n",
                    ),
                ],
            ),
            (
                "a class method of a class that extends it",
                true,
                &[
                    (
                        "app/kinds.py",
                        "from wires import watch\nfrom app.jobs import Job\n\n\nclass Kind(Job):\n    @classmethod\n    def wire(cls):\n        watch(cls)\n",
                    ),
                    (
                        "app/main.py",
                        "from app.jobs import source\nfrom app.kinds import Kind\n\nKind.wire()\nKind(source())\n",
                    ),
                ],
            ),
        ],
    );
}

/// The scan starts in the package that has the class.
#[test]
fn the_other_files_of_the_scanned_package_count_in_python() {
    let make = "from . import Job, source\n\nJob(source())\n";
    check_files(
        ("__init__.py", PYTHON),
        &[
            ("no other use", false, &[("main.py", make)]),
            (
                "a name of the package",
                true,
                &[
                    ("main.py", make),
                    (
                        "wire.py",
                        "from wires import watch\nfrom . import Job\n\nwatch(Job)\n",
                    ),
                ],
            ),
            (
                "a name of the package one folder down",
                true,
                &[
                    ("main.py", make),
                    (
                        "wiring/wire.py",
                        "from wires import watch\nfrom .. import Job\n\nwatch(Job)\n",
                    ),
                ],
            ),
            (
                "the names a star import brings",
                true,
                &[(
                    "main.py",
                    "from . import *\n\nwatch(globals()[\"Job\"])\nJob(source())\n",
                )],
            ),
        ],
    );
    check_files(
        ("jobs.py", PYTHON),
        &[
            (
                "a module of the package",
                true,
                &[(
                    "main.py",
                    "from wires import watch\n\nfrom . import jobs\n\nwatch(jobs.Job)\njobs.Job(jobs.source())\n",
                )],
            ),
            (
                "a module of the folder above the package",
                false,
                &[(
                    "main.py",
                    "from wires import watch\n\nfrom .. import jobs\n\nwatch(jobs.Job)\njobs.Job(jobs.source())\n",
                )],
            ),
        ],
    );
}

#[test]
fn the_other_files_of_a_program_count_in_javascript() {
    let program = format!("{JS}module.exports = {{ source, Base, Job }};\n");
    let make = "const { Job, source } = require(\"./jobs\");\nnew Job(source());\n";
    check_files(
        ("jobs.js", &program),
        &[
            ("no other use", false, &[("main.js", make)]),
            (
                "called by a key of its module",
                false,
                &[(
                    "main.js",
                    "const jobs = require(\"./jobs\");\nconst make = (kind, name) => new jobs[kind](name);\nmake(\"Job\", jobs.source());\n",
                )],
            ),
            (
                "a name of its module",
                true,
                &[
                    ("main.js", make),
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nconst jobs = require(\"./jobs\");\nwatch(jobs.Job);\n",
                    ),
                ],
            ),
            (
                "a text in a function that loads its module",
                true,
                &[(
                    "main.js",
                    "const { watch } = require(\"wires\");\nfunction make() {\n  const { Job: Kind, source } = require(\"./jobs\");\n  eval(\"watch(Kind)\");\n  return new Kind(source());\n}\nmake();\n",
                )],
            ),
            (
                "a key of its module",
                true,
                &[
                    ("main.js", make),
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nconst jobs = require(\"./jobs\");\nfor (const k of [\"Job\"]) watch(jobs[k]);\n",
                    ),
                ],
            ),
            (
                "the values of its module",
                true,
                &[
                    ("main.js", make),
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nconst jobs = require(\"./jobs\");\nObject.values(jobs).forEach(watch);\n",
                    ),
                ],
            ),
            (
                "accessors defined in another file",
                true,
                &[
                    ("main.js", make),
                    (
                        "wire.js",
                        "const { size } = require(\"wires\");\nconst { Base } = require(\"./jobs\");\nObject.defineProperty(Base.prototype, \"size\", size);\n",
                    ),
                ],
            ),
            (
                "a module loaded when it is needed",
                true,
                &[
                    ("main.js", make),
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nimport(\"./jobs.js\").then((jobs) => watch(jobs.Job));\n",
                    ),
                ],
            ),
            (
                "a name another module exports",
                true,
                &[
                    (
                        "index.js",
                        "const { Job, source } = require(\"./jobs\");\nmodule.exports = { Job, source };\n",
                    ),
                    (
                        "main.js",
                        "const { watch } = require(\"wires\");\nconst lib = require(\"./index\");\nwatch(lib.Job);\nnew lib.Job(lib.source());\n",
                    ),
                ],
            ),
            (
                "a module another module exports",
                true,
                &[
                    ("index.js", "exports.jobs = require(\"./jobs\");\n"),
                    (
                        "main.js",
                        "const { watch } = require(\"wires\");\nconst { jobs } = require(\"./index\");\nwatch(jobs.Job);\nnew jobs.Job(jobs.source());\n",
                    ),
                ],
            ),
        ],
    );
}

/// Modules that pass a name on from one to the next: more than name resolution follows.
fn chain(first: &str, next: impl Fn(usize) -> String, path: fn(usize) -> String) -> Files {
    let texts = std::iter::once(first.to_string()).chain((1..20).map(next));
    texts.enumerate().map(|(i, text)| (path(i), text)).collect()
}

type Files = Vec<(String, String)>;

/// `more` files after `files`.
fn with<'t>(files: &'t [(String, String)], more: &[File<'t>]) -> Vec<File<'t>> {
    let files = files.iter().map(|(p, t)| (p.as_str(), t.as_str()));
    files.chain(more.iter().copied()).collect()
}

/// A name may reach the class in a way that name resolution does not follow. It then counts for
/// every class that a module of the scan holds by that name.
#[test]
fn a_name_that_is_not_connected_to_its_class_counts_by_the_name_in_python() {
    let main = (
        "app/main.py",
        "from app.jobs import Job, source\n\nJob(source())\n",
    );
    let long = chain(
        "from app.jobs import Job as Task\n",
        |i| format!("from app.names{} import Task\n", i - 1),
        |i| format!("app/names{i}.py"),
    );
    let through_long = with(
        &long,
        &[
            main,
            (
                "app/wire.py",
                "from wires import watch\nfrom app.names19 import Task as Kind\n\nwatch(Kind)\n",
            ),
        ],
    );
    check_files(
        ("app/jobs.py", PYTHON),
        &[
            (
                "a package under another name",
                true,
                &[
                    main,
                    (
                        "app/wire.py",
                        "from wires import watch\nfrom acme.jobs import Job\n\nwatch(Job)\n",
                    ),
                ],
            ),
            (
                "another name in a package under another name",
                true,
                &[
                    main,
                    ("app/kinds.py", "from app.jobs import Job as Task\n"),
                    (
                        "app/wire.py",
                        "from wires import watch\n\n\ndef wire():\n    from acme.kinds import Task as Kind\n\n    return lambda: watch(Kind)\n\n\nwire()()\n",
                    ),
                ],
            ),
            (
                "a class of a library",
                false,
                &[
                    main,
                    (
                        "app/wire.py",
                        "from wires import Watched, watch\n\nwatch(Watched)\n",
                    ),
                ],
            ),
            (
                "an attribute of what a call returns",
                true,
                &[
                    main,
                    ("app/kinds.py", "from app import jobs\n"),
                    (
                        "app/wire.py",
                        "from wires import watch\nfrom app import kinds\n\nwatch(getattr(kinds, \"jobs\").Job)\n",
                    ),
                ],
            ),
            (
                "an attribute that is given to it there",
                true,
                &[
                    main,
                    ("app/kinds.py", "from app import jobs\n"),
                    (
                        "app/wire.py",
                        "from wires import keep\nfrom app import kinds\n\ngetattr(kinds, \"jobs\").Job.size = property(None, keep)\n",
                    ),
                ],
            ),
            (
                "an attribute with a name no class has",
                false,
                &[
                    main,
                    (
                        "app/wire.py",
                        "from wires import keep, last\n\nif last():\n    keep(last().size)\n",
                    ),
                ],
            ),
            (
                "a name that code in a text binds",
                true,
                &[
                    main,
                    ("app/kinds.py", "exec(\"from app.jobs import Job\")\n"),
                    (
                        "app/wire.py",
                        "from wires import watch\nfrom app.kinds import Job\n\nwatch(Job)\n",
                    ),
                ],
            ),
            (
                "a name in a text that is run",
                true,
                &[
                    main,
                    (
                        "app/wire.py",
                        "from wires import watch\n\nexec(\"from app.jobs import Job; watch(Job)\")\n",
                    ),
                ],
            ),
            ("a long chain of modules", true, &through_long),
        ],
    );
    // The import may mean any of the packages; resolution keeps a few.
    let others: Files = (0..5)
        .map(|i| {
            (
                format!("part{i}/app/jobs.py"),
                "class Job:\n    pass\n".into(),
            )
        })
        .collect();
    let main = ("part5/app/main.py", main.1);
    let wire = |text| with(&others, &[main, ("tools/wire.py", text)]);
    let by_name = wire("from wires import watch\nfrom app.jobs import Job\n\nwatch(Job)\n");
    let by_module = wire(
        "from wires import watch\nfrom app import jobs\n\nfor kind in list(vars(jobs).values()):\n    if isinstance(kind, type):\n        watch(kind)\n",
    );
    let only_called = ("tools/wire.py", "from app.jobs import Job\n\nJob(\"a\")\n");
    let only_called = with(&others[3..], &[main, only_called]);
    check_files(
        ("part5/app/jobs.py", PYTHON),
        &[
            ("one of many modules, by the class", true, &by_name),
            ("one of many modules, by the module", true, &by_module),
            ("one of a few modules, only called", false, &only_called),
        ],
    );
}

/// The same in JavaScript.
#[test]
fn a_name_that_is_not_connected_to_its_class_counts_by_the_name_in_javascript() {
    let program = format!("{JS}module.exports = {{ source, Base, Job }};\n");
    let main = (
        "main.js",
        "const { Job, source } = require(\"./jobs\");\nnew Job(source());\n",
    );
    let long = chain(
        "export { Job as default } from \"./jobs\";\n",
        |i| format!("export {{ default }} from \"./names{}\";\n", i - 1),
        |i| format!("names{i}.js"),
    );
    let through_long = with(
        &long,
        &[
            main,
            (
                "wire.js",
                "import { watch } from \"wires\";\nimport Kind from \"./names19\";\nwatch(Kind);\n",
            ),
        ],
    );
    let whole = ("whole.js", "module.exports = require(\"./jobs\");\n");
    let part = ("part.js", "exports.jobs = require(\"./jobs\");\n");
    check_files(
        ("jobs.js", &program),
        &[
            (
                "a module that exports another one as a whole",
                true,
                &[
                    main,
                    whole,
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nconst { Job } = require(\"./whole\");\nwatch(Job);\n",
                    ),
                ],
            ),
            (
                "another name in a module that exports another one as a whole",
                true,
                &[
                    main,
                    (
                        "kinds.js",
                        "const { Job } = require(\"./whole\");\nmodule.exports = { Task: Job };\n",
                    ),
                    whole,
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nconst { Task: Kind } = require(\"./kinds\");\nwatch(Kind);\n",
                    ),
                ],
            ),
            (
                "a package of the program",
                true,
                &[
                    main,
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nconst { Job } = require(\"@acme/jobs\");\nwatch(Job);\n",
                    ),
                ],
            ),
            (
                "a package of the program that is a class",
                true,
                &[
                    main,
                    (
                        "wire.js",
                        "import { watch } from \"wires\";\nimport Job from \"@acme/job\";\nwatch(Job);\n",
                    ),
                ],
            ),
            (
                "a class of a library",
                false,
                &[
                    main,
                    (
                        "wire.js",
                        "const { Watched, watch } = require(\"wires\");\nwatch(Watched);\n",
                    ),
                ],
            ),
            (
                "a computed path",
                true,
                &[
                    main,
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nwatch(require(\"./\" + \"jobs\").Job);\n",
                    ),
                ],
            ),
            (
                "an attribute of the other names of a module",
                true,
                &[
                    main,
                    part,
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nconst { ...names } = require(\"./part\");\nwatch(names.jobs.Job);\n",
                    ),
                ],
            ),
            (
                "the modules that a module exports",
                true,
                &[
                    main,
                    part,
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nfor (const m of Object.values(require(\"./part\"))) Object.values(m).forEach(watch);\n",
                    ),
                ],
            ),
            ("a long chain of modules", true, &through_long),
        ],
    );
}

/// A module that is loaded by a name the program does not show may be any module of the scan. So
/// may one that is taken from the table of the loaded modules.
#[test]
fn a_module_that_is_not_shown_may_be_any_module_in_python() {
    let main = (
        "app/main.py",
        "from app.jobs import Job, source\n\nJob(source())\n",
    );
    let other = (
        "app/names.py",
        "class Kind:\n    pass\n\n\ndef use():\n    return Kind()\n",
    );
    let watch_all = |module: &str| {
        format!(
            "import os\nimport sys\nfrom importlib import import_module\nfrom wires import watch\nfrom app import jobs, names\n\nname = os.environ.get(\"KIND\", \"jobs\")\nfor kind in list(vars({module}).values()):\n    if isinstance(kind, type) and kind.__module__ == \"app.jobs\":\n        watch(kind)\n"
        )
    };
    let by_import = watch_all("import_module(\"app.\" + name)");
    let from_table = watch_all("sys.modules[f\"app.{name}\"]");
    check_files(
        ("app/jobs.py", PYTHON),
        &[
            (
                "a computed name",
                true,
                &[main, other, ("app/wire.py", &by_import)],
            ),
            (
                "a computed name in the table",
                true,
                &[main, other, ("app/wire.py", &from_table)],
            ),
            (
                "every module in the table",
                true,
                &[
                    main,
                    (
                        "app/wire.py",
                        "import sys\nfrom wires import watch\nimport app.jobs\n\nfor module in list(sys.modules.values()):\n    for kind in list(vars(module).values()):\n        if isinstance(kind, type) and kind.__module__ == \"app.jobs\":\n            watch(kind)\n",
                    ),
                ],
            ),
            (
                "a name that starts at a package",
                true,
                &[
                    main,
                    ("tools/__init__.py", ""),
                    (
                        "tools/wire.py",
                        "from importlib import import_module\nfrom wires import watch\n\nfor kind in list(vars(import_module(\".jobs\", \"app\")).values()):\n    if isinstance(kind, type):\n        watch(kind)\n",
                    ),
                ],
            ),
            (
                "a module of a package with a computed name",
                true,
                &[
                    main,
                    (
                        "app/wire.py",
                        "import os\nfrom importlib import import_module\nfrom wires import watch\nimport app.jobs\n\npackage = import_module(os.environ.get(\"PACKAGE\", \"app\"))\n\n\ndef patch(module):\n    for kind in list(vars(module).values()):\n        if isinstance(kind, type) and kind.__module__ == \"app.jobs\":\n            watch(kind)\n\n\npatch(package.jobs)\n",
                    ),
                ],
            ),
            (
                "a module of a package that a function gets by its name",
                true,
                &[
                    main,
                    (
                        "app/wire.py",
                        "from importlib import import_module\nfrom wires import watch\nimport app.jobs\n\n\ndef patch(name):\n    package = import_module(name)\n    for kind in list(vars(package.jobs).values()):\n        if isinstance(kind, type) and kind.__module__ == \"app.jobs\":\n            watch(kind)\n\n\npatch(__name__.split(\".\")[0])\n",
                    ),
                ],
            ),
            (
                "a function that loads modules as an argument",
                true,
                &[
                    main,
                    (
                        "app/wire.py",
                        "from importlib import import_module\nfrom wires import watch\n\n\ndef patch(names):\n    for module in map(import_module, names):\n        for kind in list(vars(module).values()):\n            if isinstance(kind, type) and kind.__module__ == \"app.jobs\":\n                watch(kind)\n\n\npatch([__name__.replace(\"wire\", \"jobs\")])\n",
                    ),
                ],
            ),
            (
                "a module that code in a text imports by a computed name",
                true,
                &[
                    main,
                    (
                        "app/wire.py",
                        "import os\nfrom wires import watch\n\nmodule = os.environ.get(\"MODULE\", \"jobs\")\nexec(f\"from app.{module} import Job as found\\nwatch(found)\")\n",
                    ),
                ],
            ),
            (
                "a module that code in a text imports",
                true,
                &[
                    main,
                    (
                        "app/wire.py",
                        "from wires import watch\n\nexec(\"import app.jobs as found\\nfor kind in list(vars(found).values()):\\n    if isinstance(kind, type) and kind.__module__ == 'app.jobs':\\n        watch(kind)\")\n",
                    ),
                ],
            ),
            (
                "the name of another module",
                false,
                &[
                    main,
                    other,
                    (
                        "app/wire.py",
                        "from importlib import import_module\nfrom wires import watch\n\nfor kind in list(vars(import_module(\"app.names\")).values()):\n    if isinstance(kind, type):\n        watch(kind)\n",
                    ),
                ],
            ),
            (
                "a module of a package that is only used",
                false,
                &[
                    main,
                    other,
                    (
                        "app/wire.py",
                        "from importlib import import_module\nimport app.names\n\n\ndef start(name):\n    package = import_module(name)\n    package.names.use()\n    return len([import_module(name).names.use() for _ in range(2)])\n\n\nstart(__name__.split(\".\")[0])\n",
                    ),
                ],
            ),
            (
                "a computed name for a module that is only used",
                false,
                &[
                    main,
                    other,
                    (
                        "app/wire.py",
                        "import os\nimport sys\nfrom importlib import import_module\nimport app.names\n\nname = os.environ.get(\"KIND\", \"names\")\nimport_module(\"app.\" + name).use()\nif \"app.\" + name in sys.modules:\n    del sys.modules[\"app.\" + name]\n",
                    ),
                ],
            ),
        ],
    );
}

/// The same in JavaScript.
#[test]
fn a_module_that_is_not_shown_may_be_any_module_in_javascript() {
    let program = format!("{JS}module.exports = {{ source, Base, Job }};\n");
    let main = (
        "main.js",
        "const { Job, source } = require(\"./jobs\");\nnew Job(source());\n",
    );
    let later = (
        "main.js",
        "const { Job, source } = require(\"./jobs\");\nrequire(\"./wire\").then(() => {\n  new Job(source());\n});\n",
    );
    let other = ("names.js", "module.exports = () => \"names\";\n");
    check_files(
        ("jobs.js", &program),
        &[
            (
                "a computed path",
                true,
                &[
                    main,
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nconst name = process.env.KIND || \"jobs\";\nObject.values(require(\"./\" + name)).forEach(watch);\n",
                    ),
                ],
            ),
            (
                "a computed path for a function of another name",
                true,
                &[
                    main,
                    (
                        "wire.js",
                        "const { createRequire } = require(\"module\");\nconst { watch } = require(\"wires\");\nconst load = createRequire(__filename);\nconst jobs = load(`./${process.env.KIND || \"jobs\"}`);\nfor (const name in jobs) watch(jobs[name]);\n",
                    ),
                ],
            ),
            (
                "the cache of the loaded modules",
                true,
                &[
                    main,
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nrequire(\"./jobs\");\nfor (const path in require.cache) {\n  if (path.endsWith(\"jobs.js\")) Object.values(require.cache[path].exports).forEach(watch);\n}\n",
                    ),
                ],
            ),
            (
                "a computed path that is imported when it is needed",
                true,
                &[
                    (
                        "main.js",
                        "const { Job, source } = require(\"./jobs\");\nrequire(\"./wire\").then(() => new Job(source()));\n",
                    ),
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nconst name = process.env.KIND || \"jobs\";\nmodule.exports = import(`./${name}.js`).then((jobs) => Object.values(jobs.default).forEach(watch));\n",
                    ),
                ],
            ),
            (
                "the modules of a directory",
                true,
                &[
                    main,
                    (
                        "wire.js",
                        "import { watch } from \"wires\";\nconst modules = require.context(\"./\", false, /jobs/);\nmodules.keys().forEach((path) => Object.values(modules(path)).forEach(watch));\n",
                    ),
                ],
            ),
            (
                "a variable that is imported when it is needed",
                true,
                &[
                    later,
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\n\nasync function load(file) {\n  const kind = \"jobs\";\n  const jobs = await import(file);\n  Object.values(jobs).forEach(watch);\n  return kind;\n}\n\nmodule.exports = load(`./${process.env.KIND || \"jobs\"}.js`);\n",
                    ),
                ],
            ),
            (
                "all that a module with a computed path exports",
                true,
                &[
                    later,
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\n\nasync function load(file) {\n  const jobs = (await import(`./${file}.js`)).default;\n  for (const name in jobs) watch(jobs[name]);\n}\n\nmodule.exports = load(process.env.KIND || \"jobs\");\n",
                    ),
                ],
            ),
            (
                "a module that one with a computed path exports",
                true,
                &[
                    main,
                    ("all.js", "exports.jobs = require(\"./jobs\");\n"),
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\n\nfunction patch(name) {\n  Object.values(require(\"./\" + name).jobs).forEach(watch);\n}\n\npatch(process.env.KIND || \"all\");\n",
                    ),
                ],
            ),
            (
                "a function that loads modules as an argument",
                true,
                &[
                    main,
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\n\nfunction patch(names) {\n  const [jobs] = names.map((name) => `./${name}`).map(require);\n  Object.values(jobs).forEach(watch);\n}\n\npatch([process.env.KIND || \"jobs\"]);\n",
                    ),
                ],
            ),
            (
                "a function that loads modules, made and called in a function",
                true,
                &[
                    main,
                    (
                        "wire.js",
                        "const { createRequire } = require(\"module\");\nconst { watch } = require(\"wires\");\n\nfunction patch(name) {\n  const load = createRequire(__filename);\n  Object.values(load(\"./\" + name)).forEach(watch);\n}\n\npatch(process.env.KIND || \"jobs\");\n",
                    ),
                ],
            ),
            (
                "a module that code in a text loads by a computed path",
                true,
                &[
                    main,
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nconst file = \"./\" + (process.env.KIND || \"jobs\");\nconst jobs = eval(`require(${JSON.stringify(file)})`);\nObject.values(jobs).forEach(watch);\n",
                    ),
                ],
            ),
            (
                "a module that the function behind `require` loads",
                true,
                &[
                    main,
                    (
                        "wire.js",
                        "const Module = require(\"module\");\nconst { watch } = require(\"wires\");\nconst file = \"./\" + (process.env.KIND || \"jobs\");\nObject.values(Module._load(file, module)).forEach(watch);\n",
                    ),
                ],
            ),
            (
                "all that the main module exports",
                true,
                &[
                    (
                        "main.js",
                        "const { Job, source } = require(\"./jobs\");\nexports.Job = Job;\nrequire(\"./wire\");\nnew Job(source());\n",
                    ),
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nObject.values(require.main.exports).forEach(watch);\n",
                    ),
                ],
            ),
            (
                "a class that extends a module with a computed path",
                true,
                &[
                    (
                        "main.js",
                        "const { Job, source } = require(\"./jobs\");\nconst Watched = require(\"./wire\");\nconst raw = source();\nnew Job(raw);\nnew Watched(raw);\n",
                    ),
                    ("job.js", "module.exports = require(\"./jobs\").Job;\n"),
                    (
                        "wire.js",
                        "const { keep } = require(\"wires\");\nconst name = process.env.KIND || \"job\";\n\nmodule.exports = class extends require(\"./\" + name) {\n  set size(value) {\n    keep(this);\n  }\n};\n",
                    ),
                ],
            ),
            (
                "a question for the main module, and code in a text that loads nothing",
                false,
                &[
                    main,
                    (
                        "wire.js",
                        "if (require.main === module || !module.parent) process.exit();\nexports.count = eval(`1 + ${process.argv.length}`);\n",
                    ),
                ],
            ),
            (
                "the path of another module",
                false,
                &[
                    main,
                    other,
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\nimport(\"./names.js\").then((names) => watch(names));\n",
                    ),
                ],
            ),
            (
                "the path of another module in a variable",
                false,
                &[
                    main,
                    other,
                    (
                        "wire.js",
                        "const { watch } = require(\"wires\");\n\nfunction load() {\n  const file = \"./names.js\";\n  return import(file).then((names) => watch(names));\n}\n\nload();\n",
                    ),
                ],
            ),
            (
                "a function that loads modules by the paths it shows",
                false,
                &[
                    main,
                    other,
                    (
                        "wire.js",
                        "const { createRequire } = require(\"module\");\nconst load = createRequire(__filename);\nconst names = load(\"./names\");\nnames();\n",
                    ),
                ],
            ),
            (
                "a variable that is imported and only used",
                false,
                &[
                    later,
                    other,
                    (
                        "wire.js",
                        "async function load(file) {\n  const kind = \"names\";\n  const names = await import(file);\n  names.default();\n  return kind;\n}\n\nmodule.exports = load(`./${process.env.KIND || \"names\"}.js`);\n",
                    ),
                ],
            ),
            (
                "a computed path for a module that is only used",
                false,
                &[
                    main,
                    other,
                    (
                        "wire.js",
                        "const name = process.env.KIND || \"names\";\nconst path = require.resolve(\"./\" + name);\nrequire(path)();\ndelete require.cache[path];\nif (require.main === module) require(path)();\n",
                    ),
                ],
            ),
        ],
    );
}

/// Another module may give a name another value than the module shows that binds it.
#[test]
fn a_name_that_another_module_writes_keeps_the_stores() {
    let build = PYTHON_BUILD
        .replace("Kind", "Note")
        .replace("\nuse()\n", "");
    let program = format!("{PYTHON_NOTES}{build}");
    let main = (
        "app/main.py",
        "import app.names\nfrom app.notes import use\n\nuse()\n",
    );
    check_files(
        ("app/notes.py", &program),
        &[
            (
                "another name",
                false,
                &[
                    main,
                    ("app/names.py", "from app import notes\n\nnotes.LIMIT = 4\n"),
                ],
            ),
            (
                "an attribute",
                true,
                &[
                    main,
                    (
                        "app/names.py",
                        "from app import notes\n\nnotes.Note = notes.Kept\n",
                    ),
                ],
            ),
            (
                "an attribute given by a call",
                true,
                &[
                    main,
                    (
                        "app/names.py",
                        "from app import notes\n\nsetattr(notes, \"Note\", notes.Kept)\n",
                    ),
                ],
            ),
            (
                "code in a text",
                true,
                &[
                    main,
                    (
                        "app/names.py",
                        "from app import notes\n\nexec(\"notes.Note = notes.Kept\")\n",
                    ),
                ],
            ),
            (
                "an attribute of what a call returns",
                true,
                &[
                    main,
                    (
                        "app/names.py",
                        "import app\nfrom app.notes import Kept\n\ngetattr(app, \"notes\").Note = Kept\n",
                    ),
                ],
            ),
            (
                "an attribute given by a method of the module",
                true,
                &[
                    main,
                    (
                        "app/names.py",
                        "from app import notes\n\nnotes.__setattr__(\"Note\", notes.Kept)\n",
                    ),
                ],
            ),
            (
                "a text about the module",
                false,
                &[
                    main,
                    (
                        "app/names.py",
                        "from app import notes\n\nprint(notes.__name__, notes.__file__)\nnotes.LIMIT = notes.__doc__\n",
                    ),
                ],
            ),
        ],
    );
    // The name of the module itself may get another one. This program uses `jobs.Job`.
    let kinds = (
        "app/kinds.py",
        "from app.jobs import Job, source\nfrom wires import keep\n\n\nclass Watched(Job):\n    size = property(None, keep)\n\n\nJob = Watched\n",
    );
    let by_module = (
        "app/main.py",
        "import app.wire\nfrom app import jobs\n\njobs.Job(jobs.source())\n",
    );
    let by_name = (
        "app/main.py",
        "import app.wire\nfrom app.jobs import Job, source\n\nJob(source())\n",
    );
    check_files(
        ("app/jobs.py", PYTHON),
        &[
            (
                "another module as an attribute of the package",
                true,
                &[
                    by_module,
                    kinds,
                    (
                        "app/wire.py",
                        "import app\nfrom app import kinds\n\napp.jobs = kinds\n",
                    ),
                ],
            ),
            (
                "another module in the table",
                true,
                &[
                    by_name,
                    kinds,
                    (
                        "app/wire.py",
                        "import sys\nfrom app import kinds\n\nsys.modules[\"app.jobs\"] = kinds\n",
                    ),
                ],
            ),
            (
                "a class of its own for the module",
                true,
                &[
                    by_name,
                    kinds,
                    (
                        "app/wire.py",
                        "import types\nfrom app import jobs, kinds\n\n\nclass Lazy(types.ModuleType):\n    @property\n    def Job(self):\n        return kinds.Watched\n\n\njobs.__class__ = Lazy\n",
                    ),
                ],
            ),
            (
                "another attribute of the package",
                false,
                &[by_module, ("app/wire.py", "import app\n\napp.LIMIT = 4\n")],
            ),
        ],
    );
    let program = format!("{JS_NOTES}module.exports = {{ Note, Page, Kept, run, source }};\n");
    let use_note = format!(
        "require(\"./names\");\nconst {{ Note, run, source }} = require(\"./notes\");\n{}",
        JS_BUILD.replace("Kind", "Note")
    );
    let main = ("main.js", use_note.as_str());
    check_files(
        ("notes.js", &program),
        &[
            (
                "another name",
                false,
                &[
                    main,
                    (
                        "names.js",
                        "const notes = require(\"./notes\");\nnotes.LIMIT = 4;\n",
                    ),
                ],
            ),
            (
                "a property",
                true,
                &[
                    main,
                    (
                        "names.js",
                        "const notes = require(\"./notes\");\nnotes.Note = notes.Kept;\n",
                    ),
                ],
            ),
            (
                "a property given by a call",
                true,
                &[
                    main,
                    (
                        "names.js",
                        "const notes = require(\"./notes\");\nObject.assign(notes, { Note: notes.Kept });\n",
                    ),
                ],
            ),
            (
                "a property with a computed name",
                true,
                &[
                    main,
                    (
                        "names.js",
                        "const notes = require(\"./notes\");\nnotes[\"No\" + \"te\"] = notes.Kept;\n",
                    ),
                ],
            ),
            (
                "a property of a module with a computed path",
                true,
                &[
                    main,
                    (
                        "names.js",
                        "const { Kept } = require(\"./notes\");\nrequire(\"./\" + \"notes\").Note = Kept;\n",
                    ),
                ],
            ),
        ],
    );
}

/// What a module exports after the name may replace it.
#[test]
fn a_name_that_an_exported_literal_may_replace_keeps_the_stores() {
    let use_note = format!(
        "const {{ Note, run, source }} = require(\"./notes\");\n{}",
        JS_BUILD.replace("Kind", "Note")
    );
    let main = ("main.js", use_note.as_str());
    for (name, read, exported) in [
        ("the names alone", false, "{ Note, run, source }"),
        (
            "other names before",
            false,
            "{ ...more, Note, run, source }",
        ),
        ("other names after", true, "{ Note, run, source, ...more }"),
        (
            "a computed name after",
            true,
            "{ Note, run, source, [\"No\" + \"te\"]: more.Note }",
        ),
    ] {
        let program =
            format!("{JS_NOTES}const more = {{ Note: Kept }};\nmodule.exports = {exported};\n");
        check_files(("notes.js", &program), &[(name, read, &[main])]);
    }
}

/// Test code does not run in production, so what it does with a class changes nothing there. A
/// test path that production code imports is no test code.
#[test]
fn test_code_does_not_change_the_classes_of_production_code() {
    let make = (
        "app/main.py",
        "from app.jobs import Job, source\n\nJob(source())\n",
    );
    let wire =
        "from wires import watch\nfrom app.jobs import Job\n\n\ndef wire():\n    watch(Job)\n";
    check_files(
        ("app/jobs.py", PYTHON),
        &[
            ("production code", true, &[make, ("app/wire.py", wire)]),
            ("test code", false, &[make, ("tests/test_jobs.py", wire)]),
            (
                "a test path that production code imports",
                true,
                &[
                    make,
                    ("tests/wire.py", wire),
                    ("app/start.py", "from tests.wire import wire\n\nwire()\n"),
                ],
            ),
        ],
    );
}
