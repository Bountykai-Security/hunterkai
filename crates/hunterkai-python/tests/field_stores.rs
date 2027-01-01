//! Replaced field stores ([`hunterkai_ir::field_stores`]): the bounds of the search and the
//! functions it leaves alone. `tests/golden/field_stores.py` shows what it finds.

mod common;

use std::fmt::Write;

use hunterkai_ir::Function;
use hunterkai_ir::field_stores::{MAX_BRANCHES, MAX_OBJECTS, TouchedFields};
use hunterkai_ir::uses::Use;

/// The function named `name` of a lowered snippet.
fn function(src: &str, name: &str) -> Function {
    let m = common::lower(src.as_bytes(), "m.py");
    m.functions
        .into_iter()
        .find(|f| f.name == name)
        .expect("the function is lowered")
}

fn replaced(f: &Function) -> Vec<u32> {
    f.field_stores
        .objects
        .iter()
        .flat_map(|o| o.stores.iter().map(|s| s.store))
        .collect()
}

/// A constructor whose second store is nested in `depth` branches; the others raise.
fn nested(depth: u32) -> String {
    let mut src =
        String::from("class Job:\n    def __init__(self, name):\n        self.a = name\n");
    for i in 0..depth {
        let pad = "    ".repeat(i as usize + 2);
        let _ = writeln!(src, "{pad}if name:\n{pad}    raise ValueError\n{pad}else:");
    }
    let _ = writeln!(src, "{}self.a = 2", "    ".repeat(depth as usize + 2));
    src
}

#[test]
fn branches_are_taken_apart_to_a_depth() {
    let f = function(&nested(MAX_BRANCHES), "__init__");
    assert_eq!(replaced(&f), vec![0]);
    assert!(!f.field_stores.cut);
    let f = function(&nested(MAX_BRANCHES + 1), "__init__");
    assert!(replaced(&f).is_empty());
    assert!(f.field_stores.cut);
    assert_eq!(f.field_stores.keeps_receiver, Some(vec![]));
}

/// Python compares names by a normal form, so a file with a name in another form is marked.
#[test]
fn a_file_with_a_name_in_another_form_is_marked() {
    let is_marked = |src: &str| common::lower(src.as_bytes(), "m.py").respelled_names;
    for src in [
        "\u{ff53}ize = 1\n",
        "job.\u{ff53}ize = 1\n",
        "run(\u{ff53}ize=1)\n",
        "class \u{ff2a}ob:\n    pass\n",
        "def run(\u{ff53}ize):\n    pass\n",
        "from jobs import \u{ff2a}ob\n",
        "import jobs as \u{ff4a}obs\n",
        "from \u{ff4a}obs import Job\n",
        "gro\u{308}\u{df}e = 1\n",
        "def run(size: \u{ff33}ize):\n    pass\n",
        "def run(size: 'Optional[\u{ff33}ize]'):\n    pass\n",
    ] {
        assert!(is_marked(src), "{src}");
    }
    for src in [
        "size = 1\n",
        "gr\u{f6}\u{df}e = \u{3bb}.\u{540d}\u{524d}\n",
        "\u{646}\u{627}\u{645} = \u{928}\u{93e}\u{92e}\n",
        "size: Annotated[Size, Doc(\"\u{2026}\")] = 1\n",
        "size = \"\u{ff53}ize\"  # \u{ff53}ize\n",
    ] {
        assert!(!is_marked(src), "{src}");
    }
}

#[test]
fn a_function_may_build_many_objects() {
    let mut src = String::from("def build(name):\n");
    for i in 0..MAX_OBJECTS + 1 {
        let _ = writeln!(
            src,
            "    d{i} = {{}}\n    d{i}['a'] = name\n    d{i}['a'] = 'x'"
        );
    }
    let f = function(&src, "build");
    assert_eq!(f.field_stores.objects.len(), MAX_OBJECTS);
    assert!(f.field_stores.cut);
}

#[test]
fn syntax_errors_and_decorated_constructors_show_nothing() {
    let body = "        self.a = name\n        self.a = 1\n";
    let plain = format!("class Job:\n    def __init__(self, name):\n{body}");
    let f = function(&plain, "__init__");
    assert_eq!(replaced(&f), vec![0]);
    let broken = format!("{plain}        self.b = = 2\n");
    let f = function(&broken, "__init__");
    assert!(f.field_stores.is_empty());
    let wrapped = format!("class Job:\n    @traced\n    def __init__(self, name):\n{body}");
    let f = function(&wrapped, "__init__");
    assert!(f.field_stores.is_empty());
}

#[test]
fn many_stores_and_branches_stay_quick() {
    // Every store and every branch of a long constructor is looked at a fixed number of times.
    let mut src = String::from("class Job:\n    def __init__(self, name):\n");
    for i in 0..4000 {
        let _ = writeln!(
            src,
            "        self.f{i} = name\n        if name:\n            self.f{} = 1",
            i / 2
        );
    }
    let f = function(&src, "__init__");
    assert!(f.field_stores.cut);
}

#[test]
fn what_may_define_other_attributes_of_a_class_is_recorded() {
    let src = "\
class A(Base, metaclass=Meta):
    pass


class B(Base, key=Meta):
    pass


class C:
    locals()[\"name\"] = Watched()


class D:
    def names(self):
        return locals()
";
    let m = common::lower(src.as_bytes(), "m.py");
    let changes: Vec<bool> = m.classes.iter().map(|c| c.changes_attributes).collect();
    assert_eq!(changes, vec![true, false, true, false]);
}

#[test]
fn base_constructors_count_where_an_exception_of_them_leaves() {
    let count = |body: &str| {
        let src = format!("class Job(Base):\n    def __init__(self, name):\n{body}");
        function(&src, "__init__").field_stores.base_calls
    };
    assert_eq!(count("        super().__init__(name)\n"), 1);
    assert_eq!(count("        super(Job, self).__init__(name)\n"), 1);
    assert_eq!(count("        Base.__init__(self, name)\n"), 1);
    let after = "        self.a = [n for n in name]\n        super().__init__(self.a)\n";
    assert_eq!(count(after), 1);
    let each = "        if name:\n            super().__init__(name)\n        else:\n            super().__init__(1)\n";
    assert_eq!(count(each), 2);
    for guarded in [
        "        try:\n            super().__init__(name)\n        except ValueError:\n            pass\n",
        "        with lock:\n            super().__init__(name)\n",
        "        for _ in name:\n            super().__init__(name)\n",
        "        JOBS.append(self)\n        super().__init__(name)\n",
        "        self.reset()\n        super().__init__(name)\n",
        "        super().__init__(self.reset())\n",
        "        Base.__init__(name, self)\n",
        "        super(Job, name).__init__(name)\n",
        "        super(pick(self), self).__init__(name)\n",
        "        [super(Job, self).__init__(n) for n in name]\n",
        "        self.a = {n for n in name if super(Job, self).__init__(n)}\n",
        "        {n: Base.__init__(self, n) for n in name}\n",
    ] {
        assert_eq!(count(guarded), 0, "{guarded}");
    }
}

#[test]
fn the_fields_a_constructor_touches_before_a_base_constructor_are_recorded() {
    let before = |body: &str| {
        let src = format!("class Job(Base):\n    def __init__(self, name):\n{body}");
        let TouchedFields { names, any } = function(&src, "__init__").field_stores.before_base;
        assert!(!any, "{body}");
        names.join(" ")
    };
    for (body, names) in [
        ("        super().__init__(name)\n        self.a = 1\n", ""),
        ("        self.a = 1\n        super().__init__(name)\n", "a"),
        (
            "        super().__init__(self.a)\n        self.b = 1\n",
            "a",
        ),
        ("        Base.__init__(self, self.a, kind=self.b)\n", "a b"),
        (
            "        try:\n            self.a = 1\n        finally:\n            self.b += 1\n        super().__init__(name)\n",
            "a b",
        ),
        (
            "        for self.a in name:\n            pass\n        super().__init__(name)\n",
            "a",
        ),
        // Whatever stands before the last one.
        (
            "        super().__init__(name)\n        self.a = 1\n        Other.__init__(self)\n        self.b = 1\n",
            "a",
        ),
    ] {
        assert_eq!(before(body), names, "{body}");
    }
}

#[test]
fn super_with_another_object_than_the_receiver_is_recorded() {
    let of_another = |call: &str| {
        let src = format!("class Job(Base):\n    def run(self, job):\n        {call}\n");
        function(&src, "run").field_stores.super_of_another
    };
    for call in ["super().run(job)", "super(Job, self).run(job)", "super"] {
        assert!(!of_another(call), "{call}");
    }
    for call in ["super(Job, job).run()", "super(Job).run()", "super(*job)"] {
        assert!(of_another(call), "{call}");
    }
}

/// Whoever calls a method on an object relies on it: a second name for the receiver, or a use
/// of it that only the syntax shows, lets the object go.
#[test]
fn a_method_says_whether_it_keeps_its_receiver() {
    let keeps = |definition: &str| {
        let src = format!("class Job:\n    {definition}\n");
        function(&src, "run").field_stores.keeps_receiver
    };
    let with = |body: &str| keeps(&format!("def run(self, job):\n        {body}"));
    for (body, methods) in [
        ("pass", vec![]),
        ("return self.size", vec![]),
        ("self.size = job.size", vec![]),
        (
            "while self.reset(): self.close(self.size)",
            vec!["close", "reset"],
        ),
        ("def hook(size: int) -> list[str]: pass", vec![]),
        ("def hook(size: BOX[job]): pass", vec![]),
        ("class Hook:\n            size: int = 1", vec![]),
        (
            "match job:\n            case hook: hook.size = self.size",
            vec![],
        ),
    ] {
        let methods = methods.into_iter().map(str::to_owned).collect();
        assert_eq!(with(body), Some(methods), "{body}");
    }
    for body in [
        "return self",
        "raise self",
        "hook = self",
        "hook, size = self, 1",
        "if (hook := self): pass",
        "self = job",
        "job.run(self)",
        "job(lambda: self.size)",
        "return self + 1",
        "return f\"{self}\"",
        "for self.size in self: pass",
        "with self: pass",
        "match self:\n            case _: pass",
        "match job:\n            case self.size: pass",
        "super().run(job)",
        "self.__init__()",
        "self.__dict__",
        "job(locals())",
        "def hook(size=self): pass",
        "def hook(size=locals()): pass",
        "def hook(size: BOX[self]): pass",
        "def hook() -> keep(self): pass",
        "class Hook:\n            size: BOX[self]",
        "class Hook:\n            size: BOX[self] = 1",
        "class Hook:\n            def run(this, size: BOX[self]): pass",
        "yield self.size",
    ] {
        assert_eq!(with(body), None, "{body}");
    }
    for definition in [
        "async def run(self): pass",
        "@cached\n    def run(self): pass",
        "def run(*jobs): pass",
    ] {
        assert_eq!(keeps(definition), None, "{definition}");
    }
}

#[test]
fn a_deleted_key_the_keywords_of_a_class_and_the_calls_of_annotations_are_uses() {
    let used = |body: &str| {
        let f = function(&format!("def run(job, table):\n    {body}\n"), "run");
        let mut used = Vec::new();
        f.each_use(|v, how| {
            if how == Use::Elsewhere {
                used.push(v);
            }
        });
        used
    };
    assert_eq!(used("del table[job]"), vec![0]);
    assert_eq!(
        used("class Hook(Base, owner=job, **table): pass"),
        vec![0, 1]
    );
    for body in [
        "def hook(size: keep(job)): pass",
        "def hook(size: list[keep(size=job)] = 1): pass",
        "def hook() -> keep(1, [job]): pass",
    ] {
        assert_eq!(used(body), vec![0], "{body}");
    }
    // The first value after the two parameters.
    for body in [
        "def hook(size: eval(\"job\")): pass",
        "def hook() -> job.__init__(1): pass",
    ] {
        assert_eq!(used(body), vec![2], "{body}");
    }
    for body in [
        "def hook(size: job.keep(1)): pass",
        "del table[\"a\"], table.a, job",
        "def hook(size: BOX[job]) -> job: pass",
        "size: keep(job) = 1",
    ] {
        assert!(used(body).is_empty(), "{body}");
    }
}
