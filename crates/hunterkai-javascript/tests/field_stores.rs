//! Replaced field stores ([`hunterkai_ir::field_stores`]): the bounds of the search and the
//! functions it leaves alone. `tests/golden/field_stores.js` shows what it finds.

use std::fmt::Write;

use hunterkai_core::FileKind;
use hunterkai_ir::field_stores::{MAX_BRANCHES, MAX_OBJECTS, TouchedFields};
use hunterkai_ir::{Function, Module};

fn lower(name: &str, src: &str) -> Module {
    let units = hunterkai_parse::parse_file(FileKind::from_path(name), src.as_bytes(), 512)
        .expect("parses");
    hunterkai_javascript::lower(&units, src.as_bytes(), name)
}

/// The function named `name` of a lowered snippet.
fn function(src: &str, name: &str) -> Function {
    lower("m.ts", src)
        .functions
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

/// A constructor whose second store is nested in `depth` blocks.
fn nested(depth: u32) -> String {
    format!(
        "class Job {{ constructor(name) {{ this.a = name; {} this.a = 1; {} }} }}",
        "{".repeat(depth as usize),
        "}".repeat(depth as usize)
    )
}

#[test]
fn blocks_are_taken_apart_to_a_depth() {
    let f = function(&nested(MAX_BRANCHES), "constructor");
    assert_eq!(replaced(&f), vec![0]);
    assert!(!f.field_stores.cut);
    let f = function(&nested(MAX_BRANCHES + 1), "constructor");
    assert!(replaced(&f).is_empty());
    assert!(f.field_stores.cut);
    assert_eq!(f.field_stores.keeps_receiver, Some(vec![]));
}

/// An escape in a name stands for a character of it, so a file with one is marked.
#[test]
fn a_file_with_an_escape_in_a_name_is_marked() {
    for src in [
        r"const s\u0069ze = 1;",
        r"job.s\u{69}ze = 1;",
        r"class Job { s\u0069ze() {} }",
        r"class Job { #s\u0069ze = 1; }",
        r"const { s\u0069ze } = job;",
        r"run({ s\u0069ze: 1 });",
        r#"import { J\u006fb } from "./jobs";"#,
        r"class J\u006fb {}",
        r"function run(size: S\u0069ze) {}",
        r#"const jobs = r\u0065quire("./jobs");"#,
        r"module.\u0065xports = run;",
    ] {
        assert!(lower("m.ts", src).respelled_names, "{src}");
    }
    for src in [
        "const size = 1;",
        "const gr\u{f6}\u{df}e = \u{ff53}ize;",
        r#"run({ "s\u0069ze": /\d/ }, "s\u0069ze", `s\u0069ze`); // s\u0069ze"#,
    ] {
        assert!(!lower("m.ts", src).respelled_names, "{src}");
    }
}

#[test]
fn a_long_chain_of_conditions_needs_no_depth() {
    let mut src = String::from("class Job { constructor(name) { this.a = name; ");
    for i in 0..200 {
        let _ = write!(src, "if (name === {i}) this.a = {i}; else ");
    }
    src.push_str("this.a = 1; } }");
    let f = function(&src, "constructor");
    assert_eq!(replaced(&f), vec![0]);
}

#[test]
fn a_function_may_build_many_objects() {
    let mut src = String::from("function build(name) {\n");
    for i in 0..MAX_OBJECTS + 1 {
        let _ = writeln!(src, "const d{i} = {{}}; d{i}.a = name; d{i}.a = 1;");
    }
    src.push_str("}\n");
    let f = function(&src, "build");
    assert_eq!(f.field_stores.objects.len(), MAX_OBJECTS);
    assert!(f.field_stores.cut);
}

#[test]
fn syntax_errors_show_nothing() {
    let plain = "class Job { constructor(name) { this.a = name; this.a = 1; } }";
    assert_eq!(replaced(&function(plain, "constructor")), vec![0]);
    let broken = "class Job { constructor(name) { this.a = name; this.a = 1; let = = 2; } }";
    assert!(function(broken, "constructor").field_stores.is_empty());
}

#[test]
fn what_may_define_other_fields_of_a_class_is_recorded() {
    let m = lower(
        "m.ts",
        "class A { @watched name: string; }\nclass B { name: string; @on save() {} }\n\
         class C { get [KEY]() { return 1; } }\nclass D { [KEY]() {} get [\"size\"]() { return 1; } }\n",
    );
    let changes: Vec<bool> = m.classes.iter().map(|c| c.changes_attributes).collect();
    assert_eq!(changes, vec![true, false, true, false]);
}

/// A store counts wherever the statements have it, and one by a key that is not constant for
/// any field.
#[test]
fn every_field_a_constructor_touches_is_recorded() {
    let touched = |body: &str| {
        let src = format!(
            "class Job {{ constructor(name, key) {{ {body} this.a = name; this.a = 1; }} }}"
        );
        let objects = function(&src, "constructor").field_stores.objects;
        let [object] = objects.as_slice() else {
            panic!("no replaced store: {body}");
        };
        let TouchedFields { names, any } = &object.touched;
        (names.join(" "), *any)
    };
    for (body, names, any) in [
        ("", "a", false),
        ("this.b = 1;", "a b", false),
        ("this.b++;", "a b", false),
        ("log(this.b = 1);", "a b", false),
        ("if (this.b = 1) log(name);", "a b", false),
        ("log(name), this.b = 1;", "a b", false),
        ("name && (this.b = 1);", "a b", false),
        ("log((this as any).b = 1);", "a b", false),
        ("try { this.b = 1; } finally { log(name); }", "a b", false),
        ("for (this.b of name) log(name);", "a b", false),
        ("[this.b, { c: this.c }] = name;", "a b c", false),
        ("this[\"b\"]++;", "a b", false),
        ("this[key] = 1;", "a", true),
        ("this[key]++;", "a", true),
        ("this[1] = 1;", "1 a", true),
        ("log(this[key] = 1);", "a", true),
        ("log(this[key]);", "a", true),
        ("for (const k of name) this[k] = 1;", "a", true),
    ] {
        assert_eq!(touched(body), (names.to_string(), any), "{body}");
    }
}

#[test]
fn a_method_called_by_a_computed_key_may_be_any() {
    let found = |body: &str| {
        let src = format!("class Job {{ constructor(name, key) {{ {body} }} }}");
        let found = function(&src, "constructor").field_stores;
        (found.keeps_receiver, found.objects.len())
    };
    let stores = "this.a = name; this.a = 1;";
    assert_eq!(
        found(&format!("log(this[key]); {stores}")),
        (Some(vec![]), 1)
    );
    assert_eq!(found("this.setup();"), (Some(vec!["setup".to_string()]), 0));
    for call in ["this[key]();", "log(this[key](name));", "this[key]?.();"] {
        assert_eq!(found(&format!("{call} {stores}")), (None, 0), "{call}");
    }
}

#[test]
fn a_constructor_that_returns_a_value_keeps_nothing() {
    let keeps = |end: &str| {
        let src = format!("class Job {{ constructor(name) {{ this.a = name; {end} }} }}");
        function(&src, "constructor").field_stores.keeps_receiver
    };
    assert_eq!(keeps(""), Some(vec![]));
    assert_eq!(keeps("if (name) return; this.b = 1;"), Some(vec![]));
    for end in [
        "if (name) return shared; this.b = 1;",
        "try { return shared; } catch { this.b = 1; }",
        "for (const n of name) { if (n) return n; }",
        "switch (name) { case 1: return shared; }",
    ] {
        assert_eq!(keeps(end), None, "{end}");
    }
}

/// Whoever calls a method on an object relies on it.
#[test]
fn a_method_says_whether_it_keeps_its_receiver() {
    let keeps = |definition: &str| {
        let src = format!("class Job {{ {definition} }}");
        function(&src, "run").field_stores.keeps_receiver
    };
    let with = |body: &str| keeps(&format!("run(job) {{ {body} }}"));
    for (body, methods) in [
        ("", vec![]),
        ("return this.size;", vec![]),
        (
            "try { return this.size; } finally { this.size = job; }",
            vec![],
        ),
        (
            "while (this.reset()) this.close(this.size);",
            vec!["close", "reset"],
        ),
        ("throw job;", vec![]),
        ("return () => job.size;", vec![]),
    ] {
        let methods = methods.into_iter().map(str::to_owned).collect();
        assert_eq!(with(body), Some(methods), "{body}");
    }
    for body in [
        "return this;",
        "throw this;",
        "const hook = this;",
        "const { size } = this;",
        "job.run(this);",
        "job(() => this.size);",
        "return `${this}`;",
        "for (const n of this) job(n);",
        "switch (this) { default: }",
        "super.run(job);",
        "this[job]();",
        "return eval(job);",
        "return () => eval(job);",
        "return { [job(this)]: 1 };",
    ] {
        assert_eq!(with(body), None, "{body}");
    }
    for definition in [
        "async run() {}",
        "*run() {}",
        "@cached run() {}",
        "run(job = this) {}",
        "static run() {}",
        "get run() { return 1; }",
    ] {
        assert_eq!(keeps(definition), None, "{definition}");
    }
}
