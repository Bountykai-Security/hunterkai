//! What the program does with its classes besides defining them and making objects of them.
//!
//! `overwrites` has to know what storing and reading a field of an object runs, and whether a
//! constructor only ever runs on a new object. The class statements show both, unless other
//! code changes a class or calls its constructor in another way. This module looks for that
//! code, once, before binding.
//!
//! # Classes that are handed on
//!
//! Any code that holds a class can change it (`Job.name = property(...)`, a mixin, a library
//! that wraps every method), so no list of the ways to do it would be complete. The rule is the
//! other way around. A class stays what its statement shows only while every use of it in the
//! scan is one of these:
//!
//! * it is called, extended, compared or made into a text, or `isinstance` asks about it;
//! * an attribute of it is read or a method of it is called. What a class method does with the
//!   class it is given counts like the uses of the class's name;
//! * it gets a name, or is imported or exported by one: the uses of those names count;
//! * an attribute is stored under a name the program shows, which is kept apart
//!   ([`ClassUses::gives`]).
//!
//! After any other use (an argument, a stored or returned value, a decorator of a JavaScript
//! member) the class is *handed on* ([`ClassUses::handed_on`]). The uses are followed through
//! the values a function makes: the class in `{"job": Job}[kind](name)` is only called, the
//! one in `for cls in (Job, Task): track(cls)` is handed on. Where the program walks from a
//! class to its relatives (`cls.__mro__`), a class that is handed on hands on all classes
//! related to it.
//!
//! A module hands on the classes it names when it is handed on itself (`getattr(jobs, name)`),
//! when its names are read or written without being shown (`jobs[key]`, `globals()`,
//! `eval(text)`, `jobs.__dict__`), when another one takes its place (`app.jobs = others`,
//! `sys.modules["app.jobs"] = others`), when a part of it could not be read, and when a text
//! names it and code may load it by that text: in Python any text of a program that loads
//! modules by one (`import_module(name)`), in JavaScript a relative path and any text next to a
//! dynamic `import()`. A Python text that names a class with its module (`"app.jobs.Job"`) hands
//! on that class. A second name for a module (`sys.modules["app.tasks"] = jobs`) hands it on
//! where an import or such a text uses that name. A text that runs, the table of a function's
//! variables (`locals()`) and a part that could not be read may also use the classes that the
//! functions of their module define or import (`Finder::hand_on_local_names`).
//!
//! # Names with several values
//!
//! A name counts with every value it may have, and a class is known by a name only where the
//! program shows them all (`crate::classes::Names`). Of `kind = pick(kinds) if fast else Job`
//! one is a value of a call, which may be any class. The value a function reads by a name of its
//! own is no longer the only one once a function inside it writes that name, so what is written
//! there counts for every value of the function around it. A name that code outside its function
//! or module gives another value (`global Job; Job = Patched`, `jobs.Job = Patched`) hands on the
//! classes it stood for: whoever uses it may get another class than the one that is shown.
//!
//! Names are compared as they are written. In a file where that may tell two spellings of one
//! name apart ([`Module::respelled_names`]), code may do anything to any class of the language.
//!
//! # Names that are not connected to their definition
//!
//! A name may reach a class in a way that name resolution does not follow: an import of a
//! package of the scan by the name it is installed under, a module that exports another one as
//! a whole (`module.exports = require("./jobs")`), a member of what a call returns
//! (`require(file).Job`), a chain of modules longer than a bound allows. To the engine such a
//! name looks like one of a library. It counts for every class, and every module, that code of
//! the same language holds by that name, and by the names those have where they come from
//! (`Finder::held_by`).
//!
//! # Modules the program does not show
//!
//! Code may load a module by a name that it computes (`import_module("app." + name)`,
//! `require(file)`, `import(file)`), or take one from those that are loaded
//! (`sys.modules[name]`, `require.cache`). It may be any module of the scan. What the code does
//! with a name of it counts by that name, as above, for the modules of that name as well. When
//! it hands the module on, or what the module exports as a whole, or reads or writes names of it
//! without showing them, it may hold every class of the language, and all of them count as
//! handed on. So they do where a function that loads modules is handed on itself
//! (`map(import_module, names)`), and where a text that runs as code loads such a module
//! (`exec("import " + name)`).
//!
//! # Classes the program does not name
//!
//! `type(job)` is the class of an object. In a method, for its own receiver, it is the class
//! around the method or a related one. Of any other object the class is not known, whatever the
//! name of the object stands for besides: an attribute that is stored there directly
//! (`type(job).name = helper`) counts for every class of the language. So does handing such a
//! class or its prototype on in JavaScript (`watch(job.constructor)`). In Python, handing it on
//! (`log(type(job))`) counts for the classes of the objects that the program shows `job` to be
//! alone: many programs describe the class of some value that way. What a program then changes
//! counts by the change itself, wherever the class came from:
//!
//! * a property or another descriptor that code makes outside a class body, unless it gives it
//!   to a class by the class's name, and an attribute with a name of the language's own
//!   (`kind.__setattr__ = hook`);
//! * a JavaScript accessor defined under a name the program shows, on any object, and one
//!   defined on any prototype;
//! * the members of a class that extends such a class (`class Watched(type(job))`).
//!
//! An attribute counts unless it is a literal or what operators make of literals, and by its
//! name as Python looks it up: `__size` in the body of class `Job` is `_Job__size` everywhere
//! ([`attribute_key`]).
//!
//! What a library does with such a Python class is not seen, nor what one does with something
//! else that leads to a class (`Job.show.__globals__`, a Python module that is only imported by
//! one that is handed on), nor what code does that the program does not show
//! (`exec(file.read())`) but for the names of the module that runs it.
//!
//! # Constructors
//!
//! Python may run a constructor on an object that exists already. A constructor called or read
//! by its name counts for all classes related to the one it belongs to. Where that class is not
//! known (`service.__init__()`, `super(Job, service).__init__()`), it counts for the classes
//! whose constructor can run with what such calls give it ([`GivenArguments`]). A text may name
//! a constructor as well (`getattr(service, "__init__")`), whole or by a piece of the name
//! (`"__" + name + "__"`), unless the code only compares it. What such a text leads to may get
//! any arguments, and so may a constructor that is read without being called. A name whose parts
//! show nothing of the constructor's is not seen (`getattr(service, prefix + name)`).
//!
//! Test code never runs in the application (`test_code`), so it changes no class of it.

use hunterkai_core::LangFamily;
use hunterkai_ir::field_stores::is_special;
use hunterkai_ir::uses::Use;
use hunterkai_ir::{
    BindingTarget, Call, CallKind, CaptureId, Const, Entry, EntryKey, Export, ExportTarget,
    Function, FunctionKind, IMPORT_BY_COMPUTED_PATH, IMPORT_BY_TEXT, ImportKind, Module, OpKind,
    ParamKind, Store, StoreTarget, StrPart, Unsupported, ValueId, ValueKind,
};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::classes::{Hierarchy, Names, is_local_name, static_names};
use crate::facts::Ent;
use crate::overwrites::Steps;
use crate::paths::PathId;
use crate::resolve::{Env, Res, Tables};
use crate::test_code::TestCode;

/// The name of Python's constructor.
pub(crate) const CONSTRUCTOR: &str = "__init__";

/// What leads from a class, or from its prototype, to the classes related to it.
const RELATIVES: [&str; 7] = [
    "__base__",
    "__bases__",
    "__mro__",
    "__proto__",
    "__subclasses__",
    "getPrototypeOf",
    "mro",
];

/// What leads from an object, or from a prototype, to its class.
const TO_CLASS: [&str; 4] = ["__class__", "__proto__", "constructor", "prototype"];

/// Python functions whose call reaches the names of the module around it without writing them,
/// and `classmethod`, which called as a function makes any function one that gets a class.
const READS_NAMES: [&str; 6] = ["classmethod", "eval", "exec", "globals", "locals", "vars"];

/// Python functions and methods that load a module by a text.
const LOADS: [&str; 5] = [
    "__import__",
    "import_module",
    "load_module",
    "module_from_spec",
    "resolve_name",
];

/// JavaScript functions that load a module by a text, and the one that makes such a function.
const REQUIRES: [&str; 2] = ["createRequire", "require"];

/// What a JavaScript module has, as code gets it from `import()` or from the module system,
/// that is a module or holds some.
const HOLDS_MODULES: [&str; 5] = ["children", "default", "exports", "module.exports", "parent"];

/// The modules, or the table of them, that Node gives every module without showing which.
const NOT_SHOWN: [&str; 4] = [
    "module.parent",
    "process.mainModule",
    "require.cache",
    "require.main",
];

/// What Python gives every module that is no way to its names: texts and lists of texts.
const DESCRIBES_MODULE: [&str; 6] = [
    "__all__",
    "__doc__",
    "__file__",
    "__name__",
    "__package__",
    "__path__",
];

/// Python builtins that ask about the classes they are given.
const ASKS: [&str; 2] = ["isinstance", "issubclass"];

/// Python methods of a class whose objects take over the attributes they are given to.
const DESCRIBES: [&str; 3] = ["__delete__", "__get__", "__set__"];

/// JavaScript methods that define an accessor on the object they are called on.
const DEFINES_ON_RECEIVER: [&str; 2] = ["__defineGetter__", "__defineSetter__"];

/// What the code of the scan does to its classes.
#[derive(Default)]
pub(crate) struct ClassUses<'c> {
    handed_on: FxHashSet<u32>,
    given: FxHashMap<Owner, Attributes<'c>>,
    /// The components of the inheritance graph whose constructors may run on an object that
    /// other code holds, or on one that is used after an exception of the constructor.
    constructed_again: FxHashSet<u32>,
    of_unknown_class: Option<GivenArguments<'c>>,
    /// The languages where a name may stand for more than its resolution keeps, so what the
    /// code does to its classes is not known.
    cut: FxHashSet<LangFamily>,
}

/// Which classes an attribute is given to.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Owner {
    /// The classes of one component of the inheritance graph (`Hierarchy::comp`).
    Related(u32),
    /// Classes of this language, not known which.
    Any(LangFamily),
}

/// Attributes that code outside a class statement gives a class, but for literals.
#[derive(Default)]
struct Attributes<'c> {
    /// See [`attribute_key`].
    names: FxHashSet<&'c str>,
    /// One has a name that is not known.
    any: bool,
}

impl<'c> Attributes<'c> {
    fn add(&mut self, name: Option<&'c str>) {
        match name {
            Some(name) => {
                self.names.insert(attribute_key(name));
            }
            None => self.any = true,
        }
    }
}

/// The arguments of several calls taken together: every parameter that one of them gives.
#[derive(Default)]
pub(crate) struct GivenArguments<'c> {
    /// Most positional arguments a call gives.
    positional: usize,
    /// Names of keyword arguments.
    keywords: FxHashSet<&'c str>,
    /// Any parameter may be given: by a `*args` or a `**kwargs`, or by code that got the
    /// constructor itself.
    all: bool,
}

impl<'c> GivenArguments<'c> {
    fn add(&mut self, call: &'c Call) {
        let mut positional = 0;
        for a in &call.args {
            match (&a.keyword, a.spread) {
                (Some(k), _) => {
                    self.keywords.insert(k.as_str());
                }
                (None, Some(_)) => self.all = true,
                (None, None) => positional += 1,
            }
        }
        self.positional = self.positional.max(positional);
    }

    /// True unless Python refuses every one of the calls for a parameter of `f` they do not
    /// give, before any of its code runs.
    fn may_run(&self, f: &Function) -> bool {
        // What a decorator makes of the function may take anything.
        if self.all || !f.decorators.is_empty() {
            return true;
        }
        let mut position = 0;
        f.params.iter().all(|p| {
            let by_position = match p.kind {
                ParamKind::Positional => {
                    position += 1;
                    position <= self.positional
                }
                ParamKind::KeywordOnly => false,
                ParamKind::VarArgs | ParamKind::KwArgs | ParamKind::Receiver => true,
            };
            by_position || p.default.is_some() || self.keywords.contains(p.name.as_str())
        })
    }
}

impl<'c> ClassUses<'c> {
    pub fn find(
        env: &'c Env<'_, 'c>,
        t: &mut Tables,
        h: &'c Hierarchy,
        tests: &TestCode<'_>,
    ) -> ClassUses<'c> {
        let mut find = Finder {
            env,
            h,
            uses: ClassUses::default(),
            modules: FxHashSet::default(),
            loads: false,
            loaded: Vec::new(),
            second_names: Vec::new(),
            relatives: false,
            every_class: FxHashSet::default(),
            holders: FxHashMap::default(),
            held_by_name: FxHashMap::default(),
            extends_unknown: FxHashSet::default(),
            descriptors: FxHashSet::default(),
            runs_text: FxHashSet::default(),
            hides_uses: FxHashSet::default(),
            written: FxHashMap::default(),
            written_stand_for: FxHashMap::default(),
            global_stands_for: FxHashMap::default(),
            classes_in: FxHashMap::default(),
            steps: Steps::new(env.prog),
        };
        for (c, info) in (0..).zip(&env.prog.classes) {
            if let Some(g) = env.prog.gfn(info.module, info.class.def_func) {
                find.classes_in.entry(g).or_default().push(c);
            }
        }
        let describes: SmallVec<[u32; 3]> =
            DESCRIBES.iter().filter_map(|n| t.names.lookup(n)).collect();
        for (methods, &comp) in h.methods.iter().zip(&h.comp) {
            if describes.iter().any(|n| methods.contains_key(n)) {
                find.descriptors.insert(comp);
            }
        }
        let code = |m: &u32| !tests.module(*m);
        for m in (0..env.prog.mods.len() as u32).filter(code) {
            find.note_written(m);
            find.note_held(m);
        }
        for m in (0..env.prog.mods.len() as u32).filter(code) {
            find.module(t, m);
        }
        find.note_loaded(t, tests);
        find.finish(t)
    }

    /// True when a bound may have hidden what code of language `fam` does to its classes.
    pub fn is_cut(&self, fam: LangFamily) -> bool {
        self.cut.contains(&fam)
    }

    /// True when code that is not followed may hold class `c`, and so may change it.
    pub fn handed_on(&self, c: u32) -> bool {
        self.handed_on.contains(&c)
    }

    /// True when code outside the class statements gives a class of component `comp` an
    /// attribute `name` that is no literal.
    pub fn gives(&self, comp: u32, name: &str) -> bool {
        self.gives_to(Owner::Related(comp), name)
    }

    /// True when such code gives it to a class of language `fam` that is not known.
    pub fn gives_any(&self, fam: LangFamily, name: &str) -> bool {
        self.gives_to(Owner::Any(fam), name)
    }

    fn gives_to(&self, owner: Owner, name: &str) -> bool {
        self.given
            .get(&owner)
            .is_some_and(|a| a.any || a.names.contains(attribute_key(name)))
    }

    /// True when code outside the class statements gives a class of component `comp` any
    /// attribute that is no literal.
    pub fn gives_a_name(&self, comp: u32) -> bool {
        self.given.contains_key(&Owner::Related(comp))
    }

    /// True when such code gives one to a class of language `fam` that is not known.
    pub fn gives_any_a_name(&self, fam: LangFamily) -> bool {
        self.given.contains_key(&Owner::Any(fam))
    }

    /// True when a constructor of a class of component `comp` is called or read by its name.
    pub fn constructs_again(&self, comp: u32) -> bool {
        self.constructed_again.contains(&comp)
    }

    /// True when code that calls a constructor of an object whose class is not known can run
    /// constructor `f`.
    pub fn may_run_on_unknown(&self, f: &Function) -> bool {
        self.of_unknown_class
            .as_ref()
            .is_some_and(|given| given.may_run(f))
    }
}

/// How far a value of a function gets.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reach {
    /// Its attributes, its items and its methods are used, here or through a name for it. That
    /// changes no class, but it takes the items out of a literal.
    Used,
    /// Code that is not followed may hold it.
    HandedOn,
}

/// The values of one function with how far they get.
struct Reaches<'f> {
    f: &'f Function,
    js: bool,
    of: Vec<Option<Reach>>,
    open: Vec<ValueId>,
}

impl Reaches<'_> {
    fn note(&mut self, v: ValueId, r: Reach) {
        if let Some(at) = self.of.get_mut(v as usize)
            && at.is_none_or(|a| a < r)
        {
            *at = Some(r);
            self.open.push(v);
        }
    }

    /// Take every value as far as what is made from it gets.
    fn pass_on(&mut self) {
        while let Some(v) = self.open.pop() {
            let f = self.f;
            let (Some(r), Some(value)) = (self.of.get(v as usize).copied().flatten(), f.value(v))
            else {
                continue;
            };
            match &value.kind {
                ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                    inputs.iter().for_each(|&x| self.note(x, r));
                }
                ValueKind::Checked { value, .. }
                | ValueKind::Await { value }
                | ValueKind::Spread { value }
                | ValueKind::Iter { iterable: value }
                | ValueKind::Unpack { base: value, .. } => self.note(*value, r),
                ValueKind::Container { entries, .. } => {
                    for e in entries {
                        if let Some(EntryKey::Computed { value }) = &e.key {
                            self.note(*value, Reach::HandedOn);
                        }
                        self.note(e.value, Reach::HandedOn);
                    }
                }
                // Two lists make one that holds the items of both.
                ValueKind::Op {
                    op: OpKind::Arith,
                    operands,
                } => operands.iter().for_each(|&x| self.note(x, Reach::Used)),
                ValueKind::Concat { parts } => {
                    values_in(parts).for_each(|x| self.note(x, Reach::Used));
                }
                ValueKind::Index { base, .. } => self.note(*base, Reach::Used),
                ValueKind::Field { base, name } => {
                    let of_prototype = name == "constructor"
                        && matches!(
                            f.value(*base).map(|v| &v.kind),
                            Some(ValueKind::Field { name, .. }) if name == "prototype"
                        );
                    // The prototype of a class is as good as the class.
                    let same = self.js && (name == "prototype" || of_prototype);
                    self.note(*base, if same { r } else { Reach::Used });
                }
                _ => {}
            }
        }
    }
}

/// What a value stands for, by the names of the program.
#[derive(Clone, Default)]
struct Stands {
    classes: SmallVec<[u32; 2]>,
    modules: SmallVec<[u32; 1]>,
    /// It may be a class, or the prototype of one, and the program does not show which.
    unknown: bool,
    /// It may be the class of an object, or its prototype, and the program does not show which.
    of_object: bool,
    /// It may be anything: the program does not show what.
    unnamed: bool,
    /// It may be a module that the program does not show, and so any of them.
    any_module: bool,
    /// It may be a function that loads a module by a text.
    loads: bool,
}

impl Stands {
    fn add(&mut self, ents: &[Ent]) {
        for e in ents {
            match e {
                Ent::Class(c) => self.classes.push(*c),
                Ent::Module(m) => self.modules.push(*m),
                _ => {}
            }
        }
    }

    fn add_class(&mut self, c: Option<u32>) {
        self.classes.extend(c);
        self.unknown |= c.is_none();
    }

    fn merge(&mut self, more: &Stands) {
        self.classes.extend(more.classes.iter().copied());
        self.modules.extend(more.modules.iter().copied());
        self.unknown |= more.unknown;
        self.of_object |= more.of_object;
        self.unnamed |= more.unnamed;
        self.any_module |= more.any_module;
        self.loads |= more.loads;
    }
}

/// What is asked about a value to tell what another one stands for.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Ask {
    /// What the value stands for itself.
    Itself,
    /// The same of a value that has a prototype and so is a class.
    Class,
    /// The class of the object it is.
    ClassOfIt,
    /// Whether it loads modules: value node `by` is a call of it. If so, and the program does
    /// not show the text it is given, the call gives any module. With a `member` (a value node)
    /// that member of the module is asked for.
    Called { by: u32, member: Option<u32> },
    /// Whether it is a module that the program does not show, or comes out of one: value node
    /// `member` reads a member of it.
    Holds { member: u32 },
}

/// Values of functions (global function ids) that are still to be asked about.
type Asked = SmallVec<[(Ask, u32, ValueId); 4]>;

/// Names that modules of the scan may hold a class by.
type HeldNames<'c> = SmallVec<[&'c str; 4]>;

/// A use of a value outside the function it belongs to.
struct OutsideUse {
    func: u32,
    value: ValueId,
    reach: Reach,
}

struct Finder<'c, 'p> {
    env: &'c Env<'p, 'c>,
    h: &'c Hierarchy,
    uses: ClassUses<'c>,
    /// The modules that hand on the classes they name.
    modules: FxHashSet<u32>,
    /// Python: some code loads modules by a text, so a text anywhere may stand for a module.
    loads: bool,
    /// Python: names read from the table of the loaded modules (`sys.modules["app.jobs"]`),
    /// with the module that reads them.
    loaded: Vec<(u32, &'c str)>,
    /// Python: names the program gives to its modules in that table, with the modules.
    second_names: Vec<(&'c str, u32)>,
    /// Some code goes from a class to its relatives.
    relatives: bool,
    /// Languages where code that is not followed may hold every class: it has a module that the
    /// program does not show, in JavaScript the class of an object that the program does not
    /// show, or gets to all classes from Python's `object`.
    every_class: FxHashSet<LangFamily>,
    /// The modules that bind a name (`true`) or export it.
    holders: FxHashMap<&'c str, Vec<(u32, bool)>>,
    /// What the modules of a language hold by a name.
    held_by_name: FxHashMap<(LangFamily, &'c str), Stands>,
    /// The classes with a base that may be any class.
    extends_unknown: FxHashSet<u32>,
    /// The components of the inheritance graph with a method of [`DESCRIBES`].
    descriptors: FxHashSet<u32>,
    /// The modules with code in a text, which reaches what the modules they name hold.
    runs_text: FxHashSet<u32>,
    /// Modules with code that may use the variables of a function without showing it: a text it
    /// runs, the table of its variables (`locals()`), a part that could not be read.
    hides_uses: FxHashSet<u32>,
    /// Per function with variables that functions inside it write (for a module body, its
    /// names): the written values with the functions that write them. The IR does not tell
    /// which value of the function is the variable afterwards, so it may be any.
    written: FxHashMap<u32, Vec<(u32, ValueId)>>,
    /// What the values of `written` stand for.
    written_stand_for: FxHashMap<u32, Stands>,
    /// What names of a module stand for in its functions.
    global_stands_for: FxHashMap<(u32, &'c str), Stands>,
    /// The classes whose statements are in a function. The function runs their static blocks and
    /// the values of their static fields, where `this` is the class.
    classes_in: FxHashMap<u32, Vec<u32>>,
    steps: Steps,
}

impl<'c> Finder<'c, '_> {
    /// Find what the functions of module `m` write into the variables of the code around them.
    fn note_written(&mut self, m: u32) {
        let prog = self.env.prog;
        for (i, f) in (0..).zip(&prog.module(m).functions) {
            for s in &f.stores {
                let of = match &s.target {
                    StoreTarget::Global { .. } => 0,
                    StoreTarget::Capture { capture } => {
                        let outer = f.captures.get(*capture as usize).and_then(|c| c.outer);
                        outer.map_or(0, |(of, _)| of)
                    }
                    StoreTarget::Field { .. } | StoreTarget::Index { .. } => continue,
                };
                if of != i
                    && let (Some(of), Some(g)) = (prog.gfn(m, of), prog.gfn(m, i))
                {
                    self.written.entry(of).or_default().push((g, s.value));
                }
            }
        }
    }

    /// Note the names by which module `m` holds something.
    fn note_held(&mut self, m: u32) {
        let module = self.env.prog.module(m);
        let bound = module.bindings.iter().map(|b| (b.name.as_str(), true));
        let exported = module.exports.iter().map(|e| (e.name.as_str(), false));
        for (name, is_bound) in bound.chain(exported) {
            let holders = self.holders.entry(name).or_default();
            if holders.last() != Some(&(m, is_bound)) {
                holders.push((m, is_bound));
            }
        }
    }

    fn module(&mut self, t: &mut Tables, m: u32) {
        let prog = self.env.prog;
        let module = prog.module(m);
        let Some(fam) = prog.fam.get(m as usize).copied().flatten() else {
            return;
        };
        if self.uses.is_cut(fam) {
            return;
        }
        if module.respelled_names {
            self.give_any(fam, None);
        }
        // Code that was not read may use every class it has a name for.
        let is_hidden = |u: &Unsupported| fam == LangFamily::Js && u.kind == "with_statement";
        if !module.partial_ranges.is_empty() || module.unsupported.iter().any(is_hidden) {
            self.modules.insert(m);
            self.hides_uses.insert(m);
        }
        // `from importlib import import_module as load`
        self.loads |= fam == LangFamily::Python
            && module.imports.iter().any(|i| {
                i.member
                    .as_deref()
                    .is_some_and(|name| LOADS.contains(&name))
            });
        let is_followed = |v: ValueId| module.body().is_some_and(|f| self.is_followed(f, v));
        // Other modules use what is exported by its name, or by the names in a literal.
        let exported: FxHashSet<ValueId> = module
            .exports
            .iter()
            .filter_map(|e| match e.target {
                ExportTarget::Value { value } => Some(value),
                _ => None,
            })
            .filter(|&v| is_followed(v))
            .collect();
        let mut outside = outside_uses(module, fam, &exported);
        // What a name of the module stands for is not found if it is no name itself
        // (`KIND = type(job)`).
        let mut open: Vec<ValueId> = Vec::new();
        for b in &module.bindings {
            if let BindingTarget::Value { value } = b.target {
                open.push(value);
            }
        }
        // `const load = createRequire(file)`: the name leads to the function.
        let body = prog.gfn(m, 0);
        let is_loader = |v: ValueId| body.is_some_and(|g| self.makes_loader(g, v));
        let mut seen: FxHashSet<ValueId> = FxHashSet::default();
        while let Some(value) = open.pop() {
            if !seen.insert(value) {
                continue;
            }
            match module.body().and_then(|f| f.value(value)).map(|v| &v.kind) {
                Some(ValueKind::Phi { inputs } | ValueKind::Select { inputs }) => {
                    open.extend(inputs);
                }
                _ if is_followed(value) || is_loader(value) => {}
                _ => outside.push(OutsideUse {
                    func: 0,
                    value,
                    reach: Reach::HandedOn,
                }),
            }
        }
        self.note_bases(t, m, fam);
        if fam == LangFamily::Python {
            self.note_many_modules(t, m);
            self.note_replaced_by_star(t, m);
        } else if module.exports.iter().any(|e| hides_names(module, e)) {
            self.modules.insert(m);
        }
        outside.sort_by_key(|u| u.func);
        let mut outside = outside.as_slice();
        let no_exports = FxHashSet::default();
        for (i, f) in module.functions.iter().enumerate() {
            let own = outside.partition_point(|u| u.func <= i as u32);
            let (here, rest) = outside.split_at(own);
            outside = rest;
            if self.uses.is_cut(fam) {
                return;
            }
            if let Some(g) = prog.gfn(m, i as u32) {
                // What is exported is a value of the module body.
                let exported = if i == 0 { &exported } else { &no_exports };
                self.function(t, g, f, fam, exported, here);
            }
        }
    }

    /// Classes of module `m` that extend one the inheritance graph does not connect them to.
    /// Their members may belong to its objects.
    fn note_bases(&mut self, t: &mut Tables, m: u32, fam: LangFamily) {
        let prog = self.env.prog;
        let module = prog.module(m);
        for (i, class) in (0..).zip(&module.classes) {
            let (Some(c), Some(g)) = (prog.gclass(m, i), prog.gfn(m, class.def_func)) else {
                continue;
            };
            for &b in &class.bases {
                let who = self.stands_for(t, g, b);
                let known = self.h.bases.get(c as usize);
                let is_missing = |x: &u32| *x != c && known.is_none_or(|k| !k.contains(x));
                self.uses
                    .handed_on
                    .extend(who.classes.into_iter().filter(is_missing));
                // What gives a function its `cls` hands the class on.
                let is_given = matches!(
                    prog.func(g).value(b).map(|v| &v.kind),
                    Some(ValueKind::Param { .. })
                );
                if (who.unknown || who.any_module) && !is_given {
                    self.extends_unknown.insert(c);
                    let methods = class.methods.iter().filter_map(|&k| module.function(k));
                    let fields = class.fields.iter().map(|x| x.name.as_str());
                    for name in methods.map(|k| k.name.as_str()).chain(fields) {
                        self.give_any(fam, Some(name));
                    }
                }
            }
        }
    }

    /// Python: an import of module `m` may name more modules than its resolution keeps.
    fn note_many_modules(&mut self, t: &mut Tables, m: u32) {
        let env = self.env;
        for i in &env.prog.module(m).imports {
            // `import app.jobs` binds `app`.
            let other = match &i.member {
                Some(name) => Some(format!("{}.{name}", i.module)),
                None if i.kind == ImportKind::Module => Some(i.local.to_string()),
                None => None,
            };
            for name in [Some(i.module.as_str()), other.as_deref()]
                .into_iter()
                .flatten()
            {
                if t.py_modules(env, name, m).len() >= env.max_modules() {
                    let all = self.modules_named(t, name, m);
                    self.modules.extend(all);
                }
            }
        }
    }

    /// Python: every module that `name` may stand for in module `m`.
    fn modules_named(&mut self, t: &mut Tables, name: &str, m: u32) -> SmallVec<[u32; 2]> {
        let found = t.py_modules(self.env, name, m);
        if found.len() < self.env.max_modules() {
            return found;
        }
        self.modules_ending_in(name, m)
    }

    /// Python: every module that `from package import *` in module `m` may take names from.
    fn modules_of_star(&mut self, t: &mut Tables, package: &str, m: u32) -> SmallVec<[u32; 2]> {
        if package.is_empty() {
            return t.py_package(self.env, package, m);
        }
        self.modules_named(t, package, m)
    }

    /// Python: every module whose dotted name ends in `name`, for code of module `m`.
    fn modules_ending_in(&mut self, name: &str, m: u32) -> SmallVec<[u32; 2]> {
        let all = self.env.prog.py_suffix.get(name);
        let all: SmallVec<[u32; 2]> = all.into_iter().flatten().copied().collect();
        if !self.steps.take(all.len()) {
            self.note_cut_in(m);
        }
        all
    }

    /// Python: a star import may give the names bound before it another value.
    fn note_replaced_by_star(&mut self, t: &mut Tables, m: u32) {
        let env = self.env;
        let module = env.prog.module(m);
        let stars = module.imports.iter();
        for i in stars.filter(|i| i.kind == ImportKind::Star && i.func == 0) {
            let of = self.modules_of_star(t, &i.module, m);
            let before = module.bindings.iter();
            for b in before.filter(|b| b.span.start_byte < i.span.start_byte) {
                if !self.steps.take(1) {
                    self.note_cut_in(m);
                    return;
                }
                // The names of a library are not known.
                let replaces = of.is_empty()
                    || of.iter().any(|&of| {
                        let r = t.resolve_member(env, of, &b.name, 0);
                        r.partial || !r.is_empty()
                    });
                if replaces {
                    self.replace_member(t, m, &b.name);
                }
            }
        }
    }

    /// Name `name` of module `m` gets a value the module body does not show. Code that uses the
    /// name may get another class than the one it stood for, so nothing that depends on that
    /// one is known.
    fn replace_member(&mut self, t: &mut Tables, m: u32, name: &str) {
        let r = t.resolve_member(self.env, m, name, 0);
        self.replace(t, m, name, &r);
    }

    /// See [`Finder::replace_member`], for what the name resolves to.
    fn replace(&mut self, t: &mut Tables, m: u32, name: &str, r: &Res) {
        let mut named = Stands::default();
        self.add_names(t, m, name, r, &mut named);
        self.uses.handed_on.extend(named.classes);
        self.modules.extend(named.modules);
    }

    /// Function `g` gives value `on` something by a name, or by one that is not shown (`None`).
    /// The value may be a module, or lead to one that the program does not show.
    fn replace_in(&mut self, t: &mut Tables, g: u32, on: ValueId, name: Option<&'c str>) {
        // `jobs.__class__ = Lazy` may give every name another value.
        let who = self.stands_for(t, g, on);
        let Some(name) = name.filter(|name| !is_special(name)) else {
            self.hand_on_modules(g, &who);
            return;
        };
        let is_known = !(who.unnamed || who.classes.is_empty() && who.modules.is_empty());
        for of in who.modules {
            self.replace_member(t, of, name);
        }
        // Objects of all kinds have a `default`.
        if !is_known && name != "default" {
            let held = self.held_by(t, g, &[name]);
            self.uses.handed_on.extend(held.classes);
        }
        if who.any_module {
            let held = self.modules_held_by(t, g, name);
            self.modules.extend(held);
        }
    }

    /// Code that is not followed may hold the modules that `who`, a value of function `g`,
    /// stands for, or load them with it.
    fn hand_on_modules(&mut self, g: u32, who: &Stands) {
        self.modules.extend(who.modules.iter().copied());
        if who.any_module || who.loads {
            self.every_class.extend(self.env.prog.family_of_fn(g));
        }
    }

    /// Note the names that function `g` gives another value: those of a module, from one of
    /// its functions or from another module, and the variables of the functions around it.
    /// `exported` are the values the module body exports.
    fn note_replaced_names(
        &mut self,
        t: &mut Tables,
        g: u32,
        f: &'c Function,
        exported: &FxHashSet<ValueId>,
    ) {
        let m = self.env.prog.fn_module(g);
        let js = self.env.prog.family_of_fn(g) == Some(LangFamily::Js);
        for s in &f.stores {
            match &s.target {
                StoreTarget::Global { name } => {
                    let r = t.resolve_global(self.env, m, name);
                    self.replace(t, m, name, &r);
                }
                StoreTarget::Capture { capture } => {
                    let who = match self.captured(g, *capture) {
                        Some((of, v)) => self.stands_for(t, of, v),
                        None => Stands::default(),
                    };
                    self.uses.handed_on.extend(who.classes);
                }
                StoreTarget::Field { base, name }
                    if !(exported.contains(&s.value) && is_export(f, s)) =>
                {
                    self.replace_in(t, g, *base, Some(name));
                }
                StoreTarget::Index { base, .. } if js => self.replace_in(t, g, *base, None),
                StoreTarget::Field { .. } | StoreTarget::Index { .. } => {}
            }
        }
        for c in f.calls.iter().filter(|c| is_global(f, c.callee, "setattr")) {
            let [on, name, ..] = c.args.as_slice() else {
                continue;
            };
            self.replace_in(t, g, on.value, text_of(f, name.value));
        }
    }

    fn function(
        &mut self,
        t: &mut Tables,
        g: u32,
        f: &'c Function,
        fam: LangFamily,
        exported: &FxHashSet<ValueId>,
        outside: &[OutsideUse],
    ) {
        let js = fam == LangFamily::Js;
        let mut reaches = Reaches {
            f,
            js,
            of: vec![None; f.values.len()],
            open: Vec::new(),
        };
        let m = self.env.prog.fn_module(g);
        let module = self.env.prog.module(m);
        let table = if js {
            FxHashSet::default()
        } else {
            self.module_table(t, g, f)
        };
        let renames = self.note_names_in_table(t, g, f, &table);
        // Code that goes through the table gets any module.
        let mut walks_table = outside.iter().any(|u| table.contains(&u.value));
        f.each_use(|v, how| {
            if table.contains(&v) {
                match table_use(f, how) {
                    TableUse::Named => {}
                    TableUse::ByText => self.loads = true,
                    TableUse::Walked => walks_table = true,
                }
            } else if let Some(r) = reach_of(module, f, js, exported, v, how)
                && !matches!(how, Use::Stored { store } if renames.contains(&store))
            {
                reaches.note(v, r);
            }
        });
        if walks_table {
            self.every_class.insert(fam);
        }
        for u in outside {
            reaches.note(u.value, u.reach);
        }
        // The tag of a template gets the values in it, not a text.
        for c in f
            .calls
            .iter()
            .filter(|c| c.kind == CallKind::TaggedTemplate)
        {
            for a in &c.args {
                if let Some(ValueKind::Concat { parts }) = f.value(a.value).map(|v| &v.kind) {
                    values_in(parts).for_each(|x| reaches.note(x, Reach::HandedOn));
                }
            }
        }
        reaches.pass_on();
        for (i, r) in reaches.of.iter().enumerate() {
            if *r == Some(Reach::HandedOn) {
                let who = self.stands_for(t, g, i as ValueId);
                self.hand_on_modules(g, &who);
                if js && who.of_object {
                    self.every_class.insert(fam);
                }
                self.uses.handed_on.extend(who.classes);
            }
        }
        // `def make(*args)` gets its class among the arguments.
        if f.kind == FunctionKind::ClassMethod && receiver_of(f).is_none() {
            let class = self.class_around(g);
            self.uses.handed_on.extend(class);
        }
        self.note_replaced_names(t, g, f, exported);
        self.relatives |= f.values.iter().any(
            |v| matches!(&v.kind, ValueKind::Field { name, .. } if RELATIVES.contains(&name.as_str())),
        );
        self.note_modules(t, g, f, js, &reaches.of);
        if js {
            self.note_accessors(t, g, f);
            // A decorator of a member gets the prototype, or code of its own to run on every
            // new object.
            if !f.decorators.is_empty() || !f.param_decorators.is_empty() {
                let prog = self.env.prog;
                let class = f.class.and_then(|c| prog.gclass(prog.fn_module(g), c));
                self.uses.handed_on.extend(class);
            }
        } else {
            self.note_given(t, g, f);
            self.note_descriptors(t, g, f, outside);
            self.note_constructors(t, g, f, &reaches.of);
        }
    }

    /// Modules whose names the code reaches without writing them. `reach` is how far the
    /// values of the function get.
    fn note_modules(
        &mut self,
        t: &mut Tables,
        g: u32,
        f: &'c Function,
        js: bool,
        reach: &[Option<Reach>],
    ) {
        let env = self.env;
        let m = env.prog.fn_module(g);
        for c in f.calls.iter().filter(|c| c.kind != CallKind::Decorator) {
            let Some(ValueKind::Global { name }) = f.value(c.callee).map(|v| &v.kind) else {
                continue;
            };
            let reads_names = if js {
                name == "eval"
            } else {
                // `vars(job)` reads the fields of one object.
                READS_NAMES.contains(&name.as_str()) && (name != "vars" || c.args.is_empty())
            };
            if reads_names {
                self.modules.insert(m);
                if !matches!(name.as_str(), "classmethod" | "globals") {
                    self.hides_uses.insert(m);
                }
            }
            if matches!(name.as_str(), "eval" | "exec") {
                self.runs_text.insert(m);
                let code = c.args.first().map(|a| a.value);
                let is_shown = code.is_some_and(|v| text_of(f, v).is_some());
                for text in code.into_iter().flat_map(|v| texts_in(f, v)) {
                    // `eval("require(" + file + ")")`, `exec("import " + name)`
                    let names: Vec<&str> = names_in(text).collect();
                    if text.contains('(') && code_loads(text, js)
                        || !is_shown && names.contains(&"import")
                    {
                        self.every_class.extend(env.prog.family_of_fn(g));
                    }
                    let held = self.held_by(t, g, &names);
                    self.uses.handed_on.extend(held.classes);
                    self.modules.extend(held.modules);
                    if !js {
                        // `exec("import app.jobs")`
                        let is_part = |c: char| c.is_alphanumeric() || matches!(c, '.' | '_');
                        for name in text.split(|c| !is_part(c)).filter(|name| !name.is_empty()) {
                            let named = self.modules_named(t, name, m);
                            self.modules.extend(named);
                        }
                    }
                }
            }
        }
        let mut imports_by_text = false;
        for (i, v) in f.values.iter().enumerate() {
            match &v.kind {
                ValueKind::Index { base, .. } if reach.get(i).is_some_and(Option::is_some) => {
                    let who = self.stands_for(t, g, *base);
                    self.hand_on_modules(g, &who);
                }
                ValueKind::Unknown { what } if js => {
                    imports_by_text |= what == IMPORT_BY_TEXT || what == IMPORT_BY_COMPUTED_PATH;
                }
                // The promise of an import hands the module to whatever waits for it.
                ValueKind::Field { base, name }
                    if js && matches!(name.as_str(), "catch" | "children" | "finally" | "then") =>
                {
                    if self.stands_for(t, g, *base).any_module
                        || name == "children" && is_global(f, *base, "module")
                    {
                        self.every_class.insert(LangFamily::Js);
                    }
                }
                ValueKind::Global { name } if !js => self.loads |= LOADS.contains(&name.as_str()),
                ValueKind::Field { base, name } if !js => {
                    let name = name.as_str();
                    self.loads |= LOADS.contains(&name);
                    if name == "__subclasses__"
                        && (is_global(f, *base, "object") || is_global(f, *base, "type"))
                    {
                        self.every_class.insert(LangFamily::Python);
                    }
                    // `jobs.__dict__["Job"]`, `jobs.__setattr__("Job", Task)`
                    if is_special(name) && !DESCRIBES_MODULE.contains(&name) {
                        let mut who = self.stands_for(t, g, *base);
                        // A name of the module's own is read like any other.
                        who.modules
                            .retain(|of| t.resolve_member(env, *of, name, 0).is_empty());
                        self.hand_on_modules(g, &who);
                    }
                }
                _ => {}
            }
        }
        for v in &f.values {
            let ValueKind::Const {
                value: Const::Str(text),
            } = &v.kind
            else {
                continue;
            };
            if js && (imports_by_text || text.starts_with("./") || text.starts_with("../")) {
                let named = t.js_modules(env, text, m);
                self.modules.extend(named.into_iter().flatten());
            } else if !js && let Some((of, class)) = text.rsplit_once(['.', ':']) {
                // `"app.jobs.Job"` names the class for whatever loads it.
                let mut named = Stands::default();
                for of in self.modules_named(t, of, m) {
                    let r = t.resolve_member(env, of, class, 0);
                    self.add_names(t, of, class, &r, &mut named);
                }
                self.uses.handed_on.extend(named.classes);
            }
        }
    }

    /// Python: the values of function `g` that are `sys.modules`, the table of the loaded
    /// modules.
    fn module_table(&mut self, t: &mut Tables, g: u32, f: &Function) -> FxHashSet<ValueId> {
        let prog = self.env.prog;
        let imports = &prog.module(prog.fn_module(g)).imports;
        let has_own_name = imports
            .iter()
            .any(|i| i.module == "sys" && i.member.as_deref() == Some("modules"));
        let mut out = FxHashSet::default();
        for (i, v) in (0..).zip(&f.values) {
            let may_be = match &v.kind {
                ValueKind::Field { name, .. } => name == "modules",
                ValueKind::Global { .. } | ValueKind::Import { .. } => has_own_name,
                _ => false,
            };
            if may_be && self.is_path(t, g, i, "sys.modules") {
                out.insert(i);
            }
        }
        out
    }

    /// Python: note the names function `g` reads from the table of the loaded modules, and
    /// those it gives to modules of the program there (`sys.modules["app.tasks"] = jobs`).
    /// Returns the stores that do only that.
    fn note_names_in_table(
        &mut self,
        t: &mut Tables,
        g: u32,
        f: &'c Function,
        table: &FxHashSet<ValueId>,
    ) -> FxHashSet<u32> {
        let mut renames = FxHashSet::default();
        if table.is_empty() {
            return renames;
        }
        let m = self.env.prog.fn_module(g);
        for v in &f.values {
            if let ValueKind::Field { base, name } = &v.kind
                && table.contains(base)
            {
                self.loaded.push((m, name));
            }
        }
        for (i, s) in (0..).zip(&f.stores) {
            match &s.target {
                StoreTarget::Field { base, name } if table.contains(base) => {
                    let who = self.stands_for(t, g, s.value);
                    // The names of the module that had the name so far get other values.
                    let before = self.modules_named(t, name, m);
                    let before = before.into_iter().filter(|of| !who.modules.contains(of));
                    self.modules.extend(before);
                    if who.classes.is_empty() && !who.unnamed {
                        let named = who.modules.iter().map(|&of| (name.as_str(), of));
                        self.second_names.extend(named);
                        renames.insert(i);
                    }
                }
                // `sys.modules[__name__] = Lazy(__name__)`
                StoreTarget::Index { base, .. } if table.contains(base) => {
                    self.modules.insert(m);
                }
                _ => {}
            }
        }
        renames
    }

    /// Python: note the modules that code loads by a text, and those with a second name that
    /// an import or such a text has.
    fn note_loaded(&mut self, t: &mut Tables, tests: &TestCode<'_>) {
        let prog = self.env.prog;
        let loads = self.loads;
        let second_names = std::mem::take(&mut self.second_names);
        let code = |m: &u32| {
            let fam = prog.fam.get(*m as usize).copied().flatten();
            fam == Some(LangFamily::Python) && !tests.module(*m)
        };
        let code: Vec<u32> = (0..prog.mods.len() as u32).filter(code).collect();
        let texts = code.iter().filter(|_| loads).flat_map(|&m| {
            let values = prog.module(m).functions.iter().flat_map(|f| &f.values);
            values.filter_map(move |v| match &v.kind {
                ValueKind::Const {
                    value: Const::Str(s),
                } => Some((m, s.as_str())),
                _ => None,
            })
        });
        // The parts of the names, for the second names: however `app.tasks` is imported or
        // loaded, `tasks` is one of them.
        let mut parts: FxHashSet<&str> = FxHashSet::default();
        for (m, text) in std::mem::take(&mut self.loaded).into_iter().chain(texts) {
            let named = self.modules_named(t, text, m);
            self.modules.extend(named);
            // `import_module(".jobs", "app")` starts at the package it is given.
            if text.starts_with('.') {
                let named = self.modules_ending_in(text.trim_start_matches('.'), m);
                self.modules.extend(named);
            }
            if !second_names.is_empty() {
                parts.extend(text.split('.'));
            }
        }
        if !second_names.is_empty() {
            for i in code.iter().flat_map(|&m| &prog.module(m).imports) {
                parts.extend(i.module.split('.'));
                parts.extend(i.member.as_deref());
            }
        }
        for (name, m) in second_names {
            if name.rsplit('.').next().is_some_and(|n| parts.contains(n)) {
                self.modules.insert(m);
            }
        }
    }

    /// True for a call, value `v` of function `g`, that makes a function which loads modules by
    /// a text (`createRequire(file)`, `eval("require")`, `new Function("p", "return import(p)")`).
    fn makes_loader(&self, g: u32, v: ValueId) -> bool {
        let f = self.env.prog.func(g);
        let js = self.env.prog.family_of_fn(g) == Some(LangFamily::Js);
        let Some(ValueKind::Call { call }) = f.value(v).map(|v| &v.kind) else {
            return false;
        };
        let Some(c) = f.call(*call) else {
            return false;
        };
        let of_text = is_global(f, c.callee, "eval") || js && is_global(f, c.callee, "Function");
        let mut texts = c.args.iter().flat_map(|a| texts_in(f, a.value));
        js && self.names_read(g, c.callee).contains(&"createRequire")
            || of_text && texts.any(|text| code_loads(text, js))
    }

    /// Value `v` of function `g` is what call `by` calls. If it loads modules by a text and the
    /// program does not show which one, add that the call gives any module, or what its member
    /// `member` may be. The answer is what is still to be asked about.
    fn called(
        &mut self,
        t: &mut Tables,
        g: u32,
        v: ValueId,
        by: u32,
        member: Option<u32>,
        out: &mut Stands,
    ) -> Asked {
        let (mut next, mut found) = (Asked::new(), Stands::default());
        self.itself(t, g, v, Ask::Itself, &mut next, &mut found);
        if !found.loads {
            next.retain(|(ask, ..)| *ask == Ask::Itself);
            for (ask, ..) in &mut next {
                *ask = Ask::Called { by, member };
            }
            return next;
        }
        if !self.is_given_text(t, by) {
            match member {
                Some(member) => self.add_member(t, member, out),
                None => out.any_module = true,
            }
        }
        Asked::new()
    }

    /// True when the program shows the text that the call at value node `by` gives first.
    fn is_given_text(&mut self, t: &mut Tables, by: u32) -> bool {
        let Some((g, v)) = self.value_at(by) else {
            return false;
        };
        let f = self.env.prog.func(g);
        let Some(ValueKind::Call { call }) = f.value(v).map(|v| &v.kind) else {
            return false;
        };
        let first = f.call(*call).and_then(|c| c.args.first());
        first.is_some_and(|a| self.is_text(t, g, a.value))
    }

    /// Value node `member` reads a member of value `v` of function `g`. If `v` is a module that
    /// the program does not show, or comes out of one, add what the member may be. The answer is
    /// what is still to be asked about.
    fn holds(
        &mut self,
        t: &mut Tables,
        g: u32,
        v: ValueId,
        member: u32,
        out: &mut Stands,
    ) -> Asked {
        let (mut next, mut found) = (Asked::new(), Stands::default());
        self.itself(t, g, v, Ask::Itself, &mut next, &mut found);
        if found.any_module {
            self.add_member(t, member, out);
            return Asked::new();
        }
        let holder = holder_of(self.env.prog.func(g), v);
        let mut open = Asked::new();
        open.extend(holder.map(|on| (Ask::Holds { member }, g, on)));
        for (ask, of, x) in next {
            match ask {
                Ask::Itself => open.push((Ask::Holds { member }, of, x)),
                Ask::Called { by, member: None } => {
                    let member = Some(member);
                    open.push((Ask::Called { by, member }, of, x));
                }
                _ => {}
            }
        }
        open
    }

    /// Add what the member that value node `member` reads may be in some module.
    fn add_member(&mut self, t: &mut Tables, member: u32, out: &mut Stands) {
        let Some((g, v)) = self.value_at(member) else {
            return;
        };
        let names = self.names_read(g, v);
        out.any_module |= self.env.prog.family_of_fn(g) == Some(LangFamily::Js)
            && names.iter().any(|name| HOLDS_MODULES.contains(name));
        for name in names {
            let held = self.modules_held_by(t, g, name);
            out.modules.extend(held);
        }
    }

    /// The modules that some module of the scan has by `name`, for code of function `g`. A
    /// package of Python has its modules, whether or not code binds them.
    fn modules_held_by(&mut self, t: &mut Tables, g: u32, name: &str) -> SmallVec<[u32; 2]> {
        let prog = self.env.prog;
        let mut out: SmallVec<[u32; 2]> = self.held_by(t, g, &[name]).modules.into_iter().collect();
        if prog.family_of_fn(g) == Some(LangFamily::Python) {
            out.extend(self.modules_ending_in(name, prog.fn_module(g)));
        }
        out
    }

    /// True when the program shows every text that value `v` of function `g` may be.
    fn is_text(&mut self, t: &mut Tables, g: u32, v: ValueId) -> bool {
        text_of(self.env.prog.func(g), v).is_some()
            || self
                .names(t, g, v)
                .is_some_and(|n| n.facts.is_empty() && n.rest.is_empty())
    }

    /// True when value `v` of function `g` is the library name `path`.
    fn is_path(&mut self, t: &mut Tables, g: u32, v: ValueId, path: &str) -> bool {
        self.names(t, g, v)
            .is_some_and(|n| n.facts.paths.iter().any(|&p| t.paths.get(p) == path))
    }

    /// Python: attributes given to a class by `Class.name = value` or `setattr(Class, ...)`.
    fn note_given(&mut self, t: &mut Tables, g: u32, f: &'c Function) {
        for s in &f.stores {
            // A literal is a plain value, unless the language gives the attribute a meaning
            // (`Job.__bases__ = (Watched,)`).
            let steps = &mut self.steps;
            let mut plain = |name: &str| !is_special(name) && is_plain_value(f, s.value, steps);
            if let StoreTarget::Field { base, name } = &s.target
                && !plain(name)
            {
                self.give(t, g, *base, Some(name.as_str()));
            }
        }
        for c in &f.calls {
            let (true, [class, name, ..]) = (is_global(f, c.callee, "setattr"), c.args.as_slice())
            else {
                continue;
            };
            self.give(t, g, class.value, text_of(f, name.value));
        }
        // A function that gives a class an attribute may get the name from its caller
        // (`install(kind, "__setattr__", hook)`).
        for a in f.calls.iter().flat_map(|c| &c.args) {
            if let Some(name) = text_of(f, a.value).filter(|n| changes_class(n)) {
                self.give_any(LangFamily::Python, Some(name));
            }
        }
    }

    /// Value `v` of function `g` is given an attribute.
    fn give(&mut self, t: &mut Tables, g: u32, v: ValueId, name: Option<&'c str>) {
        let who = self.stands_for(t, g, v);
        if who.unknown || (who.unnamed && name.is_some_and(changes_class)) {
            self.give_any(LangFamily::Python, name);
        }
        for c in who.classes {
            if let Some(&comp) = self.h.comp.get(c as usize) {
                self.uses
                    .given
                    .entry(Owner::Related(comp))
                    .or_default()
                    .add(name);
            }
        }
    }

    /// A class of language `fam` that is not known is given an attribute.
    fn give_any(&mut self, fam: LangFamily, name: Option<&'c str>) {
        self.uses
            .given
            .entry(Owner::Any(fam))
            .or_default()
            .add(name);
    }

    /// Python: properties and other descriptors that code makes outside a class body. One that
    /// is given to something that names no class may end up in any class, and one that is used
    /// in another way under any name.
    fn note_descriptors(
        &mut self,
        t: &mut Tables,
        g: u32,
        f: &'c Function,
        outside: &[OutsideUse],
    ) {
        if f.kind == FunctionKind::ClassBody {
            return;
        }
        let made: FxHashSet<ValueId> = f
            .calls
            .iter()
            .filter(|c| {
                c.kind != CallKind::Decorator
                    && (is_global(f, c.callee, "property") || self.makes_descriptor(t, g, c.callee))
            })
            .map(|c| c.result)
            .collect();
        if made.is_empty() {
            return;
        }
        // What each is given to; `None` for another use.
        let mut to: Vec<Option<GivenTo<'c>>> = Vec::new();
        f.each_use(|v, how| {
            if made.contains(&v) {
                to.push(given_to(f, how));
            }
        });
        to.extend(
            outside
                .iter()
                .filter(|u| made.contains(&u.value))
                .map(|_| None),
        );
        for given in to {
            let Some(to) = given else {
                self.give_any(LangFamily::Python, None);
                continue;
            };
            // `note_given` has the classes that are named.
            let who = self.stands_for(t, g, to.on);
            if who.unnamed || who.unknown {
                self.give_any(LangFamily::Python, to.name);
            }
        }
    }

    /// True when a call of value `v` makes an object of a class with a method of
    /// [`DESCRIBES`].
    fn makes_descriptor(&mut self, t: &mut Tables, g: u32, v: ValueId) -> bool {
        if self.descriptors.is_empty() {
            return false;
        }
        let who = self.stands_for(t, g, v);
        let comps = who
            .classes
            .iter()
            .filter_map(|&c| self.h.comp.get(c as usize));
        comps.into_iter().any(|c| self.descriptors.contains(c))
    }

    /// JavaScript: accessors defined on an object that names no class. A class that is named
    /// is handed on by the call.
    fn note_accessors(&mut self, t: &mut Tables, g: u32, f: &'c Function) {
        for c in &f.calls {
            let arg = |i: usize| c.args.get(i).map(|a| a.value);
            let (on, names) = match c.method.as_deref() {
                Some("__defineGetter__" | "__defineSetter__") => (c.receiver, arg(0)),
                Some("defineProperty") => (arg(0), arg(1)),
                Some("defineProperties" | "setPrototypeOf") => (arg(0), None),
                _ => continue,
            };
            let Some(on) = on else {
                continue;
            };
            let who = self.stands_for(t, g, on);
            let name = names.and_then(|v| text_of(f, v));
            // Programs define many properties with a computed name on objects of all kinds.
            if who.unknown || (who.unnamed && name.is_some()) {
                self.give_any(LangFamily::Js, name);
            }
        }
    }

    /// Python: constructors that are called or read by their name. `reach` is how far the
    /// values of the function get.
    fn note_constructors(
        &mut self,
        t: &mut Tables,
        g: u32,
        f: &'c Function,
        reach: &[Option<Reach>],
    ) {
        let prog = self.env.prog;
        let m = prog.fn_module(g);
        let mut named: SmallVec<[(ValueId, ValueId); 4]> = SmallVec::new();
        for (i, v) in f.values.iter().enumerate() {
            match &v.kind {
                ValueKind::Field { base, name } if name == CONSTRUCTOR => {
                    named.push((i as ValueId, *base));
                }
                // The definition itself, given a second name or a decorator.
                ValueKind::Func { func } if reach.get(i).is_some_and(Option::is_some) => {
                    let class = prog
                        .module(m)
                        .function(*func)
                        .filter(|k| k.name == CONSTRUCTOR)
                        .and_then(|k| prog.gclass(m, k.class?));
                    self.construct_again(class);
                }
                _ => {}
            }
        }
        // By a text (`getattr(job, "__init__")`).
        if names_constructor(f, reach) {
            self.uses.of_unknown_class.get_or_insert_default().all = true;
        }
        // A constructor that calls its base classes' ones in order.
        if named.is_empty() || named.len() as u64 == u64::from(f.field_stores.base_calls) {
            return;
        }
        // What replaces the constructor of a class (a class decorator) holds the class, so that
        // class is handed on.
        let replaces: FxHashSet<ValueId> = f
            .stores
            .iter()
            .filter_map(|s| match &s.target {
                StoreTarget::Field { base, name } if name == CONSTRUCTOR => Some(*base),
                _ => None,
            })
            .collect();
        // Whatever gets the constructor itself, or an item or a name that holds it, may call it
        // with anything: only a call that is written `job.__init__(...)` shows its arguments.
        let ids: FxHashSet<ValueId> = named.iter().map(|(v, _)| *v).collect();
        let mut called: FxHashSet<ValueId> = FxHashSet::default();
        let mut held: FxHashSet<ValueId> = FxHashSet::default();
        f.each_use(|v, how| {
            let is_shown = matches!(how, Use::Callee { call } if f.call(call)
                .is_some_and(|c| c.method.as_deref() == Some(CONSTRUCTOR)));
            if ids.contains(&v) {
                if is_shown { &mut called } else { &mut held }.insert(v);
            }
        });
        let mut of_unknown: FxHashSet<ValueId> = FxHashSet::default();
        for (v, base) in named {
            if !self.is_of_known_class(t, g, f, base) {
                of_unknown.insert(v);
                let is_held = !called.contains(&v)
                    || held.contains(&v)
                    || reach.get(v as usize).is_some_and(Option::is_some);
                let given = self.uses.of_unknown_class.get_or_insert_default();
                given.all |= is_held && !replaces.contains(&base);
            }
        }
        for c in f.calls.iter().filter(|c| of_unknown.contains(&c.callee)) {
            self.uses.of_unknown_class.get_or_insert_default().add(c);
        }
    }

    /// Note that the constructor of value `base` may run again, if its class is known.
    fn is_of_known_class(&mut self, t: &mut Tables, g: u32, f: &Function, base: ValueId) -> bool {
        let prog = self.env.prog;
        let of_receiver = matches!(f.value(base).map(|v| &v.kind), Some(ValueKind::Super))
            || receiver_of(f) == Some(base);
        if of_receiver {
            let class = f.class.and_then(|c| prog.gclass(prog.fn_module(g), c));
            self.construct_again(class);
            // `super(Job, other)` is about another object.
            return !f.field_stores.super_of_another
                && class.is_some_and(|c| !self.extends_unknown.contains(&c));
        }
        let Some(n) = prog.node(g, base) else {
            return false;
        };
        let names = static_names(self.env, t, n, false);
        let facts = &names.facts;
        let mut known = !(names.cut || names.objects_cut)
            && names.rest.is_empty()
            && !self.written.contains_key(&g)
            && !(facts.ents.is_empty() && facts.paths.is_empty());
        for e in &facts.ents {
            match e {
                Ent::Class(c) => self.construct_again(Some(*c)),
                _ => known = false,
            }
        }
        // The constructor of a library class runs no constructor of the scan.
        known && facts.paths.iter().all(|&p| !t.paths.is_unknown_rooted(p))
    }

    fn construct_again(&mut self, class: Option<u32>) {
        let comp = class.and_then(|c| self.h.comp.get(c as usize));
        self.uses.constructed_again.extend(comp);
    }

    /// What value `v` of function `g` stands for: everything its possible values do.
    fn stands_for(&mut self, t: &mut Tables, g: u32, v: ValueId) -> Stands {
        let out = self.find_stands_for(t, g, v);
        // The caller looks at all of it.
        if !self.steps.take(out.classes.len() + out.modules.len()) {
            self.note_cut(g);
        }
        out
    }

    fn find_stands_for(&mut self, t: &mut Tables, g: u32, v: ValueId) -> Stands {
        let prog = self.env.prog;
        let ask = smallvec::smallvec![(Ask::Itself, g, v)];
        let name = match prog.func(g).value(v).map(|v| &v.kind) {
            Some(ValueKind::Global { name })
                if !is_local_name(prog.family_of_fn(g), name.as_str()) =>
            {
                (prog.fn_module(g), name.as_str())
            }
            _ => return self.collect(t, ask, false),
        };
        // The same everywhere in the module, but for the variables of the function.
        let mut out = match self.global_stands_for.get(&name) {
            Some(known) => known.clone(),
            None => {
                let found = self.collect(t, ask, false);
                self.global_stands_for.insert(name, found.clone());
                found
            }
        };
        if let Some(written) = self.written_into(t, g) {
            out.merge(&written);
        }
        out
    }

    /// What the values stand for that functions inside function `g` write into its variables.
    fn written_into(&mut self, t: &mut Tables, g: u32) -> Option<Stands> {
        let values = self.written.get(&g)?;
        if let Some(known) = self.written_stand_for.get(&g) {
            return Some(known.clone());
        }
        let asked = values.iter().map(|&(of, v)| (Ask::Itself, of, v)).collect();
        let found = self.collect(t, asked, true);
        self.written_stand_for.insert(g, found.clone());
        Some(found)
    }

    /// Everything the values asked about in `open` stand for. With `writes`, the values that
    /// are written into the variables of a function are asked about with the others; without
    /// it they come from [`Finder::written_into`].
    fn collect(&mut self, t: &mut Tables, mut open: Asked, writes: bool) -> Stands {
        let mut out = Stands::default();
        let mut seen: FxHashSet<(Ask, u32, ValueId)> = FxHashSet::default();
        let mut visited: FxHashSet<(Ask, u32)> = FxHashSet::default();
        while let Some(asked) = open.pop() {
            if !seen.insert(asked) {
                continue;
            }
            let (ask, g, v) = asked;
            if !self.steps.take(1) {
                self.note_cut(g);
                break;
            }
            match ask {
                Ask::ClassOfIt => {
                    let before = std::mem::take(&mut out.unknown);
                    self.class_of_object(t, g, v, &mut open, &mut out);
                    out.of_object |= out.unknown;
                    out.unknown |= before;
                }
                Ask::Called { by, member } => {
                    open.extend(self.called(t, g, v, by, member, &mut out));
                }
                Ask::Holds { member } => open.extend(self.holds(t, g, v, member, &mut out)),
                Ask::Itself | Ask::Class => {
                    self.itself(t, g, v, ask, &mut open, &mut out);
                    if self.written.contains_key(&g) && visited.insert((ask, g)) {
                        if writes {
                            let values = self.written.get(&g).into_iter().flatten();
                            open.extend(values.map(|&(of, v)| (ask, of, v)));
                        } else if let Some(written) = self.written_into(t, g) {
                            out.merge(&written);
                            out.unknown |= written.unnamed && ask == Ask::Class;
                        }
                    }
                }
            }
        }
        out
    }

    /// Add what value `v` of function `g` stands for, or ask about the values that tell it.
    fn itself(
        &mut self,
        t: &mut Tables,
        g: u32,
        v: ValueId,
        ask: Ask,
        open: &mut Asked,
        out: &mut Stands,
    ) {
        let prog = self.env.prog;
        let m = prog.fn_module(g);
        let f = prog.func(g);
        let js = prog.family_of_fn(g) == Some(LangFamily::Js);
        let mut is_named = true;
        match f.value(v).map(|v| &v.kind) {
            Some(ValueKind::Global { name }) if js && name == "new.target" => {
                let at = self.owner_of_this(g);
                out.add_class(self.own_class(at));
            }
            Some(ValueKind::Global { name }) if !js && name == "__class__" => {
                out.add_class(self.class_around(g));
            }
            Some(ValueKind::Global { name })
                if js && matches!(name.as_str(), "module" | "exports") =>
            {
                self.named(t, g, v, ask, open, out);
                // What a CommonJS module exports.
                out.modules.push(m);
            }
            Some(
                ValueKind::Global { .. }
                | ValueKind::Import { .. }
                | ValueKind::Capture { .. }
                | ValueKind::Class { .. },
            ) => {
                is_named = self.named(t, g, v, ask, open, out);
            }
            Some(ValueKind::Phi { inputs } | ValueKind::Select { inputs }) => {
                open.extend(inputs.iter().map(|&x| (ask, g, x)));
            }
            Some(ValueKind::Checked { value, .. } | ValueKind::Await { value }) => {
                open.push((ask, g, *value));
            }
            // The class a class method is called on, and the one a descriptor belongs to.
            Some(ValueKind::Param { param }) => {
                let is_cls = !js
                    && f.params
                        .get(*param as usize)
                        .is_some_and(|p| p.name == "cls");
                let of_descriptor = matches!(
                    (f.name.as_str(), param),
                    ("__set_name__", 1) | ("__get__", 2)
                );
                if receiver_of(f) == Some(v) && (is_cls || f.kind == FunctionKind::ClassMethod) {
                    out.add_class(self.own_class(g));
                } else if is_cls || of_descriptor {
                    out.unknown = true;
                } else {
                    is_named = false;
                }
            }
            Some(ValueKind::This) => {
                let at = self.owner_of_this(g);
                // A static method, or an accessor, which may be a static one.
                let kind = prog.func(at).kind;
                is_named = kind == FunctionKind::StaticMethod;
                if is_named || matches!(kind, FunctionKind::Getter | FunctionKind::Setter) {
                    out.classes.extend(self.own_class(at));
                }
                out.classes.extend(self.classes_in(at));
            }
            Some(ValueKind::Super) => self.add_bases(g, js, out),
            Some(ValueKind::Field { base, name }) => match (js, name.as_str()) {
                (false, "__class__" | "__self_class__" | "__thisclass__") | (true, "__proto__") => {
                    open.push((Ask::ClassOfIt, g, *base));
                }
                (true, "constructor") if self.is_prototype(f, *base) => {
                    open.push((Ask::Itself, g, *base));
                }
                (true, "constructor") => open.push((Ask::ClassOfIt, g, *base)),
                (true, "exports") if is_global(f, *base, "module") => {
                    open.push((Ask::Itself, g, *base));
                }
                (true, "prototype") => open.push((Ask::Class, g, *base)),
                (true, _) if is_exports(f, *base) => {
                    let r = t.resolve_member(self.env, m, name, 0);
                    is_named = !r.is_empty();
                    self.add_names(t, m, name, &r, out);
                }
                (true, "cache" | "main") if is_global(f, *base, "require") => {
                    out.any_module = true;
                    is_named = false;
                }
                (true, "parent") if is_global(f, *base, "module") => {
                    out.any_module = true;
                    is_named = false;
                }
                (true, "mainModule") if is_global(f, *base, "process") => {
                    out.any_module = true;
                    is_named = false;
                }
                _ => {
                    is_named =
                        self.is_rooted_in_a_name(f, *base) && self.named(t, g, v, ask, open, out);
                }
            },
            Some(ValueKind::Call { call }) => match f.call(*call) {
                Some(c) if self.gives_class(f, c, js) => {
                    open.extend(c.args.iter().map(|a| (Ask::ClassOfIt, g, a.value)));
                }
                Some(_) if self.makes_loader(g, v) => {
                    out.loads = true;
                    is_named = false;
                }
                // `require.context(directory)` gives a function that loads what is there.
                Some(c) if js && is_of_loader(f, c.callee) => {
                    out.any_module = true;
                    out.loads = true;
                    is_named = false;
                }
                Some(c) => {
                    let ask = |by: u32| (Ask::Called { by, member: None }, g, c.callee);
                    open.extend(prog.node(g, v).map(ask));
                    is_named = read_by_text(f, c)
                        .is_some_and(|(on, name)| self.attribute(t, g, on, name, out));
                }
                None => is_named = false,
            },
            Some(ValueKind::Index { base, key }) if !js => {
                if !self.is_path(t, g, *base, "sys.modules") {
                    is_named = false;
                } else if is_global(f, *key, "__name__") {
                    out.modules.push(m);
                } else {
                    out.any_module = true;
                    is_named = false;
                }
            }
            Some(ValueKind::Unknown { what }) => {
                out.any_module |= js && what == IMPORT_BY_COMPUTED_PATH;
                is_named = false;
            }
            // A literal with a `prototype` holds one of something else.
            Some(kind) if is_literal(kind) => out.unknown |= ask == Ask::Class,
            Some(ValueKind::Func { .. }) => {}
            _ => is_named = false,
        }
        if !is_named {
            out.unnamed = true;
            out.unknown |= ask == Ask::Class;
            let names = self.names_read(g, v);
            let held = self.held_by(t, g, &names);
            out.classes.extend(held.classes);
            out.loads |= held.loads || names.iter().any(|name| loads_by_text(name, js));
            // An object may have an attribute with the name of a module.
            if self.is_rooted_in_a_name(f, v) {
                out.modules.extend(held.modules);
            }
            // A module that the program does not show has the module itself.
            if let (Some(on), Some(member)) = (holder_of(f, v), prog.node(g, v)) {
                open.push((Ask::Holds { member }, g, on));
            }
        }
    }

    /// The names by which value `v` of function `g` is read, if it is read by one.
    fn names_read(&self, g: u32, v: ValueId) -> HeldNames<'c> {
        let prog = self.env.prog;
        let f = prog.func(g);
        let mut out = HeldNames::new();
        match f.value(v).map(|v| &v.kind) {
            Some(ValueKind::Global { name } | ValueKind::Field { name, .. }) => out.push(name),
            Some(ValueKind::Import { import }) => {
                let import = prog.module(prog.fn_module(g)).import(*import);
                out.extend(import.map(|i| i.local.as_str()));
                out.extend(import.and_then(|i| i.member.as_deref()));
            }
            Some(ValueKind::Capture { capture }) => {
                out.extend(f.captures.get(*capture as usize).map(|c| c.name.as_str()));
            }
            Some(ValueKind::Call { call }) => {
                let read = f.call(*call).and_then(|c| read_by_text(f, c));
                out.extend(read.map(|(_, name)| name));
            }
            _ => {}
        }
        out
    }

    /// The names that the modules of the scan hold something by, of the last names of library
    /// paths.
    fn last_names(&self, t: &Tables, paths: &[PathId]) -> HeldNames<'c> {
        let last = paths
            .iter()
            .filter_map(|&p| t.paths.get(p).rsplit('.').next());
        last.filter(|&name| name != "default")
            .filter_map(|name| self.holders.get_key_value(name).map(|(name, _)| *name))
            .collect()
    }

    /// What the modules of the scan hold by one of `names`, in the language of function `g`:
    /// for a name that the engine does not connect to its definition.
    fn held_by(&mut self, t: &mut Tables, g: u32, names: &[&str]) -> Stands {
        let mut out = Stands::default();
        let Some(fam) = self.env.prog.family_of_fn(g) else {
            return out;
        };
        for &name in names {
            let Some((&name, _)) = self.holders.get_key_value(name) else {
                continue;
            };
            if !self.held_by_name.contains_key(&(fam, name)) {
                let found = self.find_held(t, fam, name);
                self.held_by_name.insert((fam, name), found);
            }
            if let Some(held) = self.held_by_name.get(&(fam, name)) {
                out.merge(held);
            }
        }
        if !self.steps.take(out.classes.len() + out.modules.len()) {
            self.note_cut(g);
        }
        out
    }

    fn find_held(&mut self, t: &mut Tables, fam: LangFamily, name: &'c str) -> Stands {
        let env = self.env;
        let mut out = Stands::default();
        let mut open: HeldNames<'c> = smallvec::smallvec![name];
        let mut seen: FxHashSet<&'c str> = FxHashSet::default();
        while let Some(name) = open.pop() {
            if !seen.insert(name) {
                continue;
            }
            let holders = self.holders.get(name).cloned().unwrap_or_default();
            for (m, is_bound) in holders {
                if env.prog.fam.get(m as usize).copied().flatten() != Some(fam) {
                    continue;
                }
                let r = if is_bound {
                    t.resolve_binding(env, m, name, 0)
                } else {
                    t.resolve_member(env, m, name, 0)
                };
                // A look-up that is cut short has gone through as many modules as it may.
                let steps = if r.partial { env.max_depth() } else { 1 };
                if !self.steps.take(steps as usize) {
                    self.uses.cut.insert(fam);
                    return out;
                }
                self.add_shown(t, m, &r, &mut out, &mut open);
                if r.partial || r.is_empty() || !r.facts.paths.is_empty() {
                    self.names_before(m, name, is_bound, r.partial, &mut open);
                }
            }
        }
        out
    }

    /// The names that what module `m` binds or exports by `name` has where it comes from. A
    /// module that is missing in the scan has no `default`; one that a look-up was `cut` before
    /// has.
    fn names_before(&self, m: u32, name: &str, is_bound: bool, cut: bool, out: &mut HeldNames<'c>) {
        let prog = self.env.prog;
        let module = prog.module(m);
        let by_name = if is_bound {
            &prog.bindings_by_name
        } else {
            &prog.exports_by_name
        };
        let entries = by_name.get(m as usize).and_then(|names| names.get(name));
        for &i in entries.into_iter().flatten() {
            if !is_bound {
                match module.exports.get(i as usize).map(|e| &e.target) {
                    Some(ExportTarget::Local { name }) => out.push(name),
                    Some(ExportTarget::ReExport { member, .. }) => out.extend(member.as_deref()),
                    _ => {}
                }
            } else if let Some(BindingTarget::Import { import }) =
                module.bindings.get(i as usize).map(|b| &b.target)
                && let Some(import) = module.import(*import)
            {
                out.extend(import.member.as_deref());
                if cut && import.kind == ImportKind::Default {
                    out.push("default");
                }
            }
        }
    }

    /// True for a call that gives the class, or the prototype, of its one argument.
    fn gives_class(&self, f: &Function, c: &Call, js: bool) -> bool {
        c.args.len() == 1
            && if js {
                c.method.as_deref() == Some("getPrototypeOf")
            } else {
                is_global(f, c.callee, "type")
            }
    }

    /// True for a JavaScript value that is written as the prototype of something.
    fn is_prototype(&self, f: &Function, v: ValueId) -> bool {
        match f.value(v).map(|v| &v.kind) {
            Some(ValueKind::Field { name, .. }) => name == "prototype" || name == "__proto__",
            Some(ValueKind::Call { call }) => {
                f.call(*call).is_some_and(|c| self.gives_class(f, c, true))
            }
            _ => false,
        }
    }

    /// The value a nested function captures, with the function around it that binds it.
    fn captured(&self, g: u32, capture: CaptureId) -> Option<(u32, ValueId)> {
        let prog = self.env.prog;
        let (of, v) = prog.func(g).captures.get(capture as usize)?.outer?;
        Some((prog.gfn(prog.fn_module(g), of)?, v))
    }

    /// The function whose `this` the code of function `g` has: an arrow function has the one of
    /// the function around it.
    fn owner_of_this(&mut self, mut g: u32) -> u32 {
        let prog = self.env.prog;
        for _ in 0..=self.env.max_depth() {
            let f = prog.func(g);
            match f.parent.and_then(|p| prog.gfn(prog.fn_module(g), p)) {
                Some(p) if f.kind == FunctionKind::Arrow => g = p,
                _ => return g,
            }
        }
        self.note_cut(g);
        g
    }

    /// The class function `g` is a member of.
    fn own_class(&self, g: u32) -> Option<u32> {
        let prog = self.env.prog;
        prog.gclass(prog.fn_module(g), prog.func(g).class?)
    }

    /// The class around function `g`, however many functions are in between.
    fn class_around(&mut self, mut g: u32) -> Option<u32> {
        let prog = self.env.prog;
        for _ in 0..=self.env.max_depth() {
            if let Some(class) = self.own_class(g) {
                return Some(class);
            }
            g = prog.gfn(prog.fn_module(g), prog.func(g).parent?)?;
        }
        self.note_cut(g);
        None
    }

    /// See [`Finder::classes_in`].
    fn classes_in(&self, g: u32) -> impl Iterator<Item = u32> + '_ {
        self.classes_in.get(&g).into_iter().flatten().copied()
    }

    /// Add what `super` leads to in function `g`: the classes related to the one around it.
    fn add_bases(&mut self, g: u32, js: bool, out: &mut Stands) {
        self.relatives = true;
        let known = out.classes.len();
        if js {
            let at = self.owner_of_this(g);
            out.classes.extend(self.own_class(at));
            out.classes.extend(self.classes_in(at));
        } else {
            out.classes.extend(self.class_around(g));
        }
        out.unknown |= out.classes.len() == known;
    }

    /// True for a value whose names are followed to the class or the module they stand for: a
    /// class, a literal, or a dotted name that goes through no object and no prototype.
    fn is_followed(&self, f: &Function, v: ValueId) -> bool {
        match f.value(v).map(|v| &v.kind) {
            Some(ValueKind::Container { .. } | ValueKind::Class { .. }) => true,
            Some(ValueKind::Field { name, .. }) if TO_CLASS.contains(&name.as_str()) => false,
            _ => self.is_rooted_in_a_name(f, v),
        }
    }

    /// True for a dotted name (`jobs.models`) that starts at a name of the module or of a
    /// function around `f`, unless it is longer than name resolution follows.
    fn is_rooted_in_a_name(&self, f: &Function, mut v: ValueId) -> bool {
        for _ in 0..=self.env.max_depth() {
            match f.value(v).map(|v| &v.kind) {
                Some(ValueKind::Field { base, .. }) => v = *base,
                Some(
                    ValueKind::Global { .. } | ValueKind::Import { .. } | ValueKind::Capture { .. },
                ) => return true,
                _ => return false,
            }
        }
        false
    }

    /// A bound may have hidden a class that the code of function `g` uses.
    fn note_cut(&mut self, g: u32) {
        self.note_cut_in(self.env.prog.fn_module(g));
    }

    /// A bound may have hidden a class that the code of module `m` uses.
    fn note_cut_in(&mut self, m: u32) {
        let fam = self.env.prog.fam.get(m as usize).copied().flatten();
        self.uses.cut.extend(fam);
    }

    /// What value `v` of function `g` names by name resolution.
    fn names(&mut self, t: &mut Tables, g: u32, v: ValueId) -> Option<Names> {
        let n = self.env.prog.node(g, v)?;
        let names = static_names(self.env, t, n, true);
        if names.cut || !self.steps.take(names.steps as usize) {
            self.note_cut(g);
        }
        Some(names)
    }

    /// Add the classes and modules a value names by name resolution, and ask about the values
    /// it may be that are no names (`kind = type(job)`). False when it finds nothing.
    fn named(
        &mut self,
        t: &mut Tables,
        g: u32,
        v: ValueId,
        ask: Ask,
        open: &mut Asked,
        out: &mut Stands,
    ) -> bool {
        let Some(Names { facts, rest, .. }) = self.names(t, g, v) else {
            return false;
        };
        out.add(&facts.ents);
        let js = self.env.prog.family_of_fn(g) == Some(LangFamily::Js);
        for &p in &facts.paths {
            out.loads |= loads_by_text(t.paths.get(p), js);
            out.any_module |= js && is_not_shown(t.paths.get(p));
        }
        // Every object of JavaScript has the prototype of `Object`, by any name for the global
        // object (`globalThis.Object.prototype`).
        out.unknown |= facts.paths.iter().any(|&p| {
            let path = t.paths.get(p);
            let of = match ask {
                Ask::Class => Some(path),
                _ => path.strip_suffix(".prototype"),
            };
            of.is_some_and(|of| of == "Object" || of.ends_with(".Object"))
        });
        let mut is_named = !(facts.is_empty() && rest.is_empty())
            && !facts.paths.iter().any(|&p| t.paths.is_unknown_rooted(p));
        for (of, x) in rest.into_iter().filter_map(|n| self.value_at(n)) {
            if (of, x) == (g, v) {
                is_named = false;
            } else {
                open.push((ask, of, x));
            }
        }
        // What looks like a library's name may be one of a module of the scan that is imported
        // by the name of its package.
        if !facts.paths.is_empty() {
            let mut names = self.names_read(g, v);
            names.retain(|name| *name != "default");
            names.extend(self.last_names(t, &facts.paths));
            let held = self.held_by(t, g, &names);
            out.merge(&held);
        }
        is_named
    }

    /// Python: add what attribute `name` of value `on` stands for. False unless the program
    /// shows all of it.
    fn attribute(
        &mut self,
        t: &mut Tables,
        g: u32,
        on: ValueId,
        name: &str,
        out: &mut Stands,
    ) -> bool {
        let Some(Names { facts, rest, .. }) = self.names(t, g, on) else {
            return false;
        };
        let mut is_named = rest.is_empty() && facts.paths.is_empty() && !facts.ents.is_empty();
        for e in &facts.ents {
            let Ent::Module(m) = e else {
                is_named = false;
                continue;
            };
            let r = t.resolve_member(self.env, *m, name, 0);
            is_named &= !(r.partial || r.is_empty());
            self.add_names(t, *m, name, &r, out);
        }
        is_named
    }

    /// The function of a value node, and the value in it.
    fn value_at(&self, node: u32) -> Option<(u32, ValueId)> {
        let prog = self.env.prog;
        let g = *prog.value_fn.get(node as usize)?;
        Some((g, node.checked_sub(prog.fns.get(g as usize)?.vbase)?))
    }

    /// Add the classes and modules that a name of module `m` stands for, which resolves to `r`.
    fn add_names(&mut self, t: &mut Tables, m: u32, name: &str, r: &Res, out: &mut Stands) {
        let mut others: HeldNames<'c> = SmallVec::new();
        self.add_shown(t, m, r, out, &mut others);
        if r.partial || r.is_empty() {
            others.extend(self.holders.get_key_value(name).map(|(name, _)| *name));
        }
        if let Some(body) = self.env.prog.gfn(m, 0)
            && !others.is_empty()
        {
            let held = self.held_by(t, body, &others);
            out.merge(&held);
        }
    }

    /// Add the classes and modules that `r`, what a name of module `m` resolves to, shows, and
    /// to `others` the names of what it does not show.
    fn add_shown(
        &mut self,
        t: &mut Tables,
        m: u32,
        r: &Res,
        out: &mut Stands,
        others: &mut HeldNames<'c>,
    ) {
        let mut cut = r.facts.ents.len() >= self.env.cap();
        let js = self.env.prog.fam.get(m as usize).copied().flatten() == Some(LangFamily::Js);
        let loads = |p: &PathId| loads_by_text(t.paths.get(*p), js);
        out.add(&r.facts.ents);
        out.loads |= r.facts.paths.iter().any(loads);
        others.extend(self.last_names(t, &r.facts.paths));
        for &n in &r.nodes {
            let names = static_names(self.env, t, n, true);
            cut |= names.cut || !self.steps.take(names.steps as usize);
            out.add(&names.facts.ents);
            let mut paths = names.facts.paths.iter();
            out.loads |= paths.any(|&p| loads_by_text(t.paths.get(p), js));
            others.extend(self.last_names(t, &names.facts.paths));
            for (of, x) in names.rest.into_iter().filter_map(|n| self.value_at(n)) {
                others.extend(self.names_read(of, x));
            }
        }
        if cut {
            self.note_cut_in(m);
        }
    }

    /// Add the class of the object that value `v` of function `g` is, or ask about the values
    /// that tell it. Only a method shows it, for its own receiver: a name that holds an object
    /// of one class may get another one, and what a library returns may be any object.
    fn class_of_object(
        &mut self,
        t: &mut Tables,
        g: u32,
        v: ValueId,
        open: &mut Asked,
        out: &mut Stands,
    ) {
        let prog = self.env.prog;
        let f = prog.func(g);
        let js = prog.family_of_fn(g) == Some(LangFamily::Js);
        out.unknown |= self.written.contains_key(&g);
        let of_receiver = |this: &Self, at: u32| {
            let is_member = matches!(
                prog.func(at).kind,
                FunctionKind::Constructor
                    | FunctionKind::Method
                    | FunctionKind::Getter
                    | FunctionKind::Setter
            );
            this.own_class(at).filter(|_| is_member)
        };
        match f.value(v).map(|v| &v.kind) {
            Some(ValueKind::Param { .. }) if receiver_of(f) == Some(v) => {
                out.add_class(of_receiver(self, g));
            }
            Some(ValueKind::This) => {
                let at = self.owner_of_this(g);
                out.add_class(of_receiver(self, at));
            }
            Some(ValueKind::Super) => self.add_bases(g, js, out),
            Some(ValueKind::Capture { capture }) => match self.captured(g, *capture) {
                Some((of, v)) => open.push((Ask::ClassOfIt, of, v)),
                None => out.unknown = true,
            },
            Some(ValueKind::Phi { inputs } | ValueKind::Select { inputs }) => {
                open.extend(inputs.iter().map(|&x| (Ask::ClassOfIt, g, x)));
            }
            Some(ValueKind::Checked { value, .. }) => open.push((Ask::ClassOfIt, g, *value)),
            // Objects of Python's own classes, which no code changes. In JavaScript they lead
            // to the prototype of every object.
            Some(kind)
                if !js
                    && (matches!(kind, ValueKind::Func { .. } | ValueKind::Class { .. })
                        || is_plain_value(f, v, &mut self.steps)) => {}
            _ => {
                out.unknown = true;
                let Some(n) = prog.node(g, v) else {
                    return;
                };
                let names = static_names(self.env, t, n, false);
                if !self.steps.take(names.steps as usize) {
                    self.note_cut(g);
                }
                let ents = names.facts.ents.iter();
                out.classes.extend(ents.filter_map(|e| match e {
                    Ent::Instance { class, .. } => Some(*class),
                    _ => None,
                }));
                let rest = names.rest.into_iter().filter_map(|n| self.value_at(n));
                open.extend(rest.map(|(of, x)| (Ask::ClassOfIt, of, x)));
            }
        }
    }

    /// Add the classes that modules and relatives hand on.
    fn finish(mut self, t: &mut Tables) -> ClassUses<'c> {
        let env = self.env;
        let mut open: Vec<u32> = self.modules.iter().copied().collect();
        self.hand_on_local_names(t, &mut open);
        let mut seen: FxHashSet<u32> = FxHashSet::default();
        while let Some(m) = open.pop() {
            if !seen.insert(m) {
                continue;
            }
            let module = env.prog.module(m);
            for i in &module.imports {
                if i.kind == ImportKind::Star && i.func == 0 {
                    open.extend(self.modules_of_star(t, &i.module, m));
                }
            }
            let bound = module.bindings.iter().map(|b| (b.name.as_str(), true));
            let exported = module.exports.iter().map(|e| (e.name.as_str(), false));
            for (name, is_bound) in bound.chain(exported) {
                let r = if is_bound {
                    t.resolve_binding(env, m, name, 0)
                } else {
                    t.resolve_member(env, m, name, 0)
                };
                let mut named = Stands::default();
                self.add_names(t, m, name, &r, &mut named);
                self.uses.handed_on.extend(named.classes);
                // A JavaScript module that is exported comes with the one that exports it. The
                // modules that a Python module imports are not followed further.
                if !is_bound || self.runs_text.contains(&m) {
                    open.extend(named.modules);
                }
            }
        }
        if !self.every_class.is_empty() {
            let is_held = |m: u32| {
                let fam = env.prog.fam.get(m as usize).copied().flatten();
                fam.is_some_and(|fam| self.every_class.contains(&fam))
            };
            let all = (0..).zip(&env.prog.classes);
            let held = all.filter(|(_, info)| is_held(info.module));
            self.uses.handed_on.extend(held.map(|(c, _)| c));
        }
        if self.relatives && !self.uses.handed_on.is_empty() {
            self.hand_on_relatives(t);
        }
        self.uses
    }

    /// Hand on what the functions of the modules in `hides_uses` have names for: the classes
    /// they define and what they import. Adds the modules among it to `modules`.
    fn hand_on_local_names(&mut self, t: &mut Tables, modules: &mut Vec<u32>) {
        let prog = self.env.prog;
        let hiding = std::mem::take(&mut self.hides_uses);
        let defined = (0..).zip(&prog.classes);
        let defined = defined.filter(|(_, info)| hiding.contains(&info.module));
        self.uses.handed_on.extend(defined.map(|(c, _)| c));
        for m in hiding {
            let module = prog.module(m);
            if module.imports.iter().all(|i| i.func == 0) {
                continue;
            }
            for (i, f) in (0..).zip(&module.functions) {
                let Some(g) = prog.gfn(m, i) else {
                    continue;
                };
                for (v, value) in (0..).zip(&f.values) {
                    if let ValueKind::Import { import } = value.kind
                        && module.import(import).is_some_and(|i| i.func != 0)
                    {
                        let who = self.stands_for(t, g, v);
                        self.uses.handed_on.extend(who.classes);
                        modules.extend(who.modules);
                    }
                }
            }
        }
    }

    /// Hand on all classes related to one that is handed on. The inheritance graph leaves out
    /// a base that is no name (`class Sub(type(job))`).
    fn hand_on_relatives(&mut self, t: &mut Tables) {
        let prog = self.env.prog;
        let comp = &self.h.comp;
        let mut members: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
        for (c, &of) in (0..).zip(comp) {
            members.entry(of).or_default().push(c);
        }
        let mut open: Vec<u32> = self.uses.handed_on.iter().copied().collect();
        while let Some(c) = open.pop() {
            let related = comp.get(c as usize).and_then(|of| members.remove(of));
            for k in related.into_iter().flatten() {
                self.uses.handed_on.insert(k);
                let Some(info) = prog.classes.get(k as usize) else {
                    continue;
                };
                let Some(g) = prog.gfn(info.module, info.class.def_func) else {
                    continue;
                };
                for &b in &info.class.bases {
                    open.extend(self.stands_for(t, g, b).classes);
                }
            }
        }
    }
}

/// True for a name of Python's own that only a class has a use for (`kind.__setattr__ = hook`).
/// `job.__class__ = Task` gives one object another class.
fn changes_class(name: &str) -> bool {
    is_special(name) && !name.is_empty() && name != "__class__"
}

/// What a use of Python's table of the loaded modules reaches.
enum TableUse {
    /// The module whose name it shows, or one value, which is looked at by itself.
    Named,
    /// The module that a text in the program names.
    ByText,
    /// Any module.
    Walked,
}

fn table_use(f: &Function, how: Use) -> TableUse {
    let named = match how {
        Use::StoredInto { store } => match f.stores.get(store as usize).map(|s| &s.target) {
            Some(StoreTarget::Index { key, .. }) => is_global(f, *key, "__name__"),
            target => matches!(target, Some(StoreTarget::Field { .. })),
        },
        // `"app.jobs" in sys.modules` is an operation.
        Use::Part { of } => matches!(
            f.value(of).map(|v| &v.kind),
            Some(ValueKind::Field { .. } | ValueKind::Index { .. } | ValueKind::Op { .. })
        ),
        // What is imported again has the same class statements.
        Use::DeletedFrom => true,
        // `sys.modules.get("app.jobs")`
        Use::Receiver { call } => {
            let name = f.call(call).and_then(|c| c.args.first());
            if name.is_some_and(|a| text_of(f, a.value).is_some()) {
                return TableUse::ByText;
            }
            false
        }
        _ => false,
    };
    if named {
        TableUse::Named
    } else {
        TableUse::Walked
    }
}

/// True for the name or the library path of a function that loads a module by a text, or of one
/// that makes such a function. `path()` is what a call of `path` gives.
fn loads_by_text(path: &str, js: bool) -> bool {
    let (holder, name) = path.rsplit_once('.').unwrap_or(("", path));
    if !js {
        return LOADS.contains(&name);
    }
    let made = name.strip_suffix("()");
    // `require.context()`, `require.cache`, `import.meta.glob()`
    let is_of_loader = match holder {
        "import.meta" => made.is_some(),
        _ => holder == "require" || holder.ends_with(".require"),
    };
    REQUIRES.contains(&name)
        || made == Some("createRequire")
        || is_of_loader && made.unwrap_or(name) != "resolve"
        // `require("module")._load`, which `require` calls.
        || name == "_load" && holder.split('.').next() == Some("module")
}

/// True for the path of a JavaScript module that the program does not show, or of what one
/// exports as a whole (`require.main.exports`).
fn is_not_shown(path: &str) -> bool {
    let mut members = NOT_SHOWN.iter().filter_map(|of| path.strip_prefix(of));
    members.any(|names| {
        names.is_empty()
            || names
                .strip_prefix('.')
                .is_some_and(|names| names.split('.').all(|name| HOLDS_MODULES.contains(&name)))
    })
}

/// The names in the code of a text.
fn names_in(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '$')))
}

/// True when the code of a text names a function that loads modules.
fn code_loads(text: &str, js: bool) -> bool {
    names_in(text).any(|name| js && name == "import" || loads_by_text(name, js))
}

/// True when value `v` of JavaScript function `f` is a function of `require` or `import.meta`
/// that gives modules.
fn is_of_loader(f: &Function, v: ValueId) -> bool {
    matches!(
        f.value(v).map(|v| &v.kind),
        Some(ValueKind::Field { base, name })
            if name != "resolve"
                && (is_global(f, *base, "require") || is_global(f, *base, "import.meta"))
    )
}

/// The value that has the member which value `v` of `f` reads by a name, if it reads one.
fn holder_of(f: &Function, v: ValueId) -> Option<ValueId> {
    match &f.value(v)?.kind {
        ValueKind::Field { base, .. } => Some(*base),
        ValueKind::Call { call } => read_by_text(f, f.call(*call)?).map(|(on, _)| on),
        _ => None,
    }
}

/// What an attribute is given to: a value and the attribute's name, if the program shows it.
struct GivenTo<'c> {
    on: ValueId,
    name: Option<&'c str>,
}

/// What a use of a value in Python function `f` gives it to as an attribute, if it does that.
fn given_to(f: &Function, how: Use) -> Option<GivenTo<'_>> {
    match how {
        Use::Stored { store } => match &f.stores.get(store as usize)?.target {
            StoreTarget::Field { base, name } => Some(GivenTo {
                on: *base,
                name: Some(name),
            }),
            _ => None,
        },
        Use::Argument { call, index: 2 } => {
            let c = f.call(call)?;
            match c.args.as_slice() {
                [on, name, ..] if is_global(f, c.callee, "setattr") => Some(GivenTo {
                    on: on.value,
                    name: text_of(f, name.value),
                }),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The value whose attribute call `c` of Python function `f` reads by a text, and its name
/// (`getattr(app, "jobs")`).
fn read_by_text<'f>(f: &'f Function, c: &Call) -> Option<(ValueId, &'f str)> {
    let [on, name, ..] = c.args.as_slice() else {
        return None;
    };
    let name = text_of(f, name.value)?;
    is_global(f, c.callee, "getattr").then_some((on.value, name))
}

/// The text value `v` of `f` is, if it is a constant one.
fn text_of(f: &Function, v: ValueId) -> Option<&str> {
    match f.value(v).map(|v| &v.kind) {
        Some(ValueKind::Const {
            value: Const::Str(s),
        }) => Some(s.as_str()),
        _ => None,
    }
}

/// What the program shows of the text value `v` of `f` is: all of it, or the constant parts.
fn texts_in(f: &Function, v: ValueId) -> impl Iterator<Item = &str> {
    let parts = match f.value(v).map(|v| &v.kind) {
        Some(ValueKind::Concat { parts }) => parts.as_slice(),
        _ => &[],
    };
    let constant = parts.iter().filter_map(|p| match p {
        StrPart::Lit { text } => Some(text.as_str()),
        StrPart::Val { .. } => None,
    });
    text_of(f, v).into_iter().chain(constant)
}

/// The values in the parts of a text.
fn values_in(parts: &[StrPart]) -> impl Iterator<Item = ValueId> + '_ {
    parts.iter().filter_map(|p| match p {
        StrPart::Val { value } => Some(*value),
        _ => None,
    })
}

/// How far one use takes value `v` of function `f`, if anywhere.
fn reach_of(
    module: &Module,
    f: &Function,
    js: bool,
    exported: &FxHashSet<ValueId>,
    v: ValueId,
    how: Use,
) -> Option<Reach> {
    let kind = |v: ValueId| f.value(v).map(|v| &v.kind);
    match how {
        // It gets as far as what is made from it.
        Use::Part { of } => match kind(of) {
            Some(ValueKind::Index { key, .. }) if *key == v => Some(Reach::HandedOn),
            Some(ValueKind::Field { name, .. }) if RELATIVES.contains(&name.as_str()) => {
                Some(Reach::HandedOn)
            }
            _ => None,
        },
        Use::StoredInto { store } => {
            let s = f.stores.get(store as usize)?;
            let changes = match &s.target {
                StoreTarget::Field { .. } | StoreTarget::Index { .. } if js => {
                    // A function a class is given gets it as its `this`.
                    let gets_no_class = is_export(f, s)
                        || match kind(s.value) {
                            Some(ValueKind::Func { func }) => module
                                .function(*func)
                                .is_some_and(|k| k.kind == FunctionKind::Arrow),
                            Some(v) => is_literal(v),
                            None => false,
                        };
                    let is_prototype = matches!(
                        &s.target,
                        StoreTarget::Field { name, .. } if name == "__proto__"
                    );
                    is_prototype || !gets_no_class
                }
                _ => false,
            };
            Some(if changes {
                Reach::HandedOn
            } else {
                Reach::Used
            })
        }
        Use::Stored { store } => f
            .stores
            .get(store as usize)
            .filter(|s| !(exported.contains(&s.value) && is_export(f, s)))
            .map(|_| Reach::HandedOn),
        Use::Argument { call, index } => {
            let callee = f.call(call)?.callee;
            if !js && ASKS.iter().any(|name| is_global(f, callee, name)) {
                None
            } else if !js && index == 0 && is_global(f, callee, "setattr") {
                Some(Reach::Used)
            } else {
                Some(Reach::HandedOn)
            }
        }
        Use::Receiver { call } => {
            let defines = f
                .call(call)
                .and_then(|c| c.method.as_deref())
                .is_some_and(|m| DEFINES_ON_RECEIVER.contains(&m));
            Some(if defines {
                Reach::HandedOn
            } else {
                Reach::Used
            })
        }
        Use::StoreKey { .. } | Use::Returned | Use::Elsewhere => Some(Reach::HandedOn),
        Use::Callee { .. } | Use::DeletedFrom => None,
    }
}

/// The uses of a module's values outside the function they belong to.
fn outside_uses(
    module: &Module,
    fam: LangFamily,
    exported: &FxHashSet<ValueId>,
) -> Vec<OutsideUse> {
    let mut out: Vec<OutsideUse> = Vec::new();
    let mut add = |func: u32, value: ValueId, reach: Reach| {
        out.push(OutsideUse { func, value, reach });
    };
    for (i, f) in module.functions.iter().enumerate() {
        // Python evaluates a default where the function is defined.
        let owner = match fam {
            LangFamily::Python => f.parent,
            LangFamily::Js => Some(i as u32),
        };
        for d in f.params.iter().filter_map(|p| p.default) {
            if let Some(owner) = owner {
                add(owner, d, Reach::HandedOn);
            }
        }
        for (of, v) in f.captures.iter().filter_map(|c| c.outer) {
            add(of, v, Reach::Used);
        }
    }
    for c in &module.classes {
        for &b in &c.bases {
            add(c.def_func, b, Reach::Used);
        }
        // An attribute of a class is a name that is not followed.
        for (func, v) in c.fields.iter().filter_map(|x| x.value) {
            add(func, v, Reach::HandedOn);
        }
    }
    for b in &module.bindings {
        if let BindingTarget::Value { value } = b.target {
            // `exports = module.exports = {...}`: one more name for what is exported.
            if !(b.name == "exports" && exported.contains(&value)) {
                add(0, value, Reach::Used);
            }
        }
    }
    let kind = |v: ValueId| module.body().and_then(|f| f.value(v)).map(|v| &v.kind);
    for e in &module.exports {
        let ExportTarget::Value { value } = e.target else {
            continue;
        };
        match kind(value) {
            // The names of an exported literal are exports themselves.
            Some(ValueKind::Container { entries, .. }) if e.name == "*" => {
                for x in entries {
                    let named = matches!(x.key, Some(EntryKey::Name { .. }));
                    if !(named && exported.contains(&x.value)) {
                        add(0, x.value, Reach::HandedOn);
                    }
                }
            }
            _ => add(0, value, Reach::Used),
        }
    }
    out
}

/// True when what a CommonJS module exports as a whole is a literal that may give one of the
/// names it shows another value further on (`{ Job, ...more }`).
fn hides_names(module: &Module, e: &Export) -> bool {
    let ExportTarget::Value { value } = e.target else {
        return false;
    };
    let value = module.body().and_then(|f| f.value(value));
    let (Some(ValueKind::Container { entries, .. }), "*") = (value.map(|v| &v.kind), &*e.name)
    else {
        return false;
    };
    let is_shown = |x: &Entry| matches!(x.key, Some(EntryKey::Name { .. }));
    entries
        .iter()
        .skip_while(|x| !is_shown(x))
        .any(|x| !is_shown(x))
}

/// True when store `s` of function `f` writes one of the names a CommonJS module exports by.
fn is_export(f: &Function, s: &Store) -> bool {
    match &s.target {
        StoreTarget::Field { base, name } => {
            (name == "exports" && is_global(f, *base, "module")) || is_exports(f, *base)
        }
        StoreTarget::Global { name } => name == "exports",
        StoreTarget::Index { .. } | StoreTarget::Capture { .. } => false,
    }
}

/// True when value `v` of `f` is the object a CommonJS module exports its names by.
fn is_exports(f: &Function, v: ValueId) -> bool {
    is_global(f, v, "exports")
        || matches!(
            f.value(v).map(|v| &v.kind),
            Some(ValueKind::Field { base, name })
                if name == "exports" && is_global(f, *base, "module")
        )
}

/// True when value `v` of `f` is the name `name`, bound in no function.
fn is_global(f: &Function, v: ValueId, name: &str) -> bool {
    matches!(f.value(v).map(|v| &v.kind), Some(ValueKind::Global { name: n }) if n == name)
}

/// The receiver a Python method names as its first parameter.
pub(crate) fn receiver_of(f: &Function) -> Option<ValueId> {
    f.params
        .first()
        .filter(|p| p.kind == ParamKind::Receiver)
        .map(|p| p.value)
}

/// What all the texts of one attribute's name have in common. Python writes the class into a
/// private name, so `self.__size` in class `Job` is the attribute `_Job__size`, which code may
/// also spell out: both have the key `__size`. The key of any other name is the name.
pub(crate) fn attribute_key(name: &str) -> &str {
    if !name.starts_with('_') || name.ends_with("__") {
        return name;
    }
    let at = name.rfind("__").unwrap_or(0);
    name.get(at..).unwrap_or(name)
}

/// True when Python function `f` has a text that is the name of a constructor, or may be, and
/// does more with it than comparing it. `reach` is how far the values of the function get.
fn names_constructor(f: &Function, reach: &[Option<Reach>]) -> bool {
    let is_name = |v: &ValueKind| match v {
        ValueKind::Const {
            value: Const::Str(s),
        } => is_constructor(s.as_bytes()),
        ValueKind::Concat { parts } => may_name_constructor(f, parts),
        _ => false,
    };
    let values = (0..).zip(&f.values);
    let named: FxHashSet<ValueId> = values
        .filter(|(_, v)| is_name(&v.kind))
        .map(|(i, _)| i)
        .collect();
    if named.is_empty() {
        return false;
    }
    let kind = |v: ValueId| f.value(v).map(|v| &v.kind);
    // The values that are an operand of a comparison, those used in another way, and the
    // literals that hold a name (`if name in ("__init__", "run"):`).
    let mut compared: FxHashSet<ValueId> = FxHashSet::default();
    let mut used: FxHashSet<ValueId> = FxHashSet::default();
    let mut lists: Vec<(ValueId, ValueId)> = Vec::new();
    f.each_use(|v, how| {
        let of = match how {
            Use::Part { of } => kind(of).map(|k| (of, k)),
            _ => None,
        };
        match of {
            Some((_, ValueKind::Op { op, .. })) if *op == OpKind::Compare => {
                compared.insert(v);
            }
            Some((list, ValueKind::Container { .. })) if named.contains(&v) => {
                lists.push((v, list));
            }
            _ => {
                used.insert(v);
            }
        }
    });
    let is_used =
        |v: ValueId| used.contains(&v) || reach.get(v as usize).is_some_and(Option::is_some);
    let mut listed: FxHashSet<ValueId> = FxHashSet::default();
    for (v, list) in lists {
        if is_used(list) || !compared.contains(&list) {
            return true;
        }
        listed.insert(v);
    }
    named
        .iter()
        .any(|v| is_used(*v) || !(compared.contains(v) || listed.contains(v)))
}

/// True for the name of a constructor, alone or at the end of a dotted path (`Job.__init__`).
fn is_constructor(name: &[u8]) -> bool {
    match name.strip_suffix(CONSTRUCTOR.as_bytes()) {
        Some([]) => true,
        Some([_, .., last]) => *last == b'.',
        _ => false,
    }
}

/// True for a text with a part that is not constant which may be the name of a constructor and
/// shows a piece of it: `"__" + name + "__"`, but not `prefix + "_" + name`.
fn may_name_constructor(f: &Function, parts: &[StrPart]) -> bool {
    const NAME: &[u8] = CONSTRUCTOR.as_bytes();
    // The constant text before the first part that is not constant and after the last one, as
    // much of it as tells whether it is a piece of the name.
    let (mut before, mut after): (Vec<u8>, Vec<u8>) = (Vec::new(), Vec::new());
    let mut is_constant = true;
    let mut shows = false;
    for p in parts {
        let text = match p {
            StrPart::Lit { text } => Some(text.as_str()),
            StrPart::Val { value } => text_of(f, *value),
        };
        let Some(text) = text.map(str::as_bytes) else {
            is_constant = false;
            after.clear();
            continue;
        };
        if is_constant {
            before.extend(
                text.iter()
                    .take((NAME.len() + 1).saturating_sub(before.len())),
            );
        }
        let last = text.len().saturating_sub(NAME.len() + 2);
        after.extend(text.iter().skip(last));
        after.drain(..after.len().saturating_sub(NAME.len() + 2));
        shows |= text.len() <= NAME.len() && text.windows(4).any(|w| w == b"init");
    }
    if is_constant {
        return before == NAME || is_constructor(&after);
    }
    let is_piece = before.len() + after.len() <= NAME.len()
        && NAME.starts_with(&before)
        && NAME.ends_with(&after);
    after.ends_with(b".__init__") || is_piece && (shows || before.len() > 1 || after.len() > 1)
}

/// True for a value of Python that is no object with a behaviour of its own when a class holds
/// it: a literal, or what operators make of literals alone, since a class may define what an
/// operator makes of its objects. False when no `steps` were left.
pub(crate) fn is_plain_value(f: &Function, v: ValueId, steps: &mut Steps) -> bool {
    let mut open: SmallVec<[ValueId; 8]> = smallvec::smallvec![v];
    let mut seen: FxHashSet<ValueId> = FxHashSet::default();
    while let Some(v) = open.pop() {
        if !steps.take(1) {
            return false;
        }
        match f.value(v).map(|v| &v.kind) {
            Some(ValueKind::Const { .. } | ValueKind::Container { .. }) => {}
            Some(ValueKind::Op { operands, .. }) => {
                open.extend(operands.iter().copied().filter(|&x| seen.insert(x)));
            }
            Some(ValueKind::Concat { parts }) => {
                open.extend(values_in(parts).filter(|&x| seen.insert(x)));
            }
            _ => return false,
        }
    }
    true
}

/// True for a value of JavaScript that is no object with a behaviour of its own when a class
/// holds it: a literal, or what operators make of values.
fn is_literal(v: &ValueKind) -> bool {
    matches!(
        v,
        ValueKind::Const { .. }
            | ValueKind::Container { .. }
            | ValueKind::Concat { .. }
            | ValueKind::Op { .. }
    )
}
