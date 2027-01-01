//! HunterKai's language-neutral IR for value-flow analysis.
//!
//! Lowerers (`hunterkai-python`, `hunterkai-javascript`) turn one parsed file into a [`Module`].
//! The flow engine (`hunterkai-flow`) binds modules together and propagates taint over the values.
//!
//! # Model
//!
//! * A module holds functions. `functions[0]` is always the module's top-level body
//!   ([`FunctionKind::Module`]). Lambdas, arrow functions, methods and nested functions are their
//!   own [`Function`]s, linked to their lexical parent.
//! * Each function owns an arena of [`Value`]s in **SSA form**: every local variable assignment
//!   creates or reuses a value, and the lowerer keeps an environment `name -> ValueId` while it
//!   walks the body. Where control flow merges (after `if`/`else`, loops, `try`, `switch`,
//!   short-circuit expressions) a variable with different values on different paths gets a
//!   [`ValueKind::Phi`]. Loops are handled conservatively: a variable assigned in a loop body gets
//!   a phi of its pre-loop value and its value at the end of the body. Plain assignment creates no
//!   new value: `y = x` makes `y` name the same `ValueId` as `x`.
//! * Reads of names not bound in the function are [`ValueKind::Capture`] (bound in an enclosing
//!   function) or [`ValueKind::Global`] (module-level binding, import or builtin; the binder
//!   resolves it). In the module body itself, a read of an import is [`ValueKind::Import`].
//! * Calls are recorded in [`Function::calls`]; the call's result is a value of kind
//!   [`ValueKind::Call`]. Method calls keep the receiver.
//! * Stores to fields, indexes and globals are recorded in [`Function::stores`] in program order.
//! * String building (f-strings, template literals, `+` on strings, `%` formatting and
//!   `.format` on a literal, `''.join` with a literal separator) is a [`ValueKind::Concat`] whose
//!   parts keep the literal text. This lets the engine tell where tainted data lands in a sink
//!   argument (query text or bind parameter, URL host or path, shell string or argv).
//! * A comprehension that filters its loop variable (`c for c in s if c.isalnum()`) produces a
//!   [`ValueKind::Checked`] element: the loop variable's value, tied to the comprehension's
//!   conditions, which [`Function::checks`] records as a [`Check`]. The IR records a condition's
//!   `and`, `or` and `not` structure and the values it tests; what a condition proves is the
//!   flow analysis's decision.
//! * A field store that a later store of the same function replaces, before anything but the
//!   reads the function writes in between could see it, is listed with those reads in
//!   [`Function::field_stores`] (see [`field_stores`]). The lowerer knows one file only, so the
//!   flow analysis checks what depends on the object's class.
//! * Every value and call carries a [`Span`] into the original file (absolute positions, also
//!   for script blocks inside Vue or Svelte files).
//! * Anything the lowerer does not model becomes [`ValueKind::Unknown`] plus an entry in
//!   [`Module::unsupported`], so coverage stays honest.
//!
//! The IR must stay generic: it describes language semantics, never any framework or
//! application. Framework knowledge lives in spec packs.

use std::collections::BTreeMap;

use hunterkai_core::{ByteRange, CompactSpan, Lang, Span};
use serde::{Deserialize, Serialize};

pub mod binary;
pub mod display;
pub mod field_stores;
pub mod interpreter;
mod rare_list;
mod str_parts;
mod text;
pub mod uses;

pub use rare_list::RareList;
pub use str_parts::StrParts;
pub use text::Text;

/// Index into [`Function::values`].
pub type ValueId = u32;
/// Index into [`Function::calls`].
pub type CallId = u32;
/// Index into [`Module::functions`].
pub type FuncId = u32;
/// Index into [`Module::classes`].
pub type ClassId = u32;
/// Index into [`Module::imports`].
pub type ImportId = u32;
/// Index into [`Function::captures`].
pub type CaptureId = u32;
/// Index into [`Function::checks`].
pub type CheckId = u32;

/// One lowered source file (or, for Vue and Svelte, all script blocks of one file).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Module {
    /// Repository-relative path, forward slashes.
    pub path: String,
    pub lang: Option<Lang>,
    /// Python: dotted module name derived from the path (`pkg/sub/mod.py` -> `pkg.sub.mod`,
    /// `pkg/__init__.py` -> `pkg`). JavaScript/TypeScript: the path without extension
    /// (`src/routes/user.ts` -> `src/routes/user`; `src/lib/index.js` -> `src/lib/index`).
    pub module_name: String,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    /// Module-level bindings at the end of the module body (functions, classes, variables,
    /// imports). A name bound in several places (conditional definitions) appears once per site.
    pub bindings: Vec<Binding>,
    pub classes: Vec<Class>,
    /// `functions[0]` is the module body.
    pub functions: Vec<Function>,
    /// ERROR/MISSING ranges and depth-limit cut-offs: code here was not (fully) lowered.
    pub partial_ranges: Vec<ByteRange>,
    /// Constructs the lowerer did not model.
    pub unsupported: Vec<Unsupported>,
    /// The dynamic `import()` expressions of a JavaScript module, in source order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_imports: Vec<DynamicImport>,
    /// The work bounds of lowering this module reached, each with the number of places where
    /// it was reached. The engine adds them up over the scan into the coverage ledger's
    /// `capped` rows ([`LoweringBound::layer`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bound_hits: BTreeMap<LoweringBound, u64>,
    /// Some name in the file is another one than its text says. JavaScript allows escapes in names
    /// (`s\u0069ze` is `size`), and Python takes the different forms of a letter for one
    /// (`\u{ff53}ize`, with a wide letter, is `size`). The IR has the name the language takes it
    /// for, while the texts of calls, decorators and types stay as they are written, and so does
    /// what the local rules read. It is also set where the language may read other code than the
    /// IR has, so any name may be another one: in a Python file that declares an encoding in which
    /// its text reads differently, and in a JavaScript file with a comment like those of HTML
    /// (`<!--`) behind an expression, or a regular expression behind a name such as `await`, which
    /// is a division in a script. Such a file counts as partly analysed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub respelled_names: bool,
    /// The imports that TypeScript code marks as types (`import type { A }`, `import { type A }`),
    /// sorted: a name for the compiler, which stands for nothing when the program runs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_only_imports: Vec<ImportId>,
    /// The places in `exports` of what `export type * from "m"` gives, sorted: names for the
    /// compiler as well.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_only_exports: Vec<u32>,
}

/// A work bound of lowering. Reaching one never stops lowering: the construct past it is
/// lowered more coarsely, and the module notes the place in [`Module::bound_hits`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LoweringBound {
    /// A membership test lists more constants, or stands inside more parentheses and negations,
    /// than narrowing reads, or its constants take more room than the module may still copy: the
    /// variable it tests keeps its value.
    MembershipTest,
    /// A string takes over more from the values it is built from than it may: a string built
    /// inside it has more parts or more literal text than are taken over, or the text is more
    /// than one string, or the module, may copy. Such a value stays one part of the string, and
    /// what depends on the text around a value sees less of it.
    StringParts,
    /// One more use of a template that a name holds takes more room than the module may still
    /// copy: the string it builds is one value, whose own text is not told apart from what is
    /// put into it, so a path built that way is not known.
    TemplateParts,
    /// A condition nests deeper than a [`Check`]'s formula keeps apart: the deeper part is one
    /// leaf, which proves nothing.
    CheckDepth,
    /// A condition has more parts than a [`Check`]'s formula keeps apart: the parts past the
    /// bound are one leaf, or are left out of a conjunction.
    CheckLeaves,
    /// A string, template or pattern literal is longer than the IR keeps: the text past the
    /// bound is left out.
    LiteralBytes,
    /// A scan of the syntax tree ahead of lowering visited more nodes than allowed: variables
    /// declared or assigned past it are not known in advance, or comments past it stay in a
    /// text.
    ScanNodes,
    /// A type annotation is longer, more deeply nested or has more metadata than is read: its
    /// type name or the rest of its metadata is left out.
    TypeAnnotation,
}

impl LoweringBound {
    /// Every lowering bound, in declaration order.
    pub const ALL: &'static [LoweringBound] = &[
        LoweringBound::MembershipTest,
        LoweringBound::StringParts,
        LoweringBound::TemplateParts,
        LoweringBound::CheckDepth,
        LoweringBound::CheckLeaves,
        LoweringBound::LiteralBytes,
        LoweringBound::ScanNodes,
        LoweringBound::TypeAnnotation,
    ];

    /// The bound's name in its ledger row.
    pub const fn name(self) -> &'static str {
        match self {
            LoweringBound::MembershipTest => "membership-test",
            LoweringBound::StringParts => "string-parts",
            LoweringBound::TemplateParts => "template-parts",
            LoweringBound::CheckDepth => "check-depth",
            LoweringBound::CheckLeaves => "check-leaves",
            LoweringBound::LiteralBytes => "literal-bytes",
            LoweringBound::ScanNodes => "scan-nodes",
            LoweringBound::TypeAnnotation => "type-annotation",
        }
    }

    /// True when past the bound the results may be coarser (a check that proves less), never
    /// fewer.
    pub const fn coarser(self) -> bool {
        match self {
            LoweringBound::MembershipTest
            | LoweringBound::StringParts
            | LoweringBound::CheckDepth
            | LoweringBound::CheckLeaves => true,
            LoweringBound::TemplateParts
            | LoweringBound::LiteralBytes
            | LoweringBound::ScanNodes
            | LoweringBound::TypeAnnotation => false,
        }
    }

    /// The name of its ledger layer row: `coarser:lowering:<name>` for a coarser result,
    /// `lowering:<name>` otherwise.
    pub fn layer(self) -> String {
        if self.coarser() {
            format!("coarser:lowering:{}", self.name())
        } else {
            format!("lowering:{}", self.name())
        }
    }
}

impl Module {
    /// Note that `bound` was reached at one more place of this module.
    pub fn note_bound(&mut self, bound: LoweringBound) {
        let n = self.bound_hits.entry(bound).or_insert(0);
        *n = n.saturating_add(1);
    }

    pub fn body(&self) -> Option<&Function> {
        self.functions.first()
    }

    pub fn function(&self, id: FuncId) -> Option<&Function> {
        self.functions.get(id as usize)
    }

    pub fn class(&self, id: ClassId) -> Option<&Class> {
        self.classes.get(id as usize)
    }

    pub fn import(&self, id: ImportId) -> Option<&Import> {
        self.imports.get(id as usize)
    }
}

/// One dynamic `import()` expression (JavaScript). Its value stays [`ValueKind::Unknown`], and
/// the expression is listed in [`Module::unsupported`]; this record keeps its specifier, so
/// the modules the expression can load are known from the text the code fixes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicImport {
    /// The function the expression is in.
    pub func: FuncId,
    /// The specifier, the expression's first argument: a value of that function.
    pub specifier: ValueId,
    pub span: Span,
}

/// A construct the lowerer did not model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unsupported {
    /// Grammar node kind, for example `match_statement`.
    pub kind: Text,
    pub span: Span,
}

/// How a name was imported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImportKind {
    /// `import os.path` (local `os`), `import numpy as np` (local `np`).
    Module,
    /// `from os import path`, `import { join } from "path"`, `const { exec } = require("child_process")`.
    Member,
    /// `import express from "express"`.
    Default,
    /// `import * as fs from "fs"`.
    Namespace,
    /// `from x import *`, `export * from "x"`.
    Star,
    /// `const cp = require("child_process")`.
    Require,
}

/// One imported binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Import {
    /// The local name bound (`*` for star imports).
    pub local: Text,
    /// The module specifier. Python: absolute dotted name, with relative imports resolved
    /// against this module (`from .utils import x` in `pkg/a.py` -> `pkg.utils`). One that gives
    /// the name of a module the interpreter has loaded already keeps a leading dot (`from .io
    /// import x` in `a.py` -> `.io`): it is the project's own (see [`interpreter`]). JS/TS: as
    /// written, with a `node:` prefix removed (`./utils`, `../lib/db`, `express`, `fs`).
    pub module: Text,
    /// The imported member, for [`ImportKind::Member`] (`join` in `from os.path import join`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<Text>,
    pub kind: ImportKind,
    /// The function in which the import statement appears (0 for the module body). Imports in
    /// nested functions bind locally there.
    pub func: FuncId,
    pub span: Span,
}

/// What an export refers to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ExportTarget {
    /// A module-level binding by name.
    Local { name: Text },
    /// A value of the module body (`module.exports = expr`, `export default expr`,
    /// `exports.x = expr`).
    Value { value: ValueId },
    /// Re-export from another module (`export { x } from "./y"`, `export * from "./z"` with
    /// `member: None`).
    ReExport { module: Text, member: Option<Text> },
}

/// One exported name. JavaScript/TypeScript only; Python exports every module-level binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Export {
    /// Exported name; `default` for default exports; `*` for `module.exports = ...` and
    /// star re-exports.
    pub name: Text,
    pub target: ExportTarget,
    pub span: Span,
}

/// What a module-level name is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum BindingTarget {
    Function {
        func: FuncId,
    },
    Class {
        class: ClassId,
    },
    /// A value of the module body.
    Value {
        value: ValueId,
    },
    Import {
        import: ImportId,
    },
}

/// A module-level binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub name: Text,
    pub target: BindingTarget,
    pub span: Span,
}

/// A class definition.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Class {
    pub name: Text,
    /// Module-qualified name, for example `app.views.UserView` or `src/models/user:User`.
    pub qualname: Text,
    /// The function in which the class statement appears.
    pub def_func: FuncId,
    /// Base-class expressions, as values of `def_func`.
    pub bases: Vec<ValueId>,
    pub methods: Vec<FuncId>,
    /// Class decorators (Python) or decorators (TypeScript), evaluated in `def_func`.
    pub decorators: Vec<Decorator>,
    /// Class-level attributes and fields with their initial values (values of the function
    /// named by `init_func`, usually `def_func` for Python class bodies or the constructor for
    /// JS field initialisers).
    pub fields: Vec<ClassField>,
    /// The names in the class body do not show what storing or reading an attribute of an
    /// instance does: the class statement names a metaclass or the body reads its own local
    /// variables through a builtin (Python), or a field has a decorator or a getter or setter
    /// a name that is not known (JavaScript and TypeScript).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub changes_attributes: bool,
    pub span: Span,
}

/// A class attribute or field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassField {
    pub name: Text,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<(FuncId, ValueId)>,
    pub is_static: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotation: Option<TypeAnn>,
    pub span: Span,
}

/// What kind of function this is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FunctionKind {
    /// The module's top-level body.
    #[default]
    Module,
    Function,
    Method,
    StaticMethod,
    ClassMethod,
    Constructor,
    Getter,
    Setter,
    Lambda,
    Arrow,
    /// A Python class body (its statements run once, at definition).
    ClassBody,
}

/// One function, lambda, method or module body.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Function {
    /// Declared name; `<module>`, `<lambda>`, `<arrow>` or `<anonymous>` otherwise.
    pub name: Text,
    /// Module-qualified name, unique within the module (`app.views.search`,
    /// `src/routes/user:router.get#1` for anonymous callbacks; a `#n` suffix disambiguates).
    pub qualname: Text,
    pub kind: FunctionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<ClassId>,
    /// Lexically enclosing function (None only for the module body).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<FuncId>,
    /// The value in `parent` that holds this function object (a [`ValueKind::Func`]), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub def_value: Option<ValueId>,
    pub params: Vec<Param>,
    /// Decorators, evaluated in `parent`.
    pub decorators: RareList<Decorator>,
    pub values: Vec<Value>,
    /// The [`OpKind::Arith`] values written with `+` (or `+=`), sorted. When their operands are
    /// texts they are those texts joined in order, which no other operator gives: Python's `%`
    /// puts one text into the other, `*` repeats a text, and `/` on a path may drop what comes
    /// before it.
    #[serde(default, skip_serializing_if = "RareList::is_empty")]
    pub sums: RareList<ValueId>,
    /// The operators whose result says something about their operands and holds nothing of
    /// them, sorted: Python's `not`, `is`, `in` and their negations; JavaScript's comparisons,
    /// `!`, `typeof`, `void` and `delete`. A Python comparison written `==`, `!=`, `<`, `<=`,
    /// `>` or `>=` is none, since a class may answer it with an object that holds the operand.
    #[serde(default, skip_serializing_if = "RareList::is_empty")]
    pub answers: RareList<ValueId>,
    /// The member reads and calls in an optional chain (JavaScript `a?.b`, `a?.b.c()`), sorted.
    /// Each gives `undefined` when what comes before a `?.` of its chain is not there.
    #[serde(default, skip_serializing_if = "RareList::is_empty")]
    pub optional: RareList<ValueId>,
    pub calls: Vec<Call>,
    pub stores: Vec<Store>,
    /// Values returned (`return x`; an arrow function's expression body). Yielded values of
    /// generators are included.
    pub returns: Vec<ValueId>,
    /// A call may give a value that `returns` does not hold, `None` or `undefined`: the end of
    /// the body can be reached, or a `return` in it names no value. Never set for a generator,
    /// whose call gives what it yields one by one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub may_return_nothing: bool,
    /// Free variables read from enclosing functions.
    pub captures: Vec<Capture>,
    /// Return type annotation, if written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_annotation: Option<Box<TypeAnn>>,
    pub is_async: bool,
    pub is_generator: bool,
    pub span: Span,
    /// Decorators of single parameters (TypeScript `find(@Query("q") q: string)`), evaluated in
    /// `parent` like [`Function::decorators`].
    #[serde(default, skip_serializing_if = "RareList::is_empty")]
    pub param_decorators: RareList<ParamDecorator>,
    /// Type annotations written on local variables (`const db: Db = connect()`, `x: int = 0`).
    #[serde(default, skip_serializing_if = "RareList::is_empty")]
    pub var_annotations: RareList<VarAnnotation>,
    /// Names bound in this function to a type written as a value (see [`TypeAlias`]).
    #[serde(default, skip_serializing_if = "RareList::is_empty")]
    pub type_aliases: RareList<TypeAlias>,
    /// The built texts ([`ValueKind::Concat`]) that do not hold every value as it is, sorted: a
    /// conversion (`f"{name!r}"`, `"%r" % name`) writes it another way, and a precision
    /// (`f"{name:.20}"`, `"%.20s" % name`) cuts it.
    #[serde(default, skip_serializing_if = "RareList::is_empty")]
    pub converting: RareList<ValueId>,
    /// The values of code that a condition may leave out, as ranges `[first, end)` of ids.
    /// Sorted, a range before those inside it; two ranges are nested or apart.
    ///
    /// Python: the body of an `if`, `elif`, `else`, `case` or `except`, the element of a
    /// comprehension with an `if`, and what follows a `continue` or `break` under a condition in
    /// the body of its loop. The body of a loop as such is none.
    ///
    /// JavaScript, coarser, and only where the code calls something: a whole `if`, `switch`,
    /// `try`, loop or labelled statement, an operand that may not be evaluated, and in the body
    /// of a function, a module or a block what follows a statement that may leave it by `return`,
    /// `break` or `continue`. What follows a `throw` under a condition is none.
    #[serde(default, skip_serializing_if = "RareList::is_empty")]
    pub conditional: RareList<(ValueId, ValueId)>,
    /// The conditions [`ValueKind::Checked`] values of this function name.
    #[serde(default, skip_serializing_if = "RareList::is_empty")]
    pub checks: RareList<Check>,
    /// The objects a `del` statement removes an attribute or an item from, in program order
    /// (Python). The statement reads nothing, so no other value shows it.
    #[serde(default, skip_serializing_if = "RareList::is_empty")]
    pub deleted_from: RareList<ValueId>,
    /// The values the body evaluates for a place that nothing else of the IR shows, in program
    /// order (Python): the key of an item that a `del` statement removes, the keywords of a
    /// class statement, which its bases or its metaclass get, and the names that the calls of
    /// an annotation get. In JavaScript: the decorators of fields that are named and not called.
    #[serde(default, skip_serializing_if = "RareList::is_empty")]
    pub also_used: RareList<ValueId>,
    /// The texts a literal separator joins from the items of one collection.
    #[serde(default, skip_serializing_if = "RareList::is_empty")]
    pub joined: RareList<JoinedItems>,
    /// The field stores a later store of the function replaces before another reader of the
    /// field could see them (see [`field_stores`]).
    #[serde(default, skip_serializing_if = "field_stores::FieldStores::is_empty")]
    pub field_stores: field_stores::FieldStores,
}

impl Function {
    pub fn value(&self, id: ValueId) -> Option<&Value> {
        self.values.get(id as usize)
    }

    /// True when value `id` is an operator written with `+` ([`Function::sums`]).
    pub fn is_sum(&self, id: ValueId) -> bool {
        self.sums.binary_search(&id).is_ok()
    }

    /// True when value `id` is an operator that holds nothing of its operands
    /// ([`Function::answers`]).
    pub fn is_answer(&self, id: ValueId) -> bool {
        self.answers.binary_search(&id).is_ok()
    }

    /// True when value `id` is read or called in an optional chain ([`Function::optional`]).
    pub fn is_optional(&self, id: ValueId) -> bool {
        self.optional.binary_search(&id).is_ok()
    }

    /// The body may end here without a value ([`Function::may_return_nothing`]).
    pub fn ends_without_value(&mut self) {
        self.may_return_nothing = !self.is_generator;
    }

    pub fn call(&self, id: CallId) -> Option<&Call> {
        self.calls.get(id as usize)
    }

    pub fn check(&self, id: CheckId) -> Option<&Check> {
        self.checks.get(id as usize)
    }

    /// True when built text `id` may hold a value converted or cut ([`Function::converting`]).
    pub fn converts(&self, id: ValueId) -> bool {
        self.converting.binary_search(&id).is_ok()
    }
}

/// A condition a value passed before the code used it: the conditions of a filtered
/// comprehension, which every element it produces passed (see [`ValueKind::Checked`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub formula: Formula,
    /// Where the condition is written (several conditions: from the first to the last).
    pub span: Span,
}

/// The boolean structure of a [`Check`]'s condition, as written: `and`, `or` and `not`, with
/// parentheses removed. Its leaves are values of the function that the condition evaluates.
/// The lowerer bounds its depth and size: a part past the bounds is one leaf
/// ([`Formula::Atom`]) of the value it evaluates to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Formula {
    /// Every part holds (`a and b`).
    And { parts: Vec<Formula> },
    /// At least one part holds (`a or b`).
    Or { parts: Vec<Formula> },
    /// The part does not hold (`not a`).
    Not { part: Box<Formula> },
    /// The value is true: a call's result, a name, or any expression the formula does not
    /// take apart.
    Atom { value: ValueId },
    /// A comparison of two operands holds. The value is the comparison's own
    /// [`ValueKind::Op`] value of kind [`OpKind::Compare`], whose operands are the left and
    /// the right operand; the operator is not in the value, so the formula names it.
    Compare { op: CompareOp, value: ValueId },
}

/// A comparison operator, as written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompareOp {
    /// `==`
    Eq,
    /// `!=` (and Python 2's `<>`)
    NotEq,
    /// `<`
    Less,
    /// `<=`
    LessEq,
    /// `>`
    Greater,
    /// `>=`
    GreaterEq,
    /// `in`: membership, or a substring of a string.
    In,
    /// `not in`
    NotIn,
    /// `is`
    Is,
    /// `is not`
    IsNot,
}

/// A free variable of a closure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    pub name: Text,
    /// The enclosing function and its value for the name, when the lowerer could resolve it
    /// (the value current at the point where the closure is created).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer: Option<(FuncId, ValueId)>,
    /// The enclosing function gives the variable one value and no second one on any path, so
    /// `outer` is all that it puts there. Not set where the lowerer does not know it, as in
    /// Python.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_set_once: bool,
}

/// How a parameter receives arguments.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ParamKind {
    #[default]
    Positional,
    /// Python keyword-only parameter (after `*`).
    KeywordOnly,
    /// `*args` / `...rest`.
    VarArgs,
    /// `**kwargs`.
    KwArgs,
    /// Python `self`/`cls` of a method (receives the receiver, not an argument).
    Receiver,
}

/// One parameter. JavaScript `this` is not a parameter: it is [`ValueKind::This`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Param {
    pub name: Text,
    /// Position among the parameters as written (Python `self` is 0 in methods).
    pub index: u32,
    pub kind: ParamKind,
    /// The [`ValueKind::Param`] value for this parameter. Destructuring patterns
    /// (`({ body }, res) => ...`) bind locals to [`ValueKind::Field`] values of it.
    pub value: ValueId,
    /// The default value. Python evaluates defaults once, where the function is defined, so
    /// this is a value of the parent function ([`Function::parent`]); JavaScript evaluates them
    /// at each call, so it is a value of this function.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<ValueId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotation: Option<Box<TypeAnn>>,
    pub span: Span,
}

/// A written type annotation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeAnn {
    /// Annotation text as written, capped (`Request`, `express.Request`, `Optional[Session]`).
    pub text: Text,
    /// The main type name as a dotted path in the source's own names, with wrappers removed
    /// (`Optional[Session]` -> `Session`, `Request<P, Q>` -> `Request`, `db.Session` ->
    /// `db.Session`). The binder resolves its first segment through imports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<Text>,
    /// The metadata of an `Annotated[T, x, ...]` annotation (Python): each item after the type
    /// that is a name or a call, as a dotted name in the source's own names with `()` appended
    /// for a call (`Depends()`, `fastapi.Query()`, `Strict`). Other items, such as literals,
    /// are left out. The binder resolves the first segment through imports, like
    /// [`TypeAnn::name`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metadata: Vec<Text>,
}

/// A name bound to a type written as an ordinary value, which annotations then use by name:
/// `SessionDep = Annotated[Session, Depends(get_session)]` followed by `db: SessionDep`. An
/// annotation that names the alias means the alias's [`TypeAlias::annotation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeAlias {
    /// The alias name.
    pub name: Text,
    /// The value of this function the name is bound to.
    pub value: ValueId,
    /// The type the alias stands for.
    pub annotation: TypeAnn,
    pub span: Span,
}

/// A text built by joining the items of one collection with a literal separator that is not
/// empty (`"/".join(parts)`). Its value is a [`ValueKind::Concat`] with the collection as the
/// one part: how many separators the text holds is not known.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinedItems {
    /// The text, a value of the function.
    pub value: ValueId,
    pub separator: Text,
}

/// A decorator applied to one parameter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamDecorator {
    /// Index into [`Function::params`].
    pub param: u32,
    pub decorator: Decorator,
}

/// A type annotation on a local variable. It is attached to each value the variable is given
/// with the annotation in force: the declaration's initial value and later assignments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VarAnnotation {
    /// The variable name, or the pattern text for a destructuring declaration.
    pub name: Text,
    /// The annotated value of this function.
    pub value: ValueId,
    pub annotation: TypeAnn,
    pub span: Span,
}

/// A decorator application.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decorator {
    /// The decorator expression's value, in the function where the decorated definition
    /// appears. For `@app.route("/x")` this is the result of the call `app.route("/x")`.
    pub value: ValueId,
    /// The call, when the decorator expression is a call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<CallId>,
    /// Source text of the decorator expression, capped (`app.route`, `login_required`).
    pub text: Text,
    pub span: Span,
}

/// One value of a function's SSA arena.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Value {
    pub kind: ValueKind,
    /// Where the value is written; [`Value::span`] reads it.
    pub span: CompactSpan,
}

impl Value {
    pub fn new(kind: ValueKind, span: Span) -> Value {
        Value {
            kind,
            span: span.into(),
        }
    }

    /// Where the value is written.
    pub fn span(&self) -> Span {
        self.span.get()
    }
}

/// Literal constants.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "v", rename_all = "kebab-case")]
pub enum Const {
    Str(Text),
    /// Number as written (`10`, `0x1f`, `1.5e3`).
    Num(Text),
    Bool(bool),
    /// Python `None`, JavaScript `null`.
    Null,
    /// JavaScript `undefined`.
    Undefined,
    /// Byte string (Python `b"..."`), lossily decoded.
    Bytes(Text),
    /// Regular-expression literal.
    Regex(Box<Regex>),
}

/// A regular-expression literal. Rare, so a [`Const`] holds it apart and stays small itself.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Regex {
    pub pattern: Text,
    pub flags: Text,
}

/// One piece of a string-building expression.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "part", rename_all = "kebab-case")]
pub enum StrPart {
    /// Literal text.
    Lit { text: Text },
    /// An interpolated or concatenated value.
    Val { value: ValueId },
}

/// Literal container kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContainerKind {
    List,
    Tuple,
    Set,
    /// Python dict.
    Dict,
    /// JavaScript object literal.
    Object,
    /// JavaScript array literal.
    Array,
}

/// The key of a container entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "key", rename_all = "kebab-case")]
pub enum EntryKey {
    /// A constant key (`{"a": 1}`, `{ a: 1 }`, shorthand `{ a }`).
    Name { name: Text },
    /// A computed key (`{[k]: v}`, `{k: v}` with a non-literal key).
    Computed { value: ValueId },
    /// A spread (`{...obj}`, `[...xs]`, `**kwargs` in a dict display).
    Spread,
}

/// One entry of a container literal. List and tuple elements have no key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<EntryKey>,
    pub value: ValueId,
}

/// Operators that do not build strings. What a result holds of the operands is another question:
/// see [`Function::answers`] and [`Function::sums`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpKind {
    /// Arithmetic and bitwise operators (result is numeric when both sides are numbers).
    Arith,
    /// Comparisons, `in`, `is`, `instanceof`, `typeof` comparisons (the result is a boolean,
    /// unless a class of Python says otherwise).
    Compare,
    /// `not`, `!`, unary minus, `typeof`, `void`, `delete`.
    Unary,
}

/// What a value is.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ValueKind {
    /// A parameter; the index is into [`Function::params`].
    Param {
        param: u32,
    },
    /// JavaScript `this` (Python methods use their `self` parameter instead).
    This,
    /// `super` / `super()`.
    Super,
    Const {
        value: Const,
    },
    /// A name not bound in this function or any enclosing function: a module-level binding,
    /// an import used from inside a function, or a builtin. Resolved by the binder.
    Global {
        name: Text,
    },
    /// A free variable from an enclosing function; index into [`Function::captures`].
    Capture {
        capture: CaptureId,
    },
    /// An import binding read in the function that holds the import.
    Import {
        import: ImportId,
    },
    /// A function object (definition, lambda or arrow function expression).
    Func {
        func: FuncId,
    },
    /// A class object.
    Class {
        class: ClassId,
    },
    /// Merge of values from different control-flow paths.
    Phi {
        inputs: Vec<ValueId>,
    },
    /// String building; see the crate docs.
    Concat {
        parts: Vec<StrPart>,
    },
    /// The result of a call; index into [`Function::calls`].
    Call {
        call: CallId,
    },
    /// `base.name`, `base["name"]` with a constant key, `base?.name`.
    Field {
        base: ValueId,
        name: Text,
    },
    /// `base[key]` with a non-constant key.
    Index {
        base: ValueId,
        key: ValueId,
    },
    /// A container literal.
    Container {
        container: ContainerKind,
        entries: Vec<Entry>,
    },
    /// Non-string-building operators.
    Op {
        op: OpKind,
        operands: Vec<ValueId>,
    },
    /// `a or b`, `a && b`, `a ?? b`, `c ? a : b`, `a if c else b`: the result is one of the
    /// listed operands (the condition of a ternary is not an input).
    Select {
        inputs: Vec<ValueId>,
    },
    Await {
        value: ValueId,
    },
    /// One element of an iterable (`for x in xs`, comprehension variables, `for (const x of xs)`).
    Iter {
        iterable: ValueId,
    },
    /// One component of a destructured value (`a, b = f()` -> index 0 and 1; `[a, b] = xs`).
    Unpack {
        base: ValueId,
        index: u32,
    },
    /// A spread or `*args`/`**kwargs` expression in a call or literal.
    Spread {
        value: ValueId,
    },
    /// `value` where the condition `check` (an index into [`Function::checks`]) held: the
    /// element of a filtered comprehension whose element is its loop variable
    /// (`c for c in s if c.isalnum()`), or a key or value of a dict comprehension that is one.
    /// It holds the same data as `value`; the flow analysis decides what the check proves
    /// about it.
    Checked {
        value: ValueId,
        check: CheckId,
    },
    /// An unsupported construct (also listed in [`Module::unsupported`]).
    Unknown {
        what: Text,
    },
}

/// [`ValueKind::Unknown`] of a JavaScript `import()` whose path is a constant text.
pub const IMPORT_BY_TEXT: &str = "dynamic import";

/// [`ValueKind::Unknown`] of a JavaScript `import()` that may load any module: its path is no
/// constant text.
pub const IMPORT_BY_COMPUTED_PATH: &str = "dynamic import by a computed path";

/// One argument of a call.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Arg {
    pub value: ValueId,
    /// Python keyword argument name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyword: Option<Text>,
    /// `*args`/`...xs` (positional spread) or `**kwargs` (keyword spread).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spread: Option<SpreadKind>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpreadKind {
    Positional,
    Keyword,
}

/// One call site. Also used for `new X(...)`, tagged templates (`tag\`...\`` with the template
/// as a Concat argument) and JSX elements (the tag as callee, one Object argument of props,
/// children as further arguments).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Call {
    /// The callee expression's value. For a method call `obj.m(...)` this is a
    /// [`ValueKind::Field`] value with base `obj` and name `m`.
    pub callee: ValueId,
    /// The receiver of a method call (`obj` in `obj.m(...)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receiver: Option<ValueId>,
    /// The method name of a method call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<Text>,
    pub args: Vec<Arg>,
    /// The [`ValueKind::Call`] value holding the result.
    pub result: ValueId,
    pub kind: CallKind,
    /// Source text of the callee expression, whitespace-normalised and capped at 200 bytes
    /// (`cursor.execute`, `subprocess.run`, `<div>` for JSX).
    pub text: Text,
    pub span: Span,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallKind {
    #[default]
    Plain,
    /// `new X(...)`.
    New,
    /// A tagged template literal.
    TaggedTemplate,
    /// A JSX element; the callee is the tag (a string constant for intrinsic elements like
    /// `div`, or the component's value).
    Jsx,
    /// A decorator application `@d` without call syntax (`d(func)`).
    Decorator,
}

/// Where a store writes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "target", rename_all = "kebab-case")]
pub enum StoreTarget {
    /// `base.name = value`, `base["name"] = value`.
    Field { base: ValueId, name: Text },
    /// `base[key] = value` with a non-constant key.
    Index { base: ValueId, key: ValueId },
    /// Assignment to a module-level name from inside a function (`global x`, or JavaScript
    /// assignment to an outer `let`), or to an undeclared name.
    Global { name: Text },
    /// Assignment to a captured variable of an enclosing function (`nonlocal x`).
    Capture { capture: CaptureId },
}

/// One store, in program order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Store {
    pub target: StoreTarget,
    pub value: ValueId,
    /// Augmented assignment (`x.a += v`): the old value flows into the new one too.
    pub augmented: bool,
    pub span: Span,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scan holds millions of values: a variant or field that makes each of them larger shows
    /// here. Put a rare one behind a pointer, as [`Const::Regex`] is.
    #[test]
    fn values_stay_small() {
        assert_eq!(size_of::<Value>(), 48);
        assert_eq!(size_of::<ValueKind>(), 32);
    }

    /// Most functions are short: what each one takes counts beside its values.
    #[test]
    fn functions_stay_small() {
        assert_eq!(size_of::<Function>(), 432);
        assert_eq!(size_of::<Param>(), 72);
    }

    #[test]
    fn a_regular_expression_keeps_its_form_in_json() {
        let regex = Const::Regex(Box::new(Regex {
            pattern: "a+".into(),
            flags: "g".into(),
        }));
        let text = serde_json::to_string(&regex).expect("serialise");
        assert_eq!(text, r#"{"type":"regex","v":{"pattern":"a+","flags":"g"}}"#);
        assert_eq!(
            serde_json::from_str::<Const>(&text).expect("deserialise"),
            regex
        );
    }

    #[test]
    fn checks_round_trip_through_json_and_stay_out_of_functions_without_them() {
        let f = Function {
            values: vec![Value {
                kind: ValueKind::Checked { value: 0, check: 0 },
                span: Span::default().into(),
            }],
            checks: vec![Check {
                formula: Formula::Or {
                    parts: vec![
                        Formula::Atom { value: 1 },
                        Formula::Not {
                            part: Box::new(Formula::Compare {
                                op: CompareOp::NotIn,
                                value: 2,
                            }),
                        },
                    ],
                },
                span: Span::default(),
            }]
            .into(),
            ..Default::default()
        };
        let text = serde_json::to_string(&f).expect("serialise");
        assert!(text.contains(r#"{"kind":"checked","value":0,"check":0}"#));
        assert!(text.contains(r#"{"kind":"compare","op":"not-in","value":2}"#));
        let back: Function = serde_json::from_str(&text).expect("deserialise");
        assert_eq!(back, f);
        let plain = serde_json::to_string(&Function::default()).expect("serialise");
        assert!(!plain.contains("checks"));
        let read: Function = serde_json::from_str(&plain).expect("deserialise");
        assert!(read.checks.is_empty());
    }

    #[test]
    fn dynamic_imports_round_trip_through_json_and_stay_out_of_modules_without_them() {
        let m = Module {
            path: "src/loader.js".into(),
            dynamic_imports: vec![DynamicImport {
                func: 1,
                specifier: 3,
                span: Span::default(),
            }],
            ..Default::default()
        };
        let text = serde_json::to_string(&m).expect("serialise");
        assert!(text.contains(r#""dynamic_imports":[{"func":1,"specifier":3,"#));
        let back: Module = serde_json::from_str(&text).expect("deserialise");
        assert_eq!(back, m);
        let plain = serde_json::to_string(&Module::default()).expect("serialise");
        assert!(!plain.contains("dynamic_imports"));
        let read: Module = serde_json::from_str(&plain).expect("deserialise");
        assert!(read.dynamic_imports.is_empty());
    }

    #[test]
    fn lowering_bound_hits_count_places_and_name_their_rows() {
        let mut m = Module::default();
        let plain = serde_json::to_string(&m).expect("serialise");
        assert!(!plain.contains("bound_hits"));
        m.note_bound(LoweringBound::StringParts);
        m.note_bound(LoweringBound::StringParts);
        m.note_bound(LoweringBound::MembershipTest);
        assert_eq!(m.bound_hits.get(&LoweringBound::StringParts), Some(&2));
        let text = serde_json::to_string(&m).expect("serialise");
        assert!(text.contains(r#""bound_hits":{"membership-test":1,"string-parts":2}"#));
        let back: Module = serde_json::from_str(&text).expect("deserialise");
        assert_eq!(back, m);
        let mut names: Vec<&str> = LoweringBound::ALL.iter().map(|b| b.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), LoweringBound::ALL.len());
        assert_eq!(
            LoweringBound::StringParts.layer(),
            "coarser:lowering:string-parts"
        );
        assert_eq!(
            LoweringBound::TemplateParts.layer(),
            "lowering:template-parts"
        );
    }
}
