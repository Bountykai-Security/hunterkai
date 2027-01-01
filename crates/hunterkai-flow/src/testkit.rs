//! Test support: build [`hunterkai_ir::Module`]s by hand and spec sets from inline YAML.
//!
//! This module exists for tests of this crate and of crates that use it. It is not used by a
//! scan. A small example:
//!
//! ```
//! use hunterkai_flow::testkit::{lit, val, ModuleBuilder, specs, run};
//!
//! let mut m = ModuleBuilder::python("app/views.py");
//! let req = m.import_from("web", "request");
//! let f = m.func("search", &[]);
//! let mut b = m.f(f);
//! let r = b.global("request");
//! let q = b.field(r, "args");
//! let sql = b.concat(&[lit("SELECT * FROM t WHERE a = '"), val(q), lit("'")]);
//! let db = b.global("db");
//! b.method(db, "execute", &[sql]);
//! let _ = req;
//! let spec = specs(&[r#"
//! pack: demo
//! family: python
//! version: 1
//! sources:
//!   - id: demo.args
//!     path: web.request.args
//! sinks:
//!   - id: demo.exec
//!     path: "**.execute"
//!     class: sql-injection
//!     fix_note: sql-parameterize
//! "#]);
//! let res = run(vec![m.build()], &spec);
//! assert_eq!(res.candidates.len(), 1);
//! ```
//!
//! Every value, call and store gets its own line, so spans are distinct and stable. Spec rows
//! written without `tests` get placeholder snippets, so inline packs stay short.

use hunterkai_core::{ByteRange, Lang, Span};
use hunterkai_ir::{
    Arg, Binding, BindingTarget, Call, CallKind, Capture, Check, CheckId, Class, ClassField,
    ClassId, Const, ContainerKind, Decorator, Entry, EntryKey, Export, ExportTarget, Formula,
    FuncId, Function, FunctionKind, Import, ImportId, ImportKind, Module, OpKind, Param,
    ParamDecorator, ParamKind, SpreadKind, Store, StoreTarget, StrPart, TypeAlias, TypeAnn, Value,
    ValueId, ValueKind, VarAnnotation,
};
use hunterkai_specs::{AtomTests, OneOrMany, SpecError, SpecSet};

use crate::{FlowOptions, FlowResult};

/// One part of a string-building value: literal text or a value.
#[derive(Clone, Debug)]
pub enum Part {
    Lit(String),
    Val(ValueId),
}

/// Literal text of a [`FnBuilder::concat`].
pub fn lit(s: &str) -> Part {
    Part::Lit(s.to_string())
}

/// An interpolated value of a [`FnBuilder::concat`].
pub fn val(v: ValueId) -> Part {
    Part::Val(v)
}

/// The annotation `Annotated[type_name, metadata...]` (just `type_name` without metadata).
fn annotated(type_name: &str, metadata: &[&str]) -> TypeAnn {
    let text = if metadata.is_empty() {
        type_name.to_string()
    } else {
        format!("Annotated[{type_name}, {}]", metadata.join(", "))
    };
    TypeAnn {
        text: text.into(),
        name: Some(type_name.into()),
        metadata: metadata.iter().map(|&m| m.into()).collect(),
    }
}

/// Builds one module.
pub struct ModuleBuilder {
    m: Module,
    line: u32,
}

/// Dotted Python module name of a path (`pkg/sub/mod.py` -> `pkg.sub.mod`, `pkg/__init__.py`
/// -> `pkg`).
pub fn py_module_name(path: &str) -> String {
    let stem = path.strip_suffix(".py").unwrap_or(path);
    let dotted = stem.replace('/', ".");
    dotted
        .strip_suffix(".__init__")
        .map(str::to_string)
        .unwrap_or(dotted)
}

/// JS/TS module name of a path: the path without its extension.
pub fn js_module_name(path: &str) -> String {
    match path.rsplit_once('.') {
        Some((stem, ext)) if !ext.contains('/') => stem.to_string(),
        _ => path.to_string(),
    }
}

impl ModuleBuilder {
    /// A module with an empty body (function 0).
    pub fn new(lang: Lang, path: &str, module_name: &str) -> ModuleBuilder {
        let body = Function {
            name: "<module>".into(),
            qualname: module_name.into(),
            kind: FunctionKind::Module,
            ..Default::default()
        };
        ModuleBuilder {
            m: Module {
                path: path.to_string(),
                lang: Some(lang),
                module_name: module_name.to_string(),
                functions: vec![body],
                ..Default::default()
            },
            line: 0,
        }
    }

    pub fn python(path: &str) -> ModuleBuilder {
        ModuleBuilder::new(Lang::Python, path, &py_module_name(path))
    }

    pub fn js(path: &str) -> ModuleBuilder {
        ModuleBuilder::new(Lang::JavaScript, path, &js_module_name(path))
    }

    pub fn ts(path: &str) -> ModuleBuilder {
        ModuleBuilder::new(Lang::TypeScript, path, &js_module_name(path))
    }

    fn is_python(&self) -> bool {
        self.m.lang == Some(Lang::Python)
    }

    /// A fresh span on a new line.
    pub fn next_span(&mut self) -> Span {
        self.line += 1;
        let start = self.line * 100;
        Span {
            start_byte: start,
            end_byte: start + 40,
            start_line: self.line,
            start_col: 1,
            end_line: self.line,
            end_col: 41,
        }
    }

    /// Value builder for a function.
    pub fn f(&mut self, func: FuncId) -> FnBuilder<'_> {
        FnBuilder { mb: self, func }
    }

    /// Value builder for the module body.
    pub fn body(&mut self) -> FnBuilder<'_> {
        self.f(0)
    }

    fn new_function(
        &mut self,
        parent: FuncId,
        name: &str,
        qualname: String,
        params: &[&str],
        kind: FunctionKind,
        receiver: bool,
    ) -> FuncId {
        let id = self.m.functions.len() as FuncId;
        let span = self.next_span();
        let mut f = Function {
            name: name.into(),
            qualname: qualname.into(),
            kind,
            parent: Some(parent),
            span,
            ..Default::default()
        };
        let mut all: Vec<(String, ParamKind)> = Vec::new();
        if receiver {
            all.push(("self".into(), ParamKind::Receiver));
        }
        for p in params {
            if let Some(n) = p.strip_prefix("**") {
                all.push((n.to_string(), ParamKind::KwArgs));
            } else if let Some(n) = p.strip_prefix('*').or_else(|| p.strip_prefix("...")) {
                all.push((n.to_string(), ParamKind::VarArgs));
            } else {
                all.push((p.to_string(), ParamKind::Positional));
            }
        }
        for (i, (pname, pk)) in all.into_iter().enumerate() {
            let pspan = self.next_span();
            f.values.push(Value {
                kind: ValueKind::Param { param: i as u32 },
                span: pspan.into(),
            });
            f.params.push(Param {
                name: pname.into(),
                index: i as u32,
                kind: pk,
                value: i as ValueId,
                default: None,
                annotation: None,
                span: pspan,
            });
        }
        self.m.functions.push(f);
        // The function object in its parent.
        let fv = self.f(parent).value(ValueKind::Func { func: id });
        self.m.functions[id as usize].def_value = Some(fv);
        id
    }

    fn qual(&self, parent: FuncId, name: &str) -> String {
        let base = self
            .m
            .functions
            .get(parent as usize)
            .map(|f| f.qualname.clone())
            .unwrap_or_default();
        let sep = if self.is_python() { "." } else { ":" };
        let q = if parent == 0 && !self.is_python() {
            format!("{base}:{name}")
        } else if parent == 0 {
            format!("{base}.{name}")
        } else {
            format!("{base}{sep}{name}")
        };
        if self.m.functions.iter().any(|f| f.qualname == q) {
            format!("{q}#{}", self.m.functions.len())
        } else {
            q
        }
    }

    /// A module-level function bound to `name`. Python `*args`, `**kwargs` and JS `...rest`
    /// prefixes make variadic parameters.
    pub fn func(&mut self, name: &str, params: &[&str]) -> FuncId {
        let q = self.qual(0, name);
        let id = self.new_function(0, name, q, params, FunctionKind::Function, false);
        let span = self.next_span();
        self.m.bindings.push(Binding {
            name: name.into(),
            target: BindingTarget::Function { func: id },
            span,
        });
        id
    }

    /// A function nested in `parent` (not bound at module level).
    pub fn nested(&mut self, parent: FuncId, name: &str, params: &[&str]) -> FuncId {
        let q = self.qual(parent, name);
        self.new_function(parent, name, q, params, FunctionKind::Function, false)
    }

    /// A method of an object literal in `parent` (`{ run() {...} }`): kind `Method`, no class;
    /// returns the function and its value in `parent`.
    pub fn object_method(
        &mut self,
        parent: FuncId,
        name: &str,
        params: &[&str],
    ) -> (FuncId, ValueId) {
        let q = self.qual(parent, name);
        let id = self.new_function(parent, name, q, params, FunctionKind::Method, false);
        let v = self.m.functions[id as usize].def_value.unwrap_or_default();
        (id, v)
    }

    /// An arrow function or lambda in `parent`; returns the function and its value in `parent`.
    pub fn arrow(&mut self, parent: FuncId, params: &[&str]) -> (FuncId, ValueId) {
        let kind = if self.is_python() {
            FunctionKind::Lambda
        } else {
            FunctionKind::Arrow
        };
        let name = if self.is_python() {
            "<lambda>"
        } else {
            "<arrow>"
        };
        let q = self.qual(parent, name);
        let id = self.new_function(parent, name, q, params, kind, false);
        let v = self.m.functions[id as usize].def_value.unwrap_or_default();
        (id, v)
    }

    /// A class bound to `name` at module level, with base-class values of the body.
    pub fn class(&mut self, name: &str, bases: &[ValueId]) -> ClassId {
        let id = self.m.classes.len() as ClassId;
        let span = self.next_span();
        let qualname = if self.is_python() {
            format!("{}.{}", self.m.module_name, name)
        } else {
            format!("{}:{}", self.m.module_name, name)
        };
        self.m.classes.push(Class {
            name: name.into(),
            qualname: qualname.into(),
            def_func: 0,
            bases: bases.to_vec(),
            span,
            ..Default::default()
        });
        self.body().value(ValueKind::Class { class: id });
        let span = self.next_span();
        self.m.bindings.push(Binding {
            name: name.into(),
            target: BindingTarget::Class { class: id },
            span,
        });
        id
    }

    /// A method. Python methods get a `self` receiver parameter first; `__init__` and JS
    /// `constructor` are constructors.
    pub fn method(&mut self, class: ClassId, name: &str, params: &[&str]) -> FuncId {
        let kind = if name == "__init__" || name == "constructor" {
            FunctionKind::Constructor
        } else {
            FunctionKind::Method
        };
        self.method_kind(class, name, params, kind)
    }

    /// A method of a given kind (`StaticMethod` and JS methods get no receiver parameter).
    pub fn method_kind(
        &mut self,
        class: ClassId,
        name: &str,
        params: &[&str],
        kind: FunctionKind,
    ) -> FuncId {
        let cq = self
            .m
            .classes
            .get(class as usize)
            .map(|c| c.qualname.clone())
            .unwrap_or_default();
        let q = format!("{cq}.{name}");
        let receiver = self.is_python() && kind != FunctionKind::StaticMethod;
        let id = self.new_function(0, name, q, params, kind, receiver);
        self.m.functions[id as usize].class = Some(class);
        if let Some(c) = self.m.classes.get_mut(class as usize) {
            c.methods.push(id);
        }
        id
    }

    /// A class attribute or field with an optional initial value and annotation.
    pub fn class_field(
        &mut self,
        class: ClassId,
        name: &str,
        value: Option<(FuncId, ValueId)>,
        annotation: Option<&str>,
    ) {
        let span = self.next_span();
        if let Some(c) = self.m.classes.get_mut(class as usize) {
            c.fields.push(ClassField {
                name: name.into(),
                value,
                is_static: false,
                annotation: annotation.map(|a| TypeAnn {
                    text: a.into(),
                    name: Some(a.into()),
                    metadata: Vec::new(),
                }),
                span,
            });
        }
    }

    /// An import in the module body, bound at module level.
    pub fn import(
        &mut self,
        kind: ImportKind,
        local: &str,
        module: &str,
        member: Option<&str>,
    ) -> ImportId {
        let id = self.import_in(0, kind, local, module, member);
        let span = self.next_span();
        self.m.bindings.push(Binding {
            name: local.into(),
            target: BindingTarget::Import { import: id },
            span,
        });
        id
    }

    /// An import inside a function (bound only there).
    pub fn import_in(
        &mut self,
        func: FuncId,
        kind: ImportKind,
        local: &str,
        module: &str,
        member: Option<&str>,
    ) -> ImportId {
        let id = self.m.imports.len() as ImportId;
        let span = self.next_span();
        self.m.imports.push(Import {
            local: local.into(),
            module: module.into(),
            member: member.map(Into::into),
            kind,
            func,
            span,
        });
        id
    }

    /// Python `from module import member` (local name = member).
    pub fn import_from(&mut self, module: &str, member: &str) -> ImportId {
        self.import(ImportKind::Member, member, module, Some(member))
    }

    /// Python `import module` (local name = first segment).
    pub fn import_module(&mut self, module: &str) -> ImportId {
        let local = module.split('.').next().unwrap_or(module).to_string();
        self.import(ImportKind::Module, &local, module, None)
    }

    /// JS `const local = require(module)`.
    pub fn require(&mut self, local: &str, module: &str) -> ImportId {
        self.import(ImportKind::Require, local, module, None)
    }

    /// JS `import { member as local } from module`.
    pub fn import_named(&mut self, local: &str, module: &str, member: &str) -> ImportId {
        self.import(ImportKind::Member, local, module, Some(member))
    }

    /// JS `import local from module`.
    pub fn import_default(&mut self, local: &str, module: &str) -> ImportId {
        self.import(ImportKind::Default, local, module, None)
    }

    /// Bind a module-level name to a value of the body.
    pub fn bind_value(&mut self, name: &str, value: ValueId) {
        let span = self.next_span();
        self.m.bindings.push(Binding {
            name: name.into(),
            target: BindingTarget::Value { value },
            span,
        });
    }

    /// `export { local as name }` (or a Python-style public name).
    pub fn export_local(&mut self, name: &str, local: &str) {
        let span = self.next_span();
        self.m.exports.push(Export {
            name: name.into(),
            target: ExportTarget::Local { name: local.into() },
            span,
        });
    }

    /// `module.exports = value` (`name` = `*`), `export default value`, `exports.name = value`.
    pub fn export_value(&mut self, name: &str, value: ValueId) {
        let span = self.next_span();
        self.m.exports.push(Export {
            name: name.into(),
            target: ExportTarget::Value { value },
            span,
        });
    }

    /// `export { member as name } from module`, or `export * from module` with `name = "*"`
    /// and no member.
    pub fn reexport(&mut self, name: &str, module: &str, member: Option<&str>) {
        let span = self.next_span();
        self.m.exports.push(Export {
            name: name.into(),
            target: ExportTarget::ReExport {
                module: module.into(),
                member: member.map(Into::into),
            },
            span,
        });
    }

    /// Annotate parameter `index` (position in the parameter list) with a dotted type name.
    pub fn annotate(&mut self, func: FuncId, index: usize, type_name: &str) {
        if let Some(p) = self
            .m
            .functions
            .get_mut(func as usize)
            .and_then(|f| f.params.get_mut(index))
        {
            p.annotation = Some(annotated(type_name, &[]).into());
        }
    }

    /// Annotate parameter `index` with `Annotated[type_name, metadata...]`: metadata items are
    /// dotted names, with `()` for calls (`Depends()`).
    pub fn annotate_with_metadata(
        &mut self,
        func: FuncId,
        index: usize,
        type_name: &str,
        metadata: &[&str],
    ) {
        if let Some(p) = self
            .m
            .functions
            .get_mut(func as usize)
            .and_then(|f| f.params.get_mut(index))
        {
            p.annotation = Some(annotated(type_name, metadata).into());
        }
    }

    /// Record that `name`, bound to `value` of `func`, is a type alias of
    /// `Annotated[type_name, metadata...]` (`metadata` empty: of `type_name`).
    pub fn type_alias(
        &mut self,
        func: FuncId,
        name: &str,
        value: ValueId,
        type_name: &str,
        metadata: &[&str],
    ) {
        let span = self.next_span();
        if let Some(f) = self.m.functions.get_mut(func as usize) {
            f.type_aliases.push(TypeAlias {
                name: name.into(),
                value,
                annotation: annotated(type_name, metadata),
                span,
            });
        }
    }

    /// Annotate a value of `func` as a variable annotation would (`db: Session = connect()`).
    pub fn annotate_var(&mut self, func: FuncId, name: &str, value: ValueId, type_name: &str) {
        let span = self.next_span();
        if let Some(f) = self.m.functions.get_mut(func as usize) {
            f.var_annotations.push(VarAnnotation {
                name: name.into(),
                value,
                annotation: TypeAnn {
                    text: type_name.into(),
                    name: Some(type_name.into()),
                    metadata: Vec::new(),
                },
                span,
            });
        }
    }

    /// Set the return annotation of a function.
    pub fn annotate_return(&mut self, func: FuncId, type_name: &str) {
        if let Some(f) = self.m.functions.get_mut(func as usize) {
            f.return_annotation = Some(annotated(type_name, &[]).into());
        }
    }

    /// Set how parameter `index` receives arguments (for example [`ParamKind::KeywordOnly`]).
    pub fn param_kind(&mut self, func: FuncId, index: usize, kind: ParamKind) {
        if let Some(p) = self
            .m
            .functions
            .get_mut(func as usize)
            .and_then(|f| f.params.get_mut(index))
        {
            p.kind = kind;
        }
    }

    /// Give parameter `index` a default value. Python defaults are values of the parent
    /// function (evaluated at definition); JavaScript defaults are values of the function
    /// itself (evaluated at each call).
    pub fn param_default(&mut self, func: FuncId, index: usize, value: ValueId) {
        if let Some(p) = self
            .m
            .functions
            .get_mut(func as usize)
            .and_then(|f| f.params.get_mut(index))
        {
            p.default = Some(value);
        }
    }

    /// Decorate parameter `param` of `func` with a value of its parent (`call` when the
    /// decorator is a call), as `find(@Query("q") q)` is lowered.
    pub fn decorate_param(
        &mut self,
        func: FuncId,
        param: u32,
        value: ValueId,
        call: Option<u32>,
        text: &str,
    ) {
        let span = self.next_span();
        if let Some(f) = self.m.functions.get_mut(func as usize) {
            f.param_decorators.push(ParamDecorator {
                param,
                decorator: Decorator {
                    value,
                    call,
                    text: text.into(),
                    span,
                },
            });
        }
    }

    /// Decorate `func` with a value of its parent (`call` when the decorator is a call).
    pub fn decorate(&mut self, func: FuncId, value: ValueId, call: Option<u32>, text: &str) {
        let span = self.next_span();
        if let Some(f) = self.m.functions.get_mut(func as usize) {
            f.decorators.push(Decorator {
                value,
                call,
                text: text.into(),
                span,
            });
        }
    }

    /// The span of a value.
    pub fn span_of(&self, func: FuncId, value: ValueId) -> Span {
        self.m
            .functions
            .get(func as usize)
            .and_then(|f| f.values.get(value as usize))
            .map(|v| v.span())
            .unwrap_or_default()
    }

    /// Mark the bytes of a value as a partial (not fully analysed) range.
    pub fn mark_partial(&mut self, func: FuncId, value: ValueId) {
        let s = self.span_of(func, value);
        self.m.partial_ranges.push(ByteRange {
            start: s.start_byte,
            end: s.end_byte,
        });
    }

    pub fn build(self) -> Module {
        self.m
    }
}

/// Builds values, calls and stores of one function.
pub struct FnBuilder<'m> {
    mb: &'m mut ModuleBuilder,
    func: FuncId,
}

impl FnBuilder<'_> {
    fn fun(&mut self) -> &mut Function {
        &mut self.mb.m.functions[self.func as usize]
    }

    /// The value of parameter `i` (Python methods count `self` as parameter 0).
    pub fn param(&self, i: usize) -> ValueId {
        self.mb.m.functions[self.func as usize]
            .params
            .get(i)
            .map(|p| p.value)
            .unwrap_or(ValueId::MAX)
    }

    /// Add any value.
    pub fn value(&mut self, kind: ValueKind) -> ValueId {
        let span = self.mb.next_span();
        let f = self.fun();
        f.values.push(Value::new(kind, span));
        (f.values.len() - 1) as ValueId
    }

    pub fn str(&mut self, s: &str) -> ValueId {
        self.value(ValueKind::Const {
            value: Const::Str(s.into()),
        })
    }

    pub fn num(&mut self, n: i64) -> ValueId {
        self.value(ValueKind::Const {
            value: Const::Num(n.to_string().into()),
        })
    }

    pub fn boolean(&mut self, b: bool) -> ValueId {
        self.value(ValueKind::Const {
            value: Const::Bool(b),
        })
    }

    pub fn null(&mut self) -> ValueId {
        self.value(ValueKind::Const { value: Const::Null })
    }

    pub fn global(&mut self, name: &str) -> ValueId {
        self.value(ValueKind::Global { name: name.into() })
    }

    pub fn import(&mut self, import: ImportId) -> ValueId {
        self.value(ValueKind::Import { import })
    }

    /// A captured variable read; `outer` is the enclosing function's value for it.
    pub fn capture(&mut self, name: &str, outer: Option<(FuncId, ValueId)>) -> ValueId {
        let f = self.fun();
        let ci = f.captures.len() as u32;
        f.captures.push(Capture {
            name: name.into(),
            outer,
            is_set_once: false,
        });
        self.value(ValueKind::Capture { capture: ci })
    }

    pub fn func_value(&mut self, func: FuncId) -> ValueId {
        self.value(ValueKind::Func { func })
    }

    pub fn class_value(&mut self, class: ClassId) -> ValueId {
        self.value(ValueKind::Class { class })
    }

    pub fn this(&mut self) -> ValueId {
        self.value(ValueKind::This)
    }

    pub fn super_(&mut self) -> ValueId {
        self.value(ValueKind::Super)
    }

    pub fn field(&mut self, base: ValueId, name: &str) -> ValueId {
        self.value(ValueKind::Field {
            base,
            name: name.into(),
        })
    }

    pub fn index(&mut self, base: ValueId, key: ValueId) -> ValueId {
        self.value(ValueKind::Index { base, key })
    }

    /// Add a call; returns its result value.
    pub fn call_full(
        &mut self,
        callee: ValueId,
        receiver: Option<ValueId>,
        method: Option<&str>,
        args: Vec<Arg>,
        kind: CallKind,
        text: &str,
    ) -> ValueId {
        let ci = self.fun().calls.len() as u32;
        let result = self.value(ValueKind::Call { call: ci });
        let span = self.mb.next_span();
        self.fun().calls.push(Call {
            callee,
            receiver,
            method: method.map(Into::into),
            args,
            result,
            kind,
            text: text.into(),
            span,
        });
        result
    }

    fn pos_args(args: &[ValueId]) -> Vec<Arg> {
        args.iter()
            .map(|&value| Arg {
                value,
                keyword: None,
                spread: None,
            })
            .collect()
    }

    /// `callee(args...)`.
    pub fn call(&mut self, callee: ValueId, args: &[ValueId]) -> ValueId {
        self.call_full(
            callee,
            None,
            None,
            Self::pos_args(args),
            CallKind::Plain,
            "call",
        )
    }

    /// `callee(args..., k=v...)`.
    pub fn call_kw(
        &mut self,
        callee: ValueId,
        args: &[ValueId],
        kw: &[(&str, ValueId)],
    ) -> ValueId {
        let mut a = Self::pos_args(args);
        for (k, v) in kw {
            a.push(Arg {
                value: *v,
                keyword: Some((*k).into()),
                spread: None,
            });
        }
        self.call_full(callee, None, None, a, CallKind::Plain, "call")
    }

    /// `callee(*v)` style call with one positional spread argument.
    pub fn call_spread(&mut self, callee: ValueId, spread: ValueId) -> ValueId {
        let a = vec![Arg {
            value: spread,
            keyword: None,
            spread: Some(SpreadKind::Positional),
        }];
        self.call_full(callee, None, None, a, CallKind::Plain, "call")
    }

    /// `recv.name(args...)`.
    pub fn method(&mut self, recv: ValueId, name: &str, args: &[ValueId]) -> ValueId {
        self.method_kw(recv, name, args, &[])
    }

    /// `recv.name(args..., k=v...)`.
    pub fn method_kw(
        &mut self,
        recv: ValueId,
        name: &str,
        args: &[ValueId],
        kw: &[(&str, ValueId)],
    ) -> ValueId {
        let callee = self.field(recv, name);
        let mut a = Self::pos_args(args);
        for (k, v) in kw {
            a.push(Arg {
                value: *v,
                keyword: Some((*k).into()),
                spread: None,
            });
        }
        let text = format!("<recv>.{name}");
        self.call_full(callee, Some(recv), Some(name), a, CallKind::Plain, &text)
    }

    /// `new callee(args...)`.
    pub fn new_obj(&mut self, callee: ValueId, args: &[ValueId]) -> ValueId {
        self.call_full(
            callee,
            None,
            None,
            Self::pos_args(args),
            CallKind::New,
            "new",
        )
    }

    /// A JSX element: `<tag prop={v} ... />`. An intrinsic tag is a string constant.
    pub fn jsx(&mut self, tag: ValueId, props: &[(&str, ValueId)]) -> ValueId {
        let p = self.obj(props);
        self.call_full(
            tag,
            None,
            None,
            Self::pos_args(&[p]),
            CallKind::Jsx,
            "<jsx>",
        )
    }

    /// The id of the most recent call.
    pub fn last_call(&self) -> u32 {
        (self.mb.m.functions[self.func as usize].calls.len() as u32).saturating_sub(1)
    }

    pub fn concat(&mut self, parts: &[Part]) -> ValueId {
        let parts = parts
            .iter()
            .map(|p| match p {
                Part::Lit(s) => StrPart::Lit {
                    text: s.as_str().into(),
                },
                Part::Val(v) => StrPart::Val { value: *v },
            })
            .collect();
        self.value(ValueKind::Concat { parts })
    }

    pub fn phi(&mut self, inputs: &[ValueId]) -> ValueId {
        self.value(ValueKind::Phi {
            inputs: inputs.to_vec(),
        })
    }

    pub fn select(&mut self, inputs: &[ValueId]) -> ValueId {
        self.value(ValueKind::Select {
            inputs: inputs.to_vec(),
        })
    }

    /// An object literal (JS) or dict display (Python) with constant keys.
    pub fn obj(&mut self, entries: &[(&str, ValueId)]) -> ValueId {
        let container = if self.mb.is_python() {
            ContainerKind::Dict
        } else {
            ContainerKind::Object
        };
        let entries = entries
            .iter()
            .map(|(k, v)| Entry {
                key: Some(EntryKey::Name { name: (*k).into() }),
                value: *v,
            })
            .collect();
        self.value(ValueKind::Container { container, entries })
    }

    /// A list (Python) or array (JS) literal.
    pub fn list(&mut self, items: &[ValueId]) -> ValueId {
        let container = if self.mb.is_python() {
            ContainerKind::List
        } else {
            ContainerKind::Array
        };
        let entries = items
            .iter()
            .map(|v| Entry {
                key: None,
                value: *v,
            })
            .collect();
        self.value(ValueKind::Container { container, entries })
    }

    pub fn op(&mut self, op: OpKind, operands: &[ValueId]) -> ValueId {
        self.value(ValueKind::Op {
            op,
            operands: operands.to_vec(),
        })
    }

    /// `a + b`, noted as the front ends note it (see [`hunterkai_ir::Function::sums`]).
    pub fn sum(&mut self, left: ValueId, right: ValueId) -> ValueId {
        let v = self.op(OpKind::Arith, &[left, right]);
        self.fun().sums.push(v);
        v
    }

    pub fn await_(&mut self, v: ValueId) -> ValueId {
        self.value(ValueKind::Await { value: v })
    }

    pub fn iter(&mut self, v: ValueId) -> ValueId {
        self.value(ValueKind::Iter { iterable: v })
    }

    pub fn unpack(&mut self, base: ValueId, index: u32) -> ValueId {
        self.value(ValueKind::Unpack { base, index })
    }

    /// `value` where the condition `formula` held, with a check of its own (the element of a
    /// filtered comprehension, see [`ValueKind::Checked`]).
    pub fn checked(&mut self, value: ValueId, formula: Formula) -> ValueId {
        let span = self.mb.next_span();
        let f = self.fun();
        let check = f.checks.len() as CheckId;
        f.checks.push(Check { formula, span });
        self.value(ValueKind::Checked { value, check })
    }

    /// Let `value`'s span start where `from`'s does: an expression written around operands
    /// built before it (`c in ["-", "."]` holds the list literal it tests against).
    pub fn span_from(&mut self, value: ValueId, from: ValueId) {
        let f = self.fun();
        let Some(start) = f.values.get(from as usize).map(|v| v.span()) else {
            return;
        };
        if let Some(v) = f.values.get_mut(value as usize) {
            v.span = Span {
                start_byte: start.start_byte,
                start_line: start.start_line,
                start_col: start.start_col,
                ..v.span()
            }
            .into();
        }
    }

    pub fn unknown(&mut self, what: &str) -> ValueId {
        self.value(ValueKind::Unknown { what: what.into() })
    }

    fn store(&mut self, target: StoreTarget, value: ValueId) {
        let span = self.mb.next_span();
        self.fun().stores.push(Store {
            target,
            value,
            augmented: false,
            span,
        });
    }

    /// `base.name = value`.
    pub fn store_field(&mut self, base: ValueId, name: &str, value: ValueId) {
        self.store(
            StoreTarget::Field {
                base,
                name: name.into(),
            },
            value,
        );
    }

    /// `base[key] = value`.
    pub fn store_index(&mut self, base: ValueId, key: ValueId, value: ValueId) {
        self.store(StoreTarget::Index { base, key }, value);
    }

    /// `global name; name = value`.
    pub fn store_global(&mut self, name: &str, value: ValueId) {
        self.store(StoreTarget::Global { name: name.into() }, value);
    }

    /// `return v`.
    pub fn ret(&mut self, v: ValueId) {
        self.fun().returns.push(v);
    }
}

/// Fill in placeholder `must_flow`/`must_not_flow` snippets for rows written without them.
fn fill_tests(t: &mut AtomTests) {
    if !t.is_complete() {
        t.must_flow = OneOrMany::One("test".into());
        t.must_not_flow = OneOrMany::One("test".into());
    }
}

/// Parse inline packs into a spec set.
pub fn try_specs(packs: &[&str]) -> Result<SpecSet, SpecError> {
    let mut out = Vec::new();
    for (i, yaml) in packs.iter().enumerate() {
        let mut p = hunterkai_specs::parse_pack(&format!("inline-{i}.yaml"), yaml)?;
        p.sources.iter_mut().for_each(|r| fill_tests(&mut r.tests));
        p.param_sources
            .iter_mut()
            .for_each(|r| fill_tests(&mut r.tests));
        p.sinks.iter_mut().for_each(|r| fill_tests(&mut r.tests));
        p.sanitizers
            .iter_mut()
            .for_each(|r| fill_tests(&mut r.tests));
        p.propagators
            .iter_mut()
            .for_each(|r| fill_tests(&mut r.tests));
        p.character_checks
            .iter_mut()
            .for_each(|r| fill_tests(&mut r.tests));
        p.checked_types
            .iter_mut()
            .for_each(|r| fill_tests(&mut r.tests));
        p.module_loaders
            .iter_mut()
            .for_each(|r| fill_tests(&mut r.tests));
        p.character_replacements
            .iter_mut()
            .for_each(|r| fill_tests(&mut r.tests));
        p.text_parts
            .iter_mut()
            .for_each(|r| fill_tests(&mut r.tests));
        p.library_fields
            .iter_mut()
            .for_each(|r| fill_tests(&mut r.tests));
        out.push(p);
    }
    SpecSet::new(out)
}

/// Parse inline packs into a spec set; panics with the error (test support).
pub fn specs(packs: &[&str]) -> SpecSet {
    match try_specs(packs) {
        Ok(s) => s,
        Err(e) => panic!("bad inline spec pack: {e}"),
    }
}

/// Analyse modules with default options.
pub fn run(modules: Vec<Module>, specs: &SpecSet) -> FlowResult {
    crate::analyze(&modules, specs, &FlowOptions::default())
}
