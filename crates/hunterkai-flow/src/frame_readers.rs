//! Python code that reads the variables of other functions.
//!
//! `eval`, `exec`, `locals` and `vars` see the local variables of the function that calls them,
//! so whoever follows an object through a function (`hunterkai_ir::field_stores`,
//! `overwrites`) stops at a call of one of them. Such a call is known by the builtin's name.
//! Code that gives the builtin another name (`run = eval`, `from builtins import exec as run`,
//! `getattr(builtins, "exec")`) or hands it on may run it wherever a value is called, and code
//! that reads the variables of a frame (`frame.f_locals`) may see those of every function. So
//! one place of the program with such code, outside its tests, counts for all its functions:
//! which of them it reads is not known.

use hunterkai_core::LangFamily;
use hunterkai_ir::uses::Use;
use hunterkai_ir::{
    BindingTarget, Const, Function, Import, Module, StoreTarget, ValueId, ValueKind,
};
use rustc_hash::FxHashSet;

use crate::program::Program;
use crate::test_code::TestCode;

/// The builtins a call must name for the analysis to know what it reads: those that read the
/// local variables of the function calling them, or run code there, and the one that gives the
/// names of the module around the call.
const KNOWN_BY_NAME: [&str; 5] = ["eval", "exec", "globals", "locals", "vars"];

/// The names of the module of the builtins: of Python 3, of Python 2, and the one every module
/// has for it, or for its table of names.
const BUILTINS: [&str; 3] = ["builtins", "__builtin__", "__builtins__"];

/// What gives the variables of a frame.
const FRAME_VARIABLES: [&str; 2] = ["f_locals", "getargvalues"];

/// True when some Python code of the program, but for its tests, may read the variables of a
/// function in a way the function does not show.
pub(crate) fn reads_frames(prog: &Program<'_>, tests: &TestCode<'_>) -> bool {
    (0..prog.mods.len() as u32).any(|m| {
        prog.fam.get(m as usize).copied().flatten() == Some(LangFamily::Python)
            && !tests.module(m)
            && module_reads_frames(prog.module(m))
    })
}

/// True when the code of a Python module may do so.
pub(crate) fn module_reads_frames(module: &Module) -> bool {
    Reader::new(module).reads_frames()
}

/// A value of a function: the function's index in its module, and the value.
type Of = (u32, ValueId);

struct Reader<'m> {
    module: &'m Module,
    /// The names the module has for the module of the builtins.
    builtins: FxHashSet<&'m str>,
    /// The names of [`KNOWN_BY_NAME`] that the module defines or imports itself.
    others: Vec<&'m str>,
}

impl<'m> Reader<'m> {
    fn new(module: &'m Module) -> Reader<'m> {
        let imported = module.imports.iter().filter(|i| imports_builtins(i));
        let imported = imported.map(|i| i.local.as_str());
        let is_other = |name: &&str| {
            let mut named = module
                .bindings
                .iter()
                .filter(|b| b.name == *name)
                .peekable();
            named.peek().is_some()
                && named.all(|b| !matches!(b.target, BindingTarget::Value { .. }))
        };
        Reader {
            module,
            builtins: BUILTINS.into_iter().chain(imported).collect(),
            others: KNOWN_BY_NAME.into_iter().filter(is_other).collect(),
        }
    }

    fn reads_frames(&self) -> bool {
        // `from builtins import exec as run`
        let is_reader = |i: &Import| {
            let of = i.module.rsplit('.').next().unwrap_or_default();
            i.member.as_deref().is_some_and(|name| {
                FRAME_VARIABLES.contains(&name)
                    || BUILTINS.contains(&of) && KNOWN_BY_NAME.contains(&name)
            })
        };
        if self.module.imports.iter().any(is_reader) {
            return true;
        }
        // The builtins and the module that has them, each used in ways the function shows.
        let mut shown: FxHashSet<Of> = FxHashSet::default();
        (0..)
            .zip(&self.module.functions)
            .any(|(i, f)| self.function_reads_frames(i, f, &mut shown))
            || self.names_again(&shown)
    }

    /// True for a value of function `f` that is the module of the builtins by its name.
    fn is_builtins(&self, f: &Function, v: &ValueKind) -> bool {
        let name = match v {
            // `sys.modules["builtins"]`, `compat.builtins`
            ValueKind::Field { name, .. } => return BUILTINS.contains(&name.as_str()),
            ValueKind::Global { name } => Some(name),
            ValueKind::Capture { capture } => f.captures.get(*capture as usize).map(|c| &c.name),
            ValueKind::Import { import } => self.module.import(*import).map(|i| &i.local),
            _ => None,
        };
        name.is_some_and(|name| self.builtins.contains(name.as_str()))
    }

    fn function_reads_frames(&self, index: u32, f: &Function, shown: &mut FxHashSet<Of>) -> bool {
        // The builtins by their own names, and the module or the table that has them.
        let mut readers: FxHashSet<ValueId> = FxHashSet::default();
        let mut holders: FxHashSet<ValueId> = FxHashSet::default();
        for (i, v) in (0..).zip(&f.values) {
            match &v.kind {
                ValueKind::Global { name }
                    if KNOWN_BY_NAME.contains(&name.as_str())
                        && !self.others.contains(&name.as_str()) =>
                {
                    readers.insert(i);
                }
                ValueKind::Field { name, .. } if FRAME_VARIABLES.contains(&name.as_str()) => {
                    return true;
                }
                ValueKind::Field { base, name } if holders.contains(base) => {
                    if KNOWN_BY_NAME.contains(&name.as_str()) {
                        return true;
                    }
                    if name == "__dict__" {
                        holders.insert(i);
                    }
                }
                _ => {}
            }
            if self.is_builtins(f, &v.kind) {
                holders.insert(i);
            }
        }
        // `import_module("builtins")`, `getattr(frame, "f_locals")`, also in an annotation
        let args = f.calls.iter().flat_map(|c| &c.args).map(|a| a.value);
        let names_one = |v: ValueId| {
            text_of(f, v).is_some_and(|s| BUILTINS.contains(&s) || FRAME_VARIABLES.contains(&s))
        };
        if args.chain(f.also_used.iter().copied()).any(names_one) {
            return true;
        }
        if readers.is_empty() && holders.is_empty() {
            return false;
        }
        let mut is_shown = true;
        // What only gets another name has no use here, and a nested function may call it.
        let mut unused = readers.clone();
        f.each_use(|v, how| {
            if holders.contains(&v) {
                is_shown &= shows_name(f, v, how);
            } else if readers.contains(&v) {
                unused.remove(&v);
                is_shown &= matches!(how, Use::Callee { call } if f.call(call)
                    .is_some_and(|c| KNOWN_BY_NAME.contains(&c.text.as_str())));
            }
        });
        is_shown &= unused.is_empty();
        shown.extend(readers.into_iter().chain(holders).map(|v| (index, v)));
        !is_shown
    }

    /// True when one of `values` gets a name in a place that is no use of its function: a name
    /// of the module, of a class, of a parameter or of a nested function.
    fn names_again(&self, values: &FxHashSet<Of>) -> bool {
        if values.is_empty() {
            return false;
        }
        let module = self.module;
        let mut of_module = module.bindings.iter().filter_map(|b| match b.target {
            BindingTarget::Value { value } => Some((0, value)),
            _ => None,
        });
        let mut of_classes = module
            .classes
            .iter()
            .flat_map(|c| c.fields.iter().filter_map(|x| x.value));
        of_module.any(|v| values.contains(&v))
            || of_classes.any(|v| values.contains(&v))
            || module.functions.iter().any(|k| {
                let defaults = k.params.iter().filter_map(|p| p.default);
                let mut defaults = k
                    .parent
                    .into_iter()
                    .flat_map(|p| defaults.clone().map(move |v| (p, v)));
                let mut captured = k.captures.iter().filter_map(|c| c.outer);
                defaults.any(|v| values.contains(&v)) || captured.any(|v| values.contains(&v))
            })
    }
}

/// True for an import of the module of the builtins, under any name.
fn imports_builtins(i: &Import) -> bool {
    let (first, last) = (i.module.split('.').next(), i.module.rsplit('.').next());
    match &i.member {
        Some(member) => BUILTINS.contains(&member.as_str()),
        // `import compat.builtins` binds `compat`.
        None => {
            last.is_some_and(|name| BUILTINS.contains(&name))
                && (first == last || first != Some(i.local.as_str()))
        }
    }
}

fn text_of(f: &Function, v: ValueId) -> Option<&str> {
    match f.value(v).map(|v| &v.kind) {
        Some(ValueKind::Const {
            value: Const::Str(s),
        }) => Some(s.as_str()),
        _ => None,
    }
}

/// True for a use of value `v`, the module of the builtins or its table of names, that reads
/// or stores one of them by a name the program shows, or gives none of them. The caller looks
/// at the names that are read.
fn shows_name(f: &Function, v: ValueId, how: Use) -> bool {
    match how {
        Use::Part { of } => matches!(
            f.value(of).map(|v| &v.kind),
            Some(ValueKind::Field { .. } | ValueKind::Op { .. })
        ),
        Use::StoredInto { store } => f
            .stores
            .get(store as usize)
            .is_some_and(|s| matches!(s.target, StoreTarget::Field { .. })),
        // `builtins.print(...)`, but not `builtins.__dict__.get(name)`
        Use::Receiver { call } => {
            let is_table = matches!(
                f.value(v).map(|v| &v.kind),
                Some(ValueKind::Field { name, .. } | ValueKind::Global { name })
                    if name.starts_with("__")
            );
            let method = f.call(call).and_then(|c| c.method.as_deref());
            !is_table || method == Some("update")
        }
        Use::Argument { call, index: 0 } => f.call(call).is_some_and(|c| {
            let name = c.args.get(1).and_then(|a| text_of(f, a.value));
            match c.text.as_str() {
                "delattr" | "dir" | "hasattr" | "isinstance" | "setattr" => true,
                "getattr" => name.is_some_and(|name| !KNOWN_BY_NAME.contains(&name)),
                _ => false,
            }
        }),
        Use::DeletedFrom => true,
        _ => false,
    }
}
