//! Python lowering: a tree-sitter Python tree to an [`hunterkai_ir::Module`].
//!
//! [`lower`] walks one parsed file and produces the language-neutral IR described in
//! `hunterkai-ir`: one [`hunterkai_ir::Function`] per module body, function, lambda and class body,
//! each with an SSA value arena, its calls, stores, returns and captures. [`module_name_for`] gives
//! the dotted module name of a path. The lowerer never runs or imports the code it reads.
//!
//! # Conventions
//!
//! These follow the `hunterkai-ir` model; the points below are the Python-specific choices.
//!
//! * **Scopes.** A name assigned anywhere in a function is local to the whole function (decided
//!   by a pre-pass). Reads of names bound in an enclosing function are `Capture`s whose `outer`
//!   is the enclosing function's value when the closure is created (or its final value when
//!   the name is assigned only after the closure). Module-level names, imports used from
//!   functions and builtins are `Global`. Class bodies are skipped when resolving names of the
//!   functions and comprehensions inside them, as in Python; a class body reads a name it
//!   binds only later as a `Global`. `global` and `nonlocal` names are never tracked as
//!   locals: reads are `Global`/`Capture` values, assignments are `Global`/`Capture` stores.
//! * **Control flow.** Branches merge with phis; a path on which a name is unbound does not
//!   contribute. A loop's header phi for a name it writes is created when the body first reads
//!   it; on exit the name holds the phi of its pre-loop value and its back-edge values (or the
//!   single value when there is only one). `except` handlers start from a state where each
//!   name written in the `try` body may hold any value it had there. Statements after
//!   `return`, `raise`, `break` or `continue` in the same block never run and are not lowered.
//! * **Definitions.** A `def` creates a `Func` value in the enclosing function (its
//!   `def_value`); decorator expressions are evaluated there top to bottom and applied bottom to
//!   top as calls of kind `Decorator`, and the name is bound to the outermost application's
//!   result. Parameter defaults are evaluated in the enclosing function too, so
//!   [`hunterkai_ir::Param::default`] is a value of the function's parent. Methods (functions
//!   defined directly in a class body) take their kind from `@staticmethod`, `@classmethod`,
//!   `@property` and `@x.setter`, and `__init__` is a constructor; the first positional
//!   parameter of a non-static method is its receiver.
//! * **Classes.** The class body is a function of kind `ClassBody`. Bases and decorators are
//!   values of the function holding the `class` statement; fields are the class body's
//!   attributes (with values in the class-body function) and annotated declarations.
//! * **Imports.** `import a.b.c` binds `a` to module `a`; `import a.b as c` binds `c` to module
//!   `a.b`; `from a import b as c` binds `c` to member `b` of `a`; relative imports are resolved
//!   against this module's name; `from x import *` is a `Star` import with local `*`.
//! * **Assignments.** Tuple and list targets unpack with `Unpack` values; a starred target is a
//!   list of the remaining elements with their positions kept: the elements themselves when
//!   the value is a display of known elements, a list spreading the value when no other target
//!   is beside it, and otherwise the slice it is (a subscript like `value[1:-1]`, whose key is
//!   the tuple of its bounds). An element after a star is an `Unpack` with its position
//!   counted from the end when the value is a display of known length, otherwise an `Iter` of
//!   the value. `a, b = x, y` binds pairwise. Augmented assignment to a name makes a new value
//!   (`Concat` for string `+=`, otherwise an arithmetic `Op`); to an attribute or subscript it
//!   is a store marked `augmented` whose value is the right side. `with m as x` binds `x` to
//!   the result of the method call `m.__enter__()` (`await m.__aenter__()` in `async with`),
//!   so a context manager's own `__enter__` and spec models of it decide what `x` holds. A
//!   caught exception (`except E as e`) is an unmodelled value. An annotated name (`x: T = v`,
//!   or `x: T` before `x = v`) records a [`hunterkai_ir::VarAnnotation`] for every value the
//!   name is given in that body from then on.
//! * **Strings.** f-strings, implicit concatenation, `+` with a string operand, `%` with a
//!   constant template, `.format` on a constant template and `.join` on a constant separator
//!   are `Concat` values whose literal parts are decoded text. Literal-only strings are
//!   constants.
//! * **Subscripts.** A constant string or number key is a `Field` (`d["k"]`, `xs[0]`,
//!   `xs[-1]`); any other key is an `Index`. A slice key is the tuple `(start, stop, step)`.
//! * **Comprehensions** run inline: each `for` clause binds an `Iter` of its iterable, the
//!   result is a container holding the element (a list for generator expressions), and only
//!   walrus targets escape. A closure inside a comprehension captures the comprehension's
//!   variables from the body the comprehension is inlined into. With `if` clauses, an element
//!   (or a dict comprehension's key or value) that is a loop variable is a `Checked` value of
//!   the loop variable, naming a [`hunterkai_ir::Check`] that records the conditions' `and`,
//!   `or` and `not` structure and the values they test.
//! * **Generators.** A function or lambda is a generator when its body contains `yield`
//!   anywhere (also in code that never runs); yielded values are among its returns.
//! * **Partial input.** ERROR and MISSING nodes and parser depth cut-offs are never lowered;
//!   their ranges are [`hunterkai_ir::Module::partial_ranges`]. So is code nested deeper than the
//!   lowerer's own limit, and an assignment the parser glued to broken code. Every `Unknown`
//!   value is listed in [`hunterkai_ir::Module::unsupported`].
//! * **Encodings.** A file that declares an encoding in which its code may read differently is
//!   lowered as it is written and marked with [`hunterkai_ir::Module::respelled_names`].

mod annotation;
mod builder;
mod encoding;
mod env;
mod lower;
mod names;
mod scope;
mod strings;
mod text;

use std::panic::{AssertUnwindSafe, catch_unwind};

use hunterkai_core::{ByteRange, Lang, Span};
use hunterkai_ir::{Function, FunctionKind, Module, Unsupported};
use hunterkai_parse::Parsed;

pub use names::module_name_for;

/// Lower one parsed Python file.
///
/// `source` is the file's bytes (the same bytes that were parsed) and `path` its
/// repository-relative path, which also gives the module name ([`module_name_for`]) and the
/// base of relative imports. The result always has the module body as `functions[0]`.
///
/// This function does not panic: should the lowerer ever fail internally, the result is an
/// empty module body with the whole file as a partial range and an `internal-error` entry in
/// [`Module::unsupported`].
///
/// Lowering recurses once per level of nesting, up to a fixed limit (code nested deeper is a
/// partial range). At that limit it needs about 650 KiB of stack in an unoptimised build and
/// about 450 KiB in an optimised one (measured on x86-64), so any thread with a 1 MiB stack
/// is enough; Rust gives spawned threads 2 MiB by default.
pub fn lower(parsed: &Parsed, source: &[u8], path: &str) -> Module {
    match catch_unwind(AssertUnwindSafe(|| {
        lower::lower_module(parsed, source, path)
    })) {
        Ok(module) => module,
        Err(_) => failed_module(source, path),
    }
}

fn failed_module(source: &[u8], path: &str) -> Module {
    let module_name = module_name_for(path);
    let end = u32::try_from(source.len()).unwrap_or(u32::MAX);
    let lines = source.iter().filter(|&&b| b == b'\n').count();
    let span = Span {
        start_byte: 0,
        end_byte: end,
        start_line: 1,
        start_col: 1,
        end_line: u32::try_from(lines + 1).unwrap_or(u32::MAX),
        end_col: 1,
    };
    Module {
        lang: Some(Lang::Python),
        functions: vec![Function {
            name: "<module>".into(),
            qualname: module_name.as_str().into(),
            kind: FunctionKind::Module,
            span,
            ..Default::default()
        }],
        partial_ranges: vec![ByteRange {
            start: 0,
            end: end.max(1),
        }],
        unsupported: vec![Unsupported {
            kind: "internal-error".into(),
            span,
        }],
        path: path.to_string(),
        module_name,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_module_is_well_formed() {
        let m = failed_module(b"x = 1\ny = 2\n", "pkg/a.py");
        assert_eq!(m.path, "pkg/a.py");
        assert_eq!(m.module_name, "pkg.a");
        assert_eq!(m.functions.len(), 1);
        assert_eq!(m.functions[0].kind, FunctionKind::Module);
        assert_eq!(m.partial_ranges, vec![ByteRange { start: 0, end: 12 }]);
        assert_eq!(m.unsupported[0].kind, "internal-error");
    }
}
