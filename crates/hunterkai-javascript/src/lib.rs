//! JavaScript, TypeScript and TSX lowering: tree-sitter trees to [`hunterkai_ir::Module`].
//!
//! [`lower`] turns the parsed units of one file (one tree for a source file, one per
//! `<script>` block of a Vue or Svelte component) into one module, following the rules in the
//! [`hunterkai_ir`] crate docs. The lowerer is generic: it describes language semantics only, and
//! never knows about any library or application.
//!
//! # What the lowering produces
//!
//! * **Functions.** `functions[0]` is the module body. Function declarations and expressions,
//!   arrows, methods, getters, setters and constructors are functions of their own, linked to
//!   their lexical parent. Their qualified names are `<module>:<path>`: `src/app:handler`,
//!   `src/app:UserService.find`, `src/app:api.get` for a method of `const api = {...}`,
//!   `src/app:router.get` for a callback passed to `router.get(...)`; a repeated name gets a
//!   `#n` suffix.
//! * **SSA environment.** Every variable read gives its current value; plain assignment
//!   creates no value. `var` is function-scoped, hoisted and `undefined` until assigned;
//!   `let`, `const`, `using` and `class` are block-scoped (shadowing works); function
//!   declarations get their value when their block is entered. Merges after `if`, `switch`,
//!   `try`, loops, `&&`/`||`/`??`/`?:` give phis. Loops put a phi on each variable they
//!   assign (also a variable of an enclosing function or a global name) before lowering the
//!   body; `break`, `continue` (also labelled) and `return` paths merge where control flow
//!   resumes.
//! * **Free names.** A name of an enclosing function is a `Capture` (its `outer` value is the
//!   value at the closure's creation, merged with the variable's final value when that
//!   differs); a module-level name, an import read inside a function, a builtin or an
//!   undeclared name is a `Global`. In the module body, imports are `Import` values.
//!   JavaScript `this` is `This` everywhere, also in arrow functions (whose `this` is the
//!   enclosing function's).
//! * **Writes to free names.** A closure's assignment to a variable of an enclosing function
//!   is a `StoreTarget::Capture` store. The capture's `outer` value is the value the enclosing
//!   function goes on reading after creating the closure (unless it reassigns the variable),
//!   so a flow engine links the stored value to it. Assignments to module-level and
//!   undeclared names inside functions are `StoreTarget::Global` stores.
//! * **Calls** record callee, receiver and method name, arguments (spreads marked), the
//!   result value and the callee text; `new` is `CallKind::New`, tagged templates
//!   `CallKind::TaggedTemplate` with the template as one `Concat` argument, JSX elements
//!   `CallKind::Jsx`.
//! * **Stores** to fields, indexes, globals and captured variables, in program order;
//!   compound assignments to members are augmented stores.
//! * **String building**: template literals and `+` with a string operand are `Concat`
//!   values whose literal parts keep their decoded text.
//! * **Imports and exports**: ES imports (also type-only ones, which annotation names resolve
//!   through), `require` in all its forms, TypeScript `import x = require()`, ES exports and
//!   CommonJS `module.exports`/`exports` assignments in the module body.
//! * **Component markup**: the raw-HTML bindings of a Vue or Svelte component's markup
//!   (`v-html`, a bound `innerHTML`, `{@html}`) are JSX calls in a function `<template>` that
//!   reads the component's script bindings.
//! * **TypeScript**: annotations become [`hunterkai_ir::TypeAnn`]s on parameters, return types,
//!   class fields and local variables; `as`, `satisfies`, `!` and `<T>x` are transparent; enums are
//!   objects of constants; interfaces, type aliases and `declare` produce nothing;
//!   namespaces are lowered best effort; decorators of classes, methods and parameters are
//!   recorded.
//!
//! Anything else becomes an `Unknown` value plus an entry in [`hunterkai_ir::Module::unsupported`]
//! (for example dynamic `import()`, the value a `catch` clause receives from a callee, or the
//! value sent into a generator).
//!
//! # Robustness
//!
//! Lowering never panics and never executes anything. Syntax-error ranges and the parser's
//! depth cut-offs become [`hunterkai_ir::Module::partial_ranges`]; code inside an error node is
//! still lowered where the parser recovered statements or expressions. Recursion is bounded by
//! [`MAX_NESTING`]; deeper code is reported partial. Left-nested operator chains
//! (`a + b + c + ...`) and `else if` chains are lowered iteratively, and control-flow merges
//! take time linear in the paths and variables they merge. A module holds at most
//! [`MAX_VALUES`] values; past that the rest of the file is reported partial. Invalid UTF-8
//! in names and literals is replaced and its range reported partial.
//!
//! # Project configuration
//!
//! [`tsconfig`] reads the module-path aliases of a project's `tsconfig.json` or
//! `jsconfig.json` (`compilerOptions.paths` and `baseUrl`) as data, for the binder's import
//! resolution, and which files the configuration gives the compiler. [`package_json`] reads
//! which files a package manifest names as entry points or in its scripts.

pub mod package_json;
pub mod tsconfig;

mod builder;
mod class;
mod env;
mod expr;
mod field_stores;
mod func;
mod hoist;
mod jsx;
mod lowerer;
mod modules;
mod narrowing;
mod pattern;
mod stmt;
mod syntax;
mod template;
mod text;
mod types;

use hunterkai_ir::Module;
use hunterkai_parse::Parsed;

/// Deepest nesting of statements, expressions and patterns the lowerer descends into; a
/// function or class body counts as two extra levels. Deeper subtrees are reported in
/// [`Module::partial_ranges`]. At this bound lowering needs less than 1 MiB of stack, also in
/// unoptimised builds; run it on a thread with at least 2 MiB (the default for spawned Rust
/// threads).
pub const MAX_NESTING: u32 = 160;

/// Most values one module may hold. When a file needs more, lowering stops and the rest of the
/// file is reported in [`Module::partial_ranges`].
pub const MAX_VALUES: usize = 1_000_000;

/// The module name of a JavaScript or TypeScript file: its path without the extension
/// (`src/routes/user.ts` -> `src/routes/user`, `src/lib/index.js` -> `src/lib/index`).
///
/// Only the last extension of the file name is removed; a leading dot (`.eslintrc`) is part of
/// the name.
pub fn module_name_for(path: &str) -> String {
    let file_start = path.rfind('/').map_or(0, |i| i + 1);
    let file = &path[file_start..];
    match file.rfind('.') {
        Some(dot) if dot > 0 => path[..file_start + dot].to_string(),
        _ => path.to_string(),
    }
}

/// Lower the parsed units of one file into one module.
///
/// `parsed` holds the units [`hunterkai_parse::parse_file`] returned for the file (several for a
/// Vue or Svelte component, whose positions are already absolute), `source` the file's bytes and
/// `path` its repository-relative path with forward slashes. Never panics.
pub fn lower(parsed: &[Parsed], source: &[u8], path: &str) -> Module {
    lowerer::lower_module(parsed, source, path)
}

/// Arena index from a length (arenas never get near `u32::MAX`: see [`MAX_VALUES`]).
pub(crate) fn to_id(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_names() {
        assert_eq!(module_name_for("src/routes/user.ts"), "src/routes/user");
        assert_eq!(module_name_for("src/lib/index.js"), "src/lib/index");
        assert_eq!(module_name_for("app.vue"), "app");
        assert_eq!(module_name_for("a.b/c"), "a.b/c");
        assert_eq!(module_name_for("dir/.eslintrc.js"), "dir/.eslintrc");
        assert_eq!(module_name_for("dir/.hidden"), "dir/.hidden");
        assert_eq!(module_name_for("x.d.ts"), "x.d");
        assert_eq!(module_name_for(""), "");
        assert_eq!(module_name_for("dir/"), "dir/");
    }
}
