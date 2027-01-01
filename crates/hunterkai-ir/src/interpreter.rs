//! The modules a Python interpreter has loaded before any code of a project runs.
//!
//! An import takes a module that is loaded already from memory and searches no directory for it, so
//! a file `os.py` at the top of a project never stands for `os`. It is still a module of the project
//! for the code that names it by its package: `from .os import x`, or `import app.os`.

/// The top-level modules of [`is_loaded_at_startup`], sorted.
///
/// Measured with CPython 3.10.22, 3.11.18, 3.12.16, 3.13.18 and 3.14.11 on Linux. Listed is each
/// name that a script finds in `sys.modules` when it starts (`print(sorted(sys.modules))`, in one of
/// the versions or in all) and that a file or a package of the same name beside the script replaces
/// in none of them. Left out are `__main__`, which is the project's own code, and the submodules,
/// which go with their package. The interpreter compiles `errno` in and version 3.14 freezes `io`:
/// in the versions that do not load them at the start, a file replaces them no more than the others.
///
/// Windows has `nt`, `ntpath`, `winreg` and `_winapi` instead of `posix` and `posixpath`, and the
/// same modules otherwise (measured with 3.10, 3.12, 3.13 and 3.14). Those four are not listed: on
/// other systems a file of that name is the project's module.
const LOADED_AT_STARTUP: [&str; 29] = [
    "_abc",
    "_codecs",
    "_collections_abc",
    "_frozen_importlib",
    "_frozen_importlib_external",
    "_imp",
    "_io",
    "_signal",
    "_sitebuiltins",
    "_stat",
    "_thread",
    "_warnings",
    "_weakref",
    "abc",
    "builtins",
    "codecs",
    "encodings",
    "errno",
    "genericpath",
    "io",
    "marshal",
    "os",
    "posix",
    "posixpath",
    "site",
    "stat",
    "sys",
    "time",
    "zipimport",
];

/// True when the absolute dotted name `name` is a module that the Python interpreter has loaded
/// before any code of a project runs, or starts with one (`os.path`).
pub fn is_loaded_at_startup(name: &str) -> bool {
    let top = name.split_once('.').map_or(name, |(top, _)| top);
    LOADED_AT_STARTUP.binary_search(&top).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_modules_loaded_at_startup() {
        assert!(LOADED_AT_STARTUP.is_sorted());
        for name in ["os", "os.path", "sys", "io", "zipimport", "_abc"] {
            assert!(is_loaded_at_startup(name), "{name}");
        }
        for name in [
            "",
            ".os",
            "app.os",
            "osx",
            "os_path",
            "subprocess",
            "__main__",
        ] {
            assert!(!is_loaded_at_startup(name), "{name}");
        }
    }
}
