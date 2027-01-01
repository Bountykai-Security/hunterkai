//! Module names derived from repository paths, and relative-import resolution.

use hunterkai_ir::interpreter::is_loaded_at_startup;

/// The dotted module name of a repository-relative Python path.
///
/// `pkg/sub/mod.py` gives `pkg.sub.mod` and `pkg/__init__.py` gives `pkg`. The name is derived
/// from the path as given (relative to the repository root); the binder maps import roots such
/// as `src/` later. Empty and `.` components are dropped, and the `.py`, `.pyw` and `.pyi`
/// extensions are removed (any case). A backslash is a letter of a file name, as it is on Linux
/// and macOS; the paths of a scan on Windows have none. A root `__init__.py` gives the empty name.
pub fn module_name_for(path: &str) -> String {
    let mut parts: Vec<&str> = path
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if let Some(last) = parts.pop() {
        let stem = strip_py_extension(last);
        if stem != "__init__" {
            parts.push(stem);
        }
    }
    parts.join(".")
}

/// True when the path is a package's `__init__` file.
pub(crate) fn is_package_init(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    strip_py_extension(file) == "__init__"
}

fn strip_py_extension(file: &str) -> &str {
    for ext in [".py", ".pyw", ".pyi"] {
        if file.len() > ext.len() {
            let split = file.len() - ext.len();
            if file.is_char_boundary(split) && file[split..].eq_ignore_ascii_case(ext) {
                return &file[..split];
            }
        }
    }
    file
}

/// Resolve a relative import (`dots` leading dots, then the optional dotted `rest`) against the
/// importing module. A package's `__init__` file is its own package; any other module's package
/// is its parent. Dots that climb above the repository root are kept as leading dots. A relative
/// import never names one of the modules the interpreter has loaded already
/// ([`hunterkai_ir::interpreter`]), so a result that reads like one keeps one leading dot (`.io`).
pub(crate) fn resolve_relative(
    module_name: &str,
    is_package: bool,
    dots: usize,
    rest: Option<&str>,
) -> String {
    let mut base: Vec<&str> = if module_name.is_empty() {
        Vec::new()
    } else {
        module_name.split('.').collect()
    };
    let mut excess = 0usize;
    if !is_package {
        // A module's package is its parent; a root module's package is the root itself.
        base.pop();
    }
    for _ in 1..dots.max(1) {
        if base.pop().is_none() {
            excess += 1;
        }
    }
    let mut out = ".".repeat(excess);
    out.push_str(&base.join("."));
    if let Some(rest) = rest.filter(|r| !r.is_empty()) {
        if !base.is_empty() {
            out.push('.');
        }
        out.push_str(rest);
    }
    if is_loaded_at_startup(&out) {
        out.insert(0, '.');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_names() {
        assert_eq!(module_name_for("pkg/sub/mod.py"), "pkg.sub.mod");
        assert_eq!(module_name_for("pkg/__init__.py"), "pkg");
        assert_eq!(module_name_for("mod.py"), "mod");
        assert_eq!(module_name_for("__init__.py"), "");
        assert_eq!(module_name_for("pkg\\mod.py"), "pkg\\mod");
        assert_eq!(module_name_for("./pkg//a.PY"), "pkg.a");
        assert_eq!(module_name_for("app/main.pyw"), "app.main");
        assert_eq!(module_name_for("pkg/__main__.py"), "pkg.__main__");
        assert_eq!(module_name_for("bin/tool"), "bin.tool");
        assert_eq!(module_name_for(""), "");
        assert_eq!(module_name_for(".py"), ".py");
        assert_eq!(
            module_name_for("caf\u{e9}/m\u{f6}d.py"),
            "caf\u{e9}.m\u{f6}d"
        );
    }

    #[test]
    fn package_inits() {
        assert!(is_package_init("pkg/__init__.py"));
        assert!(is_package_init("__init__.py"));
        assert!(!is_package_init("pkg/init.py"));
        assert!(!is_package_init("pkg/__init__/x.py"));
        assert!(!is_package_init("pkg\\__init__.py"));
    }

    #[test]
    fn relative_imports() {
        // from .x import y in pkg/a.py
        assert_eq!(resolve_relative("pkg.a", false, 1, Some("x")), "pkg.x");
        // from .x import y in pkg/__init__.py
        assert_eq!(resolve_relative("pkg", true, 1, Some("x")), "pkg.x");
        // from . import y in pkg/a.py
        assert_eq!(resolve_relative("pkg.a", false, 1, None), "pkg");
        // from ..z import w in pkg/sub/a.py
        assert_eq!(resolve_relative("pkg.sub.a", false, 2, Some("z")), "pkg.z");
        // from .. import w in pkg/sub/__init__.py
        assert_eq!(resolve_relative("pkg.sub", true, 2, None), "pkg");
        // from .x import y in a root module
        assert_eq!(resolve_relative("a", false, 1, Some("x")), "x");
        // too many dots: the excess stays visible
        assert_eq!(resolve_relative("a", false, 3, Some("x")), "..x");
        assert_eq!(resolve_relative("pkg.a", false, 3, None), ".");
        assert_eq!(resolve_relative("", true, 1, Some("x.y")), "x.y");
        // not the module of that name that the interpreter has loaded
        assert_eq!(resolve_relative("a", false, 1, Some("io")), ".io");
        assert_eq!(resolve_relative("io.a", false, 1, Some("x")), ".io.x");
        assert_eq!(resolve_relative("io.a", false, 1, None), ".io");
        assert_eq!(resolve_relative("pkg.a", false, 1, Some("io")), "pkg.io");
    }
}
