//! Developer tool: print the lowered IR of a JavaScript, TypeScript, TSX, Vue or Svelte file.
//!
//! ```text
//! cargo run -p hunterkai-javascript --example dump -- [--tree] [--max-depth N] <file>...
//! ```
//!
//! `--tree` prints the tree-sitter syntax tree instead (every node, with field names and the
//! text of leaves), which helps when adding a lowering rule. The tool only reads the files.

use std::process::ExitCode;

use hunterkai_core::FileKind;
use hunterkai_parse::Node;

fn main() -> ExitCode {
    let mut tree = false;
    let mut max_depth = 512u32;
    let mut files = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--tree" => tree = true,
            "--max-depth" => match args.next().and_then(|d| d.parse().ok()) {
                Some(d) => max_depth = d,
                None => {
                    eprintln!("--max-depth needs a number");
                    return ExitCode::FAILURE;
                }
            },
            _ => files.push(a),
        }
    }
    if files.is_empty() {
        eprintln!("usage: dump [--tree] [--max-depth N] <file>...");
        return ExitCode::FAILURE;
    }
    for path in files {
        let source = match std::fs::read(&path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{path}: {e}");
                return ExitCode::FAILURE;
            }
        };
        let rel = path.replace('\\', "/");
        let kind = FileKind::from_path(&rel);
        let units = match hunterkai_parse::parse_file(kind, &source, max_depth) {
            Ok(u) => u,
            Err(e) => {
                eprintln!("{path}: {e}");
                return ExitCode::FAILURE;
            }
        };
        if tree {
            for unit in &units {
                let mut out = String::new();
                print_tree(unit.root(), &source, &mut out);
                print!("{out}");
            }
        } else {
            let module = hunterkai_javascript::lower(&units, &source, &rel);
            print!("{}", hunterkai_ir::display::dump(&module));
        }
    }
    ExitCode::SUCCESS
}

/// Iterative pre-order print of every node (named and anonymous) with its field name.
fn print_tree(root: Node<'_>, source: &[u8], out: &mut String) {
    use std::fmt::Write;
    let mut cursor = root.walk();
    let mut depth = 0usize;
    loop {
        let node = cursor.node();
        let field = cursor
            .field_name()
            .map(|f| format!("{f}: "))
            .unwrap_or_default();
        let kind = if node.is_named() {
            node.kind().to_string()
        } else {
            format!("{:?}", node.kind())
        };
        let leaf = if node.child_count() == 0 && node.is_named() {
            format!(" {:?}", hunterkai_parse::text(&node, source))
        } else {
            String::new()
        };
        let flags = match (node.is_error(), node.is_missing()) {
            (true, _) => " [ERROR]",
            (_, true) => " [MISSING]",
            _ => "",
        };
        let p = node.start_position();
        let _ = writeln!(
            out,
            "{:indent$}{field}{kind}{flags} @{}:{}{leaf}",
            "",
            p.row + 1,
            p.column + 1,
            indent = depth * 2
        );
        if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return;
            }
            depth = depth.saturating_sub(1);
        }
    }
}
