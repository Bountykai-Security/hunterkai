//! TypeScript annotations to [`TypeAnn`].
//!
//! `TypeAnn::name` is the main type as a dotted path in the file's own names, with wrappers
//! removed so the binder can resolve it through imports:
//!
//! | written | name |
//! |---|---|
//! | `Request`, `Request<P, Q>` | `Request` |
//! | `express.Request` | `express.Request` |
//! | `Promise<User>` | `Promise` (a generic keeps its own name) |
//! | `Session \| undefined`, `Session \| null` | `Session` |
//! | `Request & { user: User }` | `Request` (the first named member) |
//! | `NonNullable<T>`, `Readonly<T>`, `Partial<T>`, `Required<T>` | the name of `T` |
//! | `string`, `number` | `string`, `number` |
//! | `User[]` | `Array` |
//! | `A \| B`, object and function types | none |
//!
//! The four unwrapped generics are TypeScript's own utility types, part of the language rather
//! than of any library.

use hunterkai_ir::{Text, TypeAnn};
use hunterkai_parse::Node;

use crate::syntax::{first_named, named_children, text_without_comments};
use crate::text::{TEXT_CAP, normalize_ws};

/// Deepest type nesting looked at for a name.
const MAX_TYPE_DEPTH: u32 = 32;

/// The bounds reading one annotation reached.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TypeCuts {
    /// The type nests deeper than [`MAX_TYPE_DEPTH`]: it has no name.
    pub depth: bool,
    /// Comments past the scan's bound stayed in the text.
    pub text: bool,
}

/// Build a [`TypeAnn`] from a `type_annotation` node (`: T`) or a type node, noting in `cuts`
/// the bounds it reached.
pub(crate) fn type_ann(src: &[u8], node: Node<'_>, cuts: &mut TypeCuts) -> TypeAnn {
    let ty = annotated_type(node);
    TypeAnn {
        text: normalize_ws(
            &text_without_comments(src, ty, TEXT_CAP * 8, &mut cuts.text),
            TEXT_CAP,
        )
        .into(),
        name: type_name(src, ty, 0, cuts).map(Text::from),
        metadata: Vec::new(),
    }
}

/// The type inside an annotation wrapper (`: T`, `?: T`, `-?: T`, `+?: T`).
fn annotated_type(node: Node<'_>) -> Node<'_> {
    match node.kind() {
        "type_annotation"
        | "opting_type_annotation"
        | "omitting_type_annotation"
        | "adding_type_annotation" => first_named(node).unwrap_or(node),
        _ => node,
    }
}

/// Compact dotted text of a type path (`express . Request` -> `express.Request`).
fn path_text(src: &[u8], node: Node<'_>, cuts: &mut TypeCuts) -> Option<String> {
    let text: String = text_without_comments(src, node, TEXT_CAP * 4, &mut cuts.text)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if text.is_empty() || text.len() > TEXT_CAP {
        None
    } else {
        Some(text)
    }
}

fn type_name(src: &[u8], node: Node<'_>, depth: u32, cuts: &mut TypeCuts) -> Option<String> {
    if depth > MAX_TYPE_DEPTH {
        cuts.depth = true;
        return None;
    }
    match node.kind() {
        "type_identifier" | "identifier" | "nested_type_identifier" | "nested_identifier" => {
            path_text(src, node, cuts)
        }
        "predefined_type" => path_text(src, node, cuts),
        "generic_type" => {
            let name = path_text(src, node.child_by_field_name("name")?, cuts)?;
            if matches!(
                name.as_str(),
                "NonNullable" | "Readonly" | "Partial" | "Required"
            ) {
                let args = node.child_by_field_name("type_arguments")?;
                let args = named_children(args);
                if let [only] = args.as_slice() {
                    return type_name(src, *only, depth + 1, cuts);
                }
            }
            Some(name)
        }
        "array_type" => Some("Array".to_string()),
        "readonly_type" | "parenthesized_type" | "flow_maybe_type" | "optional_type" => {
            type_name(src, first_named(node)?, depth + 1, cuts)
        }
        "union_type" => {
            let mut members = Vec::new();
            flatten(node, "union_type", &mut members);
            let kept: Vec<Node<'_>> = members
                .into_iter()
                .filter(|m| !is_nullish(src, *m))
                .collect();
            match kept.as_slice() {
                [only] => type_name(src, *only, depth + 1, cuts),
                _ => None,
            }
        }
        "intersection_type" => {
            let mut members = Vec::new();
            flatten(node, "intersection_type", &mut members);
            members
                .into_iter()
                .find_map(|m| type_name(src, m, depth + 1, cuts))
        }
        _ => None,
    }
}

/// Collect the members of a left-nested union or intersection, iteratively.
fn flatten<'t>(node: Node<'t>, kind: &str, out: &mut Vec<Node<'t>>) {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == kind && out.len() < 256 {
            let kids = named_children(n);
            for k in kids.into_iter().rev() {
                stack.push(k);
            }
        } else {
            out.push(n);
        }
    }
}

/// `null`, `undefined`, `void` and `never` members of a union do not change the main type.
fn is_nullish(src: &[u8], node: Node<'_>) -> bool {
    match node.kind() {
        "literal_type" => {
            first_named(node).is_some_and(|c| matches!(c.kind(), "null" | "undefined"))
        }
        "predefined_type" => matches!(
            hunterkai_parse::text(&node, src).trim(),
            "undefined" | "null" | "void" | "never"
        ),
        "undefined" | "null" => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::Lang;

    /// The annotation of `let x: <ty>;`, which reaches no bound.
    fn ann(ty: &str) -> TypeAnn {
        let (ann, cuts) = ann_with_cuts(ty);
        assert_eq!(cuts, TypeCuts::default(), "{ty}");
        ann
    }

    fn ann_with_cuts(ty: &str) -> (TypeAnn, TypeCuts) {
        let src = format!("let x: {ty};");
        let parsed = hunterkai_parse::parse(Lang::TypeScript, src.as_bytes(), 512).unwrap();
        let root = parsed.root();
        let decl = root.named_child(0).unwrap();
        let declarator = decl.named_child(0).unwrap();
        let t = declarator.child_by_field_name("type").unwrap();
        let mut cuts = TypeCuts::default();
        let ann = type_ann(src.as_bytes(), t, &mut cuts);
        (ann, cuts)
    }

    #[test]
    fn a_type_nested_past_the_bound_has_no_name_and_says_so() {
        let nested = |n: usize| format!("{}Session{}", "Readonly<".repeat(n), ">".repeat(n));
        let depth = MAX_TYPE_DEPTH as usize;
        assert_eq!(ann(&nested(depth)).name.as_deref(), Some("Session"));
        let (deep, cuts) = ann_with_cuts(&nested(depth + 1));
        assert_eq!(deep.name, None);
        assert!(cuts.depth && !cuts.text);
    }

    #[test]
    fn names() {
        let cases = [
            ("Request", Some("Request")),
            ("Request<P, Q>", Some("Request")),
            ("express.Request", Some("express.Request")),
            ("express.Request<{}>", Some("express.Request")),
            ("Promise<User>", Some("Promise")),
            ("Session | undefined", Some("Session")),
            ("null | Session", Some("Session")),
            ("Session | null | undefined", Some("Session")),
            ("Request & { user: User }", Some("Request")),
            ("NonNullable<Session>", Some("Session")),
            ("Readonly<Config>", Some("Config")),
            ("string", Some("string")),
            ("User[]", Some("Array")),
            ("(Db)", Some("Db")),
            ("A | B", None),
            ("{ a: string }", None),
            ("() => void", None),
            ("'a' | 'b'", None),
            ("express /* the module */ .Request", Some("express.Request")),
            ("Session /* or nothing */ | null", Some("Session")),
        ];
        for (ty, want) in cases {
            let got = ann(ty);
            assert_eq!(got.name.as_deref(), want, "{ty}");
        }
        assert_eq!(ann("Request<P,   Q>").text, "Request<P, Q>");
        assert_eq!(ann("Request /* typed */ <P>").text, "Request <P>");
    }
}
