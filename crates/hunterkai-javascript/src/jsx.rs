//! JSX elements and fragments.
//!
//! An element is a call of kind `Jsx`: the callee is the tag (a string constant for intrinsic
//! elements such as `div`, the component's value otherwise), the first argument is an object
//! of the props (spread props as spread entries, a bare prop as `true`), and the children
//! follow as further arguments. A fragment's tag is the empty string.

use hunterkai_ir::{
    Arg, CallKind, Const, ContainerKind, Entry, EntryKey, SpreadKind, ValueId, ValueKind,
};
use hunterkai_parse::Node;

use crate::lowerer::{FnHint, Lowerer};
use crate::syntax::{field_children, first_named, named_children};
use crate::text::{decode_entities, jsx_text};

impl Lowerer<'_> {
    /// A JSX element. Elements nest deeply, so this function, which recurses through the
    /// children, keeps few locals; the tag and props are lowered by helpers.
    pub(crate) fn lower_jsx(&mut self, node: Node<'_>) -> ValueId {
        let opening = if node.kind() == "jsx_element" {
            node.child_by_field_name("open_tag")
        } else {
            Some(node)
        };
        let (callee, text) = self.jsx_tag(node, opening);
        let props = self.jsx_props(node, opening);
        let mut args = vec![plain(props)];
        if node.kind() == "jsx_element" {
            for child in named_children(node) {
                if let Some(arg) = self.jsx_child(child) {
                    args.push(arg);
                }
            }
        }
        self.new_call(
            callee,
            None,
            None,
            args,
            CallKind::Jsx,
            text,
            hunterkai_parse::span(&node),
        )
    }

    /// The callee (tag) of an element and the call text (`<div>`, `<Foo.Bar>`, `<>`).
    fn jsx_tag(&mut self, node: Node<'_>, opening: Option<Node<'_>>) -> (ValueId, String) {
        let Some(n) = opening.and_then(|o| o.child_by_field_name("name")) else {
            let fragment = self.konst(Const::Str("".into()), node);
            return (fragment, "<>".to_string());
        };
        let tag = self.callee_text(n);
        let callee = match n.kind() {
            "identifier" if is_intrinsic(&tag) => self.konst(Const::Str(tag.as_str().into()), n),
            "jsx_namespace_name" => {
                let compact: String = tag.chars().filter(|c| !c.is_whitespace()).collect();
                self.konst(Const::Str(compact.into()), n)
            }
            _ => self.expr(n),
        };
        (callee, format!("<{tag}>"))
    }

    /// The props object.
    fn jsx_props(&mut self, node: Node<'_>, opening: Option<Node<'_>>) -> ValueId {
        let mut entries = Vec::new();
        if let Some(open) = opening {
            for attr in field_children(open, "attribute") {
                if self.is_cut(attr) {
                    continue;
                }
                match attr.kind() {
                    "jsx_attribute" => {
                        let kids = named_children(attr);
                        let Some(name) = kids.first() else {
                            continue;
                        };
                        let key: String = self
                            .text(*name)
                            .chars()
                            .filter(|c| !c.is_whitespace())
                            .collect();
                        let value = match kids.get(1) {
                            Some(v) => self.jsx_attribute_value(*v, &key),
                            None => self.konst(Const::Bool(true), attr),
                        };
                        entries.push(Entry {
                            key: Some(EntryKey::Name { name: key.into() }),
                            value,
                        });
                    }
                    "jsx_expression" => {
                        // `{...props}`
                        let inner = first_named(attr);
                        let target = match inner {
                            Some(i) if i.kind() == "spread_element" => first_named(i),
                            other => other,
                        };
                        if let Some(t) = target {
                            let v = self.expr(t);
                            entries.push(Entry {
                                key: Some(EntryKey::Spread),
                                value: v,
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
        self.val(
            ValueKind::Container {
                container: ContainerKind::Object,
                entries,
            },
            opening.unwrap_or(node),
        )
    }

    /// One child of an element: text, a character reference, an expression container, a
    /// spread or a nested element. Whitespace-only text contributes nothing.
    fn jsx_child(&mut self, child: Node<'_>) -> Option<Arg> {
        if self.is_cut(child) {
            return None;
        }
        match child.kind() {
            "jsx_opening_element" | "jsx_closing_element" => None,
            "jsx_text" => {
                let raw = self.text(child);
                let t = jsx_text(&raw)?;
                let t = self.literal_text(t);
                Some(plain(self.konst(Const::Str(t.into()), child)))
            }
            "html_character_reference" => {
                let raw = self.text(child);
                Some(plain(
                    self.konst(Const::Str(decode_entities(&raw).into()), child),
                ))
            }
            "jsx_expression" => {
                let inner = first_named(child)?;
                if inner.kind() == "spread_element" {
                    let v = match first_named(inner) {
                        Some(e) => self.expr(e),
                        None => self.undefined(inner),
                    };
                    let s = self.val(ValueKind::Spread { value: v }, inner);
                    Some(Arg {
                        value: s,
                        keyword: None,
                        spread: Some(SpreadKind::Positional),
                    })
                } else {
                    Some(plain(self.expr(inner)))
                }
            }
            _ => Some(plain(self.expr(child))),
        }
    }

    /// The value of a JSX attribute: a string (with character references decoded, no
    /// backslash escapes), an expression container or an element. A function passed as a prop
    /// is named after it (`onClick`).
    fn jsx_attribute_value(&mut self, v: Node<'_>, prop: &str) -> ValueId {
        match v.kind() {
            "string" => {
                let raw = self.text(v);
                let body = raw.get(1..raw.len().saturating_sub(1).max(1)).unwrap_or("");
                let s = self.literal_text(decode_entities(body));
                self.konst(Const::Str(s.into()), v)
            }
            "jsx_expression" => match first_named(v) {
                Some(e) => self.expr_hinted(e, FnHint::named(prop)),
                None => self.undefined(v),
            },
            _ => self.expr(v),
        }
    }
}

fn plain(value: ValueId) -> Arg {
    Arg {
        value,
        keyword: None,
        spread: None,
    }
}

/// Lower-case tags (and custom elements with a dash) are intrinsic elements, not components.
fn is_intrinsic(tag: &str) -> bool {
    tag.starts_with(|c: char| c.is_ascii_lowercase()) || tag.contains('-')
}
