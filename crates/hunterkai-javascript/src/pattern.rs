//! Destructuring patterns in declarations, parameters, assignments, loops and `catch`.
//!
//! A destructured name is bound to a value derived from the destructured value: `Field` for
//! object properties (`Index` for computed keys), `Unpack` for array elements, a `Select` of
//! that and the default for `= default`, and for `...rest` an object literal spreading the
//! value, or for an array the part of it the rest takes: a literal spreading the value when
//! the rest is the first element, otherwise a subscript of the value whose key is an array of
//! the rest's start (`[a, ...rest] = xs` reads `xs` from position 1, so `rest[0]` is never
//! `xs[0]`). In assignments, member targets (`[this.a] = xs`) become stores.

use hunterkai_ir::{Const, ContainerKind, Entry, EntryKey, ValueId, ValueKind};
use hunterkai_parse::Node;

use crate::expr::MemberKey;
use crate::lowerer::{Bind, FnHint, Lowerer};
use crate::syntax::{all_children, first_named, named_children};

impl Lowerer<'_> {
    /// Bind every name of `pattern` to the parts of `value`.
    pub(crate) fn bind_pattern(&mut self, pattern: Node<'_>, value: ValueId, how: Bind) {
        if self.exhausted || self.is_cut(pattern) {
            return;
        }
        if !self.enter(pattern) {
            return;
        }
        self.bind_pattern_inner(pattern, value, how);
        self.leave();
    }

    fn bind_pattern_inner(&mut self, pattern: Node<'_>, value: ValueId, how: Bind) {
        let span = hunterkai_parse::span(&pattern);
        match pattern.kind() {
            "identifier" | "shorthand_property_identifier_pattern" => {
                let name = self.text(pattern);
                self.bind_name(&name, value, how, span);
            }
            "object_pattern" => {
                for child in named_children(pattern) {
                    self.bind_object_entry(child, value, how);
                }
            }
            "array_pattern" => {
                let mut index: u32 = 0;
                for child in all_children(pattern) {
                    if !child.is_named() {
                        if child.kind() == "," {
                            index = index.saturating_add(1);
                        }
                        continue;
                    }
                    if crate::syntax::is_comment(&child) || self.is_cut(child) {
                        continue;
                    }
                    if child.kind() == "rest_pattern" {
                        let rest = self.array_rest(value, index, child);
                        if let Some(inner) = first_named(child) {
                            self.bind_pattern(inner, rest, how);
                        }
                        continue;
                    }
                    let element = self.val(ValueKind::Unpack { base: value, index }, child);
                    self.bind_pattern(child, element, how);
                }
            }
            "assignment_pattern" => {
                let local = match pattern.child_by_field_name("right") {
                    Some(r) => self.with_default(value, r, pattern),
                    None => value,
                };
                if let Some(left) = pattern.child_by_field_name("left") {
                    self.bind_pattern(left, local, how);
                }
            }
            "rest_pattern" => {
                if let Some(inner) = first_named(pattern) {
                    self.bind_pattern(inner, value, how);
                }
            }
            "member_expression" | "subscript_expression" if how == Bind::Assign => {
                let (base, key) = self.member_parts(pattern);
                self.store_member(base, key, value, false, span);
            }
            "parenthesized_expression"
            | "non_null_expression"
            | "as_expression"
            | "satisfies_expression" => {
                if let Some(inner) = crate::syntax::transparent_inner(pattern) {
                    self.bind_pattern(inner, value, how);
                }
            }
            "undefined" => {}
            _ => {}
        }
    }

    /// One entry of an object pattern.
    fn bind_object_entry(&mut self, child: Node<'_>, value: ValueId, how: Bind) {
        if self.is_cut(child) {
            return;
        }
        match child.kind() {
            "shorthand_property_identifier_pattern" => {
                let name = self.text(child);
                let field = self.val(
                    ValueKind::Field {
                        base: value,
                        name: name.as_str().into(),
                    },
                    child,
                );
                self.bind_name(&name, field, how, hunterkai_parse::span(&child));
            }
            "pair_pattern" => {
                let Some(target) = child.child_by_field_name("value") else {
                    return;
                };
                let key = match child.child_by_field_name("key") {
                    Some(k) => self.property_key(k),
                    None => EntryKey::Name { name: "".into() },
                };
                let key_node = child.child_by_field_name("key").unwrap_or(child);
                let part = match key {
                    EntryKey::Name { name } => {
                        self.read_member(value, MemberKey::Name(name.to_string()), key_node)
                    }
                    EntryKey::Computed { value: k } => {
                        self.read_member(value, MemberKey::Dynamic(k), key_node)
                    }
                    EntryKey::Spread => value,
                };
                self.bind_pattern(target, part, how);
            }
            "object_assignment_pattern" => {
                let Some(left) = child.child_by_field_name("left") else {
                    return;
                };
                let part = if left.kind() == "shorthand_property_identifier_pattern" {
                    let name = self.text(left);
                    self.val(
                        ValueKind::Field {
                            base: value,
                            name: name.into(),
                        },
                        left,
                    )
                } else {
                    value
                };
                let local = match child.child_by_field_name("right") {
                    Some(r) => self.with_default(part, r, child),
                    None => part,
                };
                self.bind_pattern(left, local, how);
            }
            "rest_pattern" => {
                let rest = self.rest_value(value, ContainerKind::Object, child);
                if let Some(inner) = first_named(child) {
                    self.bind_pattern(inner, rest, how);
                }
            }
            _ => {}
        }
    }

    /// `part = default`: the part or the default.
    fn with_default(&mut self, part: ValueId, default: Node<'_>, node: Node<'_>) -> ValueId {
        let hint = match node.child_by_field_name("left") {
            Some(l)
                if matches!(
                    l.kind(),
                    "identifier" | "shorthand_property_identifier_pattern"
                ) =>
            {
                FnHint::named(&self.text(l))
            }
            _ => FnHint::default(),
        };
        let d = self.expr_hinted(default, hint);
        self.val(
            ValueKind::Select {
                inputs: vec![part, d],
            },
            node,
        )
    }

    /// `...rest` of an array pattern after `start` elements: the whole value spread into an
    /// array when nothing comes before it, otherwise the part of the value from `start` on, a
    /// subscript whose key is the array `[start]` (positions in it are not those of the value).
    fn array_rest(&mut self, value: ValueId, start: u32, node: Node<'_>) -> ValueId {
        if start == 0 {
            return self.rest_value(value, ContainerKind::Array, node);
        }
        let from = self.konst(Const::Num(start.to_string().into()), node);
        let key = self.val(
            ValueKind::Container {
                container: ContainerKind::Array,
                entries: vec![Entry {
                    key: None,
                    value: from,
                }],
            },
            node,
        );
        self.val(ValueKind::Index { base: value, key }, node)
    }

    /// `...rest`: a literal spreading the destructured value.
    fn rest_value(&mut self, value: ValueId, container: ContainerKind, node: Node<'_>) -> ValueId {
        self.val(
            ValueKind::Container {
                container,
                entries: vec![Entry {
                    key: Some(EntryKey::Spread),
                    value,
                }],
            },
            node,
        )
    }
}
