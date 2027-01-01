//! Where a function uses its values.
//!
//! [`Function::each_use`] lists every place the IR records, so an analysis that must not miss a
//! use of a value (does anything else hold this object? does anything change this table?) names
//! the uses it allows and refuses the rest, whatever new ones the IR gets.
//!
//! Three uses of a value lie outside its function, and the caller has to ask for them: a nested
//! function that captures it ([`crate::Capture::outer`]), a module-level name bound to it
//! ([`crate::Binding`]) and a class field that starts with it ([`crate::ClassField::value`]).
//! A parameter's default belongs to the function around it in Python and to the function itself
//! in JavaScript, so it is not listed either.

use crate::{CallId, EntryKey, Function, StoreTarget, StrPart, ValueId, ValueKind};

/// One place that uses a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    /// Value `of` is made from it: it is the base or the key of a read, an entry or a computed
    /// key of a literal, a part of a text, an operand, or one of the values that are merged.
    Part { of: ValueId },
    /// The object that store `store` (an index into [`Function::stores`]) writes into.
    StoredInto { store: u32 },
    /// The computed key that store `store` writes at.
    StoreKey { store: u32 },
    /// The value that store `store` writes.
    Stored { store: u32 },
    /// What call `call` calls.
    Callee { call: CallId },
    /// The object that call `call` calls a method of.
    Receiver { call: CallId },
    /// Argument `index` of call `call`.
    Argument { call: CallId, index: usize },
    /// The function returns or yields it.
    Returned,
    /// The object that a `del` statement removes an attribute or an item from.
    DeletedFrom,
    /// The function uses it in a place with no record of its own ([`Function::also_used`]).
    Elsewhere,
}

impl Function {
    /// Call `visit` for every use the function makes of its own values: the parts of its
    /// values, then its stores, its calls, what it returns, what it deletes from and what it
    /// uses elsewhere.
    pub fn each_use(&self, mut visit: impl FnMut(ValueId, Use)) {
        for (i, v) in self.values.iter().enumerate() {
            let part = Use::Part { of: i as ValueId };
            match &v.kind {
                ValueKind::Phi { inputs } | ValueKind::Select { inputs } => {
                    inputs.iter().for_each(|&x| visit(x, part));
                }
                ValueKind::Op { operands, .. } => operands.iter().for_each(|&x| visit(x, part)),
                ValueKind::Concat { parts } => {
                    for p in parts {
                        if let StrPart::Val { value } = p {
                            visit(*value, part);
                        }
                    }
                }
                ValueKind::Container { entries, .. } => {
                    for e in entries {
                        if let Some(EntryKey::Computed { value }) = &e.key {
                            visit(*value, part);
                        }
                        visit(e.value, part);
                    }
                }
                ValueKind::Index { base, key } => {
                    visit(*base, part);
                    visit(*key, part);
                }
                ValueKind::Field { base, .. } | ValueKind::Unpack { base, .. } => {
                    visit(*base, part);
                }
                ValueKind::Await { value }
                | ValueKind::Spread { value }
                | ValueKind::Checked { value, .. }
                | ValueKind::Iter { iterable: value } => visit(*value, part),
                ValueKind::Param { .. }
                | ValueKind::This
                | ValueKind::Super
                | ValueKind::Const { .. }
                | ValueKind::Global { .. }
                | ValueKind::Capture { .. }
                | ValueKind::Import { .. }
                | ValueKind::Func { .. }
                | ValueKind::Class { .. }
                | ValueKind::Call { .. }
                | ValueKind::Unknown { .. } => {}
            }
        }
        for (i, s) in self.stores.iter().enumerate() {
            let store = i as u32;
            match &s.target {
                StoreTarget::Field { base, .. } => visit(*base, Use::StoredInto { store }),
                StoreTarget::Index { base, key } => {
                    visit(*base, Use::StoredInto { store });
                    visit(*key, Use::StoreKey { store });
                }
                StoreTarget::Global { .. } | StoreTarget::Capture { .. } => {}
            }
            visit(s.value, Use::Stored { store });
        }
        for (i, c) in self.calls.iter().enumerate() {
            let call = i as CallId;
            visit(c.callee, Use::Callee { call });
            if let Some(r) = c.receiver {
                visit(r, Use::Receiver { call });
            }
            for (index, a) in c.args.iter().enumerate() {
                visit(a.value, Use::Argument { call, index });
            }
        }
        for &r in &self.returns {
            visit(r, Use::Returned);
        }
        for &d in &self.deleted_from {
            visit(d, Use::DeletedFrom);
        }
        for &u in &self.also_used {
            visit(u, Use::Elsewhere);
        }
    }
}

#[cfg(test)]
mod tests {
    use hunterkai_core::Span;

    use super::*;
    use crate::{Arg, Call, CallKind, ContainerKind, Entry, OpKind, SpreadKind, Store, Value};

    fn arg(value: ValueId) -> Arg {
        Arg {
            value,
            keyword: None,
            spread: None,
        }
    }

    fn store(target: StoreTarget, value: ValueId) -> Store {
        Store {
            target,
            value,
            augmented: false,
            span: Span::default(),
        }
    }

    /// Every kind of value that is made from others, each from values of its own, so that a use
    /// that is left out shows as a missing number.
    #[test]
    fn every_use_is_listed_once() {
        let entry = |key, value| Entry { key, value };
        let kinds = vec![
            ValueKind::Phi {
                inputs: vec![100, 101],
            },
            ValueKind::Select { inputs: vec![102] },
            ValueKind::Op {
                op: OpKind::Compare,
                operands: vec![103, 104],
            },
            ValueKind::Concat {
                parts: vec![
                    StrPart::Lit { text: "a".into() },
                    StrPart::Val { value: 105 },
                ],
            },
            ValueKind::Container {
                container: ContainerKind::Dict,
                entries: vec![
                    entry(Some(EntryKey::Computed { value: 106 }), 107),
                    entry(Some(EntryKey::Name { name: "k".into() }), 108),
                ],
            },
            ValueKind::Index {
                base: 109,
                key: 110,
            },
            ValueKind::Field {
                base: 111,
                name: "f".into(),
            },
            ValueKind::Unpack {
                base: 112,
                index: 0,
            },
            ValueKind::Await { value: 113 },
            ValueKind::Spread { value: 114 },
            ValueKind::Checked {
                value: 115,
                check: 0,
            },
            ValueKind::Iter { iterable: 116 },
            ValueKind::Call { call: 0 },
            ValueKind::This,
        ];
        let f = Function {
            values: kinds
                .into_iter()
                .map(|kind| Value {
                    kind,
                    span: Span::default().into(),
                })
                .collect(),
            stores: vec![
                store(
                    StoreTarget::Field {
                        base: 117,
                        name: "f".into(),
                    },
                    118,
                ),
                store(
                    StoreTarget::Index {
                        base: 119,
                        key: 120,
                    },
                    121,
                ),
                store(StoreTarget::Global { name: "g".into() }, 122),
                store(StoreTarget::Capture { capture: 0 }, 123),
            ],
            calls: vec![Call {
                callee: 124,
                receiver: Some(125),
                method: Some("m".into()),
                args: vec![
                    arg(126),
                    Arg {
                        value: 127,
                        keyword: None,
                        spread: Some(SpreadKind::Positional),
                    },
                ],
                result: 12,
                kind: CallKind::Plain,
                text: "x.m".into(),
                span: Span::default(),
            }],
            returns: vec![128],
            deleted_from: vec![129].into(),
            also_used: vec![130].into(),
            ..Function::default()
        };
        let mut seen: Vec<(ValueId, Use)> = Vec::new();
        f.each_use(|v, how| seen.push((v, how)));
        let mut values: Vec<ValueId> = seen.iter().map(|(v, _)| *v).collect();
        values.sort_unstable();
        assert_eq!(values, (100..=130).collect::<Vec<_>>());
        for (v, how) in [
            (106, Use::Part { of: 4 }),
            (110, Use::Part { of: 5 }),
            (117, Use::StoredInto { store: 0 }),
            (118, Use::Stored { store: 0 }),
            (120, Use::StoreKey { store: 1 }),
            (123, Use::Stored { store: 3 }),
            (124, Use::Callee { call: 0 }),
            (125, Use::Receiver { call: 0 }),
            (127, Use::Argument { call: 0, index: 1 }),
            (128, Use::Returned),
            (129, Use::DeletedFrom),
            (130, Use::Elsewhere),
        ] {
            assert!(seen.contains(&(v, how)), "{v}: {how:?}");
        }
    }
}
