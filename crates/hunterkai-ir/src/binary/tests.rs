use super::*;

/// A small generator of the same numbers on every run.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A number below `n` (0 when there is none).
    fn below(&mut self, n: usize) -> u32 {
        (self.next() % (n.max(1) as u64)) as u32
    }

    fn flip(&mut self) -> bool {
        self.next() & 8 == 0
    }

    fn some<T>(&mut self, make: impl FnOnce(&mut Numbers) -> T) -> Option<T> {
        self.flip().then(|| make(self))
    }

    fn list<T, L: FromIterator<T>>(
        &mut self,
        most: usize,
        mut make: impl FnMut(&mut Numbers) -> T,
    ) -> L {
        (0..self.below(most + 1)).map(|_| make(self)).collect()
    }

    fn text(&mut self) -> Text {
        const TEXTS: [&str; 8] = [
            "",
            "a",
            "name",
            "request",
            "λ名",
            "\u{1f512}",
            "\0\"\\\n",
            "x.y",
        ];
        match self.below(10) as usize {
            n if n < TEXTS.len() => TEXTS[n].into(),
            8 => format!("t{}", self.below(1_000)).into(),
            _ => "long ".repeat(self.below(60) as usize).into(),
        }
    }

    fn span(&mut self) -> Span {
        let (start_byte, start_line, start_col) =
            (self.below(9_000), self.below(300), self.below(90));
        let on_one_line = self.flip();
        let length = self.below(500);
        match self.below(12) {
            0 => Span::default(),
            1 => Span {
                start_byte: u32::MAX,
                end_byte: 0,
                start_line: u32::MAX,
                start_col: u32::MAX,
                end_line: 0,
                end_col: u32::MAX,
            },
            _ => Span {
                start_byte,
                end_byte: start_byte + length,
                start_line,
                start_col,
                end_line: start_line + if on_one_line { 0 } else { 1 + self.below(40) },
                end_col: if on_one_line {
                    start_col + length
                } else {
                    self.below(80)
                },
            },
        }
    }

    fn annotation(&mut self) -> TypeAnn {
        TypeAnn {
            text: self.text(),
            name: self.some(Numbers::text),
            metadata: self.list(2, Numbers::text),
        }
    }

    fn formula(&mut self, values: usize, depth: u32) -> Formula {
        const OPS: [CompareOp; 10] = [
            CompareOp::Eq,
            CompareOp::NotEq,
            CompareOp::Less,
            CompareOp::LessEq,
            CompareOp::Greater,
            CompareOp::GreaterEq,
            CompareOp::In,
            CompareOp::NotIn,
            CompareOp::Is,
            CompareOp::IsNot,
        ];
        match self.below(if depth == 0 { 2 } else { 5 }) {
            0 => Formula::Atom {
                value: self.below(values),
            },
            1 => Formula::Compare {
                op: OPS[self.below(OPS.len()) as usize],
                value: self.below(values),
            },
            2 => Formula::And {
                parts: self.list(3, |n| n.formula(values, depth - 1)),
            },
            3 => Formula::Or {
                parts: self.list(3, |n| n.formula(values, depth - 1)),
            },
            _ => Formula::Not {
                part: Box::new(self.formula(values, depth - 1)),
            },
        }
    }

    fn constant(&mut self) -> Const {
        match self.below(8) {
            0 => Const::Str(self.text()),
            1 => Const::Num(self.text()),
            2 => Const::Bool(true),
            3 => Const::Bool(false),
            4 => Const::Null,
            5 => Const::Undefined,
            6 => Const::Bytes(self.text()),
            _ => Const::Regex(Box::new(Regex {
                pattern: self.text(),
                flags: self.text(),
            })),
        }
    }
}

/// How many of each thing a generated module holds.
const IMPORTS: usize = 6;
const CLASSES: usize = 3;
const FUNCTIONS: usize = 5;
const VALUES: usize = 60;
const CALLS: usize = 6;
const STORES: usize = 4;
const OTHERS: usize = 5;

fn value_kind(n: &mut Numbers, variant: u32) -> ValueKind {
    const OPS: [OpKind; 3] = [OpKind::Arith, OpKind::Compare, OpKind::Unary];
    const CONTAINERS: [ContainerKind; 6] = [
        ContainerKind::List,
        ContainerKind::Tuple,
        ContainerKind::Set,
        ContainerKind::Dict,
        ContainerKind::Object,
        ContainerKind::Array,
    ];
    match variant {
        0 => ValueKind::Param {
            param: n.below(OTHERS),
        },
        1 => ValueKind::This,
        2 => ValueKind::Super,
        3 => ValueKind::Const {
            value: n.constant(),
        },
        4 => ValueKind::Global { name: n.text() },
        5 => ValueKind::Capture {
            capture: n.below(OTHERS),
        },
        6 => ValueKind::Import {
            import: n.below(IMPORTS),
        },
        7 => ValueKind::Func {
            func: n.below(FUNCTIONS),
        },
        8 => ValueKind::Class {
            class: n.below(CLASSES),
        },
        9 => ValueKind::Phi {
            inputs: n.list(4, |n| n.below(VALUES)),
        },
        10 => ValueKind::Concat {
            parts: n.list(4, |n| {
                if n.flip() {
                    StrPart::Lit { text: n.text() }
                } else {
                    StrPart::Val {
                        value: n.below(VALUES),
                    }
                }
            }),
        },
        11 => ValueKind::Call {
            call: n.below(CALLS),
        },
        12 => ValueKind::Field {
            base: n.below(VALUES),
            name: n.text(),
        },
        13 => ValueKind::Index {
            base: n.below(VALUES),
            key: n.below(VALUES),
        },
        14 => ValueKind::Container {
            container: CONTAINERS[n.below(CONTAINERS.len()) as usize],
            entries: n.list(4, |n| Entry {
                key: match n.below(4) {
                    0 => None,
                    1 => Some(EntryKey::Name { name: n.text() }),
                    2 => Some(EntryKey::Computed {
                        value: n.below(VALUES),
                    }),
                    _ => Some(EntryKey::Spread),
                },
                value: n.below(VALUES),
            }),
        },
        15 => ValueKind::Op {
            op: OPS[n.below(OPS.len()) as usize],
            operands: n.list(3, |n| n.below(VALUES)),
        },
        16 => ValueKind::Select {
            inputs: n.list(3, |n| n.below(VALUES)),
        },
        17 => ValueKind::Await {
            value: n.below(VALUES),
        },
        18 => ValueKind::Iter {
            iterable: n.below(VALUES),
        },
        19 => ValueKind::Unpack {
            base: n.below(VALUES),
            index: n.below(9),
        },
        20 => ValueKind::Spread {
            value: n.below(VALUES),
        },
        21 => ValueKind::Checked {
            value: n.below(VALUES),
            check: n.below(OTHERS),
        },
        _ => ValueKind::Unknown { what: n.text() },
    }
}

/// The number of variants [`value_kind`] writes: every one of [`ValueKind`].
const KINDS: u32 = 23;

fn decorator(n: &mut Numbers) -> Decorator {
    Decorator {
        value: n.below(VALUES),
        call: n.some(|n| n.below(CALLS)),
        text: n.text(),
        span: n.span(),
    }
}

fn exactly<T, L: FromIterator<T>>(
    n: &mut Numbers,
    count: usize,
    mut make: impl FnMut(&mut Numbers) -> T,
) -> L {
    (0..count).map(|_| make(n)).collect()
}

fn touched(n: &mut Numbers) -> TouchedFields {
    TouchedFields {
        names: n.list(2, |n| n.text().into()),
        any: n.flip(),
    }
}

fn function(n: &mut Numbers, id: usize) -> Function {
    const KINDS_OF_FUNCTION: [FunctionKind; 11] = [
        FunctionKind::Module,
        FunctionKind::Function,
        FunctionKind::Method,
        FunctionKind::StaticMethod,
        FunctionKind::ClassMethod,
        FunctionKind::Constructor,
        FunctionKind::Getter,
        FunctionKind::Setter,
        FunctionKind::Lambda,
        FunctionKind::Arrow,
        FunctionKind::ClassBody,
    ];
    const PARAMS: [ParamKind; 5] = [
        ParamKind::Positional,
        ParamKind::KeywordOnly,
        ParamKind::VarArgs,
        ParamKind::KwArgs,
        ParamKind::Receiver,
    ];
    const CALL_KINDS: [CallKind; 5] = [
        CallKind::Plain,
        CallKind::New,
        CallKind::TaggedTemplate,
        CallKind::Jsx,
        CallKind::Decorator,
    ];
    let nested = id > 0;
    let mut kinds = 0;
    Function {
        name: n.text(),
        qualname: n.text(),
        kind: KINDS_OF_FUNCTION[n.below(KINDS_OF_FUNCTION.len()) as usize],
        class: n.some(|n| n.below(CLASSES)),
        parent: nested.then(|| n.below(id)),
        def_value: n.some(|n| n.below(VALUES)).filter(|_| nested),
        params: exactly(n, OTHERS, |n| Param {
            name: n.text(),
            index: n.below(9),
            kind: PARAMS[n.below(PARAMS.len()) as usize],
            value: n.below(VALUES),
            default: n.some(|n| n.below(VALUES)),
            annotation: n.some(|n| n.annotation().into()),
            span: n.span(),
        }),
        decorators: if nested {
            n.list(2, decorator)
        } else {
            RareList::default()
        },
        values: exactly(n, VALUES, |n| {
            let kind = value_kind(n, kinds % KINDS);
            kinds += 1;
            Value {
                kind,
                span: n.span().into(),
            }
        }),
        sums: n.list(3, |n| n.below(VALUES)),
        answers: n.list(3, |n| n.below(VALUES)),
        optional: n.list(3, |n| n.below(VALUES)),
        calls: exactly(n, CALLS, |n| Call {
            callee: n.below(VALUES),
            receiver: n.some(|n| n.below(VALUES)),
            method: n.some(Numbers::text),
            args: n.list(4, |n| Arg {
                value: n.below(VALUES),
                keyword: n.some(Numbers::text),
                spread: n.some(|n| {
                    if n.flip() {
                        SpreadKind::Positional
                    } else {
                        SpreadKind::Keyword
                    }
                }),
            }),
            result: n.below(VALUES),
            kind: CALL_KINDS[n.below(CALL_KINDS.len()) as usize],
            text: n.text(),
            span: n.span(),
        }),
        stores: exactly(n, STORES, |n| Store {
            target: match n.below(4) {
                0 => StoreTarget::Field {
                    base: n.below(VALUES),
                    name: n.text(),
                },
                1 => StoreTarget::Index {
                    base: n.below(VALUES),
                    key: n.below(VALUES),
                },
                2 => StoreTarget::Global { name: n.text() },
                _ => StoreTarget::Capture {
                    capture: n.below(OTHERS),
                },
            },
            value: n.below(VALUES),
            augmented: n.flip(),
            span: n.span(),
        }),
        returns: n.list(3, |n| n.below(VALUES)),
        may_return_nothing: n.flip(),
        captures: exactly(n, OTHERS, |n| Capture {
            name: n.text(),
            outer: n.some(|n| (n.below(FUNCTIONS), n.below(VALUES))),
            is_set_once: n.flip(),
        }),
        return_annotation: n.some(|n| n.annotation().into()),
        is_async: n.flip(),
        is_generator: n.flip(),
        span: n.span(),
        param_decorators: if nested {
            n.list(2, |n| ParamDecorator {
                param: n.below(OTHERS),
                decorator: decorator(n),
            })
        } else {
            RareList::default()
        },
        var_annotations: n.list(2, |n| VarAnnotation {
            name: n.text(),
            value: n.below(VALUES),
            annotation: n.annotation(),
            span: n.span(),
        }),
        type_aliases: n.list(2, |n| TypeAlias {
            name: n.text(),
            value: n.below(VALUES),
            annotation: n.annotation(),
            span: n.span(),
        }),
        converting: n.list(3, |n| n.below(VALUES)),
        conditional: n.list(3, |n| {
            let end = n.below(VALUES);
            (n.below(end as usize), end)
        }),
        checks: exactly(n, OTHERS, |n| Check {
            formula: n.formula(VALUES, 4),
            span: n.span(),
        }),
        deleted_from: n.list(3, |n| n.below(VALUES)),
        also_used: n.list(3, |n| n.below(VALUES)),
        joined: n.list(2, |n| JoinedItems {
            value: n.below(VALUES),
            separator: n.text(),
        }),
        field_stores: FieldStores {
            keeps_receiver: n.some(|n| n.list(2, |n| n.text().into())),
            base_calls: n.below(3),
            before_base: touched(n),
            super_of_another: n.flip(),
            objects: n.list(2, |n| ReplacedFields {
                object: n.below(VALUES),
                stores: n.list(2, |n| ReplacedStore {
                    store: n.below(STORES),
                    reads: n.list(2, |n| n.below(VALUES)),
                }),
                touched: touched(n),
            }),
            cut: n.flip(),
        },
    }
}

/// A module that holds something of every type.
fn module(seed: u64) -> Module {
    const LANGS: [Lang; 4] = [Lang::Python, Lang::JavaScript, Lang::TypeScript, Lang::Tsx];
    const IMPORT_KINDS: [ImportKind; 6] = [
        ImportKind::Module,
        ImportKind::Member,
        ImportKind::Default,
        ImportKind::Namespace,
        ImportKind::Star,
        ImportKind::Require,
    ];
    let mut numbers = Numbers(seed | 1);
    let n = &mut numbers;
    let mut import_kinds = IMPORT_KINDS.into_iter().cycle();
    Module {
        path: n.text().into(),
        lang: n.some(|n| LANGS[n.below(LANGS.len()) as usize]),
        module_name: n.text().into(),
        imports: exactly(n, IMPORTS, |n| Import {
            local: n.text(),
            module: n.text(),
            member: n.some(Numbers::text),
            kind: import_kinds.next().unwrap_or(ImportKind::Star),
            func: n.below(FUNCTIONS),
            span: n.span(),
        }),
        exports: n.list(6, |n| Export {
            name: n.text(),
            target: match n.below(3) {
                0 => ExportTarget::Local { name: n.text() },
                1 => ExportTarget::Value {
                    value: n.below(VALUES),
                },
                _ => ExportTarget::ReExport {
                    module: n.text(),
                    member: n.some(Numbers::text),
                },
            },
            span: n.span(),
        }),
        bindings: n.list(8, |n| Binding {
            name: n.text(),
            target: match n.below(4) {
                0 => BindingTarget::Function {
                    func: n.below(FUNCTIONS),
                },
                1 => BindingTarget::Class {
                    class: n.below(CLASSES),
                },
                2 => BindingTarget::Value {
                    value: n.below(VALUES),
                },
                _ => BindingTarget::Import {
                    import: n.below(IMPORTS),
                },
            },
            span: n.span(),
        }),
        classes: exactly(n, CLASSES, |n| Class {
            name: n.text(),
            qualname: n.text(),
            def_func: n.below(FUNCTIONS),
            bases: n.list(3, |n| n.below(VALUES)),
            methods: n.list(3, |n| n.below(FUNCTIONS)),
            decorators: n.list(2, decorator),
            fields: n.list(3, |n| ClassField {
                name: n.text(),
                value: n.some(|n| (n.below(FUNCTIONS), n.below(VALUES))),
                is_static: n.flip(),
                annotation: n.some(Numbers::annotation),
                span: n.span(),
            }),
            span: n.span(),
            changes_attributes: n.flip(),
        }),
        functions: (0..FUNCTIONS).map(|id| function(n, id)).collect(),
        partial_ranges: n.list(3, |n| ByteRange {
            start: n.below(100),
            end: n.below(100_000),
        }),
        unsupported: n.list(3, |n| Unsupported {
            kind: n.text(),
            span: n.span(),
        }),
        dynamic_imports: n.list(3, |n| DynamicImport {
            func: n.below(FUNCTIONS),
            specifier: n.below(VALUES),
            span: n.span(),
        }),
        bound_hits: LoweringBound::ALL
            .iter()
            .filter_map(|&bound| n.some(|n| (bound, n.next())))
            .collect(),
        respelled_names: n.flip(),
        type_only_imports: n.list(3, |n| n.below(IMPORTS)),
        type_only_exports: n.list(3, |n| n.below(4)),
    }
}

#[test]
fn every_type_comes_back_as_it_was() {
    assert_eq!(decode(&encode(&Module::default())), Ok(Module::default()));
    for seed in 1..200 {
        let m = module(seed * 7_919);
        let bytes = encode(&m);
        assert_eq!(decode(&bytes).as_ref(), Ok(&m), "seed {seed}");
        // The same module gives the same bytes, and they are far fewer than those of its JSON.
        assert_eq!(encode(&m), bytes);
        let json = serde_json::to_vec(&m).expect("serialise");
        assert!(bytes.len() * 4 < json.len());
        assert_eq!(serde_json::from_slice::<Module>(&json).expect("read"), m);
    }
}

#[test]
fn a_decoded_module_has_no_spare_room() {
    let m = decode(&encode(&module(11))).expect("decode");
    assert_eq!(m.functions.capacity(), m.functions.len());
    for f in &m.functions {
        assert_eq!(f.values.capacity(), f.values.len());
        assert_eq!(f.calls.capacity(), f.calls.len());
        for c in &f.calls {
            assert_eq!(c.args.capacity(), c.args.len());
        }
    }
}

#[test]
fn equal_texts_of_a_decoded_module_are_one() {
    let named = |name: &str| Value {
        kind: ValueKind::Global { name: name.into() },
        span: Span::default().into(),
    };
    let m = Module {
        functions: vec![Function {
            name: "request".into(),
            values: vec![named("request"), named("other"), named("request")],
            ..Function::default()
        }],
        ..Module::default()
    };
    let read = decode(&encode(&m)).expect("decode");
    assert_eq!(read, m);
    let f = &read.functions[0];
    let names: Vec<&str> = f
        .values
        .iter()
        .filter_map(|v| match &v.kind {
            ValueKind::Global { name } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    assert!(std::ptr::eq(names[0], names[2]));
    assert!(std::ptr::eq(names[0], f.name.as_str()));
}

#[test]
fn a_cut_message_is_an_error() {
    let bytes = encode(&module(5));
    for cut in 0..bytes.len() {
        assert!(decode(&bytes[..cut]).is_err(), "cut at {cut}");
    }
    let mut more = bytes;
    more.push(0);
    assert_eq!(decode(&more), Err(DecodeError::Trailing));
}

#[test]
fn changed_and_random_messages_never_panic() {
    let mut n = Numbers(99);
    let bytes = encode(&module(17));
    let mut read = 0;
    for _ in 0..20_000 {
        let mut changed = bytes.clone();
        for _ in 0..=n.below(3) {
            let at = n.below(changed.len()) as usize;
            match n.below(3) {
                0 => changed[at] = n.next() as u8,
                1 => changed[at] ^= 1 << n.below(8),
                _ => {
                    changed.remove(at);
                }
            }
        }
        if let Ok(m) = decode(&changed) {
            // What does decode is a module like any other: it has a form that gives it back.
            assert_eq!(decode(&encode(&m)), Ok(m));
            read += 1;
        }
    }
    assert!(read > 0);
    for _ in 0..20_000 {
        let random: Vec<u8> = n.list(400, |n| n.next() as u8);
        let _ = decode(&random);
    }
}

/// The bytes of a module that is empty but for its functions, `functions` being their bytes.
fn with_functions(count: u64, functions: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    // One empty text, which is the module's path and name.
    bytes.extend([1, 0]);
    bytes.extend([0, 0, 0]);
    // Imports, exports, bindings, classes.
    bytes.extend([0; 4]);
    put_number(&mut bytes, count);
    bytes.extend(functions);
    // Partial ranges, unsupported constructs, dynamic imports, bounds, whether names are respelled,
    // imports and exports marked as types.
    bytes.extend([0; 7]);
    bytes
}

#[test]
fn a_length_past_the_message_allocates_nothing() {
    assert_eq!(
        decode(&with_functions(0, &[])),
        decode(&encode(&Module::default()))
    );
    for count in [1, 1_000, 1 << 32, u64::MAX] {
        assert_eq!(
            decode(&with_functions(count, &[])),
            Err(DecodeError::Truncated)
        );
        // The same in the table of texts: the count of texts, and the length of one.
        let mut texts = Vec::new();
        put_number(&mut texts, count);
        assert_eq!(decode(&texts), Err(DecodeError::Truncated));
        let mut text = vec![1];
        put_number(&mut text, count);
        assert_eq!(decode(&text), Err(DecodeError::Truncated));
    }
    // A number of more than 64 bits.
    assert_eq!(decode(&[0xff; 32]), Err(DecodeError::Number));
}

#[test]
fn a_module_takes_no_more_memory_than_allowed() {
    let m = module(23);
    let bytes = encode(&m);
    assert_eq!(decode_within(&bytes, 1 << 20), Ok(m));
    for room in [0, 100, 1_000, 10_000] {
        assert_eq!(decode_within(&bytes, room), Err(DecodeError::Memory));
    }
}

#[test]
fn conditions_nested_too_deep_are_refused() {
    let nested = |depth: u32| {
        let mut formula = Formula::Atom { value: 0 };
        for _ in 0..depth {
            formula = Formula::Not {
                part: Box::new(formula),
            };
        }
        Module {
            functions: vec![Function {
                values: vec![Value {
                    kind: ValueKind::This,
                    span: Span::default().into(),
                }],
                checks: vec![Check {
                    formula,
                    span: Span::default(),
                }]
                .into(),
                ..Function::default()
            }],
            ..Module::default()
        }
    };
    let deepest = nested(MAX_FORMULA_DEPTH - 1);
    assert_eq!(decode(&encode(&deepest)), Ok(deepest));
    assert_eq!(
        decode(&encode(&nested(MAX_FORMULA_DEPTH))),
        Err(DecodeError::Depth)
    );
    assert_eq!(decode(&encode(&nested(5_000))), Err(DecodeError::Depth));
}

#[test]
fn ids_that_name_nothing_are_refused() {
    let whole = module(31);
    assert_eq!(decode(&encode(&whole)).as_ref(), Ok(&whole));
    let far = 1_000;
    let changes: [fn(&mut Module, u32); 12] = [
        |m, far| m.imports[0].func = far,
        |m, far| m.classes[0].def_func = far,
        |m, far| m.classes[1].methods = vec![far],
        |m, far| m.functions[1].parent = Some(far),
        |m, far| m.functions[1].class = Some(far),
        |m, far| m.functions[2].returns = vec![0, far],
        |m, far| m.functions[2].calls[3].result = far,
        |m, far| m.functions[2].params[0].value = far,
        |m, far| m.functions[3].captures[0].outer = Some((0, far)),
        |m, far| m.functions[3].conditional = vec![(0, far)].into(),
        |m, far| m.functions[4].values[9].kind = ValueKind::Phi { inputs: vec![far] },
        |m, far| {
            m.functions[4].checks[0].formula = Formula::Atom { value: far };
        },
    ];
    for (k, change) in changes.iter().enumerate() {
        let mut m = whole.clone();
        change(&mut m, far);
        assert_eq!(decode(&encode(&m)), Err(DecodeError::Id), "change {k}");
    }
}
