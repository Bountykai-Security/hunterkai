//! The compact binary form of a [`Module`]: how an analysis worker hands the module of a file to
//! the engine.
//!
//! The JSON form of the IR (its `serde` implementations) stays the readable one. This form holds
//! the same module, field for field, in far fewer bytes, and reading it back takes less time:
//!
//! * every distinct text stands once, in a table at the start, and is named by its number;
//! * numbers take as few bytes as they need (seven bits a byte, the lowest first);
//! * a [`Span`] is written against the one before it, and one that stays on its line without its
//!   end line and end column, which follow from its length.
//!
//! **Reading takes no byte on trust.** The process that wrote the form ran a grammar's C code on
//! the bytes of a repository, so [`decode`] takes any input: the length of a list or a text is
//! checked against the bytes left before anything is allocated for it, a module may take
//! [`MAX_DECODED_BYTES`] at most, the nesting of conditions is bounded, texts must be valid
//! UTF-8 and named by a number of the table, every id must name something the module holds, and
//! nothing may follow the module. Whatever breaks a rule is a [`DecodeError`], never a panic.
//! Lists are allocated at their exact length, so a module read back holds no spare room.
//!
//! The form is not stored and has no version of its own: both sides are the same engine binary,
//! which the workers' first message confirms.
//!
//! **A type or field added to the IR** goes into the lists at the end of this file, where a field
//! that is missing does not compile, and its ids into the checks of `ids`.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use hunterkai_core::{ByteRange, CompactSpan, Lang, Span};

use crate::field_stores::{FieldStores, ReplacedFields, ReplacedStore, TouchedFields};
use crate::*;

mod ids;
#[cfg(test)]
mod tests;

/// The most memory a decoded module may take, in bytes, counted as its lists and texts are
/// allocated. No module comes near it: the worker that lowered it ran under a memory cap.
pub const MAX_DECODED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// What the memory manager and the reference counts take for each text, about.
const TEXT_OVERHEAD: usize = 32;

/// How deep the parts of a condition ([`Formula`]) may be nested. The lowerers stop far earlier.
const MAX_FORMULA_DEPTH: u32 = 64;

/// Why bytes are not a module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The bytes end inside the module, or a length is larger than what is left.
    Truncated,
    /// A number is too large for its field.
    Number,
    /// A byte names no variant of the type it stands for.
    Variant,
    /// A text is not valid UTF-8, or its number is not in the table.
    Text,
    /// An id names nothing the module holds.
    Id,
    /// Conditions are nested deeper than any lowerer writes them.
    Depth,
    /// The module would take more than [`MAX_DECODED_BYTES`].
    Memory,
    /// Bytes follow the module.
    Trailing,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DecodeError::Truncated => "a lowered module ends early",
            DecodeError::Number => "a lowered module holds a number out of range",
            DecodeError::Variant => "a lowered module holds an unknown variant",
            DecodeError::Text => "a lowered module holds an invalid text",
            DecodeError::Id => "a lowered module holds an id out of range",
            DecodeError::Depth => "a lowered module holds conditions nested too deep",
            DecodeError::Memory => "a lowered module takes more memory than allowed",
            DecodeError::Trailing => "bytes follow a lowered module",
        })
    }
}

impl std::error::Error for DecodeError {}

/// Write a module in its binary form.
pub fn encode(module: &Module) -> Vec<u8> {
    let mut w = Writer::default();
    module.write(&mut w);
    let mut out = Vec::with_capacity(w.table.len() + w.body.len() + 2 * MAX_NUMBER_BYTES);
    put_number(&mut out, w.numbers.len() as u64);
    out.append(&mut w.table);
    out.append(&mut w.body);
    out
}

/// Read a module from its binary form. The bytes may be anything.
pub fn decode(bytes: &[u8]) -> Result<Module, DecodeError> {
    decode_within(bytes, MAX_DECODED_BYTES)
}

fn decode_within(bytes: &[u8], room: u64) -> Result<Module, DecodeError> {
    let mut r = Reader {
        left: bytes,
        texts: Vec::new(),
        room,
        at: Span::default(),
        depth: 0,
    };
    r.read_table()?;
    let module = Module::read(&mut r)?;
    if !r.left.is_empty() {
        return Err(DecodeError::Trailing);
    }
    if !ids::in_range(&module) {
        return Err(DecodeError::Id);
    }
    Ok(module)
}

/// The longest encoding of a 64-bit number.
const MAX_NUMBER_BYTES: usize = 10;

fn put_number(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push((n & 0x7f) as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// A signed difference as a number that is small when the difference is.
fn zigzag(n: i64) -> u64 {
    ((n << 1) ^ (n >> 63)) as u64
}

fn unzigzag(n: u64) -> i64 {
    ((n >> 1) as i64) ^ -((n & 1) as i64)
}

/// A module being written.
#[derive(Default)]
struct Writer<'a> {
    /// The number of each text of the table.
    numbers: HashMap<&'a str, u32>,
    /// The table: each text's length and bytes, in the order of their numbers.
    table: Vec<u8>,
    body: Vec<u8>,
    /// The span written last.
    at: Span,
}

impl<'a> Writer<'a> {
    fn byte(&mut self, b: u8) {
        self.body.push(b);
    }

    fn number(&mut self, n: u64) {
        put_number(&mut self.body, n);
    }

    fn difference(&mut self, to: u32, from: u32) {
        self.number(zigzag(i64::from(to) - i64::from(from)));
    }

    fn list<T: Form>(&mut self, items: &'a [T]) {
        self.number(items.len() as u64);
        for item in items {
            item.write(self);
        }
    }

    fn text(&mut self, text: &'a str) {
        let next = self.numbers.len() as u32;
        let number = *self.numbers.entry(text).or_insert(next);
        if number == next {
            put_number(&mut self.table, text.len() as u64);
            self.table.extend_from_slice(text.as_bytes());
        }
        self.number(u64::from(number));
    }
}

/// Bytes being read as a module.
struct Reader<'b> {
    left: &'b [u8],
    texts: Vec<Text>,
    /// The memory the module may still take.
    room: u64,
    /// The span read last.
    at: Span,
    /// How many conditions the one being read is nested in.
    depth: u32,
}

impl<'b> Reader<'b> {
    fn read_table(&mut self) -> Result<(), DecodeError> {
        let count = self.length(1)?;
        self.take_room(count, size_of::<Text>() + TEXT_OVERHEAD)?;
        self.texts.reserve_exact(count);
        for _ in 0..count {
            let len = self.length(1)?;
            let (text, rest) = self
                .left
                .split_at_checked(len)
                .ok_or(DecodeError::Truncated)?;
            self.left = rest;
            self.take_room(len, 1)?;
            let text = std::str::from_utf8(text).map_err(|_| DecodeError::Text)?;
            self.texts.push(Text::from(text));
        }
        Ok(())
    }

    fn byte(&mut self) -> Result<u8, DecodeError> {
        let (&b, rest) = self.left.split_first().ok_or(DecodeError::Truncated)?;
        self.left = rest;
        Ok(b)
    }

    fn number(&mut self) -> Result<u64, DecodeError> {
        let mut n = 0u64;
        for shift in (0..).step_by(7).take(MAX_NUMBER_BYTES) {
            let b = self.byte()?;
            let bits = u64::from(b & 0x7f);
            if (bits << shift) >> shift != bits {
                return Err(DecodeError::Number);
            }
            n |= bits << shift;
            if b & 0x80 == 0 {
                return Ok(n);
            }
        }
        Err(DecodeError::Number)
    }

    /// The length of a list whose items take at least `least` bytes each: never more items than
    /// the bytes left can hold.
    fn length(&mut self, least: usize) -> Result<usize, DecodeError> {
        let n = usize::try_from(self.number()?).map_err(|_| DecodeError::Truncated)?;
        if n > self.left.len() / least.max(1) {
            return Err(DecodeError::Truncated);
        }
        Ok(n)
    }

    /// Count memory about to be allocated.
    fn take_room(&mut self, items: usize, size: usize) -> Result<(), DecodeError> {
        let bytes = (items as u64).saturating_mul(size as u64);
        self.room = self.room.checked_sub(bytes).ok_or(DecodeError::Memory)?;
        Ok(())
    }

    /// A number written as its difference from `from`.
    fn difference(&mut self, from: u32) -> Result<u32, DecodeError> {
        i64::from(from)
            .checked_add(unzigzag(self.number()?))
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(DecodeError::Number)
    }

    fn text(&mut self) -> Result<Text, DecodeError> {
        usize::try_from(self.number()?)
            .ok()
            .and_then(|n| self.texts.get(n))
            .cloned()
            .ok_or(DecodeError::Text)
    }
}

/// A type of the IR in the binary form.
trait Form: Sized {
    /// The fewest bytes a value takes.
    const LEAST: usize = 1;

    fn write<'a>(&'a self, w: &mut Writer<'a>);
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError>;
}

impl Form for u32 {
    fn write<'a>(&'a self, w: &mut Writer<'a>) {
        w.number(u64::from(*self));
    }

    fn read(r: &mut Reader<'_>) -> Result<u32, DecodeError> {
        u32::try_from(r.number()?).map_err(|_| DecodeError::Number)
    }
}

impl Form for u64 {
    fn write<'a>(&'a self, w: &mut Writer<'a>) {
        w.number(*self);
    }

    fn read(r: &mut Reader<'_>) -> Result<u64, DecodeError> {
        r.number()
    }
}

impl Form for bool {
    fn write<'a>(&'a self, w: &mut Writer<'a>) {
        w.byte(u8::from(*self));
    }

    fn read(r: &mut Reader<'_>) -> Result<bool, DecodeError> {
        match r.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError::Variant),
        }
    }
}

impl Form for String {
    fn write<'a>(&'a self, w: &mut Writer<'a>) {
        w.text(self);
    }

    fn read(r: &mut Reader<'_>) -> Result<String, DecodeError> {
        let text = r.text()?;
        r.take_room(text.len(), 1)?;
        Ok(text.into())
    }
}

impl Form for Text {
    fn write<'a>(&'a self, w: &mut Writer<'a>) {
        w.text(self);
    }

    fn read(r: &mut Reader<'_>) -> Result<Text, DecodeError> {
        r.text()
    }
}

impl<T: Form> Form for Option<T> {
    fn write<'a>(&'a self, w: &mut Writer<'a>) {
        w.byte(u8::from(self.is_some()));
        if let Some(value) = self {
            value.write(w);
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Option<T>, DecodeError> {
        Ok(match bool::read(r)? {
            true => Some(T::read(r)?),
            false => None,
        })
    }
}

impl<T: Form> Form for Vec<T> {
    fn write<'a>(&'a self, w: &mut Writer<'a>) {
        w.list(self);
    }

    fn read(r: &mut Reader<'_>) -> Result<Vec<T>, DecodeError> {
        let n = r.length(T::LEAST)?;
        r.take_room(n, size_of::<T>())?;
        let mut items = Vec::with_capacity(n);
        for _ in 0..n {
            items.push(T::read(r)?);
        }
        Ok(items)
    }
}

impl<T: Form> Form for RareList<T> {
    fn write<'a>(&'a self, w: &mut Writer<'a>) {
        w.list(self);
    }

    fn read(r: &mut Reader<'_>) -> Result<RareList<T>, DecodeError> {
        let items: Vec<T> = Form::read(r)?;
        if !items.is_empty() {
            r.take_room(1, size_of::<Vec<T>>())?;
        }
        Ok(items.into())
    }
}

impl<T: Form> Form for Box<T> {
    const LEAST: usize = T::LEAST;

    fn write<'a>(&'a self, w: &mut Writer<'a>) {
        (**self).write(w);
    }

    fn read(r: &mut Reader<'_>) -> Result<Box<T>, DecodeError> {
        r.take_room(1, size_of::<T>())?;
        Ok(Box::new(T::read(r)?))
    }
}

impl<A: Form, B: Form> Form for (A, B) {
    const LEAST: usize = A::LEAST + B::LEAST;

    fn write<'a>(&'a self, w: &mut Writer<'a>) {
        self.0.write(w);
        self.1.write(w);
    }

    fn read(r: &mut Reader<'_>) -> Result<(A, B), DecodeError> {
        Ok((A::read(r)?, B::read(r)?))
    }
}

impl<K: Form + Ord, V: Form> Form for BTreeMap<K, V> {
    fn write<'a>(&'a self, w: &mut Writer<'a>) {
        w.number(self.len() as u64);
        for (key, value) in self {
            key.write(w);
            value.write(w);
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<BTreeMap<K, V>, DecodeError> {
        let n = r.length(K::LEAST + V::LEAST)?;
        r.take_room(n, size_of::<(K, V)>())?;
        let mut map = BTreeMap::new();
        for _ in 0..n {
            map.insert(K::read(r)?, V::read(r)?);
        }
        Ok(map)
    }
}

/// How a span is written: [`Span`]s follow one another closely.
const SPAN_REPEATED: u8 = 0;
/// It ends on its line, so its length gives its end column.
const SPAN_ON_ONE_LINE: u8 = 1;
const SPAN_IN_FULL: u8 = 2;

impl Writer<'_> {
    fn span(&mut self, span: Span) {
        if span == self.at {
            return self.byte(SPAN_REPEATED);
        }
        let length = span.end_byte.checked_sub(span.start_byte);
        let on_one_line = span.start_line == span.end_line
            && length.and_then(|n| span.start_col.checked_add(n)) == Some(span.end_col);
        self.byte(if on_one_line {
            SPAN_ON_ONE_LINE
        } else {
            SPAN_IN_FULL
        });
        self.difference(span.start_byte, self.at.start_byte);
        self.difference(span.start_line, self.at.start_line);
        self.number(u64::from(span.start_col));
        match length {
            Some(length) if on_one_line => self.number(u64::from(length)),
            _ => {
                self.difference(span.end_byte, span.start_byte);
                self.difference(span.end_line, span.start_line);
                self.number(u64::from(span.end_col));
            }
        }
        self.at = span;
    }
}

impl Form for Span {
    fn write<'a>(&'a self, w: &mut Writer<'a>) {
        w.span(*self);
    }

    fn read(r: &mut Reader<'_>) -> Result<Span, DecodeError> {
        let how = r.byte()?;
        if how == SPAN_REPEATED {
            return Ok(r.at);
        }
        if how != SPAN_ON_ONE_LINE && how != SPAN_IN_FULL {
            return Err(DecodeError::Variant);
        }
        let start_byte = r.difference(r.at.start_byte)?;
        let start_line = r.difference(r.at.start_line)?;
        let start_col = u32::read(r)?;
        let (end_byte, end_line, end_col) = if how == SPAN_ON_ONE_LINE {
            let length = u32::read(r)?;
            (
                start_byte.checked_add(length).ok_or(DecodeError::Number)?,
                start_line,
                start_col.checked_add(length).ok_or(DecodeError::Number)?,
            )
        } else {
            (
                r.difference(start_byte)?,
                r.difference(start_line)?,
                u32::read(r)?,
            )
        };
        r.at = Span {
            start_byte,
            end_byte,
            start_line,
            start_col,
            end_line,
            end_col,
        };
        Ok(r.at)
    }
}

impl Form for CompactSpan {
    fn write<'a>(&'a self, w: &mut Writer<'a>) {
        w.span(self.get());
    }

    fn read(r: &mut Reader<'_>) -> Result<CompactSpan, DecodeError> {
        let span = CompactSpan::from(Span::read(r)?);
        if span.is_apart() {
            r.take_room(1, size_of::<Span>())?;
        }
        Ok(span)
    }
}

impl Form for Const {
    fn write<'a>(&'a self, w: &mut Writer<'a>) {
        match self {
            Const::Str(text) => {
                w.byte(0);
                w.text(text);
            }
            Const::Num(text) => {
                w.byte(1);
                w.text(text);
            }
            Const::Bool(false) => w.byte(2),
            Const::Bool(true) => w.byte(3),
            Const::Null => w.byte(4),
            Const::Undefined => w.byte(5),
            Const::Bytes(text) => {
                w.byte(6);
                w.text(text);
            }
            Const::Regex(regex) => {
                w.byte(7);
                regex.write(w);
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Const, DecodeError> {
        Ok(match r.byte()? {
            0 => Const::Str(Form::read(r)?),
            1 => Const::Num(Form::read(r)?),
            2 => Const::Bool(false),
            3 => Const::Bool(true),
            4 => Const::Null,
            5 => Const::Undefined,
            6 => Const::Bytes(Form::read(r)?),
            7 => Const::Regex(Form::read(r)?),
            _ => return Err(DecodeError::Variant),
        })
    }
}

impl Form for Formula {
    fn write<'a>(&'a self, w: &mut Writer<'a>) {
        match self {
            Formula::And { parts } => {
                w.byte(0);
                parts.write(w);
            }
            Formula::Or { parts } => {
                w.byte(1);
                parts.write(w);
            }
            Formula::Not { part } => {
                w.byte(2);
                part.write(w);
            }
            Formula::Atom { value } => {
                w.byte(3);
                value.write(w);
            }
            Formula::Compare { op, value } => {
                w.byte(4);
                op.write(w);
                value.write(w);
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Formula, DecodeError> {
        if r.depth >= MAX_FORMULA_DEPTH {
            return Err(DecodeError::Depth);
        }
        r.depth += 1;
        let formula = match r.byte()? {
            0 => Formula::And {
                parts: Form::read(r)?,
            },
            1 => Formula::Or {
                parts: Form::read(r)?,
            },
            2 => Formula::Not {
                part: Form::read(r)?,
            },
            3 => Formula::Atom {
                value: Form::read(r)?,
            },
            4 => Formula::Compare {
                op: Form::read(r)?,
                value: Form::read(r)?,
            },
            _ => return Err(DecodeError::Variant),
        };
        r.depth -= 1;
        Ok(formula)
    }
}

/// The fewest bytes the field takes that `_get` reads.
const fn least<S, T: Form>(_get: fn(&S) -> &T) -> usize {
    T::LEAST
}

/// The form of a struct: its fields, in the order listed. It takes what its fields take at least,
/// so that a list of them never asks for far more memory than its bytes.
macro_rules! fields {
    ($name:ident: $($field:ident),+) => {
        impl Form for $name {
            const LEAST: usize = 0 $(+ least(|s: &$name| &s.$field))+;

            fn write<'a>(&'a self, w: &mut Writer<'a>) {
                let $name { $($field),+ } = self;
                $($field.write(w);)+
            }

            fn read(r: &mut Reader<'_>) -> Result<$name, DecodeError> {
                Ok($name { $($field: Form::read(r)?),+ })
            }
        }
    };
}

/// The form of an enum: the byte of the variant, then its fields.
macro_rules! variants {
    ($name:ident { $($byte:literal => $variant:ident $({ $($field:ident),+ })?),+ $(,)? }) => {
        impl Form for $name {
            fn write<'a>(&'a self, w: &mut Writer<'a>) {
                match self {
                    $($name::$variant $({ $($field),+ })? => {
                        w.byte($byte);
                        $($($field.write(w);)+)?
                    })+
                }
            }

            fn read(r: &mut Reader<'_>) -> Result<$name, DecodeError> {
                Ok(match r.byte()? {
                    $($byte => $name::$variant $({ $($field: Form::read(r)?),+ })?,)+
                    _ => return Err(DecodeError::Variant),
                })
            }
        }
    };
}

fields!(Module:
    path, lang, module_name, imports, exports, bindings, classes, functions, partial_ranges,
    unsupported, dynamic_imports, bound_hits, respelled_names, type_only_imports,
    type_only_exports
);
fields!(ByteRange: start, end);
fields!(DynamicImport: func, specifier, span);
fields!(Unsupported: kind, span);
fields!(Import: local, module, member, kind, func, span);
fields!(Export: name, target, span);
fields!(Binding: name, target, span);
fields!(Class:
    name, qualname, def_func, bases, methods, decorators, fields, span, changes_attributes
);
fields!(ClassField: name, value, is_static, annotation, span);
fields!(Function:
    name, qualname, kind, class, parent, def_value, params, decorators, values, sums, answers,
    optional, calls, stores, returns, may_return_nothing, captures, return_annotation, is_async,
    is_generator, span, param_decorators, var_annotations, type_aliases, converting, conditional,
    checks, deleted_from, also_used, joined, field_stores
);
fields!(JoinedItems: value, separator);
fields!(FieldStores:
    keeps_receiver, base_calls, before_base, super_of_another, objects, cut
);
fields!(TouchedFields: names, any);
fields!(ReplacedFields: object, stores, touched);
fields!(ReplacedStore: store, reads);
fields!(Check: formula, span);
fields!(Capture: name, outer, is_set_once);
fields!(Param: name, index, kind, value, default, annotation, span);
fields!(TypeAnn: text, name, metadata);
fields!(TypeAlias: name, value, annotation, span);
fields!(ParamDecorator: param, decorator);
fields!(VarAnnotation: name, value, annotation, span);
fields!(Decorator: value, call, text, span);
fields!(Value: kind, span);
fields!(Regex: pattern, flags);
fields!(Entry: key, value);
fields!(Arg: value, keyword, spread);
fields!(Call: callee, receiver, method, args, result, kind, text, span);
fields!(Store: target, value, augmented, span);

variants!(Lang {
    0 => Python,
    1 => JavaScript,
    2 => TypeScript,
    3 => Tsx,
});
variants!(LoweringBound {
    0 => MembershipTest,
    1 => StringParts,
    2 => TemplateParts,
    3 => CheckDepth,
    4 => CheckLeaves,
    5 => LiteralBytes,
    6 => ScanNodes,
    7 => TypeAnnotation,
});
variants!(ImportKind {
    0 => Module,
    1 => Member,
    2 => Default,
    3 => Namespace,
    4 => Star,
    5 => Require,
});
variants!(ExportTarget {
    0 => Local { name },
    1 => Value { value },
    2 => ReExport { module, member },
});
variants!(BindingTarget {
    0 => Function { func },
    1 => Class { class },
    2 => Value { value },
    3 => Import { import },
});
variants!(FunctionKind {
    0 => Module,
    1 => Function,
    2 => Method,
    3 => StaticMethod,
    4 => ClassMethod,
    5 => Constructor,
    6 => Getter,
    7 => Setter,
    8 => Lambda,
    9 => Arrow,
    10 => ClassBody,
});
variants!(CompareOp {
    0 => Eq,
    1 => NotEq,
    2 => Less,
    3 => LessEq,
    4 => Greater,
    5 => GreaterEq,
    6 => In,
    7 => NotIn,
    8 => Is,
    9 => IsNot,
});
variants!(ParamKind {
    0 => Positional,
    1 => KeywordOnly,
    2 => VarArgs,
    3 => KwArgs,
    4 => Receiver,
});
variants!(StrPart {
    0 => Lit { text },
    1 => Val { value },
});
variants!(ContainerKind {
    0 => List,
    1 => Tuple,
    2 => Set,
    3 => Dict,
    4 => Object,
    5 => Array,
});
variants!(EntryKey {
    0 => Name { name },
    1 => Computed { value },
    2 => Spread,
});
variants!(OpKind {
    0 => Arith,
    1 => Compare,
    2 => Unary,
});
variants!(ValueKind {
    0 => Param { param },
    1 => This,
    2 => Super,
    3 => Const { value },
    4 => Global { name },
    5 => Capture { capture },
    6 => Import { import },
    7 => Func { func },
    8 => Class { class },
    9 => Phi { inputs },
    10 => Concat { parts },
    11 => Call { call },
    12 => Field { base, name },
    13 => Index { base, key },
    14 => Container { container, entries },
    15 => Op { op, operands },
    16 => Select { inputs },
    17 => Await { value },
    18 => Iter { iterable },
    19 => Unpack { base, index },
    20 => Spread { value },
    21 => Checked { value, check },
    22 => Unknown { what },
});
variants!(SpreadKind {
    0 => Positional,
    1 => Keyword,
});
variants!(CallKind {
    0 => Plain,
    1 => New,
    2 => TaggedTemplate,
    3 => Jsx,
    4 => Decorator,
});
variants!(StoreTarget {
    0 => Field { base, name },
    1 => Index { base, key },
    2 => Global { name },
    3 => Capture { capture },
});
