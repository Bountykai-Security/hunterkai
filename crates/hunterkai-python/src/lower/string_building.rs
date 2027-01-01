//! String literals and string building: f-strings, implicit concatenation, `+` on strings,
//! `%` formatting, `str.format` and `str.join` with a literal template or separator.
//!
//! The result of string building is a `Concat` whose parts keep the literal text, so the engine
//! can tell where a value lands inside the string (query text or bind parameter, URL host or
//! path, shell string or argument vector).
//!
//! The text of a string held by a name is copied into every string built from it, so a few lines
//! that double a string (`b = a + a`) could describe more text than memory holds. What one
//! string and one module copy is therefore bounded ([`MAX_FOLDED_BYTES`], [`CopyBudget`]). Past a
//! bound a value stays one value part of the string and a key is a computed one, so no text is
//! lost ([`LoweringBound::StringParts`]); a use of a template is one part, whose text is not
//! told apart ([`LoweringBound::TemplateParts`]). The module counts each such place.

use hunterkai_ir::{
    Const, ContainerKind, EntryKey, JoinedItems, LoweringBound, OpKind, StrPart, StrParts, ValueId,
    ValueKind,
};
use hunterkai_parse::Node;

use super::Lowerer;
use super::expr::is_paren_splat;
use crate::builder::FnBuilder;
use crate::env::Slot;
use crate::scope::{field, named_children};
use crate::strings::{
    FormatAccess, FormatArg, FormatPiece, PercentPiece, Prefix, decode_bytes, decode_str,
    parse_format, parse_percent, parse_prefix, spec_converts,
};

/// Parts copied from an operand that is itself a `Concat`, at most. Larger operands stay one
/// value part, so repeated `s = s + x` stays linear.
const FLATTEN_MAX_PARTS: usize = 64;
/// Most text copied into one string out of values already lowered, in bytes. Text written in the
/// string itself is always kept.
const MAX_FOLDED_BYTES: usize = 64 * 1024;
/// Most bytes one module copies out of values already lowered, for each byte of its source up to
/// the place that copies: in proportion, so that many small files cannot multiply it, and so that
/// no code uses up what the code after it needs. A string built from a thousand lines, one after
/// the other, copies about 400: each line copies all the lines before it.
const MAX_COPIED_PER_SOURCE_BYTE: usize = 512;
/// The same for each byte past the first [`FULL_RATE_BYTES`] of the source.
const MAX_COPIED_PER_LATER_BYTE: usize = 32;
/// The start of a module's source that counts in full.
const FULL_RATE_BYTES: usize = 64 * 1024;
/// What a part copied from another string counts for beside its text: about the memory it takes.
const PART_BYTES: usize = 32;
/// What a new value counts for beside its text: about the memory it takes.
pub(super) const VALUE_BYTES: usize = 128;
/// How deep `is_stringish` looks through phis and selects.
const STRINGISH_DEPTH: u32 = 4;

/// How a string method on a constant string is lowered (decided before anything is lowered,
/// so that the frames on the recursive path stay small). Both name the value that holds the
/// constant, when it is not written in the call.
pub(crate) enum StringMethod<'t> {
    /// `template.format(...)`: the parsed template and the argument list.
    Format(Vec<FormatPiece>, Option<ValueId>, Node<'t>),
    /// `sep.join(arg)`: the separator and the argument.
    Join(String, Option<ValueId>, Node<'t>),
}

/// What a module may copy out of the values it already lowered: [`MAX_COPIED_PER_SOURCE_BYTE`]
/// and [`MAX_COPIED_PER_LATER_BYTE`]. The lowering reads the source from its start to its end.
#[derive(Default)]
pub(crate) struct CopyBudget {
    copied: usize,
    /// The source read so far, in bytes.
    read: usize,
}

impl CopyBudget {
    /// Whether `bytes` more bytes may be copied for an expression that ends at byte `end` of
    /// the source. They count when they may.
    pub(crate) fn take(&mut self, bytes: usize, end: usize) -> bool {
        self.read = self.read.max(end);
        let later = self.read.saturating_sub(FULL_RATE_BYTES);
        let most = (self.read - later) * MAX_COPIED_PER_SOURCE_BYTE
            + later.saturating_mul(MAX_COPIED_PER_LATER_BYTE);
        let copied = self.copied.saturating_add(bytes);
        let fits = copied <= most;
        if fits {
            self.copied = copied;
        }
        fits
    }
}

/// String parts under construction; adjacent literals are merged.
#[derive(Default)]
pub(crate) struct Pieces {
    parts: StrParts,
    has_value: bool,
    bytes: bool,
    /// Text copied from values already lowered, in bytes.
    folded_bytes: usize,
    /// A value may not come in as it is ([`hunterkai_ir::Function::converting`]).
    converts: bool,
}

impl Pieces {
    fn lit(&mut self, s: &str) {
        self.parts.lit(s);
    }

    fn val(&mut self, v: ValueId) {
        self.parts.val(v);
        self.has_value = true;
    }
}

impl Lowerer<'_> {
    /// Whether the expression `node` may copy `bytes` more bytes out of a value already lowered
    /// ([`CopyBudget::take`]). When it may not, the module counts the place as `bound`, and the
    /// caller refers to the value instead.
    pub(crate) fn may_copy(&mut self, bytes: usize, node: Node<'_>, bound: LoweringBound) -> bool {
        let fits = self.copies.take(bytes, node.end_byte());
        if !fits {
            self.note_bound(bound);
        }
        fits
    }

    /// The string a template past the bounds on copies builds, from the operator `value` over the
    /// template and its arguments: text built in place, with each argument anywhere in it.
    fn string_of(&mut self, value: ValueId, node: Node<'_>) -> ValueId {
        self.cur.value(
            ValueKind::Concat {
                parts: vec![StrPart::Val { value }],
            },
            hunterkai_parse::span(&node),
        )
    }

    /// The value of a string literal (`string` or `concatenated_string`).
    pub(crate) fn string_value(&mut self, node: Node<'_>) -> ValueId {
        let mut p = Pieces::default();
        self.string_pieces(node, &mut p);
        self.pieces_value(p, node)
    }

    fn pieces_value(&mut self, p: Pieces, node: Node<'_>) -> ValueId {
        let span = hunterkai_parse::span(&node);
        if p.has_value {
            let parts = p.parts.into_parts();
            let v = self.cur.value(ValueKind::Concat { parts }, span);
            if p.converts {
                self.cur.func.converting.push(v);
            }
            return v;
        }
        let text = p.parts.text().unwrap_or_default().into();
        let value = if p.bytes {
            Const::Bytes(text)
        } else {
            Const::Str(text)
        };
        self.cur.value(ValueKind::Const { value }, span)
    }

    /// Append the parts of a string literal; f-string interpolations are lowered.
    fn string_pieces(&mut self, node: Node<'_>, out: &mut Pieces) {
        if node.kind() != "concatenated_string" {
            self.one_string_pieces(node, out);
            return;
        }
        for s in named_children(node) {
            if s.kind() == "string" && !self.is_skipped(s) {
                self.one_string_pieces(s, out);
            }
        }
    }

    /// The parts of one `string` node.
    fn one_string_pieces(&mut self, node: Node<'_>, out: &mut Pieces) {
        let mut prefix = Prefix::default();
        for child in named_children(node) {
            match child.kind() {
                "string_start" => {
                    prefix = parse_prefix(&self.text(child));
                    out.bytes |= prefix.bytes;
                }
                "string_content" => self.content_piece(child, prefix, out),
                "interpolation" => self.interpolation(child, out),
                _ => {}
            }
        }
    }

    /// Literal text between interpolations, with escapes decoded.
    fn content_piece(&self, content: Node<'_>, prefix: Prefix, out: &mut Pieces) {
        let raw = self
            .src
            .get(content.start_byte()..content.end_byte())
            .unwrap_or_default();
        let text = if prefix.bytes {
            decode_bytes(raw, prefix.raw)
        } else {
            decode_str(&String::from_utf8_lossy(raw), prefix)
        };
        out.lit(&text);
    }

    fn interpolation(&mut self, node: Node<'_>, out: &mut Pieces) {
        if self.is_skipped(node) {
            let v = self.unlowered(node);
            out.val(v);
            return;
        }
        self.self_documenting_text(node, out);
        let v = match field(node, "expression") {
            Some(e) => self.expr(e),
            None => self.unknown(node, "missing interpolation", node.kind()),
        };
        self.push_interpolated(node, v, out);
        self.format_spec_fields(node);
    }

    /// `f"{x=}"` prints the expression text, the `=` and the spaces after it, and `repr(x)` unless
    /// the field says otherwise.
    fn self_documenting_text(&self, node: Node<'_>, out: &mut Pieces) {
        let mut c = node.walk();
        let children: Vec<Node<'_>> = node.children(&mut c).collect();
        if let Some(eq) = children.iter().position(|ch| ch.kind() == "=")
            && let (Some(open), Some(next)) = (children.first(), children.get(eq + 1))
        {
            let text =
                crate::text::slice_lossy(self.src, open.end_byte(), next.start_byte(), usize::MAX);
            out.lit(&text);
            out.converts = true;
        }
    }

    /// `f"{s}"` of a known string is that string; a conversion (`!r`) or a format spec
    /// changes the text, and `str()` of bytes is their repr, so those stay value parts.
    fn push_interpolated(&mut self, node: Node<'_>, v: ValueId, out: &mut Pieces) {
        let conversion = field(node, "type_conversion").map(|c| self.text(c));
        let spec = field(node, "format_specifier").map(|s| self.text(s));
        let plain = conversion.is_none() && spec.is_none();
        out.converts |=
            conversion.is_some_and(|c| c != "!s") || spec.is_some_and(|s| spec_converts(&s));
        let is_bytes = matches!(
            self.cur.kind_of(v),
            Some(ValueKind::Const {
                value: Const::Bytes(_)
            })
        );
        if plain && !is_bytes {
            self.push_operand(out, v, node);
        } else {
            out.val(v);
        }
    }

    /// Nested fields of the format spec run for their side effects only: they change the
    /// formatting, not the text that lands in the string.
    fn format_spec_fields(&mut self, node: Node<'_>) {
        let Some(spec) = field(node, "format_specifier") else {
            return;
        };
        for fe in named_children(spec) {
            if fe.kind() == "format_expression"
                && let Some(e) = field(fe, "expression")
            {
                self.expr(e);
            }
        }
    }

    /// The decoded text of a `str` literal without interpolations.
    pub(crate) fn literal_str(&self, node: Node<'_>) -> Option<String> {
        let (text, bytes) = self.literal_text(node)?;
        (!bytes).then_some(text)
    }

    /// The decoded text of a `str` or `bytes` literal without interpolations.
    pub(crate) fn literal_str_or_bytes(&self, node: Node<'_>) -> Option<String> {
        self.literal_text(node).map(|(t, _)| t)
    }

    fn literal_text(&self, node: Node<'_>) -> Option<(String, bool)> {
        if self.is_skipped(node) || node.has_error() {
            return None;
        }
        let strings = match node.kind() {
            "string" => vec![node],
            "concatenated_string" => named_children(node),
            _ => return None,
        };
        let mut out = String::new();
        let mut bytes = false;
        for s in strings {
            let mut prefix = Prefix::default();
            for child in named_children(s) {
                match child.kind() {
                    "string_start" => {
                        prefix = parse_prefix(&self.text(child));
                        bytes |= prefix.bytes;
                    }
                    "string_content" => {
                        let raw = self.src.get(child.start_byte()..child.end_byte())?;
                        if prefix.bytes {
                            out.push_str(&decode_bytes(raw, prefix.raw));
                        } else {
                            out.push_str(&decode_str(&String::from_utf8_lossy(raw), prefix));
                        }
                    }
                    "interpolation" => return None,
                    _ => {}
                }
            }
        }
        Some((out, bytes))
    }

    /// True for values known to be strings: constants, string building, merges of them, and
    /// captured or module-level names that hold one where the code is defined.
    fn is_stringish(&self, v: ValueId, depth: u32) -> bool {
        self.stringish_in(&self.cur, v, depth)
    }

    fn stringish_in(&self, b: &FnBuilder, v: ValueId, depth: u32) -> bool {
        if depth > STRINGISH_DEPTH {
            return false;
        }
        match b.kind_of(v) {
            Some(ValueKind::Const {
                value: Const::Str(_) | Const::Bytes(_),
            })
            | Some(ValueKind::Concat { .. }) => true,
            Some(ValueKind::Phi { inputs } | ValueKind::Select { inputs }) => {
                !inputs.is_empty() && inputs.iter().all(|&i| self.stringish_in(b, i, depth + 1))
            }
            Some(ValueKind::Capture { capture }) => b
                .func
                .captures
                .get(*capture as usize)
                .and_then(|c| c.outer)
                .and_then(|(fid, ov)| self.builder(fid).map(|ob| (ob, ov)))
                .is_some_and(|(ob, ov)| self.stringish_in(ob, ov, depth + 1)),
            Some(ValueKind::Global { name }) => {
                let Some(module) = self.outer.first() else {
                    return false;
                };
                let slot = self.names.get(name).and_then(|s| module.env.get(s));
                matches!(slot, Some(Slot::Val(mv)) if self.stringish_in(module, mv, depth + 1))
            }
            _ => false,
        }
    }

    /// The builder of a function on the current stack.
    fn builder(&self, fid: u32) -> Option<&FnBuilder> {
        if self.cur.fid == fid {
            return Some(&self.cur);
        }
        self.outer.iter().find(|b| b.fid == fid)
    }

    /// Append a value of the string `node` builds as string parts: constants become literal text
    /// and small `Concat`s are flattened, within the bounds on copied text; anything else is one
    /// value part.
    fn push_operand(&mut self, out: &mut Pieces, v: ValueId, node: Node<'_>) {
        let (text, parts) = match self.cur.kind_of(v) {
            Some(ValueKind::Const {
                value: Const::Str(s) | Const::Bytes(s),
            }) => (s.len(), 0),
            Some(ValueKind::Concat { parts }) if parts.len() <= FLATTEN_MAX_PARTS => {
                let text = parts.iter().map(|p| match p {
                    StrPart::Lit { text } => text.len(),
                    StrPart::Val { .. } => 0,
                });
                (text.sum(), parts.len())
            }
            _ => {
                out.val(v);
                return;
            }
        };
        if out.folded_bytes.saturating_add(text) > MAX_FOLDED_BYTES {
            self.note_bound(LoweringBound::StringParts);
            out.val(v);
            return;
        }
        let bytes = text.saturating_add(parts * PART_BYTES);
        if !self.may_copy(bytes, node, LoweringBound::StringParts) {
            out.val(v);
            return;
        }
        out.folded_bytes += text;
        match self.cur.kind_of(v) {
            Some(ValueKind::Const {
                value: Const::Str(s) | Const::Bytes(s),
            }) => out.lit(s),
            Some(ValueKind::Concat { parts }) if parts.len() <= FLATTEN_MAX_PARTS => {
                out.converts |= self.cur.func.converts(v);
                for p in parts.clone() {
                    match p {
                        StrPart::Lit { text } => out.lit(&text),
                        StrPart::Val { value } => out.val(value),
                    }
                }
                out.has_value = true;
            }
            _ => out.val(v),
        }
    }

    /// Binary operators: `+` on strings and `%` on a template build strings; everything else
    /// is arithmetic.
    pub(crate) fn binary(&mut self, node: Node<'_>) -> ValueId {
        match operator(node) {
            "+" => self.plus_chain(node),
            "%" => self.percent(node),
            _ => self.arith_binary(node),
        }
    }

    fn arith_binary(&mut self, node: Node<'_>) -> ValueId {
        let l = self.expr_or_unknown(field(node, "left"), node);
        let r = self.expr_or_unknown(field(node, "right"), node);
        self.arith(vec![l, r], node)
    }

    fn arith(&mut self, operands: Vec<ValueId>, node: Node<'_>) -> ValueId {
        self.cur.value(
            ValueKind::Op {
                op: OpKind::Arith,
                operands,
            },
            hunterkai_parse::span(&node),
        )
    }

    /// `a + b` of values not known to be strings: arithmetic that joins its operands in order
    /// when they are strings after all ([`hunterkai_ir::Function::sums`]).
    fn sum(&mut self, operands: Vec<ValueId>, node: Node<'_>) -> ValueId {
        let v = self.arith(operands, node);
        self.cur.func.sums.push(v);
        v
    }

    /// `a + b + c`: one `Concat` when any operand is a string, otherwise one arithmetic op.
    fn plus_chain(&mut self, node: Node<'_>) -> ValueId {
        let operands = self.plus_operands(node);
        if operands.iter().any(|n| self.is_string_literal(*n)) {
            let mut p = Pieces::default();
            for op in operands {
                self.plus_piece(op, node, &mut p);
            }
            return self.pieces_value(p, node);
        }
        let mut values = Vec::with_capacity(operands.len());
        for op in operands {
            let v = self.expr_or_unknown(op, node);
            values.push(v);
        }
        self.plus_values(values, node)
    }

    /// The operands of a `+` chain, leftmost first (`None` where the syntax is incomplete).
    fn plus_operands<'t>(&self, node: Node<'t>) -> Vec<Option<Node<'t>>> {
        let mut rights = Vec::new();
        let mut cur = node;
        let leftmost = loop {
            if cur.kind() == "binary_operator" && operator(cur) == "+" && !self.is_skipped(cur) {
                rights.push(field(cur, "right"));
                match field(cur, "left") {
                    Some(l) => cur = l,
                    None => break None,
                }
            } else {
                break Some(cur);
            }
        };
        let mut operands = Vec::with_capacity(rights.len() + 1);
        operands.push(leftmost);
        operands.extend(rights.into_iter().rev());
        operands
    }

    fn is_string_literal(&self, node: Option<Node<'_>>) -> bool {
        node.is_some_and(|n| {
            matches!(n.kind(), "string" | "concatenated_string") && !self.is_skipped(n)
        })
    }

    /// One operand of a `+` chain that builds a string.
    fn plus_piece(&mut self, op: Option<Node<'_>>, node: Node<'_>, p: &mut Pieces) {
        if let Some(n) = op
            && self.is_string_literal(op)
        {
            self.string_pieces(n, p);
            return;
        }
        let v = self.expr_or_unknown(op, node);
        self.push_operand(p, v, node);
    }

    /// Lowered `+` operands: string building when one of them is known to be a string.
    fn plus_values(&mut self, values: Vec<ValueId>, node: Node<'_>) -> ValueId {
        if values.iter().any(|&v| self.is_stringish(v, 0)) {
            let mut p = Pieces::default();
            for v in values {
                self.push_operand(&mut p, v, node);
            }
            return self.pieces_value(p, node);
        }
        self.sum(values, node)
    }

    /// `template % args` with a constant template.
    fn percent(&mut self, node: Node<'_>) -> ValueId {
        let left = field(node, "left");
        let (template, left_value) = self.percent_template(left);
        let pieces = template.as_deref().and_then(parse_percent);
        match (pieces, field(node, "right")) {
            (Some(pieces), Some(right)) => {
                // A template held by a name is taken apart again at each use.
                if left_value.is_some()
                    && !self.may_copy(percent_bytes(&pieces), node, LoweringBound::TemplateParts)
                {
                    let v = self.percent_arith(left, left_value, node);
                    return self.string_of(v, node);
                }
                self.percent_concat(pieces, right, node)
            }
            _ => self.percent_arith(left, left_value, node),
        }
    }

    /// The template of `template % args`: the text of a literal, or of a value known to be a
    /// constant string (with that value, which is then already lowered).
    fn percent_template(&mut self, left: Option<Node<'_>>) -> (Option<String>, Option<ValueId>) {
        let Some(l) = left else {
            return (None, None);
        };
        if let Some(t) = self.literal_str_or_bytes(l) {
            return (Some(t), None);
        }
        let v = self.expr(l);
        (self.const_str(v), Some(v))
    }

    /// `%` that is not string formatting (or whose template Python would reject).
    fn percent_arith(
        &mut self,
        left: Option<Node<'_>>,
        left_value: Option<ValueId>,
        node: Node<'_>,
    ) -> ValueId {
        let l = match left_value {
            Some(v) => v,
            None => self.expr_or_unknown(left, node),
        };
        let r = self.expr_or_unknown(field(node, "right"), node);
        self.arith(vec![l, r], node)
    }

    fn percent_concat(
        &mut self,
        pieces: Vec<PercentPiece>,
        right: Node<'_>,
        node: Node<'_>,
    ) -> ValueId {
        let named = pieces
            .iter()
            .any(|p| matches!(p, PercentPiece::Spec { key: Some(_), .. }));
        if named {
            // `%(name)s` takes fields of a mapping.
            let mapping = self.expr(right);
            return self.percent_named(pieces, mapping, right, node);
        }
        // Positional: a tuple display gives each conversion its own argument.
        match self.tuple_items(right) {
            Some(items) => {
                let args = self.lower_each(items);
                self.percent_positional(pieces, &args, true, right, node)
            }
            None => {
                let arg = self.expr(right);
                self.percent_positional(pieces, &[arg], false, right, node)
            }
        }
    }

    /// The elements of a tuple display without spreads.
    fn tuple_items<'t>(&self, node: Node<'t>) -> Option<Vec<Node<'t>>> {
        if node.kind() == "tuple" {
            self.display_items(node)
        } else {
            None
        }
    }

    fn percent_named(
        &mut self,
        pieces: Vec<PercentPiece>,
        mapping: ValueId,
        right: Node<'_>,
        node: Node<'_>,
    ) -> ValueId {
        let mut out = Pieces::default();
        for piece in pieces {
            match piece {
                PercentPiece::Lit(s) => out.lit(&s),
                PercentPiece::Spec {
                    key: Some(k),
                    converts,
                    ..
                } => {
                    let v = self.mapping_field(mapping, &k, right);
                    out.val(v);
                    out.converts |= converts;
                }
                PercentPiece::Spec { key: None, .. } => out.val(mapping),
            }
        }
        self.pieces_value(out, node)
    }

    /// Positional conversions take the arguments in order (`*` widths and precisions consume
    /// one each). Without a tuple display, a single conversion takes the whole right side and
    /// several take its components.
    fn percent_positional(
        &mut self,
        pieces: Vec<PercentPiece>,
        args: &[ValueId],
        is_display: bool,
        right: Node<'_>,
        node: Node<'_>,
    ) -> ValueId {
        let consumed: usize = pieces
            .iter()
            .map(|p| match p {
                PercentPiece::Spec { star_args, .. } => 1 + *star_args as usize,
                PercentPiece::Lit(_) => 0,
            })
            .sum();
        let mut out = Pieces::default();
        let mut next = 0usize;
        for piece in pieces {
            match piece {
                PercentPiece::Lit(s) => out.lit(&s),
                PercentPiece::Spec {
                    star_args,
                    converts,
                    ..
                } => {
                    out.converts |= converts;
                    next += star_args as usize;
                    let v = if is_display {
                        args.get(next).copied()
                    } else if consumed <= 1 {
                        args.first().copied()
                    } else {
                        // A non-literal tuple: each conversion takes one component.
                        let index = u32::try_from(next).ok();
                        match (args.first().copied(), index) {
                            (Some(base), Some(index)) => Some(self.cur.value(
                                ValueKind::Unpack { base, index },
                                hunterkai_parse::span(&right),
                            )),
                            _ => None,
                        }
                    };
                    next += 1;
                    if let Some(v) = v {
                        out.val(v);
                    }
                }
            }
        }
        self.pieces_value(out, node)
    }

    /// `mapping[key]` for a `%(key)s` conversion: the entry of a dict display, or a field.
    fn mapping_field(&mut self, mapping: ValueId, key: &str, node: Node<'_>) -> ValueId {
        if let Some(ValueKind::Container {
            container: ContainerKind::Dict,
            entries,
        }) = self.cur.kind_of(mapping)
            && let Some(e) = entries
                .iter()
                .find(|e| matches!(&e.key, Some(EntryKey::Name { name }) if name == key))
        {
            return e.value;
        }
        self.cur.value(
            ValueKind::Field {
                base: mapping,
                name: key.into(),
            },
            hunterkai_parse::span(&node),
        )
    }

    /// Lower `template.format(...)` or `sep.join(...)` on a constant string as planned.
    pub(crate) fn lower_string_method(
        &mut self,
        plan: StringMethod<'_>,
        call: Node<'_>,
    ) -> ValueId {
        match plan {
            StringMethod::Format(pieces, held, args_node) => {
                self.format_concat(pieces, held, args_node, call)
            }
            StringMethod::Join(sep, held, arg) => self.join_concat(sep, held, arg, call),
        }
    }

    /// How `receiver.method(...)` on a constant string builds a string: `None` when the
    /// method is something else or the template does not parse (then it is an ordinary call).
    /// `held` is the value that holds the receiver, when it is not written in the call.
    pub(crate) fn string_method_plan<'t>(
        &self,
        receiver: &str,
        held: Option<ValueId>,
        method: &str,
        call: Node<'t>,
    ) -> Option<StringMethod<'t>> {
        let args_node = field(call, "arguments")?;
        if self.is_skipped(args_node) {
            return None;
        }
        if args_node.kind() == "generator_expression" {
            // `sep.join(x for x in xs)`.
            return (method == "join")
                .then(|| StringMethod::Join(receiver.to_owned(), held, args_node));
        }
        if args_node.kind() != "argument_list" {
            return None;
        }
        match method {
            "format" => Some(StringMethod::Format(
                parse_format(receiver)?,
                held,
                args_node,
            )),
            "join" => {
                let args = named_children(args_node);
                let [arg] = args.as_slice() else {
                    return None;
                };
                if matches!(
                    arg.kind(),
                    "keyword_argument" | "list_splat" | "dictionary_splat"
                ) {
                    return None;
                }
                Some(StringMethod::Join(receiver.to_owned(), held, *arg))
            }
            _ => None,
        }
    }

    /// `template.format(args)`: the arguments are lowered first, then the template's fields
    /// pick their values.
    fn format_concat(
        &mut self,
        pieces: Vec<FormatPiece>,
        held: Option<ValueId>,
        args_node: Node<'_>,
        call: Node<'_>,
    ) -> ValueId {
        let args = self.args(Some(args_node));
        // A template held by a name is taken apart again at each use.
        if let Some(template) = held
            && !self.may_copy(format_bytes(&pieces), call, LoweringBound::TemplateParts)
        {
            let operands = std::iter::once(template).chain(args.iter().map(|a| a.value));
            let v = self.arith(operands.collect(), call);
            return self.string_of(v, call);
        }
        self.format_with_args(pieces, args, call)
    }

    fn format_with_args(
        &mut self,
        pieces: Vec<FormatPiece>,
        args: Vec<hunterkai_ir::Arg>,
        call: Node<'_>,
    ) -> ValueId {
        let mut positional = Vec::new();
        let mut keywords: Vec<(String, ValueId)> = Vec::new();
        let mut star = None;
        let mut double_star = None;
        for a in args {
            match (a.keyword, a.spread) {
                (Some(k), _) => keywords.push((k.to_string(), a.value)),
                (None, Some(hunterkai_ir::SpreadKind::Positional)) => star = star.or(Some(a.value)),
                (None, Some(hunterkai_ir::SpreadKind::Keyword)) => {
                    double_star = double_star.or(Some(a.value));
                }
                (None, None) => positional.push(a.value),
            }
        }
        let span = hunterkai_parse::span(&call);
        let mut out = Pieces::default();
        for piece in pieces {
            match piece {
                FormatPiece::Lit(s) => out.lit(&s),
                FormatPiece::Field {
                    arg,
                    access,
                    converts,
                } => {
                    out.converts |= converts;
                    let base = match arg {
                        FormatArg::Index(i) => positional.get(i).copied().or_else(|| {
                            // Past the written arguments: a component of the `*args` spread.
                            let index = u32::try_from(i - positional.len().min(i)).ok()?;
                            let s = star?;
                            Some(self.cur.value(ValueKind::Unpack { base: s, index }, span))
                        }),
                        FormatArg::Name(n) => keywords
                            .iter()
                            .find(|(k, _)| *k == n)
                            .map(|(_, v)| *v)
                            .or_else(|| {
                                double_star.map(|d| {
                                    self.cur.value(
                                        ValueKind::Field {
                                            base: d,
                                            name: n.into(),
                                        },
                                        span,
                                    )
                                })
                            }),
                    };
                    let Some(mut v) = base else {
                        continue;
                    };
                    for step in access {
                        let name = match step {
                            FormatAccess::Attr(a) | FormatAccess::Item(a) => a,
                        };
                        v = self.cur.value(
                            ValueKind::Field {
                                base: v,
                                name: name.into(),
                            },
                            span,
                        );
                    }
                    out.val(v);
                }
            }
        }
        self.pieces_value(out, call)
    }

    /// `sep.join(arg)`: a literal list or tuple gives its elements with the separator between
    /// them; any other iterable is one value part.
    fn join_concat(
        &mut self,
        sep: String,
        held: Option<ValueId>,
        arg: Node<'_>,
        call: Node<'_>,
    ) -> ValueId {
        let mut out = Pieces::default();
        match self.display_items(arg) {
            Some(items) => {
                let sep = self.separator(sep, held, items.len(), call);
                for (i, item) in items.into_iter().enumerate() {
                    match &sep {
                        _ if i == 0 => {}
                        StrPart::Lit { text } => out.lit(text),
                        StrPart::Val { value } => out.val(*value),
                    }
                    self.join_item(item, &mut out);
                }
            }
            None => {
                let v = self.expr(arg);
                out.val(v);
                let value = self.pieces_value(out, call);
                if !sep.is_empty() {
                    self.cur.func.joined.push(JoinedItems {
                        value,
                        separator: sep.to_owned().into(),
                    });
                }
                return value;
            }
        }
        self.pieces_value(out, call)
    }

    /// What goes between every two of `items` elements joined: the text of the separator, or
    /// past the bounds on copies the value that holds it.
    fn separator(
        &mut self,
        text: String,
        held: Option<ValueId>,
        items: usize,
        call: Node<'_>,
    ) -> StrPart {
        let copies = text.len().saturating_mul(items.saturating_sub(1));
        let fits = if copies > MAX_FOLDED_BYTES {
            self.note_bound(LoweringBound::StringParts);
            false
        } else {
            self.may_copy(copies, call, LoweringBound::StringParts)
        };
        if fits {
            return StrPart::Lit { text: text.into() };
        }
        let value = held.unwrap_or_else(|| self.konst(Const::Str(text.into()), call));
        StrPart::Val { value }
    }

    /// The elements of a list or tuple display without spreads.
    fn display_items<'t>(&self, node: Node<'t>) -> Option<Vec<Node<'t>>> {
        if !matches!(node.kind(), "list" | "tuple") || self.is_skipped(node) {
            return None;
        }
        let items = named_children(node);
        items
            .iter()
            .all(|c| c.kind() != "list_splat" && !is_paren_splat(*c))
            .then_some(items)
    }

    fn join_item(&mut self, item: Node<'_>, out: &mut Pieces) {
        if let Some(text) = self.literal_str_or_bytes(item) {
            out.lit(&text);
            return;
        }
        let v = self.expr(item);
        self.push_operand(out, v, item);
    }

    /// `x += v` on a name: a new value, string building when either side is a string.
    pub(crate) fn augmented_value(
        &mut self,
        op: &str,
        old: ValueId,
        right: Option<Node<'_>>,
        node: Node<'_>,
    ) -> ValueId {
        if op == "+="
            && let Some(r) = right
            && self.is_string_literal(right)
        {
            let mut p = Pieces::default();
            self.push_operand(&mut p, old, node);
            self.string_pieces(r, &mut p);
            return self.pieces_value(p, node);
        }
        let rv = self.expr_or_unknown(right, node);
        self.augmented_result(op, old, rv, node)
    }

    fn augmented_result(&mut self, op: &str, old: ValueId, rv: ValueId, node: Node<'_>) -> ValueId {
        if op == "+=" && (self.is_stringish(old, 0) || self.is_stringish(rv, 0)) {
            let mut p = Pieces::default();
            self.push_operand(&mut p, old, node);
            self.push_operand(&mut p, rv, node);
            return self.pieces_value(p, node);
        }
        if op == "+=" {
            return self.sum(vec![old, rv], node);
        }
        self.arith(vec![old, rv], node)
    }
}

/// What the string built from a `str.format` template takes, in bytes: its parts with their text,
/// and the values its fields may need (one for an argument taken from a spread, one for each
/// attribute or item read), with their names.
fn format_bytes(pieces: &[FormatPiece]) -> usize {
    let of = |piece: &FormatPiece| match piece {
        FormatPiece::Lit(text) => text.len(),
        FormatPiece::Field { arg, access, .. } => {
            let name = match arg {
                FormatArg::Index(_) => 0,
                FormatArg::Name(n) => n.len(),
            };
            let read = access.iter().map(|step| match step {
                FormatAccess::Attr(a) | FormatAccess::Item(a) => VALUE_BYTES + a.len(),
            });
            VALUE_BYTES + name + read.sum::<usize>()
        }
    };
    pieces.iter().map(|p| PART_BYTES + of(p)).sum()
}

/// What the string built from a `%` template takes, in bytes: its parts with their text, and the
/// value each conversion may need, with its name.
fn percent_bytes(pieces: &[PercentPiece]) -> usize {
    let of = |piece: &PercentPiece| match piece {
        PercentPiece::Lit(text) => text.len(),
        PercentPiece::Spec { key, .. } => VALUE_BYTES + key.as_ref().map_or(0, String::len),
    };
    pieces.iter().map(|p| PART_BYTES + of(p)).sum()
}

/// The operator token of a binary operator node.
fn operator<'t>(node: Node<'t>) -> &'t str {
    field(node, "operator").map(|o| o.kind()).unwrap_or("")
}
