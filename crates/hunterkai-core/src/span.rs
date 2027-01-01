use serde::{Deserialize, Serialize};

/// A source range inside one file.
///
/// Bytes are offsets into the file's original bytes. Lines are 1-based. Columns are 1-based
/// byte offsets within the line; renderers convert to characters when a format needs it.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
pub struct Span {
    pub start_byte: u32,
    pub end_byte: u32,
    pub start_line: u32,
    pub start_col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

impl Span {
    /// True when `other` lies inside `self` (byte offsets).
    pub fn contains(&self, other: &Span) -> bool {
        self.start_byte <= other.start_byte && other.end_byte <= self.end_byte
    }

    /// True when the two spans share at least one byte.
    pub fn overlaps(&self, other: &Span) -> bool {
        self.start_byte < other.end_byte && other.start_byte < self.end_byte
    }

    /// The byte range of this span.
    pub fn bytes(&self) -> ByteRange {
        ByteRange {
            start: self.start_byte,
            end: self.end_byte,
        }
    }
}

/// A [`Span`] in 16 bytes instead of 24, for the types a scan holds millions of.
///
/// It gives back exactly the span it was made from. The end of a span follows from its start and
/// its length when it stays on its line; one over several lines keeps its last column too. The
/// few that fit neither (a file with a line of 16 MiB, an expression of a megabyte) are held
/// apart.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Span", into = "Span")]
pub struct CompactSpan(Packed);

#[derive(Clone, PartialEq, Eq)]
enum Packed {
    /// A span that ends on the line it starts on. The column is in two pieces, so that the
    /// three numbers fit beside the variant's own byte.
    OneLine {
        col_high: u8,
        col_low: u16,
        start_byte: u32,
        line: u32,
        len: u32,
    },
    /// A span over at most 256 lines, shorter than a megabyte, that starts and ends in the first
    /// columns of its lines.
    Lines {
        more: u8,
        start_col: u16,
        start_byte: u32,
        start_line: u32,
        /// The length in bytes above [`END_COL_BITS`] bits of the last column.
        len_and_end_col: u32,
    },
    Apart(Box<Span>),
}

const END_COL_BITS: u32 = 12;

impl CompactSpan {
    /// The span. No sum in here wraps around: only a span that adds up is packed.
    pub fn get(&self) -> Span {
        match self.0 {
            Packed::OneLine {
                col_high,
                col_low,
                start_byte,
                line,
                len,
            } => {
                let start_col = u32::from(col_high) << 16 | u32::from(col_low);
                Span {
                    start_byte,
                    end_byte: start_byte.wrapping_add(len),
                    start_line: line,
                    start_col,
                    end_line: line,
                    end_col: start_col.wrapping_add(len),
                }
            }
            Packed::Lines {
                more,
                start_col,
                start_byte,
                start_line,
                len_and_end_col,
            } => Span {
                start_byte,
                end_byte: start_byte.wrapping_add(len_and_end_col >> END_COL_BITS),
                start_line,
                start_col: u32::from(start_col),
                end_line: start_line.wrapping_add(u32::from(more)),
                end_col: len_and_end_col & ((1 << END_COL_BITS) - 1),
            },
            Packed::Apart(ref span) => **span,
        }
    }

    /// The span takes memory of its own beside these 16 bytes.
    pub fn is_apart(&self) -> bool {
        matches!(self.0, Packed::Apart(_))
    }
}

impl From<Span> for CompactSpan {
    fn from(span: Span) -> CompactSpan {
        let packed = pack(&span).unwrap_or_else(|| Packed::Apart(Box::new(span)));
        CompactSpan(packed)
    }
}

/// The span in the two small forms, if one of them holds it.
fn pack(span: &Span) -> Option<Packed> {
    let len = span.end_byte.checked_sub(span.start_byte)?;
    let more = span.end_line.checked_sub(span.start_line)?;
    if more == 0 && span.start_col.checked_add(len) == Some(span.end_col) {
        return Some(Packed::OneLine {
            col_high: u8::try_from(span.start_col >> 16).ok()?,
            col_low: span.start_col as u16,
            start_byte: span.start_byte,
            line: span.start_line,
            len,
        });
    }
    if len >= 1 << (u32::BITS - END_COL_BITS) || span.end_col >= 1 << END_COL_BITS {
        return None;
    }
    Some(Packed::Lines {
        more: u8::try_from(more).ok()?,
        start_col: u16::try_from(span.start_col).ok()?,
        start_byte: span.start_byte,
        start_line: span.start_line,
        len_and_end_col: len << END_COL_BITS | span.end_col,
    })
}

impl From<CompactSpan> for Span {
    fn from(span: CompactSpan) -> Span {
        span.get()
    }
}

impl Default for CompactSpan {
    fn default() -> CompactSpan {
        Span::default().into()
    }
}

/// Written like the span it stands for.
impl std::fmt::Debug for CompactSpan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.get().fmt(f)
    }
}

/// A half-open byte range `[start, end)`.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
pub struct ByteRange {
    pub start: u32,
    pub end: u32,
}

impl ByteRange {
    pub fn overlaps(&self, other: &ByteRange) -> bool {
        self.start < other.end && other.start < self.end
    }

    pub fn contains(&self, offset: u32) -> bool {
        self.start <= offset && offset < self.end
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contains_and_overlaps() {
        let a = Span {
            start_byte: 10,
            end_byte: 20,
            ..Default::default()
        };
        let b = Span {
            start_byte: 12,
            end_byte: 15,
            ..Default::default()
        };
        let c = Span {
            start_byte: 20,
            end_byte: 25,
            ..Default::default()
        };
        assert!(a.contains(&b));
        assert!(!a.contains(&c));
        assert!(!a.overlaps(&c));
        assert!(a.bytes().contains(19));
        assert!(!a.bytes().contains(20));
    }

    #[test]
    fn a_compact_span_gives_back_its_span() {
        assert_eq!(size_of::<CompactSpan>(), 16);
        assert_eq!(size_of::<Option<CompactSpan>>(), 16);
        assert_eq!(CompactSpan::default().get(), Span::default());
        // The edges of what each form holds, combined in every way.
        let numbers = [
            0,
            1,
            2,
            80,
            255,
            256,
            257,
            4_095,
            4_096,
            65_535,
            65_536,
            1_048_575,
            1_048_576,
            16_777_215,
            16_777_216,
            u32::MAX - 1,
            u32::MAX,
        ];
        let mut apart = 0u32;
        let mut held = 0u32;
        let mut check = |span: Span| {
            let compact = CompactSpan::from(span);
            assert_eq!(compact.get(), span);
            assert_eq!(compact, CompactSpan::from(compact.get()));
            assert_eq!(format!("{compact:?}"), format!("{span:?}"));
            match compact.is_apart() {
                true => apart += 1,
                false => held += 1,
            }
        };
        for start_byte in [0, 9, 70_000, u32::MAX] {
            for start_col in numbers {
                for len in numbers {
                    let end_byte = start_byte.wrapping_add(len);
                    check(Span {
                        start_byte,
                        end_byte,
                        start_line: 3,
                        start_col,
                        end_line: 3,
                        end_col: start_col.wrapping_add(len),
                    });
                    for (start_line, end_line) in
                        [(1, 1), (1, 256), (1, 257), (7, 2), (0, u32::MAX)]
                    {
                        for end_col in numbers {
                            check(Span {
                                start_byte,
                                end_byte,
                                start_line,
                                start_col,
                                end_line,
                                end_col,
                            });
                        }
                    }
                }
            }
        }
        assert!(apart > 0 && held > 0);
        // A position far along a long line, and a class body over a few hundred lines.
        let long_line = Span {
            start_byte: 900_010,
            end_byte: 900_020,
            start_line: 1,
            start_col: 900_011,
            end_line: 1,
            end_col: 900_021,
        };
        let block = Span {
            start_byte: 4_000,
            end_byte: 14_000,
            start_line: 90,
            start_col: 5,
            end_line: 340,
            end_col: 30,
        };
        assert!(!CompactSpan::from(long_line).is_apart());
        assert!(!CompactSpan::from(block).is_apart());
    }

    #[test]
    fn a_compact_span_is_a_span_in_json() {
        let span = Span {
            start_byte: 5,
            end_byte: 9,
            start_line: 2,
            start_col: 1,
            end_line: 2,
            end_col: 5,
        };
        let json = serde_json::to_string(&CompactSpan::from(span)).expect("serialise");
        assert_eq!(json, serde_json::to_string(&span).expect("serialise"));
        let read: CompactSpan = serde_json::from_str(&json).expect("read");
        assert_eq!(read.get(), span);
    }
}
