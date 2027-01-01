//! Shared finishing step of the machine-readable formats (SARIF and JSON).
//!
//! serde already escapes JSON syntax. Before printing, every string in the document still goes
//! through [`escape::machine_text`] (unsafe characters become visible escapes, lengths are
//! capped), and objects are printed with sorted keys so the output is byte-identical whatever the
//! build's `serde_json` map ordering is.
//!
//! The findings of a report ([`Items`]) can take a lot of memory as values, so no report
//! holds them all: each is made, cleaned and printed on its own while the document is written, on
//! several threads when the caller gives them. The bytes are those of the whole document printed
//! at once, whatever the number of threads.

use std::io::{self, Write};
use std::ops::Range;
use std::sync::mpsc;

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use serde_json::Value;
use serde_json::ser::Formatter;

use crate::ReportError;
use crate::escape::{self, MACHINE_STRING_MAX};

/// Clean every string (and object key) of `value` in place. Iterative, so depth is no concern.
pub(crate) fn clean_strings(value: &mut Value) {
    let mut stack: Vec<&mut Value> = vec![value];
    while let Some(v) = stack.pop() {
        match v {
            Value::String(s) => {
                if escape::machine_needs_change(s, MACHINE_STRING_MAX) {
                    *s = escape::machine_text(s, MACHINE_STRING_MAX);
                }
            }
            Value::Array(items) => stack.extend(items.iter_mut()),
            Value::Object(map) => {
                if map
                    .keys()
                    .any(|k| escape::machine_needs_change(k, MACHINE_STRING_MAX))
                {
                    let old = std::mem::take(map);
                    for (k, val) in old {
                        map.insert(escape::machine_text(&k, MACHINE_STRING_MAX), val);
                    }
                }
                stack.extend(map.values_mut());
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

/// Serializes a [`Value`] with object keys in sorted order.
struct Sorted<'a>(&'a Value);

impl Serialize for Sorted<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::Object(map) => {
                let mut entries: Vec<(&String, &Value)> = map.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(b.0));
                let mut m = s.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    m.serialize_entry(k, &Sorted(v))?;
                }
                m.end()
            }
            Value::Array(items) => {
                let mut seq = s.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&Sorted(item))?;
                }
                seq.end()
            }
            other => other.serialize(s),
        }
    }
}

/// One step on the way to a value inside a document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Key(&'static str),
    Index(usize),
}

/// The long list of a document, whose items are made while the document is written.
pub(crate) struct Items<'a> {
    /// Where the list stands in the document, which holds any value in its place.
    pub at: &'a [Step],
    pub len: usize,
    /// Makes one item, by index: the same value whenever it is asked for.
    pub item: &'a (dyn Fn(usize) -> Result<Value, serde_json::Error> + Sync),
}

/// Items printed at a time.
const ITEMS_AT_ONCE: usize = 16;

/// Most threads that print the items of one document.
const MAX_THREADS: usize = 8;

/// Clean and print a document with its items: pretty, sorted keys, trailing newline.
pub(crate) fn write(
    out: &mut dyn Write,
    mut doc: Value,
    items: &Items<'_>,
    threads: usize,
) -> Result<(), ReportError> {
    clean_strings(&mut doc);
    write_to_items(out, &doc, items.at, 0, items, threads)?;
    out.write_all(b"\n")?;
    Ok(())
}

/// Print `value`, which stands `depth` levels deep, down to the items at `way`.
fn write_to_items(
    out: &mut dyn Write,
    value: &Value,
    way: &[Step],
    depth: usize,
    items: &Items<'_>,
    threads: usize,
) -> Result<(), ReportError> {
    let Some((step, rest)) = way.split_first() else {
        return write_items(out, items, depth, threads);
    };
    let mut entries: Vec<(Step, Option<&String>, &Value)> = Vec::new();
    let brackets = match (step, value) {
        (Step::Key(name), Value::Object(map)) => {
            let mut sorted: Vec<(&String, &Value)> = map.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            entries.extend(sorted.into_iter().map(|(k, v)| {
                let here = if k == name { *step } else { Step::Key("") };
                (here, Some(k), v)
            }));
            [b"{", b"}"]
        }
        (Step::Index(_), Value::Array(list)) => {
            let list = list.iter().enumerate();
            entries.extend(list.map(|(i, v)| (Step::Index(i), None, v)));
            [b"[", b"]"]
        }
        _ => return Err(no_place()),
    };
    if !entries.iter().any(|(here, ..)| here == step) {
        return Err(no_place());
    }
    out.write_all(brackets[0])?;
    for (i, (here, key, v)) in entries.into_iter().enumerate() {
        out.write_all(if i == 0 { b"\n" } else { b",\n" })?;
        indent(out, depth + 1)?;
        if let Some(key) = key {
            serde_json::to_writer(&mut *out, key)?;
            out.write_all(b": ")?;
        }
        if here == *step {
            write_to_items(out, v, rest, depth + 1, items, threads)?;
        } else {
            write_value(out, v, depth + 1)?;
        }
    }
    out.write_all(b"\n")?;
    indent(out, depth)?;
    out.write_all(brackets[1])?;
    Ok(())
}

/// A document without the place its items belong to (a mistake in this crate): never written as if
/// there were no items.
fn no_place() -> ReportError {
    io::Error::other("the document has no place for its findings").into()
}

/// Print the items as a list that stands `depth` levels deep. Every thread prints every
/// `threads`-th chunk and waits when it is ahead, so only a few chunks are held at once.
fn write_items(
    out: &mut dyn Write,
    items: &Items<'_>,
    depth: usize,
    threads: usize,
) -> Result<(), ReportError> {
    if items.len == 0 {
        out.write_all(b"[]")?;
        return Ok(());
    }
    let chunks = items.len.div_ceil(ITEMS_AT_ONCE);
    let chunk = |n: usize| {
        let start = n * ITEMS_AT_ONCE;
        print_items(items, start..items.len.min(start + ITEMS_AT_ONCE), depth)
    };
    let threads = threads.clamp(1, MAX_THREADS).min(chunks);
    out.write_all(b"[")?;
    if threads == 1 {
        for n in 0..chunks {
            out.write_all(&chunk(n)?)?;
        }
    } else {
        std::thread::scope(|scope| {
            let printers: Vec<Option<mpsc::Receiver<_>>> = (0..threads)
                .map(|first| {
                    let (send, printed) = mpsc::sync_channel(1);
                    let print = move || {
                        for n in (first..chunks).step_by(threads) {
                            if send.send(chunk(n)).is_err() {
                                return;
                            }
                        }
                    };
                    std::thread::Builder::new()
                        .name("report-items".into())
                        .spawn_scoped(scope, print)
                        .ok()
                        .map(|_| printed)
                })
                .collect();
            for n in 0..chunks {
                let text = match printers.get(n % threads).and_then(Option::as_ref) {
                    Some(printed) => printed
                        .recv()
                        .map_err(|_| io::Error::other("a thread that prints findings stopped"))?,
                    // The thread could not be started: its chunks are printed here.
                    None => chunk(n),
                };
                out.write_all(&text?)?;
            }
            Ok::<(), ReportError>(())
        })?;
    }
    out.write_all(b"\n")?;
    indent(out, depth)?;
    out.write_all(b"]")?;
    Ok(())
}

/// Some items of a list that stands `depth` levels deep, each with what separates it from the one
/// before.
fn print_items(
    items: &Items<'_>,
    range: Range<usize>,
    depth: usize,
) -> Result<Vec<u8>, ReportError> {
    let mut text = Vec::new();
    for i in range {
        text.extend_from_slice(if i == 0 { b"\n" } else { b",\n" });
        indent(&mut text, depth + 1)?;
        let mut item = (items.item)(i)?;
        clean_strings(&mut item);
        write_value(&mut text, &item, depth + 1)?;
    }
    Ok(text)
}

/// Print a clean value that stands `depth` levels deep, without the indentation of its first line.
fn write_value<W: Write + ?Sized>(
    out: &mut W,
    value: &Value,
    depth: usize,
) -> Result<(), ReportError> {
    let layout = Layout {
        depth,
        has_value: false,
    };
    let mut printer = serde_json::Serializer::with_formatter(&mut *out, layout);
    Sorted(value).serialize(&mut printer)?;
    Ok(())
}

fn indent<W: Write + ?Sized>(out: &mut W, depth: usize) -> io::Result<()> {
    for _ in 0..depth {
        out.write_all(b"  ")?;
    }
    Ok(())
}

/// The layout of `serde_json`'s pretty printer (two spaces a level), for a value that does not
/// start at the left margin.
struct Layout {
    depth: usize,
    has_value: bool,
}

impl Layout {
    fn open<W: Write + ?Sized>(&mut self, out: &mut W, bracket: &[u8]) -> io::Result<()> {
        self.depth += 1;
        self.has_value = false;
        out.write_all(bracket)
    }

    fn close<W: Write + ?Sized>(&mut self, out: &mut W, bracket: &[u8]) -> io::Result<()> {
        self.depth = self.depth.saturating_sub(1);
        if self.has_value {
            out.write_all(b"\n")?;
            indent(out, self.depth)?;
        }
        out.write_all(bracket)
    }

    fn next<W: Write + ?Sized>(&mut self, out: &mut W, first: bool) -> io::Result<()> {
        out.write_all(if first { b"\n" } else { b",\n" })?;
        indent(out, self.depth)
    }
}

impl Formatter for Layout {
    fn begin_array<W: Write + ?Sized>(&mut self, out: &mut W) -> io::Result<()> {
        self.open(out, b"[")
    }

    fn end_array<W: Write + ?Sized>(&mut self, out: &mut W) -> io::Result<()> {
        self.close(out, b"]")
    }

    fn begin_array_value<W: Write + ?Sized>(&mut self, out: &mut W, first: bool) -> io::Result<()> {
        self.next(out, first)
    }

    fn end_array_value<W: Write + ?Sized>(&mut self, _out: &mut W) -> io::Result<()> {
        self.has_value = true;
        Ok(())
    }

    fn begin_object<W: Write + ?Sized>(&mut self, out: &mut W) -> io::Result<()> {
        self.open(out, b"{")
    }

    fn end_object<W: Write + ?Sized>(&mut self, out: &mut W) -> io::Result<()> {
        self.close(out, b"}")
    }

    fn begin_object_key<W: Write + ?Sized>(&mut self, out: &mut W, first: bool) -> io::Result<()> {
        self.next(out, first)
    }

    fn begin_object_value<W: Write + ?Sized>(&mut self, out: &mut W) -> io::Result<()> {
        out.write_all(b": ")
    }

    fn end_object_value<W: Write + ?Sized>(&mut self, _out: &mut W) -> io::Result<()> {
        self.has_value = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// `doc` with `list` in the place `at` names, printed with its items made one by one.
    fn printed(doc: &Value, at: &[Step], list: &[Value], threads: usize) -> String {
        let items = Items {
            at,
            len: list.len(),
            item: &|i| Ok(list[i].clone()),
        };
        let mut out = Vec::new();
        write(&mut out, doc.clone(), &items, threads).unwrap();
        String::from_utf8(out).unwrap()
    }

    /// The same document printed whole by `serde_json`.
    fn whole(mut doc: Value) -> String {
        clean_strings(&mut doc);
        serde_json::to_string_pretty(&Sorted(&doc)).unwrap() + "\n"
    }

    #[test]
    fn items_made_one_by_one_print_as_the_whole_document_does() {
        let item = |i: usize| match i % 5 {
            0 => json!({"z": i, "a": [], "m": {}, "text": "line\n\u{1b}[31m \"quoted\""}),
            1 => json!([[], [i, [i, {"k": null}]], {"b": {"c": [true, false]}}]),
            2 => json!(format!("plain {i}")),
            3 => json!([]),
            _ => json!({"only": {"nested": {"deep": [1.5, -2, "\u{202e}"]}}}),
        };
        let list = |n: usize| (0..n).map(item).collect::<Vec<Value>>();
        for n in [0, 1, 2, 15, 16, 17, 32, 100, 777] {
            let short = json!({"z": 1, "items": null, "a": {"x": []}, "empty": {}});
            let mut full = short.clone();
            full["items"] = Value::Array(list(n));
            let deep = json!({"v": "2", "runs": [{"r": null, "q": [1]}], "$s": "x"});
            let mut full_deep = deep.clone();
            full_deep["runs"][0]["r"] = Value::Array(list(n));
            for threads in [0, 1, 2, 3, 16] {
                let at = [Step::Key("items")];
                assert_eq!(printed(&short, &at, &list(n), threads), whole(full.clone()));
                let at = [Step::Key("runs"), Step::Index(0), Step::Key("r")];
                assert_eq!(
                    printed(&deep, &at, &list(n), threads),
                    whole(full_deep.clone())
                );
            }
        }
    }

    #[test]
    fn a_document_without_a_place_for_its_items_is_an_error() {
        let item = |_: usize| Ok(Value::Null);
        for (doc, at) in [
            (json!({"a": 1}), &[Step::Key("items")][..]),
            (json!({"items": 1}), &[Step::Key("items"), Step::Key("x")]),
            (json!([]), &[Step::Index(0)]),
            (json!({}), &[Step::Key("")]),
        ] {
            let items = Items {
                at,
                len: 1,
                item: &item,
            };
            assert!(write(&mut Vec::new(), doc, &items, 1).is_err());
        }
    }

    #[test]
    fn an_item_that_cannot_be_made_or_written_ends_the_document() {
        use serde::de::Error as _;
        let fails = |i: usize| match i {
            500 => Err(serde_json::Error::custom("planted by a test")),
            _ => Ok(json!(i)),
        };
        /// Accepts some bytes, then nothing.
        struct Full(usize);
        impl Write for Full {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if bytes.len() > self.0 {
                    return Err(io::Error::other("full"));
                }
                self.0 -= bytes.len();
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        for threads in [1, 4] {
            let mut items = Items {
                at: &[Step::Key("items")],
                len: 1000,
                item: &fails,
            };
            let doc = json!({"items": null});
            assert!(matches!(
                write(&mut Vec::new(), doc.clone(), &items, threads),
                Err(ReportError::Json(_))
            ));
            items.item = &|i| Ok(json!(i));
            assert!(matches!(
                write(&mut Full(400), doc, &items, threads),
                Err(ReportError::Write(_))
            ));
        }
    }

    #[test]
    fn strings_and_keys_are_cleaned_and_keys_sorted() {
        let doc = json!({
            "b": ["x\u{202e}y", {"k\u{1b}": "v"}],
            "a": "plain\nline",
            "items": null,
        });
        let out = printed(&doc, &[Step::Key("items")], &[json!("i\u{1b}")], 1);
        assert!(out.contains("i\\\\x1b"), "{out}");
        assert!(!out.contains('\u{202e}') && !out.contains('\u{1b}'));
        assert!(out.contains("x\\\\u{202e}y"), "{out}");
        assert!(out.contains("k\\\\x1b"), "{out}");
        assert!(out.find("\"a\"").unwrap() < out.find("\"b\"").unwrap());
        assert!(out.contains("plain\\nline"));
    }
}
