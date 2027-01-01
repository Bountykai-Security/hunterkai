//! Lists of type arguments, `<A, B[]>`, read by the grammar of TypeScript.
//!
//! TypeScript reads `f < A > (b)` as a call with type arguments when what stands between the
//! brackets is a list of types, and as two comparisons when it is not. So the reader takes what is
//! a type for TypeScript and, where it is not sure, says no: text that is an expression and no
//! type (`a && b`, `f(b)`, `a ? b : c`, `new B`) is never a type here.

use std::ops::Range;

/// Deepest nesting of types that is read.
const MAX_DEPTH: u32 = 64;

/// Type arguments that were read.
pub(super) struct Arguments {
    /// The place after the closing bracket.
    pub(super) end: usize,
    /// What stands between the comments in them.
    pub(super) code: Vec<Range<usize>>,
    /// The strings in them, without their quotes.
    pub(super) strings: Vec<Range<usize>>,
    /// The byte that follows them, after spaces and comments.
    pub(super) before: Option<u8>,
    /// Is there an import type (`import("./a").A`, `typeof import("./a")`) among them?
    pub(super) has_import: bool,
}

/// The type arguments that begin at the `<` at `at`. Every step is taken from `steps`; when none
/// is left, there are none.
pub(super) fn arguments(text: &[u8], at: usize, steps: &mut usize) -> Option<Arguments> {
    let mut reader = Reader::at(text, at, steps);
    reader.arguments()?;
    let end = reader.at;
    let mut code = std::mem::take(&mut reader.code);
    code.push(reader.code_from..end);
    let before = reader.peek();
    Some(Arguments {
        end,
        code,
        strings: reader.strings,
        before,
        has_import: reader.has_import,
    })
}

/// Do the type parameters of a function or of a function type begin at the `<` at `at`, rather
/// than the tag of an element: `<A,>(a: A) => a`, `<A extends B>(a: A) => a`, `<A>(a: A) => A`?
pub(super) fn begins_function(text: &[u8], at: usize, steps: &mut usize) -> bool {
    let mut reader = Reader::at(text, at + 1, steps);
    reader.take_word(b"const");
    if reader.word().is_some()
        && (matches!(reader.peek(), Some(b',' | b'=')) || reader.is_word(b"extends"))
    {
        return true;
    }
    Reader::at(text, at, steps).function_type().is_some()
}

/// Can the byte stand in a name or a number? Every byte of a character past ASCII can.
pub(super) fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || byte >= 0x80
}

/// Reads types from left to right, without going back. `None` from any of its parts: this is no
/// type.
struct Reader<'s> {
    text: &'s [u8],
    at: usize,
    steps: &'s mut usize,
    depth: u32,
    /// A line ends between the token before `at` and the next one.
    line_ends: bool,
    has_import: bool,
    strings: Vec<Range<usize>>,
    /// What was read up to the last comment, without the comments, and the place after that one.
    code: Vec<Range<usize>>,
    code_from: usize,
}

impl<'s> Reader<'s> {
    fn at(text: &'s [u8], at: usize, steps: &'s mut usize) -> Reader<'s> {
        Reader {
            text,
            at,
            steps,
            depth: 0,
            line_ends: false,
            has_import: false,
            strings: Vec::new(),
            code: Vec::new(),
            code_from: at,
        }
    }

    /// Pass a token.
    fn pass(&mut self, bytes: usize) {
        self.at += bytes;
        self.line_ends = false;
        *self.steps = self.steps.saturating_sub(bytes);
    }

    /// The first byte of the next token.
    fn peek(&mut self) -> Option<u8> {
        loop {
            if *self.steps == 0 {
                return None;
            }
            let from = self.at;
            match self.text.get(from).copied()? {
                b' ' | b'\t' | 0x0b | 0x0c => self.at += 1,
                b'\n' | b'\r' => {
                    self.line_ends = true;
                    self.at += 1;
                }
                byte => {
                    let Some(end) = super::comment_end(self.text, from) else {
                        return Some(byte);
                    };
                    let comment = self.text.get(from..end).unwrap_or_default();
                    self.line_ends |= comment.contains(&b'\n');
                    self.code.push(self.code_from..from);
                    self.code_from = end;
                    self.at = end;
                }
            }
            *self.steps = self.steps.saturating_sub(self.at - from);
        }
    }

    /// Does the next token begin with this?
    fn is_next(&mut self, token: &[u8]) -> bool {
        self.peek();
        let rest = self.text.get(self.at..).unwrap_or_default();
        rest.starts_with(token)
    }

    fn take(&mut self, token: &[u8]) -> bool {
        let is_next = self.is_next(token);
        if is_next {
            self.pass(token.len());
        }
        is_next
    }

    fn expect(&mut self, token: &[u8]) -> Option<()> {
        self.take(token).then_some(())
    }

    /// The next token when it is a word, which is not passed.
    fn next_word(&mut self) -> Option<&'s [u8]> {
        self.peek()?;
        let rest = self.text.get(self.at..)?;
        let length = rest.iter().take_while(|b| is_word_byte(**b)).count();
        let word = rest.get(..length)?;
        // A space past ASCII separates words, as in `new B`.
        let is_name = |c: char| !c.is_whitespace() && c != '\u{feff}';
        let is_word = length > 0 && std::str::from_utf8(word).ok()?.chars().all(is_name);
        is_word.then_some(word)
    }

    fn word(&mut self) -> Option<&'s [u8]> {
        let word = self.next_word()?;
        self.pass(word.len());
        Some(word)
    }

    fn is_word(&mut self, word: &[u8]) -> bool {
        self.next_word() == Some(word)
    }

    fn take_word(&mut self, word: &[u8]) -> bool {
        let is_next = self.is_word(word);
        if is_next {
            self.pass(word.len());
        }
        is_next
    }

    fn arguments(&mut self) -> Option<()> {
        self.expect(b"<")?;
        loop {
            self.a_type()?;
            if self.take(b">") {
                return Some(());
            }
            self.expect(b",")?;
            if self.take(b">") {
                return Some(());
            }
        }
    }

    fn a_type(&mut self) -> Option<()> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        // A union or an intersection may begin with its operator.
        let _ = self.take(b"|") || self.take(b"&");
        self.operand()?;
        while self.take(b"|") || self.take(b"&") {
            self.operand()?;
        }
        if self.take_word(b"extends") {
            self.a_type()?;
            self.expect(b"?")?;
            self.a_type()?;
            self.expect(b":")?;
            self.a_type()?;
        }
        self.depth -= 1;
        Some(())
    }

    /// A type without `|`, `&` and `extends` outside its brackets.
    fn operand(&mut self) -> Option<()> {
        match self.peek()? {
            b'(' => {
                let is_one_type = self.items(b"(", b")")?;
                if self.take(b"=>") {
                    return self.a_type();
                }
                is_one_type.then_some(())?;
            }
            b'<' => return self.function_type(),
            b'[' => {
                self.items(b"[", b"]")?;
            }
            b'{' => self.object()?,
            b'"' | b'\'' => self.string()?,
            b'`' => self.template()?,
            b'-' => {
                self.pass(1);
                self.next_word()?.first()?.is_ascii_digit().then_some(())?;
                self.number()?;
            }
            b'0'..=b'9' => self.number()?,
            _ => self.named()?,
        }
        // `A[]` and `A["a"]`, in one line.
        while self.is_next(b"[") && !self.line_ends {
            self.pass(1);
            if !self.take(b"]") {
                self.a_type()?;
                self.expect(b"]")?;
            }
        }
        Some(())
    }

    /// A type that begins with a word.
    fn named(&mut self) -> Option<()> {
        match self.word()? {
            b"keyof" | b"readonly" | b"unique" | b"infer" => return self.nested_operand(),
            b"new" => return self.function_type(),
            b"abstract" if self.is_word(b"new") => {
                self.word()?;
                return self.function_type();
            }
            b"asserts" if self.next_word().is_some() && !self.line_ends => {
                self.word()?;
            }
            b"import" => self.import()?,
            b"typeof" => match self.word()? {
                b"import" => self.import()?,
                _ => self.members()?,
            },
            _ => self.members()?,
        }
        if self.is_next(b"<") && !self.line_ends {
            self.nested(Reader::arguments)?;
        }
        // `a is A`, what a function that tests its argument returns.
        if self.is_word(b"is") && !self.line_ends {
            self.word()?;
            self.a_type()?;
        }
        Some(())
    }

    fn nested(&mut self, read: fn(&mut Self) -> Option<()>) -> Option<()> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        read(self)?;
        self.depth -= 1;
        Some(())
    }

    fn nested_operand(&mut self) -> Option<()> {
        self.nested(Reader::operand)
    }

    /// The names after the first one of `a.b.c`.
    fn members(&mut self) -> Option<()> {
        while self.take(b".") {
            self.word()?;
        }
        Some(())
    }

    /// The rest of `import("./a").b`.
    fn import(&mut self) -> Option<()> {
        self.expect(b"(")?;
        self.string_is_next()?;
        self.string()?;
        if self.take(b",") && !self.is_next(b")") {
            self.object()?;
            self.take(b",");
        }
        self.expect(b")")?;
        self.has_import = true;
        self.members()
    }

    fn string_is_next(&mut self) -> Option<()> {
        matches!(self.peek()?, b'"' | b'\'').then_some(())
    }

    /// `(a: A) => B`, with type parameters or without.
    fn function_type(&mut self) -> Option<()> {
        if self.is_next(b"<") {
            self.nested(Reader::type_parameters)?;
        }
        self.items(b"(", b")")?;
        self.expect(b"=>")?;
        self.a_type()
    }

    fn type_parameters(&mut self) -> Option<()> {
        self.expect(b"<")?;
        loop {
            // The name, after `const`, `in` or `out`.
            self.word()?;
            while !self.is_word(b"extends") && self.next_word().is_some() {
                self.word()?;
            }
            if self.take_word(b"extends") {
                self.a_type()?;
            }
            if self.take(b"=") {
                self.a_type()?;
            }
            if self.take(b">") {
                return Some(());
            }
            self.expect(b",")?;
            if self.take(b">") {
                return Some(());
            }
        }
    }

    /// Types between brackets as a tuple and the parameters of a function have them: `A`, `a: A`,
    /// `a?: A`, `A?`, `...a: A`. Tells whether there is one, and it is just a type.
    fn items(&mut self, open: &[u8], close: &[u8]) -> Option<bool> {
        self.expect(open)?;
        let mut count = 0;
        let mut is_just_a_type = true;
        while !self.take(close) {
            let has_dots = self.take(b"...");
            self.a_type()?;
            let has_mark = self.take(b"?");
            let has_type = self.take(b":");
            if has_type {
                self.a_type()?;
            }
            is_just_a_type &= !(has_dots || has_mark || has_type);
            count += 1;
            if !self.take(b",") {
                self.expect(close)?;
                break;
            }
        }
        Some(is_just_a_type && count == 1)
    }

    fn object(&mut self) -> Option<()> {
        self.expect(b"{")?;
        while !self.take(b"}") {
            self.nested(Reader::member)?;
            if !(self.take(b";") || self.take(b",") || self.is_next(b"}") || self.line_ends) {
                return None;
            }
        }
        Some(())
    }

    /// `a: A`, `readonly a?: A`, `a(b: B): A`, `[a: string]: A`, `[A in B]?: C`, `(a: A): B`.
    fn member(&mut self) -> Option<()> {
        // `-readonly`, as in a type made from another one.
        if self.take(b"+") || self.take(b"-") {
            self.is_word(b"readonly").then_some(())?;
        }
        loop {
            match self.peek()? {
                b'(' | b'<' => break,
                b'[' => {
                    self.pass(1);
                    self.a_type()?;
                    if self.take(b":") {
                        self.a_type()?;
                    } else if self.take_word(b"in") {
                        self.a_type()?;
                        if self.take_word(b"as") {
                            self.a_type()?;
                        }
                    }
                    self.expect(b"]")?;
                    break;
                }
                b'"' | b'\'' => {
                    self.string()?;
                    break;
                }
                _ => {
                    // The name, or a word before it: `readonly`, `get`, `new`.
                    self.word()?;
                    let begins_name = |b| is_word_byte(b) || matches!(b, b'[' | b'"' | b'\'');
                    if !self.peek().is_some_and(begins_name) || self.line_ends {
                        break;
                    }
                }
            }
        }
        let has_sign = self.take(b"+") || self.take(b"-");
        if !self.take(b"?") && has_sign {
            return None;
        }
        if self.is_next(b"<") {
            self.type_parameters()?;
        }
        if self.is_next(b"(") {
            self.items(b"(", b")")?;
        }
        if self.take(b":") {
            self.a_type()?;
        }
        Some(())
    }

    fn number(&mut self) -> Option<()> {
        self.word()?;
        if self.take(b".") {
            self.word()?;
        }
        Some(())
    }

    fn string(&mut self) -> Option<()> {
        let from = self.at;
        let (end, is_closed) = super::string_end(self.text, from);
        self.pass(end - from);
        is_closed.then_some(())?;
        self.strings.push(from + 1..end - 1);
        Some(())
    }

    /// `` `a${A}b` ``.
    fn template(&mut self) -> Option<()> {
        self.pass(1);
        let from = self.at;
        loop {
            match self.text.get(self.at).copied()? {
                b'`' => {
                    self.strings.push(from..self.at);
                    self.pass(1);
                    return Some(());
                }
                b'\\' => self.pass(2),
                b'$' if self.text.get(self.at + 1) == Some(&b'{') => {
                    self.pass(2);
                    self.a_type()?;
                    self.expect(b"}")?;
                }
                _ => self.pass(1),
            }
            if *self.steps == 0 {
                return None;
            }
        }
    }
}
