//! What the table around an entry holds: settings, texts that people read, checksums, or the
//! commands of a shell.
//!
//! `"password": "Kennwort:"` is the caption of a field, and `"account.password": "9f86d0..."` may
//! be the checksum of a page. The entry alone does not say so; what stands around it does. This
//! module reads every entry of a configuration file, or of the object that a literal of a code file
//! stands in, and tells from the values:
//!
//! * **texts**: the value reads as words, no setting stands beside it, and the values around it are
//!   texts and hardly a setting. A language tag that names the file, the variable or a key around
//!   the entry settles it ([`TableKind::Texts`]) for a value that only a text would have: letters
//!   outside ASCII, or the end of a caption. A plain word can be a password that people chose, so
//!   it needs a long table as well. Everything else is only likely ([`TableKind::LikelyTexts`]):
//!   the constants of a module, a folder or a name that merely ends in the letters of a language
//!   (`users_by_id`), a value beside the name of a user or a host, an object or a configuration
//!   file of any size that is only called after its texts (`LABELS`) and holds nothing else, and a
//!   value with letters outside ASCII among captions of one word (`{"user": "Usuario", "password":
//!   "Contraseña"}`), which are all that stands there, or four and more and most of their object.
//! * **checksums**: every value of the entry's own object is a digest of one length, and few of
//!   the keys name a secret. A name that says so settles it ([`TableKind::Checksums`]); a long
//!   table without one is likely one ([`TableKind::LikelyChecksums`]). An entry that is called a
//!   key or a secret itself is none.
//! * **commands**: `pwd` is a password in most objects, and in one with `mkdir` and `df` the command
//!   that prints the working directory. An entry called like a command seems to be one when two
//!   others of its own object are, and two more for each user or host that seems to stand there
//!   ([`TableKind::Commands`]): `host`, `mail` and `login` are commands as well. `ln` and `cd` are
//!   short names of fields too, so only words in small letters are the answer to a command.
//!
//! The entry itself never counts as one of the texts around it. A user and a host beside it, or
//! three objects of the same form that no language names (the records of people), show settings and
//! data, not texts. So does a number, a flag or an address, but a form has those as well
//! (`required: true`): beside a value with letters outside ASCII they count under the name of a
//! setting that a connection has.
//!
//! No language is known here, only what writing looks like: letters of any script, spaces, and the
//! colon at the end of a caption. A value with digits among its letters, with capitals all over
//! them or with hardly a vowel reads as no word, so a key that was generated like that stays a
//! secret in every table. A run of letters that is longer than a word, or has as few vowels as
//! letters drawn at random, is held at Plausible at most.
//!
//! Reading is linear in the text and never recursive. A table with more than [`MAX_MEMBERS`]
//! entries is not judged, and says so in a capped row.

use std::cell::OnceCell;
use std::rc::Rc;
use std::sync::OnceLock;

use globset::{GlobBuilder, GlobMatcher};
use hunterkai_parse::Node;
use rustc_hash::FxHashMap;
use serde::Deserialize;

use crate::config::Entry;
use crate::context::UnitContext;
use crate::lazy_regex::Regex;
use crate::masking::reads_as_word;
use crate::names::{normalize_name, shortened};
use crate::reading::{self, Limit};
use crate::syntax::{decode_data_escapes, is_dict_call, name_of, string_literal, unwrap_expr};
use crate::value_uses::{is_function, is_wrapper};

/// Most entries read of one table.
pub(crate) const MAX_MEMBERS: usize = 100_000;
/// Most bytes read of one value: enough to tell a text from a setting.
const MAX_VALUE: usize = 2048;
/// Most objects around an entry whose names are read, and most steps up the syntax tree.
const MAX_LEVELS: usize = 32;

// How much of a table has to look like texts, or like checksums. These numbers are choices, not
// facts. Each has its reason beside it, and what falls short of one stays in the list.

/// An entry this many places before or after another one stands beside it. A connection has a host,
/// a port, a database, a user and a password, so in any order the other four are that near.
const BESIDE: usize = 4;
/// Fewest entries of a table whose texts say something: a user, a password and the name of what
/// they open are no table yet.
const MIN_TEXTS: usize = 4;
/// One in this many of the others is a caption for certain. In a form that is the heading, which has
/// several words where a field and a button have one.
const CAPTIONS: usize = 3;
/// At most one in this many is something else: the format of a date between texts, a file called
/// after a password between checksums. The smallest table of texts has none.
const EXCEPTIONS: usize = MIN_TEXTS + 1;
/// Where no name tells the language of a table, it has to look like one twice as clearly.
const UNNAMED: usize = 2;
/// A table with this many entries is long: longer than the settings of one service, or the secrets
/// that a project keeps side by side, usually are. In a shorter one a plain word may be a password,
/// a user anywhere in the object belongs to it, and equal digests may be the secrets of tenants.
const MANY: usize = 30;
/// Fewest objects with the same keys, under one name or in one list, that are records. Two may be
/// the forms for signing in and for signing up.
const MIN_RECORDS: usize = 3;
/// Longest run of ASCII letters that surely is one word. Generated ones are longer: an app password
/// has sixteen characters (https://support.google.com/accounts/answer/185833).
const MAX_WORD: usize = 15;
/// Most digits of a number that stands in a text without a space: the letters that a password
/// needs, the place to fill something in (`{0}`). People end a password with more (`123`, a year).
const SHORT_NUMBER: usize = 2;
/// Fewest other commands in the object of a command: a single one may be a setting that happens to
/// have such a name. As many more for each name in it that a connection has too.
const MIN_OTHER_COMMANDS: usize = 2;

/// What a table holds, as far as one of its entries is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum TableKind {
    /// The entry is a text that people read.
    Texts,
    /// It looks like one, and nothing confirms it.
    LikelyTexts,
    /// The entry is the checksum of something.
    Checksums,
    /// It looks like one, and nothing confirms it.
    LikelyChecksums,
    /// The entry looks like one of the commands of a shell, and nothing confirms it.
    Commands,
    /// A user and a host stand beside the entry, or a number, a flag or an address: it is one of
    /// the settings of a program. Beside a value with letters outside ASCII, a number, a flag and
    /// an address say so under the name of one of the companions only (`port`). So is one word in an
    /// object of a list, where nothing else shows a text.
    Settings,
}

/// The names that tell what a table is for (`tables` in `rules/secrets.yaml`).
pub(crate) struct TableNames {
    pub language: LanguageTag,
    /// Names of files and objects that hold texts, before a language tag (normalised).
    pub catalogues: Regex,
    /// Names of objects that hold a text for each field (normalised).
    pub field_texts: Regex,
    /// Names of files and objects that hold checksums (normalised).
    pub checksums: Regex,
    /// Names of the settings that stand beside a credential: the user, the host (normalised).
    pub companions: Regex,
    /// Names of secrets (normalised).
    pub secrets: Regex,
    /// Names of the keys that sign and encrypt, which are no captions (normalised).
    pub keys: Regex,
    /// Names of the commands of a shell that hardly a setting has (normalised).
    pub commands: Regex,
}

/// How surely a name says that a table is written in a language.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Tag {
    None,
    /// A folder is called like a language, or a file name ends in its letters. Code has such names
    /// too: `my/`, `hr/`, `users_by_id`, `shop.de`.
    Letters,
    /// The name is a language tag, or one after the name of a catalogue (`messages_de`).
    Language,
}

/// A language tag (`de`, `pt-BR`), compiled when it is first asked for.
pub(crate) struct LanguageTag {
    glob: String,
    compiled: OnceLock<Option<GlobMatcher>>,
}

impl LanguageTag {
    /// The tag as a glob that matches a whole name.
    pub(crate) fn new(glob: &str) -> LanguageTag {
        LanguageTag {
            glob: glob.to_string(),
            compiled: OnceLock::new(),
        }
    }

    fn is(&self, name: &str) -> bool {
        // The longest tag has a language, a script and an area (`fil-Latn-608`).
        (2..=12).contains(&name.len())
            && self
                .compiled
                .get_or_init(|| {
                    let glob = GlobBuilder::new(&self.glob).empty_alternates(true).build();
                    glob.ok().map(|g| g.compile_matcher())
                })
                .as_ref()
                .is_some_and(|m| m.is_match(name))
    }

    /// What the path of a file says about its language: `messages_pt_BR.properties`,
    /// `en.default.json`, `de/login.json`. In the folder of a catalogue, a part between dots says it
    /// too (`texts/sign-in.de.json`); elsewhere `shop.de.json` may be named after a site.
    fn of_path(&self, path: &str, catalogues: &Regex) -> Tag {
        let file = path.rsplit('/').next().unwrap_or_default();
        let (stem, _) = file.rsplit_once('.').unwrap_or((file, ""));
        let is_catalogue = |name: &str| catalogues.is_match(&normalize_name(name));
        let in_catalogue = path.rsplit('/').skip(1).any(is_catalogue);
        let suffixes = stem.match_indices(['-', '_', '.']).take(MAX_LEVELS);
        // A tag ends a name or one of its parts between dots.
        let of_suffix = |(at, mark): (usize, &str)| {
            let rest = stem.get(at + 1..).unwrap_or_default();
            let tag = rest.split('.').next().unwrap_or_default();
            if !self.is(tag) {
                return Tag::None;
            }
            let before = stem.get(..at).unwrap_or_default();
            // `pt_BR` and `zh-Hans` are no words of code.
            if tag.contains(['-', '_']) || is_catalogue(before) || (mark == "." && in_catalogue) {
                Tag::Language
            } else {
                Tag::Letters
            }
        };
        let first = stem.split('.').next().unwrap_or_default();
        if self.is(first) {
            return Tag::Language;
        }
        let folder = path.rsplit('/').skip(1).any(|folder| self.is(folder));
        let by_folder = if folder { Tag::Letters } else { Tag::None };
        suffixes
            .map(of_suffix)
            .max()
            .unwrap_or(Tag::None)
            .max(by_folder)
    }

    /// Does the name of an object or a variable say its language: `de`, `pt-BR`, `MESSAGES_DE`,
    /// `messagesPtBr`? `USERS_BY_ID` does not.
    fn names(&self, name: &str, catalogues: &Regex) -> bool {
        if self.is(name) {
            return true;
        }
        let words = normalize_name(name);
        let Some((before, last)) = words.rsplit_once('_') else {
            return self.is(&words);
        };
        if self.is(last) && catalogues.is_match(before) {
            return true;
        }
        before.rsplit_once('_').is_some_and(|(before, first)| {
            catalogues.is_match(before)
                && self.is(&format!("{first}_{}", last.to_ascii_uppercase()))
        })
    }
}

/// What a value reads as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reading {
    /// Nothing to go by: empty, or without a letter or digit.
    Nothing,
    /// Several words, letters outside ASCII, or a word that ends like a caption.
    Text,
    /// One ASCII word.
    Word,
    /// Anything else. `plain`: a number, a flag, an address or a path, which no text is.
    Setting { plain: bool },
}

/// A value that reads as words, as opposed to a password or a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Words {
    /// Letters outside ASCII, or the end of a caption, show a text by themselves.
    evident: bool,
    /// The end of a caption, or a script without capitals: hardly anybody chooses a password like
    /// that.
    caption: bool,
    /// Letters outside ASCII.
    foreign: bool,
    /// Something in it is unusual for a text: a digit at the start or the end of a word (`2FA`,
    /// `OAuth2`), a number at the end, a run of letters that is no usual word, or a bracket inside a
    /// word.
    unusual: bool,
}

/// What the letters outside ASCII say about a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Letters {
    /// It has none.
    Ascii,
    /// Captions have such letters, and passwords hardly ever.
    Caption,
    /// A digit or an exclamation mark stands beside them, as people add one to a word for a
    /// password (`Müller1`). Without `capitals` in the script it may be a text as well, since the
    /// names of formats stand in one (`SHA256密钥`).
    WithDigit { capitals: bool },
}

impl Letters {
    fn of(value: &str) -> Letters {
        let foreign = || value.chars().filter(|c| is_foreign_letter(*c));
        if foreign().next().is_none() {
            Letters::Ascii
        } else if value.contains(|c: char| c.is_numeric() || c == '!') {
            Letters::WithDigit {
                capitals: foreign().any(|c| c.is_lowercase() || c.is_uppercase()),
            }
        } else {
            Letters::Caption
        }
    }

    /// Can a number or a flag beside the value belong to the same form (`required: true`)? Beside
    /// any other value it is a setting, and the value another one.
    fn stand_in_forms(self) -> bool {
        matches!(
            self,
            Letters::Caption | Letters::WithDigit { capitals: false }
        )
    }
}

/// The form of a digest: its number of characters, in hexadecimal or in Base64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Digest {
    Hex(usize),
    Base64(usize),
}

struct Member {
    key: String,
    reading: Reading,
    words: Option<Words>,
    digest: Option<Digest>,
    /// A word in lower case, or what the code works out: no caption.
    lower: bool,
    letters: Letters,
    holder: usize,
}

impl Member {
    /// Is it something that a table of captions does not hold: a setting, or a word in lower case?
    fn is_setting(&self) -> bool {
        match self.reading {
            Reading::Setting { .. } => true,
            Reading::Word => self.lower,
            Reading::Nothing | Reading::Text => false,
        }
    }

    /// Is it a text, or a word that begins with a capital?
    fn is_caption(&self) -> bool {
        self.reading == Reading::Text || (self.reading == Reading::Word && !self.lower)
    }
}

/// An object, a section or a list.
struct Holder {
    name: Option<String>,
    /// It stands in a list.
    item: bool,
    parent: Option<usize>,
    members: Vec<usize>,
    checksums: OnceCell<Option<usize>>,
    commands: OnceCell<bool>,
    /// How many of its members are captions.
    captions: OnceCell<usize>,
}

/// The entries of a file, or of one object of a code file, in source order.
#[derive(Default)]
pub(crate) struct Tables {
    members: Vec<Member>,
    holders: Vec<Holder>,
    /// The member whose value begins at an offset of the file.
    by_place: FxHashMap<usize, usize>,
    texts: usize,
    settings: usize,
    /// Single words in lower case, which a setting is more often than a caption.
    lower: usize,
    /// Single words that begin with a capital, as captions do.
    capital: usize,
    /// Values with letters outside ASCII.
    foreign: usize,
    /// Every member with something to go by.
    judged: usize,
    /// Members under the name of a secret, counted when an entry first asks.
    secrets: OnceCell<usize>,
    /// For each holder, how many beside it have the same keys, itself included; counted when an
    /// entry first asks.
    alike: OnceCell<Vec<usize>>,
    /// For each holder, whether everything in it reads as a caption; worked out when an entry first
    /// asks.
    captions: OnceCell<Vec<bool>>,
    /// The entries are the constants of a module or a class. What they are for, no name says.
    constants: bool,
    /// The entries are those of a whole configuration file.
    whole_file: bool,
    /// More entries than are read.
    cut: bool,
}

impl Tables {
    /// The entries of a JSON file.
    pub(crate) fn of_json(bytes: &[u8]) -> Tables {
        let mut t = Tables {
            whole_file: true,
            ..Tables::default()
        };
        // The objects and lists around the place, and whether each is an object.
        let mut open: Vec<(usize, bool)> = vec![(t.hold(None, None, false), false)];
        let mut key: Option<String> = None;
        let mut i = 0;
        while let Some(&b) = bytes.get(i) {
            let (holder, in_object) = open.last().copied().unwrap_or((0, false));
            match b {
                b'{' | b'[' => {
                    let item = !in_object && open.len() > 1;
                    let holder = t.hold(key.take(), Some(holder), item);
                    open.push((holder, b == b'{'));
                    i += 1;
                }
                b'}' | b']' => {
                    // The holder of the file itself stays.
                    if open.len() > 1 {
                        open.pop();
                    }
                    key = None;
                    i += 1;
                }
                b',' => {
                    key = None;
                    i += 1;
                }
                b'/' if bytes.get(i + 1) == Some(&b'/') => i = find(bytes, i, b"\n"),
                b'/' if bytes.get(i + 1) == Some(&b'*') => i = find(bytes, i + 2, b"*/"),
                b'"' | b'\'' => {
                    let end = end_of_string(bytes, i);
                    let text = json_text(bytes.get(i + 1..end).unwrap_or_default());
                    let after = after_space(bytes, end + 1);
                    if in_object && key.is_none() && bytes.get(after) == Some(&b':') {
                        key = Some(shortened(&text));
                        i = after + 1;
                    } else {
                        t.add(holder, key.take(), read(&text), &text, i + 1);
                        i = end + 1;
                    }
                }
                b if is_bare(b) => {
                    let rest = bytes.get(i..).unwrap_or_default();
                    let end = i + rest.iter().take_while(|b| is_bare(**b)).count();
                    let word = json_text(bytes.get(i..end).unwrap_or_default());
                    let after = after_space(bytes, end);
                    if in_object && key.is_none() && bytes.get(after) == Some(&b':') {
                        key = Some(shortened(&word));
                        i = after + 1;
                    } else {
                        let nothing = matches!(word.as_str(), "null" | "undefined");
                        let reading = if nothing {
                            Reading::Nothing
                        } else {
                            Reading::Setting { plain: true }
                        };
                        t.add(holder, key.take(), reading, "", i);
                        i = end;
                    }
                }
                _ => i += 1,
            }
            if t.cut {
                break;
            }
        }
        t
    }

    /// The entries of a file that has one on each line, under sections or by indentation.
    pub(crate) fn of_lines(bytes: &[u8], entries: &[Entry]) -> Tables {
        let mut t = Tables {
            whole_file: true,
            ..Tables::default()
        };
        let mut levels = Levels {
            section: t.hold(None, None, false),
            open: Vec::new(),
        };
        let mut read_to = 0;
        for e in entries {
            let before = bytes.get(..e.key_range.start).unwrap_or_default();
            let line = before
                .iter()
                .rposition(|b| *b == b'\n')
                .map_or(0, |at| at + 1);
            // The lines without an entry since the last one: a section, or a key whose entries
            // follow.
            let between = bytes.get(read_to..line).unwrap_or_default();
            for other in between.split(|b| *b == b'\n') {
                let text = other.trim_ascii();
                if let Some(b'#' | b';' | b'!') = text.first() {
                    // A comment, which may end with a colon or hold a block of entries.
                } else if text.starts_with(b"[") {
                    levels.begin(&mut t, header(text));
                } else if let Some(key) = text.strip_suffix(b":") {
                    let key = json_text(key);
                    let key = key.trim_start_matches(['-', ' ']).trim_matches(['"', '\'']);
                    levels.enter(&mut t, other, key);
                }
            }
            let holder = levels.enter(&mut t, before.get(line..).unwrap_or_default(), &e.key);
            let value = json_text(e.value.as_bytes());
            let key = Some(e.key.clone());
            t.add(holder, key, read(&value), &value, e.value_range.start);
            if t.cut {
                break;
            }
            let end = e.value_range.end.max(e.key_range.end);
            let rest = bytes.get(end..).unwrap_or_default();
            read_to = end + rest.iter().take_while(|b| **b != b'\n').count();
        }
        t
    }

    /// The entries around a literal of a code file: those of the outermost object, dict or list
    /// it stands in, or the constants beside it in a module or a class. None for any other place.
    pub(crate) fn around<'a>(unit: &UnitContext<'a>, literal: Node<'a>) -> Option<Rc<Tables>> {
        let (mut base, mut top) = (None, literal);
        for _ in 0..MAX_LEVELS {
            let parent = unit.parent(top)?;
            let kind = parent.kind();
            if is_collection(parent, unit.src) {
                base = Some(parent);
            } else if matches!(kind, "keyword_argument" | "argument_list")
                && in_dict_call(unit, parent)
            {
                // `dict(title="...")`: the call is the next one up.
            } else if kind != "pair" && !is_wrapper(kind) {
                let base = base.or_else(|| constants_around(unit, parent))?;
                return Some(unit.tables(base.id(), || Tables::of_code(unit, base, parent)));
            }
            top = parent;
        }
        None
    }

    /// The entries of `base`, an object that `binding` gives a name or a block of constants.
    fn of_code<'a>(unit: &UnitContext<'a>, base: Node<'a>, binding: Node<'a>) -> Tables {
        let (src, lang) = (unit.src, unit.lang());
        let name = |n: Option<Node<'a>>| n.and_then(|n| name_of(n, src, lang));
        let mut t = Tables::default();
        let root = t.hold(None, None, false);
        let is_collection = |node| is_collection(node, src);
        t.constants = !is_collection(base);
        // What is still to be read: a value, its name and the object it stands in. The next one
        // is the last.
        let mut left: Vec<(Node<'a>, Option<String>, usize)> = Vec::new();
        if t.constants {
            left.push((base, None, root));
        } else {
            // `module.exports` is what other files read, and no name of theirs.
            let name = name(bound_name(binding)).filter(|n| n != "exports");
            left.push((base, name, root));
        }
        let mut steps = 0;
        while let Some((node, key, holder)) = left.pop() {
            steps += 1;
            if steps > MAX_MEMBERS * 2 {
                t.cut();
            }
            if t.cut {
                break;
            }
            let node = unwrap_expr(node);
            let mut cursor = node.walk();
            let first = left.len();
            match node.kind() {
                // A dictionary or a list beside a constant is a table of its own.
                _ if is_collection(node) && t.constants => {}
                kind if is_collection(node) => {
                    let item = key.is_none() && holder != root;
                    let holder = t.hold(key, Some(holder), item);
                    let entries = match kind {
                        "call" => node.child_by_field_name("arguments").unwrap_or(node),
                        _ => node,
                    };
                    for child in entries.named_children(&mut cursor) {
                        if matches!(child.kind(), "pair" | "keyword_argument") {
                            let key = child.child_by_field_name("key");
                            let key = name(key.or_else(|| child.child_by_field_name("name")));
                            if let Some(value) = child.child_by_field_name("value") {
                                left.push((value, key, holder));
                            }
                        } else if child.kind() != "comment" {
                            left.push((child, None, holder));
                        }
                    }
                }
                kind if is_block(kind) || is_statement(kind) => {
                    let children = node.named_children(&mut cursor);
                    left.extend(children.map(|child| (child, None, holder)));
                }
                "assignment"
                | "variable_declarator"
                | "field_definition"
                | "public_field_definition" => {
                    let value = node
                        .child_by_field_name("right")
                        .or_else(|| node.child_by_field_name("value"));
                    if let Some(value) = value {
                        left.push((value, name(bound_name(node)), holder));
                    }
                }
                "integer" | "float" | "number" | "true" | "false" | "unary_operator"
                | "unary_expression" => {
                    let plain = Reading::Setting { plain: true };
                    t.add(holder, key, plain, "", node.start_byte());
                }
                "identifier"
                | "attribute"
                | "member_expression"
                | "call"
                | "call_expression"
                | "subscript"
                | "subscript_expression"
                | "await"
                | "await_expression"
                    if key.is_some() =>
                {
                    let computed = Reading::Setting { plain: false };
                    t.add(holder, key, computed, "", node.start_byte());
                }
                kind if !is_function(kind) => {
                    if let Some(s) = string_literal(node, src, lang) {
                        let value = cut_text(&s.value);
                        t.add(holder, key, read(&value), &value, s.content.start);
                    }
                }
                _ => {}
            }
            if let Some(added) = left.get_mut(first..) {
                added.reverse();
            }
        }
        t
    }

    /// The names of the objects around the value that begins at `at`, the innermost first. None
    /// show in a file with too many entries.
    pub(crate) fn names_at(&self, at: usize) -> Vec<String> {
        let member = self.by_place.get(&at).filter(|_| !self.cut);
        member
            .and_then(|index| self.members.get(*index))
            .map(|m| self.names_around(m).map(str::to_string).collect())
            .unwrap_or_default()
    }

    /// What the table around the value that begins at `at` holds, in the file at `path`.
    pub(crate) fn kind_at(&self, at: usize, path: &str, names: &TableNames) -> Option<TableKind> {
        if self.cut {
            return None;
        }
        let index = *self.by_place.get(&at)?;
        let member = self.members.get(index)?;
        self.checksum(member, path, names)
            .or_else(|| self.command(member, names))
            .or_else(|| self.text(index, member, path, names))
    }

    /// Is the entry a command of a shell, going by its name, by the others of its own object and by
    /// its value, which is words in small letters?
    fn command(&self, member: &Member, names: &TableNames) -> Option<TableKind> {
        let answers = member.reading == Reading::Word && member.lower;
        if self.constants || !answers || !names.commands.is_match(&normalize_name(&member.key)) {
            return None;
        }
        let holder = self.holders.get(member.holder)?;
        holder
            .commands
            .get_or_init(|| self.lists_commands(holder, names))
            .then_some(TableKind::Commands)
    }

    /// Does an object name the commands of a shell? A user or a host beside two of them may be the
    /// settings of a connection, and in a longer list it is the name of a command.
    fn lists_commands(&self, holder: &Holder, names: &TableNames) -> bool {
        let mut commands: Vec<String> = Vec::new();
        let mut companions = 0;
        for member in holder.members.iter().filter_map(|m| self.members.get(*m)) {
            let name = normalize_name(&member.key);
            if names.companions.is_match(&name) {
                companions += 1;
            }
            // There are no more of them than the rules name.
            if names.commands.is_match(&name) && !commands.contains(&name) {
                commands.push(name);
            }
        }
        commands.len() > MIN_OTHER_COMMANDS * (companions + 1)
    }

    fn text(
        &self,
        index: usize,
        member: &Member,
        path: &str,
        names: &TableNames,
    ) -> Option<TableKind> {
        // The entry says nothing about itself.
        let (all, others) = (self.judged, self.judged.saturating_sub(1));
        let mut tag = names.language.of_path(path, &names.catalogues);
        let mut around = self.names_around(member);
        if around.any(|name| names.language.names(name, &names.catalogues)) {
            tag = Tag::Language;
        }
        // A catalogue has a name for each of its texts. Objects of one form are records, and so is
        // what stands in a list, whatever the file is called (`hr.json`). One word there is as good
        // a password as a text, also with letters outside ASCII.
        let is_record = self.is_record(member);
        let in_list = self.is_item(member.holder);
        let is_value = in_list && !member.words.is_some_and(|w| w.caption);
        let is_open = match tag {
            Tag::Language => is_value,
            _ => is_record,
        };
        // Its letters alone make no caption of it there.
        let unknown = is_value.then_some(TableKind::Settings);
        // The name of an object says what it holds (`LABELS`), and everything in it reads like
        // that, whatever else the file holds. Labels name the fields of a form, those for passwords
        // among them.
        let by_name =
            member.words.is_some() && !is_open && !is_value && self.is_named(member, path, names);
        let by_name = by_name.then_some(TableKind::LikelyTexts);
        let companions = match self.companions(index, member, names) {
            Some(count) if count <= 1 => count,
            _ => return by_name.or(Some(TableKind::Settings)),
        };
        let words = member.words?;
        if companions == 1 && !words.evident && all < MANY {
            return by_name.or(unknown);
        }
        if is_open {
            return unknown;
        }
        let texts = self.texts - usize::from(member.reading == Reading::Text);
        let capital = self.capital - usize::from(member.reading == Reading::Word && !member.lower);
        // Passwords people choose are words too, and where most entries are called secrets they
        // are that. Texts label more, unless they are those of a form that asks for passwords only.
        let secrets = *self.secrets.get_or_init(|| {
            let is_secret = |m: &&Member| names.secrets.is_match(&normalize_name(&m.key));
            self.members.iter().filter(is_secret).count()
        });
        if secrets * 2 > all && all > 1 {
            let foreign = self.foreign - usize::from(words.foreign);
            let written = words.foreign && others > 1 && foreign * 2 > others;
            let written = (tag == Tag::Language && written).then_some(TableKind::LikelyTexts);
            return written.or(by_name).or(unknown);
        }
        // Captions of one word side by side (`{"user": "Usuario", "password": "Contraseña"}`), or
        // one alone. Nothing beside it reads as a setting, and hardly a password has such letters.
        let is_caption = member.letters == Letters::Caption
            && !is_value
            && companions == 0
            && self.is_among_captions(member);
        let likely = by_name.or(is_caption.then_some(TableKind::LikelyTexts));
        let holds_texts = texts * CAPTIONS >= others;
        let (enough, holds, settings) = match tag {
            Tag::Language => {
                let captions = (texts + capital) * CAPTIONS >= others;
                (MIN_TEXTS, captions, self.settings * EXCEPTIONS <= all)
            }
            Tag::Letters => (MIN_TEXTS, holds_texts, self.settings * EXCEPTIONS <= all),
            Tag::None => {
                let enough = if words.evident {
                    MIN_TEXTS
                } else {
                    MIN_TEXTS * UNNAMED
                };
                let few = (self.settings + self.lower) * EXCEPTIONS * UNNAMED <= all;
                (enough, holds_texts, few)
            }
        };
        if all < enough || !holds || !settings {
            return likely.or(unknown);
        }
        let sure = tag == Tag::Language
            && !self.constants
            && holds_texts
            && companions == 0
            && !in_list
            && !words.unusual
            // The keys of a country and of a language look the same (`"no": {"password": ...}`).
            && (words.evident || (all >= MANY && !is_record));
        Some(if sure {
            TableKind::Texts
        } else {
            TableKind::LikelyTexts
        })
    }

    /// Is an object around the entry, or the configuration file itself, called after its texts, and
    /// does it hold nothing else? A module that is called so holds code, and any constant.
    fn is_named(&self, member: &Member, path: &str, names: &TableNames) -> bool {
        let is_catalogue = |name: &str| names.catalogues.is_match(&normalize_name(name));
        let file = path.rsplit('/').next().unwrap_or_default();
        let (stem, _) = file.rsplit_once('.').unwrap_or((file, ""));
        let holds_texts_only = self.whole_file && self.settings + self.lower == 0;
        if holds_texts_only && stem.split('.').any(is_catalogue) {
            return true;
        }
        self.holders_around(member).any(|holder| {
            let name = self.holders.get(holder).and_then(|h| h.name.as_deref());
            name.is_some_and(|name| {
                is_catalogue(name) || names.field_texts.is_match(&normalize_name(name))
            }) && self.holds_captions(holder)
        })
    }

    /// Is everything beside the entry a caption, or is its own object a form: most of it, and no
    /// small number, are captions? One or two constants of a module say less than those of an
    /// object, and those of a program stand between its settings.
    fn is_among_captions(&self, member: &Member) -> bool {
        if self.settings + self.lower == 0 {
            return !self.constants || self.judged >= MIN_TEXTS;
        }
        let Some(own) = self.holders.get(member.holder) else {
            return false;
        };
        let captions = *own.captions.get_or_init(|| {
            let own = own.members.iter().filter_map(|m| self.members.get(*m));
            own.filter(|m| m.is_caption()).count()
        });
        let is_form = !self.constants && captions * 2 > own.members.len();
        captions >= MIN_TEXTS && (is_form || self.holds_captions(member.holder))
    }

    /// Does everything in an object, and in the objects it holds, read as a caption: as a text, or
    /// as a word that begins with a capital?
    fn holds_captions(&self, holder: usize) -> bool {
        let captions = self.captions.get_or_init(|| {
            let mut captions = vec![true; self.holders.len()];
            for member in self.members.iter().filter(|m| m.is_setting()) {
                let mut around = Some(member.holder);
                // What is around an object that has a setting was marked with it.
                while let Some(holds) = around
                    .and_then(|at| captions.get_mut(at))
                    .filter(|holds| **holds)
                {
                    *holds = false;
                    around = around.and_then(|at| self.holders.get(at)?.parent);
                }
            }
            captions
        });
        captions.get(holder).copied().unwrap_or(false)
    }

    /// How many settings that usually stand beside a password (the user, the host, the database)
    /// stand beside this entry: near it, or in its own object. None when one of the values there is
    /// a setting for certain: a number, a flag, an address. A form has those too (`required: true`),
    /// so beside the letters of a caption they count when a connection has such a setting (`port`).
    fn companions(&self, index: usize, member: &Member, names: &TableNames) -> Option<usize> {
        let near = index.saturating_sub(BESIDE)..=index + BESIDE;
        let own = self.holders.get(member.holder).map(|h| &h.members);
        let own = own.filter(|m| m.len() < MANY).into_iter().flatten();
        let places = near
            .clone()
            .chain(own.copied().filter(|m| !near.contains(m)));
        let mut found: Vec<String> = Vec::new();
        for place in places.filter(|p| *p != index) {
            let Some(other) = self.members.get(place) else {
                continue;
            };
            let certain = match other.reading {
                Reading::Setting { plain } => plain,
                Reading::Word => false,
                Reading::Nothing | Reading::Text => continue,
            };
            let is_near = near.contains(&place);
            if certain && is_near && !member.letters.stand_in_forms() {
                return None;
            }
            // The name of a user or a database is a word in lower case, or no word.
            let name = normalize_name(&other.key);
            if (other.lower || (certain && is_near)) && names.companions.is_match(&name) {
                if certain {
                    return None;
                }
                if !found.contains(&name) {
                    found.push(name);
                }
            }
        }
        Some(found.len())
    }

    /// Is the entry's object one of several with the same keys, side by side: the records of
    /// people, of servers?
    fn is_record(&self, member: &Member) -> bool {
        let alike = self.alike.get_or_init(|| {
            let form = |h: &Holder| {
                let members = h.members.iter().filter_map(|m| self.members.get(*m));
                let mut keys: Vec<&str> = members.map(|m| m.key.as_str()).collect();
                keys.sort_unstable();
                (h.parent, keys)
            };
            let forms: Vec<_> = self.holders.iter().map(form).collect();
            let mut counts = FxHashMap::default();
            for form in forms.iter().filter(|(_, keys)| keys.len() > 1) {
                *counts.entry(form).or_insert(0_usize) += 1;
            }
            let count = |form| counts.get(form).copied().unwrap_or(0);
            forms.iter().map(count).collect()
        });
        alike
            .get(member.holder)
            .is_some_and(|count| *count >= MIN_RECORDS)
    }

    fn checksum(&self, member: &Member, path: &str, names: &TableNames) -> Option<TableKind> {
        member.digest?;
        // A key with its place in it (`account.password`, `src/token.js`) names what was summed
        // up.
        let own_name = !member.key.contains(['.', '/', ':', '\\', ' ']);
        let name = normalize_name(&member.key);
        if own_name && names.keys.is_match(&name) {
            return None;
        }
        let holder = self.holders.get(member.holder)?;
        let count = (*holder
            .checksums
            .get_or_init(|| self.checksums_of(holder, names)))?;
        let file = path.rsplit('/').next().unwrap_or_default();
        let (stem, _) = file.rsplit_once('.').unwrap_or((file, ""));
        let named = || {
            self.names_around(member)
                .chain([stem])
                .any(|name| names.checksums.is_match(&normalize_name(name)))
        };
        if count >= EXCEPTIONS && named() {
            Some(if own_name && names.secrets.is_match(&name) {
                TableKind::LikelyChecksums
            } else {
                TableKind::Checksums
            })
        } else if count >= MANY {
            Some(TableKind::LikelyChecksums)
        } else {
            None
        }
    }

    /// How many entries an object has, if every one is a digest of the same form and hardly one
    /// stands under the name of a secret. People generate secrets in the same form, and give them
    /// such names.
    fn checksums_of(&self, holder: &Holder, names: &TableNames) -> Option<usize> {
        let mut members = holder.members.iter().filter_map(|m| self.members.get(*m));
        let form = members.clone().next()?.digest?;
        if !members.all(|m| m.digest == Some(form)) {
            return None;
        }
        let count = holder.members.len();
        let secrets = holder
            .members
            .iter()
            .filter_map(|m| self.members.get(*m))
            .filter(|m| names.secrets.is_match(&normalize_name(&m.key)))
            .count();
        (secrets * EXCEPTIONS <= count).then_some(count)
    }

    /// The objects around an entry, the innermost first.
    fn holders_around(&self, member: &Member) -> impl Iterator<Item = usize> {
        std::iter::successors(Some(member.holder), |at| self.holders.get(*at)?.parent)
            .take(MAX_LEVELS)
    }

    /// The names of the objects around an entry, the innermost first.
    fn names_around(&self, member: &Member) -> impl Iterator<Item = &str> {
        self.holders_around(member)
            .filter_map(|at| self.holders.get(at)?.name.as_deref())
    }

    fn is_item(&self, holder: usize) -> bool {
        self.holders.get(holder).is_some_and(|h| h.item)
    }

    fn hold(&mut self, name: Option<String>, parent: Option<usize>, item: bool) -> usize {
        self.holders.push(Holder {
            name,
            item,
            parent,
            members: Vec::new(),
            checksums: OnceCell::new(),
            commands: OnceCell::new(),
            captions: OnceCell::new(),
        });
        self.holders.len() - 1
    }

    fn add(
        &mut self,
        holder: usize,
        key: Option<String>,
        reading: Reading,
        value: &str,
        at: usize,
    ) {
        if self.members.len() >= MAX_MEMBERS {
            return self.cut();
        }
        let index = self.members.len();
        match reading {
            Reading::Nothing => {}
            Reading::Text => self.texts += 1,
            Reading::Word => {}
            Reading::Setting { .. } => self.settings += 1,
        }
        self.judged += usize::from(reading != Reading::Nothing);
        let lower = !value.starts_with(|c: char| !c.is_ascii_lowercase());
        if reading == Reading::Word {
            self.lower += usize::from(lower);
            self.capital += usize::from(!lower);
        }
        let words = words(value.trim()).filter(|_| !is_word_and_digit(value.trim()));
        self.foreign += usize::from(value.chars().any(is_foreign_letter));
        self.members.push(Member {
            key: key.unwrap_or_default(),
            reading,
            words,
            digest: digest(value.trim()),
            lower,
            letters: Letters::of(value),
            holder,
        });
        if let Some(h) = self.holders.get_mut(holder) {
            h.members.push(index);
        }
        self.by_place.insert(at, index);
    }

    fn cut(&mut self) {
        self.cut = true;
        reading::note(Limit::TableEntries);
    }
}

/// The keys around a line of a file that has one entry on each.
struct Levels {
    /// The holder of the entries that no key holds.
    section: usize,
    /// The open levels: how far each is indented, its holder and its last key.
    open: Vec<(usize, usize, String)>,
}

impl Levels {
    /// Go on below a line that begins with a bracket. Where that is no header that can be read, the
    /// section before it ends all the same: what follows may stand in another one.
    fn begin(&mut self, t: &mut Tables, header: Option<(String, bool)>) {
        let named = |h: &Holder| h.name.is_some();
        self.section = match header {
            Some((name, item)) => t.hold(Some(name), None, item),
            None if t.holders.get(self.section).is_some_and(named) => t.hold(None, None, false),
            None => return,
        };
        self.open.clear();
    }

    /// Go on to the line that begins with `lead` and gives `key`; the holder it stands in.
    fn enter(&mut self, t: &mut Tables, lead: &[u8], key: &str) -> usize {
        let is_lead = |b: &&u8| matches!(**b, b' ' | b'\t' | b'-');
        let indent = lead.iter().take_while(is_lead).count();
        let item = lead.iter().take(indent).any(|b| *b == b'-');
        // An item of a list is an object of its own.
        while let Some((at, ..)) = self.open.last()
            && (*at > indent || (item && *at == indent))
        {
            self.open.pop();
        }
        match self.open.last_mut() {
            Some((at, holder, last)) if *at == indent => {
                *last = shortened(key);
                *holder
            }
            around => {
                let (name, parent, item) = match around {
                    Some((_, holder, last)) => (Some(last.clone()), *holder, item),
                    None => (None, self.section, item || t.is_item(self.section)),
                };
                let holder = t.hold(name, Some(parent), item);
                self.open.push((indent, holder, shortened(key)));
                holder
            }
        }
    }
}

/// The name in the header of a section, and whether the section is one of several (`[[accounts]]`).
/// A comment may stand behind the header. None for every other line that begins with a bracket, and
/// for one that a list may hold which goes on over several lines (`["mail"]`, `[3, 4]`).
fn header(line: &[u8]) -> Option<(String, bool)> {
    let line = line.strip_prefix(b"[")?;
    let (line, item) = match line.strip_prefix(b"[") {
        Some(rest) => (rest, true),
        None => (line, false),
    };
    let (name, rest) = line.split_at(line.iter().position(|b| *b == b']')?);
    let end: &[u8] = if item { b"]]" } else { b"]" };
    let behind = rest.strip_prefix(end)?.trim_ascii_start();
    let name = name.trim_ascii();
    let ends = matches!(behind.first(), None | Some(b'#' | b';'));
    let is_name = !matches!(name.first(), None | Some(b'"' | b'\'')) && !name.contains(&b',');
    (ends && is_name).then(|| (shortened(&json_text(name)), item))
}

fn is_collection(node: Node<'_>, src: &[u8]) -> bool {
    match node.kind() {
        "object" | "dictionary" | "array" | "list" | "tuple" => true,
        "call" => is_dict_call(node, src),
        _ => false,
    }
}

/// Is `node`, an argument or the arguments of a call, given to `dict(...)`?
fn in_dict_call<'a>(unit: &UnitContext<'a>, node: Node<'a>) -> bool {
    let arguments = match node.kind() {
        "keyword_argument" => unit.parent(node),
        _ => Some(node),
    };
    arguments
        .and_then(|a| unit.parent(a))
        .is_some_and(|call| is_dict_call(call, unit.src))
}

fn is_block(kind: &str) -> bool {
    matches!(kind, "module" | "program" | "class_body" | "block")
}

fn is_statement(kind: &str) -> bool {
    matches!(
        kind,
        "expression_statement"
            | "export_statement"
            | "lexical_declaration"
            | "variable_declaration"
    )
}

/// The node that names what a statement gives a value to.
fn bound_name(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("left")
        .or_else(|| node.child_by_field_name("name"))
        .or_else(|| node.child_by_field_name("property"))
}

/// The module or class body that the constant bound by `binding` stands in.
fn constants_around<'a>(unit: &UnitContext<'a>, binding: Node<'a>) -> Option<Node<'a>> {
    if !matches!(
        binding.kind(),
        "assignment" | "variable_declarator" | "field_definition" | "public_field_definition"
    ) {
        return None;
    }
    let mut node = unit.parent(binding)?;
    for _ in 0..MAX_LEVELS {
        if !is_statement(node.kind()) {
            break;
        }
        node = unit.parent(node)?;
    }
    let of_class = || {
        unit.parent(node)
            .is_some_and(|p| p.kind() == "class_definition")
    };
    match node.kind() {
        "module" | "program" | "class_body" => Some(node),
        "block" if of_class() => Some(node),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Values

/// What `value` reads as.
fn read(value: &str) -> Reading {
    let value = value.trim();
    if !value.chars().any(char::is_alphanumeric) {
        return Reading::Nothing;
    }
    let parts = value.split_whitespace().count();
    if parts > 1 {
        // Numbers and marks stand between the words of a text (`3 of 12`), but no more of them than
        // words.
        let is_word = |part: &&str| words(part).is_some();
        let worded = value.split_whitespace().filter(is_word).count();
        let long = |part: &str| part.chars().filter(|c| c.is_alphabetic()).count() > 1;
        return if worded * 2 >= parts && value.split_whitespace().any(|p| is_word(&p) && long(p)) {
            Reading::Text
        } else {
            Reading::Setting { plain: false }
        };
    }
    match words(value) {
        Some(w) if w.evident => Reading::Text,
        Some(_) => Reading::Word,
        None if is_plain(value) => Reading::Setting { plain: true },
        // A text with a part to fill in (`{count}個`).
        None if value.chars().any(is_foreign_letter) => Reading::Text,
        None => Reading::Setting { plain: false },
    }
}

/// Is a value without spaces a number, a flag, an address, a host name or a path?
fn is_plain(value: &str) -> bool {
    let host = value.is_ascii()
        && value.contains('.')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
        && !value.ends_with('.');
    matches!(value, "true" | "false" | "localhost")
        || value.contains("://")
        || (value.contains('@') && value.contains('.'))
        || value.starts_with(['/', '~'])
        || value.starts_with("./")
        || value.starts_with("localhost:")
        || value.contains('\\')
        || value
            .trim_start_matches(['-', '+'])
            .starts_with(|c: char| c.is_ascii_digit())
        || host
}

/// Is the value one word with digits behind it (`Rowing7!`)? People make a password of a word like
/// that when a form asks for a digit. A caption has a space before a number, and a hyphen behind a
/// name that ends in one (`OAuth2-Secret`). A script without capitals has no space there.
fn is_word_and_digit(value: &str) -> bool {
    let word = value.trim_end_matches(|c: char| c.is_ascii_punctuation());
    let letters = word.trim_end_matches(|c: char| c.is_ascii_digit());
    letters.len() < word.len()
        && !letters.is_empty()
        && letters
            .chars()
            .all(|c| c.is_lowercase() || c.is_uppercase())
}

fn is_foreign_letter(c: char) -> bool {
    !c.is_ascii() && c.is_alphabetic()
}

/// `value` as words of a text, or None when it reads as something else: a key, an address, a
/// password with digits. Words hold letters of any script, joined by hyphens, apostrophes and
/// strokes, with the punctuation of a caption around them.
fn words(value: &str) -> Option<Words> {
    let around = |c: char| {
        matches!(
            c,
            '"' | '\'' | '(' | ')' | '[' | ']' | '*' | ':' | ';' | '!' | '?' | '.' | ','
        ) || (!c.is_ascii() && !c.is_alphanumeric())
    };
    let end = value.trim_end_matches([')', '"', '\'']);
    let caption = end.ends_with([':', '：', '?', '？', '…', '*']) || end.ends_with("...");
    let inner = value.trim_start_matches(around).trim_end_matches(around);
    if inner.is_empty() || inner.chars().count() > MAX_VALUE {
        return None;
    }
    let foreign = inner.chars().any(is_foreign_letter);
    // Brackets and colons stand inside a text of such letters (`密码(必填)`) as they do in one with
    // spaces. In ASCII, `name:word` is how a user and a password are written.
    let marks =
        |c: char| foreign && matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ':' | ',');
    // A script without capitals is written without spaces too.
    let no_case = |c: char| is_foreign_letter(c) && !c.is_lowercase() && !c.is_uppercase();
    let no_case = inner.chars().any(no_case);
    let mut found = Words {
        evident: caption || foreign,
        caption: caption || no_case,
        foreign,
        unusual: !no_case && inner.contains(marks),
    };
    // Every other character outside ASCII is a mark on a letter, or punctuation of the script.
    let joins = |c: char| {
        matches!(c, '-' | '\'' | '/' | '&') || marks(c) || (!c.is_ascii() && !c.is_alphanumeric())
    };
    for part in inner.split(joins) {
        let digits = part.chars().filter(|c| c.is_numeric()).count();
        let letters = part.chars().filter(|c| c.is_alphabetic()).count();
        if part.is_empty() {
            // Two marks in a row outside ASCII; two hyphens are no writing.
            if inner.is_ascii() {
                return None;
            }
            continue;
        }
        if digits + letters < part.chars().count() {
            return None;
        }
        if digits == 0 {
            // A long run of capitals is a generated key, not a word.
            let shouted = part.len() > MAX_WORD && part.bytes().all(|b| b.is_ascii_uppercase());
            if shouted || !reads_as_word(part) {
                return None;
            }
            match spelling(part) {
                Spelling::Word => {}
                Spelling::Unusual => found.unusual = true,
                Spelling::Generated => return None,
            }
            continue;
        }
        // The number of a place to fill in (`{0}`), between letters without capitals.
        if letters == 0 && digits <= SHORT_NUMBER && no_case {
            continue;
        }
        // Scripts without spaces write a number into the word.
        let foreign = part.chars().filter(|c| is_foreign_letter(*c)).count();
        let short = digits <= SHORT_NUMBER;
        if short && foreign > digits && foreign * 2 > letters && !has_case(part) {
            // At the end of the whole it can be what people put behind a password.
            found.unusual |= inner.ends_with(char::is_numeric);
            continue;
        }
        let at_an_end = part.starts_with(char::is_numeric) || part.ends_with(char::is_numeric);
        let bare = part.trim_matches(char::is_numeric);
        if digits != 1 || !at_an_end || letters < 2 || !reads_as_word(bare) {
            return None;
        }
        found.unusual = true;
    }
    Some(found)
}

/// How a run of ASCII letters is spelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Spelling {
    Word,
    /// Longer than most words, with as few vowels as letters drawn at random, or with many letters
    /// between two of them.
    Unusual,
    /// With hardly a vowel. Hardly a word is spelled like that.
    Generated,
}

/// Is `part` a run of ASCII letters drawn at random, going by its vowels?
pub(crate) fn reads_as_random_letters(part: &str) -> bool {
    spelling(part) == Spelling::Generated
}

/// Tell a word from a run of random letters by its vowels. Runs with letters outside ASCII are
/// words of a script or a language that this says nothing about.
fn spelling(part: &str) -> Spelling {
    if !part.is_ascii() {
        return Spelling::Word;
    }
    let is_vowel = |b: &u8| {
        matches!(
            b.to_ascii_lowercase(),
            b'a' | b'e' | b'i' | b'o' | b'u' | b'y'
        )
    };
    let bytes = part.as_bytes();
    let length = bytes.len();
    // Six of the 26 letters are vowels, so letters drawn at random have fewer than one in four. Most
    // words have more, but not all of them (`Passwords`, `Nachricht`).
    let vowels = bytes.iter().filter(|b| is_vowel(b)).count();
    let few = vowels * 4 < length;
    // Five consonants in a row are many in a word (`birthplace`).
    let run = bytes.split(|b| is_vowel(b)).map(<[u8]>::len).max();
    let long_run = run > Some(5);
    // A single vowel carries up to seven letters of a word (`Schritt`, `strings`), hardly ever more.
    // Few vowels and a long run together stand in compounds of up to eleven letters
    // (`Fortschritt`), and hardly in a longer one (`Durchschnitt`).
    if (length > 7 && vowels * 7 < length) || (length > 11 && few && long_run) {
        return Spelling::Generated;
    }
    // An abbreviation has none (`TLS`, `HTTPS`).
    let short = length <= 3 || (length <= 5 && bytes.iter().all(u8::is_ascii_uppercase));
    if length > MAX_WORD || long_run || (few && !short) {
        Spelling::Unusual
    } else {
        Spelling::Word
    }
}

fn has_case(text: &str) -> bool {
    text.chars().any(|c| c.is_lowercase() || c.is_uppercase())
}

/// The form of `value`, if it is a digest: MD5, SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512 in
/// hexadecimal, or MD5, SHA-1, SHA-256 or SHA-512 in Base64 with its padding.
fn digest(value: &str) -> Option<Digest> {
    let is_hex = |letters: std::ops::RangeInclusive<u8>| {
        value
            .bytes()
            .all(|b| b.is_ascii_digit() || letters.contains(&b))
    };
    match value.len() {
        32 | 40 | 56 | 64 | 96 | 128 if is_hex(b'a'..=b'f') || is_hex(b'A'..=b'F') => {
            Some(Digest::Hex(value.len()))
        }
        24 | 28 | 44 | 88 if value.ends_with('=') => {
            let body = value.trim_end_matches('=');
            let coded = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_');
            (value.len() - body.len() <= 2 && body.bytes().all(coded))
                .then_some(Digest::Base64(value.len()))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Text

/// The text of a value as people read it: escapes and character references decoded.
fn json_text(raw: &[u8]) -> String {
    let raw = raw.get(..MAX_VALUE).unwrap_or(raw);
    let text = String::from_utf8_lossy(raw);
    if text.contains('\\') {
        cut_text(&decode_data_escapes(&text))
    } else {
        cut_text(&text)
    }
}

/// `text` with every character reference (`&ntilde;`, `&#241;`) as one letter, and cut.
fn cut_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(MAX_VALUE));
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('&') {
        out.push_str(before);
        let length = after
            .bytes()
            .take(10)
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'#')
            .count();
        let reference = length > 1 && after.as_bytes().get(length) == Some(&b';');
        out.push(if reference { 'é' } else { '&' });
        rest = if reference {
            after.get(length + 1..).unwrap_or_default()
        } else {
            after
        };
        if out.len() > MAX_VALUE {
            return out;
        }
    }
    out.push_str(rest);
    if let Some((end, _)) = out.char_indices().nth(MAX_VALUE) {
        out.truncate(end);
    }
    out
}

fn is_bare(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.' | b'_' | b'$') || b >= 0x80
}

fn after_space(bytes: &[u8], from: usize) -> usize {
    let rest = bytes.get(from..).unwrap_or_default();
    from + rest.iter().take_while(|b| b.is_ascii_whitespace()).count()
}

/// The place after the next `mark`, or the end.
fn find(bytes: &[u8], from: usize, mark: &[u8]) -> usize {
    let rest = bytes.get(from..).unwrap_or_default();
    let at = rest.windows(mark.len()).position(|w| w == mark);
    at.map_or(bytes.len(), |at| from + at + mark.len())
}

/// The quote that ends the string whose first quote stands at `start`, or the end of its line.
fn end_of_string(bytes: &[u8], start: usize) -> usize {
    let quote = bytes.get(start).copied();
    let mut i = start + 1;
    while let Some(b) = bytes.get(i) {
        match b {
            b'\\' => i += 2,
            b'\n' => return i,
            _ if Some(*b) == quote => return i,
            _ => i += 1,
        }
    }
    bytes.len()
}
