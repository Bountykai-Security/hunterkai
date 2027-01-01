//! What Python code does with the settings of an environment, read from its text.
//!
//! The files of a scan are asked about settings after the workers that analyse them are done, so
//! this reader has to come to an end soon with any text. It builds no tree: it goes over the text
//! once, statement by statement, and every step is paid for by the text it reads.
//!
//! It notes each place that uses a class or a module of settings ([`Use`]), and whether the code
//! asks for the settings of development by name there:
//!
//! * the statement stands in a branch whose test does (`if stage == "local":`, `case "dev":`), or
//!   the value in a conditional expression whose test does;
//! * it is the entry of a table that names an environment for development, and the table has one
//!   for production (`{"local": LocalSettings, "production": ProductionSettings}`).
//!
//! Every other use is one that happens to whoever says nothing: the entry `default` of such a
//! table, the fallback of a lookup, the last `return` of a function, an attribute read from the
//! class. An import, the name of a class in a type and `__all__` use nothing.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::ops::Range;

use super::{Source, Words, last_name};
use crate::names::normalize_name;

/// The names a reader looks for.
pub(super) trait Wanted {
    /// Can a module with this last name be one of those asked for?
    fn module(&self, last: &str) -> bool;
    /// Is this the name of a constant asked for?
    fn constant(&self, name: &str) -> bool;
}

/// What the text of one file says.
#[derive(Default)]
pub(super) struct PythonText<'t> {
    pub classes: Vec<ClassText<'t>>,
    pub imports: Vec<Import<'t>>,
    pub uses: Vec<Use<'t>>,
    /// The environments for development that the code chooses without being asked, by the start
    /// that their names share.
    pub chosen: HashSet<String>,
    /// Texts to which code adds the rest of a module's name (`"site.settings." + stage`).
    pub openings: Vec<&'t str>,
    /// The wanted constants whose name occurs.
    pub constants: HashSet<&'t str>,
    /// A setting gets a value at the top of the module.
    pub assigns_settings: bool,
    /// The text ends inside a bracket or a text: what it says is not known.
    pub is_cut: bool,
}

/// A class: its name, and the last names of its bases as the module they come from calls them.
pub(super) struct ClassText<'t> {
    pub name: &'t str,
    pub bases: Vec<&'t str>,
}

/// `from package import names`, or `import package.module`.
pub(super) struct Import<'t> {
    /// The parts of the module's name, from the top of the scan.
    pub from: Vec<&'t str>,
    pub names: Vec<&'t str>,
    pub is_asked: bool,
    branch: Branch,
}

/// A place that uses a class or a module for something.
pub(super) struct Use<'t> {
    pub what: Named<'t>,
    pub is_asked: bool,
    branch: Branch,
}

pub(super) enum Named<'t> {
    /// A class, by its last name.
    Class(&'t str),
    /// A module or a file, by a name in a text.
    Module { name: &'t str, how: Naming },
}

/// How a text names a module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Naming {
    /// It is one name among others, or all of the text.
    Name,
    /// It names a module without the folders above it: the value of the variable from which a
    /// framework reads the name of its settings, or a file (`"dev.py"`).
    Settings,
}

/// The branch of an `if` statement a statement stands in directly. The chain 0 is none.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Branch {
    chain: usize,
    number: usize,
}

/// A statement that holds others.
#[derive(Clone, Copy, Default)]
struct Block {
    indent: usize,
    /// What it holds runs only when somebody asks for settings for development.
    is_asked: bool,
    /// It belongs to a class for development: what is chosen there is chosen for that class.
    is_development: bool,
    branch: Branch,
}

/// The environment a word speaks of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Environment {
    Development,
    Production,
    Other,
}

/// Longest text that can be the name of an environment, or of what chooses one.
const WORD_LENGTH: usize = 64;
/// The name under which tables and functions say what whoever says nothing gets.
const DEFAULT: &str = "default";
/// Python itself reads no code with more open brackets.
const OPEN_BRACKETS: usize = 200;

pub(super) fn read<'t>(
    words: &Words<'_>,
    source: &Source<'t>,
    wanted: &dyn Wanted,
) -> PythonText<'t> {
    let mut reader = Reader {
        words,
        source,
        wanted,
        out: PythonText::default(),
        aliases: HashMap::new(),
        environments: HashMap::new(),
        blocks: Vec::new(),
        chains: 0,
        production: HashMap::new(),
    };
    let mut statements = Statements::new(source.text);
    let mut tokens = Vec::new();
    while let Some(indent) = statements.read(&mut tokens) {
        reader.statement(indent, &tokens);
    }
    reader.out.is_cut = statements.is_cut();
    reader.close_choices();
    reader.out
}

struct Reader<'r, 't> {
    words: &'r Words<'r>,
    source: &'r Source<'t>,
    wanted: &'r dyn Wanted,
    out: PythonText<'t>,
    /// The names that imports give to classes for development.
    aliases: HashMap<&'t str, &'t str>,
    environments: HashMap<&'t str, Environment>,
    blocks: Vec<Block>,
    chains: usize,
    /// The branches, by their chain, that name a module for production: the first one, and
    /// whether there is another.
    production: HashMap<usize, (usize, bool)>,
}

impl<'t> Reader<'_, 't> {
    fn statement(&mut self, indent: usize, tokens: &[Token<'t>]) {
        let mut before = None;
        while let Some(block) = self.blocks.pop_if(|b| b.indent >= indent) {
            before = Some(block).filter(|b| b.indent == indent);
        }
        let around = self.blocks.last().copied().unwrap_or_default();
        let Some((header, body)) = compound(tokens) else {
            return self.simple(tokens, around);
        };
        let keyword = header.first().map_or("", |t| t.text);
        // Another branch of the `if` statement right before.
        let chained = before.filter(|b| b.branch.chain != 0 && matches!(keyword, "elif" | "else"));
        let branch = match chained {
            Some(b) => Branch {
                number: b.branch.number + 1,
                ..b.branch
            },
            None if keyword == "if" => {
                self.chains += 1;
                Branch {
                    chain: self.chains,
                    number: 0,
                }
            }
            None => Branch::default(),
        };
        let test = header.get(1..).unwrap_or_default();
        let asks = match keyword {
            "if" | "elif" => self.asks_for_development(test, false),
            "case" => self.asks_for_development(test, true),
            _ => false,
        };
        match keyword {
            "class" => self.class(test, around),
            "def" | "async" => self.expression(&without_types_of_function(header), around, false),
            _ => self.expression(test, around, false),
        }
        let is_development = keyword == "class"
            && header
                .get(1)
                .is_some_and(|name| self.is_class_for_development(name.text));
        let block = Block {
            indent,
            is_asked: around.is_asked || asks,
            is_development: around.is_development || is_development,
            branch,
        };
        self.simple(body, block);
        self.blocks.push(block);
    }

    /// A statement that holds no others.
    fn simple(&mut self, tokens: &[Token<'t>], block: Block) {
        let Some(first) = tokens.first() else { return };
        match first.text {
            "from" | "import" if first.kind == Kind::Name => self.import(tokens, block),
            "__all__" => {}
            _ => {
                let is_setting = |name: &str| {
                    name.starts_with(|c: char| c.is_ascii_uppercase())
                        && !name.contains(|c: char| c.is_ascii_lowercase())
                };
                self.out.assigns_settings |= self.blocks.is_empty()
                    && block.branch == Branch::default()
                    && first.kind == Kind::Name
                    && is_setting(first.text)
                    && tokens.get(1).is_some_and(|t| t.is_sign("="));
                match type_of_variable(tokens) {
                    Some(range) => {
                        let mut kept = tokens.to_vec();
                        kept.drain(range);
                        self.expression(&kept, block, false);
                    }
                    None => self.expression(tokens, block, false),
                }
            }
        }
    }

    fn import(&mut self, tokens: &[Token<'t>], block: Block) {
        let is_from = tokens.first().is_some_and(|t| t.text == "from");
        let at = tokens.iter().position(|t| t.is_name("import"));
        let Some((module, list)) = at.and_then(|at| tokens.split_at_checked(at)) else {
            return;
        };
        let entries = list
            .get(1..)
            .unwrap_or_default()
            .split(|t| t.is_sign(",") || t.is_sign("(") || t.is_sign(")"))
            .filter(|entry| !entry.is_empty());
        if !is_from {
            for entry in entries {
                let end = entry.iter().position(|t| t.is_name("as"));
                let from = names_of(entry.get(..end.unwrap_or(entry.len())).unwrap_or_default());
                self.add_import(from, Vec::new(), block);
            }
            return;
        }
        let mut names = Vec::new();
        for entry in entries {
            let Some(name) = entry.first().filter(|t| t.kind == Kind::Name) else {
                continue;
            };
            names.push(name.text);
            let alias = entry
                .get(2)
                .filter(|_| entry.get(1).is_some_and(|t| t.is_name("as")));
            if let Some(alias) = alias
                && !block.is_asked
                && self.is_class_for_development(name.text)
            {
                self.aliases.insert(alias.text, name.text);
            }
            self.note_constant(name.text);
        }
        let dots = module.iter().filter(|t| t.is_sign(".")).count();
        let names_there = names_of(module.get(1..).unwrap_or_default());
        // Between two names stands a dot as well; the others lead up.
        let up = dots.saturating_sub(names_there.len().saturating_sub(1));
        if let Some(from) = self.source.absolute(up, names_there) {
            self.add_import(from, names, block);
        }
    }

    fn add_import(&mut self, from: Vec<&'t str>, names: Vec<&'t str>, block: Block) {
        let mut all = names.iter().chain(from.last());
        if all.any(|name| self.environment(name) == Environment::Production) {
            self.note_production(block.branch);
        }
        self.out.imports.push(Import {
            from,
            names,
            is_asked: block.is_asked,
            branch: block.branch,
        });
    }

    /// A class by what stands behind the word `class`.
    fn class(&mut self, tokens: &[Token<'t>], block: Block) {
        let Some((name, bases)) = tokens.split_first() else {
            return;
        };
        self.out.classes.push(ClassText {
            name: name.text,
            bases: Vec::new(),
        });
        self.expression(bases, block, true);
    }

    /// Read a statement, or the head of one, for the settings it uses. `is_class`: these are the
    /// bases of the last class.
    fn expression(&mut self, tokens: &[Token<'t>], block: Block, is_class: bool) {
        let statement = Statement {
            tokens,
            block,
            target_chooses: OnceCell::new(),
        };
        let mut frames = vec![Frame::default()];
        let mut how = Naming::Name;
        let mut at = 0;
        while let Some(&token) = tokens.get(at) {
            let start = at;
            at += 1;
            let depth = frames.len();
            let Some(frame) = frames.last_mut() else {
                return;
            };
            match (token.kind, token.text) {
                (Kind::Sign, "(" | "[" | "{") => frames.push(Frame::open(tokens, start)),
                (Kind::Sign, ")" | "]" | "}") => {
                    frame.end_entry();
                    if depth > 1
                        && let Some(inner) = frames.pop()
                        && let Some(outer) = frames.last_mut()
                    {
                        self.close(inner, outer);
                    }
                }
                (Kind::Sign, ",") => {
                    frame.end_entry();
                    frame.entry = at;
                }
                (Kind::Sign, "=") => frame.decided.append(&mut frame.waiting),
                (Kind::Name, "if") => {
                    frame.decided.append(&mut frame.tested);
                    std::mem::swap(&mut frame.tested, &mut frame.waiting);
                    frame.test = at;
                }
                (Kind::Name, "else") => {
                    let test = tokens.get(frame.test..start).unwrap_or_default();
                    if !frame.tested.is_empty() && self.asks_for_development(test, false) {
                        self.ask(frame.tested.drain(..));
                    }
                    frame.decided.append(&mut frame.tested);
                    frame.decided.append(&mut frame.waiting);
                }
                (Kind::Name, _) => {
                    let end = chain_end(tokens, start);
                    let is_base = is_class
                        && depth == 2
                        && start == frame.entry
                        && tokens
                            .get(end)
                            .is_some_and(|t| t.is_sign(",") || t.is_sign(")"));
                    self.names(&statement, start..end, is_base, frame);
                    at = end;
                }
                (Kind::Text, text) => {
                    if self
                        .words
                        .development
                        .settings_variables
                        .iter()
                        .any(|v| v == text)
                    {
                        how = Naming::Settings;
                    }
                    self.text(&statement, start, how, frame);
                }
                _ => {}
            }
        }
    }

    /// The code asks for the settings of development at these uses.
    fn ask(&mut self, uses: impl Iterator<Item = usize>) {
        for i in uses {
            if let Some(used) = self.out.uses.get_mut(i) {
                used.is_asked = true;
            }
        }
    }

    /// Join what a closed bracket held to the entry around it.
    fn close(&mut self, mut inner: Frame<'t>, outer: &mut Frame<'t>) {
        let is_table = matches!(inner.bracket, "[" | "{") && !inner.is_behind_value;
        if is_table && inner.has_production {
            self.ask(inner.of_environment.drain(..));
        }
        outer.waiting.append(&mut inner.settled);
        outer.waiting.append(&mut inner.of_environment);
        outer.has_production |= inner.has_production;
        // The entry is a record that names its environment (`{"stage": "local", ...}`).
        outer.entry_is_for_development |= inner.names_development;
    }

    /// The dotted name at the tokens `at`.
    fn names(
        &mut self,
        statement: &Statement<'_, 't>,
        at: Range<usize>,
        is_base: bool,
        frame: &mut Frame<'t>,
    ) {
        let start = at.start;
        let parts = names_of(statement.tokens.get(at).unwrap_or_default());
        for (i, &part) in parts.iter().enumerate() {
            self.note_constant(part);
            let name = match self.aliases.get(part) {
                Some(name) if i == 0 => name,
                _ => part,
            };
            if is_base && i + 1 == parts.len() {
                if let Some(class) = self.out.classes.last_mut() {
                    class.bases.push(name);
                }
                continue;
            }
            match self.environment(name) {
                Environment::Production => frame.has_production = true,
                Environment::Development if starts_a_class(name) => {
                    self.add_use(Named::Class(name), statement.block, frame);
                }
                _ => {}
            }
        }
        // A member of an enumeration of environments (`Stage.LOCAL`).
        let is_member = parts.len() > 1 || statement.before(start).is_some_and(|t| t.is_sign("."));
        if let Some(&member) = parts.last().filter(|_| is_member)
            && !member.contains(char::is_lowercase)
            && self.environment(member) == Environment::Development
        {
            self.word_for_development(statement, start, member, frame);
        }
    }

    /// The text at the token `at`, for the environment, the class or the module it names.
    fn text(
        &mut self,
        statement: &Statement<'_, 't>,
        at: usize,
        how: Naming,
        frame: &mut Frame<'t>,
    ) {
        let text = statement.tokens.get(at).map_or("", |t| t.text);
        let environment = if is_word(text) {
            self.environment(text)
        } else {
            Environment::Other
        };
        match environment {
            Environment::Production => frame.has_production = true,
            Environment::Development => self.word_for_development(statement, at, text, frame),
            Environment::Other => {}
        }
        self.note_constant(text);
        self.out.openings.extend(opening_of(text));
        for found in super::NAME.find_iter(text) {
            let name = found.as_str().trim_end_matches(".py");
            let last = last_name(name);
            let how = if name.len() < found.len() {
                Naming::Settings
            } else {
                how
            };
            let is_whole = found.len() == text.len();
            let is_name = is_whole || name.contains(['.', '/']);
            // `package.module:Class`, `f"{Class().key}"`
            let is_member = text
                .get(..found.start())
                .is_some_and(|before| before.ends_with([':', '{']));
            if is_name || is_member {
                for part in name.split(['.', '/']) {
                    if self.is_class_for_development(part) {
                        self.add_use(Named::Class(part), statement.block, frame);
                    }
                }
            }
            if !is_name {
                continue;
            }
            if self.environment(last) == Environment::Production {
                self.note_production(statement.block.branch);
            }
            // The word alone names the environment, not the module of the same name.
            let is_environment = environment == Environment::Development && how == Naming::Name;
            if !is_environment && self.wanted.module(last) {
                self.add_use(Named::Module { name, how }, statement.block, frame);
            }
        }
    }

    fn add_use(&mut self, what: Named<'t>, block: Block, frame: &mut Frame<'t>) {
        if !block.is_asked {
            frame.waiting.push(self.out.uses.len());
        }
        self.out.uses.push(Use {
            what,
            is_asked: block.is_asked,
            branch: block.branch,
        });
    }

    /// The name of an environment for development stands at the token `at`: does the code choose
    /// it there, for whoever says nothing?
    fn word_for_development(
        &mut self,
        statement: &Statement<'_, 't>,
        at: usize,
        word: &'t str,
        frame: &mut Frame<'t>,
    ) {
        frame.entry_is_for_development = true;
        frame.names_development = true;
        let block = statement.block;
        if !block.is_asked && !block.is_development && self.is_chosen(statement, at, frame) {
            let word = normalize_name(word);
            let word = super::short_environment(&word);
            self.out.chosen.insert(word.to_string());
        }
    }

    fn is_chosen(&self, statement: &Statement<'_, 't>, at: usize, frame: &Frame<'t>) -> bool {
        let Some(before) = statement.before(at) else {
            return false;
        };
        let chooses = |t: &Token<'_>| {
            t.text.len() <= WORD_LENGTH
                && self
                    .words
                    .development
                    .choosers
                    .is_match(&normalize_name(t.text))
        };
        // The setting that the statement gives a value: not one named for the environment.
        let target_chooses = || {
            *statement.target_chooses.get_or_init(|| {
                let mut names = statement.target().iter();
                names.any(|t| {
                    matches!(t.kind, Kind::Name | Kind::Text)
                        && chooses(t)
                        && !self.words.is_for_development(t.text)
                })
            })
        };
        let owner = statement
            .tokens
            .get(frame.owner.clone())
            .unwrap_or_default();
        let owner_chooses = || {
            *frame
                .owner_chooses
                .get_or_init(|| owner.iter().any(chooses))
        };
        let is_call = frame.bracket == "(" && frame.is_behind_value;
        match (before.kind, before.text) {
            (Kind::Name, "or" | "else" | "return") => true,
            // The first argument of a call, and one behind another.
            (Kind::Sign, "(") => is_call && (owner_chooses() || target_chooses()),
            (Kind::Sign, ",") if is_call => {
                let readers = &self.words.development.readers;
                let first = statement.tokens.get(frame.owner.end + 1);
                owner
                    .last()
                    .is_some_and(|t| readers.iter().any(|r| r == t.text))
                    || first.is_some_and(|t| t.kind == Kind::Text && chooses(t))
                    || owner_chooses()
                    || target_chooses()
            }
            (Kind::Sign, "[") => frame.is_behind_value && owner_chooses(),
            // A setting, a parameter or an argument.
            (Kind::Sign, "=") if frame.bracket.is_empty() => target_chooses(),
            (Kind::Sign, "=") => statement
                .tokens
                .get(frame.entry)
                .is_some_and(|t| t.text == DEFAULT || chooses(t)),
            // The entry of a table that says which other entry counts.
            (Kind::Sign, ":") => {
                frame.bracket == "{"
                    && statement
                        .tokens
                        .get(frame.entry)
                        .is_some_and(|t| t.text == DEFAULT)
            }
            _ => false,
        }
    }

    /// Does the test come out true only for whoever names an environment for development
    /// (`stage == "local"`, `stage in ("dev", "local")`, `os.environ.get("DEV")`)? `is_case`: it
    /// is the pattern of a `case`.
    fn asks_for_development(&mut self, test: &[Token<'t>], is_case: bool) -> bool {
        // Each side of an `or` has to.
        test.split(|t| t.is_name("or") || is_case && t.is_sign("|"))
            .all(|side| self.side_asks_for_development(side, is_case))
    }

    fn side_asks_for_development(&mut self, side: &[Token<'t>], is_case: bool) -> bool {
        let compares = is_case || side.iter().any(|t| t.is_sign("==") || t.is_name("in"));
        let mut asks = false;
        for (i, token) in side.iter().enumerate() {
            let names_nothing = match token.kind {
                Kind::Sign => token.text == "!=",
                Kind::Name => matches!(token.text, "not" | "None" | "else"),
                Kind::Text => token.text.is_empty(),
                Kind::Other => false,
            };
            let environment = match token.kind {
                Kind::Name | Kind::Text if is_word(token.text) => self.environment(token.text),
                _ => Environment::Other,
            };
            if names_nothing || environment == Environment::Production {
                return false;
            }
            let before = i.checked_sub(1).and_then(|i| side.get(i));
            let is_named = match token.kind {
                // A variable that is set for development, read without a fallback, or a word
                // that something is compared with.
                Kind::Text => {
                    compares
                        || before.is_some_and(|t| t.is_sign("(") || t.is_sign("["))
                            && side
                                .get(i + 1)
                                .is_some_and(|t| t.is_sign(")") || t.is_sign("]"))
                }
                _ => compares && before.is_some_and(|t| t.is_sign(".")),
            };
            asks |= is_named && environment == Environment::Development;
        }
        asks
    }

    fn environment(&mut self, word: &'t str) -> Environment {
        if word.len() > WORD_LENGTH {
            return Environment::Other;
        }
        let words = self.words;
        *self.environments.entry(word).or_insert_with(|| {
            let name = normalize_name(word);
            if words.production.is_match(&name) {
                Environment::Production
            } else if words.places.is_match(&name) {
                Environment::Development
            } else {
                Environment::Other
            }
        })
    }

    fn is_class_for_development(&mut self, name: &'t str) -> bool {
        starts_a_class(name) && self.environment(name) == Environment::Development
    }

    fn note_constant(&mut self, name: &'t str) {
        if self.wanted.constant(name) {
            self.out.constants.insert(name);
        }
    }

    /// The branch names a module for production.
    fn note_production(&mut self, branch: Branch) {
        if branch.chain == 0 {
            return;
        }
        let first = self.production.entry(branch.chain);
        let (first, more) = first.or_insert((branch.number, false));
        *more |= *first != branch.number;
    }

    /// A module that one branch of an `if` statement loads is a choice when another branch
    /// loads the one for production.
    fn close_choices(&mut self) {
        let production = &self.production;
        let has_other = |branch: Branch| {
            let named = production.get(&branch.chain);
            named.is_some_and(|(first, more)| *more || *first != branch.number)
        };
        for import in &mut self.out.imports {
            import.is_asked |= has_other(import.branch);
        }
        for used in &mut self.out.uses {
            used.is_asked |= matches!(used.what, Named::Module { .. }) && has_other(used.branch);
        }
    }
}

/// A statement that is read for the settings it uses.
struct Statement<'s, 't> {
    tokens: &'s [Token<'t>],
    block: Block,
    /// Does it give a value to a setting that chooses an environment (`STAGE = ...`)?
    target_chooses: OnceCell<bool>,
}

impl<'t> Statement<'_, 't> {
    fn before(&self, at: usize) -> Option<&Token<'t>> {
        self.tokens.get(at.checked_sub(1)?)
    }

    /// The tokens before its first equals sign outside of brackets.
    fn target(&self) -> &[Token<'t>] {
        let mut depth = 0usize;
        let equals = self.tokens.iter().position(|t| {
            depth = t.depth_after(depth);
            depth == 0 && t.is_sign("=")
        });
        self.tokens.get(..equals.unwrap_or(0)).unwrap_or_default()
    }
}

/// An open bracket of a statement, or the statement itself. The lists hold indexes of uses that
/// nothing asked for so far.
#[derive(Default)]
struct Frame<'t> {
    /// The bracket; empty for the statement.
    bracket: &'t str,
    /// It is that of a call or a lookup.
    is_behind_value: bool,
    /// The tokens of the name called or looked up in.
    owner: Range<usize>,
    /// Does that name speak of choosing an environment?
    owner_chooses: OnceCell<bool>,
    /// Where the current entry starts.
    entry: usize,
    /// The current entry names an environment for development.
    entry_is_for_development: bool,
    /// Some entry does so itself.
    names_development: bool,
    has_production: bool,
    /// Those of the current entry.
    waiting: Vec<usize>,
    /// Those of the current entry that stand before the test of a conditional expression, and
    /// where that test starts.
    tested: Vec<usize>,
    test: usize,
    /// Those of the current entry that no such test can concern any more.
    decided: Vec<usize>,
    /// Those of entries that name an environment for development.
    of_environment: Vec<usize>,
    /// Those of all other entries.
    settled: Vec<usize>,
}

impl<'t> Frame<'t> {
    /// The bracket at the token `at`.
    fn open(tokens: &[Token<'t>], at: usize) -> Frame<'t> {
        let before = at.checked_sub(1).and_then(|i| tokens.get(i));
        let is_behind_value = before.is_some_and(|t| {
            t.kind == Kind::Name && !is_keyword(t.text) || t.is_sign(")") || t.is_sign("]")
        });
        Frame {
            bracket: tokens.get(at).map_or("", |t| t.text),
            is_behind_value,
            owner: if is_behind_value {
                chain_before(tokens, at)
            } else {
                at..at
            },
            entry: at + 1,
            ..Frame::default()
        }
    }

    fn end_entry(&mut self) {
        let to = if self.entry_is_for_development {
            &mut self.of_environment
        } else {
            &mut self.settled
        };
        to.append(&mut self.waiting);
        to.append(&mut self.tested);
        to.append(&mut self.decided);
        self.entry_is_for_development = false;
    }
}

/// The head of a statement that holds others, and what follows it on the same line.
fn compound<'s, 't>(tokens: &'s [Token<'t>]) -> Option<(&'s [Token<'t>], &'s [Token<'t>])> {
    let first = tokens.first().filter(|t| t.kind == Kind::Name)?;
    let is_compound = match first.text {
        "if" | "elif" | "else" | "for" | "while" | "with" | "try" | "except" | "finally"
        | "def" | "class" | "async" => true,
        // Also ordinary names.
        "match" | "case" => tokens
            .get(1)
            .is_some_and(|t| !["=", ":", ".", ",", ")"].iter().any(|s| t.is_sign(s))),
        _ => false,
    };
    if !is_compound {
        return None;
    }
    let mut depth = 0usize;
    let colon = tokens.iter().position(|t| {
        depth = t.depth_after(depth);
        depth == 0 && t.is_sign(":")
    })?;
    let (header, body) = tokens.split_at_checked(colon)?;
    Some((header, body.get(1..)?))
}

/// The tokens of the type in `name: type = value`. None when there is none, and for a type that
/// calls something.
fn type_of_variable(tokens: &[Token<'_>]) -> Option<Range<usize>> {
    let first = tokens.first()?;
    if first.kind != Kind::Name || is_keyword(first.text) {
        return None;
    }
    let mut depth = 0usize;
    let mut colon = None;
    for (i, token) in tokens.iter().enumerate() {
        depth = token.depth_after(depth);
        match colon {
            None if token.is_name("lambda") || token.is_sign("=") => return None,
            None if depth == 0 && token.is_sign(":") => colon = Some(i),
            Some(_) if token.is_sign("(") => return None,
            Some(colon) if depth == 0 && token.is_sign("=") => return Some(colon..i),
            _ => {}
        }
    }
    colon.map(|colon| colon..tokens.len())
}

/// The head of a function without the types of its parameters and of its result. A head that
/// calls something keeps them, because a framework may make a parameter from its type.
fn without_types_of_function<'t>(header: &[Token<'t>]) -> Vec<Token<'t>> {
    let calls = header.iter().filter(|t| t.is_sign("(")).count() > 1;
    if calls || header.iter().any(|t| t.is_name("lambda")) {
        return header.to_vec();
    }
    let mut out = Vec::with_capacity(header.len());
    let mut depth = 0usize;
    let mut is_type = false;
    for token in header {
        let outside = depth;
        depth = token.depth_after(depth);
        if token.is_sign("->") {
            break;
        }
        if outside <= 1 && (token.is_sign(",") || token.is_sign("=") || token.is_sign(")")) {
            is_type = false;
        } else if outside == 1 && token.is_sign(":") {
            is_type = true;
        }
        if !is_type {
            out.push(*token);
        }
    }
    out
}

/// Behind the last token of the dotted name that starts at `start`.
fn chain_end(tokens: &[Token<'_>], start: usize) -> usize {
    let mut end = start + 1;
    while tokens.get(end).is_some_and(|t| t.is_sign("."))
        && tokens.get(end + 1).is_some_and(|t| t.kind == Kind::Name)
    {
        end += 2;
    }
    end
}

/// The tokens of the dotted name that ends before `end`. What a call or a lookup before it gives
/// has no name.
fn chain_before(tokens: &[Token<'_>], end: usize) -> Range<usize> {
    let mut start = end;
    while let Some(i) = start.checked_sub(1)
        && let Some(token) = tokens.get(i)
        && (token.is_sign(".") || token.kind == Kind::Name && !is_keyword(token.text))
    {
        start = i;
    }
    start..end
}

fn names_of<'t>(tokens: &[Token<'t>]) -> Vec<&'t str> {
    let names = tokens.iter().filter(|t| t.kind == Kind::Name);
    names.map(|t| t.text).collect()
}

/// Can this be the name of a class, by its first letter?
fn starts_a_class(name: &str) -> bool {
    name.starts_with(char::is_uppercase)
}

fn is_word(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= WORD_LENGTH
        && text.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// The name in a text that ends with a dot or a slash, or goes on with something the code fills
/// in (`"site.settings."`, `f"config/{stage}.py"`).
fn opening_of(text: &str) -> Option<&str> {
    let fixed = text.split(['{', '%']).next()?;
    let name = fixed.strip_suffix(['.', '/'])?;
    name.rsplit(char::is_whitespace).next()
}

fn is_keyword(name: &str) -> bool {
    matches!(
        name,
        "and"
            | "as"
            | "assert"
            | "await"
            | "del"
            | "elif"
            | "else"
            | "for"
            | "from"
            | "global"
            | "if"
            | "import"
            | "in"
            | "is"
            | "lambda"
            | "nonlocal"
            | "not"
            | "or"
            | "raise"
            | "return"
            | "while"
            | "with"
            | "yield"
    )
}

// ---------------------------------------------------------------------------------------------
// Tokens

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Name,
    /// A string, without its quotes and as written.
    Text,
    Sign,
    /// A number.
    Other,
}

#[derive(Clone, Copy, Debug)]
struct Token<'t> {
    kind: Kind,
    text: &'t str,
}

impl Token<'_> {
    fn is_sign(&self, sign: &str) -> bool {
        self.kind == Kind::Sign && self.text == sign
    }

    fn is_name(&self, name: &str) -> bool {
        self.kind == Kind::Name && self.text == name
    }

    /// How many brackets are open behind this token, when `depth` were before it.
    fn depth_after(&self, depth: usize) -> usize {
        match (self.kind, self.text) {
            (Kind::Sign, "(" | "[" | "{") => depth + 1,
            (Kind::Sign, ")" | "]" | "}") => depth.saturating_sub(1),
            _ => depth,
        }
    }
}

/// The statements of a text, each as its tokens. Comments are left out.
struct Statements<'t> {
    text: &'t str,
    at: usize,
    /// How far the current line is indented, once it is known.
    indent: Option<usize>,
    /// Open brackets.
    depth: usize,
    /// It is no code that Python would read: a text over several lines has no end, or too many
    /// brackets are open.
    is_broken: bool,
}

impl<'t> Statements<'t> {
    fn new(text: &'t str) -> Statements<'t> {
        Statements {
            text: text.trim_start_matches('\u{feff}'),
            at: 0,
            indent: None,
            depth: 0,
            is_broken: false,
        }
    }

    fn is_cut(&self) -> bool {
        self.depth > 0 || self.is_broken
    }

    fn byte(&self, at: usize) -> Option<u8> {
        self.text.as_bytes().get(at).copied()
    }

    fn since(&self, start: usize) -> &'t str {
        self.text.get(start..self.at).unwrap_or_default()
    }

    /// Read the next statement into `out`. The answer is its indentation; None at the end.
    fn read(&mut self, out: &mut Vec<Token<'t>>) -> Option<usize> {
        out.clear();
        let mut line = self.at;
        while let Some(byte) = self.byte(self.at) {
            let start = self.at;
            let mut kind = Kind::Sign;
            self.at += 1;
            match byte {
                b'\n' | b';' if self.depth == 0 => {
                    let indent = self.indent;
                    if byte == b'\n' {
                        self.indent = None;
                        line = self.at;
                    }
                    if out.is_empty() {
                        continue;
                    }
                    return Some(indent.unwrap_or_default());
                }
                b'\n' | b' ' | b'\t' | b'\r' | b'\x0c' => continue,
                // A backslash joins two lines.
                b'\\' => {
                    if self.byte(self.at) == Some(b'\r') {
                        self.at += 1;
                    }
                    if self.byte(self.at) == Some(b'\n') {
                        self.at += 1;
                    }
                    continue;
                }
                b'#' => {
                    self.skip_while(|b| b != b'\n');
                    continue;
                }
                b'"' | b'\'' => {
                    let text = self.string(byte);
                    self.push(out, line, start, Kind::Text, text);
                    continue;
                }
                b'0'..=b'9' => {
                    self.skip_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'));
                    kind = Kind::Other;
                }
                b'(' | b'[' | b'{' if self.depth == OPEN_BRACKETS => {
                    self.is_broken = true;
                    self.at = self.text.len();
                    out.clear();
                    return None;
                }
                b'(' | b'[' | b'{' => self.depth += 1,
                b')' | b']' | b'}' => self.depth = self.depth.saturating_sub(1),
                _ if is_name_byte(byte) => {
                    self.skip_while(is_name_byte);
                    let is_prefix = self.since(start).len() <= 2
                        && self
                            .since(start)
                            .bytes()
                            .all(|b| b"rbuft".contains(&b.to_ascii_lowercase()));
                    let quote = self.byte(self.at).filter(|b| matches!(b, b'"' | b'\''));
                    if let (true, Some(quote)) = (is_prefix, quote) {
                        self.at += 1;
                        let text = self.string(quote);
                        self.push(out, line, start, Kind::Text, text);
                        continue;
                    }
                    kind = Kind::Name;
                }
                _ => {
                    let two = self.text.get(start..start + 2).unwrap_or_default();
                    if matches!(
                        two,
                        "==" | "!=" | "<=" | ">=" | "->" | ":=" | "+=" | "-=" | "*=" | "/=" | "|="
                    ) {
                        self.at += 1;
                    }
                }
            }
            let text = self.since(start);
            self.push(out, line, start, kind, text);
        }
        (!out.is_empty()).then(|| self.indent.unwrap_or_default())
    }

    fn push(
        &mut self,
        out: &mut Vec<Token<'t>>,
        line: usize,
        start: usize,
        kind: Kind,
        text: &'t str,
    ) {
        if out.is_empty() && self.indent.is_none() {
            let before = self.text.as_bytes().get(line..start).unwrap_or_default();
            self.indent = Some(before.iter().fold(0, |width, byte| match byte {
                b'\t' => (width / 8 + 1) * 8,
                b' ' => width + 1,
                _ => width,
            }));
        }
        out.push(Token { kind, text });
    }

    fn skip_while(&mut self, holds: impl Fn(u8) -> bool) {
        while self.byte(self.at).is_some_and(&holds) {
            self.at += 1;
        }
    }

    /// The content of a string whose first quote was read.
    fn string(&mut self, quote: u8) -> &'t str {
        let is_quote = |s: &Self, i: usize| s.byte(s.at + i) == Some(quote);
        let is_long = is_quote(self, 0) && is_quote(self, 1);
        if is_long {
            self.at += 2;
        }
        let start = self.at;
        while let Some(byte) = self.byte(self.at) {
            match byte {
                b'\\' => self.at += 2,
                // It has no end: the line does not parse.
                b'\n' if !is_long => return self.since(start),
                _ if byte == quote && (!is_long || is_quote(self, 1) && is_quote(self, 2)) => {
                    let text = self.since(start);
                    self.at += if is_long { 3 } else { 1 };
                    return text;
                }
                _ => self.at += 1,
            }
        }
        self.is_broken |= is_long;
        self.at = self.text.len();
        self.since(start)
    }
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || !byte.is_ascii()
}
