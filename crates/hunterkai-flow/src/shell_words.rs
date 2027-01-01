//! The words of an argument vector that make a shell run one of its arguments as a program text
//! (`sh -c text`).
//!
//! `argument_vectors` reads the fixed texts of a list and hands them over literal by literal. The
//! words of one literal are in order: an option that takes a text belongs to the shell in front of
//! it, not to one behind it (`kubectl exec -c app -- sh`). In which order the literals of a list
//! are joined is not known, so a shell in one counts for an option in any other.
//!
//! What a shell runs is the first argument behind the option that is no option itself
//! (`bash -c -x text`, `bash -ceuo pipefail text`). The shells of Windows put all the arguments
//! behind theirs together (`cmd /c`, `powershell -Command`), and `powershell` without an option
//! does so with every argument it is given, unless it is told to run a file.

/// The programs that run a text given behind a command option ([`text_option`]): shells, and those
/// that hand it to the shell of another user.
const SHELLS: [&str; 16] = [
    "ash",
    "bash",
    "cmd",
    "csh",
    "dash",
    "fish",
    "ksh",
    "mksh",
    "powershell",
    "pwsh",
    "rbash",
    "runuser",
    "sh",
    "su",
    "tcsh",
    "zsh",
];

/// The name of the program that `word`, its name or its path, starts, without `.exe`.
fn program(word: &str) -> String {
    let file = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let file = file.to_ascii_lowercase();
    match file.strip_suffix(".exe") {
        Some(name) => name.to_string(),
        None => file,
    }
}

/// True when `word` is the name or the path of a program that runs a text ([`SHELLS`]).
pub(crate) fn is_shell(word: &str) -> bool {
    SHELLS.contains(&program(word).as_str())
}

/// True when `name` is the environment variable that holds the shell of the user (`SHELL`), or of
/// the machine (`COMSPEC` on Windows, whose names have no case).
pub(crate) fn names_the_shell(name: &str) -> bool {
    name == "SHELL" || name.eq_ignore_ascii_case("COMSPEC")
}

/// What an option makes a shell run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Runs {
    /// The next argument that belongs to no option.
    Next,
    /// All the arguments behind it, as one text.
    Rest,
}

/// What `word` makes a shell run, when it is an option that takes a text: `-c`, also in a group
/// of options in any order (`-lc`, `-ce`), or written out.
fn text_option(word: &str) -> Option<Runs> {
    let word = word.to_ascii_lowercase();
    match word.as_str() {
        "--command" | "--command=" => return Some(Runs::Next),
        "-command" | "-encodedcommand" | "/c" | "/k" | "/r" => return Some(Runs::Rest),
        _ => {}
    }
    group(&word)
        .is_some_and(|letters| letters.contains('c'))
        .then_some(Runs::Next)
}

/// The letters of `word`, a group of options in lower case. A group names an option once, so
/// `-exec` and `-codec` are none.
fn group(word: &str) -> Option<&str> {
    let letters = word.strip_prefix(['-', '+'])?;
    let once = |(i, c): (usize, char)| {
        c.is_ascii_lowercase() && !letters.chars().take(i).any(|before| before == c)
    };
    let all = letters.len() <= 26 && letters.chars().enumerate().all(once);
    all.then_some(letters)
}

/// How many arguments behind option `word` belong to it: the name of a setting for the letter
/// `o` (`-o pipefail`, `-O extglob`). `None` when `word` is no option.
fn belonging(word: &str) -> Option<usize> {
    word.strip_prefix(['-', '+'])?;
    let word = word.to_ascii_lowercase();
    Some(usize::from(
        group(&word).is_some_and(|letters| letters.contains('o')),
    ))
}

/// An entry of a list literal, as far as its text matters here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Word {
    /// This text.
    Text(String),
    /// A value the scanned code chose, whose text is not known.
    Fixed,
    /// Request data, or the elements of another list.
    Open,
}

/// The literals some words were found in: one of them, and whether there are more.
#[derive(Clone, Copy, Debug, Default)]
struct Literals {
    one: Option<u32>,
    more: bool,
}

impl Literals {
    fn add(&mut self, literal: u32) {
        match self.one {
            None => self.one = Some(literal),
            Some(one) => self.more |= one != literal,
        }
    }

    /// True when `self` and `other` hold two literals that are not the same one.
    fn apart(self, other: Literals) -> bool {
        match (self.one, other.one) {
            (Some(a), Some(b)) => a != b || self.more || other.more,
            _ => false,
        }
    }
}

/// The words read so far of one argument vector.
#[derive(Debug, Default)]
pub(crate) struct ShellWords {
    /// Where a shell is named.
    shells: Literals,
    /// Where an option that takes a text has no shell in front of it.
    options: Literals,
    /// A shell is told to run a text that may be request data.
    found: bool,
    /// `powershell` is named, which runs its arguments without an option too.
    powershell: bool,
    /// It is told to run a file: the arguments behind it are those of the script.
    runs_a_file: bool,
}

impl ShellWords {
    /// Read the entries of `literal`, in order. Returns how many bytes of text they hold.
    pub(crate) fn read(&mut self, literal: u32, entries: &[Word]) -> usize {
        // For each entry, whether the first argument from it on that belongs to no option may be
        // request data. More may be added behind the last one.
        let mut open = vec![true; entries.len() + 1];
        let from = |open: &[bool], at: usize| open.get(at).copied().unwrap_or(true);
        for (i, entry) in entries.iter().enumerate().rev() {
            let may_be = match entry {
                Word::Open => true,
                Word::Fixed => false,
                Word::Text(text) => belonging(text).is_some_and(|words| from(&open, i + 1 + words)),
            };
            if let Some(o) = open.get_mut(i) {
                *o = may_be;
            }
        }
        let mut shell_before = false;
        let mut bytes = 0usize;
        for (i, entry) in entries.iter().enumerate() {
            let Word::Text(text) = entry else { continue };
            bytes = bytes.saturating_add(text.len());
            for word in text.split_whitespace() {
                let program = program(word);
                if SHELLS.contains(&program.as_str()) {
                    self.shells.add(literal);
                    shell_before = true;
                    self.powershell |= program == "powershell";
                }
                self.runs_a_file |=
                    word.len() > 1 && "-file".starts_with(&word.to_ascii_lowercase());
                let takes = match text_option(word) {
                    Some(Runs::Rest) => true,
                    Some(Runs::Next) => {
                        let words = belonging(word).unwrap_or_default();
                        from(&open, i + 1 + words)
                    }
                    None => false,
                };
                if takes && shell_before {
                    self.found = true;
                } else if takes {
                    self.options.add(literal);
                }
            }
        }
        bytes
    }

    /// Value `literal` is the name of a shell that no text of the list shows.
    pub(crate) fn names_a_shell(&mut self, literal: u32) {
        self.shells.add(literal);
    }

    /// True when a shell runs a text that may be request data, whatever else the list holds.
    pub(crate) fn run_a_text(&self) -> bool {
        self.found || self.shells.apart(self.options)
    }

    /// [`ShellWords::run_a_text`] once the whole list is read.
    pub(crate) fn run_a_text_in_all(&self) -> bool {
        self.run_a_text() || (self.powershell && !self.runs_a_file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shell_is_known_by_its_name_or_its_path() {
        for word in [
            "sh",
            "/bin/bash",
            "C:\\Windows\\System32\\cmd.exe",
            "PowerShell",
            "su",
            "/sbin/runuser",
        ] {
            assert!(is_shell(word), "{word}");
        }
        for word in [
            "",
            "/",
            "ssh",
            "bash.py",
            "/etc/zsh/zshrc",
            ".exe",
            "sh/",
            "sudo",
        ] {
            assert!(!is_shell(word), "{word}");
        }
    }

    #[test]
    fn options_that_take_a_text_hold_the_letter_that_says_so() {
        for word in [
            "-c",
            "-lc",
            "-euxc",
            "-ce",
            "-cx",
            "-cu",
            "-cl",
            "-ceuo",
            "--command",
        ] {
            assert_eq!(text_option(word), Some(Runs::Next), "{word}");
        }
        for word in ["/C", "/k", "/r", "-Command", "-EncodedCommand"] {
            assert_eq!(text_option(word), Some(Runs::Rest), "{word}");
        }
        for word in [
            "",
            "-",
            "c",
            "-l",
            "--c",
            "-c:v",
            "-acodec",
            "-codec",
            "-exec",
            "-NoProfile",
            "/d",
        ] {
            assert_eq!(text_option(word), None, "{word}");
        }
    }

    /// What literals say, each a list of texts with `?` for request data and `!` for a fixed value
    /// whose text is not known.
    fn runs(literals: &[&[&str]]) -> bool {
        let mut words = ShellWords::default();
        for (i, entries) in literals.iter().enumerate() {
            let entries: Vec<Word> = entries
                .iter()
                .map(|&e| match e {
                    "?" => Word::Open,
                    "!" => Word::Fixed,
                    _ => Word::Text(e.to_string()),
                })
                .collect();
            words.read(i as u32, &entries);
        }
        words.run_a_text_in_all()
    }

    #[test]
    fn a_shell_runs_the_first_argument_behind_its_options() {
        let texts: &[&[&[&str]]] = &[
            &[&["sh", "-c", "?"]],
            &[&["sh", "-ce"]],
            &[&["bash", "-ceuo", "pipefail"]],
            &[&["bash", "-euo", "pipefail", "-c"]],
            &[&["bash", "-c", "-x", "?"]],
            &[&["bash", "-c", "--", "?"]],
            &[&["su", "app", "-c"]],
            &[&["runuser", "-u", "app", "--command"]],
            // In literals of their own, in any order.
            &[&["-c", "?"], &["sh"]],
            &[&["env", "sh"], &["-c"]],
        ];
        for literals in texts {
            assert!(runs(literals), "{literals:?}");
        }
        let others: &[&[&[&str]]] = &[
            &[&["sh", "-c", "ls \"$1\"", "sh", "?"]],
            &[&["bash", "-ceuo", "pipefail", "df -h", "?"]],
            &[&["sh", "-c", "!", "?"]],
            &[&["sh", "/srv/report.sh", "?"]],
            &[&["grep", "-rc", "?"]],
        ];
        for literals in others {
            assert!(!runs(literals), "{literals:?}");
        }
    }

    #[test]
    fn an_option_belongs_to_the_shell_in_front_of_it() {
        assert!(!runs(&[&["exec", "-c", "?", "--", "sh", "/srv/report.sh"]]));
        assert!(!runs(&[&["exec", "-c", "?", "--", "sh", "-c", "df -h"]]));
        assert!(runs(&[&["exec", "-c", "app", "--", "sh", "-c", "?"]]));
        // The shell of another literal may stand in front.
        assert!(runs(&[&["sh"], &["-c", "?", "sh"]]));
    }

    #[test]
    fn the_shells_of_windows_run_every_argument_behind_the_option() {
        let texts: &[&[&[&str]]] = &[
            &[&["cmd", "/c", "dir", "?"]],
            &[&["cmd.exe", "/r"]],
            &[&["pwsh", "-Command", "Get-Item", "?"]],
            &[&["powershell", "-NoProfile"], &["?"]],
            &[&["powershell.exe"]],
        ];
        for literals in texts {
            assert!(runs(literals), "{literals:?}");
        }
        let others: &[&[&[&str]]] = &[
            &[&["powershell", "-File", "report.ps1", "?"]],
            &[&["powershell"], &["-NoProfile", "-f", "report.ps1"]],
            &[&["pwsh", "report.ps1", "?"]],
        ];
        for literals in others {
            assert!(!runs(literals), "{literals:?}");
        }
    }
}
