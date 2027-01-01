//! Text in a script that is written without spaces between its words.
//!
//! A sentence is told from a secret by its spaces: "enter your password" is a hint, `Sommer2024`
//! may be a password. Chinese, Japanese, Thai, Lao, Khmer, Burmese and Tibetan have no spaces
//! between words, so there a hint is one run of characters, as a key is. What tells it apart is the
//! script, which the Unicode Standard gives for every character. `secret_values.unspaced_scripts`
//! in `rules/secrets.yaml` names the scripts; no word of a language is known here.
//!
//! Such a text often holds something else as well: the name of a product or a file
//! (`请在config.yaml中填写密钥`), a length (`6-20位密码`), an example. So the letters of the scripts
//! are weighed against everything between them ([`Parts`]):
//!
//! * [`PHRASE`] letters or more are a phrase, and a phrase is a text. With fewer letters, a text
//!   has more of them than words and signs of another kind (`Museum令牌`), and no number that is
//!   longer than a length or a count.
//! * It is undecided when it holds something that could be a password of its own
//!   (`初始密码为example2291`), when a few letters stand beside a number (`管理员2024`), and when it
//!   begins or ends with a number that is longer than a length or a count.
//! * A short label before a generated part (`密钥k-29f8a7c6e5d4b3a2`) makes no text, and neither does
//!   a word with a number and a sign behind it (`กรุงเทพ2024!`, `กรุงเทพ-2024!`). Such a value is
//!   judged like any other.
//! * A letter or two between generated characters (`Xk8#pQ2v密M7!rZt`) make no word of any script
//!   ([`Unspaced::Generated`]).
//!
//! A phrase can be a password that somebody chose, and one long word has as many letters as a phrase
//! in Thai or Burmese. So the rules hold what reads as a text, and leave nothing out for its script.

use std::sync::LazyLock;

use serde::Deserialize;

use crate::lazy_regex::Regex;
use crate::masking::{alternates, reads_as_word};
use crate::tables::reads_as_random_letters;

/// Fewest letters that make a phrase. In Chinese they are two words or more; in Thai, Lao, Khmer and
/// Burmese one long word has as many (`กรุงเทพ`).
const PHRASE: usize = 6;
/// Fewest characters of a part with letters and digits that can be a password of its own. The names
/// of formats and versions are shorter (`SHA256`, `OAuth2`).
const LONG_PART: usize = 8;
/// Fewest digits of a number that can be one. A year and most sizes are shorter.
const LONG_NUMBER: usize = 5;
/// Most digits of a number that is a length or a count.
const SHORT_NUMBER: usize = 2;
/// Signs that stand in passwords, and in a text only as an example.
const SIGNS: &[u8] = b"@#$%^&+=!*~|\\`";

/// A word with a number and a sign behind it, as people make a password of a word they can remember.
/// Many join the two (`-2024!`). `%`, `+`, `=` and `~` stand beside the numbers of a text as well.
static WORD_NUMBER_SIGN: LazyLock<Regex> =
    LazyLock::new(|| Regex::later(r"^[\w--\d]+[-./]?(\d+[!@#$^&*]|[!@#$^&*]+\d)[\d!@#$^&*]*$"));
/// One or two letters of another alphabet than the Latin one between characters of ASCII.
static LETTERS_INSIDE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::later(r"^[!-~]+(?:[\p{L}--\p{Latin}]\p{M}*[!-~]*)?[\p{L}--\p{Latin}]\p{M}*[!-~]+$")
});

/// What a value with letters of such a script reads as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Unspaced {
    /// A text that people read.
    Text,
    /// A text, or a password with such letters in it.
    Undecided,
    /// No text in any script: generated, with a letter or two of another alphabet inside.
    Generated,
}

/// Read `value`; `letters` matches a run of letters of the scripts. None when it holds none, or when
/// it is judged like a value without such letters.
pub(crate) fn read(letters: &Regex, value: &str) -> Option<Unspaced> {
    if value.is_ascii() || WORD_NUMBER_SIGN.is_match(value) {
        return None;
    }
    if is_generated(value) {
        return Some(Unspaced::Generated);
    }
    let mut parts = Parts::default();
    let mut from = 0;
    for run in letters.find_iter(value) {
        let before = value.get(from..run.start()).unwrap_or_default();
        parts.between(before);
        parts.is_unclear |= from == 0 && is_long_for_a_count(before);
        parts.letters += run.as_str().chars().count();
        from = run.end();
    }
    let after = value.get(from..).unwrap_or_default();
    parts.between(after);
    parts.is_unclear |= is_long_for_a_count(after);
    parts.reading()
}

/// Is `text` a number that is longer than a length or a count, with nothing but signs in it, or with
/// other punctuation around it (`-2024?`)? The range of a length (`(6-128)`) is none.
fn is_long_for_a_count(text: &str) -> bool {
    let digits = text.bytes().filter(u8::is_ascii_digit).count();
    let signs = text.bytes().filter(|b| SIGNS.contains(b)).count();
    let inside = text.trim_matches(|c: char| c.is_ascii_punctuation());
    digits > SHORT_NUMBER && (digits + signs == text.len() || digits == inside.len())
}

/// Is the value generated, with one or two letters of another alphabet inside (`Xk8#pQ2v密M7!rZt`)?
/// What stands around them is one text with letters, digits and a sign, or a part of it alternates
/// between letters and digits, has capitals all over it or hardly a vowel. The names that a text puts
/// side by side have none of that (`AccessKey和SecretKey`).
fn is_generated(value: &str) -> bool {
    let around: String = value.chars().filter(char::is_ascii).collect();
    if around.len() < LONG_PART || !LETTERS_INSIDE.is_match(value) {
        return false;
    }
    let is_mixed = around.contains(char::is_alphabetic)
        && around.contains(char::is_numeric)
        && around.bytes().any(|b| SIGNS.contains(&b));
    let mut parts = value.split(|c: char| !c.is_ascii_alphanumeric());
    is_mixed
        || parts.any(|part| {
            let is_word = part.contains(|c: char| c.is_ascii_digit()) || reads_as_word(part);
            alternates(part) || reads_as_random_letters(part) || !is_word
        })
}

/// What a value is made of.
#[derive(Default)]
struct Parts {
    /// Letters of the scripts.
    letters: usize,
    /// Words of another script, numbers and signs. A number that says more than a length or a
    /// count, and a word with digits, weigh as much as a phrase.
    others: usize,
    /// One of them could be a password of its own.
    is_unclear: bool,
    /// One of them looks generated.
    is_generated: bool,
}

impl Parts {
    /// Weigh what stands between two runs of letters.
    fn between(&mut self, text: &str) {
        // The punctuation of these scripts ends a part, as a space does.
        for token in text.split(|c: char| !c.is_ascii() && !c.is_alphanumeric()) {
            let signs = token.bytes().filter(|b| SIGNS.contains(b)).count();
            self.others += signs;
            self.is_unclear |= signs > 0
                && token.contains(char::is_alphabetic)
                && token.contains(char::is_numeric);
            for part in token.split(|c: char| !c.is_alphanumeric()) {
                self.add(part);
            }
        }
    }

    /// Weigh a run of letters and digits.
    fn add(&mut self, part: &str) {
        let length = part.chars().count();
        let digits = part.chars().filter(|c| c.is_numeric()).count();
        match (digits, length - digits) {
            (0, 0) => {}
            (0, _) => {
                self.others += 1;
                self.is_generated |= reads_as_random_letters(part);
                self.is_unclear |= !reads_as_word(part);
            }
            (1 | 2, 0) => self.others += 1,
            (_, 0) => {
                self.others += PHRASE;
                self.is_unclear |= digits >= LONG_NUMBER;
            }
            _ => {
                self.others += PHRASE;
                self.is_generated |= alternates(part);
                self.is_unclear |= length >= LONG_PART;
            }
        }
    }

    fn reading(&self) -> Option<Unspaced> {
        let is_phrase = self.letters >= PHRASE;
        if self.letters == 0 || (self.is_generated && !is_phrase) {
            return None;
        }
        let is_plain = !self.is_generated && !self.is_unclear;
        let is_text = is_plain && (is_phrase || self.letters > self.others);
        Some(if is_text {
            Unspaced::Text
        } else {
            Unspaced::Undecided
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(value: &str) -> Option<Unspaced> {
        let filter = &crate::catalog::catalog().secrets;
        filter.unspaced(value)
    }

    #[test]
    fn a_hint_in_every_such_script_is_a_text() {
        for text in [
            "请输入您的登录密码",
            "請輸入您的密碼",
            "密码不能为空，请重新输入",
            "「密码」不正确",
            "パスワードを入力してください",
            "新しいパスワード（確認）",
            "ﾊﾟｽﾜｰﾄﾞを入力",
            "กรุณากรอกรหัสผ่าน",
            "ກະລຸນາໃສ່ລະຫັດຜ່ານ",
            "សូមបញ្ចូលពាក្យសម្ងាត់",
            "စကားဝှက်ထည့်ပါ",
            "གསང་ཨང་བླུག་རོགས།",
        ] {
            assert_eq!(read(text), Some(Unspaced::Text), "{text}");
        }
    }

    #[test]
    fn names_and_lengths_stand_inside_a_text() {
        for text in [
            "请在config.yaml中填写密钥",
            "请前往Museum设置页面获取令牌",
            "开馆前先由馆长设好DB_PASSWORD再试",
            "密码长度必须为8到32位",
            "6-20位密码",
            "Museum令牌",
            "PIER授权码",
            "入口的闸机按HMAC-SHA256核对门票",
            "使用lamp-4b-tiny时的密钥",
            "有效期到2026-12-31的令牌",
            "发送到admin@example.com的验证码",
            "APIキーを設定してください",
            "密码必须包含!@#$%等特殊字符",
        ] {
            assert_eq!(read(text), Some(Unspaced::Text), "{text}");
        }
    }

    #[test]
    fn what_could_be_a_password_leaves_it_undecided() {
        for value in [
            "管理员2024",
            "密码123456",
            "密码!@#$%^",
            "初始密码为example2291",
            "默认密码是P@ssw0rd",
            "请使用默认密码88888888登录",
            "默认密钥为k-29f8a7c6e5d4b3a2闭馆前请换掉",
            "correct-horse-电池-staple",
            "密钥abc123",
        ] {
            assert_eq!(read(value), Some(Unspaced::Undecided), "{value}");
        }
    }

    #[test]
    fn a_word_with_a_number_and_a_sign_is_judged_like_any_other_value() {
        for value in [
            "กรุงเทพ2024!",
            "กรุงเทพ99!",
            "さくらんぼう2024!",
            "管理员登录密码2024!",
            "管理员登录密码#9",
            "ວຽງຈັນ2024!",
            "ភ្នំពេញ2024!",
            "ရန်ကုန်မြို့2024!",
            "Tokyo東京@2024",
            "กรุงเทพ-2024!",
            "กรุงเทพ.2024!",
            "管理员登录密码/2024!",
        ] {
            assert_eq!(read(value), None, "{value}");
        }
        // Without a sign that says so it may be a text, and beside a user and a host it is a password.
        for value in [
            "กรุงเทพ2024",
            "2024กรุงเทพ",
            "管理员登录密码2024",
            "请设置强度100%",
            "さくらんぼう-2024",
            "กรุงเทพ2024?",
            "(2024)กรุงเทพ",
        ] {
            assert_eq!(read(value), Some(Unspaced::Undecided), "{value}");
        }
        // A length, a count and a year inside a text.
        for text in [
            "密码长度不能少于6位!",
            "密码长度为6~128位",
            "请输入登录密码(6-128)",
            "请输入登录密码(最多32)",
            "令牌的有效期到2026-12-31.",
            "请在300秒内输入密码",
            "欢迎参加2024年的开放日",
            "请再次输入密码2",
        ] {
            assert_eq!(read(text), Some(Unspaced::Text), "{text}");
        }
    }

    #[test]
    fn a_letter_between_generated_characters_makes_no_text() {
        for value in [
            "Xk8#pQ2v密M7!rZt",
            "XkqPzRt密WvBnMlKj",
            "xKqPzRtяWvBnMlKj",
            "Xk8pQ2v키M7rZt9",
            "wqjzkpfhน้trnvbmxc",
            "Xk8+pQ2vのM7=rZt",
        ] {
            assert_eq!(read(value), Some(Unspaced::Generated), "{value}");
        }
        // Names side by side, and a letter at the end of a name.
        for value in ["AccessKey和SecretKey", "AppID与AppKey", "OAuth2或SAML2"] {
            assert_eq!(read(value), Some(Unspaced::Undecided), "{value}");
        }
        for value in [
            "LoginID와Password",
            "Secret키",
            "Schlüssel",
            "Xk8#pQ2vüM7!rZt",
        ] {
            assert_eq!(read(value), None, "{value}");
        }
    }

    #[test]
    fn a_label_before_a_generated_part_and_other_scripts_are_none() {
        for value in [
            "密钥k-29f8a7c6e5d4b3a2",
            "キー29f8a7c6e5d4b3a2",
            "密码:wqjzkpfhtrnvbmxc",
            "S3cure!Passw0rd",
            "Müllerweg!2024",
            "Пароль",
            "비밀번호를입력하세요",
            "कुंजी2291!",
            "……——……",
            "",
        ] {
            assert_eq!(read(value), None, "{value}");
        }
    }
}
