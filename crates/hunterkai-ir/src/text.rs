//! The names and texts of the IR.

use std::borrow::{Borrow, Cow};
use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A name or a piece of text: never changed, and shared instead of copied. The modules of a scan
/// hold the same few names millions of times, so a clone is another reference to the one text.
///
/// It reads like a `str`: it derefs to one, compares, hashes and prints like one, and its JSON is
/// a string.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Text(Arc<str>);

impl Text {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for Text {
    fn default() -> Text {
        Text::from("")
    }
}

impl Deref for Text {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for Text {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for Text {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.as_str(), f)
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl From<&str> for Text {
    fn from(text: &str) -> Text {
        Text(Arc::from(text))
    }
}

impl From<String> for Text {
    fn from(text: String) -> Text {
        Text(Arc::from(text))
    }
}

impl From<&String> for Text {
    fn from(text: &String) -> Text {
        Text::from(text.as_str())
    }
}

impl From<Cow<'_, str>> for Text {
    fn from(text: Cow<'_, str>) -> Text {
        Text::from(&*text)
    }
}

impl From<&Text> for Text {
    fn from(text: &Text) -> Text {
        text.clone()
    }
}

impl From<Text> for String {
    fn from(text: Text) -> String {
        text.as_str().to_owned()
    }
}

impl From<&Text> for String {
    fn from(text: &Text) -> String {
        text.as_str().to_owned()
    }
}

/// Equality with the other kinds of text, both ways round.
macro_rules! equal_to {
    ($($other:ty),+) => {$(
        impl PartialEq<$other> for Text {
            fn eq(&self, other: &$other) -> bool {
                let other: &str = other;
                self.as_str() == other
            }
        }

        impl PartialEq<Text> for $other {
            fn eq(&self, other: &Text) -> bool {
                other == self
            }
        }
    )+};
}

equal_to!(str, &str, String);

impl Serialize for Text {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self)
    }
}

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Text, D::Error> {
        Cow::<str>::deserialize(d).map(Text::from)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn a_text_reads_like_a_string() {
        let text = Text::from("naïve \"name\"\n");
        assert_eq!(text, "naïve \"name\"\n");
        assert_eq!("naïve \"name\"\n", text);
        assert_eq!(text, String::from("naïve \"name\"\n"));
        assert_eq!(format!("{text}|{text:?}|{:>3}", Text::from("a")), {
            let s = "naïve \"name\"\n";
            format!("{s}|{s:?}|{:>3}", "a")
        });
        assert_eq!(text.len(), 14);
        assert!(text.starts_with("na"));
        assert!(Text::default().is_empty());
        let (a, b) = (Text::from("a"), Text::from("b"));
        assert!(a < b);
        assert_eq!(String::from(text.clone()), text.as_str());
        let by_name = HashMap::from([(text.clone(), 1)]);
        assert_eq!(by_name.get(text.as_str()), Some(&1));
    }

    #[test]
    fn a_text_is_a_string_in_json() {
        let text = Text::from("a\"\\\u{1f512}");
        let json = serde_json::to_string(&text).expect("serialise");
        assert_eq!(json, serde_json::to_string(text.as_str()).expect("string"));
        assert_eq!(serde_json::from_str::<Text>(&json).expect("read"), text);
        assert!(serde_json::from_str::<Text>("3").is_err());
    }

    #[test]
    fn a_clone_shares_the_text() {
        let text = Text::from("shared");
        assert!(std::ptr::eq(text.as_str(), text.clone().as_str()));
    }
}
