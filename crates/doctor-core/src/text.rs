use std::fmt;

use serde::{Deserialize, Serialize};

pub const MAX_TEXT_BYTES: usize = 8192;

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "StoredText")]
pub struct SafeText {
    text: String,
    truncated: bool,
}

#[derive(Deserialize)]
struct StoredText {
    text: String,
    #[serde(default)]
    truncated: bool,
}

impl From<StoredText> for SafeText {
    fn from(stored: StoredText) -> Self {
        let mut safe = Self::new(&stored.text);
        safe.truncated |= stored.truncated;
        safe
    }
}

impl SafeText {
    pub fn new(raw: &str) -> Self {
        let mut safe = Self::shortened(raw);
        if safe.text.contains("://") {
            safe.text = without_credentials(&safe.text);
        }
        safe
    }

    pub fn exact(raw: &str) -> Option<Self> {
        let safe = Self::new(raw);
        (!safe.truncated && safe.text == raw).then_some(safe)
    }

    pub(crate) fn may_have_changed(&self) -> bool {
        self.truncated
            || self.text.contains([' ', char::REPLACEMENT_CHARACTER])
            || self.text.contains("://")
    }

    fn shortened(raw: &str) -> Self {
        let mut text = String::with_capacity(raw.len().min(MAX_TEXT_BYTES));
        for c in raw.chars() {
            let c = match c {
                '\t' | '\n' | '\r' => ' ',
                c if is_unsafe_char(c) => char::REPLACEMENT_CHARACTER,
                c => c,
            };
            if text.len() + c.len_utf8() > MAX_TEXT_BYTES {
                return Self {
                    text,
                    truncated: true,
                };
            }
            text.push(c);
        }
        Self {
            text,
            truncated: false,
        }
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
    }
}

impl fmt::Display for SafeText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)?;
        if self.truncated {
            f.write_str("… [truncated]")?;
        }
        Ok(())
    }
}

fn without_credentials(text: &str) -> String {
    let mut kept = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("://") {
        let (scheme, after) = rest.split_at(start + 3);
        kept.push_str(scheme);
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '<' | '>'))
            .unwrap_or(after.len());
        let (word, tail) = after.split_at(end);
        let nested = word.find("://").map(|next| scheme_start(word, next));
        let has_query = word.find(['?', '#']).unwrap_or(word.len()) < nested.unwrap_or(word.len());
        let nested = nested.filter(|_| !has_query);
        kept.push_str(clean_address(&word[..nested.unwrap_or(word.len())]));
        rest = nested.map_or(tail, |start| &after[start..]);
    }
    kept.push_str(rest);
    kept
}

fn scheme_start(word: &str, separator: usize) -> usize {
    word[..separator]
        .char_indices()
        .rev()
        .take_while(|(_, letter)| letter.is_alphanumeric())
        .last()
        .map_or(separator, |(index, _)| index)
}

fn clean_address(address: &str) -> &str {
    let host_end = address.find(['/', '?', '#']).unwrap_or(address.len());
    let host = &address[..host_end];
    let has_password = host
        .rsplit_once(':')
        .is_some_and(|(_, port)| !port.bytes().all(|byte| byte.is_ascii_digit()));
    let address = match (host.rfind('@'), has_password) {
        (Some(at), _) => &address[at + 1..],
        (None, true) if !host.starts_with('[') => {
            address.rfind('@').map_or("", |at| &address[at + 1..])
        }
        _ => address,
    };
    &address[..address.find(['?', '#']).unwrap_or(address.len())]
}

pub(crate) fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_between_characters_at_the_limit() {
        assert!(!SafeText::new(&"a".repeat(8192)).is_truncated());
        let cut = SafeText::new(&"a".repeat(8193));
        assert!(cut.is_truncated());
        assert_eq!(cut.as_str().len(), 8192);
        let vietnamese = SafeText::new(&"ế".repeat(3000));
        assert!(vietnamese.is_truncated());
        assert_eq!(vietnamese.as_str(), "ế".repeat(2730));
        assert!(cut.to_string().ends_with("… [truncated]"));
    }

    #[test]
    fn every_changed_text_is_recognised() {
        let long = "a".repeat(8193);
        for raw in [
            long.as_str(),
            "a\tb",
            "a\rb",
            "a\u{7}b",
            "a\u{202e}b",
            "https://me:pw@a.example",
            "x://a?b",
        ] {
            assert_eq!(SafeText::exact(raw), None, "{raw:?}");
            assert!(SafeText::new(raw).may_have_changed(), "{raw:?}");
        }
        for raw in [&long[1..], "a b", "a/b (c) #2", "https://a.example/x", "ế"] {
            assert_eq!(SafeText::exact(raw).unwrap().as_str(), raw);
        }
        assert!(!SafeText::new("packages/web").may_have_changed());
    }

    #[test]
    fn neutralizes_terminal_and_bidi_controls() {
        assert_eq!(
            SafeText::new("a\u{1b}[31mb\u{202e}c\nd\te").as_str(),
            "a\u{fffd}[31mb\u{fffd}c d e"
        );
        assert_eq!(SafeText::new("<b>x</b>").as_str(), "<b>x</b>");
    }

    #[test]
    fn keeps_the_truncation_flag_through_json() {
        let cut = SafeText::new(&"a".repeat(9000));
        let json = serde_json::to_string(&cut).unwrap();
        assert_eq!(serde_json::from_str::<SafeText>(&json).unwrap(), cut);
    }

    #[test]
    fn removes_credentials_from_addresses() {
        for (raw, kept) in [
            (
                "https://me:pw@a.example/x?key=1#2 end",
                "https://a.example/x end",
            ),
            ("(ssh://git@a.example:22/x)", "(ssh://a.example:22/x)"),
            ("https://me:p/w@a.example/x", "https://a.example/x"),
            (
                "https://a.example/@scope/pkg",
                "https://a.example/@scope/pkg",
            ),
            ("https://me:secret", "https://"),
            ("a://b://me:pw@c", "a://b://c"),
            ("mail me@a.example, 1:2", "mail me@a.example, 1:2"),
            (
                "https://a.example/x?u=https://b.example&token=s3",
                "https://a.example/x",
            ),
            ("x://a\u{2026}b://me:pw@c", "x://a\u{2026}b://c"),
            ("https://me:p(w)'@a.example/x", "https://a.example/x"),
        ] {
            assert_eq!(SafeText::new(raw).as_str(), kept);
            assert_eq!(SafeText::new(kept).as_str(), kept);
        }
        let cut = format!(
            "{}https://me:{}@a.example",
            "a ".repeat(4080),
            "s".repeat(90)
        );
        assert!(!SafeText::new(&cut).as_str().contains("sss"));
    }
}
