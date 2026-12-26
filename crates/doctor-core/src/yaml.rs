use serde_json::{Map, Value};

const DEPTH: usize = 32;
const RESERVED: [char; 9] = ['&', '*', '!', '%', '@', '`', '|', '>', '?'];

struct Line<'a> {
    indent: usize,
    body: &'a str,
}

struct Lines<'a> {
    lines: Vec<Line<'a>>,
    next: usize,
}

pub(crate) fn parse_documents(text: &str) -> Option<Vec<Value>> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut parts = vec![Vec::new()];
    for line in text.lines().map(str::trim_end) {
        if line == "---" {
            parts.push(Vec::new());
            continue;
        }
        let body = line.trim_start_matches(' ');
        if !body.is_empty() && !body.starts_with('#') {
            parts.last_mut()?.push(Line {
                indent: line.len() - body.len(),
                body,
            });
        }
    }
    parts
        .into_iter()
        .filter(|lines| !lines.is_empty())
        .map(|lines| {
            let mut lines = Lines { lines, next: 0 };
            let value = lines.block(0, 0)?;
            lines.peek().is_none().then_some(value)
        })
        .collect()
}

impl<'a> Lines<'a> {
    fn peek(&self) -> Option<(usize, &'a str)> {
        self.lines
            .get(self.next)
            .map(|line| (line.indent, line.body))
    }

    fn block(&mut self, indent: usize, depth: usize) -> Option<Value> {
        if depth > DEPTH {
            return None;
        }
        match self.peek()? {
            (found, body) if found == indent && is_item(body) => self.list(indent),
            (found, _) if found == indent => self.map(indent, depth),
            _ => None,
        }
    }

    fn list(&mut self, indent: usize) -> Option<Value> {
        let mut items = Vec::new();
        while let Some((found, body)) = self.peek()
            && found == indent
            && is_item(body)
        {
            items.push(scalar(body.strip_prefix("- ")?.trim_start())?);
            self.next += 1;
        }
        Some(items.into())
    }

    fn map(&mut self, indent: usize, depth: usize) -> Option<Value> {
        let mut entries = Map::new();
        while let Some((found, body)) = self.peek()
            && found == indent
            && !is_item(body)
        {
            let (key, rest) = split_key(body)?;
            self.next += 1;
            let value = if rest.is_empty() {
                match self.peek() {
                    Some((deeper, _)) if deeper > indent => self.block(deeper, depth + 1)?,
                    Some((same, body)) if same == indent && is_item(body) => self.list(indent)?,
                    _ => Value::Null,
                }
            } else if let Some(style) = rest.strip_prefix(['|', '>']) {
                if style.contains(|c: char| !matches!(c, '+' | '-' | '1'..='9')) {
                    return None;
                }
                while self.peek().is_some_and(|(deeper, _)| deeper > indent) {
                    self.next += 1;
                }
                Value::String(String::new())
            } else {
                scalar(rest)?
            };
            if entries.insert(key, value).is_some() {
                return None;
            }
        }
        Some(entries.into())
    }
}

fn is_item(body: &str) -> bool {
    body == "-" || body.starts_with("- ")
}

fn split_key(body: &str) -> Option<(String, &str)> {
    let (key, rest) = if body.starts_with(['\'', '"']) {
        let (key, rest) = quoted(body)?;
        (key, rest.strip_prefix(':')?)
    } else {
        let end = body
            .match_indices(':')
            .map(|(place, _)| place)
            .find(|place| matches!(body.as_bytes().get(place + 1), None | Some(b' ')))?;
        (plain(&body[..end])?, &body[end + 1..])
    };
    (rest.is_empty() || rest.starts_with(' ')).then(|| (key, rest.trim_start()))
}

fn scalar(text: &str) -> Option<Value> {
    let (value, rest) = if text.starts_with(['{', '[', '\'', '"']) {
        flow(text, 0)?
    } else {
        if text.contains(": ") || text.ends_with(':') {
            return None;
        }
        (Value::String(plain(text)?), "")
    };
    rest.trim().is_empty().then_some(value)
}

fn plain(text: &str) -> Option<String> {
    let is_simple = !text.is_empty()
        && !text.starts_with(RESERVED)
        && !text.contains(" #")
        && !text.contains('\t');
    is_simple.then(|| text.to_string())
}

fn quoted(text: &str) -> Option<(String, &str)> {
    if let Some(body) = text.strip_prefix('\'') {
        let mut value = String::new();
        let mut rest = body;
        loop {
            let end = rest.find('\'')?;
            value.push_str(&rest[..end]);
            rest = &rest[end + 1..];
            match rest.strip_prefix('\'') {
                Some(more) => {
                    value.push('\'');
                    rest = more;
                }
                None => return Some((value, rest)),
            }
        }
    }
    let mut is_escaped = false;
    let end = text.char_indices().skip(1).find(|(_, c)| {
        let closes = *c == '"' && !is_escaped;
        is_escaped = *c == '\\' && !is_escaped;
        closes
    });
    let (value, rest) = text.split_at(end?.0 + 1);
    Some((serde_json::from_str(value).ok()?, rest))
}

fn flow(text: &str, depth: usize) -> Option<(Value, &str)> {
    if depth > DEPTH {
        return None;
    }
    if text.starts_with(['\'', '"']) {
        let (value, rest) = quoted(text)?;
        return Some((value.into(), rest));
    }
    if let Some(mut rest) = text.strip_prefix('{') {
        let mut entries = Map::new();
        loop {
            rest = rest.trim_start();
            if let Some(after) = rest.strip_prefix('}') {
                return Some((entries.into(), after));
            }
            let (key, after) = flow(rest, DEPTH)?;
            let after = after.strip_prefix(':')?;
            let (value, after) = flow(after.trim_start(), depth + 1)?;
            if entries.insert(key.as_str()?.into(), value).is_some() {
                return None;
            }
            rest = next_part(after, '}')?;
        }
    }
    if let Some(mut rest) = text.strip_prefix('[') {
        let mut items = Vec::new();
        loop {
            rest = rest.trim_start();
            if let Some(after) = rest.strip_prefix(']') {
                return Some((items.into(), after));
            }
            let (value, after) = flow(rest, depth + 1)?;
            items.push(value);
            rest = next_part(after, ']')?;
        }
    }
    let end = text.char_indices().find(|(place, c)| {
        matches!(c, ',' | '}' | ']' | '{' | '[')
            || (*c == ':' && matches!(text.as_bytes().get(place + 1), None | Some(b' ')))
    });
    let (value, rest) = text.split_at(end.map_or(text.len(), |(place, _)| place));
    Some((plain(value.trim_end())?.into(), rest))
}

fn next_part(rest: &str, close: char) -> Option<&str> {
    let rest = rest.trim_start();
    rest.strip_prefix(',')
        .or_else(|| rest.starts_with(close).then_some(rest))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn reads_what_pnpm_writes() {
        let text = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      '@a/b':\n        specifier: ^1\n        version: 1.0.0(c@2.0.0)\n\npackages:\n\n  x@1.0.0:\n    resolution: {integrity: sha512-a+/==, tarball: https://h.example/x.tgz}\n    engines: {node: '>=6', npm: \"a,\\\"b\"}\n    cpu: [x64, arm64]\n    deprecated: |-\n      Do not: use\n\n      # this\n    transitivePeerDependencies:\n      - '@a/b'\n      - c\n  y@1.0.0: {}\n  'it''s': 1\n";
        let expected = json!({"lockfileVersion": "9.0",
            "importers": {".": {"dependencies": {"@a/b": {"specifier": "^1", "version": "1.0.0(c@2.0.0)"}}}},
            "packages": {"x@1.0.0": {"resolution": {"integrity": "sha512-a+/==", "tarball": "https://h.example/x.tgz"},
                "engines": {"node": ">=6", "npm": "a,\"b"}, "cpu": ["x64", "arm64"], "deprecated": "",
                "transitivePeerDependencies": ["@a/b", "c"]}, "y@1.0.0": {}, "it's": "1"}});
        assert_eq!(parse_documents(text), Some(vec![expected.clone()]));
        let windows = text.replace('\n', "\r\n");
        assert_eq!(parse_documents(&windows), Some(vec![expected.clone()]));
        let two = format!("---\na: 1\n\n---\n{text}");
        assert_eq!(
            parse_documents(&two),
            Some(vec![json!({"a": "1"}), expected])
        );
    }

    #[test]
    fn refuses_everything_else() {
        for text in [
            "a: 1\n<<<<<<< HEAD\n",
            "a: 1\na: 2\n",
            "a:\n    b: 1\n  c: 2\n",
            "a: &anchor\n  b: 1\n",
            "a: *anchor\n",
            "a: !!str 1\n",
            "? a\n: 1\n",
            "a: 'open\n",
            "a: {b: 1\n",
            "a: {b: 1} c\n",
            "a: b: c\n",
            "a: 1 # note\n",
            "a: one\n  two\n",
            "- a: 1\n",
            "a: 1\n- b\n",
            "a: {b: 1, b: 2}\n",
            "\ta: 1\n",
        ] {
            assert_eq!(parse_documents(text), None, "{text}");
        }
        let deep: String = (0..200).map(|n| format!("{}a:\n", " ".repeat(n))).collect();
        assert_eq!(parse_documents(&deep), None);
        assert_eq!(
            parse_documents(&format!("a: {}", "[".repeat(100_000))),
            None
        );
    }
}
