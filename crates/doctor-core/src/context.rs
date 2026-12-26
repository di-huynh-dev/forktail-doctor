use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{model::FindingId, text::SafeText};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposedServer {
    pub package: String,
    pub place: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectContext {
    #[serde(default)]
    pub exposed_servers: Vec<ExposedServer>,
    #[serde(default)]
    pub public_keys: Vec<FindingId>,
}

const CONFIGS: [(&str, &str, &str); 2] = [
    ("vite", "vite.config", "server"),
    ("webpack-dev-server", "webpack.config", "devServer"),
];
const SCRIPT_KINDS: [&str; 6] = ["js", "mjs", "cjs", "ts", "mts", "cts"];
const ALL_ADDRESSES: [&str; 3] = ["0.0.0.0", "::", "[::]"];
const OTHER_VITE_COMMANDS: [&str; 3] = ["build", "preview", "optimize"];
const SENT_TO_BROWSERS: [&str; 9] = [
    "VITE_",
    "NEXT_PUBLIC_",
    "REACT_APP_",
    "EXPO_PUBLIC_",
    "NUXT_PUBLIC_",
    "GATSBY_",
    "VUE_APP_",
    "NG_APP_",
    "PUBLIC_",
];
const GOOGLE_KEY_LENGTH: usize = 39;
const PUSH_KEY_LENGTH: usize = 87;

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    Text(String),
    Mark(char),
}

impl Token {
    fn name(&self) -> &str {
        match self {
            Self::Word(name) | Self::Text(name) => name,
            Self::Mark(_) => "",
        }
    }

    fn opens_the_network(&self) -> bool {
        match self {
            Self::Word(word) => word == "true",
            Self::Text(text) => ALL_ADDRESSES.contains(&text.as_str()),
            Self::Mark(_) => false,
        }
    }
}

pub fn exposed_server(path: &str, text: &str) -> Option<ExposedServer> {
    let file = path.rsplit('/').next()?;
    let (package, line) = if file == "package.json" {
        ("vite", script_line(text)?)
    } else {
        let (stem, kind) = file.rsplit_once('.')?;
        let (package, _, section) = CONFIGS.iter().find(|(_, name, _)| *name == stem)?;
        if !SCRIPT_KINDS.contains(&kind) {
            return None;
        }
        (*package, config_line(text, section)?)
    };
    Some(ExposedServer {
        package: package.into(),
        place: format!("{}:{line}", SafeText::new(path).as_str()),
    })
}

fn config_line(text: &str, section: &str) -> Option<usize> {
    let tokens = tokens(text);
    let mut sections = Vec::new();
    for (index, (token, line)) in tokens.iter().enumerate() {
        let next = |distance: usize| tokens.get(index + distance).map(|(token, _)| token);
        match token {
            Token::Mark('{') => {
                let is_value = index >= 2 && tokens[index - 1].0 == Token::Mark(':');
                sections.push(if is_value {
                    tokens[index - 2].0.name()
                } else {
                    ""
                });
            }
            Token::Mark('}') => {
                sections.pop();
            }
            _ if token.name() == "host"
                && sections.last() == Some(&section)
                && next(1) == Some(&Token::Mark(':'))
                && next(2).is_some_and(Token::opens_the_network)
                && matches!(next(3), Some(Token::Mark(',' | '}'))) =>
            {
                return Some(*line);
            }
            _ => {}
        }
    }
    None
}

fn tokens(text: &str) -> Vec<(Token, usize)> {
    let mut tokens = Vec::new();
    let mut letters = text.chars().peekable();
    let mut line = 1;
    while let Some(letter) = letters.next() {
        let start = line;
        match letter {
            '\n' => line += 1,
            '/' if letters.peek() == Some(&'/') => {
                while letters.next_if(|next| *next != '\n').is_some() {}
            }
            '/' if letters.peek() == Some(&'*') => {
                letters.next();
                let mut last = ' ';
                for next in letters.by_ref() {
                    line += usize::from(next == '\n');
                    if last == '*' && next == '/' {
                        break;
                    }
                    last = next;
                }
            }
            '"' | '\'' | '`' => {
                let mut content = String::new();
                while let Some(next) = letters.next_if(|next| letter == '`' || *next != '\n') {
                    line += usize::from(next == '\n');
                    if next == letter {
                        break;
                    }
                    content.push(next);
                    if next == '\\'
                        && let Some(escaped) = letters.next()
                    {
                        line += usize::from(escaped == '\n');
                        content.push(escaped);
                    }
                }
                tokens.push((Token::Text(content), start));
            }
            _ if is_word(letter) => {
                let mut word = String::from(letter);
                while let Some(next) = letters.next_if(|next| is_word(*next)) {
                    word.push(next);
                }
                tokens.push((Token::Word(word), start));
            }
            _ if letter.is_whitespace() => {}
            _ => tokens.push((Token::Mark(letter), start)),
        }
    }
    tokens
}

fn is_word(letter: char) -> bool {
    letter.is_alphanumeric() || matches!(letter, '_' | '$')
}

fn script_line(text: &str) -> Option<usize> {
    let manifest: Value = serde_json::from_str(text).ok()?;
    let scripts = manifest.get("scripts")?.as_object()?;
    let (name, _) = scripts
        .iter()
        .find(|(_, command)| command.as_str().is_some_and(opens_vite))?;
    let name = Value::from(name.as_str()).to_string();
    let line = text
        .lines()
        .position(|line| line.contains(&name) && line.contains("--host"));
    Some(line.unwrap_or(0) + 1)
}

fn opens_vite(script: &str) -> bool {
    script.split(['&', '|', ';']).any(|command| {
        let mut words = command
            .split_whitespace()
            .skip_while(|word| *word != "vite");
        words.next();
        let words: Vec<_> = words.collect();
        let is_server = words
            .first()
            .is_none_or(|word| !OTHER_VITE_COMMANDS.contains(word));
        is_server
            && words.iter().enumerate().any(|(index, word)| {
                let host = match word.strip_prefix("--host") {
                    Some("") => words.get(index + 1).filter(|next| !next.starts_with('-')),
                    Some(rest) => match rest.strip_prefix('=') {
                        Some(host) => return ALL_ADDRESSES.contains(&host),
                        None => return false,
                    },
                    None => return false,
                };
                host.is_none_or(|host| ALL_ADDRESSES.contains(host))
            })
    })
}

pub fn is_public_key(line: &str) -> bool {
    let line = line.trim();
    let line = line.strip_prefix("export ").unwrap_or(line);
    let Some((name, value)) = line.split_once(['=', ':']) else {
        return false;
    };
    let is_edge = |letter: char| letter.is_whitespace() || matches!(letter, '"' | '\'' | ',' | ';');
    let name = name.trim_matches(is_edge);
    let value = value.trim_matches(is_edge);
    let is_key = |start: &str, length: usize| {
        value.len() == length
            && value.starts_with(start)
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    let is_web_name = SENT_TO_BROWSERS
        .iter()
        .any(|prefix| name.starts_with(prefix));
    let is_firebase = is_web_name && name.contains("FIREBASE") && name.ends_with("API_KEY");
    is_firebase && is_key("AIza", GOOGLE_KEY_LENGTH)
        || name.contains("VAPID") && is_key("B", PUSH_KEY_LENGTH)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(path: &str, text: &str) -> Option<String> {
        exposed_server(path, text).map(|found| format!("{} {}", found.package, found.place))
    }

    #[test]
    fn a_development_server_open_to_the_network_is_found() {
        let vite = "import x from 'y';\nexport default defineConfig(({ mode }) => ({\n  server: {\n    port: 3000,\n    host: true,\n  },\n}));\n";
        assert_eq!(
            place("apps/web/vite.config.ts", vite).as_deref(),
            Some("vite apps/web/vite.config.ts:5")
        );
        for text in [
            "export default { server: { host: '0.0.0.0' } }",
            "export default { \"server\": { \"host\": \"::\" } }",
            "export default { server: { proxy: { '/a': 'http://b' }, host: true } }",
        ] {
            assert!(place("vite.config.js", text).is_some(), "{text}");
        }
        let webpack = "module.exports = { devServer: { host: '0.0.0.0' } };";
        assert_eq!(
            place("webpack.config.js", webpack).as_deref(),
            Some("webpack-dev-server webpack.config.js:1")
        );
    }

    #[test]
    fn a_setting_that_does_not_open_the_server_is_not_reported() {
        for text in [
            "export default { server: { port: 3000 } }",
            "export default { server: { host: false } }",
            "export default { server: { host: 'localhost' } }",
            "export default { server: { host: isOpen } }",
            "export default { server: { host: true && isOpen } }",
            "export default { preview: { host: true } }",
            "export default { server: { hmr: { host: '0.0.0.0' } } }",
            "export default { server: {\n// host: true,\n} }",
            "export default { server: { /* host: true, */ } }",
            "export default { a: 'server: { host: true }' }",
            "}}}} host: true",
            "server: { host:",
        ] {
            assert_eq!(place("vite.config.ts", text), None, "{text}");
        }
        assert_eq!(
            place("src/other.ts", "export default { server: { host: true } }"),
            None
        );
    }

    #[test]
    fn a_script_that_opens_the_server_is_found() {
        let script = |command: &str| {
            let text = format!("{{\n  \"scripts\": {{\n    \"dev\": \"{command}\"\n  }}\n}}");
            place("package.json", &text)
        };
        for command in [
            "vite --host",
            "vite --host --port 80",
            "vite dev --host 0.0.0.0",
            "A=1 npx vite --host=0.0.0.0",
            "tsc -b && vite serve --host",
        ] {
            assert_eq!(
                script(command).as_deref(),
                Some("vite package.json:3"),
                "{command}"
            );
        }
        for command in [
            "vite",
            "vite --host localhost",
            "vite --host=127.0.0.1",
            "vite preview --host",
            "vite build && other --host",
            "other --host",
        ] {
            assert_eq!(script(command), None, "{command}");
        }
        assert_eq!(place("package.json", "not json"), None);
    }

    #[test]
    fn only_keys_that_are_public_by_design_are_recognised() {
        let google = format!("AIza{}", "x".repeat(35));
        let push = format!("B{}", "x".repeat(86));
        for line in [
            format!("VITE_FIREBASE_API_KEY={google}"),
            format!("export NEXT_PUBLIC_FIREBASE_API_KEY=\"{google}\""),
            format!("  REACT_APP_FIREBASE_WEB_API_KEY: '{google}',"),
            format!("VITE_FIREBASE_VAPID_KEY={push}"),
            format!("VAPID_PUBLIC_KEY = {push}"),
        ] {
            assert!(is_public_key(&line), "{line}");
        }
        for line in [
            format!("FIREBASE_API_KEY={google}"),
            format!("VITE_GEMINI_API_KEY={google}"),
            format!("VITE_FIREBASE_API_KEY={google}x"),
            format!("VITE_FIREBASE_API_KEY=sk-{google}"),
            format!("VAPID_PRIVATE_KEY={}", "x".repeat(43)),
            format!("VITE_PUSH_KEY={push}"),
            format!("VITE_FIREBASE_API_KEY={google} OTHER={google}"),
            "VITE_FIREBASE_API_KEY=".into(),
            "nothing".into(),
        ] {
            assert!(!is_public_key(&line), "{line}");
        }
    }
}
