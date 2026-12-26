use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
};

use doctor_core::input::{Limits, read_report};

pub const PUBLIC_HOSTS: [&str; 2] = ["registry.yarnpkg.com", "registry.npmjs.org"];
const PNPM_SETTINGS: &str = "pnpm-workspace.yaml";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Registries {
    is_default_public: Option<bool>,
    private_scopes: BTreeSet<String>,
}

pub fn is_public(url: &str) -> bool {
    public_path(url).is_some()
}

fn public_path(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    PUBLIC_HOSTS.iter().find_map(|host| {
        rest.strip_prefix(host)
            .filter(|path| path.is_empty() || path.starts_with('/'))
    })
}

pub fn is_public_package(url: &str, name: &str) -> bool {
    public_path(url).is_some_and(|path| {
        let path = path.replace("%2f", "/").replace("%2F", "/");
        path.strip_prefix('/')
            .and_then(|path| path.strip_prefix(name))
            .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn unquoted(text: &str) -> &str {
    text.trim().trim_matches(['"', '\''])
}

impl Registries {
    pub fn read(folders: impl IntoIterator<Item = PathBuf>) -> Self {
        let mut found = Self::default();
        for (name, value) in env::vars_os() {
            let name = name.to_string_lossy().to_lowercase();
            let key = name
                .strip_prefix("npm_config_")
                .or_else(|| name.strip_prefix("pnpm_config_"));
            if let Some(key) = key
                && !value.is_empty()
            {
                found.set(key, &value.to_string_lossy());
            }
        }
        for folder in folders {
            found.add_file(&folder.join(PNPM_SETTINGS), Self::add_yaml);
            found.add_file(&folder.join(".npmrc"), Self::add_npmrc);
        }
        let user_file = env::vars_os()
            .find(|(name, _)| name.to_string_lossy().to_lowercase() == "npm_config_userconfig")
            .map(|(_, path)| PathBuf::from(path));
        let home = env::home_dir();
        let user_file = user_file.or_else(|| Some(home.as_ref()?.join(".npmrc")));
        if let Some(path) = user_file {
            found.add_file(&path, Self::add_npmrc);
        }
        let places = [
            ".config/pnpm",
            "Library/Preferences/pnpm",
            "AppData/Local/pnpm/config",
        ];
        let places = home
            .iter()
            .flat_map(|home| places.map(|place| home.join(place)));
        let stated = env::var_os("XDG_CONFIG_HOME").map(|path| PathBuf::from(path).join("pnpm"));
        for folder in stated.into_iter().chain(places) {
            found.add_file(&folder.join("config.yaml"), Self::add_yaml);
            found.add_file(&folder.join("rc"), Self::add_npmrc);
        }
        found
    }

    pub fn is_default_public(&self) -> bool {
        self.is_default_public.unwrap_or(true)
    }

    pub fn allows(&self, name: &str) -> bool {
        !name
            .split_once('/')
            .is_some_and(|(scope, _)| self.private_scopes.contains(&scope.to_lowercase()))
    }

    fn add_file(&mut self, path: &Path, add: fn(&mut Self, &str)) {
        if fs::symlink_metadata(path).is_err() {
            return;
        }
        let text = fs::canonicalize(path)
            .ok()
            .and_then(|path| read_report(&path, &Limits::DEFAULT).ok())
            .and_then(|bytes| String::from_utf8(bytes.as_slice().to_vec()).ok());
        match text {
            Some(text) => add(self, text.trim_start_matches('\u{feff}')),
            None => self.is_default_public = Some(false),
        }
    }

    fn set(&mut self, key: &str, url: &str) {
        let is_public = is_public(unquoted(url));
        let key = unquoted(key).to_lowercase();
        if matches!(key.as_str(), "registry" | "default") {
            self.is_default_public.get_or_insert(is_public);
        } else if let Some(scope) = key.strip_suffix(":registry")
            && !is_public
        {
            self.private_scopes.insert(scope.to_string());
        }
    }

    fn add_npmrc(&mut self, text: &str) {
        let mut own = Self::default();
        for line in text.lines().map(str::trim) {
            if !line.starts_with(['#', ';', '['])
                && let Some((key, value)) = line.split_once('=')
            {
                if unquoted(key) == "registry" {
                    own.is_default_public = None;
                }
                own.set(key, value);
            }
        }
        self.is_default_public = self.is_default_public.or(own.is_default_public);
        self.private_scopes.extend(own.private_scopes);
    }

    fn add_yaml(&mut self, text: &str) {
        let mut is_inside = false;
        for line in text.lines().map(str::trim_end) {
            let body = line.trim_start();
            if body.is_empty() || body.starts_with('#') {
                continue;
            }
            let is_top = body.len() == line.len();
            let value = |key: &str| body.strip_prefix(key).map(|url| before_comment(url).trim());
            if is_top {
                is_inside = false;
                if let Some(url) = value("registry:") {
                    self.set("registry", url);
                } else if let Some(rest) = value("registries:") {
                    is_inside = rest.is_empty();
                    if !is_inside {
                        self.is_default_public = Some(false);
                    }
                }
            } else if is_inside {
                match body.split_once(": ") {
                    Some((key, url)) => {
                        let key = unquoted(key);
                        let url = before_comment(url);
                        if key == "default" {
                            self.set("registry", url);
                        } else {
                            self.set(&format!("{key}:registry"), url);
                        }
                    }
                    None => self.is_default_public = Some(false),
                }
            }
        }
    }
}

fn before_comment(text: &str) -> &str {
    text.split_once(" #").map_or(text, |(text, _)| text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_similar_host_is_not_the_public_registry() {
        assert!(is_public("https://registry.npmjs.org/left"));
        assert!(!is_public(
            "https://registry.npmjs.org.private.example/left"
        ));
        assert!(!is_public("http://registry.npmjs.org/left"));
    }

    #[test]
    fn a_public_address_must_belong_to_the_named_package() {
        for (url, name, expected) in [
            (
                "https://registry.npmjs.org/left/-/left-1.0.0.tgz",
                "left",
                true,
            ),
            (
                "https://registry.npmjs.org/@a%2fb/-/b-1.0.0.tgz",
                "@a/b",
                true,
            ),
            (
                "https://registry.npmjs.org/left/-/left-1.0.0.tgz",
                "hidden",
                false,
            ),
            ("https://registry.npmjs.org/left-pad/-/x.tgz", "left", false),
            (
                "https://npm.private.example/left/-/left-1.0.0.tgz",
                "left",
                false,
            ),
        ] {
            assert_eq!(is_public_package(url, name), expected, "{url} {name}");
        }
    }

    fn npmrc(texts: &[&str]) -> Registries {
        let mut found = Registries::default();
        for text in texts {
            found.add_npmrc(text);
        }
        found
    }

    #[test]
    fn the_nearest_setting_decides_the_default_registry() {
        let public = "registry=https://registry.npmjs.org/\n";
        let private = "registry = \"https://npm.private.example/\"\n";
        assert!(npmrc(&["save-exact=true\n# registry=https://x.example\n"]).is_default_public());
        assert!(!npmrc(&[private]).is_default_public());
        assert!(!npmrc(&["", private]).is_default_public());
        assert!(npmrc(&[public, private]).is_default_public());
        assert!(!npmrc(&[&format!("{public}{private}")]).is_default_public());
        assert!(!npmrc(&["registry=${COMPANY}\n"]).is_default_public());
    }

    #[test]
    fn a_scope_of_another_registry_is_left_out() {
        let found = npmrc(&[
            "@acme:registry=https://npm.private.example\n@open:registry=https://registry.npmjs.org\n//npm.private.example/:_authToken=x\n",
        ]);
        assert!(found.is_default_public());
        assert!(!found.allows("@acme/left") && !found.allows("@Acme/left"));
        assert!(found.allows("@open/left") && found.allows("acme"));
    }

    #[test]
    fn pnpm_settings_are_read_or_distrusted() {
        let read = |text: &str| {
            let mut found = Registries::default();
            found.add_yaml(text);
            found
        };
        let scoped = read(
            "packages:\n  - apps/*\nregistries:\n  default: https://registry.npmjs.org/ # public\n  '@acme': https://npm.private.example/\ncatalog:\n  left: ^1\n",
        );
        assert!(scoped.is_default_public() && !scoped.allows("@acme/left"));
        for text in [
            "registry: https://npm.private.example/\n",
            "registries:\n  default: 'https://npm.private.example/'\n",
            "registries: {default: https://registry.npmjs.org/}\n",
            "registries:\n  default:\n    https://npm.private.example/\n",
        ] {
            assert!(!read(text).is_default_public(), "{text}");
        }
    }

    #[test]
    fn settings_that_cannot_be_read_are_distrusted() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join(".npmrc");
        let mut found = Registries::default();
        found.add_file(&path, Registries::add_npmrc);
        assert!(found.is_default_public());
        fs::write(&path, b"\xff\xfe").unwrap();
        found.add_file(&path, Registries::add_npmrc);
        assert!(!found.is_default_public());
    }
}
