use std::{collections::HashMap, ffi::OsString, path::PathBuf, str::FromStr};

use crate::output::Failure;

pub struct Args {
    values: HashMap<&'static str, Vec<OsString>>,
}

impl Args {
    pub fn parse(
        words: impl Iterator<Item = OsString>,
        options: &[&'static str],
        switches: &[&'static str],
    ) -> Result<Self, Failure> {
        let mut values: HashMap<&'static str, Vec<OsString>> = HashMap::new();
        let mut words = words;
        while let Some(word) = words.next() {
            let text = word.to_string_lossy();
            let find = |known: &[&'static str]| known.iter().copied().find(|name| *name == text);
            if let Some(name) = find(switches) {
                values.insert(name, Vec::new());
            } else if let Some(name) =
                find(options).or((text == "--data-dir").then_some("--data-dir"))
            {
                let value = words
                    .next()
                    .ok_or_else(|| Failure::usage(format!("{name} needs a value")))?;
                values.entry(name).or_default().push(value);
            } else {
                return Err(Failure::usage(format!("unknown option {text}")));
            }
        }
        Ok(Self { values })
    }

    pub fn has(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }

    pub fn all(&self, name: &str) -> Result<Vec<&str>, Failure> {
        self.values
            .get(name)
            .into_iter()
            .flatten()
            .map(|value| {
                value
                    .to_str()
                    .ok_or_else(|| Failure::usage(format!("{name} is not valid text")))
            })
            .collect()
    }

    pub fn text(&self, name: &str) -> Result<Option<&str>, Failure> {
        let values = self.all(name)?;
        match values.as_slice() {
            [] => Ok(None),
            [value] => Ok(Some(value)),
            _ => Err(Failure::usage(format!("{name} can be given only once"))),
        }
    }

    pub fn required(&self, name: &str) -> Result<&str, Failure> {
        self.text(name)?
            .ok_or_else(|| Failure::usage(format!("{name} is required")))
    }

    pub fn path(&self, name: &str) -> Result<Option<PathBuf>, Failure> {
        match self.values.get(name).map(Vec::as_slice) {
            None | Some([]) => Ok(None),
            Some([value]) => Ok(Some(value.into())),
            Some(_) => Err(Failure::usage(format!("{name} can be given only once"))),
        }
    }

    pub fn parsed<T: FromStr>(&self, name: &str, expected: &str) -> Result<Option<T>, Failure> {
        self.text(name)?
            .map(|value| {
                value
                    .parse()
                    .map_err(|_| Failure::usage(format!("{name} must be {expected}")))
            })
            .transpose()
    }

    pub fn choice<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
        allowed: &str,
    ) -> Result<Option<T>, Failure> {
        self.text(name)?
            .map(|value| choose(name, value, allowed))
            .transpose()
    }
}

pub fn choose<T: serde::de::DeserializeOwned>(
    name: &str,
    value: &str,
    allowed: &str,
) -> Result<T, Failure> {
    serde_json::from_value(value.replace('-', "_").into())
        .map_err(|_| Failure::usage(format!("{name} must be one of: {allowed}")))
}
