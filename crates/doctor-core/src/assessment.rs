use std::collections::BTreeSet;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    model::{Category, ScopeId},
    text::SafeText,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedUnit {
    pub category: Category,
    pub scope: SafeText,
    #[serde(default)]
    pub excluded: Option<SafeText>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedScope {
    pub id: ScopeId,
    pub units: Vec<ExpectedUnit>,
    pub created_at: Timestamp,
}

pub fn check_units(units: &[ExpectedUnit]) -> Result<()> {
    if units.is_empty() {
        return Err(Error::InvalidRecord(
            "a declared scope needs at least one part to check",
        ));
    }
    let is_blank = |text: &SafeText| text.as_str().trim().is_empty();
    let mut seen = BTreeSet::new();
    for unit in units {
        if unit.category == Category::Unknown {
            return Err(Error::InvalidRecord(
                "a declared scope cannot use the category unknown",
            ));
        }
        if is_blank(&unit.scope) {
            return Err(Error::InvalidRecord(
                "every part of a declared scope needs a scope name",
            ));
        }
        if unit.excluded.as_ref().is_some_and(is_blank) {
            return Err(Error::InvalidRecord("an excluded part needs a reason"));
        }
        if !seen.insert((unit.category, unit.scope.as_str())) {
            return Err(Error::InvalidRecord(
                "a declared scope lists the same category and scope twice",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(category: Category, scope: &str, excluded: Option<&str>) -> ExpectedUnit {
        ExpectedUnit {
            category,
            scope: SafeText::new(scope),
            excluded: excluded.map(SafeText::new),
        }
    }

    #[test]
    fn a_declaration_must_be_clear() {
        let web = || unit(Category::Dependencies, "web", None);
        let image = unit(Category::Container, "image", Some("No image yet"));
        let same_name = unit(Category::Secrets, "web", None);
        assert_eq!(check_units(&[web(), image, same_name]), Ok(()));
        for units in [
            vec![],
            vec![web(), web()],
            vec![web(), unit(Category::Dependencies, "web", Some("Later"))],
            vec![unit(Category::Unknown, "web", None)],
            vec![unit(Category::Dependencies, " ", None)],
            vec![unit(Category::Container, "image", Some(" "))],
        ] {
            assert!(check_units(&units).is_err(), "{units:?}");
        }
    }
}
