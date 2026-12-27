use std::collections::BTreeSet;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};

use crate::model::{Category, Disposition};

pub const SECURITY_CATEGORIES: [Category; 5] = [
    Category::SourceSecurity,
    Category::Secrets,
    Category::Dependencies,
    Category::Container,
    Category::Infrastructure,
];

const SECURITY: &str = "security";
const DEPENDENCIES: &str = "dependencies";
const QUALITY: &str = "quality";
const VERSION: u32 = 1;
pub const DEFAULT_MAX_AGE_HOURS: u16 = 24;
const EXCEPTIONS: [Disposition; 2] = [Disposition::AcceptedRisk, Disposition::FalsePositive];

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub name: String,
    pub version: u32,
    pub required_categories: BTreeSet<Category>,
    pub max_age_hours: u16,
    pub exceptions: BTreeSet<Disposition>,
    pub enforced: bool,
}

impl Policy {
    pub const DEFAULT: &str = SECURITY;
    pub const NAMES: [&str; 3] = [SECURITY, DEPENDENCIES, QUALITY];

    pub fn named(name: &str) -> Option<Self> {
        let required = match name {
            SECURITY => Category::SourceSecurity,
            DEPENDENCIES => Category::Dependencies,
            QUALITY => Category::CodeQuality,
            _ => return None,
        };
        Some(Self {
            name: name.into(),
            version: VERSION,
            required_categories: BTreeSet::from([required]),
            max_age_hours: DEFAULT_MAX_AGE_HOURS,
            exceptions: BTreeSet::from(EXCEPTIONS),
            enforced: false,
        })
    }

    pub fn is_supported(&self) -> bool {
        Self::named(&self.name).is_some_and(|known| {
            known.version == self.version
                && known
                    .required_categories
                    .is_subset(&self.required_categories)
                && self.exceptions.is_subset(&known.exceptions)
        })
    }

    pub fn is_quality_only(&self) -> bool {
        self.name == QUALITY
    }

    pub fn considers(&self, category: Category) -> bool {
        (category == Category::CodeQuality) == self.is_quality_only()
    }

    pub fn max_age(&self) -> SignedDuration {
        SignedDuration::from_hours(self.max_age_hours.into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PolicyRecord {
    Effective(Policy),
    NameOnly(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_or_unknown_policy_is_not_supported() {
        for name in Policy::NAMES {
            assert!(Policy::named(name).unwrap().is_supported());
        }
        assert_eq!(Policy::named("default-1"), None);
        let policy = || Policy::named("security").unwrap();
        let newer = Policy {
            version: 99,
            ..policy()
        };
        let emptied = Policy {
            required_categories: BTreeSet::new(),
            ..policy()
        };
        let looser = Policy {
            exceptions: BTreeSet::from([Disposition::Acknowledged]),
            ..policy()
        };
        for policy in [newer, emptied, looser] {
            assert!(!policy.is_supported(), "{policy:?}");
        }
    }
}
