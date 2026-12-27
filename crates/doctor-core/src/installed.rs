use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use crate::{inventory::InventorySummary, model::DependencyUse};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub(crate) digest: String,
    pub(crate) summary: Option<InventorySummary>,
    pub(crate) packages: Vec<Package>,
    pub(crate) by_name: BTreeMap<String, Vec<usize>>,
    pub(crate) unchecked: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Package {
    pub version: String,
    pub dependency_use: DependencyUse,
    pub brought_in_by: Option<Arc<str>>,
}

pub(crate) type Versions = BTreeMap<String, BTreeSet<String>>;

impl Installed {
    pub(crate) fn versions(&self) -> Versions {
        let names = self.by_name.iter();
        names
            .map(|(name, indexes)| {
                let versions = indexes.iter().map(|index| &self.packages[*index].version);
                (name.clone(), versions.cloned().collect())
            })
            .collect()
    }

    pub(crate) fn len(&self) -> u64 {
        self.packages.len() as u64
    }

    pub(crate) fn find(&self, name: &str) -> Vec<&Package> {
        let mut found: Vec<_> = self
            .by_name
            .get(name)
            .into_iter()
            .flatten()
            .map(|index| &self.packages[*index])
            .collect();
        found.sort_by(|a, b| a.version.cmp(&b.version));
        found
    }
}
