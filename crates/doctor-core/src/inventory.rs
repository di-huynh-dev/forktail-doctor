use crate::{
    identity::digest_text,
    model::{DependencyUse, Relationship},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventorySummary {
    pub lockfile_sha256: String,
    pub manifest_sha256: String,
    pub components: usize,
    pub unresolved: usize,
    pub workspace: bool,
    pub missing_edges: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub summary: InventorySummary,
    pub components: Vec<InventoryItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InventoryItem {
    pub name: Option<String>,
    pub version: Option<String>,
    pub dependency_use: DependencyUse,
    pub relationship: Relationship,
    pub unsupported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brought_in_by: Option<String>,
}

impl Inventory {
    pub fn fingerprint(&self) -> String {
        let summary = &self.summary;
        digest_text([
            summary.lockfile_sha256.as_str(),
            summary.manifest_sha256.as_str(),
        ])
    }

    pub fn versions_of(&self, name: &str) -> impl Iterator<Item = Option<&str>> {
        self.components
            .iter()
            .filter(move |item| item.name.as_deref() == Some(name))
            .map(|item| item.version.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use crate::yarn_lock::lock_text;
    use serde_json::{Value, json};

    #[test]
    fn inventory_is_sorted_and_has_no_detection_credit() {
        let lock = include_str!("../../../bench/inventory/yarn.lock");
        let manifest = include_str!("../../../bench/inventory/package.json");
        let contract: Value =
            serde_json::from_str(include_str!("../../../bench/inventory/contract.json")).unwrap();
        let parsed = lock_text(lock, manifest).unwrap();
        let inventory = parsed.inventory();
        let actual: Vec<_> = inventory
            .components
            .iter()
            .map(|c| json!([c.name, c.version, c.dependency_use, c.relationship]))
            .collect();
        assert_eq!(contract["inventory"], json!(actual));
        assert_eq!(inventory.summary.components, 3);
        assert_eq!(inventory.summary.unresolved, 0);
        assert_ne!(
            inventory.summary.lockfile_sha256,
            inventory.summary.manifest_sha256
        );
        let repeated = format!("{lock}\npaper@^1:\n  version \"1.2.0\"\n");
        assert_eq!(
            lock_text(&repeated, manifest)
                .unwrap()
                .inventory()
                .components,
            inventory.components
        );
    }

    #[test]
    fn unknown_context_is_explicit_and_private_ranges_are_not_exported() {
        let lock = "# yarn lockfile v1\nlib@https://private.example/pkg:\n  version \"1.0.0\"\n";
        let manifest = r#"{"workspaces":["apps/*"],"dependencies":{"missing":"^1"}}"#;
        let parsed = lock_text(lock, manifest).unwrap();
        let inventory = parsed.inventory();
        assert!(inventory.summary.workspace);
        assert!(inventory.summary.missing_edges);
        assert_eq!(inventory.summary.unresolved, 1);
        assert!(!json!(inventory).to_string().contains("private.example"));
    }
}
