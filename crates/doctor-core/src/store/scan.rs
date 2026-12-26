use rusqlite::params;

use crate::{
    Result,
    model::{Project, ProjectId},
    scan::ScanRecord,
    store::{Store, review::records, save_project, storage_error, to_json},
};

impl Store {
    pub fn save_scan(&mut self, project: &Project, scan: &ScanRecord) -> Result<()> {
        self.write(|transaction| {
            save_project(transaction, project)?;
            transaction
                .execute(
                    "INSERT INTO scans (project_id, scanned_ms, record) VALUES (?1, ?2, ?3)",
                    params![
                        project.id.as_str(),
                        scan.scanned_at.as_millisecond(),
                        to_json(scan)?
                    ],
                )
                .map_err(storage_error)?;
            Ok(())
        })
    }

    pub fn scans(&self, project: &ProjectId) -> Result<Vec<ScanRecord>> {
        records(
            &self.connection,
            "SELECT record FROM scans WHERE project_id = ?1 ORDER BY scanned_ms DESC, seq DESC",
            params![project.as_str()],
        )
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use super::*;
    use crate::{
        context::{ExposedServer, ProjectContext},
        model::Category,
        scan::{ScanCheck, ScanState},
    };

    #[test]
    fn a_scan_is_kept_until_it_is_pruned_or_forgotten() {
        let desk = tempfile::tempdir().unwrap();
        let project = Store::describe_project(desk.path()).unwrap();
        let mut store = Store::open(&desk.path().join("data")).unwrap();
        let at = |day: i64| Timestamp::from_second(day * 86_400).unwrap();
        let scan = |day| ScanRecord {
            scanned_at: at(day),
            revision: None,
            has_changes: None,
            checks: vec![ScanCheck {
                category: Category::Secrets,
                tool: Some("Gitleaks".into()),
                scope: "project".into(),
                state: ScanState::NotScanned,
                detail: None,
                checked: None,
                skipped: None,
                run_id: None,
            }],
            context: ProjectContext {
                exposed_servers: vec![ExposedServer {
                    package: "vite".into(),
                    place: "vite.config.ts:1".into(),
                }],
                public_keys: Vec::new(),
            },
        };
        for day in [1, 3, 2] {
            store.save_scan(&project, &scan(day)).unwrap();
        }
        let kept = |store: &Store| store.scans(&project.id).unwrap();
        assert_eq!(kept(&store), [scan(3), scan(2), scan(1)]);
        let shown = store.preview_deletion(&project.id, Some(at(3))).unwrap();
        assert_eq!(shown.scans, 2);
        assert_eq!(
            store.delete_history(&project.id, Some(at(3))).unwrap(),
            shown
        );
        assert_eq!(kept(&store), [scan(3)]);
        assert_eq!(store.delete_history(&project.id, None).unwrap().scans, 1);
        assert!(kept(&store).is_empty());
    }

    #[test]
    fn a_record_from_before_the_context_can_still_be_read() {
        let old = r#"{"scanned_at":"2026-01-01T00:00:00Z","revision":null,"has_changes":null,"checks":[]}"#;
        let record: ScanRecord = serde_json::from_str(old).unwrap();
        assert_eq!(record.context, ProjectContext::default());
    }
}
