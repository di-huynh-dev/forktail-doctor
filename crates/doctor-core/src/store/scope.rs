use jiff::Timestamp;
use rusqlite::params;

use crate::{
    Result,
    assessment::{ExpectedScope, ExpectedUnit, check_units},
    identity::digest_text,
    model::{Project, ProjectId, ScopeId},
    store::{Store, review::records, save_project, storage_error, to_json},
};

impl Store {
    pub fn set_scope(
        &mut self,
        project: &Project,
        units: Vec<ExpectedUnit>,
        created_at: Timestamp,
    ) -> Result<ExpectedScope> {
        check_units(&units)?;
        self.write(|transaction| {
            save_project(transaction, project)?;
            let last: i64 = transaction
                .query_row(
                    "SELECT COALESCE(MAX(seq), 0) FROM expected_scopes",
                    [],
                    |row| row.get(0),
                )
                .map_err(storage_error)?;
            let id = digest_text([project.id.as_str(), &(last + 1).to_string()]);
            let scope = ExpectedScope {
                id: ScopeId::parse(&format!("scope-{}", &id[..16]))?,
                units,
                created_at,
            };
            transaction
                .execute(
                    "INSERT INTO expected_scopes (id, project_id, record) VALUES (?1, ?2, ?3)",
                    params![scope.id.as_str(), project.id.as_str(), to_json(&scope)?],
                )
                .map_err(storage_error)?;
            Ok(scope)
        })
    }

    pub fn scope_history(&self, project: &ProjectId) -> Result<Vec<ExpectedScope>> {
        records(
            &self.connection,
            "SELECT record FROM expected_scopes WHERE project_id = ?1 ORDER BY seq DESC",
            params![project.as_str()],
        )
    }

    pub fn scope(&self, project: &ProjectId) -> Result<Option<ExpectedScope>> {
        Ok(self.scope_history(project)?.into_iter().next())
    }

    pub fn scope_at(&self, project: &ProjectId, now: Timestamp) -> Result<Option<ExpectedScope>> {
        let history = self.scope_history(project)?;
        Ok(history.into_iter().find(|scope| scope.created_at <= now))
    }
}
