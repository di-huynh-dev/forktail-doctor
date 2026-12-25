use std::collections::BTreeSet;

use rusqlite::params;

use crate::{
    Error, Result,
    model::{Project, ProjectId, TrustedKeyId},
    store::{Store, review::records, save_project, storage_error, to_json},
    trust::TrustedKey,
};

impl Store {
    pub fn add_trusted_key(&mut self, project: &Project, key: &TrustedKey) -> Result<()> {
        if key.project_id != project.id {
            return Err(Error::Conflict("the key belongs to another project"));
        }
        self.write(|transaction| {
            save_project(transaction, project)?;
            let known: Vec<TrustedKey> = records(
                transaction,
                "SELECT record FROM trusted_keys WHERE project_id = ?1",
                params![project.id.as_str()],
            )?;
            if known.iter().any(|other| other.public_key == key.public_key) {
                return Err(Error::Conflict(
                    "this key is already trusted. Remove it first to change its name, repository or environments",
                ));
            }
            transaction
                .execute(
                    "INSERT INTO trusted_keys (id, project_id, record) VALUES (?1, ?2, ?3)",
                    params![key.id.as_str(), project.id.as_str(), to_json(key)?],
                )
                .map_err(storage_error)?;
            Ok(())
        })
    }

    pub fn trusted_keys(&self, project: &ProjectId) -> Result<Vec<TrustedKey>> {
        records(
            &self.connection,
            "SELECT record FROM trusted_keys WHERE project_id = ?1 ORDER BY id",
            params![project.as_str()],
        )
    }

    pub fn remove_trusted_key(&mut self, project: &ProjectId, id: &TrustedKeyId) -> Result<()> {
        self.write(|transaction| {
            let removed = transaction
                .execute(
                    "DELETE FROM trusted_keys WHERE id = ?1 AND project_id = ?2",
                    params![id.as_str(), project.as_str()],
                )
                .map_err(storage_error)?;
            if removed == 0 {
                return Err(Error::NotFound("no such trusted key in this project"));
            }
            Ok(())
        })
    }

    pub(super) fn trusted_key_ids(&self, project: &ProjectId) -> Result<BTreeSet<TrustedKeyId>> {
        Ok(self
            .trusted_keys(project)?
            .into_iter()
            .map(|key| key.id)
            .collect())
    }
}
