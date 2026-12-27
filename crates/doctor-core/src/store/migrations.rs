use std::path::{Path, PathBuf};

use rusqlite::{Connection, TransactionBehavior};

use crate::{Error, Result, store::storage_error};

pub(super) const MIGRATIONS: &[&str] = &[
    include_str!("001_evidence.sql"),
    include_str!("002_review.sql"),
    include_str!("003_monitor.sql"),
    include_str!("004_release.sql"),
    include_str!("005_trust.sql"),
    include_str!("006_scope.sql"),
    include_str!("007_scan.sql"),
    include_str!("008_assessment.sql"),
    include_str!("009_installed.sql"),
];

pub(super) fn migrate(connection: &mut Connection, path: &Path, steps: &[&str]) -> Result<()> {
    let supported = steps.len() as i64;
    let found = version(connection)?;
    if found > supported {
        return Err(Error::NewerDatabase { found, supported });
    }
    if found == supported {
        return Ok(());
    }
    if found > 0 {
        back_up(connection, path, found)?;
    }
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage_error)?;
    let current = usize::try_from(version(&transaction)?).unwrap_or(steps.len());
    for step in steps.iter().skip(current) {
        transaction.execute_batch(step).map_err(storage_error)?;
    }
    transaction
        .pragma_update(None, "user_version", supported)
        .map_err(storage_error)?;
    transaction.commit().map_err(storage_error)
}

fn version(connection: &Connection) -> Result<i64> {
    connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(storage_error)
}

fn back_up(connection: &Connection, path: &Path, found: i64) -> Result<PathBuf> {
    let target = (0..)
        .map(|attempt| match attempt {
            0 => path.with_extension(format!("v{found}.bak")),
            n => path.with_extension(format!("v{found}.{n}.bak")),
        })
        .find(|candidate| !candidate.exists())
        .ok_or(Error::Storage("no free name for the database backup"))?;
    connection
        .backup("main", &target, None::<fn(rusqlite::backup::Progress)>)
        .map_err(|_| Error::Storage("the database could not be backed up, so it was not upgraded. Check the free disk space and try again"))?;
    super::restrict_to_owner(&target, 0o600)?;
    Ok(target)
}
