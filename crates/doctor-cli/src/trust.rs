use std::{collections::BTreeSet, fmt::Write};

use doctor_core::{
    input::{Limits, ReportBytes, read_report},
    model::TrustedKeyId,
    schema::SCHEMA_VERSION,
    trust::TrustedKey,
};
use serde_json::json;

use crate::{
    args::Args,
    desk::Desk,
    evidence::wants_json,
    output::{Failure, Outcome, plain},
};

pub fn read_file(args: &Args, name: &str) -> Result<Option<ReportBytes>, Failure> {
    args.path(name)?
        .map(|path| {
            read_report(&path, &Limits::DEFAULT)
                .map_err(|error| Failure::about(&path.to_string_lossy(), error))
        })
        .transpose()
}

pub fn read_statement(
    args: &Args,
    stated: &[&str],
) -> Result<Option<(ReportBytes, ReportBytes)>, Failure> {
    match (
        read_file(args, "--statement")?,
        read_file(args, "--signature")?,
    ) {
        (None, None) => Ok(None),
        (Some(statement), Some(signature)) => match stated.iter().find(|name| args.has(name)) {
            Some(name) => Err(Failure::usage(format!(
                "{name} cannot be combined with --statement, because the signed statement decides it"
            ))),
            None => Ok(Some((statement, signature))),
        },
        _ => Err(Failure::usage(
            "--statement and --signature go together".into(),
        )),
    }
}

pub fn add(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let name = args.required("--name")?;
    let repository = args.required("--repository")?;
    let public_key = read_file(args, "--public-key")?
        .ok_or_else(|| Failure::usage("--public-key is required".into()))?;
    let environments: BTreeSet<_> = args
        .all("--environment")?
        .into_iter()
        .map(str::to_string)
        .collect();
    let mut desk = Desk::open(args)?;
    let key = TrustedKey::new(
        desk.project.id.clone(),
        name,
        repository,
        environments,
        public_key.as_slice(),
        desk.now,
    )?;
    desk.store.add_trusted_key(&desk.project, &key)?;
    if as_json {
        return Outcome::json(&json!({"schema_version": SCHEMA_VERSION, "key": key}));
    }
    Ok(Outcome::text(format!("Added {}", describe(&key))))
}

pub fn list(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let desk = Desk::open(args)?;
    let keys = desk.store.trusted_keys(&desk.project.id)?;
    if as_json {
        return Outcome::json(&json!({"schema_version": SCHEMA_VERSION, "keys": keys}));
    }
    let mut text = String::new();
    for key in &keys {
        let _ = writeln!(text, "{}", describe(key));
    }
    if keys.is_empty() {
        text.push_str("No trusted keys. Evidence for this project cannot be verified");
    }
    Ok(Outcome::text(text))
}

pub fn remove(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let id = TrustedKeyId::parse(args.required("--key")?)
        .map_err(|error| Failure::about("--key", error))?;
    let mut desk = Desk::open(args)?;
    desk.store.remove_trusted_key(&desk.project.id, &id)?;
    if as_json {
        return Outcome::json(&json!({"schema_version": SCHEMA_VERSION, "removed": id}));
    }
    Ok(Outcome::text(format!(
        "Removed {}. Evidence it confirmed now counts as unverified. Existing passports are unchanged",
        id.as_str()
    )))
}

fn describe(key: &TrustedKey) -> String {
    let environments: Vec<_> = key.environments.iter().map(|name| plain(name)).collect();
    format!(
        "{}: {}, repository {}, {}",
        key.id.as_str(),
        key.name,
        plain(&key.repository),
        if environments.is_empty() {
            "reports only".into()
        } else {
            format!("reports and deployments to {}", environments.join(", "))
        }
    )
}
