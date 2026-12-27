use std::{collections::HashMap, path::Path, sync::Arc};

use jiff::Timestamp;

use crate::{
    Error, Result, bun_audit, cyclonedx,
    evidence::{Evidence, EvidenceDraft, Warning},
    identity::{digest, digest_text, sha256_hex},
    input::{Limits, ReportBytes, parse_json},
    installed::Installed,
    model::{
        Category, Completeness, Component, Coverage, Finding, Origin, Producer, ProjectId,
        Revision, RevisionConfidence, Run, RunId, RunStatus, scope_name,
    },
    npm_audit, osv_scanner, sarif,
    text::SafeText,
    tool_run::ToolRun,
    trust::Attestation,
    yarn_audit,
};

pub const DEFAULT_SCOPE: &str = "project";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReportFormat {
    Sarif,
    CycloneDx,
    BunAudit,
    YarnAudit,
    NpmAudit,
    OsvScanner,
}

impl ReportFormat {
    pub const NAMES: &[(&str, ReportFormat)] = &[
        ("sarif", ReportFormat::Sarif),
        ("cyclonedx", ReportFormat::CycloneDx),
        ("bun-audit", ReportFormat::BunAudit),
        ("yarn-audit", ReportFormat::YarnAudit),
        ("npm-audit", ReportFormat::NpmAudit),
        ("osv-scanner", ReportFormat::OsvScanner),
    ];

    pub fn name(self) -> &'static str {
        Self::NAMES
            .iter()
            .find(|(_, format)| *format == self)
            .map_or("unknown", |(name, _)| name)
    }

    fn is_package_audit(self) -> bool {
        matches!(
            self,
            Self::BunAudit | Self::YarnAudit | Self::NpmAudit | Self::OsvScanner
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportOptions {
    pub category: Option<Category>,
    pub scope: Option<String>,
    pub revision: Option<Revision>,
    pub ruleset: Option<String>,
    pub producer_version: Option<String>,
    pub observed_at: Option<Timestamp>,
    pub skipped: Option<u64>,
    pub confirm_complete: bool,
    pub attestation: Option<Attestation>,
    pub lockfile: Option<Installed>,
    pub data: Option<crate::model::AdvisoryData>,
    pub tool_run: Option<ToolRun>,
    pub origin: Origin,
}

pub struct ImportContext<'a> {
    pub root: &'a Path,
    pub project_id: ProjectId,
    pub imported_at: Timestamp,
    pub options: ImportOptions,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportBatch {
    pub key: String,
    pub format: ReportFormat,
    pub imported_at: Timestamp,
    pub project_id: ProjectId,
    pub runs: Vec<Evidence>,
}

pub(crate) struct ParsedRun {
    pub producer: Producer,
    pub category: Category,
    pub part: Option<String>,
    pub ruleset: Option<String>,
    pub observed_at: Option<Timestamp>,
    pub revision: Option<String>,
    pub status: RunStatus,
    pub checked: Option<u64>,
    pub skipped: Option<u64>,
    pub completeness: Completeness,
    pub reasons: Vec<String>,
    pub findings: Vec<Finding>,
    pub components: Vec<Component>,
    pub warnings: Vec<Warning>,
}

pub fn import_report(
    bytes: &ReportBytes,
    format: ReportFormat,
    context: &ImportContext<'_>,
    limits: &Limits,
) -> Result<ImportBatch> {
    if context.options.data.is_some() {
        if !format.is_package_audit() {
            return Err(Error::InvalidRecord(
                "--data-info is only supported for yarn-audit, bun-audit, npm-audit and osv-scanner",
            ));
        }
        if context.options.attestation.is_some() {
            return Err(Error::Conflict(
                "a signed report cannot be enriched with unsigned data metadata",
            ));
        }
    }
    if context.options.lockfile.is_some() {
        if !format.is_package_audit() {
            return Err(Error::InvalidRecord(
                "--lockfile works only with bun-audit, yarn-audit, npm-audit and osv-scanner reports",
            ));
        }
        if context.options.attestation.is_some() {
            return Err(Error::Conflict(
                "a lockfile cannot be added to a signed report, because the signature does not cover it",
            ));
        }
    }
    if context.options.tool_run.is_some() {
        if format != ReportFormat::OsvScanner {
            return Err(Error::InvalidRecord(
                "--run-info works only with osv-scanner reports",
            ));
        }
        if context.options.attestation.is_some() {
            return Err(Error::Conflict(
                "a run description cannot be added to a signed report, because the signature does not cover it",
            ));
        }
    }
    let json = || parse_json(bytes.as_slice(), limits);
    let parsed = match format {
        ReportFormat::Sarif => sarif::parse(&json()?, context, limits)?,
        ReportFormat::CycloneDx => cyclonedx::parse(&json()?, context, limits)?,
        ReportFormat::BunAudit => bun_audit::parse(&json()?, context, limits)?,
        ReportFormat::YarnAudit => yarn_audit::parse(bytes, context, limits)?,
        ReportFormat::NpmAudit => npm_audit::parse(&json()?, context, limits)?,
        ReportFormat::OsvScanner => osv_scanner::parse(bytes, context, limits)?,
    };
    let input_sha256 = sha256_hex(bytes.as_slice());
    let mut slots: HashMap<(String, Option<String>), usize> = HashMap::new();
    let scopes = parsed
        .iter()
        .map(|run| {
            let slot = (run.producer.name.to_string(), run.part.clone());
            let count = slots.entry(slot).or_default();
            *count += 1;
            run_scope(run, *count, context)
        })
        .collect::<Result<Vec<_>>>()?;
    let key = import_key(bytes, format, context, &scopes);
    let runs = parsed
        .into_iter()
        .zip(scopes)
        .enumerate()
        .map(|(index, (run, scope))| build(run, scope, index, &key, &input_sha256, context))
        .collect::<Result<_>>()?;
    Ok(ImportBatch {
        key,
        format,
        imported_at: context.imported_at,
        project_id: context.project_id.clone(),
        runs,
    })
}

fn run_scope(run: &ParsedRun, repeat: usize, context: &ImportContext<'_>) -> Result<SafeText> {
    let stated = context.options.scope.as_deref().unwrap_or(DEFAULT_SCOPE);
    let mut scope = scope_name(stated)?.as_str().to_string();
    if let Some(part) = &run.part {
        scope = format!("{scope} ({part})");
    }
    if repeat > 1 {
        scope = format!("{scope} #{repeat}");
    }
    scope_name(&scope)
}

fn import_key(
    bytes: &ReportBytes,
    format: ReportFormat,
    context: &ImportContext<'_>,
    scopes: &[SafeText],
) -> String {
    let content = digest([bytes.as_slice()]);
    let options = &context.options;
    let settings = format!(
        "{:?}",
        (
            options.category,
            options.scope.as_deref().unwrap_or(DEFAULT_SCOPE),
            options.revision.as_ref().map(Revision::id),
            &options.ruleset,
            &options.producer_version,
            options.observed_at,
            options.skipped,
            options.confirm_complete,
        )
    );
    let statement = options
        .attestation
        .as_ref()
        .map(|attestation| attestation.statement_sha256.as_str());
    let lockfile = options
        .lockfile
        .as_ref()
        .map(|lock| format!("lockfile {}", lock.digest));
    let metadata = options.data.as_ref().map(|d| {
        format!(
            "data {:?}",
            (
                d.source.as_str(),
                d.revision.as_ref().map(SafeText::as_str),
                d.published_at,
                d.acquired_at
            )
        )
    });
    let origin =
        (options.origin != Origin::Imported).then(|| format!("origin {:?}", options.origin));
    let tool_run = options.tool_run.as_ref().map(|run| format!("run {run:?}"));
    let exact = scopes
        .iter()
        .any(SafeText::may_have_changed)
        .then_some("exact scope");
    let parts = [
        context.project_id.as_str(),
        format.name(),
        &content,
        &settings,
    ];
    digest_text(
        parts
            .into_iter()
            .chain(statement)
            .chain(lockfile.as_deref())
            .chain(exact)
            .chain(metadata.as_deref())
            .chain(origin.as_deref())
            .chain(tool_run.as_deref()),
    )
}

fn build(
    parsed: ParsedRun,
    scope: SafeText,
    index: usize,
    key: &str,
    input_sha256: &str,
    context: &ImportContext<'_>,
) -> Result<Evidence> {
    let options = &context.options;
    let installed = options.lockfile.as_ref();
    let installed = installed.map(|lock| Arc::new(lock.versions()));
    let mut producer = parsed.producer;
    if producer.version.is_none() {
        producer.version = options.producer_version.as_deref().map(SafeText::new);
    }
    let mut reasons = parsed.reasons;
    let speaker = match (&options.attestation, options.origin) {
        (Some(_), _) => "a signed statement",
        (None, Origin::Provider) => "Forktail Doctor, which ran the tool",
        (None, _) => "the person importing the report",
    };
    let mut completeness = parsed.completeness;
    if options.confirm_complete && completeness == Completeness::Unknown {
        completeness = Completeness::Complete;
        reasons.push(format!("Completion was stated by {speaker}"));
    }
    if options.category.is_some() {
        reasons.push(format!("The category was stated by {speaker}"));
    }
    let skipped = match (parsed.skipped, options.skipped) {
        (Some(reported), Some(stated)) => Some(reported.max(stated)),
        (reported, stated) => reported.or(stated),
    };
    if skipped.is_some_and(|count| count > 0) && completeness == Completeness::Complete {
        completeness = Completeness::Partial;
    }
    let mut warnings = parsed.warnings;
    if skipped.is_some() {
        warnings.retain(|warning| *warning != Warning::SkipCountUnknown);
    }
    let run_id = digest_text([key, &index.to_string()]);
    Evidence::new(EvidenceDraft {
        run: Run {
            id: RunId::parse(&format!("run-{}", &run_id[..16]))?,
            project_id: context.project_id.clone(),
            scope: scope.clone(),
            revision: revision(parsed.revision.as_deref(), options.revision.as_ref())?,
            producer,
            ruleset: options
                .ruleset
                .as_deref()
                .or(parsed.ruleset.as_deref())
                .map(SafeText::new),
            observed_at: parsed.observed_at.or(options.observed_at),
            imported_at: context.imported_at,
            status: parsed.status,
            attestation: options.attestation.clone(),
            origin: options.origin,
            input_sha256: Some(input_sha256.to_string()),
            data: options.data.clone(),
            inventory: options
                .lockfile
                .as_ref()
                .and_then(|lock| lock.summary.clone()),
            lockfile_digest: options.lockfile.as_ref().map(|lock| lock.digest.clone()),
            tool_run: options.tool_run.clone(),
            scope_is_exact: true,
            titles_are_checked: true,
        },
        coverage: vec![Coverage {
            category: parsed.category,
            scope,
            checked: parsed.checked,
            skipped,
            completeness,
            reasons: reasons.iter().map(|reason| SafeText::new(reason)).collect(),
        }],
        findings: parsed.findings,
        components: parsed.components,
        warnings: warnings.into_iter().collect(),
    })
    .map(|evidence| evidence.with_installed(installed))
}

fn revision(reported: Option<&str>, stated: Option<&Revision>) -> Result<Option<Revision>> {
    let reported =
        reported.and_then(|id| Revision::new(id, RevisionConfidence::ProducerReported).ok());
    match (reported, stated) {
        (Some(reported), Some(stated)) if reported.id() != stated.id() => Err(Error::Conflict(
            "the report was made for a different revision than the one given. Check --revision or import the matching report",
        )),
        (Some(reported), _) => Ok(Some(reported)),
        (None, stated) => Ok(stated.cloned()),
    }
}

#[cfg(test)]
pub(crate) fn import_text(
    text: &str,
    format: ReportFormat,
    options: ImportOptions,
) -> Result<Vec<Evidence>> {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("report");
    std::fs::write(&path, text).unwrap();
    let context = ImportContext {
        root: root.path(),
        project_id: ProjectId::parse("p1").unwrap(),
        imported_at: "2026-06-01T00:00:00Z".parse().unwrap(),
        options,
    };
    let bytes = crate::input::read_report(&path, &Limits::DEFAULT)?;
    import_report(&bytes, format, &context, &Limits::DEFAULT).map(|batch| batch.runs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_names_that_an_older_version_may_have_changed_get_a_new_run() {
        let text = r#"{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep"}}, "results": []}]}"#;
        let id = |scope: &str| {
            let options = ImportOptions {
                scope: Some(scope.into()),
                ..Default::default()
            };
            let runs = import_text(text, ReportFormat::Sarif, options).unwrap();
            runs[0].run().id.as_str().to_string()
        };
        assert_eq!(id("web"), "run-140a1564109bff49");
        assert_ne!(id("a b"), "run-b831f88e5362e9b6");
    }
}
