use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::{
    Error, Result,
    bun_audit::Collector,
    evidence::Warning,
    import::{ImportContext, ParsedRun},
    input::Limits,
    model::{Category, Completeness, Producer, RunStatus},
    text::SafeText,
};

const PRODUCER: &str = "npm audit";
const SHAPE: Error = Error::InvalidRecord(
    "this is not the finished JSON of npm audit --json from npm 7 or later. Check the connection to the registry and run it again",
);
const NOT_PUBLIC: &str = "Some packages do not come from the public npm registry, or their source is not stated. Their names were not sent";

pub(crate) fn parse(
    json: &Value,
    context: &ImportContext<'_>,
    limits: &Limits,
) -> Result<Vec<ParsedRun>> {
    if json["auditReportVersion"].as_u64() != Some(2) {
        return Err(SHAPE);
    }
    let checked = json["metadata"]["dependencies"]["total"]
        .as_u64()
        .ok_or(SHAPE)?;
    let packages = json["vulnerabilities"].as_object().ok_or(SHAPE)?;
    let mut advisories = BTreeMap::new();
    for (package, found) in packages {
        for via in found["via"].as_array().ok_or(SHAPE)? {
            if via.is_string() {
                continue;
            }
            let id = via["source"].as_u64().ok_or(SHAPE)?;
            advisories.insert((package.as_str(), id), via);
        }
    }
    limits.check_results(advisories.len())?;
    let lock = context.options.lockfile.as_ref();
    let mut collector = Collector::new(PRODUCER, lock, limits);
    for ((package, id), via) in advisories {
        let advisory = json!({"id": id, "title": via["title"], "url": via["url"],
            "severity": via["severity"], "vulnerable_versions": via["range"]});
        collector.add(package, &advisory)?;
    }
    let mut reasons = vec!["npm does not include fixed versions in this format".to_string()];
    let mut warnings = Vec::new();
    let mut skipped = None;
    match lock {
        Some(lock) => {
            let left_out = lock.len().saturating_sub(checked);
            if left_out > 0 {
                reasons.push(format!("npm counted {checked} of {} packages", lock.len()));
            }
            if lock.unchecked > 0 {
                reasons.push(NOT_PUBLIC.into());
            }
            skipped = Some(left_out + lock.unchecked).filter(|count| *count > 0);
        }
        None => {
            warnings.push(Warning::SkipCountUnknown);
            reasons.push(
                "npm does not include installed versions or skipped packages in this format".into(),
            );
        }
    }
    reasons.extend(collector.unmatched());
    Ok(vec![ParsedRun {
        producer: Producer {
            name: SafeText::new(PRODUCER),
            version: None,
        },
        category: context.options.category.unwrap_or(Category::Dependencies),
        part: None,
        ruleset: None,
        observed_at: None,
        revision: None,
        status: RunStatus::Complete,
        checked: Some(checked),
        skipped,
        completeness: match skipped {
            Some(_) => Completeness::Partial,
            None => Completeness::Unknown,
        },
        reasons,
        findings: collector.findings,
        components: Vec::new(),
        warnings,
    }])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        import::{ImportOptions, ReportFormat, import_text},
        model::DependencyUse,
        node_lock::{NodeLock, lock_of},
    };

    fn report(total: u64) -> Value {
        json!({"auditReportVersion": 2, "vulnerabilities": {
            "left": {"name": "left", "severity": "high", "range": "1.0.0", "via": [
                {"source": 7, "name": "left", "dependency": "left", "title": "Synthetic",
                 "url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc", "severity": "high", "range": "<1.4.0"},
                "right"]},
            "app": {"name": "app", "severity": "high", "range": "*", "via": ["left"]}},
            "metadata": {"dependencies": {"total": total}}})
    }

    fn lock() -> NodeLock {
        lock_of(&json!({"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"app": "1"}},
            "node_modules/app": {"version": "1.0.0", "dependencies": {"left": "1"}},
            "node_modules/left": {"version": "1.0.0"},
            "node_modules/app/node_modules/left": {"version": "2.0.0"}}}))
        .unwrap()
    }

    fn import(report: &Value, options: ImportOptions) -> Result<crate::evidence::Evidence> {
        import_text(&report.to_string(), ReportFormat::NpmAudit, options)
            .map(|mut runs| runs.remove(0))
    }

    #[test]
    fn names_the_affected_version_and_ignores_repeats() {
        let options = ImportOptions {
            lockfile: Some(lock().installed(|_| true)),
            confirm_complete: true,
            ..Default::default()
        };
        let run = import(&report(3), options).unwrap();
        assert_eq!(run.findings().len(), 1);
        let finding = &run.findings()[0];
        assert_eq!(finding.rule_id.as_str(), "GHSA-aaaa-bbbb-cccc");
        assert_eq!(
            finding.installed_version.as_ref().unwrap().as_str(),
            "1.0.0"
        );
        assert_eq!(finding.dependency_use, DependencyUse::Unknown);
        assert_eq!(finding.affected_range.as_ref().unwrap().as_str(), "<1.4.0");
        let row = &run.coverage()[0];
        assert_eq!(
            (row.checked, row.completeness),
            (Some(3), Completeness::Complete)
        );
    }

    #[test]
    fn a_package_that_was_left_out_keeps_the_check_partial() {
        let import = |total, lock: crate::installed::Installed| {
            let options = ImportOptions {
                lockfile: Some(lock),
                confirm_complete: true,
                ..Default::default()
            };
            let run = import(&report(total), options).unwrap();
            let row = run.coverage()[0].clone();
            (row.skipped, row.completeness)
        };
        let partial = |count| (Some(count), Completeness::Partial);
        assert_eq!(import(2, lock().installed(|_| true)), partial(1));
        let public = lock().installed(|package| package.name == "left");
        assert_eq!(import(2, public), partial(1));
    }

    #[test]
    fn without_a_lockfile_the_gaps_are_named() {
        let options = ImportOptions {
            confirm_complete: true,
            ..Default::default()
        };
        let run = import(&report(3), options).unwrap();
        assert!(run.warnings().contains(&Warning::SkipCountUnknown));
        assert_eq!(run.findings()[0].installed_version, None);
    }

    #[test]
    fn an_error_or_an_older_report_is_refused() {
        for report in [
            json!({"message": "request failed", "error": {}}),
            json!({"actions": [], "advisories": {}, "metadata": {"totalDependencies": 1}}),
            json!({"auditReportVersion": 2, "vulnerabilities": {}}),
            json!({"auditReportVersion": 2, "vulnerabilities": {"a": {"via": [{"title": "x"}]}},
                "metadata": {"dependencies": {"total": 1}}}),
        ] {
            let outcome = import(&report, ImportOptions::default());
            assert_eq!(outcome.err(), Some(SHAPE), "{report}");
        }
    }
}
