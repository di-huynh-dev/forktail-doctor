use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::{
    Error, Result,
    bun_audit::parse_advisory,
    evidence::Warning,
    identity::FindingIds,
    import::{ImportContext, ParsedRun},
    input::{Limits, ReportBytes, TextBudget, parse_json},
    model::{Category, Completeness, Finding, Producer, RunStatus},
    text::SafeText,
    yarn_lock::LOOKUP_COST,
};

const PRODUCER: &str = "yarn audit";
const SHAPE: Error = Error::InvalidRecord(
    "this is not the output of yarn audit --json from Yarn 1. Export it again",
);
const UNFINISHED: Error = Error::InvalidRecord(
    "the report has no summary line, so yarn audit did not finish. Check its error output and export it again",
);
const OTHER_LOCKFILE: Error = Error::Conflict(
    "the report names a package version that is not in the lockfile. Use the yarn.lock that yarn audit checked",
);
const SEVERITIES: [&str; 5] = ["critical", "high", "moderate", "low", "info"];

#[derive(Default)]
struct Report {
    advisories: BTreeMap<(String, u64), Listed>,
    listed: BTreeMap<String, u64>,
    summary: Option<Value>,
}

#[derive(Default)]
struct Listed {
    advisory: Value,
    versions: BTreeSet<String>,
}

pub(crate) fn parse(
    bytes: &ReportBytes,
    context: &ImportContext<'_>,
    limits: &Limits,
) -> Result<Vec<ParsedRun>> {
    let report = read_lines(bytes, limits)?;
    let summary = report.summary.ok_or(UNFINISHED)?;
    let checked = summary["totalDependencies"].as_u64().ok_or(SHAPE)?;
    let mut reasons = Vec::new();
    let mut warnings = Vec::new();
    let mut is_partial = false;
    let counts = summary["vulnerabilities"].as_object().ok_or(SHAPE)?;
    let hidden = SEVERITIES.iter().any(|name| {
        let counted = counts.get(*name).and_then(Value::as_u64).unwrap_or(0);
        counted > report.listed.get(*name).copied().unwrap_or(0)
    });
    if hidden {
        is_partial = true;
        warnings.push(Warning::ResultsExcluded);
        reasons.push(
            "The summary counts more advisories than the report lists. Run yarn audit without --level"
                .to_string(),
        );
    }
    let lock = context.options.lockfile.as_ref();
    let mut skipped = None;
    if let Some(lock) = lock {
        let left_out = lock.len().saturating_sub(checked);
        if left_out > 0 {
            reasons.push(format!(
                "Yarn counted {checked} of {} packages in the lockfile",
                lock.len()
            ));
        }
        if lock.unchecked > 0 {
            reasons.push(format!(
                "Packages Yarn cannot check, because they use an alias, a link, Git or a file: {}",
                lock.unchecked
            ));
        }
        skipped = Some(left_out + lock.unchecked).filter(|count| *count > 0);
    }
    if skipped.is_none() {
        warnings.push(Warning::SkipCountUnknown);
        reasons.push(match lock {
            Some(_) => "Yarn can count a package more than once, so its total does not prove that every package was checked".to_string(),
            None => "Yarn does not say which packages it left out. Add --lockfile to find known gaps".to_string(),
        });
    }
    let completeness = if is_partial || skipped.is_some() {
        Completeness::Partial
    } else {
        Completeness::Unknown
    };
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
        completeness,
        reasons,
        findings: findings(&report.advisories, context, limits)?,
        components: Vec::new(),
        warnings,
    }])
}

fn read_lines(bytes: &ReportBytes, limits: &Limits) -> Result<Report> {
    let mut report = Report::default();
    let mut results = 0;
    for (index, line) in bytes.as_slice().split(|byte| *byte == b'\n').enumerate() {
        let line = line.trim_ascii();
        if line.is_empty() {
            continue;
        }
        let mut json = parse_json(line, limits).map_err(|error| match error {
            Error::MalformedJson { column, .. } => Error::MalformedJson {
                line: index + 1,
                column,
            },
            other => other,
        })?;
        match json["type"].as_str().ok_or(SHAPE)? {
            "auditAdvisory" => {
                let advisory = json["data"]["advisory"].take();
                let name = advisory["module_name"].as_str().ok_or(SHAPE)?.to_string();
                let id = advisory["id"].as_u64().ok_or(SHAPE)?;
                let severity = advisory["severity"].as_str().ok_or(SHAPE)?.to_string();
                *report.listed.entry(severity).or_default() += 1;
                let entry = report.advisories.entry((name, id)).or_default();
                let found = advisory["findings"].as_array().ok_or(SHAPE)?;
                if found.is_empty() {
                    return Err(SHAPE);
                }
                for found in found {
                    let version = found["version"].as_str().ok_or(SHAPE)?;
                    if entry.versions.insert(version.to_string()) {
                        results += 1;
                        limits.check_results(results)?;
                    }
                }
                entry.advisory = advisory;
            }
            "auditSummary" if report.summary.is_none() => {
                report.summary = Some(json["data"].take());
            }
            "auditSummary" => return Err(SHAPE),
            "error" => return Err(UNFINISHED),
            _ => {}
        }
    }
    Ok(report)
}

fn findings(
    advisories: &BTreeMap<(String, u64), Listed>,
    context: &ImportContext<'_>,
    limits: &Limits,
) -> Result<Vec<Finding>> {
    let mut ids = FindingIds::default();
    let mut budget = TextBudget::new(limits);
    let mut findings = Vec::new();
    for ((name, _), listed) in advisories {
        let advisory = &listed.advisory;
        let installed = context.options.lockfile.as_ref().map(|l| l.find(name));
        budget.spend(installed.as_ref().map_or(0, Vec::len) * LOOKUP_COST)?;
        for version in &listed.versions {
            let texts = ["title", "vulnerable_versions", "patched_versions", "url"];
            let shared = texts.iter().filter_map(|text| advisory[*text].as_str());
            budget.spend(name.len() + shared.map(str::len).sum::<usize>())?;
            let mut finding = parse_advisory(PRODUCER, name, advisory, &mut ids)?;
            finding.installed_version = Some(SafeText::new(version));
            if let Some(installed) = &installed {
                let package = installed.iter().find(|package| package.version == *version);
                finding.set_package(package.ok_or(OTHER_LOCKFILE)?);
            }
            findings.push(finding);
        }
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::{
        import::{ImportOptions, ReportFormat, import_text},
        model::{DependencyUse, Severity},
        yarn_lock::lock_text,
    };

    fn line(name: &str, id: u64, severity: &str, version: &str) -> String {
        json!({"type": "auditAdvisory", "data": {"resolution": {"id": id, "path": name, "dev": false},
            "advisory": {"id": id, "module_name": name, "severity": severity, "title": "Bad left",
                "url": format!("https://github.com/advisories/GHSA-aaaa-bbbb-000{id}"),
                "cves": ["CVE-2026-0001"], "vulnerable_versions": "<2.0.0", "patched_versions": ">=2.0.0",
                "overview": "FORKTAIL-FAKE-SECRET", "findings": [{"version": version, "paths": [name]}]}}})
        .to_string()
    }

    fn summary(high: u64, total: u64) -> String {
        json!({"type": "auditSummary", "data": {"vulnerabilities": {"high": high},
            "totalDependencies": total}})
        .to_string()
    }

    fn import(lines: &[String], options: ImportOptions) -> Result<crate::evidence::Evidence> {
        import_text(&lines.join("\r\n"), ReportFormat::YarnAudit, options)
            .map(|mut runs| runs.remove(0))
    }

    fn with_lock(lock: &str, manifest: &str) -> ImportOptions {
        ImportOptions {
            lockfile: Some(lock_text(lock, manifest).unwrap().into_installed()),
            ..Default::default()
        }
    }

    #[test]
    fn repeated_paths_become_one_finding_for_each_version() {
        let lines = [
            line("left", 1, "high", "1.0.0"),
            line("left", 1, "high", "1.0.0"),
            line("left", 1, "high", "0.9.0"),
            summary(3, 2),
        ];
        let run = import(&lines, ImportOptions::default()).unwrap();
        let findings = run.findings();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].key, findings[1].key);
        let finding = &findings[0];
        assert_eq!(finding.rule_id.as_str(), "GHSA-aaaa-bbbb-0001");
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.reported_fixes[0].as_str(), ">=2.0.0");
        assert_eq!(finding.dependency_use, DependencyUse::Unknown);
        let advisories: Vec<_> = finding.advisories.iter().map(SafeText::as_str).collect();
        assert_eq!(
            advisories,
            ["GHSA-aaaa-bbbb-0001", "npm-advisory-1", "CVE-2026-0001"]
        );
        assert!(!format!("{run:?}").contains("FAKE-SECRET"));
        assert_eq!(run.run().status, RunStatus::Partial);
        assert!(run.warnings().contains(&Warning::SkipCountUnknown));
    }

    #[test]
    fn the_yarn_dev_flag_is_not_trusted() {
        let lock = "left@^1.0.0:\n  version \"1.0.0\"\n";
        let manifest = r#"{"devDependencies": {"left": "^1.0.0"}}"#;
        let lines = [line("left", 1, "high", "1.0.0"), summary(1, 1)];
        let run = import(&lines, with_lock(lock, manifest)).unwrap();
        assert_eq!(run.run().status, RunStatus::Partial);
        let finding = &run.findings()[0];
        assert_eq!(finding.dependency_use, DependencyUse::Development);
        assert_eq!(finding.brought_in_by.as_ref().unwrap().as_str(), "left");
    }

    #[test]
    fn a_package_total_never_proves_a_complete_check() {
        let lock = "left@1:\n  version \"1.0.0\"\n\nright@1:\n  version \"1.0.0\"\n";
        let alias = "\"left@npm:other@1\":\n  version \"1.0.0\"\n";
        for (lock, lines, skipped) in [
            (lock, [summary(1, 2)], None),
            (lock, [summary(0, 1)], Some(1)),
            (lock, [summary(0, 2)], None),
            (lock, [summary(0, 9)], None),
            (alias, [summary(0, 1)], Some(1)),
        ] {
            let run = import(&lines, with_lock(lock, "{}")).unwrap();
            assert_eq!(run.run().status, RunStatus::Partial, "{lines:?}");
            assert_eq!(run.coverage()[0].skipped, skipped);
        }
        let confirm = |total| {
            let options = ImportOptions {
                confirm_complete: true,
                ..with_lock(lock, "{}")
            };
            import(&[summary(0, total)], options).unwrap()
        };
        assert_eq!(confirm(2).run().status, RunStatus::Complete);
        assert_eq!(confirm(2).coverage()[0].checked, Some(2));
        assert_eq!(confirm(1).run().status, RunStatus::Partial);
    }

    #[test]
    fn rejects_unfinished_and_foreign_reports() {
        let advisory = line("left", 1, "high", "1.0.0");
        let error = r#"{"type":"error","data":"timeout"}"#.to_string();
        for lines in [vec![], vec![advisory.clone()], vec![error, summary(0, 0)]] {
            let outcome = import(&lines, ImportOptions::default());
            assert_eq!(outcome.err(), Some(UNFINISHED));
        }
        for text in ["{}", "[]", r#"{"value": "left", "children": {}}"#] {
            let outcome = import(&[text.to_string()], ImportOptions::default());
            assert_eq!(outcome.err(), Some(SHAPE), "{text}");
        }
        let twice = import(&[summary(0, 1), summary(0, 1)], ImportOptions::default());
        assert_eq!(twice.err(), Some(SHAPE));
        let cut = import(&[summary(0, 1), "{\"type".into()], ImportOptions::default());
        assert!(matches!(
            cut.err(),
            Some(Error::MalformedJson { line: 2, .. })
        ));
        let other = with_lock("left@1:\n  version \"1.0.1\"\n", "{}");
        assert_eq!(
            import(&[advisory, summary(1, 1)], other).err(),
            Some(OTHER_LOCKFILE)
        );
    }
}
