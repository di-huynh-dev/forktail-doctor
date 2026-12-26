use serde_json::Value;

use crate::{
    Error, Result,
    cyclonedx::severity_from_name,
    evidence::Warning,
    identity::{FindingIds, digest_text},
    import::{ImportContext, ParsedRun},
    input::{Limits, TextBudget},
    installed::{Installed, Package},
    model::{Category, Completeness, Finding, FindingKey, KeyStrength, Producer, RunStatus},
    remote::HttpUrl,
    text::SafeText,
    yarn_lock::{LOOKUP_COST, is_in_range},
};

const PRODUCER: &str = "bun audit";
const SHAPE: Error = Error::InvalidRecord(
    "this is not the JSON printed by bun audit --json. Check that the command succeeded and export it again",
);

pub(crate) fn parse(
    json: &Value,
    context: &ImportContext<'_>,
    limits: &Limits,
) -> Result<Vec<ParsedRun>> {
    let packages = json.as_object().ok_or(SHAPE)?;
    let mut total = 0usize;
    for advisories in packages.values() {
        total += advisories.as_array().ok_or(SHAPE)?.len();
    }
    limits.check_results(total)?;
    let mut collector = Collector::new(PRODUCER, context.options.lockfile.as_ref(), limits);
    for (package, advisories) in packages {
        for advisory in advisories.as_array().ok_or(SHAPE)? {
            collector.add(package, advisory)?;
        }
    }
    let mut reasons = vec![match &context.options.lockfile {
        Some(_) => "Bun does not include fixed versions or skipped packages in this format".into(),
        None => "Bun does not include installed versions, fixed versions or skipped packages in this format".to_string(),
    }];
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
        checked: None,
        skipped: None,
        completeness: Completeness::Unknown,
        reasons,
        findings: collector.findings,
        components: Vec::new(),
        warnings: vec![Warning::SkipCountUnknown],
    }])
}

pub(crate) struct Collector<'a> {
    pub findings: Vec<Finding>,
    producer: &'static str,
    lock: Option<&'a Installed>,
    limits: &'a Limits,
    ids: FindingIds,
    budget: TextBudget,
    unmatched: usize,
}

impl<'a> Collector<'a> {
    pub(crate) fn new(
        producer: &'static str,
        lock: Option<&'a Installed>,
        limits: &'a Limits,
    ) -> Self {
        Self {
            findings: Vec::new(),
            producer,
            lock,
            limits,
            ids: FindingIds::default(),
            budget: TextBudget::new(limits),
            unmatched: 0,
        }
    }

    pub(crate) fn add(&mut self, package: &str, advisory: &Value) -> Result<()> {
        let affected = match self.lock {
            Some(lock) => affected(lock, package, advisory, &mut self.budget)?,
            None => Vec::new(),
        };
        if affected.is_empty() {
            self.unmatched += 1;
            self.budget.spend(package.len())?;
            let finding = parse_advisory(self.producer, package, advisory, &mut self.ids)?;
            self.findings.push(finding);
        }
        for installed in affected {
            self.limits.check_results(self.findings.len() + 1)?;
            let title = advisory["title"].as_str().map_or(0, str::len);
            self.budget.spend(package.len() + title)?;
            let mut finding = parse_advisory(self.producer, package, advisory, &mut self.ids)?;
            finding.set_package(installed);
            self.findings.push(finding);
        }
        Ok(())
    }

    pub(crate) fn unmatched(&self) -> Option<String> {
        (self.lock.is_some() && self.unmatched > 0).then(|| {
            format!(
                "The installed version is unknown for {} advisories, because no version in the lockfile clearly matches",
                self.unmatched
            )
        })
    }
}

fn affected<'a>(
    lock: &'a Installed,
    package: &str,
    advisory: &Value,
    budget: &mut TextBudget,
) -> Result<Vec<&'a Package>> {
    let installed = lock.find(package);
    budget.spend(installed.len() * LOOKUP_COST)?;
    if installed.is_empty() {
        return Err(Error::Conflict(
            "the report names a package that is not in the lockfile. Use the lockfile of the same revision",
        ));
    }
    let range = advisory["vulnerable_versions"].as_str();
    let matches = |package: &Package| range.and_then(|r| is_in_range(r, &package.version));
    if let [only] = installed[..]
        && matches(only).is_none()
    {
        return Ok(installed);
    }
    Ok(installed
        .into_iter()
        .filter(|package| matches(package) == Some(true))
        .collect())
}

pub(crate) fn parse_advisory(
    producer: &str,
    package: &str,
    advisory: &Value,
    ids: &mut FindingIds,
) -> Result<Finding> {
    let number = advisory["id"].as_u64().ok_or(SHAPE)?;
    let title = advisory["title"].as_str().ok_or(SHAPE)?;
    let severity = advisory["severity"].as_str();
    let url = advisory["url"].as_str().and_then(HttpUrl::parse);
    let ghsa = url
        .as_ref()
        .and_then(|url| url.as_str().rsplit('/').next())
        .filter(|id| id.starts_with("GHSA-"))
        .map(str::to_string);
    let registry_id = format!("npm-advisory-{number}");
    let rule = ghsa.as_deref().unwrap_or(&registry_id);
    let component = format!("pkg:npm/{}", package.replacen('@', "%40", 1));
    let key = FindingKey {
        value: digest_text([producer, rule, &component]),
        strength: KeyStrength::Strong,
    };
    let mut finding = Finding::new(
        ids.next(&key)?,
        key,
        SafeText::new(rule),
        Category::Dependencies,
    );
    finding.title = SafeText::new(title);
    finding.severity = severity.map_or(crate::model::Severity::Unknown, severity_from_name);
    finding.original_severity = severity.map(SafeText::new);
    finding.component = Some(SafeText::new(&component));
    finding.affected_range = advisory["vulnerable_versions"].as_str().map(SafeText::new);
    let cves = advisory["cves"].as_array().into_iter().flatten();
    let cves = cves
        .filter_map(Value::as_str)
        .filter(|id| id.starts_with("CVE-"))
        .take(20);
    finding.advisories = ghsa
        .iter()
        .chain(std::iter::once(&registry_id))
        .map(String::as_str)
        .chain(cves)
        .map(SafeText::new)
        .collect();
    finding.reported_fixes = advisory["patched_versions"]
        .as_str()
        .filter(|fix| !matches!(*fix, "" | "<0.0.0"))
        .map(SafeText::new)
        .into_iter()
        .collect();
    finding.reference = url;
    Ok(finding)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::{
        import::{ImportOptions, ReportFormat, import_text},
        model::Severity,
    };

    fn report() -> Value {
        json!({"@acme/left": [{"id": 7, "url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
            "title": "Prototype Pollution in left", "severity": "moderate", "vulnerable_versions": "<1.0.1",
            "cwe": ["CWE-1321"], "cvss": {"score": 5.6, "vectorString": "x"}}]})
    }

    #[test]
    fn maps_registry_advisories() {
        let run = import_text(
            &report().to_string(),
            ReportFormat::BunAudit,
            ImportOptions::default(),
        )
        .unwrap()
        .remove(0);
        let finding = &run.findings()[0];
        assert_eq!(finding.rule_id.as_str(), "GHSA-aaaa-bbbb-cccc");
        assert_eq!(finding.severity, Severity::Medium);
        assert_eq!(
            finding.component.as_ref().unwrap().as_str(),
            "pkg:npm/%40acme/left"
        );
        assert_eq!(finding.installed_version, None);
        assert!(finding.reported_fixes.is_empty());
    }

    #[test]
    fn a_clean_report_still_warns_about_skipped_packages() {
        let import = |skipped, confirm_complete| {
            let options = ImportOptions {
                skipped,
                confirm_complete,
                ..Default::default()
            };
            import_text("{}", ReportFormat::BunAudit, options)
                .unwrap()
                .remove(0)
        };
        let silent = import(None, true);
        assert!(silent.warnings().contains(&Warning::SkipCountUnknown));
        assert_eq!(silent.coverage()[0].skipped, None);
        let skipped = import(Some(2), true);
        assert_eq!(skipped.run().status, RunStatus::Partial);
        assert!(skipped.warnings().contains(&Warning::SkippedInput));
        assert_eq!(import(Some(0), true).run().status, RunStatus::Complete);
        assert_eq!(import(Some(0), false).run().status, RunStatus::Partial);
    }

    #[test]
    fn a_lockfile_names_only_the_affected_versions() {
        let lock = "\"@acme/left@^1.0.0\":\n  version \"1.0.0\"\n\n\"@acme/left@^2.0.0\":\n  version \"2.0.0\"\n";
        let versions = |range: &str| -> Vec<Option<String>> {
            let mut report = report();
            report["@acme/left"][0]["vulnerable_versions"] = range.into();
            let options = ImportOptions {
                lockfile: Some(
                    crate::yarn_lock::lock_text(lock, "{}")
                        .unwrap()
                        .into_installed(),
                ),
                ..Default::default()
            };
            let runs = import_text(&report.to_string(), ReportFormat::BunAudit, options);
            let version = |finding: &Finding| finding.installed_version.clone();
            let versions = runs.unwrap()[0].findings().iter().map(version).collect();
            Vec::into_iter(versions)
                .map(|version: Option<SafeText>| version.map(|v| v.to_string()))
                .collect()
        };
        assert_eq!(versions("<1.0.1"), [Some("1.0.0".into())]);
        assert_eq!(versions("<3.0.0").len(), 2);
        assert_eq!(versions("^1.0.0"), [None]);
        assert_eq!(versions(">=5.0.0"), [None]);
    }

    #[test]
    fn repeated_lookups_of_a_huge_lockfile_are_limited() {
        let lock: String = (0..5000)
            .map(|n| format!("left@{n}:\n  version \"{n}.0.0\"\n\n"))
            .collect();
        let advisory = json!({"id": 1, "title": "x", "vulnerable_versions": ">9999.0.0"});
        let report = json!({"left": vec![advisory; 1000]}).to_string();
        let options = ImportOptions {
            lockfile: Some(
                crate::yarn_lock::lock_text(&lock, "{}")
                    .unwrap()
                    .into_installed(),
            ),
            ..Default::default()
        };
        let outcome = import_text(&report, ReportFormat::BunAudit, options);
        assert!(matches!(outcome.err(), Some(Error::ExpandsTooFar { .. })));
    }

    #[test]
    fn rejects_an_error_response() {
        for text in [
            r#"{"error": "not found"}"#,
            r#"{"a": [{"message": "x"}]}"#,
            "[]",
        ] {
            let outcome = import_text(text, ReportFormat::BunAudit, ImportOptions::default());
            assert_eq!(outcome.err(), Some(SHAPE), "{text}");
        }
    }
}
