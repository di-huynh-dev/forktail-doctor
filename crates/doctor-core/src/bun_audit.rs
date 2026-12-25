use serde_json::Value;

use crate::{
    Error, Result,
    cyclonedx::severity_from_name,
    evidence::Warning,
    identity::{FindingIds, digest_text},
    import::{ImportContext, ParsedRun},
    input::{Limits, TextBudget},
    model::{Category, Completeness, Finding, FindingKey, KeyStrength, Producer, RunStatus},
    remote::HttpUrl,
    text::SafeText,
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
    let mut ids = FindingIds::default();
    let mut budget = TextBudget::new(limits);
    let mut findings = Vec::with_capacity(total);
    for (package, advisories) in packages {
        for advisory in advisories.as_array().ok_or(SHAPE)? {
            budget.spend(package.len())?;
            findings.push(parse_advisory(package, advisory, &mut ids)?);
        }
    }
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
        reasons: vec![
            "Bun does not include installed versions, fixed versions or skipped packages in this format".into(),
        ],
        findings,
        components: Vec::new(),
        warnings: vec![Warning::SkipCountUnknown],
    }])
}

fn parse_advisory(package: &str, advisory: &Value, ids: &mut FindingIds) -> Result<Finding> {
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
        value: digest_text([PRODUCER, rule, &component]),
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
    finding.advisories = ghsa
        .iter()
        .chain(std::iter::once(&registry_id))
        .map(|id| SafeText::new(id))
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
