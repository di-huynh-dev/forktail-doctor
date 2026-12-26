use std::collections::{BTreeSet, HashMap};

use jiff::Timestamp;
use serde_json::Value;

use crate::{
    Error, Result,
    evidence::Warning,
    identity::{FindingIds, digest_text},
    import::{ImportContext, ParsedRun},
    input::{Limits, TextBudget},
    location::{Location, RelativePath},
    model::{
        Category, Completeness, Finding, FindingKey, KeyStrength, Producer, RunStatus, Severity,
    },
    remote::HttpUrl,
    text::SafeText,
};

pub const KNOWN_PRODUCERS: &[(&str, Category)] = &[
    ("bandit", Category::SourceSecurity),
    ("brakeman", Category::SourceSecurity),
    ("codeql", Category::SourceSecurity),
    ("gosec", Category::SourceSecurity),
    ("semgrep", Category::SourceSecurity),
    ("semgrep oss", Category::SourceSecurity),
    ("gitleaks", Category::Secrets),
    ("trufflehog", Category::Secrets),
    ("osv-scanner", Category::Dependencies),
    ("checkov", Category::Infrastructure),
    ("kics", Category::Infrastructure),
    ("tfsec", Category::Infrastructure),
    ("hadolint", Category::Container),
    ("clippy", Category::CodeQuality),
    ("eslint", Category::CodeQuality),
];

pub(crate) fn parse(
    json: &Value,
    context: &ImportContext<'_>,
    limits: &Limits,
) -> Result<Vec<ParsedRun>> {
    if json["version"].as_str() != Some("2.1.0") {
        return Err(Error::UnsupportedFormat(
            "this is not a SARIF 2.1.0 report. Export the report as SARIF 2.1.0",
        ));
    }
    let runs = json["runs"].as_array().filter(|runs| !runs.is_empty());
    let runs = runs.ok_or(Error::InvalidRecord(
        "the SARIF report contains no runs. Check that the tool finished and export it again",
    ))?;
    limits.check_results(runs.iter().map(|run| items(&run["results"]).len()).sum())?;
    let mut budget = TextBudget::new(limits);
    runs.iter()
        .map(|run| parse_run(run, context, &mut budget))
        .collect()
}

fn items(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn parse_run(
    run: &Value,
    context: &ImportContext<'_>,
    budget: &mut TextBudget,
) -> Result<ParsedRun> {
    let driver = &run["tool"]["driver"];
    let name = driver["name"].as_str().ok_or(Error::InvalidRecord(
        "a SARIF run does not name its tool. Check that the file is an unmodified tool export",
    ))?;
    let category = context.options.category.unwrap_or_else(|| {
        KNOWN_PRODUCERS
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map_or(Category::Unknown, |(_, category)| *category)
    });
    let mut warnings = BTreeSet::new();
    let mut ids = FindingIds::default();
    let mut findings = Vec::new();
    let mut excluded = 0;
    let rules = Rules::new(run, name, category);
    for result in items(&run["results"]) {
        let not_a_finding = matches!(result["kind"].as_str(), Some("pass" | "notApplicable"))
            || result["baselineState"] == "absent";
        if not_a_finding {
            excluded += 1;
            continue;
        }
        findings.push(parse_result(
            result,
            &rules,
            context,
            budget,
            &mut ids,
            &mut warnings,
        )?);
    }
    let mut coverage = assess_coverage(run);
    if excluded > 0 {
        warnings.insert(Warning::ResultsExcluded);
        coverage.reasons.push(format!(
            "{excluded} results marked by the tool as passed, not applicable or no longer present were not imported"
        ));
    }
    let version = driver["semanticVersion"]
        .as_str()
        .or(driver["version"].as_str());
    Ok(ParsedRun {
        producer: Producer {
            name: SafeText::new(name),
            version: version.map(SafeText::new),
        },
        category,
        part: run["automationDetails"]["id"]
            .as_str()
            .and_then(|id| Some(id.rsplit_once('/')?.0.to_string()))
            .filter(|part| !part.trim().is_empty()),
        ruleset: ruleset(run),
        observed_at: observed_at(run),
        revision: items(&run["versionControlProvenance"])
            .first()
            .and_then(|source| source["revisionId"].as_str())
            .map(str::to_string),
        status: coverage.status,
        checked: coverage.checked,
        skipped: coverage.skipped,
        completeness: coverage.completeness,
        reasons: coverage.reasons,
        findings,
        components: Vec::new(),
        warnings: warnings.into_iter().collect(),
    })
}

struct CoverageReport {
    status: RunStatus,
    checked: Option<u64>,
    skipped: Option<u64>,
    completeness: Completeness,
    reasons: Vec<String>,
}

fn assess_coverage(run: &Value) -> CoverageReport {
    let invocations = items(&run["invocations"]);
    let failed = invocations
        .iter()
        .any(|invocation| invocation["executionSuccessful"] == false);
    let succeeded = !invocations.is_empty()
        && invocations
            .iter()
            .all(|invocation| invocation["executionSuccessful"] == true);
    let mut unread = BTreeSet::new();
    let mut tool_errors = 0u64;
    for notification in invocations.iter().flat_map(|invocation| {
        items(&invocation["toolExecutionNotifications"])
            .iter()
            .chain(items(&invocation["toolConfigurationNotifications"]))
    }) {
        let level = notification["level"].as_str().unwrap_or("warning");
        if !matches!(level, "error" | "warning") {
            continue;
        }
        let uris: Vec<_> = items(&notification["locations"])
            .iter()
            .filter_map(|location| artifact_uri(&location["physicalLocation"], run))
            .collect();
        if uris.is_empty() && level == "error" {
            tool_errors += 1;
        }
        unread.extend(uris);
    }
    let checked = items(&run["artifacts"])
        .iter()
        .filter(|artifact| {
            items(&artifact["roles"])
                .iter()
                .any(|role| role == "analysisTarget")
        })
        .count() as u64;
    let has_results = run["results"].is_array();
    let external = !items(&run["externalPropertyFileReferences"]["results"]).is_empty();

    let mut reasons = Vec::new();
    if failed {
        reasons.push("The tool reported that it did not finish successfully".to_string());
    }
    if !unread.is_empty() {
        reasons.push(format!(
            "The tool reported problems reading {} files",
            unread.len()
        ));
    }
    if tool_errors > 0 {
        reasons.push(format!(
            "The tool reported {tool_errors} errors while running"
        ));
    }
    if external {
        reasons.push("Some results are stored in separate files that were not read".to_string());
    }
    if !has_results {
        reasons.push(
            "The report has no result list, so the tool may not have checked anything".to_string(),
        );
    }
    let partial = !unread.is_empty() || tool_errors > 0 || external || !has_results;
    let completeness = if failed {
        Completeness::Failed
    } else if partial {
        Completeness::Partial
    } else if succeeded {
        Completeness::Complete
    } else {
        reasons.push("The report does not say whether the tool finished".to_string());
        Completeness::Unknown
    };
    CoverageReport {
        status: if failed {
            RunStatus::Failed
        } else {
            RunStatus::Complete
        },
        checked: (checked > 0).then_some(checked),
        skipped: (!unread.is_empty()).then_some(unread.len() as u64),
        completeness,
        reasons,
    }
}

fn observed_at(run: &Value) -> Option<Timestamp> {
    let latest = |field: &str| {
        items(&run["invocations"])
            .iter()
            .filter_map(|invocation| invocation[field].as_str()?.parse::<Timestamp>().ok())
            .max()
    };
    latest("endTimeUtc").or_else(|| latest("startTimeUtc"))
}

fn tool_components(run: &Value) -> impl Iterator<Item = &Value> {
    std::iter::once(&run["tool"]["driver"]).chain(items(&run["tool"]["extensions"]))
}

fn ruleset(run: &Value) -> Option<String> {
    let rules: BTreeSet<_> = tool_components(run)
        .flat_map(|component| items(&component["rules"]))
        .filter_map(|rule| rule["id"].as_str())
        .collect();
    (!rules.is_empty()).then(|| format!("sha256:{}", digest_text(rules)))
}

struct Rules<'a> {
    run: &'a Value,
    tool: &'a str,
    category: Category,
    by_id: HashMap<&'a str, &'a Value>,
}

impl<'a> Rules<'a> {
    fn new(run: &'a Value, tool: &'a str, category: Category) -> Self {
        let mut by_id = HashMap::new();
        for rule in tool_components(run).flat_map(|component| items(&component["rules"])) {
            if let Some(id) = rule["id"].as_str() {
                by_id.entry(id).or_insert(rule);
            }
        }
        Self {
            run,
            tool,
            category,
            by_id,
        }
    }

    fn find(&self, result: &'a Value) -> (Option<&'a str>, &'a Value) {
        let reference = &result["rule"];
        let component = match reference["toolComponent"]["index"].as_u64() {
            Some(index) => &self.run["tool"]["extensions"][index as usize],
            None => &self.run["tool"]["driver"],
        };
        let index = result["ruleIndex"].as_u64().or(reference["index"].as_u64());
        let stated = result["ruleId"].as_str().or(reference["id"].as_str());
        let indexed = index.map(|index| &component["rules"][index as usize]);
        if let Some(rule) = indexed.filter(|rule| rule.is_object()) {
            return (stated.or(rule["id"].as_str()), rule);
        }
        let rule = stated.and_then(|id| {
            self.by_id
                .get(id)
                .or_else(|| self.by_id.get(id.rsplit_once('/')?.0))
        });
        (stated, rule.copied().unwrap_or(&Value::Null))
    }
}

fn artifact_uri<'a>(physical: &'a Value, run: &'a Value) -> Option<(&'a str, Option<&'a str>)> {
    let artifact = &physical["artifactLocation"];
    let artifact = match artifact["uri"].as_str() {
        Some(_) => artifact,
        None => &run["artifacts"][artifact["index"].as_u64()? as usize]["location"],
    };
    let base = artifact["uriBaseId"]
        .as_str()
        .and_then(|base| run["originalUriBaseIds"][base]["uri"].as_str());
    Some((artifact["uri"].as_str()?, base))
}

fn category(result: &Value, rule: &Value, run: Category) -> Category {
    if run != Category::Unknown {
        return run;
    }
    let found: BTreeSet<_> = [result, rule]
        .into_iter()
        .flat_map(|source| items(&source["properties"]["tags"]))
        .filter_map(|tag| match tag.as_str()? {
            "vulnerability" => Some(Category::Dependencies),
            "secret" => Some(Category::Secrets),
            "misconfiguration" => Some(Category::Infrastructure),
            _ => None,
        })
        .collect();
    match found.into_iter().collect::<Vec<_>>()[..] {
        [only] => only,
        _ => Category::Unknown,
    }
}

fn concerns_a_secret(result: &Value, rule: &Value) -> bool {
    [result, rule]
        .into_iter()
        .flat_map(|source| items(&source["properties"]["tags"]))
        .filter_map(Value::as_str)
        .flat_map(|tag| tag.split(|letter: char| !letter.is_alphanumeric()))
        .any(|word| word.eq_ignore_ascii_case("secret") || word.eq_ignore_ascii_case("secrets"))
}

fn severity(result: &Value, rule: &Value) -> (Severity, String) {
    let score = [result, rule].into_iter().find_map(|source| {
        let value = &source["properties"]["security-severity"];
        let score = value
            .as_f64()
            .or_else(|| value.as_str()?.trim().parse().ok())?;
        (0.0..=10.0).contains(&score).then_some(score)
    });
    if let Some(score) = score {
        let severity = match score {
            s if s >= 9.0 => Severity::Critical,
            s if s >= 7.0 => Severity::High,
            s if s >= 4.0 => Severity::Medium,
            s if s > 0.0 => Severity::Low,
            _ => Severity::Info,
        };
        return (severity, format!("security-severity {score}"));
    }
    let level = result["level"]
        .as_str()
        .or(rule["defaultConfiguration"]["level"].as_str())
        .unwrap_or("warning");
    (Severity::Unknown, format!("level {level}"))
}

fn fingerprints(result: &Value) -> Vec<&str> {
    ["fingerprints", "partialFingerprints"]
        .into_iter()
        .filter_map(|field| result[field].as_object())
        .flatten()
        .filter_map(|(name, value)| Some([name.as_str(), value.as_str()?]))
        .flatten()
        .collect()
}

fn parse_result(
    result: &Value,
    rules: &Rules<'_>,
    context: &ImportContext<'_>,
    budget: &mut TextBudget,
    ids: &mut FindingIds,
    warnings: &mut BTreeSet<Warning>,
) -> Result<Finding> {
    let Rules {
        run,
        tool,
        category: run_category,
        ..
    } = *rules;
    let (rule_id, rule) = rules.find(result);
    let rule_id = rule_id.unwrap_or("unknown-rule");
    let physical = &items(&result["locations"]).first().unwrap_or(&Value::Null)["physicalLocation"];
    let uri = artifact_uri(physical, run);
    let title = rule["shortDescription"]["text"]
        .as_str()
        .or(rule["name"].as_str());
    let shared = [
        Some(tool),
        Some(rule_id),
        title,
        rule["helpUri"].as_str(),
        uri.map(|(uri, _)| uri),
        uri.and_then(|(_, base)| base),
    ];
    budget.spend(shared.into_iter().flatten().map(str::len).sum())?;
    let path = uri.and_then(|(uri, base)| RelativePath::from_report_uri(uri, base, context.root));
    if uri.is_some() && path.is_none() {
        warnings.insert(Warning::UnsafeLocation);
    }
    let marks = fingerprints(result);
    let place = path
        .as_ref()
        .map_or_else(|| uri.map_or("", |(uri, _)| uri), RelativePath::as_str);
    let key = FindingKey {
        value: digest_text(
            [tool, rule_id, place]
                .into_iter()
                .chain(marks.iter().copied()),
        ),
        strength: if marks.is_empty() {
            KeyStrength::Weak
        } else {
            KeyStrength::Strong
        },
    };
    let category = category(result, rule, run_category);
    let mut finding = Finding::new(ids.next(&key)?, key, SafeText::new(rule_id), category);
    if let Some(title) = title.filter(|title| !title.trim().is_empty())
        && !concerns_a_secret(result, rule)
    {
        finding.title = SafeText::new(title);
    }
    let (severity, original) = severity(result, rule);
    finding.severity = severity;
    finding.original_severity = Some(SafeText::new(&original));
    finding.location = path.map(|path| Location {
        path,
        line: physical["region"]["startLine"]
            .as_u64()
            .and_then(|line| line.try_into().ok()),
    });
    finding.reference = rule["helpUri"].as_str().and_then(HttpUrl::parse);
    finding.suppressed_by_tool = items(&result["suppressions"]).iter().any(|suppression| {
        !matches!(
            suppression["status"].as_str(),
            Some("underReview" | "rejected")
        )
    });
    Ok(finding)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::{
        evidence::Evidence,
        import::{ImportOptions, ReportFormat, import_report},
        input::read_report,
        model::{ProjectId, Revision, RevisionConfidence},
    };

    fn import(report: &Value, options: ImportOptions) -> Result<Vec<Evidence>> {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("report.sarif");
        std::fs::write(&path, report.to_string()).unwrap();
        let context = ImportContext {
            root: root.path(),
            project_id: ProjectId::parse("p1").unwrap(),
            imported_at: "2026-06-01T00:00:00Z".parse().unwrap(),
            options,
        };
        let bytes = read_report(&path, &Limits::DEFAULT)?;
        import_report(&bytes, ReportFormat::Sarif, &context, &Limits::DEFAULT).map(|b| b.runs)
    }

    fn one(run: Value) -> Evidence {
        let report = json!({"version": "2.1.0", "runs": [run]});
        import(&report, ImportOptions::default()).unwrap().remove(0)
    }

    fn done() -> Value {
        json!([{"executionSuccessful": true, "endTimeUtc": "2026-01-02T00:00:00Z"}])
    }

    fn at(uri: &str, line: u32) -> Value {
        json!([{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}])
    }

    #[test]
    fn keeps_producers_with_the_same_rule_apart() {
        let run = |tool: &str| {
            json!({"tool": {"driver": {"name": tool, "version": "1.0"}}, "invocations": done(),
                "results": [{"ruleId": "R1", "message": {"text": "m"}, "locations": at("a.ts", 1)}]})
        };
        let report = json!({"version": "2.1.0", "runs": [run("Semgrep"), run("acme-scan")]});
        let runs = import(&report, ImportOptions::default()).unwrap();
        assert_eq!(runs.len(), 2);
        assert_ne!(runs[0].run().id, runs[1].run().id);
        assert_ne!(runs[0].findings()[0].key, runs[1].findings()[0].key);
        assert_eq!(runs[0].findings()[0].category, Category::SourceSecurity);
        assert_eq!(runs[1].findings()[0].category, Category::Unknown);
        assert_eq!(runs[1].run().producer.name.as_str(), "acme-scan");
    }

    #[test]
    fn maps_only_security_severity_and_keeps_levels_unknown() {
        let result = |score: Value| json!({"ruleId": "R", "level": "error", "properties": score});
        let evidence = one(
            json!({"tool": {"driver": {"name": "t"}}, "invocations": done(), "results": [
                {"ruleId": "R", "level": "error"},
                result(json!({"security-severity": "9.0"})),
                result(json!({"security-severity": "7.0"})),
                result(json!({"security-severity": 6.9})),
                result(json!({"security-severity": "0.1"})),
                result(json!({"security-severity": "NaN"})),
                result(json!({"security-severity": "11"}))
            ]}),
        );
        let counts = evidence.counts();
        assert_eq!(
            (
                counts.critical,
                counts.high,
                counts.medium,
                counts.low,
                counts.unknown
            ),
            (1, 1, 1, 1, 3)
        );
        let unknown = evidence.findings().last().unwrap();
        assert_eq!(
            unknown.original_severity.as_ref().unwrap().as_str(),
            "level error"
        );
    }

    #[test]
    fn resolves_rules_by_index_extension_and_parent() {
        let evidence = one(json!({"tool": {
            "driver": {"name": "t", "rules": [{"id": "A", "shortDescription": {"text": "Rule A"}, "helpUri": "https://example.com/a?x=1"}]},
            "extensions": [{"name": "pack", "rules": [{"id": "B", "name": "RuleB"}]}]},
            "invocations": done(), "results": [
                {"ruleIndex": 0, "locations": at("1", 1)},
                {"rule": {"id": "B", "index": 0, "toolComponent": {"index": 0}}, "locations": at("2", 1)},
                {"ruleId": "A/sub", "locations": at("3", 1)},
                {"message": {"text": "x"}, "locations": at("4", 1)}
        ]}));
        let titles: Vec<_> = evidence
            .findings()
            .iter()
            .map(|f| f.title.as_str())
            .collect();
        assert_eq!(titles, ["Rule A", "RuleB", "Rule A", "unknown-rule"]);
        assert_eq!(evidence.findings()[0].rule_id.as_str(), "A");
        assert_eq!(evidence.findings()[2].rule_id.as_str(), "A/sub");
        assert_eq!(
            evidence.findings()[0].reference.as_ref().unwrap().as_str(),
            "https://example.com/a"
        );
    }

    #[test]
    fn a_moved_line_keeps_its_key_and_a_repeat_gets_its_own_id() {
        let run = |lines: [u32; 2]| {
            one(
                json!({"tool": {"driver": {"name": "t"}}, "invocations": done(), "results": [
                {"ruleId": "R", "locations": at("a.ts", lines[0])},
                {"ruleId": "R", "locations": at("a.ts", lines[1])}]}),
            )
        };
        let (before, after) = (run([1, 5]), run([11, 15]));
        assert_eq!(before.findings()[0].key, after.findings()[0].key);
        assert_eq!(before.findings()[0].key.strength, KeyStrength::Weak);
        assert_eq!(before.findings()[0].id, after.findings()[0].id);
        assert_ne!(before.findings()[0].id, before.findings()[1].id);
    }

    #[test]
    fn exposes_incomplete_runs() {
        let status = |run: Value| {
            let evidence = one(run);
            (
                evidence.run().status,
                evidence.coverage()[0].completeness,
                evidence.coverage()[0].skipped,
            )
        };
        let tool = json!({"driver": {"name": "t"}});
        assert_eq!(
            status(json!({"tool": tool, "invocations": done(), "results": []})),
            (RunStatus::Complete, Completeness::Complete, None)
        );
        assert_eq!(
            status(json!({"tool": tool, "results": []})),
            (RunStatus::Partial, Completeness::Unknown, None)
        );
        assert_eq!(
            status(json!({"tool": tool, "invocations": done()})),
            (RunStatus::Partial, Completeness::Partial, None)
        );
        assert_eq!(
            status(
                json!({"tool": tool, "results": [], "invocations": [{"executionSuccessful": false}]})
            ),
            (RunStatus::Failed, Completeness::Failed, None)
        );
        assert_eq!(
            status(
                json!({"tool": tool, "results": [], "invocations": [{"executionSuccessful": true,
                "toolExecutionNotifications": [
                    {"level": "error", "message": {"text": "x"}, "locations": at("a.ts", 1)},
                    {"message": {"text": "x"}, "locations": at("a.ts", 2)},
                    {"level": "note", "message": {"text": "x"}, "locations": at("b.ts", 1)}]}]})
            ),
            (RunStatus::Partial, Completeness::Partial, Some(1))
        );
    }

    #[test]
    fn confirmation_fills_a_gap_but_never_hides_a_failure() {
        let options = || ImportOptions {
            confirm_complete: true,
            ..Default::default()
        };
        let report = |run: Value| json!({"version": "2.1.0", "runs": [run]});
        let silent = report(json!({"tool": {"driver": {"name": "t"}}, "results": []}));
        let runs = import(&silent, options()).unwrap();
        assert_eq!(runs[0].run().status, RunStatus::Complete);
        assert!(!runs[0].coverage()[0].reasons.is_empty());
        let failed = report(json!({"tool": {"driver": {"name": "t"}}, "results": [],
            "invocations": [{"executionSuccessful": false}]}));
        assert_eq!(
            import(&failed, options()).unwrap()[0].run().status,
            RunStatus::Failed
        );
    }

    #[test]
    fn leaves_out_passed_results_and_marks_suppressed_ones() {
        let evidence = one(
            json!({"tool": {"driver": {"name": "t"}}, "invocations": done(), "results": [
            {"ruleId": "A", "kind": "pass"},
            {"ruleId": "B", "baselineState": "absent"},
            {"ruleId": "C", "suppressions": [{"kind": "inSource"}]},
            {"ruleId": "D", "suppressions": [{"kind": "external", "status": "rejected"}]}]}),
        );
        let flags: Vec<_> = evidence
            .findings()
            .iter()
            .map(|f| (f.rule_id.as_str(), f.suppressed_by_tool))
            .collect();
        assert_eq!(flags.len(), 2);
        assert!(flags.contains(&("C", true)) && flags.contains(&("D", false)));
        assert!(evidence.warnings().contains(&Warning::ResultsExcluded));
        assert!(evidence.warnings().contains(&Warning::SuppressedByTool));
    }

    #[test]
    fn refuses_a_conflicting_revision() {
        let run = json!({"tool": {"driver": {"name": "t"}}, "invocations": done(), "results": [],
            "versionControlProvenance": [{"repositoryUri": "https://example.com/x", "revisionId": "a".repeat(40)}]});
        let report = json!({"version": "2.1.0", "runs": [run]});
        let stated = |c: &str| ImportOptions {
            revision: Some(Revision::new(&c.repeat(40), RevisionConfidence::UserStated).unwrap()),
            ..Default::default()
        };
        let runs = import(&report, stated("a")).unwrap();
        let revision = runs[0].run().revision.as_ref().unwrap();
        assert_eq!(revision.confidence(), RevisionConfidence::ProducerReported);
        assert!(matches!(
            import(&report, stated("b")),
            Err(Error::Conflict(_))
        ));
    }

    #[test]
    fn a_mixed_report_keeps_each_category_and_severity() {
        let text = include_str!("../../../bench/cases/sarif-mixed.sarif");
        let report: Value = serde_json::from_str(text).unwrap();
        let read = |options| import(&report, options).unwrap();
        let evidence = read(ImportOptions::default()).remove(0);
        let saved = serde_json::to_string(&evidence).unwrap();
        let loaded: crate::evidence::Evidence = serde_json::from_str(&saved).unwrap();
        let mut found: Vec<_> = loaded
            .findings()
            .iter()
            .map(|finding| (finding.rule_id.as_str(), finding.category, finding.severity))
            .collect();
        found.sort();
        assert_eq!(
            found,
            [
                ("open-port", Category::Infrastructure, Severity::Medium),
                ("package", Category::Dependencies, Severity::Critical),
                ("package", Category::Dependencies, Severity::Medium),
                ("token", Category::Secrets, Severity::High),
                ("two-kinds", Category::Unknown, Severity::Medium),
                ("untagged", Category::Unknown, Severity::Medium),
            ]
        );
        assert_eq!(evidence.coverage()[0].category, Category::Unknown);
        assert!(!saved.contains("Synthetic token"));
        assert!(saved.contains("Synthetic open-port"));
        let stated = read(ImportOptions {
            category: Some(Category::Container),
            ..Default::default()
        });
        let all_stated = |finding: &Finding| finding.category == Category::Container;
        assert!(stated[0].findings().iter().all(all_stated));
    }

    #[test]
    fn rejects_other_versions_empty_reports_and_too_many_results() {
        let import = |report: Value| import(&report, ImportOptions::default()).unwrap_err();
        assert!(matches!(
            import(json!({"version": "2.0.0", "runs": []})),
            Error::UnsupportedFormat(_)
        ));
        assert!(matches!(
            import(json!({"version": "2.1.0", "runs": []})),
            Error::InvalidRecord(_)
        ));
        assert!(matches!(
            import(json!({"version": "2.1.0", "runs": [{}]})),
            Error::InvalidRecord(_)
        ));
        let results =
            |n: usize| json!({"tool": {"driver": {"name": "t"}}, "results": vec![json!({}); n]});
        assert_eq!(
            import(json!({"version": "2.1.0", "runs": [results(25_000), results(25_001)]})),
            Error::TooManyResults { limit: 50_000 }
        );
    }

    #[test]
    fn runs_of_one_tool_in_one_file_keep_their_own_scope() {
        let run = |id: Option<&str>| {
            let mut run = json!({"tool": {"driver": {"name": "Semgrep"}}, "results": []});
            if let Some(id) = id {
                run["automationDetails"] = json!({"id": id});
            }
            run
        };
        let scopes = |runs: Vec<Value>| -> Vec<String> {
            let report = json!({"version": "2.1.0", "runs": runs});
            import(&report, ImportOptions::default())
                .unwrap()
                .iter()
                .map(|evidence| evidence.run().scope.to_string())
                .collect()
        };
        assert_eq!(
            scopes(vec![run(None), run(None), run(None)]),
            ["project", "project #2", "project #3"]
        );
        assert_eq!(
            scopes(vec![run(Some("lang:java/1")), run(Some("lang:go/1"))]),
            ["project (lang:java)", "project (lang:go)"]
        );
        assert_eq!(scopes(vec![run(Some("nightly"))]), ["project"]);
    }

    #[test]
    fn shared_text_cannot_grow_without_limit() {
        let results: Vec<_> = (0..20_000).map(|_| json!({"ruleId": "R"})).collect();
        let title = "x".repeat(8000);
        let report = json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t",
            "rules": [{"id": "R", "shortDescription": {"text": title}}]}}, "results": results}]});
        assert!(matches!(
            import(&report, ImportOptions::default()),
            Err(Error::ExpandsTooFar { .. })
        ));
    }

    #[test]
    fn finds_rules_without_scanning_them_for_each_result() {
        let rules: Vec<_> = (0..20_000)
            .map(|n| json!({"id": format!("rule-{n}"), "properties": {"security-severity": "9.5"}}))
            .collect();
        let results: Vec<_> = (0..20_000)
            .map(|_| json!({"ruleId": "rule-19999/sub"}))
            .collect();
        let report = json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t", "rules": rules}}, "results": results}]});
        let started = std::time::Instant::now();
        let runs = import(&report, ImportOptions::default()).unwrap();
        assert_eq!(runs[0].counts().critical, 20_000);
        assert!(started.elapsed().as_secs() < 10);
    }
}
