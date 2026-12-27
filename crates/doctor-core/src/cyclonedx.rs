use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::Value;

use crate::{
    Error, Result,
    evidence::Warning,
    identity::{FindingIds, digest_text},
    import::{ImportContext, ParsedRun},
    input::{Limits, TextBudget},
    model::{
        Category, Completeness, Component, Finding, FindingKey, KeyStrength, Producer,
        Relationship, RunStatus, Severity,
    },
    package::PackageUrl,
    remote::HttpUrl,
    text::SafeText,
};

const SPEC_VERSION: &str = "1.6";

pub(crate) fn parse(
    json: &Value,
    context: &ImportContext<'_>,
    limits: &Limits,
) -> Result<Vec<ParsedRun>> {
    if json["bomFormat"] != "CycloneDX" || json["specVersion"] != SPEC_VERSION {
        return Err(Error::UnsupportedFormat(
            "this is not a CycloneDX 1.6 JSON inventory. Export the inventory as CycloneDX 1.6 JSON",
        ));
    }
    let root = &json["metadata"]["component"];
    let mut listed = Vec::new();
    collect_components(&json["components"], &mut listed);
    if root.is_object() {
        listed.insert(0, root);
        collect_components(&root["components"], &mut listed);
    }
    let vulnerabilities = items(&json["vulnerabilities"]);
    let affected: usize = vulnerabilities
        .iter()
        .map(|vulnerability| items(&vulnerability["affects"]).len().max(1))
        .sum();
    limits.check_results(listed.len().saturating_add(affected))?;

    let root_reference = root["bom-ref"].as_str();
    let relationships = Relationships::new(json, root_reference);
    let mut components = Vec::new();
    let mut by_reference = HashMap::new();
    for item in listed {
        let component = parse_component(item, &relationships)?;
        if let Some(reference) = item["bom-ref"].as_str() {
            by_reference.insert(reference, components.len());
        }
        components.push(component);
    }

    let (tool, version) = producer(&json["metadata"]["tools"]);
    let mut ids = FindingIds::default();
    let mut findings = Vec::new();
    let mut budget = TextBudget::new(limits);
    for vulnerability in vulnerabilities {
        let shared = shared_bytes(vulnerability) + tool.len();
        let affects = items(&vulnerability["affects"]);
        for target in affects
            .iter()
            .map(Some)
            .chain(affects.is_empty().then_some(None))
        {
            let component = target
                .and_then(|target| by_reference.get(target["ref"].as_str()?))
                .map(|index| &components[*index]);
            let name = component.map_or(0, |component| component.name.as_str().len());
            budget.spend(shared + name)?;
            findings.push(parse_vulnerability(
                vulnerability,
                target,
                component,
                tool,
                &mut ids,
            )?);
        }
    }

    let (completeness, reasons) = assess(json, &components, relationships.known);
    let with_version = components.iter().filter(|c| c.version.is_some()).count() as u64;
    Ok(vec![ParsedRun {
        producer: Producer {
            name: SafeText::new(tool),
            version: version.map(SafeText::new),
        },
        category: context.options.category.unwrap_or(Category::Dependencies),
        part: None,
        ruleset: None,
        observed_at: json["metadata"]["timestamp"]
            .as_str()
            .and_then(|time| time.parse().ok()),
        revision: None,
        status: RunStatus::Complete,
        checked: json["vulnerabilities"].is_array().then_some(with_version),
        skipped: None,
        completeness,
        reasons,
        findings,
        components,
        warnings: vec![Warning::SkipCountUnknown],
    }])
}

fn items(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn collect_components<'a>(list: &'a Value, found: &mut Vec<&'a Value>) {
    for component in items(list) {
        found.push(component);
        collect_components(&component["components"], found);
    }
}

fn producer(tools: &Value) -> (&str, Option<&str>) {
    let tool = items(&tools["components"])
        .first()
        .or(items(tools).first())
        .unwrap_or(&Value::Null);
    (
        tool["name"].as_str().unwrap_or("unknown-tool"),
        tool["version"].as_str(),
    )
}

struct Relationships<'a> {
    known: bool,
    root: Option<&'a str>,
    direct: HashSet<&'a str>,
    reachable: HashSet<&'a str>,
}

impl<'a> Relationships<'a> {
    fn new(json: &'a Value, root: Option<&'a str>) -> Self {
        let edges: HashMap<&str, &[Value]> = items(&json["dependencies"])
            .iter()
            .filter_map(|entry| Some((entry["ref"].as_str()?, items(&entry["dependsOn"]))))
            .collect();
        let children = |reference: &str| {
            edges
                .get(reference)
                .into_iter()
                .flat_map(|list| list.iter())
                .filter_map(Value::as_str)
        };
        let direct: HashSet<_> = root.into_iter().flat_map(children).collect();
        let mut reachable = HashSet::new();
        let mut pending: Vec<_> = direct.iter().copied().collect();
        while let Some(reference) = pending.pop() {
            if reachable.insert(reference) {
                pending.extend(children(reference));
            }
        }
        Self {
            known: root.is_some_and(|root| edges.contains_key(root)),
            root,
            direct,
            reachable,
        }
    }

    fn of(&self, reference: Option<&str>) -> Relationship {
        match reference {
            Some(reference) if self.root == Some(reference) => Relationship::Root,
            Some(reference) if self.direct.contains(reference) => Relationship::Direct,
            Some(reference) if self.reachable.contains(reference) => Relationship::Transitive,
            _ => Relationship::Unknown,
        }
    }
}

fn parse_component(item: &Value, relationships: &Relationships<'_>) -> Result<Component> {
    let name = item["name"]
        .as_str()
        .ok_or(Error::InvalidRecord("an inventory component has no name"))?;
    let name = match item["group"].as_str().filter(|group| !group.is_empty()) {
        Some(group) => format!("{group}/{name}"),
        None => name.to_string(),
    };
    let purl = item["purl"].as_str().and_then(PackageUrl::parse);
    let reference = item["bom-ref"].as_str();
    let version = item["version"]
        .as_str()
        .filter(|version| !version.trim().is_empty())
        .map(SafeText::new)
        .or_else(|| purl.as_ref().and_then(PackageUrl::version));
    let shown_reference = match (reference, &purl) {
        (Some(reference), _) if !reference.starts_with("pkg:") => SafeText::new(reference),
        (_, Some(purl)) => SafeText::new(purl.as_str()),
        _ => SafeText::new(&name),
    };
    Ok(Component {
        reference: shown_reference,
        name: SafeText::new(&name),
        version,
        purl: purl.map(|purl| SafeText::new(purl.as_str())),
        relationship: relationships.of(reference),
        ecosystem: None,
        source: None,
        source_host: None,
        gap: None,
        finding_count: None,
    })
}

fn assess(
    json: &Value,
    components: &[Component],
    graph_known: bool,
) -> (Completeness, Vec<String>) {
    let mut gaps = Vec::new();
    let unversioned = components
        .iter()
        .filter(|component| {
            component.version.is_none() && component.relationship != Relationship::Root
        })
        .count();
    if !json["vulnerabilities"].is_array() {
        gaps.push("This is an inventory only. It contains no vulnerability assessment".to_string());
    }
    if unversioned > 0 {
        gaps.push(format!("{unversioned} components have no version"));
    }
    if !graph_known {
        gaps.push(
            "The inventory does not describe how the project depends on its components".into(),
        );
    }
    let incomplete = items(&json["compositions"])
        .iter()
        .any(|composition| composition["aggregate"] != "complete");
    if incomplete {
        gaps.push("The inventory says that some of its contents are incomplete or unknown".into());
    }
    if gaps.is_empty() {
        gaps.push("The inventory does not say whether every component was assessed".into());
        (Completeness::Unknown, gaps)
    } else {
        (Completeness::Partial, gaps)
    }
}

fn severity(vulnerability: &Value) -> (Severity, Option<SafeText>) {
    let mut highest = Severity::Unknown;
    let mut seen = BTreeSet::new();
    for rating in items(&vulnerability["ratings"]) {
        let Some(name) = rating["severity"].as_str() else {
            continue;
        };
        highest = highest.min(severity_from_name(name));
        seen.insert(match rating["source"]["name"].as_str() {
            Some(source) => format!("{name} ({source})"),
            None => name.to_string(),
        });
    }
    let original = seen.into_iter().collect::<Vec<_>>().join(", ");
    (
        highest,
        (!original.is_empty()).then(|| SafeText::new(&original)),
    )
}

pub(crate) fn severity_from_name(name: &str) -> Severity {
    match name.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" | "moderate" => Severity::Medium,
        "low" => Severity::Low,
        "info" | "none" => Severity::Info,
        _ => Severity::Unknown,
    }
}

fn shared_bytes(vulnerability: &Value) -> usize {
    let length = |value: &Value| value.as_str().map_or(0, str::len);
    let each = |list: &str, size: fn(&Value) -> usize| -> usize {
        items(&vulnerability[list])
            .iter()
            .map(|item| 8 + size(item))
            .sum()
    };
    let named: fn(&Value) -> usize = |item| {
        ["id", "severity", "url"]
            .iter()
            .map(|field| item[*field].as_str().map_or(0, str::len))
            .sum::<usize>()
            + item["source"]["name"].as_str().map_or(0, str::len)
    };
    length(&vulnerability["id"]) * 2
        + length(&vulnerability["recommendation"])
        + length(&vulnerability["source"]["url"])
        + each("references", named)
        + each("ratings", named)
        + each("advisories", named)
}

fn parse_vulnerability(
    vulnerability: &Value,
    target: Option<&Value>,
    component: Option<&Component>,
    tool: &str,
    ids: &mut FindingIds,
) -> Result<Finding> {
    let id = vulnerability["id"].as_str().unwrap_or("unknown-advisory");
    let package = component.map(|component| {
        component
            .purl
            .as_ref()
            .and_then(|purl| PackageUrl::parse(purl.as_str()))
            .map_or_else(
                || component.name.as_str().to_string(),
                |purl| purl.identity(),
            )
    });
    let place = package
        .as_deref()
        .or(target.and_then(|target| target["ref"].as_str()))
        .unwrap_or_default();
    let key = FindingKey {
        value: digest_text([tool, id, place]),
        strength: if component.is_some() {
            KeyStrength::Strong
        } else {
            KeyStrength::Weak
        },
    };
    let mut finding = Finding::new(
        ids.next(&key)?,
        key,
        SafeText::new(id),
        Category::Dependencies,
    );
    (finding.severity, finding.original_severity) = severity(vulnerability);
    if let Some(component) = component {
        finding.title = SafeText::new(&format!("{id} in {}", component.name.as_str()));
        finding.installed_version = component.version.clone();
    }
    finding.component = package.as_deref().map(SafeText::new);
    let ranges: Vec<_> = target
        .map_or(&[][..], |target| items(&target["versions"]))
        .iter()
        .filter(|version| version["status"].as_str().unwrap_or("affected") == "affected")
        .filter_map(|version| version["range"].as_str().or(version["version"].as_str()))
        .collect();
    finding.affected_range = (!ranges.is_empty()).then(|| SafeText::new(&ranges.join(", ")));
    finding.reported_fixes = vulnerability["recommendation"]
        .as_str()
        .filter(|text| !text.trim().is_empty())
        .map(SafeText::new)
        .into_iter()
        .collect();
    let mut advisories: BTreeSet<_> = items(&vulnerability["references"])
        .iter()
        .filter_map(|reference| reference["id"].as_str())
        .collect();
    advisories.insert(id);
    finding.advisories = advisories.into_iter().map(SafeText::new).collect();
    finding.reference = vulnerability["source"]["url"]
        .as_str()
        .into_iter()
        .chain(
            items(&vulnerability["advisories"])
                .iter()
                .filter_map(|advisory| advisory["url"].as_str()),
        )
        .find_map(HttpUrl::parse);
    finding.suppressed_by_tool = matches!(
        vulnerability["analysis"]["state"].as_str(),
        Some("resolved" | "resolved_with_pedigree" | "false_positive" | "not_affected")
    );
    Ok(finding)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::{
        evidence::Evidence,
        import::{ImportOptions, ReportFormat, import_text},
    };

    fn import(report: &Value, options: ImportOptions) -> Result<Evidence> {
        import_text(&report.to_string(), ReportFormat::CycloneDx, options)
            .map(|mut runs| runs.remove(0))
    }

    fn inventory() -> Value {
        json!({"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"timestamp": "2026-01-02T00:00:00Z",
                "tools": {"components": [{"type": "application", "name": "acme-sbom", "version": "2.0"}]},
                "component": {"type": "application", "name": "acme", "bom-ref": "root"}},
            "components": [
                {"type": "library", "name": "left", "version": "1.0.0", "bom-ref": "a",
                    "purl": "pkg:npm/left@1.0.0?repository_url=https://user:pw@registry.example.com",
                    "components": [{"type": "library", "name": "inner", "version": "3", "bom-ref": "c"}]},
                {"type": "library", "group": "@acme", "name": "right", "bom-ref": "b"}],
            "dependencies": [{"ref": "root", "dependsOn": ["a"]}, {"ref": "a", "dependsOn": ["c", "root"]}],
            "vulnerabilities": [{"id": "GHSA-1", "source": {"url": "https://example.com/GHSA-1"},
                "references": [{"id": "CVE-1", "source": {}}],
                "ratings": [{"severity": "medium", "source": {"name": "nvd"}}, {"severity": "high", "source": {"name": "ghsa"}}],
                "recommendation": "Upgrade left to 1.0.1", "affects": [{"ref": "a", "versions": [{"range": "vers:npm/<1.0.1"}]}]}]})
    }

    #[test]
    fn keeps_versions_relationships_and_nested_components() {
        let evidence = import(&inventory(), ImportOptions::default()).unwrap();
        let shown: Vec<_> = evidence
            .components()
            .iter()
            .map(|c| {
                (
                    c.name.as_str(),
                    c.version.as_ref().map(SafeText::as_str),
                    c.relationship,
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                ("acme", None, Relationship::Root),
                ("left", Some("1.0.0"), Relationship::Direct),
                ("inner", Some("3"), Relationship::Transitive),
                ("@acme/right", None, Relationship::Unknown),
            ]
        );
        assert_eq!(evidence.run().status, RunStatus::Partial);
        assert!(
            evidence.coverage()[0]
                .reasons
                .iter()
                .any(|r| r.as_str() == "1 components have no version")
        );
        assert!(evidence.warnings().contains(&Warning::SkipCountUnknown));
        assert!(
            !serde_json::to_string(&evidence)
                .unwrap()
                .contains("registry.example.com")
        );
    }

    #[test]
    fn keeps_conflicting_ratings_and_the_provider_fix() {
        let evidence = import(&inventory(), ImportOptions::default()).unwrap();
        let finding = &evidence.findings()[0];
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(
            finding.original_severity.as_ref().unwrap().as_str(),
            "high (ghsa), medium (nvd)"
        );
        assert_eq!(finding.component.as_ref().unwrap().as_str(), "pkg:npm/left");
        assert_eq!(
            finding.installed_version.as_ref().unwrap().as_str(),
            "1.0.0"
        );
        assert_eq!(finding.reported_fixes[0].as_str(), "Upgrade left to 1.0.1");
        let advisories: Vec<_> = finding.advisories.iter().map(SafeText::as_str).collect();
        assert_eq!(advisories, ["CVE-1", "GHSA-1"]);
    }

    #[test]
    fn an_inventory_without_an_assessment_is_never_complete() {
        let mut report = inventory();
        report.as_object_mut().unwrap().remove("vulnerabilities");
        report["components"][1]["version"] = "1".into();
        let options = ImportOptions {
            confirm_complete: true,
            ..Default::default()
        };
        let evidence = import(&report, options.clone()).unwrap();
        assert_eq!(evidence.run().status, RunStatus::Partial);
        assert_eq!(evidence.coverage()[0].checked, None);
        report["vulnerabilities"] = json!([]);
        assert_eq!(
            import(&report, options.clone()).unwrap().run().status,
            RunStatus::Complete
        );
        report["compositions"] = json!([{"aggregate": "incomplete"}]);
        assert_eq!(
            import(&report, options).unwrap().run().status,
            RunStatus::Partial
        );
    }

    #[test]
    fn rejects_other_versions() {
        let mut report = inventory();
        report["specVersion"] = "1.5".into();
        assert!(matches!(
            import(&report, ImportOptions::default()),
            Err(Error::UnsupportedFormat(_))
        ));
    }

    #[test]
    fn repeated_references_cannot_grow_without_limit() {
        let references: Vec<_> = (0..2000)
            .map(|n| json!({"id": format!("CVE-{n}")}))
            .collect();
        let affects: Vec<_> = (0..8000).map(|n| json!({"ref": format!("{n}")})).collect();
        let report = json!({"bomFormat": "CycloneDX", "specVersion": "1.6",
            "vulnerabilities": [{"id": "V", "references": references, "affects": affects}]});
        assert!(matches!(
            import(&report, ImportOptions::default()),
            Err(Error::ExpandsTooFar { .. })
        ));
    }

    #[test]
    fn credentials_in_free_text_are_not_kept() {
        let secret = "FORKTAIL-FAKE-SECRET-7f3a";
        let report = json!({"bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [{"type": "library", "name": "left",
                "version": format!("git+https://bot:{secret}@github.com/acme/left#1"),
                "bom-ref": format!("https://bot:{secret}@registry.example.com/left")}],
            "vulnerabilities": [{"id": "V", "recommendation": format!("See https://example.com/fix?token={secret} first"),
                "affects": [{"ref": format!("https://bot:{secret}@registry.example.com/left")}]}]});
        let evidence = import(&report, ImportOptions::default()).unwrap();
        let shown = serde_json::to_string(&evidence).unwrap();
        assert!(!shown.contains("FAKE-SECRET"), "{shown}");
        assert!(shown.contains("git+https://github.com/acme/left"));
        assert!(shown.contains("See https://example.com/fix first"));
    }
}
