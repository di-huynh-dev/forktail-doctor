use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::{
    model::{Category, FindingId, ProjectId, RunId, Severity},
    store::FindingRow,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Occurrence {
    pub project_id: ProjectId,
    pub module: String,
    pub tool: String,
    pub run_id: RunId,
    pub finding_id: FindingId,
    pub severity: Severity,
    pub installed_version: Option<String>,
    pub reported_fixes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImpactGroup {
    pub component: Option<String>,
    pub advisories: BTreeSet<String>,
    pub severity: Severity,
    pub projects: usize,
    pub modules: usize,
    pub severity_conflict: bool,
    pub fix_conflict: bool,
    pub occurrences: Vec<Occurrence>,
}

pub fn group(rows: &[FindingRow]) -> Vec<ImpactGroup> {
    let mut by_component: BTreeMap<&str, Vec<ImpactGroup>> = BTreeMap::new();
    let mut groups = Vec::new();
    for row in rows
        .iter()
        .filter(|row| row.finding.category == Category::Dependencies)
    {
        let mut next = single(row);
        match &row.finding.component {
            Some(component) => {
                let siblings = by_component.entry(component.as_str()).or_default();
                let mut apart = Vec::new();
                for sibling in siblings.drain(..) {
                    if sibling.advisories.is_disjoint(&next.advisories) {
                        apart.push(sibling);
                    } else {
                        next.advisories.extend(sibling.advisories);
                        next.occurrences.extend(sibling.occurrences);
                    }
                }
                apart.push(next);
                *siblings = apart;
            }
            None => groups.push(next),
        }
    }
    groups.extend(by_component.into_values().flatten());
    for group in &mut groups {
        summarize(group);
    }
    groups.sort_by(|a, b| {
        (
            a.severity,
            std::cmp::Reverse(a.projects),
            &a.component,
            &a.advisories,
        )
            .cmp(&(
                b.severity,
                std::cmp::Reverse(b.projects),
                &b.component,
                &b.advisories,
            ))
    });
    groups
}

fn single(row: &FindingRow) -> ImpactGroup {
    let finding = &row.finding;
    let texts = |list: &[crate::text::SafeText]| -> Vec<String> {
        list.iter().map(|text| text.as_str().to_string()).collect()
    };
    ImpactGroup {
        component: finding.component.as_ref().map(|c| c.as_str().to_string()),
        advisories: texts(&finding.advisories).into_iter().collect(),
        severity: finding.severity,
        projects: 0,
        modules: 0,
        severity_conflict: false,
        fix_conflict: false,
        occurrences: vec![Occurrence {
            project_id: row.project_id.clone(),
            module: row.scope.as_str().to_string(),
            tool: row.tool.as_str().to_string(),
            run_id: row.run_id.clone(),
            finding_id: finding.id.clone(),
            severity: finding.severity,
            installed_version: finding
                .installed_version
                .as_ref()
                .map(|version| version.as_str().to_string()),
            reported_fixes: texts(&finding.reported_fixes),
        }],
    }
}

fn summarize(group: &mut ImpactGroup) {
    let occurrences = &mut group.occurrences;
    occurrences.sort_by(|a, b| {
        (&a.project_id, &a.module, &a.tool, &a.finding_id).cmp(&(
            &b.project_id,
            &b.module,
            &b.tool,
            &b.finding_id,
        ))
    });
    let projects: BTreeSet<_> = occurrences.iter().map(|o| &o.project_id).collect();
    let modules: BTreeSet<_> = occurrences
        .iter()
        .map(|o| (&o.project_id, &o.module))
        .collect();
    let severities: BTreeSet<_> = occurrences
        .iter()
        .map(|o| o.severity)
        .filter(|severity| *severity != Severity::Unknown)
        .collect();
    let fixes: BTreeSet<_> = occurrences
        .iter()
        .map(|o| &o.reported_fixes)
        .filter(|fixes| !fixes.is_empty())
        .collect();
    group.projects = projects.len();
    group.modules = modules.len();
    group.severity = severities.first().copied().unwrap_or(Severity::Unknown);
    group.severity_conflict = severities.len() > 1;
    group.fix_conflict = fixes.len() > 1;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        model::{Finding, FindingKey, KeyStrength},
        text::SafeText,
    };

    fn row(
        project: &str,
        module: &str,
        tool: &str,
        component: Option<&str>,
        ids: &[&str],
        severity: Severity,
    ) -> FindingRow {
        let key = FindingKey {
            value: "k".into(),
            strength: KeyStrength::Strong,
        };
        let mut finding = Finding::new(
            FindingId::parse("f").unwrap(),
            key,
            SafeText::new(ids[0]),
            Category::Dependencies,
        );
        finding.title = SafeText::new("Same title");
        finding.component = component.map(SafeText::new);
        finding.advisories = ids.iter().map(|id| SafeText::new(id)).collect();
        finding.severity = severity;
        FindingRow {
            project_id: ProjectId::parse(project).unwrap(),
            run_id: RunId::parse("r").unwrap(),
            tool: SafeText::new(tool),
            scope: SafeText::new(module),
            revision: None,
            disposition: crate::model::Disposition::Open,
            finding,
        }
    }

    #[test]
    fn counts_projects_apart_from_modules() {
        let left = Some("pkg:npm/left");
        let groups = group(&[
            row("p1", "web", "t", left, &["CVE-1"], Severity::High),
            row("p1", "api", "t", left, &["CVE-1"], Severity::High),
            row("p1", "jobs", "t", left, &["CVE-1"], Severity::High),
            row("p2", "web", "t", left, &["CVE-1"], Severity::High),
        ]);
        assert_eq!(groups.len(), 1);
        assert_eq!(
            (
                groups[0].projects,
                groups[0].modules,
                groups[0].occurrences.len()
            ),
            (2, 4, 4)
        );
    }

    #[test]
    fn joins_aliases_and_shows_conflicts() {
        let left = Some("pkg:npm/left");
        let groups = group(&[
            row("p1", "web", "a", left, &["CVE-1"], Severity::High),
            row("p1", "web", "b", left, &["GHSA-1"], Severity::Medium),
            row(
                "p1",
                "web",
                "c",
                left,
                &["GHSA-1", "CVE-1"],
                Severity::Unknown,
            ),
        ]);
        assert_eq!(groups.len(), 1);
        assert_eq!((groups[0].modules, groups[0].severity), (1, Severity::High));
        assert!(groups[0].severity_conflict);
        assert!(!groups[0].fix_conflict);
    }

    #[test]
    fn never_joins_by_title_or_advisory_alone() {
        let groups = group(&[
            row(
                "p1",
                "web",
                "t",
                Some("pkg:npm/left"),
                &["CVE-1"],
                Severity::High,
            ),
            row(
                "p1",
                "web",
                "t",
                Some("pkg:cargo/left"),
                &["CVE-1"],
                Severity::High,
            ),
            row(
                "p1",
                "web",
                "t",
                Some("pkg:npm/left"),
                &["CVE-2"],
                Severity::High,
            ),
            row("p1", "web", "t", None, &["CVE-1"], Severity::High),
            row("p2", "web", "t", None, &["CVE-1"], Severity::High),
        ]);
        assert_eq!(groups.len(), 5);
    }
}
