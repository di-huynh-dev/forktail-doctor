use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashSet},
};

use semver::Version;
use serde::Serialize;

use crate::{
    context::ProjectContext,
    model::{Category, DependencyUse, Finding, FindingId, Severity},
    text::SafeText,
    yarn_lock::is_in_range,
};

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum StepKind {
    UpdatePackage,
    RemoveSecret,
    ReviewResult,
    CheckPublicKey,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TargetSource {
    ReportedFix,
    OutsideAffectedRange,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Target {
    pub version: Option<String>,
    pub later_than: Option<String>,
    pub source: TargetSource,
    pub is_major: Option<bool>,
}

#[cfg_attr(feature = "bindings", derive(ts_rs::TS))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    pub kind: StepKind,
    pub category: Category,
    pub severity: Severity,
    pub reported_level: Option<String>,
    pub dependency_use: DependencyUse,
    pub subject: String,
    pub installed: Option<String>,
    pub brought_in_by: Option<String>,
    pub exposed_at: Option<String>,
    pub target: Option<Target>,
    pub without_target: usize,
    pub advisories: Vec<String>,
    pub places: Vec<String>,
    pub findings: Vec<FindingId>,
}

type Group<'a> = (StepKind, String, Option<&'a str>, Option<&'a str>);

pub fn plan<'a>(
    findings: impl IntoIterator<Item = (&'a str, &'a Finding)>,
    context: &ProjectContext,
) -> Vec<Step> {
    let public_keys: HashSet<_> = context.public_keys.iter().collect();
    let mut groups: BTreeMap<Group<'_>, Vec<(&str, &Finding)>> = BTreeMap::new();
    for (scope, finding) in findings {
        let text = |value: &'a Option<SafeText>| value.as_ref().map(SafeText::as_str);
        let key = match (finding.category, &finding.component) {
            (Category::Dependencies, Some(component)) => (
                StepKind::UpdatePackage,
                package_name(component.as_str()),
                text(&finding.installed_version),
                text(&finding.brought_in_by),
            ),
            (Category::Secrets, _) => (
                if public_keys.contains(&finding.id) {
                    StepKind::CheckPublicKey
                } else {
                    StepKind::RemoveSecret
                },
                finding.rule_id.to_string(),
                None,
                None,
            ),
            _ => (
                StepKind::ReviewResult,
                finding.rule_id.to_string(),
                None,
                None,
            ),
        };
        groups.entry(key).or_default().push((scope, finding));
    }
    let unattributed: Vec<_> = groups
        .keys()
        .filter(|key| key.0 == StepKind::UpdatePackage && key.2.is_some() && key.3.is_none())
        .cloned()
        .collect();
    for key in unattributed {
        let mut parents: BTreeMap<&str, BTreeSet<Group<'_>>> = BTreeMap::new();
        let family = (key.0, key.1.clone(), key.2, None)..;
        let family = groups
            .range(family)
            .take_while(|(other, _)| (other.0, &other.1, other.2) == (key.0, &key.1, key.2));
        for (other, members) in family.filter(|(other, _)| other.3.is_some()) {
            for (scope, _) in members {
                parents.entry(scope).or_default().insert(other.clone());
            }
        }
        for (scope, finding) in groups.remove(&key).unwrap_or_default() {
            let known = parents.get(scope).filter(|known| known.len() == 1);
            let place = known.and_then(BTreeSet::first).unwrap_or(&key).clone();
            groups.entry(place).or_default().push((scope, finding));
        }
    }
    let mut steps: Vec<_> = groups
        .into_iter()
        .map(|(key, group)| {
            let findings = group.into_iter().map(|(_, finding)| finding);
            step(key, findings.collect(), context)
        })
        .collect();
    steps.sort_by_cached_key(|step| {
        (
            step_rank(step),
            step.severity,
            step.exposed_at.is_none(),
            Reverse(step.findings.len()),
            step.subject.clone(),
        )
    });
    steps
}

pub(crate) fn package_name(component: &str) -> String {
    let name = component.strip_prefix("pkg:npm/").unwrap_or(component);
    name.replacen("%40", "@", 1)
}

fn step(
    (kind, subject, installed, brought_in_by): Group<'_>,
    mut group: Vec<&Finding>,
    context: &ProjectContext,
) -> Step {
    let mut servers = context.exposed_servers.iter();
    let exposed_at = servers
        .find(|server| kind == StepKind::UpdatePackage && server.package == subject)
        .map(|server| server.place.clone());
    group.sort_by_key(|finding| (finding.severity, !is_error(level(finding))));
    let mut advisories: Vec<String> = Vec::new();
    let mut places = Vec::new();
    for finding in &group {
        if kind == StepKind::UpdatePackage {
            let id = advisory(finding);
            if !advisories.contains(&id) {
                advisories.push(id);
            }
        }
        if let Some(location) = &finding.location {
            let place = match location.line {
                Some(line) => format!("{}:{line}", location.path.as_str()),
                None => location.path.as_str().to_string(),
            };
            if !places.contains(&place) {
                places.push(place);
            }
        }
    }
    let (target, without_target) = match kind {
        StepKind::UpdatePackage => find_target(installed, &group),
        _ => (None, 0),
    };
    Step {
        kind,
        category: group[0].category,
        severity: group[0].severity,
        reported_level: level(group[0]).map(str::to_string),
        dependency_use: group
            .iter()
            .map(|finding| finding.dependency_use)
            .find(|usage| *usage != DependencyUse::Unknown)
            .unwrap_or(DependencyUse::Unknown),
        subject,
        installed: installed.map(str::to_string),
        brought_in_by: brought_in_by.map(str::to_string),
        exposed_at,
        target,
        without_target,
        advisories,
        places,
        findings: group.iter().map(|finding| finding.id.clone()).collect(),
    }
}

fn step_rank(step: &Step) -> u8 {
    let base = match (step.kind, step.severity) {
        (StepKind::RemoveSecret, _) => 1,
        (StepKind::CheckPublicKey, _) => 3,
        (_, Severity::Critical) => 0,
        (_, Severity::High) => 1,
        (_, Severity::Medium) => 2,
        (_, Severity::Unknown) if is_error(step.reported_level.as_deref()) => 2,
        (_, Severity::Low | Severity::Unknown) => 3,
        (_, Severity::Info) => 4,
    };
    let is_later = step.dependency_use == DependencyUse::Development && step.exposed_at.is_none();
    base + 2 * u8::from(is_later)
}

fn level(finding: &Finding) -> Option<&str> {
    finding.original_severity.as_ref().map(SafeText::as_str)
}

fn is_error(level: Option<&str>) -> bool {
    level.is_some_and(|level| level.eq_ignore_ascii_case("level error"))
}

fn advisory(finding: &Finding) -> String {
    let ids = || finding.advisories.iter().map(SafeText::as_str);
    ids()
        .find(|id| id.starts_with("CVE-"))
        .or_else(|| ids().find(|id| id.starts_with("GHSA-")))
        .unwrap_or(finding.rule_id.as_str())
        .to_string()
}

fn bounds<'a>(range: &'a str, operators: &'a [&str]) -> impl Iterator<Item = Version> + 'a {
    let spaced = range.replace("||", " || ");
    let words: Vec<_> = spaced.split_whitespace().map(str::to_string).collect();
    let mut found = Vec::new();
    for (index, word) in words.iter().enumerate() {
        let bare = word.trim_start_matches(['<', '>', '=']);
        let operator = &word[..word.len() - bare.len()];
        let bare = if bare.is_empty() {
            words.get(index + 1).map_or("", String::as_str)
        } else {
            bare
        };
        if operators.contains(&operator) {
            found.extend(Version::parse(bare).ok());
        }
    }
    found.into_iter()
}

fn just_after(version: &Version) -> Version {
    Version::new(
        version.major,
        version.minor,
        version.patch.saturating_add(1),
    )
}

fn find_target(installed: Option<&str>, group: &[&Finding]) -> (Option<Target>, usize) {
    let current = installed.and_then(|version| Version::parse(version).ok());
    let is_newer = |version: &Version| current.as_ref().is_none_or(|current| version > current);
    let lacks_fixes = group
        .iter()
        .all(|finding| finding.reported_fixes.is_empty());
    let mut candidates: BTreeMap<Version, Option<Version>> = BTreeMap::new();
    let mut solvable = Vec::new();
    for finding in group {
        let fixes = finding.reported_fixes.iter();
        let mut found: Vec<_> = fixes
            .flat_map(|fix| bounds(fix.as_str(), &[">=", "=", ""]).collect::<Vec<_>>())
            .map(|version| (version, None))
            .collect();
        if found.is_empty()
            && let Some(range) = &finding.affected_range
        {
            found.extend(bounds(range.as_str(), &["<"]).map(|version| (version, None)));
            if lacks_fixes {
                let last = bounds(range.as_str(), &["<="]);
                found.extend(last.map(|version| (just_after(&version), Some(version))));
            }
        }
        found.retain(|(version, _)| is_newer(version));
        if !found.is_empty() {
            solvable.push(*finding);
        }
        for (version, later_than) in found {
            let known = candidates
                .entry(version)
                .or_insert_with(|| later_than.clone());
            if later_than.is_none() {
                *known = None;
            }
        }
    }
    let settles = |version: &Version| {
        let text = version.to_string();
        solvable.iter().all(|finding| {
            let is_affected = finding
                .affected_range
                .as_ref()
                .and_then(|range| is_in_range(range.as_str(), &text))
                .unwrap_or(false);
            let mut fixes = finding.reported_fixes.iter().peekable();
            let is_fixed = fixes.peek().is_none()
                || fixes.any(|fix| {
                    is_in_range(fix.as_str(), &text).unwrap_or(false)
                        || Version::parse(fix.as_str()).is_ok_and(|fix| fix <= *version)
                });
            !is_affected && is_fixed
        })
    };
    let Some((version, later_than)) = candidates.into_iter().find(|(version, _)| settles(version))
    else {
        return (None, group.len());
    };
    let is_reported = solvable
        .iter()
        .all(|finding| !finding.reported_fixes.is_empty());
    let is_major = current.and_then(|current| {
        let is_major = current.major != version.major
            || (current.major == 0 && current.minor != version.minor);
        (is_major || later_than.is_none()).then_some(is_major)
    });
    let target = Target {
        is_major,
        version: later_than.is_none().then(|| version.to_string()),
        later_than: later_than.map(|version| version.to_string()),
        source: if is_reported {
            TargetSource::ReportedFix
        } else {
            TargetSource::OutsideAffectedRange
        },
    };
    (Some(target), group.len() - solvable.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        context::ExposedServer,
        model::{FindingKey, KeyStrength},
    };

    struct Issue<'a> {
        id: u32,
        severity: Severity,
        installed: Option<&'a str>,
        affected: &'a str,
        fix: Option<&'a str>,
        dependency_use: DependencyUse,
    }

    const ISSUE: Issue<'static> = Issue {
        id: 1,
        severity: Severity::High,
        installed: Some("1.0.0"),
        affected: "<1.2.0",
        fix: Some(">=1.2.0"),
        dependency_use: DependencyUse::Runtime,
    };

    fn finding(name: &str, issue: &Issue<'_>) -> Finding {
        let key = FindingKey {
            value: format!("{name}{}", issue.id),
            strength: KeyStrength::Strong,
        };
        let id = FindingId::parse(&format!("f-{}", issue.id)).unwrap();
        let rule = SafeText::new(&format!("GHSA-{}", issue.id));
        let mut finding = Finding::new(id, key, rule, Category::Dependencies);
        finding.severity = issue.severity;
        finding.component = Some(SafeText::new(&format!("pkg:npm/{name}")));
        finding.installed_version = issue.installed.map(SafeText::new);
        finding.affected_range = Some(SafeText::new(issue.affected));
        finding.reported_fixes = issue.fix.map(SafeText::new).into_iter().collect();
        finding.dependency_use = issue.dependency_use;
        finding
    }

    fn in_one_scope(findings: &[Finding]) -> impl Iterator<Item = (&str, &Finding)> {
        findings.iter().map(|finding| ("web", finding))
    }

    fn target(issues: &[Issue<'_>]) -> (Option<String>, usize) {
        let findings: Vec<_> = issues.iter().map(|issue| finding("left", issue)).collect();
        let steps = plan(in_one_scope(&findings), &ProjectContext::default());
        assert_eq!(steps.len(), 1);
        let version = steps[0].target.as_ref().map(|target| {
            let later_than = target.later_than.as_ref();
            let later_than = later_than.map(|version| format!("after {version}"));
            target.version.clone().or(later_than).unwrap()
        });
        (version, steps[0].without_target)
    }

    #[test]
    fn a_report_without_a_parent_joins_the_only_known_one() {
        let from = |id, parent: Option<&str>| {
            let mut finding = finding("left", &Issue { id, ..ISSUE });
            finding.brought_in_by = parent.map(SafeText::new);
            finding.dependency_use = match parent {
                Some(_) => DependencyUse::Runtime,
                None => DependencyUse::Unknown,
            };
            finding
        };
        let steps = |findings: &[Finding]| plan(in_one_scope(findings), &ProjectContext::default());
        let one = steps(&[from(1, None), from(2, Some("app"))]);
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].findings.len(), 2);
        assert_eq!(one[0].brought_in_by.as_deref(), Some("app"));
        assert_eq!(one[0].dependency_use, DependencyUse::Runtime);
        let unclear = steps(&[from(1, None), from(2, Some("app")), from(3, Some("tool"))]);
        assert_eq!(unclear.len(), 3);
    }

    #[test]
    fn a_parent_of_another_scope_is_never_borrowed() {
        let mut known = finding("left", &ISSUE);
        known.brought_in_by = Some(SafeText::new("app"));
        let unknown = finding("left", &Issue { id: 2, ..ISSUE });
        let steps = |scope: &'static str| {
            let findings = [("api", &known), (scope, &unknown)];
            plan(findings, &ProjectContext::default())
        };
        assert_eq!(steps("api").len(), 1);
        let apart = steps("web");
        let parents: Vec<_> = apart
            .iter()
            .map(|step| step.brought_in_by.as_deref())
            .collect();
        assert_eq!(parents, [None, Some("app")]);
        assert!(apart.iter().all(|step| step.findings.len() == 1));
    }

    #[test]
    fn the_target_settles_every_issue_of_the_package() {
        let later = Issue {
            id: 2,
            affected: ">=1.0.0 <1.4.1",
            fix: Some(">=1.4.1"),
            ..ISSUE
        };
        assert_eq!(target(&[ISSUE, later]), (Some("1.4.1".into()), 0));
        let split = Issue {
            affected: "<1.2.0 || >=2.0.0 <2.1.0",
            fix: Some(">=1.2.0 <2.0.0 || >=2.1.0"),
            ..ISSUE
        };
        assert_eq!(target(&[split]), (Some("1.2.0".into()), 0));
        let split = Issue {
            affected: "<1.2.0 || >=2.0.0 <2.1.0",
            fix: Some(">=1.2.0 <2.0.0 || >=2.1.0"),
            ..ISSUE
        };
        let major = Issue {
            id: 2,
            affected: "<2.0.0",
            fix: Some(">=2.0.0"),
            ..ISSUE
        };
        assert_eq!(target(&[split, major]), (Some("2.1.0".into()), 0));
    }

    #[test]
    fn an_issue_without_a_fix_is_counted_and_never_hidden() {
        let open = Issue {
            id: 2,
            affected: "<=9.0.0",
            fix: None,
            ..ISSUE
        };
        assert_eq!(target(&[open]), (Some("after 9.0.0".into()), 0));
        let open = Issue {
            id: 2,
            affected: ">=0.5.0",
            fix: None,
            ..ISSUE
        };
        assert_eq!(target(&[open]), (None, 1));
        let open = Issue {
            id: 2,
            affected: "<=9.0.0",
            fix: None,
            ..ISSUE
        };
        assert_eq!(target(&[ISSUE, open]), (Some("1.2.0".into()), 1));
    }

    #[test]
    fn a_report_without_fixes_never_suggests_a_version_it_calls_affected() {
        let ranged = |id, affected| Issue {
            id,
            affected,
            fix: None,
            ..ISSUE
        };
        let known = [ranged(1, "<1.4.0"), ranged(2, "<=1.5.2")];
        assert_eq!(target(&known), (Some("after 1.5.2".into()), 0));
        let known = [ranged(1, "<1.5.3"), ranged(2, "<=1.5.2")];
        assert_eq!(target(&known), (Some("1.5.3".into()), 0));
        let known = [ranged(1, "<=1.5.2"), ranged(2, ">=1.5.0 <=2.1.0")];
        assert_eq!(target(&known), (Some("after 2.1.0".into()), 0));
    }

    #[test]
    fn a_range_can_suggest_a_version_and_says_so() {
        let ranged = |installed| Issue {
            installed,
            affected: ">=1.0.0 <2.0.0",
            fix: None,
            ..ISSUE
        };
        for (installed, is_major) in [(Some("1.0.0"), Some(true)), (None, None)] {
            let findings = [finding("left", &ranged(installed))];
            let step = plan(in_one_scope(&findings), &ProjectContext::default()).remove(0);
            let target = step.target.unwrap();
            assert_eq!(target.version.as_deref(), Some("2.0.0"));
            assert_eq!(target.source, TargetSource::OutsideAffectedRange);
            assert_eq!(target.is_major, is_major);
        }
        let findings = [finding("left", &ranged(Some("not-a-version")))];
        assert_eq!(
            plan(in_one_scope(&findings), &ProjectContext::default())[0]
                .target
                .as_ref()
                .unwrap()
                .is_major,
            None
        );
    }

    #[test]
    fn a_code_result_that_the_tool_calls_an_error_comes_before_a_warning() {
        let code = |rule: &str, level: &str| {
            let mut finding = finding(rule, &ISSUE);
            finding.category = Category::SourceSecurity;
            finding.severity = Severity::Unknown;
            finding.rule_id = SafeText::new(rule);
            finding.original_severity = Some(SafeText::new(level));
            finding
        };
        let findings = [code("a", "level warning"), code("b", "level error")];
        let steps = plan(in_one_scope(&findings), &ProjectContext::default());
        let subjects: Vec<_> = steps.iter().map(|step| step.subject.as_str()).collect();
        assert_eq!(subjects, ["b", "a"]);
        assert_eq!(steps[0].kind, StepKind::ReviewResult);
    }

    #[test]
    fn urgent_steps_come_first_and_development_packages_later() {
        let of = |severity, dependency_use| Issue {
            severity,
            dependency_use,
            ..ISSUE
        };
        let findings = [
            finding("tool", &of(Severity::Critical, DependencyUse::Development)),
            finding("low", &of(Severity::Low, DependencyUse::Runtime)),
            finding("high", &of(Severity::High, DependencyUse::Unknown)),
            finding(
                "%40a/worst",
                &of(Severity::Critical, DependencyUse::Runtime),
            ),
        ];
        let subjects = |context: &ProjectContext| -> Vec<_> {
            let steps = plan(in_one_scope(&findings), context).into_iter();
            steps.map(|step| (step.subject, step.exposed_at)).collect()
        };
        let hidden = |name: &str| (name.to_string(), None);
        assert_eq!(
            subjects(&ProjectContext::default()),
            ["@a/worst", "high", "tool", "low"].map(hidden)
        );
        let context = ProjectContext {
            exposed_servers: vec![ExposedServer {
                package: "tool".into(),
                place: "tool.config.js:4".into(),
            }],
            ..ProjectContext::default()
        };
        let open = ("tool".to_string(), Some("tool.config.js:4".to_string()));
        assert_eq!(
            subjects(&context),
            [open, hidden("@a/worst"), hidden("high"), hidden("low")]
        );
    }

    #[test]
    fn a_public_key_is_checked_last_and_never_called_a_secret() {
        let secret = |id| {
            let mut finding = finding("key", &Issue { id, ..ISSUE });
            finding.category = Category::Secrets;
            finding.severity = Severity::Unknown;
            finding.rule_id = SafeText::new("api-key");
            finding
        };
        let findings = [
            secret(1),
            secret(2),
            finding("left", &Issue { id: 3, ..ISSUE }),
        ];
        let context = ProjectContext {
            public_keys: vec![findings[0].id.clone()],
            ..ProjectContext::default()
        };
        let steps = plan(in_one_scope(&findings), &context);
        let shown: Vec<_> = steps
            .iter()
            .map(|step| (step.kind, step.findings.as_slice()))
            .collect();
        assert_eq!(
            shown,
            [
                (StepKind::UpdatePackage, &[findings[2].id.clone()][..]),
                (StepKind::RemoveSecret, &[findings[1].id.clone()]),
                (StepKind::CheckPublicKey, &[findings[0].id.clone()]),
            ]
        );
    }
}
