use std::collections::{BTreeMap, BTreeSet};

use semver::Version;
use serde::Deserialize;
use serde_json::Value;

use crate::{
    Error, Result,
    detect::{Gap, Issue, issue_of, rule_of},
    evidence::Warning,
    identity::{FindingIds, digest_text},
    import::{ImportContext, ParsedRun},
    input::{Limits, ReportBytes, TextBudget, parse_json},
    inventory::PackageSource,
    location::RelativePath,
    model::{
        Category, Completeness, Component, Finding, FindingKey, KeyStrength, Producer,
        Relationship, RunStatus, Severity, SeveritySource,
    },
    text::SafeText,
    tool_run::{Diagnostic, DiagnosticCode, ToolOutcome, ToolRun},
    yarn_lock::host_of,
};

pub const PRODUCER: &str = "OSV-Scanner";
pub const ADAPTER: &str = "osv_scanner/json/1";
pub const NPM: &str = "npm";

const GIT: &str = "GIT";
const SHAPE: Error = Error::InvalidRecord(
    "this is not the JSON printed by osv-scanner with --format json. Export the report again",
);
const BAD_RUN: Error = Error::InvalidRecord(
    "the run description needs schema_version 1, and can have tool_version, exit_code, lists_all_packages, ecosystems and diagnostics with a code and an ecosystem",
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunInfo {
    schema_version: u64,
    tool_version: Option<String>,
    exit_code: Option<i32>,
    lists_all_packages: Option<bool>,
    ecosystems: Option<BTreeSet<String>>,
    #[serde(default)]
    diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatedRun {
    pub tool_version: Option<String>,
    pub run: ToolRun,
}

pub fn read_run_info(bytes: &[u8]) -> Result<StatedRun> {
    const MAX_ITEMS: usize = 100;
    let info: RunInfo = serde_json::from_slice(bytes).map_err(|_| BAD_RUN)?;
    let is_name = |name: &str| {
        let is_plain = |b: u8| b.is_ascii_alphanumeric() || b" .:-_".contains(&b);
        !name.is_empty() && name.len() <= 64 && name.bytes().all(is_plain)
    };
    let mut names = info.ecosystems.iter().flatten();
    let mut others = info.diagnostics.iter().filter_map(|d| d.ecosystem.as_ref());
    let version = info.tool_version.as_ref();
    if info.schema_version != 1
        || info.diagnostics.len() > MAX_ITEMS
        || info.ecosystems.iter().flatten().count() > MAX_ITEMS
        || !names.all(|name| is_name(name))
        || !others.all(|name| is_name(name))
        || version.is_some_and(|version| !is_name(version))
    {
        return Err(BAD_RUN);
    }
    Ok(StatedRun {
        tool_version: info.tool_version,
        run: ToolRun {
            adapter: ADAPTER.into(),
            exit_code: info.exit_code,
            outcome: outcome_of(info.exit_code),
            lists_all_packages: info.lists_all_packages,
            ecosystems: info.ecosystems,
            diagnostics: info.diagnostics,
        },
    })
}

fn outcome_of(exit_code: Option<i32>) -> ToolOutcome {
    match exit_code {
        None => ToolOutcome::Unknown,
        Some(0) => ToolOutcome::NothingReported,
        Some(1) => ToolOutcome::FindingsReported,
        Some(128) => ToolOutcome::NoPackages,
        Some(127) => ToolOutcome::EndedWithError,
        Some(_) => ToolOutcome::Failed,
    }
}

struct Package<'a> {
    name: String,
    raw_name: &'a str,
    ecosystem: &'a str,
    version: Option<&'a str>,
    source: Option<PackageSource>,
    host: Option<String>,
}

fn is_address(text: &str) -> bool {
    text.contains("://") || text.starts_with("git@")
}

impl<'a> Package<'a> {
    fn read(package: &'a Value) -> Result<Self> {
        let text = |name: &str| package[name].as_str().filter(|text| !text.is_empty());
        let raw_name = text("name");
        let has_commit = text("commit").is_some();
        if raw_name.is_none() && !has_commit {
            return Err(SHAPE);
        }
        let raw_name = raw_name.unwrap_or("unknown");
        let version = text("version");
        let ecosystem = text("ecosystem").unwrap_or(if has_commit { GIT } else { "" });
        let address = [Some(raw_name), version]
            .into_iter()
            .flatten()
            .find(|text| is_address(text));
        let is_git = has_commit
            || ecosystem == GIT
            || address.is_some_and(|text| {
                let path = text.split(['?', '#']).next().unwrap_or_default();
                text.starts_with("git") || path.ends_with(".git")
            });
        let host = address.and_then(|text| {
            let place = text.split_once("://").map_or(text, |(_, place)| place);
            host_of(place.split(['/', '?', '#']).next()?)
        });
        let name = match is_address(raw_name) {
            true => {
                let path = raw_name.split(['?', '#']).next().unwrap_or_default();
                let last = path.trim_end_matches('/').rsplit(['/', ':']).next();
                last.unwrap_or_default().trim_end_matches(".git").to_owned()
            }
            false => raw_name.to_owned(),
        };
        let name = if name.is_empty() {
            "unknown".into()
        } else {
            name
        };
        Ok(Self {
            name,
            raw_name,
            ecosystem,
            version: version.filter(|version| !is_address(version)),
            source: match (is_git, address.is_some()) {
                (true, _) => Some(PackageSource::Git),
                (false, true) => Some(PackageSource::Url),
                (false, false) => None,
            },
            host,
        })
    }

    fn gap(&self, run: Option<&ToolRun>) -> Option<Gap> {
        let is_unread = |diagnostic: &Diagnostic| {
            let ecosystem = diagnostic.ecosystem.as_deref();
            ecosystem.is_none_or(|ecosystem| ecosystem == self.ecosystem)
        };
        let is_covered = |run: &ToolRun| {
            let stated = run.ecosystems.as_ref();
            stated.is_none_or(|stated| stated.contains(self.ecosystem))
        };
        if self.source.is_some() && self.ecosystem == NPM {
            return Some(Gap::OtherSource);
        }
        let run_gap = run.and_then(|run| {
            let is_missing = |diagnostic: &&Diagnostic| {
                diagnostic.code == DiagnosticCode::MissingCache && is_unread(diagnostic)
            };
            (!is_covered(run) || run.diagnostics.iter().any(|d| is_missing(&d)))
                .then_some(Gap::DataMissing)
        });
        run_gap.or(match self.version {
            None if self.source.is_none() => Some(Gap::VersionMissing),
            Some(version) if self.ecosystem == NPM && Version::parse(version).is_err() => {
                Some(Gap::VersionUnreadable)
            }
            _ => None,
        })
    }

    fn purl(&self) -> String {
        let kind = match self.ecosystem {
            NPM => "npm".to_owned(),
            GIT | "" => "generic".to_owned(),
            other => other.to_ascii_lowercase().replace([' ', ':'], "-"),
        };
        format!("pkg:{kind}/{}", self.name.replacen('@', "%40", 1))
    }
}

fn texts(value: &Value) -> BTreeSet<String> {
    let items = value.as_array().into_iter().flatten();
    items
        .filter_map(Value::as_str)
        .map(|text| SafeText::new(text).to_string())
        .collect()
}

fn issues(entry: &Value, package: &Package<'_>, budget: &mut TextBudget) -> Result<Vec<Issue>> {
    let records = match &entry["vulnerabilities"] {
        Value::Null => &[][..],
        found => found.as_array().ok_or(SHAPE)?,
    };
    let groups = match &entry["groups"] {
        Value::Null => &[][..],
        found => found.as_array().ok_or(SHAPE)?,
    };
    let mut left: BTreeMap<String, &Value> = BTreeMap::new();
    for record in records {
        let id = record["id"].as_str().ok_or(SHAPE)?;
        left.insert(SafeText::new(id).to_string(), record);
    }
    let mut found = Vec::new();
    for group in groups {
        let first = group["ids"][0].as_str().ok_or(SHAPE)?;
        let mut ids = texts(&group["ids"]);
        ids.extend(texts(&group["aliases"]));
        budget.spend(ids.iter().map(String::len).sum())?;
        let own: Vec<_> = ids.iter().filter_map(|id| left.remove(id)).collect();
        let parts = own.into_iter().filter_map(|record| {
            issue_of(record, package.ecosystem, package.raw_name, package.version)
        });
        let mut issue = Issue::joined(parts.collect()).unwrap_or_else(|| Issue::unknown(first));
        issue.rule = SafeText::new(first).to_string();
        issue.ids.append(&mut ids);
        let score = group["max_severity"].as_str().unwrap_or_default();
        let score = score.parse::<f64>().ok();
        let score = score.filter(|score| (0.1..=10.0).contains(score));
        if let Some(score) = score.filter(|_| issue.severity == Severity::Unknown) {
            issue.severity = Severity::from_score(score);
            issue.severity_label = Some(SafeText::new(&format!("CVSS {score:.1}")));
            issue.severity_source = Some(SeveritySource::Tool);
        }
        found.push(issue);
    }
    for record in left.into_values() {
        let issue = issue_of(record, package.ecosystem, package.raw_name, package.version);
        let mut issue = issue.ok_or(SHAPE)?;
        issue.rule = record["id"]
            .as_str()
            .map_or_else(|| rule_of(&issue.ids), |id| SafeText::new(id).to_string());
        found.push(issue);
    }
    Ok(found)
}

fn finding(issue: Issue, package: &Package<'_>, ids: &mut FindingIds) -> Result<Finding> {
    let component = package.purl();
    let key = FindingKey {
        value: digest_text([PRODUCER, &issue.rule, &component]),
        strength: KeyStrength::Strong,
    };
    let rule = SafeText::new(&issue.rule);
    let mut finding = Finding::new(ids.next(&key)?, key, rule, Category::Dependencies);
    finding.title = issue.title;
    finding.severity = issue.severity;
    finding.original_severity = issue.severity_label;
    finding.severity_source = issue.severity_source;
    finding.component = Some(SafeText::new(&component));
    finding.installed_version = package.version.map(SafeText::new);
    finding.affected_range = issue.affected_range;
    finding.reported_fixes = issue
        .fixed_in
        .iter()
        .map(|fix| SafeText::new(fix))
        .collect();
    finding.advisories = issue.ids.iter().map(|id| SafeText::new(id)).collect();
    finding.reference = issue.reference;
    Ok(finding)
}

struct Reader<'a> {
    context: &'a ImportContext<'a>,
    limits: &'a Limits,
    budget: TextBudget,
    ids: FindingIds,
    total: usize,
}

impl Reader<'_> {
    fn read_source(&mut self, source: Option<&Value>, is_only: bool) -> Result<ParsedRun> {
        let run = self.context.options.tool_run.as_ref();
        let path = source.and_then(|source| source["source"]["path"].as_str());
        let path = path.and_then(|p| RelativePath::from_report_uri(p, None, self.context.root));
        let packages = match source.map(|source| &source["packages"]) {
            None | Some(Value::Null) => &[][..],
            Some(found) => found.as_array().ok_or(SHAPE)?,
        };
        self.total += packages.len();
        self.limits.check_results(self.total)?;
        let mut findings = Vec::new();
        let mut components = Vec::new();
        for entry in packages {
            let package = Package::read(&entry["package"])?;
            for issue in issues(entry, &package, &mut self.budget)? {
                self.total += 1;
                self.limits.check_results(self.total)?;
                findings.push(finding(issue, &package, &mut self.ids)?);
            }
            self.budget.spend(package.raw_name.len())?;
            components.push(Component {
                reference: SafeText::new(path.as_ref().map_or("unknown file", |p| p.as_str())),
                name: SafeText::new(&package.name),
                version: package.version.map(SafeText::new),
                purl: Some(SafeText::new(&package.purl())),
                relationship: Relationship::Unknown,
                ecosystem: Some(SafeText::new(package.ecosystem)),
                source: package.source,
                source_host: package.host.clone(),
                gap: package.gap(run),
            });
        }
        let part = (!is_only).then(|| {
            let known = path.as_ref().map(|path| path.as_str().to_owned());
            known.unwrap_or_else(|| "unknown file".into())
        });
        Ok(summarize(part, findings, components, self.context))
    }
}

fn summarize(
    part: Option<String>,
    findings: Vec<Finding>,
    components: Vec<Component>,
    context: &ImportContext<'_>,
) -> ParsedRun {
    let run = context.options.tool_run.as_ref();
    let outcome = run.map_or(ToolOutcome::Unknown, |run| run.outcome);
    let gaps = components.iter().filter(|c| c.gap.is_some()).count() as u64;
    let lists_all = run.and_then(|run| run.lists_all_packages);
    let mut reasons = Vec::new();
    let mut is_partial = gaps > 0;
    if let Some(problem) = outcome.problem() {
        reasons.push(problem.to_owned());
        is_partial = true;
    }
    if run.is_none() {
        reasons.push(
            "The report does not say how OSV-Scanner ended. Add a run description with --run-info"
                .into(),
        );
    }
    if outcome == ToolOutcome::FindingsReported && findings.is_empty() && part.is_none() {
        reasons.push("OSV-Scanner ended as if it had findings, but the report has none".into());
        is_partial = true;
    }
    for diagnostic in run.iter().flat_map(|run| &run.diagnostics) {
        reasons.push(diagnostic.describe());
        is_partial = true;
    }
    if gaps > 0 {
        reasons.push(format!("Packages that this report does not settle: {gaps}"));
    }
    if lists_all != Some(true) {
        reasons.push("The report may list only packages with findings".into());
    }
    if run.is_some_and(|run| run.ecosystems.is_none()) {
        reasons.push("The ecosystems of the advisory data are not stated".into());
    }
    let is_failed = outcome == ToolOutcome::Failed;
    let checked = (lists_all == Some(true)).then(|| components.len() as u64 - gaps);
    ParsedRun {
        producer: Producer {
            name: SafeText::new(PRODUCER),
            version: None,
        },
        category: context.options.category.unwrap_or(Category::Dependencies),
        part,
        ruleset: Some(ADAPTER.into()),
        observed_at: None,
        revision: None,
        status: match is_failed {
            true => RunStatus::Failed,
            false => RunStatus::Complete,
        },
        checked,
        skipped: (gaps > 0).then_some(gaps),
        completeness: match is_partial || is_failed {
            true => Completeness::Partial,
            false => Completeness::Unknown,
        },
        reasons,
        findings,
        components,
        warnings: match (gaps, lists_all) {
            (0, Some(true)) => Vec::new(),
            (0, _) => vec![Warning::SkipCountUnknown],
            _ => Vec::new(),
        },
    }
}

pub(crate) fn parse(
    bytes: &ReportBytes,
    context: &ImportContext<'_>,
    limits: &Limits,
) -> Result<Vec<ParsedRun>> {
    let outcome = context.options.tool_run.as_ref();
    let outcome = outcome.map_or(ToolOutcome::Unknown, |run| run.outcome);
    if bytes.as_slice().trim_ascii().is_empty() && outcome.problem().is_some() {
        return Ok(vec![summarize(None, Vec::new(), Vec::new(), context)]);
    }
    let json = parse_json(bytes.as_slice(), limits)?;
    let report = json.as_object().ok_or(SHAPE)?;
    let sources = match report.get("results").ok_or(SHAPE)? {
        Value::Null => &[][..],
        found => found.as_array().ok_or(SHAPE)?,
    };
    let mut reader = Reader {
        context,
        limits,
        budget: TextBudget::new(limits),
        ids: FindingIds::default(),
        total: 0,
    };
    if sources.is_empty() {
        return Ok(vec![reader.read_source(None, true)?]);
    }
    let is_only = sources.len() == 1;
    let runs: Vec<_> = sources
        .iter()
        .map(|source| reader.read_source(Some(source), is_only))
        .collect::<Result<_>>()?;
    if outcome == ToolOutcome::NothingReported && runs.iter().any(|run| !run.findings.is_empty()) {
        return Err(Error::Conflict(
            "the run description says that OSV-Scanner found nothing, but the report has findings. Use the description of the same run",
        ));
    }
    Ok(runs)
}
