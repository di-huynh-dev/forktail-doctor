use std::collections::{BTreeMap, HashMap, HashSet};

use super::{live::Live, saved::saved_checks};
use crate::{
    Changes, CountedReport, CoverageRow, CoverageState, Event, FindingRow, FindingStatus, Project,
    ProjectList, ProjectSummary, Report,
};
use doctor_core::{
    Error, Result,
    context::ProjectContext,
    crosscheck::review_keys,
    evidence::{Counts, Evidence},
    model::{
        Category, Decision, Disposition, Finding, FindingId, Origin, ProjectId, RunId, Severity,
    },
    plan::plan,
    policy::SECURITY_CATEGORIES,
    review::{Change, diff, open_findings},
    scan::{ScanCheck, ScanRecord, ScanState},
    schema::SCHEMA_VERSION,
    store::Store,
};
use jiff::Timestamp;

const MAX_RUNS: usize = 300;

#[derive(Default)]
struct Moment<'a> {
    runs: Vec<&'a Evidence>,
    scan: Option<&'a ScanRecord>,
}

#[derive(Default)]
struct Past {
    events: Vec<Event>,
    changes: HashMap<(RunId, FindingId), Change>,
    first_reported: HashMap<String, Timestamp>,
}

#[derive(Default)]
struct Earlier {
    runs: Vec<Evidence>,
    first_reported: HashMap<String, Timestamp>,
}

fn load_latest(store: &Store, project: &ProjectId) -> Result<Vec<Evidence>> {
    let ids = store.latest_runs(project)?;
    ids.iter().map(|id| store.load_run(project, id)).collect()
}

pub fn projects(store: &Store, now: Timestamp) -> Result<ProjectList> {
    let mut projects = Vec::new();
    for project in store.projects()? {
        let latest = load_latest(store, &project.id)?;
        let scans = store.scans(&project.id)?;
        let scan = scans.first();
        let live = Live::load(store, &project.id, &latest, scan, now)?;
        let superseded = superseded(store, &project.id, &latest, scan)?;
        let decisions = store.current_decisions(&project.id)?;
        let is_known = !latest.is_empty();
        let findings = || latest.iter().flat_map(Evidence::findings);
        let set_aside = || {
            let open = latest.iter().map(|run| open_findings(run, &decisions, now));
            findings().count() - open.map(|open| open.len()).sum::<usize>()
        };
        let run = latest.iter().map(|run| run.run().ordered_at()).max();
        projects.push(ProjectSummary {
            checked_at: run.max(scan.map(|scan| scan.scanned_at)),
            reported: is_known.then(|| Counts::from_findings(findings())),
            set_aside: is_known.then(set_aside),
            counted: latest.iter().map(CountedReport::of).collect(),
            coverage: coverage(&latest, scan, &superseded, now, &live),
            saved: saved_checks(store, &project.id, &latest, &live.policy, now)?,
            id: project.id.as_str().into(),
            name: project.name.to_string(),
        });
    }
    projects.sort_by_key(|p| std::cmp::Reverse(p.checked_at));
    Ok(ProjectList {
        schema_version: SCHEMA_VERSION,
        projects,
    })
}

fn slot(evidence: &Evidence) -> (&str, &str) {
    let run = evidence.run();
    (run.producer.name.as_str(), run.scope.as_str())
}

impl CountedReport {
    fn of(evidence: &Evidence) -> Self {
        let run = evidence.run();
        Self {
            run_id: run.id.as_str().into(),
            tool: run.producer.name.to_string(),
            scope: run.scope.to_string(),
            at: run.ordered_at(),
            state: ScanState::of(evidence),
        }
    }
}

fn look_back(runs: &[Evidence], scans: &[ScanRecord], earlier: &Earlier) -> Past {
    let mut moments: BTreeMap<Timestamp, Moment<'_>> = BTreeMap::new();
    for run in runs {
        moments
            .entry(run.run().ordered_at())
            .or_default()
            .runs
            .push(run);
    }
    for scan in scans {
        moments.entry(scan.scanned_at).or_default().scan = Some(scan);
    }
    let mut past = Past {
        first_reported: earlier.first_reported.clone(),
        ..Past::default()
    };
    let mut latest: BTreeMap<(&str, &str), &Evidence> =
        earlier.runs.iter().map(|run| (slot(run), run)).collect();
    let mut seen: HashSet<_> = earlier.first_reported.keys().cloned().collect();
    for (at, moment) in moments {
        let mut changes: Option<Changes> = None;
        for run in &moment.runs {
            if let Some(before) = latest.get(&slot(run)) {
                let changes = changes.get_or_insert_default();
                let found = diff(
                    std::slice::from_ref(*before),
                    std::slice::from_ref(*run),
                    &seen,
                );
                for changed in found.findings {
                    match changed.change {
                        Change::New => changes.new += 1,
                        Change::Reopened => changes.reopened += 1,
                        Change::Worsened | Change::Persistent => changes.still_reported += 1,
                        Change::AbsentFromComparable => {
                            changes.absent_in_comparable += 1;
                            changes.resolved += 1;
                        }
                        Change::NoLongerMatched => {
                            changes.no_longer_reported += 1;
                            changes.data_changed += 1;
                        }
                        _ => changes.no_longer_reported += 1,
                    }
                    if changed.run_id == run.run().id {
                        past.changes
                            .insert((changed.run_id, changed.finding.id), changed.change);
                    }
                }
            }
        }
        for run in &moment.runs {
            for finding in run.findings() {
                seen.insert(finding.key.value.clone());
                past.first_reported
                    .entry(finding.key.value.clone())
                    .or_insert(at);
            }
            latest.insert(slot(run), run);
        }
        let revision = moment
            .scan
            .and_then(|scan| scan.revision.as_ref())
            .or_else(|| {
                moment
                    .runs
                    .iter()
                    .find_map(|run| run.run().revision.as_ref())
            });
        let tools: Vec<_> = moment
            .runs
            .iter()
            .map(|run| run.run().producer.name.to_string())
            .collect();
        let gaps = moment.scan.map(|scan| {
            let is_gap = |check: &&ScanCheck| {
                matches!(check.state, ScanState::NotScanned | ScanState::Failed)
            };
            scan.checks.iter().filter(is_gap).count()
        });
        past.events.push(Event {
            at,
            is_scan: moment.scan.is_some()
                || moment
                    .runs
                    .iter()
                    .any(|run| run.run().origin == Origin::Provider),
            revision: revision.map(|r| r.id().into()),
            tools,
            gaps,
            changes,
            reported: Counts::from_findings(latest.values().flat_map(|run| run.findings())),
            counted: latest.values().map(|run| CountedReport::of(run)).collect(),
        });
    }
    past.events.reverse();
    past
}

fn row(
    check: &ScanCheck,
    at: Timestamp,
    origin: Origin,
    now: Timestamp,
    evidence: Option<&Evidence>,
    live: &Live,
) -> CoverageRow {
    let run = evidence.map(Evidence::run);
    let data = run.and_then(|r| r.data.as_ref());
    let age =
        data.map(|d| d.freshness(now, run.and_then(|r| r.observed_at), live.policy.max_age()));
    let gaps: Vec<_> = run
        .into_iter()
        .flat_map(|r| doctor_core::review::dependency_gaps(r, now, &live.policy))
        .flatten()
        .collect();
    let state = if check.state == ScanState::Checked && !gaps.is_empty() {
        ScanState::Incomplete
    } else {
        check.state
    };
    CoverageRow {
        run_id: run.map(|run| run.id.as_str().into()),
        category: check.category,
        tool: check.tool.clone(),
        scope: Some(check.scope.clone()),
        state: CoverageState::Scan(state),
        data: data.cloned(),
        data_freshness: age,
        next_actions: gaps
            .iter()
            .copied()
            .map(doctor_core::review::next_action)
            .collect(),
        data_gaps: gaps,
        detail: check.detail.clone(),
        checked: check.checked,
        skipped: check.skipped,
        at: Some(at),
        is_old: now.duration_since(at) > live.policy.max_age(),
        origin: Some(origin),
        scope_state: None,
        scope_note: None,
        scope_reasons: Vec::new(),
    }
}

impl CoverageRow {
    pub(super) fn missing(category: Category, scope: Option<&str>, detail: &str) -> Self {
        Self {
            run_id: None,
            category,
            scope: scope.map(str::to_owned),
            state: CoverageState::Scan(ScanState::NotScanned),
            detail: Some(detail.into()),
            tool: None,
            data: None,
            data_freshness: None,
            data_gaps: Vec::new(),
            next_actions: Vec::new(),
            checked: None,
            skipped: None,
            at: None,
            is_old: false,
            origin: None,
            scope_state: None,
            scope_note: None,
            scope_reasons: Vec::new(),
        }
    }
}

fn check_of(run: &Evidence) -> Option<ScanCheck> {
    let coverage = run.coverage().first()?;
    let state = ScanState::of(run);
    let reasons: Vec<_> = coverage.reasons.iter().map(ToString::to_string).collect();
    Some(ScanCheck {
        category: coverage.category,
        tool: Some(run.run().producer.name.to_string()),
        scope: run.run().scope.to_string(),
        state,
        detail: (state != ScanState::Checked && !reasons.is_empty()).then(|| reasons.join(". ")),
        checked: coverage.checked,
        skipped: coverage.skipped,
        run_id: None,
    })
}

fn is_about(run: &Evidence, category: Category) -> bool {
    run.coverage().iter().any(|row| row.category == category)
        || run.findings().iter().any(|f| f.category == category)
}

fn superseded(
    store: &Store,
    project: &ProjectId,
    latest: &[Evidence],
    scan: Option<&ScanRecord>,
) -> Result<HashSet<RunId>> {
    let mut found = HashSet::new();
    let checks = scan.iter().flat_map(|scan| &scan.checks);
    for id in checks.filter_map(|check| check.run_id.as_ref()) {
        if latest.iter().any(|run| run.run().id == *id) {
            continue;
        }
        match store.load_run(project, id) {
            Ok(_) => found.insert(id.clone()),
            Err(Error::NotFound(_)) => continue,
            Err(error) => return Err(error),
        };
    }
    Ok(found)
}

fn coverage(
    runs: &[Evidence],
    scan: Option<&ScanRecord>,
    superseded: &HashSet<RunId>,
    now: Timestamp,
    live: &Live,
) -> Vec<CoverageRow> {
    let mut rows = Vec::new();
    let mut listed = HashSet::new();
    for (scan, check) in scan
        .iter()
        .flat_map(|scan| scan.checks.iter().map(move |c| (scan, c)))
    {
        if check
            .run_id
            .as_ref()
            .is_some_and(|id| superseded.contains(id))
        {
            continue;
        }
        listed.extend(check.run_id.as_ref());
        let is_unsupported = check.tool.is_none()
            && matches!(
                check.category,
                Category::Container | Category::Infrastructure
            );
        if !(is_unsupported && runs.iter().any(|run| is_about(run, check.category))) {
            rows.push(row(
                check,
                scan.scanned_at,
                Origin::Provider,
                now,
                check
                    .run_id
                    .as_ref()
                    .and_then(|id| runs.iter().find(|r| &r.run().id == id)),
                live,
            ));
        }
    }
    for run in runs.iter().filter(|run| !listed.contains(&run.run().id)) {
        if let Some(check) = check_of(run) {
            let at = run.run().ordered_at();
            rows.push(row(&check, at, run.run().origin, now, Some(run), live));
        }
    }
    live.add_declared_parts(&mut rows);
    for category in SECURITY_CATEGORIES {
        if !rows.iter().any(|row| row.category == category) {
            rows.push(CoverageRow::missing(
                category,
                None,
                "There is no report for this area",
            ));
        }
    }
    rows.sort_by_key(|row| place(row.category));
    rows
}

fn place(category: Category) -> usize {
    [
        Category::Dependencies,
        Category::SourceSecurity,
        Category::Secrets,
        Category::Infrastructure,
        Category::Container,
        Category::CodeQuality,
        Category::Unknown,
    ]
    .iter()
    .position(|known| *known == category)
    .unwrap_or(usize::MAX)
}

fn status(finding: &Finding, is_open: bool, decision: Option<&Decision>) -> FindingStatus {
    if !is_open && finding.suppressed_by_tool {
        return FindingStatus::IgnoredByTool;
    }
    FindingStatus::Decision(match decision.map(|decision| decision.disposition) {
        Some(Disposition::Acknowledged) => Disposition::Acknowledged,
        Some(Disposition::VerifiedFixed) => Disposition::Open,
        Some(disposition) if !is_open => disposition,
        _ => Disposition::Open,
    })
}

fn describe(
    run: &Evidence,
    finding: &Finding,
    past: &Past,
    decision: Option<&Decision>,
    is_open: bool,
) -> FindingRow {
    let change = past
        .changes
        .get(&(run.run().id.clone(), finding.id.clone()));
    let component = finding.component.as_ref().map(|component| {
        let name = component.as_str();
        let name = name.strip_prefix("pkg:npm/").unwrap_or(name);
        name.replacen("%40", "@", 1)
    });
    FindingRow {
        id: finding.id.clone(),
        review_key: finding.id.as_str().into(),
        category: finding.category,
        tool: run.run().producer.name.to_string(),
        scope: run.run().scope.to_string(),
        severity: finding.severity,
        reported_level: finding.original_severity.as_ref().map(ToString::to_string),
        severity_source: run.severity_source(finding),
        rule: finding.rule_id.to_string(),
        title: finding.title.to_string(),
        package: component,
        installed: finding.installed_version.as_ref().map(ToString::to_string),
        affected: finding.affected_range.as_ref().map(ToString::to_string),
        fixes: finding
            .reported_fixes
            .iter()
            .map(ToString::to_string)
            .collect(),
        fix: run.fix_state(finding),
        advisories: finding.advisories.iter().map(ToString::to_string).collect(),
        usage: finding.dependency_use,
        brought_in_by: finding.brought_in_by.as_ref().map(ToString::to_string),
        place: finding
            .location
            .as_ref()
            .map(|location| match location.line {
                Some(line) => format!("{}:{line}", location.path.as_str()),
                None => location.path.as_str().to_string(),
            }),
        reference: finding.reference.as_ref().map(|url| url.as_str().into()),
        is_open,
        status: status(finding, is_open, decision),
        marked_fixed_at: decision
            .filter(|decision| decision.disposition == Disposition::VerifiedFixed)
            .map(|decision| decision.created_at),
        reason: decision.map(|decision| decision.rationale.to_string()),
        expires_at: decision.and_then(|decision| decision.expires_at),
        change: change.copied(),
        first_reported: past.first_reported.get(&finding.key.value).copied(),
    }
}

fn context_of(latest: &[Evidence], scans: &[ScanRecord]) -> ProjectContext {
    let mut context = ProjectContext::default();
    if let Some(scan) = scans.first() {
        context.exposed_servers = scan.context.exposed_servers.clone();
    }
    for run in latest {
        let id = Some(&run.run().id);
        let made = |scan: &&ScanRecord| scan.checks.iter().any(|check| check.run_id.as_ref() == id);
        let Some(scan) = scans.iter().find(made) else {
            continue;
        };
        let ids = run.findings().iter().map(|finding| &finding.id);
        let public = ids.filter(|id| scan.context.public_keys.contains(id));
        context.public_keys.extend(public.cloned());
    }
    context
}

pub fn project(store: &Store, id: &str, now: Timestamp) -> Result<Report> {
    let project = store
        .projects()?
        .into_iter()
        .find(|project| project.id.as_str() == id)
        .ok_or(Error::NotFound("There are no results for this project yet"))?;
    let scans = store.scans(&project.id)?;
    let latest = load_latest(store, &project.id)?;
    let history = store.history(&project.id)?;
    let mut runs = Vec::new();
    for summary in history.iter().take(MAX_RUNS) {
        runs.push(store.load_run(&project.id, &summary.run.id)?);
    }
    runs.reverse();
    let oldest = runs.first().map(|run| run.run().ordered_at());
    let is_shortened = history.len() > MAX_RUNS;
    let shown: Vec<_> = scans
        .iter()
        .filter(|scan| !is_shortened || Some(scan.scanned_at) >= oldest)
        .cloned()
        .collect();
    let mut earlier = Earlier::default();
    if is_shortened {
        let mut slots = HashSet::new();
        for summary in &history[MAX_RUNS..] {
            if slots.insert((
                summary.run.producer.name.as_str(),
                summary.run.scope.as_str(),
            )) {
                let run = store.load_run(&project.id, &summary.run.id)?;
                earlier.runs.push(run);
            }
        }
        if let Some(oldest) = oldest {
            earlier.first_reported = store.first_reported_before(&project.id, oldest)?;
        }
    }
    let past = look_back(&runs, &shown, &earlier);
    let decisions = store.current_decisions(&project.id)?;
    let mut scoped = Vec::new();
    let mut findings = Vec::new();
    for run in &latest {
        let is_counted = open_findings(run, &decisions, now);
        let counted: HashSet<_> = is_counted.iter().map(|finding| &finding.id).collect();
        for finding in run.findings() {
            let decision = decisions
                .get(&finding.key.value)
                .filter(|decision| decision.expires_at.is_none_or(|expiry| expiry > now));
            let is_open = counted.contains(&finding.id);
            findings.push((
                finding.severity,
                place(finding.category),
                describe(run, finding, &past, decision, is_open),
            ));
        }
        let scope = run.run().scope.as_str();
        scoped.extend(is_counted.iter().map(|finding| (scope, *finding)));
    }
    let shown = latest
        .iter()
        .flat_map(|run| run.findings().iter().map(move |finding| (run, finding)));
    for ((_, _, row), key) in findings.iter_mut().zip(review_keys(shown)) {
        row.review_key = key;
    }
    findings.sort_by_key(|(severity, place, _)| (*severity, *place));
    let mut problems: HashMap<&str, Option<(Category, Severity)>> = HashMap::new();
    for (severity, _, row) in &findings {
        let known = problems.entry(&row.review_key).or_default();
        if row.is_open && known.is_none() {
            *known = Some((row.category, *severity));
        }
    }
    let set_aside = problems.values().filter(|open| open.is_none()).count();
    let open: Vec<_> = problems.into_values().flatten().collect();
    let count = |category: Option<Category>| {
        let open = open
            .iter()
            .filter(|(own, _)| category.is_none_or(|c| c == *own));
        Counts::from_severities(open.map(|(_, severity)| *severity))
    };
    let mut categories = SECURITY_CATEGORIES.to_vec();
    categories.extend(
        [Category::CodeQuality, Category::Unknown]
            .into_iter()
            .filter(|category| latest.iter().any(|run| is_about(run, *category))),
    );
    let mut summary: BTreeMap<_, Option<Counts>> = categories
        .into_iter()
        .map(|category| {
            let is_known = latest.iter().any(|run| is_about(run, category));
            (
                category.name().to_owned(),
                is_known.then(|| count(Some(category))),
            )
        })
        .collect();
    summary.insert("total".into(), Some(count(None)));
    let newest_run = history.first().map(|summary| summary.run.ordered_at());
    let newest_scan = scans.first();
    let live = Live::load(store, &project.id, &latest, newest_scan, now)?;
    let superseded = superseded(store, &project.id, &latest, newest_scan)?;
    Ok(Report {
        schema_version: SCHEMA_VERSION,
        project: Project {
            id: project.id.as_str().into(),
            name: project.name.to_string(),
        },
        checked_at: newest_run.max(newest_scan.map(|scan| scan.scanned_at)),
        revision: newest_scan
            .and_then(|scan| scan.revision.as_ref())
            .map(|r| r.id().into()),
        has_uncommitted_changes: newest_scan.and_then(|scan| scan.has_changes),
        summary,
        set_aside,
        counted: latest.iter().map(CountedReport::of).collect(),
        steps: plan(scoped, &context_of(&latest, &scans)),
        coverage: coverage(&latest, newest_scan, &superseded, now, &live),
        saved: saved_checks(store, &project.id, &latest, &live.policy, now)?,
        crosschecks: store.crosschecks(&project.id, &latest)?,
        monitoring: store.monitoring(&project.id, now, live.policy.max_age())?,
        assessment: live.assessment,
        coverage_policy: live.policy,
        gate: live.gate,
        history: past.events,
        history_is_shortened: is_shortened,
        findings: findings
            .into_iter()
            .map(|(_, _, finding)| finding)
            .collect(),
    })
}
