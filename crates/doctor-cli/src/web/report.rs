use std::collections::{BTreeMap, HashMap, HashSet};

use super::live::Live;
use doctor_core::{
    Error, Result,
    context::ProjectContext,
    evidence::{Counts, Evidence},
    model::{Category, Decision, Disposition, Finding, FindingId, Origin, Revision, RunId},
    plan::plan,
    policy::SECURITY_CATEGORIES,
    review::{Change, diff, open_findings},
    scan::{ScanCheck, ScanRecord, ScanState},
    schema::SCHEMA_VERSION,
    store::Store,
};
use jiff::Timestamp;
use serde::Serialize;
use serde_json::{Value, json};

use crate::scan::count;

const MAX_RUNS: usize = 300;

#[derive(Default, Serialize)]
struct Changes {
    new: usize,
    reopened: usize,
    still_reported: usize,
    resolved: usize,
    no_longer_reported: usize,
}

#[derive(Default)]
struct Moment<'a> {
    runs: Vec<&'a Evidence>,
    scan: Option<&'a ScanRecord>,
}

#[derive(Default)]
struct Past {
    events: Vec<Value>,
    changes: HashMap<(RunId, FindingId), Change>,
    first_reported: HashMap<String, Timestamp>,
}

pub fn projects(store: &Store) -> Result<Value> {
    let mut projects = Vec::new();
    for project in store.projects()? {
        let runs = store.history(&project.id)?;
        let run = runs.first().map(|summary| summary.run.ordered_at());
        let scan = store
            .scans(&project.id)?
            .first()
            .map(|scan| scan.scanned_at);
        projects.push((run.max(scan), project));
    }
    projects.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    let projects: Vec<_> = projects
        .into_iter()
        .map(|(at, project)| json!({"id": project.id, "name": project.name.as_str(), "checked_at": at}))
        .collect();
    Ok(json!({"schema_version": SCHEMA_VERSION, "projects": projects}))
}

fn slot(evidence: &Evidence) -> (&str, &str) {
    let run = evidence.run();
    (run.producer.name.as_str(), run.scope.as_str())
}

fn look_back(runs: &[Evidence], scans: &[ScanRecord]) -> Past {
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
    let mut past = Past::default();
    let mut latest: BTreeMap<(&str, &str), &Evidence> = BTreeMap::new();
    let mut seen = HashSet::new();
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
                        Change::AbsentFromComparable => changes.resolved += 1,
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
            .map(|run| run.run().producer.name.as_str())
            .collect();
        let gaps = moment.scan.map(|scan| {
            let is_gap = |check: &&ScanCheck| {
                matches!(check.state, ScanState::NotScanned | ScanState::Failed)
            };
            scan.checks.iter().filter(is_gap).count()
        });
        past.events.push(json!({
            "at": at,
            "is_scan": moment.scan.is_some()
                || moment.runs.iter().any(|run| run.run().origin == Origin::Provider),
            "revision": revision.map(Revision::id),
            "tools": tools,
            "gaps": gaps,
            "changes": changes,
            "reported": count(latest.values().flat_map(|run| run.findings())),
        }));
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
) -> Value {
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
    json!({
        "category": check.category,
        "tool": check.tool,
        "scope": check.scope,
        "state": state,
        "data":data,
        "data_freshness":age,
        "data_gaps":gaps,
        "next_actions":gaps.iter().copied().map(doctor_core::review::next_action).collect::<Vec<_>>(),
        "detail": check.detail,
        "checked": check.checked,
        "skipped": check.skipped,
        "at": at,
        "is_old": now.duration_since(at) > live.policy.max_age(),
        "origin": origin,
    })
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

fn coverage(
    runs: &[Evidence],
    scan: Option<&ScanRecord>,
    now: Timestamp,
    live: &Live,
) -> Vec<Value> {
    let mut rows = Vec::new();
    let mut listed = HashSet::new();
    for (scan, check) in scan
        .iter()
        .flat_map(|scan| scan.checks.iter().map(move |c| (scan, c)))
    {
        listed.extend(check.run_id.as_ref());
        let is_unsupported = check.tool.is_none()
            && matches!(
                check.category,
                Category::Container | Category::Infrastructure
            );
        if !(is_unsupported && runs.iter().any(|run| is_about(run, check.category))) {
            rows.push((
                check.category,
                row(
                    check,
                    scan.scanned_at,
                    Origin::Provider,
                    now,
                    check
                        .run_id
                        .as_ref()
                        .and_then(|id| runs.iter().find(|r| &r.run().id == id)),
                    live,
                ),
            ));
        }
    }
    for run in runs.iter().filter(|run| !listed.contains(&run.run().id)) {
        if let Some(check) = check_of(run) {
            let at = run.run().ordered_at();
            rows.push((
                check.category,
                row(&check, at, run.run().origin, now, Some(run), live),
            ));
        }
    }
    live.add_declared_parts(&mut rows);
    for category in SECURITY_CATEGORIES {
        if rows.iter().any(|(known, _)| *known == category) {
            continue;
        }
        rows.push((
            category,
            json!({
                "category": category,
                "tool": null,
                "scope": null,
                "state": ScanState::NotScanned,
                "detail": "There is no report for this area",
            }),
        ));
    }
    rows.sort_by_key(|(category, _)| place(*category));
    rows.into_iter().map(|(_, row)| row).collect()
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

fn status(finding: &Finding, is_open: bool, decision: Option<&Decision>) -> Value {
    match decision.map(|decision| decision.disposition) {
        _ if !is_open && finding.suppressed_by_tool => json!("ignored_by_tool"),
        Some(disposition @ (Disposition::Acknowledged | Disposition::VerifiedFixed)) => {
            json!(disposition)
        }
        Some(disposition) if !is_open => json!(disposition),
        _ => json!(Disposition::Open),
    }
}

fn describe(
    run: &Evidence,
    finding: &Finding,
    past: &Past,
    decision: Option<&Decision>,
    is_open: bool,
) -> Value {
    let change = past
        .changes
        .get(&(run.run().id.clone(), finding.id.clone()));
    let component = finding.component.as_ref().map(|component| {
        let name = component.as_str();
        let name = name.strip_prefix("pkg:npm/").unwrap_or(name);
        name.replacen("%40", "@", 1)
    });
    json!({
        "id": finding.id,
        "category": finding.category,
        "tool": run.run().producer.name.as_str(),
        "scope": run.run().scope.as_str(),
        "severity": finding.severity,
        "reported_level": finding.original_severity.as_ref().map(|level| level.as_str()),
        "rule": finding.rule_id.as_str(),
        "title": finding.title.as_str(),
        "package": component,
        "installed": finding.installed_version.as_ref().map(|version| version.as_str()),
        "affected": finding.affected_range.as_ref().map(|range| range.as_str()),
        "fixes": finding.reported_fixes.iter().map(|fix| fix.as_str()).collect::<Vec<_>>(),
        "advisories": finding.advisories.iter().map(|id| id.as_str()).collect::<Vec<_>>(),
        "use": finding.dependency_use,
        "brought_in_by": finding.brought_in_by.as_ref().map(|root| root.as_str()),
        "place": finding.location.as_ref().map(|location| match location.line {
            Some(line) => format!("{}:{line}", location.path.as_str()),
            None => location.path.as_str().to_string(),
        }),
        "reference": finding.reference.as_ref().map(|url| url.as_str()),
        "status": status(finding, is_open, decision),
        "reason": decision.map(|decision| decision.rationale.as_str()),
        "expires_at": decision.and_then(|decision| decision.expires_at),
        "change": change,
        "first_reported": past.first_reported.get(&finding.key.value),
    })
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

pub fn project(store: &Store, id: &str, now: Timestamp) -> Result<Value> {
    let project = store
        .projects()?
        .into_iter()
        .find(|project| project.id.as_str() == id)
        .ok_or(Error::NotFound("There are no results for this project yet"))?;
    let scans = store.scans(&project.id)?;
    let latest_ids = store.latest_runs(&project.id)?;
    let history = store.history(&project.id)?;
    let mut runs = Vec::new();
    for summary in history.iter().take(MAX_RUNS) {
        runs.push(store.load_run(&project.id, &summary.run.id)?);
    }
    runs.reverse();
    let mut latest = Vec::new();
    for id in &latest_ids {
        latest.push(store.load_run(&project.id, id)?);
    }
    let oldest = runs.first().map(|run| run.run().ordered_at());
    let is_shortened = history.len() > MAX_RUNS;
    let shown: Vec<_> = scans
        .iter()
        .filter(|scan| !is_shortened || Some(scan.scanned_at) >= oldest)
        .cloned()
        .collect();
    let past = look_back(&runs, &shown);
    let decisions = store.current_decisions(&project.id)?;
    let mut open = Vec::new();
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
        open.extend(is_counted);
    }
    findings.sort_by_key(|(severity, place, _)| (*severity, *place));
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
            let of_category = open.iter().copied().filter(|f| f.category == category);
            (category.name(), is_known.then(|| count(of_category)))
        })
        .collect();
    summary.insert("total", Some(count(open.iter().copied())));
    let newest_run = history.first().map(|summary| summary.run.ordered_at());
    let newest_scan = scans.first();
    let live = Live::load(store, &project.id, &latest, newest_scan, now)?;
    Ok(json!({
        "schema_version": SCHEMA_VERSION,
        "project": {"id": project.id, "name": project.name.as_str()},
        "checked_at": newest_run.max(newest_scan.map(|scan| scan.scanned_at)),
        "revision": newest_scan.and_then(|scan| scan.revision.as_ref()).map(Revision::id),
        "has_uncommitted_changes": newest_scan.and_then(|scan| scan.has_changes),
        "summary": summary,
        "set_aside": findings.len() - open.len(),
        "steps": plan(open.iter().copied(), &context_of(&latest, &scans)),
        "coverage": coverage(&latest, newest_scan, now,&live),
        "assessment":live.assessment,
        "coverage_policy":live.policy,
        "gate":live.gate,
        "history": past.events,
        "history_is_shortened": is_shortened,
        "findings": findings.into_iter().map(|(_, _, finding)| finding).collect::<Vec<_>>(),
    }))
}
