use crate::{AssessmentState, SavedCheck, SavedDetails};
use doctor_core::{
    Result,
    evidence::Evidence,
    model::{Category, Origin, ProjectId},
    policy::Policy,
    review::{Reason, next_action},
    saved::{Outcome, limits_of},
    store::Store,
};
use jiff::Timestamp;
use std::collections::BTreeSet;

const MAX_ROWS: usize = 50;

fn state_of(reasons: &[Reason]) -> AssessmentState {
    let is_age = |reason: &Reason| {
        matches!(
            reason,
            Reason::Stale | Reason::AdvisoryDataStale | Reason::AdvisoryDataUnknown
        )
    };
    if reasons.contains(&Reason::AdvisoryDataUnknown) {
        AssessmentState::UnknownAge
    } else if reasons.iter().any(is_age) {
        AssessmentState::Stale
    } else if reasons.is_empty() {
        AssessmentState::Fresh
    } else {
        AssessmentState::Incomplete
    }
}

fn details(
    store: &Store,
    project: &ProjectId,
    run: &Evidence,
    policy: &Policy,
    now: Timestamp,
) -> Result<Option<SavedDetails>> {
    let Some(saved) = store.assessment(project, &run.run().id)? else {
        return Ok(None);
    };
    let delays = saved.delays();
    let snapshot = saved.snapshot;
    let feed = store.feed(snapshot.source.as_str(), now, policy.max_age())?;
    Ok(Some(SavedDetails {
        run_id: saved.id.as_str().into(),
        assessed_at: saved.assessed_at,
        is_reassessment: saved.is_reassessment,
        revision: saved.revision.map(|revision| revision.id().into()),
        matcher: saved.matcher,
        parser: Some(saved.inventory.parser).filter(|parser| !parser.is_empty()),
        source: snapshot.source.to_string(),
        snapshot_id: snapshot.id.clone(),
        is_current_snapshot: feed
            .current
            .is_some_and(|current| current.id == snapshot.id),
        published_at: snapshot.published_at,
        acquired_at: snapshot.acquired_at,
        metadata: snapshot.metadata,
        is_complete_snapshot: snapshot.is_complete,
        age: snapshot
            .data()
            .age(now, Some(saved.assessed_at), policy.max_age()),
        delays,
        unresolved_total: saved.counts.incomplete.max(saved.counts.unresolved),
        counts: saved.counts,
        excluded: saved.excluded,
        unresolved: saved
            .rows
            .into_iter()
            .filter(Outcome::has_gap)
            .take(MAX_ROWS)
            .collect(),
        changed_inputs: saved.changed_inputs,
        transitions_total: saved.transitions.len(),
        transitions: saved.transitions.into_iter().take(MAX_ROWS).collect(),
        last_failed_refresh: feed.last_failure,
    }))
}

pub fn saved_checks(
    store: &Store,
    project: &ProjectId,
    runs: &[Evidence],
    policy: &Policy,
    now: Timestamp,
) -> Result<Vec<SavedCheck>> {
    let declared = store.scope_at(project, now)?;
    let units = declared.iter().flat_map(|scope| &scope.units);
    let mut enabled: BTreeSet<_> = units
        .filter(|unit| {
            unit.category == Category::Dependencies
                && unit.allows_assessment
                && unit.excluded.is_none()
        })
        .map(|unit| unit.scope.to_string())
        .collect();
    let mut checks = Vec::new();
    for run in runs.iter().filter(|run| run.run().origin == Origin::Doctor) {
        let scope = run.run().scope.to_string();
        let reasons = limits_of(run, now, policy);
        checks.push(SavedCheck {
            is_enabled: enabled.remove(&scope),
            scope,
            state: state_of(&reasons),
            next_actions: reasons.iter().copied().map(next_action).collect(),
            reasons,
            details: details(store, project, run, policy, now)?,
        });
    }
    checks.extend(enabled.into_iter().map(|scope| SavedCheck {
        scope,
        state: AssessmentState::Unavailable,
        is_enabled: true,
        reasons: vec![Reason::ExpectedUnitMissing],
        next_actions: vec!["Save an assessment of this scope with assess --save"],
        details: None,
    }));
    checks.sort_by(|a, b| a.scope.cmp(&b.scope));
    Ok(checks)
}
