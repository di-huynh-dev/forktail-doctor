use crate::{CoverageRow, CoverageState, Gate};
use doctor_core::scan::ScanState;
use doctor_core::{
    Result,
    assessment::{Assessment, CoverageInput, UnitState, assess},
    evidence::Evidence,
    model::{ProjectId, Revision},
    policy::{Policy, PolicyRecord},
    review::{Reason, next_action},
    scan::ScanRecord,
    store::Store,
};
use jiff::Timestamp;
use std::collections::HashSet;

pub(super) struct Live {
    pub assessment: Assessment,
    pub policy: Policy,
    pub gate: Option<Gate>,
}

impl Live {
    pub fn load(
        store: &Store,
        project: &ProjectId,
        runs: &[Evidence],
        scan: Option<&ScanRecord>,
        now: Timestamp,
    ) -> Result<Self> {
        let scope = store.scope_at(project, now)?;
        let ids: HashSet<_> = runs.iter().map(|r| &r.run().id).collect();
        let last = store.last_evaluation(project)?.filter(|g| {
            g.evaluated_at <= now
                && scan.is_none_or(|s| s.scanned_at <= g.evaluated_at)
                && g.evidence.len() == ids.len()
                && g.evidence.iter().all(|id| ids.contains(id))
                && g.assessment
                    .as_ref()
                    .is_some_and(|a| a.scope.as_ref() == scope.as_ref().map(|s| &s.id))
                && matches!(&g.policy, Some(PolicyRecord::Effective(p)) if p.is_supported())
        });
        let policy = match last.as_ref().and_then(|g| g.policy.as_ref()) {
            Some(PolicyRecord::Effective(p)) => p.clone(),
            _ => Policy::named(Policy::DEFAULT).expect("the default policy is built in"),
        };
        let newest = runs
            .iter()
            .filter(|e| e.run().revision.is_some())
            .max_by_key(|e| e.run().ordered_at());
        let latest_revision = match scan {
            Some(scan)
                if scan.revision.is_some()
                    && newest.is_none_or(|r| r.run().ordered_at() <= scan.scanned_at) =>
            {
                scan.revision.as_ref()
            }
            _ => newest.and_then(|r| r.run().revision.as_ref()),
        };
        let expected = last
            .as_ref()
            .map(|g| g.expected_revision.as_str())
            .or_else(|| latest_revision.map(Revision::id));
        let keys = store
            .trusted_keys(project)?
            .into_iter()
            .map(|key| key.id)
            .collect();
        let input = CoverageInput {
            head: runs,
            expected,
            trusted_keys: &keys,
            now,
        };
        let assessment = assess(scope.as_ref(), &input, &policy);
        let gate = last.map(|g| Gate {
            verdict: g.verdict,
            evaluated_at: g.evaluated_at,
            revision: g.expected_revision,
        });
        Ok(Self {
            assessment,
            policy,
            gate,
        })
    }

    pub fn add_declared_parts(&self, rows: &mut Vec<CoverageRow>) {
        for unit in &self.assessment.units {
            let scope = unit.scope.as_str();
            let same = |row: &CoverageRow| {
                row.category == unit.category && row.scope.as_deref() == Some(scope)
            };
            let note = unit.note.as_ref().map(ToString::to_string);
            match unit.state {
                UnitState::Excluded | UnitState::NotEvaluated => {
                    let state = if unit.state == UnitState::Excluded {
                        CoverageState::Excluded
                    } else {
                        CoverageState::NotEvaluated
                    };
                    let note = note.unwrap_or_else(|| "Outside this policy".into());
                    if rows.iter().any(same) {
                        for row in rows.iter_mut().filter(|r| same(r)) {
                            row.scope_state = Some(state);
                            row.scope_note = Some(note.clone());
                        }
                    } else {
                        let mut row = CoverageRow::missing(unit.category, Some(scope), &note);
                        row.state = state;
                        rows.push(row);
                    }
                }
                UnitState::Missing if !rows.iter().any(same) => {
                    rows.push(CoverageRow::missing(
                        unit.category,
                        Some(scope),
                        next_action(Reason::ExpectedUnitMissing),
                    ));
                }
                _ if unit.state != UnitState::Completed || !unit.reasons.is_empty() => {
                    for row in rows.iter_mut().filter(|r| same(r)) {
                        if row.state == CoverageState::Scan(ScanState::Checked) {
                            row.state = CoverageState::Scan(ScanState::Incomplete);
                        }
                        row.scope_reasons = unit.reasons.clone();
                        row.scope_note = note.clone();
                    }
                }
                _ => {}
            }
        }
    }
}
