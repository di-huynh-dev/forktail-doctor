use std::{
    collections::BTreeMap,
    fmt::Write,
    io::{self, BufRead, IsTerminal},
    sync::atomic::AtomicBool,
    time::Duration,
};

use doctor_core::{
    evidence::{Counts, Evidence},
    model::{Category, DependencyUse, Revision, Severity},
    plan::{Step, StepKind, TargetSource, plan},
    review::{Change, diff, open_findings},
    scan::{ScanCheck as Check, ScanState as State},
    schema::SCHEMA_VERSION,
};
use doctor_scan::{DEFAULT_TIMEOUT, Offer, Options, SCANNED, Scan, Watch};
use serde::Serialize;
use serde_json::json;

use crate::{
    args::Args,
    desk::Desk,
    evidence::{describe_counts, label, wants_json},
    output::{Failure, Outcome},
};

const SHOWN_STEPS: usize = 10;
const SHOWN_PLACES: usize = 3;
const NO_PACKAGES_NOTE: &str =
    "Dependencies were not scanned, so known issues in your packages are missing from this result.";
const LIMITS_NOTE: &str = "This does not show that the project is free of problems.";

#[derive(Default, Serialize)]
struct Changes {
    new: usize,
    still_reported: usize,
    absent_in_comparable: usize,
    resolved: usize,
    no_longer_reported: usize,
}

fn ask(offers: &[Offer], mut input: impl BufRead, mut output: impl io::Write) -> bool {
    let mut question = String::from("Some checks need the internet:\n");
    for offer in offers {
        let _ = writeln!(question, "  {offer}");
    }
    question.push_str("Your source is not sent. Allow this for this scan? [y/N] ");
    let mut answer = String::new();
    let is_asked = output.write_all(question.as_bytes()).is_ok() && output.flush().is_ok();
    is_asked
        && input.read_line(&mut answer).is_ok()
        && matches!(answer.trim().to_lowercase().as_str(), "y" | "yes")
}

fn is_seen_by_a_person() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal() && io::stderr().is_terminal()
}

fn is_same_check(one: &Evidence, other: &Evidence) -> bool {
    let (one, other) = (one.run(), other.run());
    one.producer.name == other.producer.name && one.scope == other.scope
}

fn is_about(evidence: &Evidence, category: Category) -> bool {
    evidence
        .coverage()
        .iter()
        .any(|row| row.category == category)
}

fn compare(
    before: &[Evidence],
    runs: &[Evidence],
    category: Category,
    seen: &std::collections::HashSet<String>,
) -> Option<Changes> {
    let mut changes = None;
    for run in runs.iter().filter(|run| is_about(run, category)) {
        let Some(earlier) = before.iter().find(|earlier| is_same_check(earlier, run)) else {
            continue;
        };
        let changes = changes.get_or_insert_with(Changes::default);
        let found = diff(
            std::slice::from_ref(earlier),
            std::slice::from_ref(run),
            seen,
        );
        for changed in found.findings {
            match changed.change {
                Change::New | Change::Reopened => changes.new += 1,
                Change::Worsened | Change::Persistent => changes.still_reported += 1,
                Change::AbsentFromComparable => {
                    changes.absent_in_comparable += 1;
                    changes.resolved += 1;
                }
                _ => changes.no_longer_reported += 1,
            }
        }
    }
    changes
}

struct Report {
    revision: Option<Revision>,
    has_changes: Option<bool>,
    summary: Vec<(Category, Option<Counts>)>,
    total: Counts,
    steps: Vec<Step>,
    checks: Vec<Check>,
    changes: Vec<(Category, Option<Changes>)>,
    set_aside: usize,
}

impl Report {
    fn code(&self) -> u8 {
        let is_missing = self.checks.iter().any(|check| {
            SCANNED.contains(&check.category)
                && matches!(check.state, State::NotScanned | State::Failed)
        });
        match (self.total.critical > 0, is_missing) {
            (true, _) => 3,
            (false, true) => 4,
            (false, false) => 0,
        }
    }

    fn json(&self) -> Result<Outcome, Failure> {
        let mut summary: BTreeMap<_, _> = self
            .summary
            .iter()
            .map(|(category, counts)| (category.name(), *counts))
            .collect();
        summary.insert("total", Some(self.total));
        let changes: BTreeMap<_, _> = self
            .changes
            .iter()
            .map(|(category, changes)| (category.name(), changes))
            .collect();
        Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "revision": self.revision.as_ref().map(Revision::id),
            "has_uncommitted_changes": self.has_changes,
            "summary": summary,
            "steps": self.steps,
            "coverage": self.checks,
            "changes": changes,
            "set_aside": self.set_aside,
        }))
    }

    fn text(&self, shows_all: bool) -> String {
        let mut text = String::new();
        let missing = self.checks.iter().filter(|check| {
            check.category == Category::Dependencies
                && matches!(check.state, State::NotScanned | State::Failed)
        });
        for (index, check) in missing.enumerate() {
            if index == 0 {
                let _ = writeln!(text, "{NO_PACKAGES_NOTE}");
            }
            let detail = check.detail.as_deref().unwrap_or_default();
            let _ = writeln!(text, "  {}: {detail}", check.scope);
        }
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str("Security summary\n");
        if let Some(revision) = &self.revision {
            let changes = match self.has_changes {
                Some(false) => "",
                Some(true) => ", with changes that are not committed",
                None => ", changes unknown",
            };
            let _ = writeln!(text, "  Revision: {}{changes}", revision.id());
        }
        for (category, counts) in &self.summary {
            let counts = match counts {
                Some(counts) => describe_counts(counts),
                None => self.why_empty(*category).into(),
            };
            let _ = writeln!(text, "  {}: {counts}", label(category));
        }
        if self.set_aside > 0 {
            let _ = writeln!(
                text,
                "  Not counted, because of a decision or a tool setting: {}",
                self.set_aside
            );
        }
        self.write_steps(&mut text, shows_all);
        text.push_str("\nCoverage\n");
        for check in &self.checks {
            let tool = check
                .tool
                .as_ref()
                .map(|tool| format!(", {tool}"))
                .unwrap_or_default();
            let _ = writeln!(
                text,
                "  {}, {}{tool}: {}",
                label(&check.category),
                check.scope,
                label(&check.state)
            );
            if let Some(detail) = &check.detail {
                let _ = writeln!(text, "    {detail}");
            }
        }
        text.push_str("\nSince the previous scan\n");
        for (category, changes) in &self.changes {
            let line = match changes {
                None => "nothing to compare with".into(),
                Some(changes) => format!(
                    "new {}, still reported {}, absent in a comparable report {}, absent but not comparable {}",
                    changes.new,
                    changes.still_reported,
                    changes.absent_in_comparable,
                    changes.no_longer_reported
                ),
            };
            let _ = writeln!(text, "  {}: {line}", label(category));
        }
        let _ = writeln!(text, "\n{LIMITS_NOTE}");
        text
    }

    fn why_empty(&self, category: Category) -> &'static str {
        let has = |state| {
            self.checks
                .iter()
                .any(|check| check.category == category && check.state == state)
        };
        if has(State::Failed) {
            "failed"
        } else if has(State::NotScanned) {
            "not scanned"
        } else {
            "nothing to check"
        }
    }

    fn write_steps(&self, text: &mut String, shows_all: bool) {
        text.push_str("\nWhat to do first\n");
        if self.steps.is_empty() {
            text.push_str(if self.summary.iter().any(|(_, counts)| counts.is_some()) {
                "  The checks that ran reported nothing\n"
            } else {
                "  No check gave a result\n"
            });
            return;
        }
        let shown = if shows_all {
            self.steps.len()
        } else {
            SHOWN_STEPS
        };
        for (index, step) in self.steps.iter().take(shown).enumerate() {
            let _ = writeln!(text, "  {}. {}", index + 1, title(step));
            for line in details(step) {
                let _ = writeln!(text, "     {line}");
            }
        }
        if self.steps.len() > shown {
            let _ = writeln!(
                text,
                "  {} more. Add --all to see them",
                self.steps.len() - shown
            );
        }
        text.push_str("  See every result with forktail-doctor findings\n");
    }
}

fn title(step: &Step) -> String {
    let subject = &step.subject;
    match (step.kind, &step.target) {
        (StepKind::UpdatePackage, target) => {
            let installed = step
                .installed
                .as_ref()
                .map(|version| format!(" {version}"))
                .unwrap_or_default();
            match target {
                Some(target) => {
                    let major = match target.is_major {
                        Some(true) => ", a version with possible breaking changes",
                        _ => "",
                    };
                    let wanted = match (&target.version, &target.later_than) {
                        (Some(version), _) => format!("{version} or later"),
                        (None, later_than) => {
                            let last = later_than.as_deref().unwrap_or("this one");
                            format!("a version later than {last}")
                        }
                    };
                    format!("Update {subject}{installed} to {wanted}{major}")
                }
                None => {
                    format!(
                        "Replace or review {subject}{installed}, the report gives no fixed version"
                    )
                }
            }
        }
        (StepKind::RemoveSecret, _) => {
            format!("Revoke and remove the secret found by {subject}")
        }
        (StepKind::CheckPublicKey, _) => {
            format!("Check the public key found by {subject}")
        }
        _ => format!("Review the code found by {subject}"),
    }
}

fn first_of(items: &[String], shown: usize) -> String {
    let mut text = items[..items.len().min(shown)].join(", ");
    if items.len() > shown {
        let _ = write!(text, " and {} more", items.len() - shown);
    }
    text
}

fn details(step: &Step) -> Vec<String> {
    let mut lines = Vec::new();
    let mut facts = vec![format!("severity {}", label(&step.severity))];
    if let Some(level) = &step.reported_level
        && step.severity == Severity::Unknown
    {
        facts.push(format!("reported as {level}"));
    }
    match step.dependency_use {
        DependencyUse::Development => facts.push("development only".into()),
        DependencyUse::Runtime => facts.push("used at runtime".into()),
        _ => {}
    }
    if let Some(root) = step
        .brought_in_by
        .as_ref()
        .filter(|root| **root != step.subject)
    {
        facts.push(format!("brought in by {root}"));
    }
    facts.push(match step.findings.len() {
        1 => "1 result".into(),
        count => format!("{count} results"),
    });
    lines.push(facts.join(", "));
    if let Some(place) = &step.exposed_at {
        lines.push(format!(
            "{place} opens the development server to the network"
        ));
    }
    if step.kind == StepKind::CheckPublicKey {
        lines.push(
            "Web pages give this kind of key to every visitor, so it need not be revoked. Limit what an API key may do at its provider"
                .into(),
        );
    }
    if !step.advisories.is_empty() {
        lines.push(first_of(&step.advisories, SHOWN_PLACES));
    }
    if !step.places.is_empty() {
        lines.push(first_of(&step.places, SHOWN_PLACES));
    }
    if step
        .target
        .as_ref()
        .is_some_and(|target| target.source == TargetSource::OutsideAffectedRange)
    {
        lines.push("The version comes from the affected range, so check that it exists".into());
    }
    if step.target.is_some() && step.without_target > 0 {
        lines.push(format!(
            "The report gives no fixed version for {} of these results",
            step.without_target
        ));
    }
    lines
}

pub fn scan(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let (is_online, is_offline) = (args.has("--online"), args.has("--offline"));
    if is_online && is_offline {
        return Err(Failure::usage(
            "--online and --offline cannot be used together".into(),
        ));
    }
    let rules = args.path("--rules")?;
    let seconds: u64 = args
        .parsed("--timeout", "a whole number of seconds")?
        .unwrap_or(DEFAULT_TIMEOUT.as_secs());
    if seconds == 0 {
        return Err(Failure::usage("--timeout must be at least 1".into()));
    }
    let mut desk = Desk::open(args)?;
    let options = Options {
        timeout: Duration::from_secs(seconds),
        ..Options::default()
    };
    let mut scan = Scan::prepare(&desk.store, &desk.project, &options)?;
    if let Some(rules) = &rules {
        scan.add_rules(rules)
            .map_err(|error| Failure::about(&rules.to_string_lossy(), error))?;
    }
    let offers = scan.offers();
    let may_ask =
        !offers.is_empty() && !is_online && !is_offline && !as_json && is_seen_by_a_person();
    let is_online = is_online || may_ask && ask(&offers, io::stdin().lock(), io::stderr());
    let tools = scan.tools(is_online);
    if !as_json && !tools.is_empty() {
        eprintln!("Running {}", tools.join(", "));
    }
    let watch = Watch {
        is_cancelled: &AtomicBool::new(false),
        on_progress: &|_| {},
    };
    let results = scan.run(&mut desk.store, is_online, &watch)?;
    let record = results.record;
    let decisions = desk.store.current_decisions(&desk.project.id)?;
    let scoped = |run| {
        let open = open_findings(run, &decisions, record.scanned_at).into_iter();
        open.map(|finding| (run.run().scope.as_str(), finding))
    };
    let scoped: Vec<_> = results.runs.iter().flat_map(scoped).collect();
    let open: Vec<_> = scoped.iter().map(|(_, finding)| *finding).collect();
    let reported: usize = results.runs.iter().map(|run| run.findings().len()).sum();
    let summary = SCANNED
        .into_iter()
        .map(|category| {
            let is_known = results.runs.iter().any(|run| is_about(run, category));
            let of_category = open.iter().copied().filter(|f| f.category == category);
            (
                category,
                is_known.then(|| Counts::from_findings(of_category)),
            )
        })
        .collect();
    let report = Report {
        revision: record.revision.clone(),
        has_changes: record.has_changes,
        summary,
        total: Counts::from_findings(open.iter().copied()),
        steps: plan(scoped, &record.context),
        checks: record.checks,
        changes: SCANNED
            .into_iter()
            .map(|category| {
                (
                    category,
                    compare(&results.before, &results.runs, category, &results.seen),
                )
            })
            .collect(),
        set_aside: reported - open.len(),
    };
    let mut outcome = if as_json {
        report.json()?
    } else {
        Outcome::text(report.text(args.has("--all")))
    };
    outcome.code = report.code();
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_clear_yes_allows_the_network() {
        let offers = [Offer::Packages {
            tool: "a tool",
            names: 2,
        }];
        for (answer, expected) in [
            ("y\n", true),
            (" YES \r\n", true),
            ("\n", false),
            ("", false),
            ("n\n", false),
            ("yes please\n", false),
        ] {
            let mut shown = Vec::new();
            assert_eq!(
                ask(&offers, answer.as_bytes(), &mut shown),
                expected,
                "{answer:?}"
            );
            let shown = String::from_utf8(shown).unwrap();
            assert!(shown.contains("a tool sends 2 package names") && shown.ends_with("[y/N] "));
        }
    }
}
