use std::{fs, path::PathBuf};

use doctor_core::{
    import::{ImportContext, ImportOptions, ReportFormat, import_report},
    input::{Limits, read_report},
    model::{AdvisoryData, Category},
    store::Store,
    text::SafeText,
};
use forktail_doctor_sdk::{Change, Choice, Disposition, Doctor, Report};
use jiff::{SignedDuration, Timestamp};

const AUDIT: &str = "bun audit";
const DAY: &str = "2026-01-01T00:00:00Z";

#[derive(Clone, Copy)]
struct Input<'a> {
    tool: &'a str,
    scope: &'a str,
    ruleset: &'a str,
    is_finished: bool,
    published: Option<&'a str>,
    rules: &'a [&'a str],
}

const CLEAN: Input<'static> = Input {
    tool: "Checker",
    scope: "web",
    ruleset: "v1",
    is_finished: true,
    published: None,
    rules: &[],
};

fn hour(number: i64) -> Timestamp {
    DAY.parse::<Timestamp>().unwrap() + SignedDuration::from_hours(number)
}

struct Desk {
    folder: tempfile::TempDir,
    store: Store,
}

impl Desk {
    fn new() -> Self {
        let folder = tempfile::tempdir().unwrap();
        fs::create_dir(folder.path().join("app")).unwrap();
        let store = Store::open(&folder.path().join("data")).unwrap();
        Self { folder, store }
    }

    fn app(&self) -> PathBuf {
        self.folder.path().join("app")
    }

    fn import(&mut self, input: &Input<'_>, at: Timestamp) {
        let is_audit = input.tool == AUDIT;
        let results: Vec<_> = input
            .rules
            .iter()
            .map(|rule| {
                if is_audit {
                    return format!(
                        r#""{rule}": [{{"id": 1, "title": "Synthetic", "severity": "high",
                            "url": "https://github.com/advisories/GHSA-aaaa-bbbb-0001", "vulnerable_versions": "<2.0.0"}}]"#
                    );
                }
                format!(
                    r#"{{"ruleId": "{rule}", "level": "warning", "partialFingerprints": {{"place": "{rule}"}},
                        "locations": [{{"physicalLocation": {{"artifactLocation": {{"uri": "a.js"}}}}}}]}}"#
                )
            })
            .collect();
        let results = results.join(",");
        let sarif = format!(
            r#"{{"version": "2.1.0", "runs": [{{"tool": {{"driver": {{"name": "{}"}}}},
                "invocations": [{{"executionSuccessful": {}}}], "results": [{}]}}]}}"#,
            input.tool, input.is_finished, results
        );
        let (format, text) = match is_audit {
            true => (ReportFormat::BunAudit, format!("{{{results}}}")),
            false => (ReportFormat::Sarif, sarif),
        };
        let path = self.folder.path().join("report.sarif");
        fs::write(&path, text).unwrap();
        let project = Store::describe_project(&self.app()).unwrap();
        let context = ImportContext {
            root: &project.approved_root,
            project_id: project.id.clone(),
            imported_at: at,
            options: ImportOptions {
                category: Some(Category::Dependencies),
                scope: Some(input.scope.into()),
                ruleset: Some(input.ruleset.into()),
                observed_at: Some(at),
                confirm_complete: is_audit && input.is_finished,
                data: input.published.map(|published| AdvisoryData {
                    source: SafeText::new("synthetic"),
                    revision: Some(SafeText::new(published)),
                    published_at: Some(published.parse().unwrap()),
                    acquired_at: Some(at),
                }),
                ..Default::default()
            },
        };
        let bytes = read_report(&path, &Limits::DEFAULT).unwrap();
        let batch = import_report(&bytes, format, &context, &Limits::DEFAULT).unwrap();
        self.store.save_import(&project, &batch).unwrap();
    }

    fn doctor(&self) -> Doctor {
        Doctor::open(self.folder.path().join("data")).unwrap()
    }

    fn report(&self) -> Report {
        self.doctor().report_for_path(self.app()).unwrap()
    }
}

#[test]
fn an_absent_finding_is_only_comparable_after_an_equivalent_check() {
    let audit = Input {
        tool: AUDIT,
        published: Some("2025-12-30T00:00:00Z"),
        ..CLEAN
    };
    let dated = |published| Input { published, ..audit };
    for (case, before, after, expected) in [
        ("equivalent", CLEAN, CLEAN, Some((1, 0))),
        ("same data", audit, audit, Some((1, 0))),
        (
            "newer data",
            audit,
            dated(Some("2025-12-31T00:00:00Z")),
            Some((1, 0)),
        ),
        (
            "older data",
            audit,
            dated(Some("2025-12-29T00:00:00Z")),
            Some((0, 1)),
        ),
        ("unknown data", audit, dated(None), Some((0, 1))),
        (
            "failed tool",
            CLEAN,
            Input {
                is_finished: false,
                ..CLEAN
            },
            Some((0, 1)),
        ),
        (
            "other rules",
            CLEAN,
            Input {
                ruleset: "v2",
                ..CLEAN
            },
            Some((0, 1)),
        ),
        (
            "other scope",
            CLEAN,
            Input {
                scope: "worker",
                ..CLEAN
            },
            None,
        ),
        ("missing tool", CLEAN, audit, None),
    ] {
        let mut desk = Desk::new();
        let found = Input {
            rules: &["one"],
            ..before
        };
        desk.import(&found, hour(0));
        desk.import(&after, hour(1));
        let report = desk.report();
        let changes = report.history[0].changes.as_ref();
        let counted = changes.map(|found| (found.absent_in_comparable, found.no_longer_reported));
        assert_eq!(counted, expected, "{case}");
        let kept = changes.map(|found| found.resolved);
        assert_eq!(kept, expected.map(|(absent, _)| absent), "{case}");
        assert_eq!(
            report.findings.len(),
            usize::from(expected.is_none()),
            "{case}"
        );
    }
}

#[test]
fn history_beyond_the_limit_still_counts_and_compares() {
    let mut desk = Desk::new();
    let quiet = Input {
        tool: "Other",
        rules: &["kept"],
        ..CLEAN
    };
    let found = Input {
        rules: &["returning"],
        ..CLEAN
    };
    desk.import(&quiet, hour(0));
    desk.import(&found, hour(1));
    for number in 2..303 {
        desk.import(&CLEAN, hour(number));
    }
    desk.import(&found, hour(303));
    let report = desk.report();
    assert!(report.history_is_shortened);
    assert_eq!(report.history.len(), 300);
    let newest = &report.history[0];
    let changes = newest.changes.as_ref().unwrap();
    assert_eq!((changes.new, changes.reopened), (0, 1));
    assert_eq!(newest.reported.unknown, 2);
    let oldest = report.history.last().unwrap();
    assert_eq!(oldest.reported.unknown, 1);
    assert!(oldest.changes.is_some());
    let counted: Vec<_> = oldest
        .counted
        .iter()
        .map(|part| (part.tool.as_str(), part.scope.as_str(), part.at))
        .collect();
    assert_eq!(
        counted,
        [("Checker", "web", oldest.at), ("Other", "web", hour(0))]
    );
    let returned = report.findings.iter().find(|row| row.rule == "returning");
    let returned = returned.unwrap();
    assert_eq!(returned.change, Some(Change::Reopened));
    assert_eq!(returned.first_reported, Some(hour(1)));
}

#[test]
fn a_project_count_names_its_reports_and_gaps() {
    let mut desk = Desk::new();
    desk.import(
        &Input {
            rules: &["one", "two"],
            ..CLEAN
        },
        hour(0),
    );
    desk.import(
        &Input {
            scope: "worker",
            is_finished: false,
            ..CLEAN
        },
        hour(1),
    );
    let mut doctor = desk.doctor();
    let id = Doctor::project_id(desk.app()).unwrap();
    let finding = desk.report().findings[0].id.as_str().to_owned();
    let choice = Choice {
        disposition: Disposition::FalsePositive,
        reason: "Synthetic",
        actor: "test",
        expires_at: None,
    };
    doctor.decide(&id, &finding, &choice).unwrap();
    let list = doctor.projects().unwrap();
    let project = &list.projects[0];
    assert_eq!(project.reported.unwrap().unknown, 2);
    assert_eq!(project.set_aside, Some(1));
    assert_eq!(project.checked_at, Some(hour(1)));
    let report = doctor.report(&id).unwrap();
    assert_eq!(project.set_aside, Some(report.set_aside));
    let places: Vec<_> = project
        .coverage
        .iter()
        .map(|row| (row.category, row.scope.as_deref(), row.state, row.at))
        .collect();
    let expected: Vec<_> = report
        .coverage
        .iter()
        .map(|row| (row.category, row.scope.as_deref(), row.state, row.at))
        .collect();
    assert_eq!(places, expected);
    assert_eq!(places.len(), 6);
}
