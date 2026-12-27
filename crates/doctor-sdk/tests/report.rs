use std::{fs, path::PathBuf};

use doctor_core::{
    assessment::ExpectedUnit,
    identity::sha256_hex,
    import::{ImportContext, ImportOptions, ReportFormat, import_report},
    input::{Limits, ReportBytes, read_report},
    model::{AdvisoryData, Category, Provenance},
    store::{NewAssessment, Store},
    text::SafeText,
    yarn_lock::YarnLock,
};
use forktail_doctor_sdk::{
    AssessmentState, Change, Choice, Disposition, Doctor, Error, FindingStatus, FixState, Gap,
    Report, ScanState, SeveritySource,
};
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
                    metadata: Provenance::UserStated,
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

const FIXED: Choice<'static> = Choice {
    disposition: Disposition::VerifiedFixed,
    reason: "Synthetic",
    actor: "test",
    expires_at: None,
};

#[test]
fn only_a_comparable_check_can_verify_a_fix() {
    let mut desk = Desk::new();
    let found = Input {
        rules: &["one"],
        ..CLEAN
    };
    let failed = Input {
        is_finished: false,
        ..CLEAN
    };
    let other_rules = Input {
        ruleset: "v2",
        ..CLEAN
    };
    desk.import(&found, hour(0));
    let id = Doctor::project_id(desk.app()).unwrap();
    let finding = desk.report().findings[0].id.as_str().to_owned();
    let mut doctor = desk.doctor();
    let mut mark = || doctor.decide(&id, &finding, &FIXED);
    assert!(matches!(mark(), Err(Error::InvalidRecord(_))));
    for (number, input) in [(1, failed), (2, other_rules)] {
        desk.import(&input, hour(number));
        assert!(matches!(mark(), Err(Error::InvalidRecord(_))));
    }
    desk.import(&CLEAN, hour(3));
    mark().unwrap();
    assert!(desk.report().findings.is_empty());
    desk.import(&found, hour(4));
    let report = desk.report();
    let row = &report.findings[0];
    assert!(row.is_open);
    assert!(matches!(
        row.status,
        FindingStatus::Decision(Disposition::Open)
    ));
    assert!(row.marked_fixed_at.is_some());
    assert_eq!(row.change, Some(Change::Reopened));
    assert!(matches!(mark(), Err(Error::InvalidRecord(_))));
}

#[test]
fn a_fix_in_one_scope_does_not_cover_another() {
    let mut desk = Desk::new();
    let found = Input {
        rules: &["one"],
        ..CLEAN
    };
    desk.import(&found, hour(0));
    let finding = desk.report().findings[0].id.as_str().to_owned();
    let worker = Input {
        scope: "worker",
        ..found
    };
    desk.import(&worker, hour(1));
    desk.import(&CLEAN, hour(2));
    let id = Doctor::project_id(desk.app()).unwrap();
    let mark = desk.doctor().decide(&id, &finding, &FIXED);
    assert!(matches!(mark, Err(Error::InvalidRecord(_))));
}

#[test]
fn a_count_names_every_report_it_adds_up() {
    let mut desk = Desk::new();
    let web = Input {
        rules: &["one"],
        ..CLEAN
    };
    let worker = Input {
        scope: "worker",
        is_finished: false,
        rules: &["two"],
        ..CLEAN
    };
    desk.import(&web, hour(0));
    desk.import(&worker, hour(1));
    let list = desk.doctor().projects().unwrap();
    let project = &list.projects[0];
    let report = desk.report();
    assert_eq!(project.reported.unwrap().unknown, 2);
    for counted in [
        &project.counted,
        &report.counted,
        &report.history[0].counted,
    ] {
        let parts: Vec<_> = counted
            .iter()
            .map(|part| (part.scope.as_str(), part.at, part.state))
            .collect();
        let expected = [
            ("web", hour(0), ScanState::Checked),
            ("worker", hour(1), ScanState::Failed),
        ];
        assert_eq!(parts, expected);
    }
}

impl Desk {
    fn read(&self, text: &str) -> ReportBytes {
        let path = self.folder.path().join("input");
        fs::write(&path, text).unwrap();
        read_report(&path, &Limits::DEFAULT).unwrap()
    }

    fn assess(&mut self, records: &str, published: Option<Timestamp>, now: Timestamp) {
        self.assess_lock("", records, published, now);
    }

    fn assess_lock(
        &mut self,
        more: &str,
        records: &str,
        published: Option<Timestamp>,
        now: Timestamp,
    ) {
        let published = published.map_or("null".into(), |time| format!("\"{time}\""));
        let info = format!(
            r#"{{"schema_version": 1, "source": "local", "format": "osv-json", "ecosystem": "npm",
                "sha256": "{}", "complete": true, "published_at": {published}}}"#,
            sha256_hex(records.as_bytes())
        );
        let (info, content) = (self.read(&info), self.read(records));
        let accepted = self.store.accept_advisories(Ok(info), Ok(content), now);
        let (snapshot, _) = accepted.unwrap();
        let lock = format!("# yarn lockfile v1\n\n\nleft@^1.0.0:\n  version \"1.5.0\"\n{more}");
        let lock = self.read(&lock);
        let manifest = self.read(r#"{"dependencies": {"left": "^1.0.0"}}"#);
        let inventory = YarnLock::inventory_with_gaps(&lock, &manifest, &Limits::DEFAULT).unwrap();
        let project = Store::describe_project(&self.app()).unwrap();
        let new = NewAssessment {
            scope: "web",
            revision: None,
            inventory: &inventory,
            snapshot: &snapshot,
            is_reassessment: false,
            now,
        };
        self.store.save_assessment(&project, &new).unwrap();
    }

    fn allow(&mut self, scopes: &[&str], now: Timestamp) {
        let units = scopes.iter().map(|scope| ExpectedUnit {
            allows_assessment: true,
            ..ExpectedUnit::new(Category::Dependencies, scope, None).unwrap()
        });
        let project = Store::describe_project(&self.app()).unwrap();
        self.store
            .set_scope(&project, units.collect(), now)
            .unwrap();
    }
}

#[test]
fn saved_assessments_keep_missing_evidence_apart_from_zero_findings() {
    let ago = |hours| Timestamp::now() - SignedDuration::from_hours(hours);
    let mut desk = Desk::new();
    desk.allow(&["web", "admin"], ago(60));
    let state = |desk: &Desk| {
        let report = desk.report();
        let states = report.saved.iter().map(|check| {
            let affected = check.details.as_ref().map(|found| found.counts.affected);
            (check.scope.clone(), check.state, affected)
        });
        states.collect::<Vec<_>>()
    };
    let missing = ("admin".to_string(), AssessmentState::Unavailable, None);
    let web = |state, affected| vec![missing.clone(), ("web".to_string(), state, affected)];
    assert_eq!(state(&desk), web(AssessmentState::Unavailable, None));
    desk.assess("[]", Some(ago(50)), ago(49));
    assert_eq!(state(&desk), web(AssessmentState::Stale, Some(0)));
    desk.assess("[ ]", None, ago(2));
    assert_eq!(state(&desk), web(AssessmentState::UnknownAge, Some(0)));
    let record = r#"[{"id": "GHSA-aaaa-bbbb-0001", "affected": [{"package": {"ecosystem": "npm",
        "name": "left"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}]"#;
    desk.assess(record, Some(ago(1)), ago(0));
    assert_eq!(state(&desk), web(AssessmentState::Fresh, Some(1)));
    let report = desk.report();
    let run = &report.saved[1].details.as_ref().unwrap().run_id;
    assert_eq!(&report.counted[0].run_id, run);
    assert!(
        report
            .coverage
            .iter()
            .any(|row| row.run_id.as_ref() == Some(run))
    );
    assert_eq!(report.findings.len(), 1);
    let list = desk.doctor().projects().unwrap();
    assert_eq!(list.projects[0].saved.len(), 2);
}

#[test]
fn a_report_lists_known_problems_and_what_stayed_unchecked() {
    let now = Timestamp::now();
    let mut desk = Desk::new();
    desk.allow(&["web"], now);
    let more = "\nshort@^1:\n  version \"1.2\"\n\nzero@^1:\n  version \"1.02.3\"\n\nnone@^1:\n  resolved \"https://registry.example/none.tgz\"\n";
    let records = r#"[
        {"id": "GHSA-aaaa-bbbb-0001", "database_specific": {"severity": "HIGH"}, "affected": [
            {"package": {"ecosystem": "npm", "name": "left"}, "ranges": [
                {"type": "SEMVER", "events": [{"introduced": "0"}]}]}]},
        {"id": "GHSA-aaaa-bbbb-0002", "affected": [
            {"package": {"ecosystem": "npm", "name": "left"}, "ranges": [
                {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.x"}]}]}]}]"#;
    desk.assess_lock(
        more,
        records,
        Some(now - SignedDuration::from_hours(1)),
        now,
    );
    let report = desk.report();
    let saved = &report.saved[0];
    assert_eq!(saved.state, AssessmentState::Incomplete);
    let details = saved.details.as_ref().unwrap();
    assert_eq!((details.unresolved.len(), details.unresolved_total), (4, 4));
    assert_eq!(details.parser.as_deref(), Some("yarn_classic/2"));
    let rows: Vec<_> = details
        .unresolved
        .iter()
        .map(|row| {
            (
                row.name.as_deref().unwrap(),
                row.raw_version.as_deref(),
                row.gap.unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("left", Some("1.5.0"), Gap::AdvisoryUnreadable),
            ("none", None, Gap::VersionMissing),
            ("short", Some("1.2"), Gap::VersionUnreadable),
            ("zero", Some("1.02.3"), Gap::VersionUnreadable),
        ]
    );
    let finding = &report.findings[0];
    assert_eq!(
        finding.severity_source,
        Some(SeveritySource::AdvisoryDatabase)
    );
    assert_eq!(finding.fix, Some(FixState::Unavailable));
    assert_eq!(finding.advisories, ["GHSA-aaaa-bbbb-0001"]);
}

#[test]
fn a_problem_reported_by_two_tools_is_counted_once() {
    let now = Timestamp::now();
    let mut desk = Desk::new();
    let record = |level: &str| {
        format!(
            r#"{{"id": "GHSA-aaaa-bbbb-0001", "database_specific": {{"severity": "{level}"}},
                "affected": [{{"package": {{"ecosystem": "npm", "name": "left"}}, "ranges": [
                    {{"type": "SEMVER", "events": [{{"introduced": "0"}}]}}]}}]}}"#
        )
    };
    desk.assess(&format!("[{}]", record("MODERATE")), Some(now), now);
    let found = format!(
        r#"{{"results": [{{"source": {{"path": "yarn.lock", "type": "lockfile"}}, "packages": [
            {{"package": {{"name": "left", "version": "1.5.0", "ecosystem": "npm"}},
                "vulnerabilities": [{}]}}]}}]}}"#,
        record("HIGH")
    );
    let bytes = desk.read(&found);
    let project = Store::describe_project(&desk.app()).unwrap();
    let context = ImportContext {
        root: &project.approved_root,
        project_id: project.id.clone(),
        imported_at: now,
        options: ImportOptions {
            scope: Some("web".into()),
            ..Default::default()
        },
    };
    let batch = import_report(&bytes, ReportFormat::OsvScanner, &context, &Limits::DEFAULT);
    desk.store.save_import(&project, &batch.unwrap()).unwrap();
    let report = desk.report();
    assert_eq!((report.findings.len(), report.steps.len()), (2, 1));
    assert_eq!(report.findings[0].review_key, report.findings[1].review_key);
    for name in ["total", "dependencies"] {
        let counts = report.summary[name].as_ref().unwrap();
        assert_eq!((counts.high, counts.medium), (1, 0), "{name}");
    }
    assert_eq!(report.set_aside, 0);
}
