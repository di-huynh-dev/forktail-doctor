use std::{fs, path::Path};

use doctor_core::{
    evidence::{Evidence, Warning},
    import::{ImportContext, ImportOptions, ReportFormat, import_report},
    input::{Limits, read_report},
    model::ProjectId,
    schema::decode,
};

const FAKE_SECRET: &str = "FAKE-SECRET";
const MARKER: &str = "FORKTAIL_MARKER";

fn hostile_evidence(report: &Path) -> Evidence {
    let bytes = read_report(report, &Limits::DEFAULT).unwrap();
    assert!(String::from_utf8_lossy(bytes.as_slice()).contains(FAKE_SECRET));
    let context = ImportContext {
        root: report.parent().unwrap(),
        project_id: ProjectId::parse("p1").unwrap(),
        imported_at: "2026-06-01T00:00:00Z".parse().unwrap(),
        options: ImportOptions::default(),
    };
    import_report(&bytes, ReportFormat::Sarif, &context, &Limits::DEFAULT)
        .unwrap()
        .runs
        .remove(0)
}

fn fixture() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/hostile.sarif")
}

#[test]
fn hostile_report_leaves_no_trace() {
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("hostile.sarif");
    fs::copy(fixture(), &report).unwrap();
    let evidence = hostile_evidence(&report);

    assert_eq!(evidence.findings().len(), 3);
    let located: Vec<_> = evidence
        .findings()
        .iter()
        .filter_map(|finding| finding.location.as_ref())
        .collect();
    assert_eq!(located.len(), 1);
    assert_eq!(located[0].path.as_str(), "src/config.ts");
    assert_eq!(located[0].line, Some(4));
    assert!(evidence.warnings().contains(&Warning::UnsafeLocation));

    let json = serde_json::to_string(&evidence).unwrap();
    assert!(!json.contains(FAKE_SECRET));
    assert!(!format!("{evidence:?}").contains(FAKE_SECRET));
    assert!(!dir.path().join(MARKER).exists());
    assert!(!Path::new(MARKER).exists());
}

#[test]
fn evidence_round_trips_and_ignores_extras() {
    let evidence = hostile_evidence(&fixture());
    let mut json = serde_json::to_value(&evidence).unwrap();
    json["future_field"] = true.into();
    json["counts"]["critical"] = 99.into();
    let decoded: Evidence = decode(json.to_string().as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(decoded, evidence);
}
