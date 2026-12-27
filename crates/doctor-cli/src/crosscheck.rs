use std::{collections::BTreeSet, fmt::Write};

use doctor_core::{
    crosscheck::{Agreement, Compared, Crosscheck},
    evidence::Evidence,
    schema::SCHEMA_VERSION,
};
use serde_json::json;

use crate::{
    args::Args,
    desk::Desk,
    evidence::{label, wants_json},
    output::{Failure, Outcome},
};

pub fn crosscheck(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let scope = args.text("--scope")?;
    let desk = Desk::open(args)?;
    let mut runs: Vec<Evidence> = Vec::new();
    for id in desk.store.latest_runs(&desk.project.id)? {
        runs.push(desk.store.load_run(&desk.project.id, &id)?);
    }
    let mut found = desk.store.crosschecks(&desk.project.id, &runs)?;
    found.retain(|check| scope.is_none_or(|scope| check.scope == scope));
    if found.is_empty() {
        return Err(Failure::usage(
            "there is no scope with both a saved assessment and an OSV-Scanner report. Use assess --save and import --format osv-scanner with the same --scope".into(),
        ));
    }
    let is_open = found
        .iter()
        .any(|check| !check.is_comparable || has_open_part(check));
    let mut outcome = if as_json {
        Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "maturity": "preview",
            "crosschecks": found,
        }))?
    } else {
        let mut text = String::new();
        for check in &found {
            describe(&mut text, check);
        }
        Outcome::text(text)
    };
    outcome.code = if is_open { 4 } else { 0 };
    Ok(outcome)
}

fn has_open_part(check: &Crosscheck) -> bool {
    let is_whole = |side: &Compared| side.status == doctor_core::model::RunStatus::Complete;
    !is_whole(&check.doctor) || !is_whole(&check.other)
}

fn side(text: &mut String, name: &str, side: &Compared) {
    let version = side.version.as_deref();
    let version = version.map_or(String::new(), |version| format!(" {version}"));
    let _ = writeln!(
        text,
        "{name}: {}{version}, {}, {}",
        side.tool,
        label(&side.status),
        side.run_id.as_str()
    );
    for reason in &side.reasons {
        let _ = writeln!(text, "  {reason}");
    }
}

fn join(groups: &[BTreeSet<String>]) -> String {
    let groups = groups.iter().map(|ids| {
        let ids: Vec<_> = ids.iter().map(String::as_str).collect();
        ids.join(", ")
    });
    groups.collect::<Vec<_>>().join(" | ")
}

fn describe(text: &mut String, check: &Crosscheck) {
    let _ = writeln!(
        text,
        "Preview: comparison of tools for scope {}",
        check.scope
    );
    side(text, "First", &check.doctor);
    side(text, "Second", &check.other);
    if let Some(run) = &check.tool_run {
        let code = run
            .exit_code
            .map_or("unknown".into(), |code| code.to_string());
        let _ = writeln!(text, "  Exit code {code}: {}", label(&run.outcome));
    }
    for input in &check.alignment {
        let state = match input.is_same {
            Some(true) => "same",
            Some(false) => "different",
            None => "unknown",
        };
        let _ = writeln!(text, "{}: {state}", label(&input.input));
    }
    let known = &check.identities;
    let _ = writeln!(
        text,
        "Packages: {} from Doctor, {} from the other tool, {} in both, {} outside the npm registry",
        known.doctor, known.other, known.shared, known.out_of_scope
    );
    match &check.agreement {
        None => {
            text.push_str("The inputs are not known to be the same, so agreement is not counted\n")
        }
        Some(Agreement {
            shared,
            only_doctor,
            only_other,
        }) => {
            let _ = writeln!(
                text,
                "Findings: {shared} in both, {only_doctor} only from Doctor, {only_other} only from the other tool"
            );
        }
    }
    for package in &check.packages {
        if package.differences.is_empty() {
            continue;
        }
        let _ = writeln!(
            text,
            "  {} {}",
            package.name,
            package.version.as_deref().unwrap_or("unknown")
        );
        if !package.shared.is_empty() {
            let _ = writeln!(text, "      both: {}", join(&package.shared));
        }
        for difference in &package.differences {
            let ids: Vec<_> = difference.ids.iter().map(String::as_str).collect();
            let ids = match ids.is_empty() {
                true => String::new(),
                false => format!(" ({})", ids.join(", ")),
            };
            let _ = writeln!(
                text,
                "      {}: {}{ids}",
                label(&difference.kind),
                difference.detail
            );
        }
    }
    text.push_str(
        "Neither tool is taken as right. A package without a finding is not shown to be safe\n",
    );
}
