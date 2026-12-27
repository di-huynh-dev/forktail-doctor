use std::fmt::Write;

use doctor_core::{
    assessment::{ExpectedScope, ExpectedUnit},
    model::Category,
    schema::SCHEMA_VERSION,
    text::SafeText,
};
use serde_json::json;

use crate::{
    args::{Args, choose},
    desk::Desk,
    evidence::{CATEGORIES, label, wants_json},
    output::{Failure, Outcome},
};

fn read_unit(
    name: &str,
    value: &str,
    excluded: Option<&SafeText>,
) -> Result<ExpectedUnit, Failure> {
    let (category, scope) = value.split_once('=').ok_or_else(|| {
        Failure::usage(format!(
            "{name} must be CATEGORY=SCOPE, such as dependencies=project"
        ))
    })?;
    let category = choose::<Category>(name, category, CATEGORIES)?;
    Ok(ExpectedUnit::new(category, scope, excluded.cloned())?)
}

fn describe(text: &mut String, scope: &ExpectedScope) {
    let _ = writeln!(text, "Declared: {}", scope.created_at);
    for unit in &scope.units {
        let excluded = unit
            .excluded
            .as_ref()
            .map(|reason| format!(", excluded: {reason}"))
            .unwrap_or_default();
        let _ = writeln!(
            text,
            "  {}, {}{excluded}{}",
            label(&unit.category),
            unit.scope,
            if unit.allows_assessment {
                ", assessments by Doctor count"
            } else {
                ""
            }
        );
    }
}

pub fn set(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let excluded = args.all("--exclude")?;
    let reason = args.text("--reason")?.map(SafeText::new);
    if excluded.is_empty() != reason.is_none() {
        return Err(Failure::usage(
            "--exclude and --reason must be used together".into(),
        ));
    }
    let mut units = Vec::new();
    for value in args.all("--unit")? {
        units.push(read_unit("--unit", value, None)?);
    }
    for value in excluded {
        units.push(read_unit("--exclude", value, reason.as_ref())?);
    }
    for value in args.all("--allow-assessment")? {
        let wanted = read_unit("--allow-assessment", value, None)?;
        let unit = units
            .iter_mut()
            .find(|unit| unit.category == wanted.category && unit.scope == wanted.scope)
            .ok_or_else(|| {
                Failure::usage(format!(
                    "--allow-assessment {value} needs the same part in --unit"
                ))
            })?;
        unit.allows_assessment = true;
    }
    let mut desk = Desk::open(args)?;
    let scope = desk.store.set_scope(&desk.project, units, desk.now)?;
    if as_json {
        return Outcome::json(&json!({"schema_version": SCHEMA_VERSION, "scope": scope}));
    }
    let mut text = String::new();
    describe(&mut text, &scope);
    text.push_str("Import reports with the same names in --scope\n");
    Ok(Outcome::text(text))
}

pub fn show(args: &Args) -> Result<Outcome, Failure> {
    let as_json = wants_json(args, "--format")?;
    let desk = Desk::open(args)?;
    let history = desk.store.scope_history(&desk.project.id)?;
    if as_json {
        return Outcome::json(&json!({
            "schema_version": SCHEMA_VERSION,
            "scope": history.first(),
            "history": history,
        }));
    }
    let Some(scope) = history.first() else {
        return Ok(Outcome::text(
            "Coverage: Unknown. The expected scope is not declared. Declare it with scope set"
                .into(),
        ));
    };
    let mut text = String::new();
    describe(&mut text, scope);
    let _ = writeln!(text, "Earlier declarations: {}", history.len() - 1);
    Ok(Outcome::text(text))
}
