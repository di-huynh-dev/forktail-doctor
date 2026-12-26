use forktail_doctor_sdk::{Doctor, Result};

fn main() -> Result<()> {
    let dir = std::env::args_os()
        .nth(1)
        .expect("provide a Doctor data directory");
    let doctor = Doctor::open(dir)?;
    for project in doctor.projects()?.projects {
        let report = doctor.report(&project.id)?;
        println!(
            "{}: {:?} coverage, {} findings ({} set aside)",
            project.name,
            report.assessment.coverage,
            report.findings.len(),
            report.set_aside
        );
    }
    Ok(())
}
