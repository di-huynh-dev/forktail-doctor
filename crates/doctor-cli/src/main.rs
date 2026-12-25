use std::{env, path::PathBuf, process::ExitCode};

const HELP: &str = "Forktail Doctor\n\nUsage: forktail-doctor inspect [DIRECTORY]\n       forktail-doctor --version\n\nLists root manifests and checks for a .git marker. No security checks are run.";

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let command = args.next();
    match command.as_deref().and_then(|s| s.to_str()) {
        Some("inspect") if args.len() <= 1 => {
            let root = args.next().map(PathBuf::from).unwrap_or_else(|| ".".into());
            match doctor_core::inspect(&root) {
                Ok(project) => {
                    println!("Git marker: {}", project.git_root);
                    println!(
                        "Manifests: {}",
                        if project.manifests.is_empty() {
                            "none detected".into()
                        } else {
                            project.manifests.join(", ")
                        }
                    );
                    println!("Security checks: not run");
                }
                Err(error) => {
                    eprintln!("Cannot inspect {}: {error}", root.display());
                    return ExitCode::FAILURE;
                }
            }
        }
        Some("--version" | "-V") if args.len() == 0 => {
            println!("Forktail Doctor {}", env!("CARGO_PKG_VERSION"))
        }
        Some("--help" | "-h") if args.len() == 0 => println!("{HELP}"),
        None if command.is_none() => println!("{HELP}"),
        _ => {
            eprintln!("{HELP}");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}
