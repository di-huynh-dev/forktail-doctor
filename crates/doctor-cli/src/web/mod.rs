use doctor_api::{Assets, Server};
use doctor_core::Error;
use forktail_doctor_sdk::Doctor;
use std::{
    io::{self, Write},
    path::Path,
};

use crate::{
    args::Args,
    desk::data_dir,
    output::{Failure, Outcome},
};

fn preselected(args: &Args, store: &Doctor) -> Result<String, Failure> {
    let stated = args.path("--project")?;
    let folder = stated.as_deref().unwrap_or(Path::new("."));
    let project = Doctor::project_id(folder)
        .map_err(|error| Failure::about(&folder.to_string_lossy(), error))?;
    let is_known = store
        .projects()?
        .projects
        .iter()
        .any(|known| known.id == project);
    Ok(if is_known || stated.is_some() {
        format!("#overview?project={project}")
    } else {
        String::new()
    })
}

pub fn web(args: &Args) -> Result<Outcome, Failure> {
    let port: u16 = args
        .parsed("--port", "a number from 0 to 65535")?
        .unwrap_or(0);
    let store = Doctor::open(data_dir(args)?)?;
    let place = preselected(args, &store)?;
    let failed = |error: io::Error| Failure::from(Error::Io(error.kind()));
    let assets = Assets {
        html: include_str!("../../../../apps/web/dist/index.html"),
        script: include_str!("../../../../apps/web/dist/app.js"),
        styles: include_str!("../../../../apps/web/dist/style.css"),
        icon: include_str!("../dashboard/mark.svg"),
    };
    let server = Server::bind(port, store, assets)
        .map_err(|error| Failure::about(&format!("port {port}"), Error::Io(error.kind())))?;
    let mut stdout = io::stdout();
    writeln!(
        stdout,
        "Open {}{place}\nThis address works only on this computer. Press Ctrl+C to stop",
        server.address()
    )
    .and_then(|()| stdout.flush())
    .map_err(failed)?;
    server.run().map_err(failed)?;
    Ok(Outcome::text(String::new()))
}
