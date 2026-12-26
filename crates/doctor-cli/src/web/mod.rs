use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use doctor_core::identity::random_token;
use forktail_doctor_sdk::{Doctor, Error};
use serde_json::json;

use crate::{
    args::Args,
    desk::data_dir,
    output::{Failure, Outcome},
};

const MAX_REQUEST_BYTES: usize = 16 * 1024;
const MAX_CONNECTIONS: usize = 64;
const PATIENCE: Duration = Duration::from_secs(5);
const HTML: &str = "text/html; charset=utf-8";
const JSON: &str = "application/json; charset=utf-8";
const HEADERS: &str = "Cache-Control: no-store\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n";

struct App {
    store: Mutex<Doctor>,
    hosts: [String; 2],
    root: String,
}

struct Answer {
    status: &'static str,
    kind: &'static str,
    body: String,
}

impl Answer {
    fn page(kind: &'static str, body: &str) -> Self {
        Self {
            status: "200 OK",
            kind,
            body: body.into(),
        }
    }

    fn refuse(status: &'static str, message: &str) -> Self {
        Self {
            status,
            kind: JSON,
            body: json!({"error": {"message": message}}).to_string(),
        }
    }

    fn of<T: serde::Serialize>(result: doctor_core::Result<T>) -> Self {
        match result {
            Ok(value) => Self::page(
                JSON,
                &serde_json::to_string(&value).expect("serializable SDK response"),
            ),
            Err(Error::NotFound(message)) => Self::refuse("404 Not Found", message),
            Err(error) => Self::refuse("500 Internal Server Error", &error.to_string()),
        }
    }
}

impl App {
    fn answer(&self, request: &str) -> Answer {
        let mut lines = request.split("\r\n");
        let words: Vec<_> = lines.next().unwrap_or_default().split(' ').collect();
        let [method, path, version] = words[..] else {
            return Answer::refuse("400 Bad Request", "The request is not valid");
        };
        if !version.starts_with("HTTP/1.") {
            return Answer::refuse("400 Bad Request", "The request is not valid");
        }
        let mut hosts = lines
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
            .map(|(_, value)| value.trim());
        let is_ours = |host: &str| self.hosts.iter().any(|own| own == host);
        if !hosts.next().is_some_and(is_ours) || hosts.next().is_some() {
            return Answer::refuse("403 Forbidden", "Use the address that the command printed");
        }
        let Some(page) = path.strip_prefix(&self.root) else {
            return Answer::refuse(
                "404 Not Found",
                "This address is not valid. Use the one that the command printed",
            );
        };
        if method != "GET" {
            return Answer::refuse("405 Method Not Allowed", "This page is only for reading");
        }
        match page {
            "" => Answer::page(
                HTML,
                &include_str!("index.html")
                    .replace("<!--mark-->", include_str!("../dashboard/mark.svg")),
            ),
            "icon.svg" => Answer::page("image/svg+xml", include_str!("../dashboard/mark.svg")),
            "app.js" => Answer::page("text/javascript; charset=utf-8", include_str!("app.js")),
            "style.css" => Answer::page("text/css; charset=utf-8", include_str!("style.css")),
            _ => match page.strip_prefix("api/projects") {
                Some("") => self.read(Doctor::projects),
                Some(rest) if rest.starts_with('/') => self.read(|store| store.report(&rest[1..])),
                _ => Answer::refuse("404 Not Found", "There is no such page"),
            },
        }
    }

    fn read<T: serde::Serialize>(
        &self,
        work: impl FnOnce(&Doctor) -> doctor_core::Result<T>,
    ) -> Answer {
        match self.store.lock() {
            Ok(store) => Answer::of(work(&store)),
            Err(_) => Answer::refuse(
                "500 Internal Server Error",
                "The web app stopped working. Start it again",
            ),
        }
    }

    fn serve(&self, stream: &mut TcpStream) -> io::Result<()> {
        stream.set_write_timeout(Some(PATIENCE))?;
        let Some(request) = read_request(stream)? else {
            return Ok(());
        };
        let answer = self.answer(&request);
        let head = format!(
            "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{HEADERS}\r\n",
            answer.status,
            answer.kind,
            answer.body.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(answer.body.as_bytes())?;
        stream.flush()
    }
}

fn read_request(stream: &mut TcpStream) -> io::Result<Option<String>> {
    let started = Instant::now();
    let mut bytes = Vec::new();
    let mut part = [0; 2048];
    loop {
        let left = PATIENCE.saturating_sub(started.elapsed());
        if left.is_zero() || bytes.len() > MAX_REQUEST_BYTES {
            return Ok(None);
        }
        stream.set_read_timeout(Some(left))?;
        let count = stream.read(&mut part)?;
        if count == 0 {
            return Ok(None);
        }
        bytes.extend_from_slice(&part[..count]);
        if let Some(end) = bytes.windows(4).position(|four| four == b"\r\n\r\n") {
            bytes.truncate(end);
            return Ok(Some(String::from_utf8_lossy(&bytes).into_owned()));
        }
    }
}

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
        format!("#overview?project={}", project)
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
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .map_err(|error| Failure::about(&format!("port {port}"), Error::Io(error.kind())))?;
    let port = listener.local_addr().map_err(failed)?.port();
    let app = Arc::new(App {
        store: Mutex::new(store),
        hosts: [format!("127.0.0.1:{port}"), format!("localhost:{port}")],
        root: format!("/{}/", random_token()?),
    });
    let mut stdout = io::stdout();
    writeln!(
        stdout,
        "Open http://{}{}{place}\nThis address works only on this computer. Press Ctrl+C to stop",
        app.hosts[0], app.root
    )
    .and_then(|()| stdout.flush())
    .map_err(failed)?;
    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            continue;
        };
        if open.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
            open.fetch_sub(1, Ordering::Relaxed);
            continue;
        }
        let (app, open) = (Arc::clone(&app), Arc::clone(&open));
        thread::spawn(move || {
            let _ = app.serve(&mut stream);
            open.fetch_sub(1, Ordering::Relaxed);
        });
    }
    Ok(Outcome::text(String::new()))
}
