//! Local, read-only dashboard transport. Only explicit, in-memory assets are served.
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use doctor_core::identity::random_token;
use forktail_doctor_sdk::{Doctor, Error};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use serde_json::json;
use std::{
    io,
    net::{Ipv4Addr, TcpListener},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Semaphore;

pub struct Assets {
    pub html: &'static str,
    pub script: &'static str,
    pub styles: &'static str,
    pub icon: &'static str,
}

struct App {
    doctor: Mutex<Doctor>,
    hosts: [String; 2],
    root: String,
    assets: Assets,
}

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn index(html: &str) -> Response {
    // Radix inserts a style element when a modal locks scrolling. Allow only
    // styles carrying a fresh page nonce, independent of the session URL.
    let Ok(nonce) = random_token() else {
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "Could not open the page");
    };
    let policy = CSP.replace(
        "style-src 'self'",
        &format!("style-src 'self' 'nonce-{nonce}'"),
    );
    let mut response =
        axum::response::Html(html.replace("DOCTOR_STYLE_NONCE", &nonce)).into_response();
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&policy).expect("hex nonce"),
    );
    response
}

fn refuse(code: StatusCode, message: &str) -> Response {
    (code, Json(json!({"error":{"message":message}}))).into_response()
}

fn asset(kind: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, kind)], body).into_response()
}

async fn answer(app: Arc<App>, request: Request) -> Response {
    let mut hosts = request.headers().get_all(header::HOST).iter();
    if !hosts
        .next()
        .is_some_and(|value| app.hosts.iter().any(|host| value == host.as_str()))
        || hosts.next().is_some()
    {
        return refuse(
            StatusCode::FORBIDDEN,
            "Use the address that the command printed",
        );
    }
    let Some(page) = request.uri().path().strip_prefix(&app.root) else {
        return refuse(
            StatusCode::NOT_FOUND,
            "Use the address that the command printed",
        );
    };
    if request.method() != Method::GET {
        return refuse(
            StatusCode::METHOD_NOT_ALLOWED,
            "This page is only for reading",
        );
    }
    let project = match page {
        "" => return index(app.assets.html),
        "app.js" => return asset("text/javascript; charset=utf-8", app.assets.script),
        "style.css" => return asset("text/css; charset=utf-8", app.assets.styles),
        "icon.svg" => return asset("image/svg+xml", app.assets.icon),
        "api/projects" => None,
        path => match path.strip_prefix("api/projects/") {
            Some(id) if !id.contains('/') => Some(id.to_owned()),
            _ => return refuse(StatusCode::NOT_FOUND, "There is no such page"),
        },
    };
    // SQLite and serialization can take time on large histories. Keep both off the I/O loop.
    let result = tokio::task::spawn_blocking(move || {
        let doctor = app
            .doctor
            .lock()
            .map_err(|_| Error::Storage("Restart the web app"))?;
        match project {
            None => doctor.projects().map(|list| Json(list).into_response()),
            Some(id) => doctor
                .report(&id)
                .map(|report| Json(report).into_response()),
        }
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        Ok(Err(Error::NotFound(message))) => refuse(StatusCode::NOT_FOUND, message),
        _ => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The report could not be loaded",
        ),
    }
}

async fn handle(State(app): State<Arc<App>>, request: Request) -> Response {
    let mut response = answer(app, request).await;
    for (name, value) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-resource-policy", "same-origin"),
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
        .headers_mut()
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(CSP));
    response
}

pub struct Server {
    listener: TcpListener,
    app: Arc<App>,
}

impl Server {
    pub fn bind(port: u16, doctor: Doctor, assets: Assets) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let token = random_token().map_err(io::Error::other)?;
        let app = Arc::new(App {
            doctor: Mutex::new(doctor),
            hosts: [format!("127.0.0.1:{port}"), format!("localhost:{port}")],
            root: format!("/{token}/"),
            assets,
        });
        Ok(Self { listener, app })
    }

    pub fn address(&self) -> String {
        format!("http://{}{}", self.app.hosts[0], self.app.root)
    }

    pub fn run(self) -> io::Result<()> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async move {
                let listener = tokio::net::TcpListener::from_std(self.listener)?;
                let router = Router::new().fallback(handle).with_state(self.app);
                let permits = Arc::new(Semaphore::new(64));
                loop {
                    let (stream, _) = listener.accept().await?;
                    let Ok(permit) = permits.clone().try_acquire_owned() else {
                        continue;
                    };
                    let service = TowerToHyperService::new(router.clone());
                    tokio::spawn(async move {
                        let _permit = permit;
                        let mut http = hyper::server::conn::http1::Builder::new();
                        http.keep_alive(false)
                            .max_buf_size(16 * 1024)
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(5));
                        let connection = http.serve_connection(TokioIo::new(stream), service);
                        let _ = tokio::time::timeout(Duration::from_secs(60), connection).await;
                    });
                }
            })
    }
}
