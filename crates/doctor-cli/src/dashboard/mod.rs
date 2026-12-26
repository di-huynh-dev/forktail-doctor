use crate::output::Outcome;
use serde_json::Value;

pub fn render(report: &Value) -> Outcome {
    let payload = report.to_string().replace('<', r"\u003c");
    let page = include_str!("index.html")
        .replace("<!--mark-->", include_str!("mark.svg"))
        .replace("/*styles*/", include_str!("style.css"))
        .replace("/*app*/", include_str!("app.js"))
        .replace("<!--payload-->", &payload);
    Outcome::text(page)
}
