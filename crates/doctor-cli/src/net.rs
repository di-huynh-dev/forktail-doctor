use std::time::Duration;

use doctor_core::advisory::{Answer, ENDPOINT, Fetch, public_id};
use ureq::Agent;

const MAX_ANSWER_BYTES: u64 = 5 * 1024 * 1024;

pub struct Osv {
    agent: Agent,
}

impl Osv {
    pub fn new() -> Self {
        let config = Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .http_status_as_error(false)
            .https_only(true)
            .max_redirects(0)
            .user_agent("advisory-client")
            .build();
        Self {
            agent: config.into(),
        }
    }
}

impl Fetch for Osv {
    fn get(&self, id: &str) -> Answer {
        if !public_id(id) {
            return Answer::Missing;
        }
        let Ok(mut response) = self.agent.get(format!("{ENDPOINT}{id}")).call() else {
            return Answer::RetryLater(None);
        };
        match response.status().as_u16() {
            200 => response
                .body_mut()
                .with_config()
                .limit(MAX_ANSWER_BYTES)
                .read_to_vec()
                .map_or(Answer::RetryLater(None), Answer::Found),
            401 | 403 => Answer::Denied,
            404 => Answer::Missing,
            _ => {
                let wait = response
                    .headers()
                    .get("retry-after")
                    .and_then(|value| value.to_str().ok()?.parse().ok());
                Answer::RetryLater(wait)
            }
        }
    }
}
