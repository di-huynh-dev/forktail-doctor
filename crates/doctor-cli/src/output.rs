use std::io::{ErrorKind, Write};

use doctor_core::{Error, schema::SCHEMA_VERSION};
use serde::Serialize;
use serde_json::json;

pub struct Failure {
    pub message: String,
    pub reason: &'static str,
    pub code: u8,
}

impl Failure {
    pub fn usage(message: String) -> Self {
        Self {
            message: format!("{message}. Run forktail-doctor --help for the options"),
            reason: "INVALID_ARGUMENT",
            code: 2,
        }
    }

    pub fn report(&self, as_json: bool) -> u8 {
        let message = plain(&self.message);
        eprintln!("{message}");
        if as_json {
            let error = json!({"code": self.reason, "message": message});
            let value = json!({"schema_version": SCHEMA_VERSION, "error": error});
            let _ = writeln!(std::io::stdout(), "{value:#}");
        }
        self.code
    }

    pub fn about(subject: &str, error: Error) -> Self {
        let failure = Self::from(error);
        Self {
            message: format!("{}: {}", plain(subject), failure.message),
            reason: failure.reason,
            code: failure.code,
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        let code = match error {
            Error::Io(_) | Error::Storage(_) | Error::NewerDatabase { .. } => 1,
            _ => 2,
        };
        Self {
            message: error.to_string(),
            reason: error.code(),
            code,
        }
    }
}

pub struct Outcome {
    pub text: String,
    pub notes: Vec<String>,
    pub code: u8,
}

impl Outcome {
    pub fn text(text: String) -> Self {
        Self {
            text,
            notes: Vec::new(),
            code: 0,
        }
    }

    pub fn json(value: &impl Serialize) -> Result<Self, Failure> {
        let text = serde_json::to_string_pretty(value).map_err(|_| Failure {
            message: "the result could not be written as JSON".into(),
            reason: "INTERNAL",
            code: 1,
        })?;
        Ok(Self::text(text))
    }

    pub fn write(self) -> u8 {
        for note in &self.notes {
            let _ = writeln!(std::io::stderr(), "{note}");
        }
        let mut stdout = std::io::stdout().lock();
        let text = self.text.trim_end_matches('\n');
        match writeln!(stdout, "{text}").and_then(|()| stdout.flush()) {
            Ok(()) => self.code,
            Err(error) if error.kind() == ErrorKind::BrokenPipe => self.code,
            Err(_) => 1,
        }
    }
}

pub fn plain(text: &str) -> String {
    doctor_core::text::SafeText::new(text).to_string()
}
