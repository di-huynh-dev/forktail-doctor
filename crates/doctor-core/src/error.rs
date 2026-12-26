use std::{fmt, io};

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    Io(io::ErrorKind),
    NotRegularFile,
    TooLarge { limit_bytes: u64 },
    TooDeep { limit: usize },
    TooManyResults { limit: usize },
    ExpandsTooFar { limit_bytes: usize },
    NotUtf8,
    MalformedJson { line: usize, column: usize },
    MissingSchemaVersion,
    UnsupportedSchema { found: u64, supported: u64 },
    InvalidRecord(&'static str),
    UnsupportedFormat(&'static str),
    Conflict(&'static str),
    NotFound(&'static str),
    NotTrusted(&'static str),
    Cancelled,
    Storage(&'static str),
    NewerDatabase { found: i64, supported: i64 },
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "FILE_UNREADABLE",
            Self::NotRegularFile => "NOT_REGULAR_FILE",
            Self::TooLarge { .. } => "REPORT_TOO_LARGE",
            Self::TooDeep { .. } => "REPORT_TOO_DEEP",
            Self::TooManyResults { .. } => "TOO_MANY_RESULTS",
            Self::ExpandsTooFar { .. } => "REPORT_EXPANDS_TOO_FAR",
            Self::NotUtf8 => "NOT_UTF8",
            Self::MalformedJson { .. } => "MALFORMED_JSON",
            Self::MissingSchemaVersion => "MISSING_SCHEMA_VERSION",
            Self::UnsupportedSchema { .. } => "UNSUPPORTED_SCHEMA",
            Self::InvalidRecord(_) => "INVALID_RECORD",
            Self::UnsupportedFormat(_) => "UNSUPPORTED_FORMAT",
            Self::Conflict(_) => "CONFLICT",
            Self::NotFound(_) => "NOT_FOUND",
            Self::NotTrusted(_) => "NOT_TRUSTED",
            Self::Cancelled => "CANCELLED",
            Self::Storage(_) => "STORAGE_FAILED",
            Self::NewerDatabase { .. } => "NEWER_DATABASE",
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => write!(f, "the scan was cancelled and nothing was stored"),
            Self::Io(kind) => write!(f, "cannot read the file: {kind}"),
            Self::NotRegularFile => {
                write!(
                    f,
                    "not a regular file. Select the report file itself, not a folder, link or device"
                )
            }
            Self::TooLarge { limit_bytes } => write!(
                f,
                "the report is larger than {limit_bytes} bytes. Narrow the scan scope and export it again"
            ),
            Self::TooDeep { limit } => write!(
                f,
                "the report nests deeper than {limit} levels. Check that it is an unmodified tool export"
            ),
            Self::TooManyResults { limit } => write!(
                f,
                "the report has more than {limit} results. Narrow the scan scope and export it again"
            ),
            Self::ExpandsTooFar { limit_bytes } => write!(
                f,
                "the report repeats long texts for so many results that it would need more than {limit_bytes} bytes. Narrow the scan scope and export it again"
            ),
            Self::NotUtf8 => write!(
                f,
                "the report is not UTF-8 text. Save it as UTF-8 and try again"
            ),
            Self::MalformedJson { line, column } => write!(
                f,
                "invalid JSON at line {line}, column {column}. Export the report again"
            ),
            Self::MissingSchemaVersion => write!(
                f,
                "no numeric schema_version found. Check that this file was exported by Forktail Doctor"
            ),
            Self::UnsupportedSchema { found, supported } => write!(
                f,
                "schema version {found} is not supported; this build reads version {supported}. Update Forktail Doctor or export the report again with a matching version"
            ),
            Self::InvalidRecord(reason)
            | Self::UnsupportedFormat(reason)
            | Self::Conflict(reason)
            | Self::NotFound(reason)
            | Self::NotTrusted(reason)
            | Self::Storage(reason) => f.write_str(reason),
            Self::NewerDatabase { found, supported } => write!(
                f,
                "the local database has version {found}; this build supports up to {supported}. Update Forktail Doctor. The database was not changed"
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}
