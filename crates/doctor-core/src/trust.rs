use std::collections::BTreeSet;

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::{Engine, prelude::BASE64_STANDARD};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    identity::{digest, sha256_hex},
    import::ImportOptions,
    input::{Limits, ReportBytes},
    model::{
        Category, DeploymentEvidence, DeploymentStatus, DeploymentTarget, Origin, ProjectId,
        Provenance, Revision, RevisionConfidence, Run, TrustedKeyId,
    },
    remote::HttpUrl,
    schema::decode,
    text::SafeText,
};

const SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0];
const KEY_BYTES: usize = 32;
const SIGNATURE_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKey {
    pub id: TrustedKeyId,
    pub project_id: ProjectId,
    pub name: SafeText,
    pub repository: String,
    pub environments: BTreeSet<String>,
    pub public_key: String,
    pub added_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    pub key_id: TrustedKeyId,
    pub key_name: SafeText,
    pub statement_sha256: String,
}

pub struct SignedStatement<'a> {
    pub statement: &'a ReportBytes,
    pub signature: &'a ReportBytes,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Statement {
    Report(ReportStatement),
    Deployment(DeploymentStatement),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportStatement {
    #[serde(rename = "schema_version")]
    _schema_version: u64,
    repository: String,
    revision: String,
    reports: Vec<ReportEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportEntry {
    sha256: String,
    category: Option<Category>,
    scope: Option<String>,
    ruleset: Option<String>,
    tool_version: Option<String>,
    observed_at: Option<Timestamp>,
    skipped: Option<u64>,
    #[serde(default)]
    complete: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeploymentStatement {
    #[serde(rename = "schema_version")]
    _schema_version: u64,
    repository: String,
    environment: String,
    revision: Option<String>,
    artifact: Option<String>,
    #[serde(default)]
    includes: Vec<String>,
    status: DeploymentStatus,
    occurred_at: Timestamp,
    link: Option<String>,
}

impl TrustedKey {
    pub fn new(
        project_id: ProjectId,
        name: &str,
        repository: &str,
        environments: BTreeSet<String>,
        public_key: &[u8],
        added_at: Timestamp,
    ) -> Result<Self> {
        if name.trim().is_empty() || repository.trim().is_empty() {
            return Err(Error::InvalidRecord(
                "a trusted key needs a name and a repository",
            ));
        }
        let key = parse_public_key(public_key)?;
        let places = [project_id.as_str(), repository].into_iter();
        let places = places.chain(environments.iter().map(String::as_str));
        let id = digest(std::iter::once(key.as_slice()).chain(places.map(str::as_bytes)));
        Ok(Self {
            id: TrustedKeyId::parse(&format!("key-{}", &id[..16]))?,
            project_id,
            name: SafeText::new(name),
            repository: repository.into(),
            environments,
            public_key: BASE64_STANDARD.encode(key),
            added_at,
        })
    }

    fn verifies(&self, signed: &SignedStatement<'_>, signature: &[u8]) -> bool {
        BASE64_STANDARD.decode(&self.public_key).is_ok_and(|key| {
            UnparsedPublicKey::new(&ED25519, key)
                .verify(signed.statement.as_slice(), signature)
                .is_ok()
        })
    }
}

fn parse_public_key(pem: &[u8]) -> Result<Vec<u8>> {
    let invalid = Error::InvalidRecord(
        "the public key must be an Ed25519 key in PEM form. Create one with openssl genpkey -algorithm ed25519",
    );
    let body: Option<String> = std::str::from_utf8(pem).ok().and_then(|text| {
        text.trim()
            .strip_prefix("-----BEGIN PUBLIC KEY-----")?
            .strip_suffix("-----END PUBLIC KEY-----")
            .map(|body| body.split_whitespace().collect())
    });
    let der = body
        .and_then(|body| BASE64_STANDARD.decode(body).ok())
        .ok_or(invalid.clone())?;
    der.strip_prefix(&SPKI_PREFIX)
        .filter(|key| key.len() == KEY_BYTES)
        .map(<[u8]>::to_vec)
        .ok_or(invalid)
}

fn read_signature(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() == SIGNATURE_BYTES {
        return Some(bytes.to_vec());
    }
    let text: String = std::str::from_utf8(bytes)
        .ok()?
        .split_whitespace()
        .collect();
    BASE64_STANDARD
        .decode(text)
        .ok()
        .filter(|signature| signature.len() == SIGNATURE_BYTES)
}

fn verify<'k>(
    signed: &SignedStatement<'_>,
    keys: &'k [TrustedKey],
) -> Result<(&'k TrustedKey, Attestation, Statement)> {
    if keys.is_empty() {
        return Err(Error::NotTrusted(
            "this project has no trusted key. Add one with trust add",
        ));
    }
    let key = read_signature(signed.signature.as_slice())
        .and_then(|signature| keys.iter().find(|key| key.verifies(signed, &signature)))
        .ok_or(Error::NotTrusted(
            "the signature does not match any trusted key of this project",
        ))?;
    let statement = decode(signed.statement.as_slice(), &Limits::DEFAULT)?;
    let repository = match &statement {
        Statement::Report(report) => &report.repository,
        Statement::Deployment(deployment) => &deployment.repository,
    };
    if *repository != key.repository {
        return Err(Error::NotTrusted(
            "the statement is about another repository than the trusted key",
        ));
    }
    let attestation = Attestation {
        key_id: key.id.clone(),
        key_name: key.name.clone(),
        statement_sha256: sha256_hex(signed.statement.as_slice()),
    };
    Ok((key, attestation, statement))
}

pub fn attested_options(
    signed: &SignedStatement<'_>,
    report: &ReportBytes,
    keys: &[TrustedKey],
) -> Result<ImportOptions> {
    let (_, attestation, statement) = verify(signed, keys)?;
    let Statement::Report(statement) = statement else {
        return Err(Error::NotTrusted("this statement is not about a report"));
    };
    let hash = sha256_hex(report.as_slice());
    let entry = statement
        .reports
        .into_iter()
        .find(|entry| entry.sha256.eq_ignore_ascii_case(&hash))
        .ok_or(Error::NotTrusted(
            "the report is not listed in the signed statement, or it was changed after signing",
        ))?;
    Ok(ImportOptions {
        category: entry.category,
        scope: entry.scope,
        revision: Some(reported(&statement.revision)?),
        ruleset: entry.ruleset,
        producer_version: entry.tool_version,
        observed_at: entry.observed_at,
        skipped: entry.skipped,
        confirm_complete: entry.complete,
        lockfile: None,
        tool_run: None,
        data: None,
        attestation: Some(attestation),
        origin: Origin::Imported,
    })
}

pub fn attested_deployment(
    signed: &SignedStatement<'_>,
    project_id: &ProjectId,
    keys: &[TrustedKey],
    now: Timestamp,
) -> Result<DeploymentEvidence> {
    let (key, attestation, statement) = verify(signed, keys)?;
    let Statement::Deployment(statement) = statement else {
        return Err(Error::NotTrusted(
            "this statement is not about a deployment",
        ));
    };
    if !key.environments.contains(&statement.environment) {
        return Err(Error::NotTrusted(
            "the trusted key may not confirm deployments to this environment",
        ));
    }
    if statement.occurred_at > now {
        return Err(Error::InvalidRecord("the deployment is in the future"));
    }
    let target = match (&statement.revision, &statement.artifact) {
        (Some(revision), None) => DeploymentTarget::Revision(reported(revision)?),
        (None, Some(artifact)) if is_immutable(artifact) => {
            DeploymentTarget::Artifact(SafeText::new(artifact))
        }
        _ => {
            return Err(Error::InvalidRecord(
                "a signed deployment needs either a revision or an artifact that ends with sha256: and its digest",
            ));
        }
    };
    let link = match &statement.link {
        Some(link) => Some(HttpUrl::parse(link).ok_or(Error::InvalidRecord(
            "the link must be a web address without a password",
        ))?),
        None => None,
    };
    Ok(DeploymentEvidence {
        project_id: project_id.clone(),
        environment: SafeText::new(&statement.environment),
        target,
        includes: statement
            .includes
            .iter()
            .map(|id| reported(id))
            .collect::<Result<_>>()?,
        occurred_at: statement.occurred_at,
        status: statement.status,
        provider: key.name.clone(),
        link,
        attestation: Some(attestation),
    })
}

fn reported(id: &str) -> Result<Revision> {
    Revision::new(id, RevisionConfidence::ProducerReported)
}

fn is_immutable(artifact: &str) -> bool {
    artifact.rsplit_once("sha256:").is_some_and(|(_, hash)| {
        hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

pub fn is_verified(attestation: Option<&Attestation>, trusted: &BTreeSet<TrustedKeyId>) -> bool {
    attestation.is_some_and(|attestation| trusted.contains(&attestation.key_id))
}

pub fn provenance(run: &Run, trusted: &BTreeSet<TrustedKeyId>) -> Provenance {
    if is_verified(run.attestation.as_ref(), trusted) {
        return Provenance::Verified;
    }
    match run.revision.as_ref().map(Revision::confidence) {
        Some(RevisionConfidence::ProducerReported) => Provenance::ProducerReported,
        Some(RevisionConfidence::UserStated) => Provenance::UserStated,
        None => Provenance::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_ed25519_public_keys() {
        let pem = |bytes: &[u8]| {
            format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                BASE64_STANDARD.encode(bytes)
            )
        };
        let der = [&SPKI_PREFIX[..], &[9; 32]].concat();
        assert_eq!(parse_public_key(pem(&der).as_bytes()).unwrap(), [9; 32]);
        for bad in [
            pem(&der[..43]),
            pem(&[9; 44]),
            pem(&der).replace("PUBLIC", "PRIVATE"),
            String::new(),
        ] {
            assert!(parse_public_key(bad.as_bytes()).is_err());
        }
    }

    #[test]
    fn reads_raw_and_base64_signatures() {
        let raw = [7; 64];
        let text = format!("{}\n", BASE64_STANDARD.encode(raw));
        assert_eq!(read_signature(&raw).unwrap(), raw);
        assert_eq!(read_signature(text.as_bytes()).unwrap(), raw);
        assert_eq!(read_signature(b"AAAA"), None);
    }

    #[test]
    fn only_a_digest_names_an_artifact_for_good() {
        let hash = "a".repeat(64);
        assert!(is_immutable(&format!("ghcr.io/acme/shop@sha256:{hash}")));
        assert!(!is_immutable("ghcr.io/acme/shop:latest"));
        assert!(!is_immutable(&format!("sha256:{hash}0")));
    }
}
