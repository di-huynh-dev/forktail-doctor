CREATE TABLE advisory_snapshots (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL,
    record TEXT NOT NULL,
    content BLOB
) STRICT;

CREATE INDEX advisory_snapshots_by_source ON advisory_snapshots (source, seq DESC);

CREATE TABLE current_advisories (
    source TEXT PRIMARY KEY,
    snapshot_id TEXT NOT NULL REFERENCES advisory_snapshots(id)
) STRICT;

CREATE TABLE advisory_attempts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT,
    attempted_ms INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    record TEXT NOT NULL
) STRICT;

CREATE INDEX advisory_attempts_by_source ON advisory_attempts (source, seq DESC);

CREATE TABLE inventories (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    record TEXT NOT NULL,
    PRIMARY KEY (project_id, fingerprint)
) STRICT;

CREATE TABLE assessments (
    run_id TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scope TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    snapshot_id TEXT NOT NULL REFERENCES advisory_snapshots(id),
    reassessed INTEGER NOT NULL,
    record TEXT NOT NULL,
    FOREIGN KEY (project_id, fingerprint) REFERENCES inventories(project_id, fingerprint)
) STRICT;

CREATE INDEX assessments_by_scope ON assessments (project_id, scope);
