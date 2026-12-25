CREATE TABLE deployments (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment TEXT NOT NULL,
    occurred_ms INTEGER NOT NULL,
    record TEXT NOT NULL
) STRICT;

CREATE INDEX deployments_latest ON deployments (project_id, environment, occurred_ms DESC, seq DESC);

CREATE TABLE fix_steps (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    finding_key TEXT NOT NULL,
    record TEXT NOT NULL
) STRICT;

CREATE INDEX fix_steps_by_finding ON fix_steps (project_id, finding_key, seq);

CREATE TABLE passports (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    record TEXT NOT NULL
) STRICT;
