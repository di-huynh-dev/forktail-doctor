CREATE TABLE sources (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    record TEXT NOT NULL
) STRICT;

CREATE TABLE jobs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id TEXT NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    slot TEXT NOT NULL,
    state TEXT NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 0,
    created_ms INTEGER NOT NULL,
    started_ms INTEGER,
    finished_ms INTEGER,
    retry_ms INTEGER,
    observed_ms INTEGER,
    detail TEXT,
    UNIQUE (source_id, slot)
) STRICT;

CREATE UNIQUE INDEX jobs_one_running ON jobs (source_id) WHERE state = 'running';

CREATE TABLE notices (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    finding_key TEXT NOT NULL,
    event TEXT NOT NULL,
    state_version TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    seen INTEGER NOT NULL DEFAULT 0,
    record TEXT NOT NULL,
    UNIQUE (project_id, finding_key, event, state_version)
) STRICT;

CREATE TABLE advisories (
    provider TEXT NOT NULL,
    id TEXT NOT NULL,
    fetched_ms INTEGER NOT NULL,
    record TEXT NOT NULL,
    PRIMARY KEY (provider, id)
) STRICT;
