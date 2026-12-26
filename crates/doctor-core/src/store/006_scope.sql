CREATE TABLE expected_scopes (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    record TEXT NOT NULL
) STRICT;

CREATE INDEX expected_scopes_by_project ON expected_scopes (project_id, seq DESC);
