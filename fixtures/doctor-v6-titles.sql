PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE projects (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    name TEXT NOT NULL,
    root TEXT NOT NULL UNIQUE
) STRICT;
INSERT INTO projects VALUES('prj-0aeeefba26b214e2','local','app','/acme/app');
CREATE TABLE imports (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    format TEXT NOT NULL,
    imported_ms INTEGER NOT NULL, noted INTEGER NOT NULL DEFAULT 1,
    UNIQUE (project_id, key)
) STRICT;
INSERT INTO imports VALUES(1,'prj-0aeeefba26b214e2','488e8614fa9d016cb9aa78031ee150ca34ee836f3dd7356869dd684df95bb0f7','sarif',1798284435140,1);
INSERT INTO imports VALUES(2,'prj-0aeeefba26b214e2','6db93fe99490fcad910825dd10ac4ccc512bd3083dc0a8f0e6c9e4d33bcf08f0','sarif',1798284435140,1);
CREATE TABLE runs (
    id TEXT PRIMARY KEY,
    import_seq INTEGER NOT NULL REFERENCES imports(seq) ON DELETE CASCADE,
    run_index INTEGER NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    tool TEXT NOT NULL,
    scope TEXT NOT NULL,
    category TEXT NOT NULL,
    revision TEXT,
    order_ms INTEGER NOT NULL,
    pinned INTEGER NOT NULL DEFAULT 0,
    record TEXT NOT NULL,
    components TEXT NOT NULL,
    UNIQUE (import_seq, run_index)
) STRICT;
INSERT INTO runs VALUES('run-ebd749e3fb43cd60',1,0,'prj-0aeeefba26b214e2','acme-all','project','unknown',NULL,1780272000000,0,'[{"id":"run-ebd749e3fb43cd60","project_id":"prj-0aeeefba26b214e2","scope":{"text":"project","truncated":false},"revision":null,"producer":{"name":{"text":"acme-all","truncated":false},"version":null},"ruleset":{"text":"sha256:b90bbe73d5e92f5859aa95daec5bf6ef8886f2e9fa9287a6f1cd9b5a7a8cbded","truncated":false},"observed_at":"2026-06-01T00:00:00Z","imported_at":"2026-12-26T11:27:15.140632Z","status":"complete","attestation":null,"origin":"imported","input_sha256":"c62c65cfeb12f816c9124a0ac76b52ebaa3bc8a5e2796097c7df56362099073c","data":null},[{"category":"unknown","scope":{"text":"project","truncated":false},"checked":null,"skipped":null,"completeness":"complete","reasons":[]}],["REVISION_UNKNOWN"]]','[]');
INSERT INTO runs VALUES('run-948ffa5416e3bd7f',2,0,'prj-0aeeefba26b214e2','acme-all','project','unknown',NULL,1780358400000,0,'[{"id":"run-948ffa5416e3bd7f","project_id":"prj-0aeeefba26b214e2","scope":{"text":"project","truncated":false},"revision":null,"producer":{"name":{"text":"acme-all","truncated":false},"version":null},"ruleset":{"text":"sha256:b90bbe73d5e92f5859aa95daec5bf6ef8886f2e9fa9287a6f1cd9b5a7a8cbded","truncated":false},"observed_at":"2026-06-02T00:00:00Z","imported_at":"2026-12-26T11:27:15.140632Z","status":"complete","attestation":null,"origin":"imported","input_sha256":"eae09042f0d72e22f68e352957617620260f2e258648c6dd99b9c7fabab819d6","data":null},[{"category":"unknown","scope":{"text":"project","truncated":false},"checked":null,"skipped":null,"completeness":"complete","reasons":[]}],["REVISION_UNKNOWN"]]','[]');
CREATE TABLE findings (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    key TEXT NOT NULL,
    category TEXT NOT NULL,
    severity INTEGER NOT NULL,
    no_path INTEGER NOT NULL,
    path TEXT NOT NULL,
    no_line INTEGER NOT NULL,
    line INTEGER NOT NULL,
    record TEXT NOT NULL,
    PRIMARY KEY (run_id, id)
) STRICT;
INSERT INTO findings VALUES('run-948ffa5416e3bd7f','f-c8d512200f0a4d9c','prj-0aeeefba26b214e2','d150b4d482a65afd2833492329fd221b8afda48518f07ee8da9bd951f67b2cdf','unknown',0,1,'',1,0,'{"id":"f-c8d512200f0a4d9c","key":{"value":"d150b4d482a65afd2833492329fd221b8afda48518f07ee8da9bd951f67b2cdf","strength":"weak"},"rule_id":{"text":"two-kinds","truncated":false},"category":"unknown","original_severity":{"text":"security-severity 9.8","truncated":false},"severity":"critical","title":{"text":"SYNTHETIC-MARKER-7Q","truncated":false},"location":null,"component":null,"installed_version":null,"affected_range":null,"reported_fixes":[],"advisories":[],"reference":null,"suppressed_by_tool":false,"dependency_use":"unknown","brought_in_by":null}');
INSERT INTO findings VALUES('run-948ffa5416e3bd7f','f-eb04c9adc7691fdb','prj-0aeeefba26b214e2','1cf35430ca80d6b69b5568c90f3358852b71eb05826cab5b78ff8073d5156af7','infrastructure',2,1,'',1,0,'{"id":"f-eb04c9adc7691fdb","key":{"value":"1cf35430ca80d6b69b5568c90f3358852b71eb05826cab5b78ff8073d5156af7","strength":"weak"},"rule_id":{"text":"open-port","truncated":false},"category":"infrastructure","original_severity":{"text":"security-severity 5","truncated":false},"severity":"medium","title":{"text":"Synthetic open port","truncated":false},"location":null,"component":null,"installed_version":null,"affected_range":null,"reported_fixes":[],"advisories":[],"reference":null,"suppressed_by_tool":false,"dependency_use":"unknown","brought_in_by":null}');
CREATE TABLE decisions (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    finding_key TEXT NOT NULL,
    disposition TEXT NOT NULL,
    expires_ms INTEGER,
    record TEXT NOT NULL
) STRICT;
CREATE TABLE snapshots (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    record TEXT NOT NULL
) STRICT;
CREATE TABLE snapshot_runs (
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    PRIMARY KEY (snapshot_id, run_id)
) STRICT;
CREATE TABLE baselines (
    project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id)
) STRICT;
CREATE TABLE sources (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    record TEXT NOT NULL
) STRICT;
INSERT INTO sources VALUES('src-729e0e5225defc7b','prj-0aeeefba26b214e2','{"id":"src-729e0e5225defc7b","project_id":"prj-0aeeefba26b214e2","source":{"kind":"folder","path":"/acme/reports","format":"sarif","scope":null,"category":null,"ruleset":null},"schedule":{"repeat":{"kind":"manual"},"time_zone":"UTC","enabled":false}}');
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
INSERT INTO jobs VALUES(1,'src-729e0e5225defc7b','manual-1798284435140','completed',1,1798284435140,1798284435140,1798284435140,NULL,1780358400000,'2 new reports, 0 seen before, 0 unreadable, 0 older files over the limit');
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
INSERT INTO notices VALUES(1,'prj-0aeeefba26b214e2','d150b4d482a65afd2833492329fd221b8afda48518f07ee8da9bd951f67b2cdf','new_critical','first',1798284435140,0,'{"event":"new_critical","project_id":"prj-0aeeefba26b214e2","run_id":"run-948ffa5416e3bd7f","finding_id":"f-c8d512200f0a4d9c","title":"SYNTHETIC-MARKER-7Q","created_at":"2026-12-26T11:27:15.140632Z"}');
CREATE TABLE advisories (
    provider TEXT NOT NULL,
    id TEXT NOT NULL,
    fetched_ms INTEGER NOT NULL,
    record TEXT NOT NULL,
    PRIMARY KEY (provider, id)
) STRICT;
CREATE TABLE deployments (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment TEXT NOT NULL,
    occurred_ms INTEGER NOT NULL,
    record TEXT NOT NULL
) STRICT;
CREATE TABLE fix_steps (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    finding_key TEXT NOT NULL,
    record TEXT NOT NULL
) STRICT;
CREATE TABLE passports (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    record TEXT NOT NULL
) STRICT;
CREATE TABLE trusted_keys (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    record TEXT NOT NULL
) STRICT;
CREATE TABLE evaluations (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    record TEXT NOT NULL
) STRICT;
CREATE TABLE expected_scopes (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    record TEXT NOT NULL
) STRICT;
DELETE FROM sqlite_sequence;
INSERT INTO sqlite_sequence VALUES('jobs',1);
INSERT INTO sqlite_sequence VALUES('imports',2);
INSERT INTO sqlite_sequence VALUES('notices',1);
CREATE INDEX runs_latest ON runs (project_id, tool, scope, order_ms DESC, import_seq DESC);
CREATE INDEX findings_order ON findings (severity, project_id, no_path, path, no_line, line, id);
CREATE INDEX findings_key ON findings (project_id, key);
CREATE INDEX decisions_latest ON decisions (project_id, finding_key, seq DESC);
CREATE INDEX snapshot_runs_by_run ON snapshot_runs (run_id);
CREATE UNIQUE INDEX jobs_one_running ON jobs (source_id) WHERE state = 'running';
CREATE INDEX deployments_latest ON deployments (project_id, environment, occurred_ms DESC, seq DESC);
CREATE INDEX fix_steps_by_finding ON fix_steps (project_id, finding_key, seq);
CREATE INDEX trusted_keys_by_project ON trusted_keys (project_id);
CREATE INDEX evaluations_by_snapshot ON evaluations (snapshot_id);
CREATE INDEX evaluations_by_project ON evaluations (project_id);
CREATE INDEX expected_scopes_by_project ON expected_scopes (project_id, seq DESC);
COMMIT;
PRAGMA user_version = 6;
