PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE projects (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    name TEXT NOT NULL,
    root TEXT NOT NULL UNIQUE
) STRICT;
INSERT INTO projects VALUES('prj-4692846fdb01add2','local','shop','/acme/shop');
CREATE TABLE imports (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    format TEXT NOT NULL,
    imported_ms INTEGER NOT NULL, noted INTEGER NOT NULL DEFAULT 1,
    UNIQUE (project_id, key)
) STRICT;
INSERT INTO imports VALUES(1,'prj-4692846fdb01add2','bbb563b6da18fb7c495df4a117e855ae49fb3b20d8af43bf0dfb8a8a9422ec43','sarif',1798280401483,1);
INSERT INTO imports VALUES(2,'prj-4692846fdb01add2','e798fe3b8f43b0d06828ec072d5300bf693ac428db81a0ec268f7b3c6e0a62c7','sarif',1798280401638,1);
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
INSERT INTO runs VALUES('run-83001e98eaa4dc54',1,0,'prj-4692846fdb01add2','Semgrep','project','source_security','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',1780272000000,1,'[{"id":"run-83001e98eaa4dc54","project_id":"prj-4692846fdb01add2","scope":{"text":"project","truncated":false},"revision":{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","confidence":"user_stated"},"producer":{"name":{"text":"Semgrep","truncated":false},"version":{"text":"1.0.0","truncated":false}},"ruleset":{"text":"r1","truncated":false},"observed_at":"2026-06-01T00:00:00Z","imported_at":"2026-12-26T10:20:01.483317Z","status":"complete","attestation":null},[{"category":"source_security","scope":{"text":"project","truncated":false},"checked":null,"skipped":null,"completeness":"complete","reasons":[]}],[]]','[]');
INSERT INTO runs VALUES('run-4ba1d21de4ad6e8c',2,0,'prj-4692846fdb01add2','Semgrep','project','source_security','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',1780358400000,0,'[{"id":"run-4ba1d21de4ad6e8c","project_id":"prj-4692846fdb01add2","scope":{"text":"project","truncated":false},"revision":{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","confidence":"user_stated"},"producer":{"name":{"text":"Semgrep","truncated":false},"version":{"text":"1.0.0","truncated":false}},"ruleset":{"text":"r1","truncated":false},"observed_at":"2026-06-02T00:00:00Z","imported_at":"2026-12-26T10:20:01.638622Z","status":"complete","attestation":null},[{"category":"source_security","scope":{"text":"project","truncated":false},"checked":null,"skipped":null,"completeness":"complete","reasons":[]}],[]]','[]');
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
INSERT INTO findings VALUES('run-83001e98eaa4dc54','f-55fa778dc885d5c2','prj-4692846fdb01add2','3c433a5eaedd011ac42750ac0e9042a3e1f247ca28385695cfb3ad811d988cb0','source_security',2,0,'src/a.ts',0,3,'{"id":"f-55fa778dc885d5c2","key":{"value":"3c433a5eaedd011ac42750ac0e9042a3e1f247ca28385695cfb3ad811d988cb0","strength":"strong"},"rule_id":{"text":"kept","truncated":false},"category":"source_security","original_severity":{"text":"security-severity 5","truncated":false},"severity":"medium","title":{"text":"kept","truncated":false},"location":{"path":"src/a.ts","line":3},"component":null,"installed_version":null,"affected_range":null,"reported_fixes":[],"advisories":[],"reference":null,"suppressed_by_tool":false,"dependency_use":"unknown","brought_in_by":null}');
INSERT INTO findings VALUES('run-4ba1d21de4ad6e8c','f-78f3caa86d7fe2fd','prj-4692846fdb01add2','794ca7bfec282f94aa675c235a4b060a44e9c05352f68c9277b9622a5004b1b3','source_security',0,0,'src/a.ts',0,3,'{"id":"f-78f3caa86d7fe2fd","key":{"value":"794ca7bfec282f94aa675c235a4b060a44e9c05352f68c9277b9622a5004b1b3","strength":"strong"},"rule_id":{"text":"added","truncated":false},"category":"source_security","original_severity":{"text":"security-severity 9.8","truncated":false},"severity":"critical","title":{"text":"added","truncated":false},"location":{"path":"src/a.ts","line":3},"component":null,"installed_version":null,"affected_range":null,"reported_fixes":[],"advisories":[],"reference":null,"suppressed_by_tool":false,"dependency_use":"unknown","brought_in_by":null}');
INSERT INTO findings VALUES('run-4ba1d21de4ad6e8c','f-55fa778dc885d5c2','prj-4692846fdb01add2','3c433a5eaedd011ac42750ac0e9042a3e1f247ca28385695cfb3ad811d988cb0','source_security',2,0,'src/a.ts',0,3,'{"id":"f-55fa778dc885d5c2","key":{"value":"3c433a5eaedd011ac42750ac0e9042a3e1f247ca28385695cfb3ad811d988cb0","strength":"strong"},"rule_id":{"text":"kept","truncated":false},"category":"source_security","original_severity":{"text":"security-severity 5","truncated":false},"severity":"medium","title":{"text":"kept","truncated":false},"location":{"path":"src/a.ts","line":3},"component":null,"installed_version":null,"affected_range":null,"reported_fixes":[],"advisories":[],"reference":null,"suppressed_by_tool":false,"dependency_use":"unknown","brought_in_by":null}');
CREATE TABLE decisions (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    finding_key TEXT NOT NULL,
    disposition TEXT NOT NULL,
    expires_ms INTEGER,
    record TEXT NOT NULL
) STRICT;
INSERT INTO decisions VALUES(1,'dec-b8bdcbd6c38e8093','prj-4692846fdb01add2','3c433a5eaedd011ac42750ac0e9042a3e1f247ca28385695cfb3ad811d988cb0','acknowledged',NULL,'{"id":"dec-b8bdcbd6c38e8093","project_id":"prj-4692846fdb01add2","finding_key":"3c433a5eaedd011ac42750ac0e9042a3e1f247ca28385695cfb3ad811d988cb0","disposition":"acknowledged","rationale":{"text":"tracked","truncated":false},"actor":{"text":"reviewer","truncated":false},"created_at":"2026-12-26T10:20:01.631882Z","expires_at":null,"reviewed":{"severity":"medium","instances":1,"lines":[3]}}');
CREATE TABLE snapshots (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    record TEXT NOT NULL
) STRICT;
INSERT INTO snapshots VALUES(1,'snap-d412bd07743c027d','prj-4692846fdb01add2','{"id":"snap-d412bd07743c027d","run_ids":["run-83001e98eaa4dc54"],"policy_version":null,"evaluated_at":"2026-12-26T10:20:01.500296Z"}');
INSERT INTO snapshots VALUES(2,'snap-113d272824a9477f','prj-4692846fdb01add2','{"id":"snap-113d272824a9477f","run_ids":["run-4ba1d21de4ad6e8c"],"policy_version":null,"evaluated_at":"2026-12-26T10:20:01.643916Z"}');
CREATE TABLE snapshot_runs (
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    PRIMARY KEY (snapshot_id, run_id)
) STRICT;
INSERT INTO snapshot_runs VALUES('snap-d412bd07743c027d','run-83001e98eaa4dc54');
INSERT INTO snapshot_runs VALUES('snap-113d272824a9477f','run-4ba1d21de4ad6e8c');
CREATE TABLE baselines (
    project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id)
) STRICT;
INSERT INTO baselines VALUES('prj-4692846fdb01add2','snap-d412bd07743c027d');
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
INSERT INTO evaluations VALUES(1,'eval-3743b50dd2d2c6cd','prj-4692846fdb01add2','snap-113d272824a9477f','{"verdict":"block","policy":{"name":"security","version":1,"required_categories":["source_security"],"max_age_hours":24,"exceptions":["accepted_risk","false_positive"],"enforced":false},"evaluated_at":"2026-06-02T01:00:00Z","expected_revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expected_revision_source":"user_stated","checks":[{"category":"source_security","tool":{"text":"Semgrep","truncated":false},"scope":{"text":"project","truncated":false},"run_id":"run-4ba1d21de4ad6e8c","provenance":"user_stated","usable":true}],"not_covered":["secrets","dependencies","container","infrastructure"],"snapshot":"snap-113d272824a9477f","baseline":"snap-d412bd07743c027d","evidence":["run-4ba1d21de4ad6e8c"],"violations":[{"code":"NEW_CRITICAL","run_id":"run-4ba1d21de4ad6e8c","finding_id":"f-78f3caa86d7fe2fd","rule_id":"added","detail":null}],"gaps":[],"notes":[]}');
DELETE FROM sqlite_sequence;
INSERT INTO sqlite_sequence VALUES('imports',2);
INSERT INTO sqlite_sequence VALUES('snapshots',2);
INSERT INTO sqlite_sequence VALUES('decisions',1);
INSERT INTO sqlite_sequence VALUES('evaluations',1);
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
COMMIT;
PRAGMA user_version = 5;
