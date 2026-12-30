CREATE TABLE IF NOT EXISTS accounts (
    name text PRIMARY KEY, provider text NOT NULL, runner text NOT NULL,
    label text NOT NULL DEFAULT '', plan_tag text NOT NULL DEFAULT '',
    probe_priority smallint, min_reset_at bigint, probe_reset_at bigint,
    enabled boolean NOT NULL DEFAULT true, wake boolean NOT NULL DEFAULT true,
    redeem boolean NOT NULL DEFAULT false, smart_redeem boolean NOT NULL DEFAULT false,
    poll_seconds integer NOT NULL DEFAULT 600 CHECK (poll_seconds BETWEEN 10 AND 86400),
    min_poll_seconds integer NOT NULL DEFAULT 60 CHECK (min_poll_seconds BETWEEN 10 AND 86400),
    accel_ratio double precision NOT NULL DEFAULT 0.25 CHECK (accel_ratio > 0 AND accel_ratio <= 1),
    lead_seconds integer NOT NULL DEFAULT 300 CHECK (lead_seconds BETWEEN 15 AND 2592000),
    targets jsonb, wake_models jsonb NOT NULL DEFAULT '{}', identity jsonb NOT NULL DEFAULT '{}', generation text,
    last_snapshot bigint, last_seen bigint, due_at bigint NOT NULL DEFAULT 0,
    check_only boolean NOT NULL DEFAULT false,
    status text NOT NULL DEFAULT 'awaiting_login', error text, failures integer NOT NULL DEFAULT 0,
    window_modes jsonb, probe_configs jsonb NOT NULL DEFAULT '{}', probe_state jsonb NOT NULL DEFAULT '{}',
    trashed_at bigint, trash_reason text NOT NULL DEFAULT ''
);
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS label text NOT NULL DEFAULT '';
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS plan_tag text NOT NULL DEFAULT '';
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS probe_priority smallint;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS min_reset_at bigint;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS probe_reset_at bigint;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS smart_redeem boolean NOT NULL DEFAULT false;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS window_modes jsonb;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS wake_models jsonb NOT NULL DEFAULT '{}';
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS probe_configs jsonb NOT NULL DEFAULT '{}';
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS probe_state jsonb NOT NULL DEFAULT '{}';
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS check_only boolean NOT NULL DEFAULT false;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS trashed_at bigint;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS trash_reason text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS accounts_due ON accounts(runner, due_at) WHERE enabled;
CREATE INDEX IF NOT EXISTS accounts_trashed ON accounts(trashed_at DESC) WHERE trashed_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS accounts_probe ON accounts(provider, probe_priority, last_seen)
    WHERE enabled AND probe_priority IS NOT NULL;
CREATE TABLE IF NOT EXISTS applied_migrations (name text PRIMARY KEY);
CREATE TABLE IF NOT EXISTS price_catalogs (
    runner text PRIMARY KEY, release text NOT NULL, wanted text NOT NULL, day date NOT NULL,
    checked_at bigint NOT NULL, retry_at bigint NOT NULL, catalog_hashes jsonb NOT NULL DEFAULT '[]',
    sources jsonb NOT NULL, errors jsonb NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS codex_account_identity ON accounts
    ((identity->>'user'), (COALESCE(identity->>'workspace','')))
    WHERE provider='codex' AND identity->>'user' IS NOT NULL;
CREATE TABLE IF NOT EXISTS runners (
    name text PRIMARY KEY, last_seen bigint NOT NULL, architecture text NOT NULL, clients jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshots (
    id bigserial PRIMARY KEY, account text NOT NULL REFERENCES accounts(name) ON UPDATE CASCADE, generation text NOT NULL,
    at bigint NOT NULL, reason text NOT NULL, data jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS snapshots_account ON snapshots(account, id DESC);
CREATE INDEX IF NOT EXISTS accounts_last_snapshot ON accounts(last_snapshot) WHERE last_snapshot IS NOT NULL;
CREATE TABLE IF NOT EXISTS window_resets (
    account text NOT NULL REFERENCES accounts(name) ON UPDATE CASCADE, generation text NOT NULL,
    pool text NOT NULL, window_id text NOT NULL, reset_at bigint NOT NULL,
    PRIMARY KEY(account,generation,pool,window_id,reset_at)
);
CREATE TABLE IF NOT EXISTS actions (
    id bigserial PRIMARY KEY, account text NOT NULL REFERENCES accounts(name) ON UPDATE CASCADE, generation text NOT NULL,
    kind text NOT NULL, target text NOT NULL, event_key text NOT NULL, request_id uuid NOT NULL,
    state text NOT NULL, due_at bigint NOT NULL, expires bigint, created_at bigint NOT NULL,
    attempts integer NOT NULL DEFAULT 0, attempted_at bigint, outcome text,
    context jsonb NOT NULL DEFAULT '{}', evidence jsonb NOT NULL DEFAULT '{}',
    UNIQUE(account, generation, kind, event_key)
);
CREATE INDEX IF NOT EXISTS actions_active ON actions(account, generation, due_at)
    WHERE state IN ('pending','dispatching','observe');
CREATE INDEX IF NOT EXISTS actions_account_recent ON actions(account, id DESC);
CREATE INDEX IF NOT EXISTS actions_active_due ON actions(due_at)
    WHERE state IN ('pending','dispatching','observe','verify');
CREATE UNIQUE INDEX IF NOT EXISTS one_pending_wake ON actions(account, generation, target)
    WHERE kind='wake' AND state='pending';
CREATE TABLE IF NOT EXISTS jobs (
    name text PRIMARY KEY, runner text NOT NULL, entry text NOT NULL, period integer NOT NULL CHECK(period >= 10),
    due_at bigint NOT NULL, enabled boolean NOT NULL DEFAULT true
);
CREATE INDEX IF NOT EXISTS jobs_due ON jobs(runner, due_at) WHERE enabled;
CREATE TABLE IF NOT EXISTS job_runs (
    id bigserial PRIMARY KEY, job text NOT NULL REFERENCES jobs(name), scheduled_at bigint NOT NULL,
    started_at bigint NOT NULL, finished_at bigint, result text NOT NULL, UNIQUE(job, scheduled_at)
);
CREATE TABLE IF NOT EXISTS probe_policies (
    provider text PRIMARY KEY, enabled boolean NOT NULL DEFAULT true,
    probe_seconds integer NOT NULL DEFAULT 600 CHECK (probe_seconds BETWEEN 1 AND 18000),
    min_probe_seconds integer NOT NULL DEFAULT 60 CHECK (min_probe_seconds BETWEEN 1 AND 18000),
    accel_ratios jsonb NOT NULL DEFAULT '[0.25, 0.5]'::jsonb,
    last_probe_at bigint NOT NULL DEFAULT 0, state jsonb NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS account_redirects (
    old_name text PRIMARY KEY, new_name text NOT NULL, created_at bigint NOT NULL
);
CREATE TABLE IF NOT EXISTS global_reset_events (
    id bigserial PRIMARY KEY, provider text NOT NULL, detected_at bigint NOT NULL,
    confirmed_at bigint, outcome text NOT NULL, trigger_account text NOT NULL,
    verifier_account text, affected_accounts integer NOT NULL DEFAULT 0,
    detail jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS global_reset_events_recent ON global_reset_events(id DESC);
CREATE TABLE IF NOT EXISTS admin_users (
    id bigserial PRIMARY KEY,
    username text UNIQUE NOT NULL,
    password_hash text NOT NULL,
    totp_secret text,
    last_totp_step bigint NOT NULL DEFAULT 0,
    role text NOT NULL DEFAULT 'admin' CHECK (role IN ('viewer', 'operator', 'admin')),
    disabled boolean NOT NULL DEFAULT false,
    created_at bigint NOT NULL,
    last_login_at bigint,
    auth_version integer NOT NULL DEFAULT 1
);
ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS auth_version integer NOT NULL DEFAULT 1;
CREATE TABLE IF NOT EXISTS admin_sessions (
    token_sha256 text PRIMARY KEY,
    user_id bigint NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    csrf_token text NOT NULL,
    issued_at bigint NOT NULL,
    idle_expires_at bigint NOT NULL,
    abs_expires_at bigint NOT NULL,
    client_ip text NOT NULL DEFAULT '',
    user_agent text NOT NULL DEFAULT '',
    auth_listener text NOT NULL DEFAULT 'unknown',
    mfa_verified boolean NOT NULL DEFAULT FALSE,
    auth_version integer NOT NULL DEFAULT 0
);
ALTER TABLE admin_sessions ADD COLUMN IF NOT EXISTS auth_listener text NOT NULL DEFAULT 'unknown';
ALTER TABLE admin_sessions ADD COLUMN IF NOT EXISTS mfa_verified boolean NOT NULL DEFAULT FALSE;
ALTER TABLE admin_sessions ADD COLUMN IF NOT EXISTS auth_version integer NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS admin_sessions_expiry ON admin_sessions(idle_expires_at);
CREATE TABLE IF NOT EXISTS console_key_meta (
    id smallint PRIMARY KEY CHECK (id = 1),
    fingerprint text NOT NULL,
    rotated_at bigint NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS auth_audit_log (
    id bigserial PRIMARY KEY,
    at bigint NOT NULL,
    username text NOT NULL DEFAULT '',
    event text NOT NULL,
    client_ip text NOT NULL DEFAULT '',
    detail jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS auth_audit_recent ON auth_audit_log(id DESC);
CREATE INDEX IF NOT EXISTS auth_audit_failures ON auth_audit_log(event, at);
CREATE TABLE IF NOT EXISTS console_settings (
    key text PRIMARY KEY,
    value jsonb NOT NULL,
    updated_at bigint NOT NULL,
    updated_by text NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS probe_results (
    id bigserial PRIMARY KEY,
    account text NOT NULL REFERENCES accounts(name) ON UPDATE CASCADE ON DELETE CASCADE,
    provider text NOT NULL,
    pool text NOT NULL,
    template text NOT NULL,
    model text NOT NULL DEFAULT '',
    effort text NOT NULL DEFAULT '',
    trigger text NOT NULL DEFAULT 'manual',
    at bigint NOT NULL,
    elapsed_ms integer NOT NULL DEFAULT 0,
    status text NOT NULL DEFAULT 'ok',
    score_passed integer,
    score_total integer,
    summary text NOT NULL DEFAULT '',
    prompt text NOT NULL DEFAULT '',
    reply text NOT NULL DEFAULT '',
    has_html boolean NOT NULL DEFAULT false,
    analysis jsonb NOT NULL DEFAULT '{}',
    fingerprint jsonb
);
CREATE INDEX IF NOT EXISTS probe_results_account ON probe_results(account, id DESC);
CREATE INDEX IF NOT EXISTS probe_results_template ON probe_results(template, id DESC);
CREATE INDEX IF NOT EXISTS probe_results_at ON probe_results(at DESC);
CREATE INDEX IF NOT EXISTS probe_results_pool_tpl ON probe_results(account, pool, template, at DESC, id DESC);
CREATE INDEX IF NOT EXISTS probe_results_model_fp ON probe_results(model, account, at DESC, id DESC) WHERE fingerprint IS NOT NULL;
CREATE TABLE IF NOT EXISTS probe_jobs (
    id text PRIMARY KEY,
    account text NOT NULL REFERENCES accounts(name) ON UPDATE CASCADE ON DELETE CASCADE,
    pool text NOT NULL DEFAULT '',
    template text NOT NULL,
    status text NOT NULL DEFAULT 'queued',
    created_at bigint NOT NULL,
    started_at bigint,
    finished_at bigint,
    result_id bigint,
    error text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS probe_jobs_account ON probe_jobs(account, created_at DESC);
CREATE TABLE IF NOT EXISTS alert_deliveries (
    event_type text NOT NULL,
    scope_key text NOT NULL,
    last_sent_at bigint NOT NULL,
    last_status text NOT NULL DEFAULT 'ok',
    last_detail text NOT NULL DEFAULT '',
    claim_token text NOT NULL DEFAULT '',
    claim_expires_at bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (event_type, scope_key)
);
ALTER TABLE alert_deliveries ADD COLUMN IF NOT EXISTS claim_token text NOT NULL DEFAULT '';
ALTER TABLE alert_deliveries ADD COLUMN IF NOT EXISTS claim_expires_at bigint NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS alert_deliveries_sent ON alert_deliveries(last_sent_at);
