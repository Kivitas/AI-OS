PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_heartbeat TEXT
);

CREATE TABLE IF NOT EXISTS policies (
    agent_id TEXT PRIMARY KEY,
    policy_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS memory_kv (
    namespace TEXT NOT NULL,
    key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    expires_at REAL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(namespace, key)
);

CREATE TABLE IF NOT EXISTS episodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    data_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    topic TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    trace_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    command TEXT NOT NULL,
    args_json TEXT NOT NULL,
    ok INTEGER NOT NULL,
    exit_code INTEGER NOT NULL,
    duration_ms REAL NOT NULL,
    error_code TEXT,
    prev_hash TEXT,
    entry_hash TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sim_balances (
    chain TEXT NOT NULL,
    address TEXT NOT NULL,
    balance_base TEXT NOT NULL DEFAULT '0',
    updated_at TEXT NOT NULL,
    PRIMARY KEY(chain, address)
);

CREATE TABLE IF NOT EXISTS sim_nonces (
    chain TEXT NOT NULL,
    address TEXT NOT NULL,
    nonce INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(chain, address)
);

CREATE TABLE IF NOT EXISTS sim_transactions (
    tx_hash TEXT PRIMARY KEY,
    chain TEXT NOT NULL,
    from_addr TEXT NOT NULL,
    to_addr TEXT NOT NULL,
    amount_base TEXT NOT NULL,
    nonce INTEGER NOT NULL,
    raw_tx TEXT,
    signature TEXT,
    status TEXT NOT NULL,
    memo TEXT,
    agent_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sim_escrows (
    escrow_id TEXT PRIMARY KEY,
    chain TEXT NOT NULL,
    depositor TEXT NOT NULL,
    beneficiary TEXT NOT NULL,
    arbiter TEXT NOT NULL,
    amount_base TEXT NOT NULL,
    status TEXT NOT NULL,
    condition TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    chain TEXT NOT NULL,
    from_addr TEXT NOT NULL,
    to_addr TEXT NOT NULL,
    amount_base TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    reason TEXT,
    decided_by TEXT,
    decided_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plugins_state (
    name TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1,
    config_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_tokens (
    token_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    scopes_json TEXT NOT NULL DEFAULT '["*"]',
    expires_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    agent_id TEXT NOT NULL,
    command TEXT NOT NULL,
    idem_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    result_json TEXT NOT NULL,
    expires_at REAL NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(agent_id, command, idem_key)
);

CREATE TABLE IF NOT EXISTS wallet_transactions (
    tx_hash TEXT PRIMARY KEY,
    chain TEXT NOT NULL,
    from_addr TEXT NOT NULL,
    to_addr TEXT NOT NULL,
    amount_base TEXT NOT NULL,
    status TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    command TEXT NOT NULL,
    args_json TEXT NOT NULL,
    status TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 0,
    attempt INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 1,
    run_after REAL NOT NULL DEFAULT 0,
    result_json TEXT,
    error_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS timers (
    timer_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    interval_s REAL NOT NULL,
    command TEXT NOT NULL,
    args_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    next_run_at REAL NOT NULL,
    last_run_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workflows (
    run_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    dag_json TEXT NOT NULL,
    results_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_topic_id ON events(topic, id);
CREATE INDEX IF NOT EXISTS idx_episodes_agent_kind_created ON episodes(agent_id, kind, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_log_agent_created ON audit_log(agent_id, created_at);
CREATE INDEX IF NOT EXISTS idx_sim_transactions_chain_from_created ON sim_transactions(chain, from_addr, created_at);
CREATE INDEX IF NOT EXISTS idx_approvals_status_created ON approvals(status, created_at);
CREATE INDEX IF NOT EXISTS idx_agent_tokens_agent_id ON agent_tokens(agent_id);
CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_keys(expires_at);
CREATE INDEX IF NOT EXISTS idx_wallet_transactions_agent_created ON wallet_transactions(agent_id, created_at);
CREATE INDEX IF NOT EXISTS idx_jobs_status_run_after ON jobs(status, run_after, priority DESC, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_timers_enabled_next_run ON timers(enabled, next_run_at);
CREATE INDEX IF NOT EXISTS idx_workflows_status_created ON workflows(status, created_at);

CREATE TABLE IF NOT EXISTS episode_tags (
    episode_id INTEGER NOT NULL,
    tag TEXT NOT NULL,
    PRIMARY KEY(tag, episode_id)
);

CREATE INDEX IF NOT EXISTS idx_episode_tags_episode_id ON episode_tags(episode_id);

CREATE TABLE IF NOT EXISTS memory_vectors (
    doc_kind TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    dim INTEGER NOT NULL,
    vec_json TEXT NOT NULL,
    norm REAL NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(doc_kind, doc_id)
);

CREATE INDEX IF NOT EXISTS idx_memory_vectors_scope ON memory_vectors(doc_kind, namespace, agent_id);

CREATE TABLE IF NOT EXISTS providers (
    provider_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    base_url TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    requires_key INTEGER NOT NULL DEFAULT 1,
    meta_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS provider_credentials (
    cred_id TEXT PRIMARY KEY,
    provider_id TEXT NOT NULL,
    label TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    nonce TEXT NOT NULL,
    key_hint TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_ok_at TEXT,
    FOREIGN KEY(provider_id) REFERENCES providers(provider_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS models (
    provider_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    context_window INTEGER NOT NULL DEFAULT 128000,
    modalities_json TEXT NOT NULL DEFAULT '["text"]',
    price_in_per_m REAL NOT NULL DEFAULT 0.0,
    price_out_per_m REAL NOT NULL DEFAULT 0.0,
    tools_supported INTEGER NOT NULL DEFAULT 1,
    vision_supported INTEGER NOT NULL DEFAULT 0,
    synced_at TEXT NOT NULL,
    PRIMARY KEY(provider_id, model_id)
);

CREATE TABLE IF NOT EXISTS llm_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    run_id TEXT,
    task_id TEXT,
    provider_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    tokens_in INTEGER NOT NULL DEFAULT 0,
    tokens_out INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    latency_ms REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'ok',
    error_code TEXT
);

CREATE TABLE IF NOT EXISTS agent_model_profiles (
    agent_id TEXT PRIMARY KEY,
    default_model TEXT,
    tiers_json TEXT NOT NULL DEFAULT '{}',
    fallback_json TEXT NOT NULL DEFAULT '[]',
    local_only INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS budgets (
    scope_type TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    max_usd_day REAL,
    max_usd_total REAL,
    max_tokens_day INTEGER,
    max_tokens_total INTEGER,
    hard_stop INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(scope_type, scope_id)
);

CREATE TABLE IF NOT EXISTS agent_runs (
    run_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    goal TEXT NOT NULL,
    model_spec TEXT,
    tier TEXT,
    status TEXT NOT NULL,
    step_count INTEGER NOT NULL DEFAULT 0,
    max_steps INTEGER NOT NULL DEFAULT 20,
    tokens_in INTEGER NOT NULL DEFAULT 0,
    tokens_out INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    budget_usd REAL,
    final_answer TEXT,
    error_text TEXT,
    state_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_run_steps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    step_index INTEGER NOT NULL,
    kind TEXT NOT NULL,
    content_json TEXT NOT NULL,
    tokens_in INTEGER NOT NULL DEFAULT 0,
    tokens_out INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    latency_ms REAL NOT NULL DEFAULT 0.0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_llm_usage_agent_ts ON llm_usage(agent_id, ts);
CREATE INDEX IF NOT EXISTS idx_llm_usage_provider_model_ts ON llm_usage(provider_id, model_id, ts);
CREATE INDEX IF NOT EXISTS idx_agent_runs_agent_status_created ON agent_runs(agent_id, status, created_at);
CREATE INDEX IF NOT EXISTS idx_agent_run_steps_run_step ON agent_run_steps(run_id, step_index);

CREATE TABLE IF NOT EXISTS harnesses (
    harness_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    command TEXT,
    args_json TEXT NOT NULL DEFAULT '[]',
    workdir TEXT,
    config_dir TEXT,
    model_spec TEXT,
    gateway_url TEXT,
    status TEXT NOT NULL DEFAULT 'configured',
    pid INTEGER,
    meta_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    parent_id TEXT,
    root_task_id TEXT NOT NULL,
    depth INTEGER NOT NULL DEFAULT 0,
    goal TEXT NOT NULL,
    created_by TEXT NOT NULL,
    assignee_agent TEXT,
    harness_id TEXT,
    model_spec TEXT,
    tier TEXT,
    status TEXT NOT NULL DEFAULT 'queued',
    priority INTEGER NOT NULL DEFAULT 0,
    budget_usd REAL,
    spent_usd REAL NOT NULL DEFAULT 0.0,
    max_steps INTEGER NOT NULL DEFAULT 15,
    result_text TEXT,
    result_json TEXT NOT NULL DEFAULT '{}',
    error_text TEXT,
    approval_prompt TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS task_deps (
    task_id TEXT NOT NULL,
    depends_on TEXT NOT NULL,
    PRIMARY KEY(task_id, depends_on)
);

CREATE TABLE IF NOT EXISTS task_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS task_artifacts (
    artifact_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    content_text TEXT,
    uri TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_parent_id ON tasks(parent_id);
CREATE INDEX IF NOT EXISTS idx_tasks_status_created ON tasks(status, created_at);
CREATE INDEX IF NOT EXISTS idx_tasks_assignee_status ON tasks(assignee_agent, status);
CREATE INDEX IF NOT EXISTS idx_task_events_task_id ON task_events(task_id, id);



CREATE TABLE IF NOT EXISTS mcp_servers (
    server_id TEXT PRIMARY KEY,
    transport TEXT NOT NULL,
    command TEXT,
    args_json TEXT NOT NULL DEFAULT '[]',
    url TEXT,
    secrets_ciphertext TEXT,
    secrets_nonce TEXT,
    secret_keys_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    allowed_tools_json TEXT,
    namespace TEXT,
    status TEXT NOT NULL DEFAULT 'stopped',
    created_by TEXT NOT NULL,
    meta_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS skills (
    name TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    version TEXT,
    source TEXT,
    path TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    installed_by TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS os_processes (
    proc_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    argv_json TEXT NOT NULL,
    cwd TEXT NOT NULL,
    pid INTEGER,
    status TEXT NOT NULL DEFAULT 'running',
    exit_code INTEGER,
    log_path TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_os_processes_agent_status ON os_processes(agent_id, status, created_at);

CREATE TABLE IF NOT EXISTS channels (
    channel_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    secrets_ciphertext TEXT,
    secrets_nonce TEXT,
    secret_keys_json TEXT NOT NULL DEFAULT '[]',
    allowed_senders_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'configured',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS channel_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id TEXT NOT NULL,
    direction TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    text TEXT NOT NULL,
    meta_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS triggers (
    trigger_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    condition_json TEXT NOT NULL DEFAULT '{}',
    action_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    fire_count INTEGER NOT NULL DEFAULT 0,
    last_fired_at TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_channels_agent_enabled ON channels(agent_id, enabled);
CREATE INDEX IF NOT EXISTS idx_channel_messages_channel_id ON channel_messages(channel_id, id);
CREATE INDEX IF NOT EXISTS idx_triggers_kind_enabled ON triggers(kind, enabled);
CREATE INDEX IF NOT EXISTS idx_triggers_agent_enabled ON triggers(agent_id, enabled);
