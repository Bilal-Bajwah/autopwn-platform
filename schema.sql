-- AutoPwn database schema, generated from the working database and applied by setup.py.
-- Every statement is idempotent (IF NOT EXISTS).

CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_ip TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT,
            status TEXT DEFAULT 'pending'
        , user_id INTEGER REFERENCES users(id));

CREATE TABLE IF NOT EXISTS services (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            port INTEGER,
            protocol TEXT,
            state TEXT,
            service_name TEXT,
            product TEXT,
            version TEXT,
            extra_info TEXT,
            FOREIGN KEY(scan_id) REFERENCES scans(id)
        );

CREATE TABLE IF NOT EXISTS web_fingerprints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            port INTEGER,
            plugin_name TEXT,
            plugin_result TEXT,
            FOREIGN KEY(scan_id) REFERENCES scans(id)
        );

CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            service_id INTEGER,
            cve_id TEXT,
            description TEXT,
            severity TEXT,
            FOREIGN KEY(scan_id) REFERENCES scans(id),
            FOREIGN KEY(service_id) REFERENCES services(id)
        );

CREATE TABLE IF NOT EXISTS whitelisted_targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_or_cidr TEXT NOT NULL UNIQUE,
            added_at TEXT,
            note TEXT
        , user_id INTEGER, authorization_request_id INTEGER);

CREATE TABLE IF NOT EXISTS authorization_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            target TEXT NOT NULL,
            target_type TEXT NOT NULL CHECK(target_type IN ('domain', 'company_ip', 'home_ip', 'lab_ip')),
            verification_method TEXT,
            verification_status TEXT NOT NULL DEFAULT 'unverified'
                CHECK(verification_status IN ('unverified', 'verified', 'failed')),
            risk_score INTEGER,
            decision TEXT NOT NULL DEFAULT 'pending'
                CHECK(decision IN ('pending', 'auto_approved', 'auto_rejected', 'manual_queue', 'admin_approved', 'admin_rejected')),
            decided_at TIMESTAMP,
            expires_at TIMESTAMP,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            user_id INTEGER,
            target TEXT,
            decision TEXT,
            reason TEXT,
            decided_by TEXT NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

CREATE TABLE IF NOT EXISTS target_blocklist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pattern TEXT NOT NULL,
            pattern_type TEXT NOT NULL CHECK(pattern_type IN ('ip_cidr', 'domain_suffix')),
            reason TEXT,
            added_by TEXT NOT NULL DEFAULT 'system',
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

CREATE TABLE IF NOT EXISTS platform_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            kill_switch_active INTEGER NOT NULL DEFAULT 0,
            kill_switch_reason TEXT,
            kill_switch_activated_by TEXT,
            kill_switch_activated_at TIMESTAMP
        );

CREATE TABLE IF NOT EXISTS scan_activity_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            target TEXT NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

CREATE TABLE IF NOT EXISTS anomaly_flags (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            flag_type TEXT NOT NULL,
            detail TEXT,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            resolved INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

CREATE TABLE IF NOT EXISTS exploit_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            vulnerability_id INTEGER,
            module_used TEXT,
            success INTEGER DEFAULT 0,
            proof_output TEXT,
            attempted_at TEXT,
            FOREIGN KEY(scan_id) REFERENCES scans(id),
            FOREIGN KEY(vulnerability_id) REFERENCES vulnerabilities(id)
        );

CREATE TABLE IF NOT EXISTS remediation_fixes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL UNIQUE,
    fix_name TEXT NOT NULL,
    category TEXT NOT NULL CHECK(category IN ('safe_advisory', 'safe_autofix', 'risky_approval')),
    description TEXT,
    fix_function_name TEXT,
    rollback_function_name TEXT,
    requires_downtime INTEGER DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "remediation_log" (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    vulnerability_id INTEGER NOT NULL,
    cve_id TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN (
        'pending_approval', 'applied', 'rejected',
        'failed', 'advisory_only', 'rolled_back',
        'in_progress', 'dry_run'
    )),
    backup_data TEXT,
    output_log TEXT,
    requested_at TEXT DEFAULT CURRENT_TIMESTAMP,
    applied_at TEXT,
    approved_by TEXT,
    approved_at TEXT,
    target_ip TEXT,
    structured_events TEXT,
    fix_version TEXT,
    rollback_output TEXT,
    duration_ms INTEGER,
    FOREIGN KEY(scan_id) REFERENCES scans(id),
    FOREIGN KEY(vulnerability_id) REFERENCES vulnerabilities(id)
);

CREATE TABLE IF NOT EXISTS "verification_tokens" (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token TEXT UNIQUE NOT NULL,
    purpose TEXT NOT NULL CHECK(purpose IN ('account_email', 'domain_ownership', 'password_reset')),
    target_ref TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    used_at TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS "users" (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    phone TEXT,
    password_hash TEXT NOT NULL,
    organization TEXT,
    purpose TEXT CHECK(purpose IN ('personal', 'academic', 'company', 'client')) NOT NULL,
    email_verified INTEGER NOT NULL DEFAULT 0,
    account_status TEXT NOT NULL DEFAULT 'pending_verification'
        CHECK(account_status IN ('pending_verification', 'active', 'suspended', 'banned')),
    trust_score INTEGER NOT NULL DEFAULT 50,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP,
    is_admin INTEGER NOT NULL DEFAULT 0,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    created_by_admin_id INTEGER,
    role TEXT NOT NULL DEFAULT 'junior_offensive'
        CHECK(role IN ('admin', 'senior_offensive', 'junior_offensive',
                        'senior_defensive', 'junior_defensive')),
    manager_id INTEGER,
    FOREIGN KEY (manager_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS "email_change_requests" (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    current_email TEXT NOT NULL,
    requested_email TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK(status IN ('pending', 'approved', 'rejected')),
    reason TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    decided_at TIMESTAMP,
    decided_by_admin_id INTEGER,
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (decided_by_admin_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS soc_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL DEFAULT 'new'
        CHECK(status IN ('new', 'investigating', 'resolved', 'false_positive')),
    target TEXT,
    user_id INTEGER,
    scan_id INTEGER,
    detail TEXT,
    mitre TEXT,
    dedup_key TEXT NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1,
    assigned_to INTEGER,
    first_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS asset_baseline (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_ip TEXT NOT NULL UNIQUE,
    scan_id INTEGER,
    snapshot TEXT NOT NULL,
    set_by TEXT NOT NULL DEFAULT 'system',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS soc_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_by TEXT,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS soc_response_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    action TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('executed', 'simulated', 'blocked', 'failed')),
    mode TEXT NOT NULL,
    detail TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS notification_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    to_addr TEXT NOT NULL,
    subject TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL
        CHECK(status IN ('sent', 'console', 'failed', 'suppressed', 'invalid')),
    detail TEXT,
    dedupe_key TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS soc_scheduler_status (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_run_at TIMESTAMP,
    last_status TEXT,
    last_detail TEXT,
    runs INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS soc_alert_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    user_id INTEGER,
    note TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (alert_id) REFERENCES soc_alerts(id)
);

CREATE TABLE IF NOT EXISTS two_factor (
    user_id INTEGER PRIMARY KEY REFERENCES users(id),
    secret_enc TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    last_step INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    recovery_hashes TEXT NOT NULL DEFAULT '[]',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    enabled_at TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_remediation_active
    ON remediation_log(scan_id, vulnerability_id, cve_id, status);

CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_soc_alerts_open_dedup
    ON soc_alerts(dedup_key) WHERE status IN ('new', 'investigating');

CREATE INDEX IF NOT EXISTS idx_soc_alerts_status ON soc_alerts(status, severity);

CREATE INDEX IF NOT EXISTS idx_soc_response_alert
    ON soc_response_log(alert_id, action, status);

CREATE INDEX IF NOT EXISTS idx_notification_dedupe
    ON notification_log(dedupe_key, to_addr, created_at);

CREATE INDEX IF NOT EXISTS idx_soc_alert_notes_alert ON soc_alert_notes(alert_id);

