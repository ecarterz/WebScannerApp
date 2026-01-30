-- SQL script created by assistant to create additional tables
CREATE TABLE IF NOT EXISTS log_db (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER,
    event_time TEXT DEFAULT (datetime('now')),
    level TEXT,
    message TEXT,
    details TEXT
);

CREATE TABLE IF NOT EXISTS mitigation (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER,
    vuln_name TEXT,
    severity TEXT,
    recommendation TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS activation_key (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT UNIQUE,
    issued_to TEXT,
    issued_at TEXT DEFAULT (datetime('now')),
    expires_at TEXT,
    active INTEGER DEFAULT 1
);
