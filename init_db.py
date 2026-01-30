"""init_db.py
Simple initializer for scanner_app.db that creates missing tables.
Run on Windows with:
    venv\Scripts\activate
    python init_db.py
"""
import sqlite3
import sys

DB = 'scanner_app.db'
SQL = r'''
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

'''

def main(db_path=DB):
    print(f'Initializing database: {db_path}')
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(SQL)
        conn.commit()
        print('Database initialized successfully (tables created if not existing).')
    except Exception as e:
        print('Error while initializing database:', e)
        raise
    finally:
        conn.close()

if __name__ == '__main__':
    # allow passing path as arg
    if len(sys.argv) > 1:
        main(sys.argv[1])
    else:
        main()