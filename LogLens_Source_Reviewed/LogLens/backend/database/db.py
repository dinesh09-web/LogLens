import sqlite3
import os
from pathlib import Path
from flask import current_app, has_app_context
from backend.config import Config

SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    file_size INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending',
    progress INTEGER NOT NULL DEFAULT 0,
    total_lines INTEGER NOT NULL DEFAULT 0,
    valid_lines INTEGER NOT NULL DEFAULT 0,
    invalid_lines INTEGER NOT NULL DEFAULT 0,
    suspicious_count INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    sample_errors TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    started_at TIMESTAMP,
    completed_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS suspicious_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    timestamp_hour TEXT,
    http_method TEXT NOT NULL,
    request_path TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_size INTEGER DEFAULT 0,
    user_agent TEXT,
    referrer TEXT,
    attack_category TEXT NOT NULL,
    severity TEXT NOT NULL,
    matched_signature TEXT,
    detection_reason TEXT,
    is_potential_success INTEGER DEFAULT 0,
    FOREIGN KEY(job_id) REFERENCES jobs(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_events_job ON suspicious_events(job_id);
CREATE INDEX IF NOT EXISTS idx_events_job_ip ON suspicious_events(job_id, ip_address);
CREATE INDEX IF NOT EXISTS idx_events_job_cat ON suspicious_events(job_id, attack_category);
CREATE INDEX IF NOT EXISTS idx_events_job_sev ON suspicious_events(job_id, severity);
CREATE INDEX IF NOT EXISTS idx_events_job_hour ON suspicious_events(job_id, timestamp_hour);
"""

def get_db_connection(db_path=None):
    """Returns a SQLite connection with dict cursor and WAL mode."""
    if db_path is None:
        if has_app_context():
            db_path = current_app.config.get("DATABASE_PATH", Config.DATABASE_PATH)
        else:
            db_path = Config.DATABASE_PATH
    
    # Ensure directory exists
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    
    conn = sqlite3.connect(db_path, timeout=30.0)
    conn.row_factory = sqlite3.Row
    # Enable WAL mode for high concurrency between reader threads & background writer
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn

def init_db(db_path=None):
    """Initializes the database schema and runs lightweight column migrations."""
    conn = get_db_connection(db_path)
    try:
        conn.executescript(SCHEMA)
        # Ensure sample_errors column exists on pre-existing databases
        cols = [row[1] for row in conn.execute("PRAGMA table_info(jobs)").fetchall()]
        if "sample_errors" not in cols:
            conn.execute("ALTER TABLE jobs ADD COLUMN sample_errors TEXT")
        conn.commit()
    finally:
        conn.close()
