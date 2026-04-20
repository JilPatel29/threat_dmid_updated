import sqlite3
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import config


def init_database():
    os.makedirs(str(config.DATA_DIR), exist_ok=True)
    conn = sqlite3.connect(config.DB_PATH)
    c = conn.cursor()

    c.execute('''CREATE TABLE IF NOT EXISTS indicators (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        indicator TEXT UNIQUE NOT NULL,
        type TEXT NOT NULL,
        source TEXT,
        reputation_score INTEGER,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS enriched_indicators (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        indicator_id INTEGER NOT NULL UNIQUE,
        indicator TEXT NOT NULL UNIQUE,
        type TEXT,
        country TEXT,
        reputation_score INTEGER,
        threat_category TEXT,
        is_malicious BOOLEAN DEFAULT 0,
        FOREIGN KEY (indicator_id) REFERENCES indicators(id)
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS risk_scores (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        indicator_id INTEGER NOT NULL UNIQUE,
        indicator TEXT NOT NULL UNIQUE,
        type TEXT,
        risk_score REAL,
        risk_level TEXT,
        threat_category TEXT,
        country TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (indicator_id) REFERENCES indicators(id)
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS log_correlations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        source_ip TEXT,
        destination_ip TEXT,
        destination_domain TEXT,
        matched_indicator TEXT,
        indicator_type TEXT,
        risk_level TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS mitre_mapping (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        indicator TEXT NOT NULL UNIQUE,
        type TEXT,
        mitre_technique TEXT,
        mitre_tactic TEXT,
        risk_level TEXT,
        confidence REAL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS uploaded_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT NOT NULL,
        content TEXT NOT NULL,
        uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT,
        indicator TEXT,
        risk_level TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        acknowledged BOOLEAN DEFAULT 0
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS alert_config (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_enabled BOOLEAN DEFAULT 1,
        email_alerts BOOLEAN DEFAULT 0,
        console_alerts BOOLEAN DEFAULT 1,
        high_risk_threshold INTEGER DEFAULT 80,
        medium_risk_threshold INTEGER DEFAULT 50,
        alert_email TEXT,
        gmail_sender TEXT,
        gmail_app_password TEXT
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS scan_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        target TEXT,
        ips_found INTEGER DEFAULT 0,
        domains_found INTEGER DEFAULT 0,
        urls_found INTEGER DEFAULT 0,
        hashes_found INTEGER DEFAULT 0,
        total_iocs INTEGER DEFAULT 0,
        scan_status TEXT DEFAULT 'completed'
    )''')

    # Indexes for common queries
    c.execute("CREATE INDEX IF NOT EXISTS idx_risk_scores_level ON risk_scores(risk_level)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_risk_scores_score ON risk_scores(risk_score DESC)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_log_corr_ts ON log_correlations(timestamp DESC)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_mitre_technique ON mitre_mapping(mitre_technique)")

    conn.commit()
    conn.close()
    print("Database initialized successfully")


if __name__ == '__main__':
    init_database()
