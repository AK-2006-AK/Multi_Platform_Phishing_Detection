import os
import sqlite3
from urllib.parse import urlparse

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_DIR = os.path.join(BASE_DIR, "database")
DB_PATH = os.path.join(DB_DIR, "phishguard.db")
SCHEMA_PATH = os.path.join(DB_DIR, "schema.sql")

def get_connection():
    os.makedirs(DB_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_connection()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS scan_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT DEFAULT (datetime('now', 'localtime')),
            platform TEXT NOT NULL,
            username TEXT NOT NULL,
            source_type TEXT NOT NULL,
            payload TEXT,
            risk_score REAL NOT NULL,
            verdict TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS threat_blacklist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT UNIQUE NOT NULL,
            added_on TEXT DEFAULT (datetime('now', 'localtime')),
            source_platform TEXT
        );
    """)
    conn.commit()
    conn.close()

def extract_domain(url: str) -> str:
    try:
        parsed = urlparse(url if url.startswith("http") else f"http://{url}")
        return parsed.netloc.lower().strip()
    except Exception:
        return ""

def is_blacklisted(url: str) -> bool:
    domain = extract_domain(url)
    if not domain:
        return False
    conn = get_connection()
    row = conn.execute("SELECT 1 FROM threat_blacklist WHERE domain = ?", (domain,)).fetchone()
    conn.close()
    return row is not None

def add_to_blacklist(url: str, platform: str = "System"):
    domain = extract_domain(url)
    if not domain:
        return
    conn = get_connection()
    conn.execute(
        "INSERT OR IGNORE INTO threat_blacklist (domain, source_platform) VALUES (?, ?)",
        (domain, platform)
    )
    conn.commit()
    conn.close()

def log_scan(platform: str, username: str, source_type: str, risk_score: float, verdict: str, payload: str = ""):
    conn = get_connection()
    conn.execute(
        """
        INSERT INTO scan_logs (platform, username, source_type, payload, risk_score, verdict)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (platform, username, source_type, (payload or "")[:500], round(float(risk_score), 2), verdict)
    )
    conn.commit()
    conn.close()

def fetch_recent_scans(limit: int = 100):
    conn = get_connection()
    rows = conn.execute(
        "SELECT timestamp, platform, username, source_type, risk_score, verdict, payload FROM scan_logs ORDER BY id DESC LIMIT ?",
        (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def fetch_blacklist():
    conn = get_connection()
    rows = conn.execute("SELECT domain, added_on, source_platform FROM threat_blacklist ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]

init_db()
