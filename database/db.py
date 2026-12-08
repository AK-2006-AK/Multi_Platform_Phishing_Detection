import os
import sqlite3
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_DIR = os.path.join(BASE_DIR, "database")
os.makedirs(DB_DIR, exist_ok=True)
DB_PATH = os.path.join(DB_DIR, "phishguard.db")


def get_connection():
    return sqlite3.connect(DB_PATH, check_same_thread=False)


def init_db():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scan_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            platform TEXT NOT NULL,
            username TEXT NOT NULL,
            source_type TEXT NOT NULL,
            payload TEXT,
            risk_score REAL NOT NULL,
            verdict TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS threat_blacklist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT UNIQUE NOT NULL,
            added_on TEXT NOT NULL,
            source_platform TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def add_to_blacklist(domain: str, source_platform: str):
    if not domain:
        return
    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO threat_blacklist (domain, added_on, source_platform) VALUES (?, ?, ?)",
            (domain.lower().strip(), datetime.now().strftime("%Y-%m-%d %H:%M:%S"), source_platform)
        )
        conn.commit()
    finally:
        conn.close()


def is_blacklisted(domain: str) -> bool:
    if not domain:
        return False
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT 1 FROM threat_blacklist WHERE domain = ?",
            (domain.lower().strip(),)
        ).fetchone()
        return row is not None
    finally:
        conn.close()


def log_scan(platform: str, username: str, source_type: str, risk_score: float, verdict: str, payload: str = ""):
    init_db()
    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO scan_logs (timestamp, platform, username, source_type, payload, risk_score, verdict)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                platform,
                username or "Anonymous",
                source_type,
                (payload or "")[:1000],
                round(float(risk_score), 2),
                verdict
            )
        )
        conn.commit()
    finally:
        conn.close()


def fetch_recent_scans(limit: int = 100):
    init_db()
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT timestamp, platform, username, source_type, payload, risk_score, verdict FROM scan_logs ORDER BY id DESC LIMIT ?",
            (limit,)
        ).fetchall()
        return [
            {
                "timestamp": r[0],
                "platform": r[1],
                "username": r[2],
                "source_type": r[3],
                "payload": r[4],
                "risk_score": r[5],
                "verdict": r[6]
            }
            for r in rows
        ]
    finally:
        conn.close()


def fetch_blacklist():
    init_db()
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT domain, added_on, source_platform FROM threat_blacklist ORDER BY id DESC"
        ).fetchall()
        return [{"domain": r[0], "added_on": r[1], "source_platform": r[2]} for r in rows]
    finally:
        conn.close()