import os
import sqlite3
from pathlib import Path

DEFAULT_DB = Path(__file__).with_name("sentinelx.db")


def db_path():
    """Database location; override with SENTINELX_DB (used by the tests)."""
    return Path(os.environ.get("SENTINELX_DB", DEFAULT_DB))


def get_db():
    c = sqlite3.connect(db_path())
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c


def init_db():
    c = get_db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('admin','analyst','viewer')),created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,source TEXT NOT NULL,event_type TEXT NOT NULL,level TEXT NOT NULL,details TEXT NOT NULL,origin TEXT NOT NULL,source_ip TEXT,created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY,event_id INTEGER NOT NULL REFERENCES events(id),title TEXT NOT NULL,description TEXT NOT NULL,severity TEXT NOT NULL,status TEXT NOT NULL,created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY,alert_id INTEGER NOT NULL REFERENCES alerts(id),title TEXT NOT NULL,description TEXT NOT NULL,status TEXT NOT NULL,assigned_to TEXT NOT NULL,created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY,user_id INTEGER,action TEXT,detail TEXT,created_at TEXT);
    CREATE INDEX IF NOT EXISTS idx_events_ip_time ON events(source_ip, created_at);
    """)
    c.commit()
    c.close()
