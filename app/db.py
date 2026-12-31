import sqlite3, threading

SCHEMA = """
CREATE TABLE IF NOT EXISTS sources(
 id INTEGER PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL,
 enabled INTEGER NOT NULL DEFAULT 1, etag TEXT, last_modified TEXT,
 last_hash TEXT, last_fetch_at TEXT, last_status TEXT, last_error TEXT,
 created_at TEXT DEFAULT (datetime('now')));
CREATE TABLE IF NOT EXISTS configs(
 id INTEGER PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL, protocol TEXT NOT NULL,
 server TEXT NOT NULL, port INTEGER NOT NULL, name TEXT, raw TEXT NOT NULL,
 country TEXT, status TEXT NOT NULL DEFAULT 'pending',
 consecutive_failures INTEGER NOT NULL DEFAULT 0, last_latency_ms REAL,
 first_seen_at TEXT DEFAULT (datetime('now')), last_seen_at TEXT DEFAULT (datetime('now')),
 last_test_at TEXT, present INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS config_sources(
 config_id INTEGER NOT NULL, source_id INTEGER NOT NULL,
 PRIMARY KEY(config_id, source_id));
CREATE TABLE IF NOT EXISTS test_results(
 id INTEGER PRIMARY KEY, config_id INTEGER NOT NULL, kind TEXT NOT NULL,
 operator TEXT, asn INTEGER, network TEXT, ok INTEGER NOT NULL,
 latency_ms REAL, error TEXT, tested_at TEXT DEFAULT (datetime('now')));
CREATE TABLE IF NOT EXISTS probes(
 asn INTEGER, network TEXT, city TEXT, country TEXT, tags TEXT,
 operator TEXT, last_seen_at TEXT DEFAULT (datetime('now')),
 PRIMARY KEY(asn, network, city));
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
"""

class DB:
    def __init__(self, path="aggregator.db"):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)
        self.lock = threading.Lock()
    def q(self, sql, args=()):
        with self.lock:
            cur = self.conn.execute(sql, args); self.conn.commit(); return cur
    def one(self, sql, args=()):
        with self.lock: return self.conn.execute(sql, args).fetchone()
    def all(self, sql, args=()):
        with self.lock: return self.conn.execute(sql, args).fetchall()
