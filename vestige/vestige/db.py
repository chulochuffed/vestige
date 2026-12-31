import json
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS captures (
    id INTEGER PRIMARY KEY, digest TEXT UNIQUE NOT NULL, source TEXT NOT NULL,
    observed_at REAL NOT NULL, imported_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS observations (
    capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    subject TEXT NOT NULL, predicate TEXT NOT NULL, object TEXT NOT NULL,
    method TEXT NOT NULL,
    UNIQUE (capture_id, subject, predicate, object));
CREATE TABLE IF NOT EXISTS coverage (
    capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    subject TEXT NOT NULL, predicate TEXT NOT NULL, selector TEXT NOT NULL,
    method TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scope (
    kind TEXT NOT NULL, value TEXT NOT NULL, excluded INTEGER NOT NULL,
    PRIMARY KEY (kind, value));
CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY, label TEXT NOT NULL, as_of REAL NOT NULL,
    created_at REAL NOT NULL, evidence_digest TEXT NOT NULL,
    config_digest TEXT NOT NULL, body TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS obs_claim ON observations (subject, predicate);
CREATE INDEX IF NOT EXISTS cov_claim ON coverage (subject, predicate);
"""


class Store:
    def __init__(self, path):
        self.conn = sqlite3.connect(path)
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)

    def close(self):
        self.conn.close()

    def add_capture(self, capture):
        """Insert a parsed capture. Returns its id, or None if already present."""
        with self.conn:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO captures (digest, source, observed_at, imported_at)"
                " VALUES (?, ?, ?, ?)",
                (capture.digest, capture.source, capture.observed_at, time.time()))
            if not cur.rowcount:
                return None
            cid = cur.lastrowid
            self.conn.executemany(
                "INSERT OR IGNORE INTO observations VALUES (?, ?, ?, ?, ?)",
                [(cid, *row) for row in capture.observations])
            self.conn.executemany(
                "INSERT INTO coverage VALUES (?, ?, ?, ?, ?)",
                [(cid, *row) for row in capture.coverage])
        return cid

    def remove_capture(self, cid):
        with self.conn:
            return self.conn.execute("DELETE FROM captures WHERE id = ?", (cid,)).rowcount

    def captures(self, until=None):
        return self.conn.execute(
            "SELECT id, digest, source, observed_at FROM captures"
            " WHERE observed_at <= ? ORDER BY observed_at, digest",
            (float("inf") if until is None else until,)).fetchall()

    def observations(self, until):
        return self.conn.execute(
            "SELECT o.subject, o.predicate, o.object, o.method, c.observed_at, c.id, c.digest"
            " FROM observations o JOIN captures c ON c.id = o.capture_id"
            " WHERE c.observed_at <= ?", (until,)).fetchall()

    def coverage(self, until):
        return self.conn.execute(
            "SELECT v.subject, v.predicate, v.selector, v.method, c.observed_at, c.id, c.digest"
            " FROM coverage v JOIN captures c ON c.id = v.capture_id"
            " WHERE c.observed_at <= ?", (until,)).fetchall()

    def scope(self):
        return self.conn.execute(
            "SELECT kind, value, excluded FROM scope ORDER BY kind, value").fetchall()

    def set_scope(self, kind, value, excluded):
        with self.conn:
            self.conn.execute("INSERT OR REPLACE INTO scope VALUES (?, ?, ?)",
                              (kind, value, int(excluded)))

    def drop_scope(self, kind, value):
        with self.conn:
            return self.conn.execute("DELETE FROM scope WHERE kind = ? AND value = ?",
                                     (kind, value)).rowcount

    def add_snapshot(self, label, as_of, evidence_digest, config_digest, body):
        with self.conn:
            return self.conn.execute(
                "INSERT INTO snapshots (label, as_of, created_at, evidence_digest,"
                " config_digest, body) VALUES (?, ?, ?, ?, ?, ?)",
                (label, as_of, time.time(), evidence_digest, config_digest,
                 json.dumps(body, sort_keys=True))).lastrowid

    def snapshots(self):
        return self.conn.execute(
            "SELECT id, label, as_of, evidence_digest, config_digest FROM snapshots"
            " ORDER BY id").fetchall()

    def snapshot(self, sid):
        row = self.conn.execute(
            "SELECT id, label, as_of, evidence_digest, config_digest, body"
            " FROM snapshots WHERE id = ?", (sid,)).fetchone()
        if row is None:
            raise ValueError(f"no snapshot {sid}")
        return row
