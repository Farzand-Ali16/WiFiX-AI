"""SQLite storage with a hash-chained (tamper-evident) audit log.

Passwords are never written here.
"""
import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from config.settings import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, category TEXT, severity TEXT,
    message TEXT, prev_hash TEXT, hash TEXT);
CREATE TABLE IF NOT EXISTS audits(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, source TEXT, ssid TEXT, bssid TEXT,
    security TEXT, score INTEGER, findings TEXT);
CREATE TABLE IF NOT EXISTS inventory(
    kind TEXT, key TEXT, data TEXT, first_seen TEXT, last_seen TEXT,
    PRIMARY KEY(kind, key));
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Database:
    def __init__(self, path=DB_PATH):
        self.path = str(path)
        with self._connect() as con:
            con.executescript(SCHEMA)

    @contextmanager
    def _connect(self):
        con = sqlite3.connect(self.path, timeout=10)
        con.row_factory = sqlite3.Row
        try:
            with con:
                yield con
        finally:
            con.close()

    @staticmethod
    def _digest(prev, ts, category, severity, message) -> str:
        payload = json.dumps([prev, ts, category, severity, message])
        return hashlib.sha256(payload.encode()).hexdigest()

    def log(self, category: str, message: str, severity: str = "INFO") -> None:
        with self._connect() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else ""
            ts = now()
            con.execute(
                "INSERT INTO audit_log(ts,category,severity,message,prev_hash,hash) VALUES(?,?,?,?,?,?)",
                (ts, category, severity, message, prev,
                 self._digest(prev, ts, category, severity, message)))

    def events(self, limit: int = 500) -> list:
        with self._connect() as con:
            rows = con.execute(
                "SELECT ts,category,severity,message FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
            return [dict(r) for r in rows]

    def verify_log(self) -> bool:
        """True if no log row has been edited or removed from the middle of the chain."""
        prev = ""
        with self._connect() as con:
            for r in con.execute("SELECT * FROM audit_log ORDER BY id"):
                expected = self._digest(prev, r["ts"], r["category"], r["severity"], r["message"])
                if r["prev_hash"] != prev or r["hash"] != expected:
                    return False
                prev = r["hash"]
        return True

    def save_audit(self, source, ssid, bssid, security, score, findings) -> None:
        with self._connect() as con:
            con.execute(
                "INSERT INTO audits(ts,source,ssid,bssid,security,score,findings) VALUES(?,?,?,?,?,?,?)",
                (now(), source, ssid, bssid, security, int(score), json.dumps(findings)))

    def audits(self, limit: int = 200) -> list:
        with self._connect() as con:
            rows = con.execute("SELECT * FROM audits ORDER BY id DESC LIMIT ?", (limit,))
            out = [dict(r) for r in rows]
        for r in out:
            r["findings"] = json.loads(r["findings"])
        return out

    def inventory(self, kind: str) -> dict:
        with self._connect() as con:
            rows = con.execute("SELECT * FROM inventory WHERE kind=?", (kind,))
            return {r["key"]: {**json.loads(r["data"]), "first_seen": r["first_seen"],
                               "last_seen": r["last_seen"]} for r in rows}

    def upsert_inventory(self, kind: str, key: str, data: dict) -> None:
        ts = now()
        with self._connect() as con:
            con.execute(
                "INSERT INTO inventory VALUES(?,?,?,?,?) ON CONFLICT(kind,key) "
                "DO UPDATE SET data=excluded.data, last_seen=excluded.last_seen",
                (kind, key, json.dumps(data), ts, ts))

    def clear_inventory(self) -> None:
        with self._connect() as con:
            con.execute("DELETE FROM inventory")
