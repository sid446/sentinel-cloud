"""Scan history in SQLite so we can report drift (new and resolved findings)."""

from __future__ import annotations

import sqlite3
from contextlib import closing

from .models import fingerprint

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    posture_score INTEGER NOT NULL,
    findings INTEGER NOT NULL,
    attack_paths INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_findings (
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    fingerprint TEXT NOT NULL,
    PRIMARY KEY (scan_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS scans_by_account ON scans (account_id, id);
"""


class Store:
    def __init__(self, path: str):
        self.path = str(path)
        with closing(self._connect()) as db, db:
            db.executescript(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        # One connection per operation keeps the store safe across server threads.
        return sqlite3.connect(self.path, timeout=10)

    def save(self, report: dict) -> dict:
        """Persist a scan and return its drift against the previous one."""
        account, summary = report["account_id"], report["summary"]
        current = {f["fingerprint"] for f in report["findings"]}
        unknown = {
            fingerprint(g["rule_id"], g["resource_id"]) for g in report.get("coverage_gaps", [])
        }
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT id FROM scans WHERE account_id = ? ORDER BY id DESC LIMIT 1", (account,)
            ).fetchone()
            previous = set()
            if row:
                previous = {
                    r[0]
                    for r in db.execute(
                        "SELECT fingerprint FROM scan_findings WHERE scan_id = ?", (row[0],)
                    )
                }
            # A rule that could not be evaluated is not evidence that a problem was
            # fixed, so carry such findings forward instead of marking them resolved.
            # After a partial collection nothing can safely be called resolved.
            current |= previous if report.get("collection_errors") else previous & unknown
            scan_id = db.execute(
                "INSERT INTO scans (account_id, created_at, posture_score, findings, attack_paths)"
                " VALUES (?, ?, ?, ?, ?)",
                (account, report["generated_at"], summary["posture_score"],
                 summary["findings"], summary["attack_paths"]),
            ).lastrowid
            db.executemany(
                "INSERT INTO scan_findings VALUES (?, ?)", [(scan_id, f) for f in current]
            )
        return {
            "scan_id": scan_id,
            "first_scan": row is None,
            "new": sorted(current - previous) if row else [],
            "resolved": sorted(previous - current),
        }

    def history(self, account_id: str, limit: int = 20) -> list:
        with closing(self._connect()) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT id, created_at, posture_score, findings, attack_paths FROM scans"
                " WHERE account_id = ? ORDER BY id DESC LIMIT ?",
                (account_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]
