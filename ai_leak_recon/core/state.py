from __future__ import annotations
import json
import sqlite3
import hashlib
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Iterator, Optional
from .models import Finding, FindingState, Hit, Run, RunStats


class StateDB:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        try:
            yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS runs (
                    id TEXT PRIMARY KEY,
                    started_at TEXT,
                    ended_at TEXT,
                    scope_hash TEXT,
                    stats_json TEXT
                );
                CREATE TABLE IF NOT EXISTS hits (
                    id TEXT PRIMARY KEY,
                    run_id TEXT,
                    url TEXT,
                    url_norm TEXT,
                    platform TEXT,
                    channel TEXT,
                    engine TEXT,
                    generation INTEGER,
                    hit_json TEXT
                );
                CREATE TABLE IF NOT EXISTS documents (
                    sha256 TEXT PRIMARY KEY,
                    url TEXT,
                    platform TEXT,
                    fetched_at TEXT,
                    doc_json TEXT
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    rule_id TEXT,
                    label TEXT,
                    severity TEXT,
                    ownership TEXT,
                    secret_hash TEXT,
                    confidence REAL,
                    state TEXT,
                    first_run_id TEXT,
                    last_seen_run_id TEXT,
                    ticket_ref TEXT,
                    finding_json TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_findings_secret_hash ON findings(secret_hash);
                CREATE INDEX IF NOT EXISTS idx_findings_state ON findings(state);
                CREATE INDEX IF NOT EXISTS idx_hits_run ON hits(run_id);
                CREATE INDEX IF NOT EXISTS idx_hits_url_norm ON hits(url_norm);
            """)

    def save_run(self, run: Run) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO runs VALUES (?,?,?,?,?)",
                (run.id, run.started_at.isoformat(),
                 run.ended_at.isoformat() if run.ended_at else None,
                 run.scope_hash,
                 json.dumps(run.stats.model_dump())),
            )

    def upsert_finding(self, finding: Finding, run_id: str) -> bool:
        """Returns True if new finding."""
        with self._conn() as conn:
            existing = conn.execute(
                "SELECT id, first_run_id FROM findings WHERE secret_hash = ? AND rule_id = ?",
                (finding.secret_hash, finding.rule_id),
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE findings SET last_seen_run_id=?, finding_json=? WHERE id=?",
                    (run_id, json.dumps(finding.model_dump(mode="json"), default=str), existing["id"]),
                )
                return False
            else:
                finding.first_run_id = run_id
                finding.last_seen_run_id = run_id
                conn.execute(
                    "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (finding.id, finding.rule_id, finding.label, finding.severity.value,
                     finding.ownership.value, finding.secret_hash, finding.confidence,
                     finding.state.value, run_id, run_id, finding.ticket_ref,
                     json.dumps(finding.model_dump(mode="json"), default=str)),
                )
                return True

    def get_findings_prev_run(self, current_run_id: str) -> list[Finding]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT finding_json FROM findings WHERE last_seen_run_id != ? AND first_run_id != ?",
                (current_run_id, current_run_id),
            ).fetchall()
        results = []
        for row in rows:
            try:
                data = json.loads(row["finding_json"])
                results.append(Finding(**data))
            except Exception:
                pass
        return results

    def url_seen(self, url_norm: str) -> bool:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT 1 FROM hits WHERE url_norm = ? LIMIT 1", (url_norm,)
            ).fetchone()
        return row is not None

    def save_hit(self, hit: Hit, run_id: str) -> None:
        with self._conn() as conn:
            hit_id = hashlib.sha256(f"{run_id}:{hit.url_norm}".encode()).hexdigest()[:16]
            conn.execute(
                "INSERT OR IGNORE INTO hits VALUES (?,?,?,?,?,?,?,?,?)",
                (hit_id, run_id, hit.url, hit.url_norm, hit.platform,
                 hit.channel, hit.engine, hit.generation,
                 json.dumps(hit.model_dump(mode="json"), default=str)),
            )
