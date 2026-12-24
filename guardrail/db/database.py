"""SQLite database repository for analyses and evaluation runs."""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


class Database:
    """Lightweight SQLite persistence for guardrail."""

    def __init__(self, db_path: str = "guardrail.db") -> None:
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS analyses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    risk TEXT NOT NULL,
                    files_changed INTEGER NOT NULL,
                    lines_added INTEGER NOT NULL,
                    lines_removed INTEGER NOT NULL,
                    policy_status TEXT NOT NULL,
                    summary TEXT NOT NULL DEFAULT '',
                    findings_json TEXT NOT NULL,
                    diff_text TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS evaluations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    dataset_version TEXT NOT NULL,
                    guardrail_version TEXT NOT NULL,
                    precision REAL NOT NULL,
                    recall REAL NOT NULL,
                    f1 REAL NOT NULL,
                    fpr REAL NOT NULL,
                    severity_accuracy REAL NOT NULL,
                    evidence_accuracy REAL NOT NULL,
                    report_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )

    def save_analysis(
        self,
        title: str,
        risk: str,
        files_changed: int,
        lines_added: int,
        lines_removed: int,
        policy_status: str,
        summary: str,
        findings: List[Dict[str, Any]],
        diff_text: str,
    ) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO analyses (
                    title, risk, files_changed, lines_added, lines_removed,
                    policy_status, summary, findings_json, diff_text, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    title,
                    risk,
                    files_changed,
                    lines_added,
                    lines_removed,
                    policy_status,
                    summary,
                    json.dumps(findings),
                    diff_text,
                    now,
                ),
            )
            return int(cur.lastrowid)

    def list_analyses(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, title, risk, files_changed, lines_added, lines_removed, policy_status, summary, findings_json, created_at "
                "FROM analyses ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "title": r["title"],
                "risk": r["risk"],
                "files_changed": r["files_changed"],
                "lines_added": r["lines_added"],
                "lines_removed": r["lines_removed"],
                "policy_status": r["policy_status"],
                "summary": r["summary"],
                "findings": json.loads(r["findings_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def get_analysis(self, analysis_id: int) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            r = conn.execute(
                "SELECT * FROM analyses WHERE id = ?", (analysis_id,)
            ).fetchone()
        if r is None:
            return None
        return {
            "id": r["id"],
            "title": r["title"],
            "risk": r["risk"],
            "files_changed": r["files_changed"],
            "lines_added": r["lines_added"],
            "lines_removed": r["lines_removed"],
            "policy_status": r["policy_status"],
            "summary": r["summary"],
            "findings": json.loads(r["findings_json"]),
            "diff_text": r["diff_text"],
            "created_at": r["created_at"],
        }

    def save_evaluation(self, report: Dict[str, Any]) -> int:
        m = report["metrics"]
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO evaluations (
                    dataset_version, guardrail_version, precision, recall, f1,
                    fpr, severity_accuracy, evidence_accuracy, report_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report["dataset_version"],
                    report["guardrail_version"],
                    m["precision"],
                    m["recall"],
                    m["f1"],
                    m["false_positive_rate"],
                    m["severity_accuracy"],
                    m["evidence_accuracy"],
                    json.dumps(report),
                    now,
                ),
            )
            return int(cur.lastrowid)

    def list_evaluations(self, limit: int = 10) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, dataset_version, guardrail_version, precision, recall, f1, fpr, severity_accuracy, evidence_accuracy, created_at "
                "FROM evaluations ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
