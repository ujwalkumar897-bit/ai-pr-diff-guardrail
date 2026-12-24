"""SQLite persistence layer with schema migrations, indexes, audit logs, and retention."""

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

_MIGRATIONS: List[tuple[int, str]] = [
    (
        1,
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
        );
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
        );
        """,
    ),
    (
        2,
        """
        CREATE INDEX IF NOT EXISTS idx_analyses_created_at ON analyses(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_analyses_risk ON analyses(risk);
        CREATE INDEX IF NOT EXISTS idx_evaluations_created_at ON evaluations(created_at DESC);

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            resource TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS policies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            version TEXT NOT NULL,
            config_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """,
    ),
    (
        3,
        """
        ALTER TABLE analyses ADD COLUMN correlation_id TEXT NOT NULL DEFAULT '';
        ALTER TABLE analyses ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}';
        """,
    ),
]


class Database:
    """SQLite repository with migration runner and PostgreSQL-ready schema design."""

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
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
                """
            )
            applied = {
                row["version"]
                for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
            }
            now = datetime.now(timezone.utc).isoformat()
            for version, sql in _MIGRATIONS:
                if version in applied:
                    continue
                for stmt in [s.strip() for s in sql.split(";") if s.strip()]:
                    try:
                        conn.execute(stmt)
                    except sqlite3.OperationalError as exc:
                        # Handle upgrading an existing v1 database where columns/tables already exist
                        if "duplicate column name" not in str(exc).lower():
                            raise
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (version, now),
                )

    def get_schema_version(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
            return int(row["v"] or 0)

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
        correlation_id: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO analyses (
                    title, risk, files_changed, lines_added, lines_removed,
                    policy_status, summary, findings_json, diff_text, created_at,
                    correlation_id, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    correlation_id,
                    json.dumps(metadata or {}),
                ),
            )
            return int(cur.lastrowid)

    def list_analyses(self, limit: int = 25, offset: int = 0) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, title, risk, files_changed, lines_added, lines_removed, "
                "policy_status, summary, findings_json, created_at, correlation_id, metadata_json "
                "FROM analyses ORDER BY id DESC LIMIT ? OFFSET ?",
                (limit, offset),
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
                "correlation_id": r["correlation_id"],
                "metadata": json.loads(r["metadata_json"] or "{}"),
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
            "correlation_id": r["correlation_id"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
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

    def list_evaluations(self, limit: int = 10, offset: int = 0) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, dataset_version, guardrail_version, precision, recall, f1, fpr, "
                "severity_accuracy, evidence_accuracy, report_json, created_at "
                "FROM evaluations ORDER BY id DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        results = []
        for r in rows:
            item = dict(r)
            report = json.loads(item.pop("report_json", "{}"))
            item["model_name"] = report.get("model_name", "deterministic-rules")
            item["prompt_version"] = report.get("prompt_version", "none")
            results.append(item)
        return results

    def save_policy(self, name: str, version: str, config: Dict[str, Any]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO policies (name, version, config_json, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    version = excluded.version,
                    config_json = excluded.config_json,
                    updated_at = excluded.updated_at
                """,
                (name, version, json.dumps(config), now),
            )

    def get_policy(self, name: str = "default") -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            r = conn.execute("SELECT * FROM policies WHERE name = ?", (name,)).fetchone()
        if r is None:
            return None
        return {
            "name": r["name"],
            "version": r["version"],
            "config": json.loads(r["config_json"]),
            "updated_at": r["updated_at"],
        }

    def record_audit(self, actor: str, action: str, resource: str, detail: str = "") -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_logs (actor, action, resource, detail, created_at) VALUES (?, ?, ?, ?, ?)",
                (actor, action, resource, detail, now),
            )

    def prune_old_records(self, retention_days: int = 90) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM analyses WHERE created_at < ?", (cutoff,))
            return cur.rowcount
