"""SQLite persistence layer with versioned migrations, tenant isolation, findings, and audit logs."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

_MIGRATIONS: list[tuple[int, str]] = [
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
    (
        4,
        """
        ALTER TABLE analyses ADD COLUMN repo_name TEXT NOT NULL DEFAULT 'local/manual';

        CREATE TABLE IF NOT EXISTS repositories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            default_branch TEXT NOT NULL DEFAULT 'main',
            last_commit_sha TEXT NOT NULL DEFAULT '',
            risk_score TEXT NOT NULL DEFAULT 'low',
            status TEXT NOT NULL DEFAULT 'active',
            open_prs INTEGER NOT NULL DEFAULT 0,
            config_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            analysis_id INTEGER NOT NULL,
            repo_name TEXT NOT NULL DEFAULT 'local/manual',
            rule TEXT NOT NULL,
            severity TEXT NOT NULL,
            confidence REAL NOT NULL DEFAULT 0.85,
            cwe TEXT,
            owasp TEXT,
            file TEXT NOT NULL DEFAULT '',
            line INTEGER,
            message TEXT NOT NULL,
            explanation TEXT NOT NULL DEFAULT '',
            remediation TEXT NOT NULL DEFAULT '',
            evidence TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT 'deterministic',
            validation_status TEXT NOT NULL DEFAULT 'potential',
            triage_status TEXT NOT NULL DEFAULT 'open',
            rejection_reason TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_findings_analysis ON findings(analysis_id);
        CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
        CREATE INDEX IF NOT EXISTS idx_findings_triage ON findings(triage_status);
        CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_logs(created_at DESC);

        CREATE TABLE IF NOT EXISTS api_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            key_prefix TEXT NOT NULL,
            key_hash TEXT NOT NULL UNIQUE,
            role TEXT NOT NULL,
            created_at TEXT NOT NULL,
            revoked_at TEXT
        );
        """,
    ),
    (
        5,
        """
        ALTER TABLE analyses ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default';
        ALTER TABLE repositories ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default';
        ALTER TABLE findings ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default';
        ALTER TABLE audit_logs ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default';
        ALTER TABLE evaluations ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default';
        ALTER TABLE policies ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default';
        ALTER TABLE api_keys ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default';

        CREATE INDEX IF NOT EXISTS idx_analyses_tenant ON analyses(tenant_id, id DESC);
        CREATE INDEX IF NOT EXISTS idx_findings_tenant ON findings(tenant_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_repos_tenant ON repositories(tenant_id, name);
        CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_logs(tenant_id, id DESC);
        """,
    ),
    (
        6,
        """
        CREATE TABLE IF NOT EXISTS repositories_v6 (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            default_branch TEXT NOT NULL DEFAULT 'main',
            last_commit_sha TEXT NOT NULL DEFAULT '',
            risk_score TEXT NOT NULL DEFAULT 'low',
            status TEXT NOT NULL DEFAULT 'active',
            open_prs INTEGER NOT NULL DEFAULT 0,
            config_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            tenant_id TEXT NOT NULL DEFAULT 'default',
            UNIQUE(tenant_id, name)
        );
        INSERT OR IGNORE INTO repositories_v6 (
            id, name, default_branch, last_commit_sha, risk_score, status,
            open_prs, config_json, created_at, updated_at, tenant_id
        )
        SELECT id, name, default_branch, last_commit_sha, risk_score, status,
               open_prs, config_json, created_at, updated_at, tenant_id
        FROM repositories;
        DROP TABLE repositories;
        ALTER TABLE repositories_v6 RENAME TO repositories;
        CREATE INDEX IF NOT EXISTS idx_repos_tenant ON repositories(tenant_id, name);

        CREATE TABLE IF NOT EXISTS findings_v6 (
            id TEXT NOT NULL,
            analysis_id INTEGER NOT NULL,
            repo_name TEXT NOT NULL DEFAULT 'local/manual',
            rule TEXT NOT NULL,
            severity TEXT NOT NULL,
            confidence REAL NOT NULL DEFAULT 0.85,
            cwe TEXT,
            owasp TEXT,
            file TEXT NOT NULL DEFAULT '',
            line INTEGER,
            message TEXT NOT NULL,
            explanation TEXT NOT NULL DEFAULT '',
            remediation TEXT NOT NULL DEFAULT '',
            evidence TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT 'deterministic',
            validation_status TEXT NOT NULL DEFAULT 'potential',
            triage_status TEXT NOT NULL DEFAULT 'open',
            rejection_reason TEXT,
            created_at TEXT NOT NULL,
            tenant_id TEXT NOT NULL DEFAULT 'default',
            PRIMARY KEY (tenant_id, id)
        );
        INSERT OR IGNORE INTO findings_v6 (
            id, analysis_id, repo_name, rule, severity, confidence, cwe, owasp,
            file, line, message, explanation, remediation, evidence, source,
            validation_status, triage_status, rejection_reason, created_at, tenant_id
        )
        SELECT id, analysis_id, repo_name, rule, severity, confidence, cwe, owasp,
               file, line, message, explanation, remediation, evidence, source,
               validation_status, triage_status, rejection_reason, created_at, tenant_id
        FROM findings;
        DROP TABLE findings;
        ALTER TABLE findings_v6 RENAME TO findings;
        CREATE INDEX IF NOT EXISTS idx_findings_analysis ON findings(analysis_id);
        CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
        CREATE INDEX IF NOT EXISTS idx_findings_triage ON findings(triage_status);
        CREATE INDEX IF NOT EXISTS idx_findings_tenant ON findings(tenant_id, created_at DESC);

        CREATE TABLE IF NOT EXISTS policies_v6 (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            version TEXT NOT NULL,
            config_json TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            tenant_id TEXT NOT NULL DEFAULT 'default',
            UNIQUE(tenant_id, name)
        );
        INSERT OR IGNORE INTO policies_v6 (id, name, version, config_json, updated_at, tenant_id)
        SELECT id,
               CASE
                   WHEN tenant_id != 'default' AND name LIKE tenant_id || ':%'
                   THEN substr(name, length(tenant_id) + 2)
                   ELSE name
               END,
               version, config_json, updated_at, tenant_id
        FROM policies;
        DROP TABLE policies;
        ALTER TABLE policies_v6 RENAME TO policies;
        """,
    ),
]


class Database:
    """SQLite repository with migration runner, tenant isolation, and PostgreSQL-ready design."""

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
        findings: list[dict[str, Any]],
        diff_text: str,
        correlation_id: str = "",
        metadata: dict[str, Any] | None = None,
        repo_name: str = "local/manual",
        rejected_findings: list[dict[str, Any]] | None = None,
        tenant_id: str = "default",
    ) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO analyses (
                    title, risk, files_changed, lines_added, lines_removed,
                    policy_status, summary, findings_json, diff_text, created_at,
                    correlation_id, metadata_json, repo_name, tenant_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    repo_name,
                    tenant_id,
                ),
            )
            analysis_id = int(cur.lastrowid or 0)

            all_items = list(findings) + list(rejected_findings or [])
            for f in all_items:
                fid = str(f.get("id") or f"{analysis_id}-{f.get('rule')}-{f.get('line')}")
                conn.execute(
                    """
                    INSERT INTO findings (
                        id, analysis_id, repo_name, rule, severity, confidence,
                        cwe, owasp, file, line, message, explanation, remediation,
                        evidence, source, validation_status, triage_status,
                        rejection_reason, created_at, tenant_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(tenant_id, id) DO UPDATE SET
                        analysis_id = excluded.analysis_id,
                        repo_name = excluded.repo_name,
                        severity = excluded.severity,
                        confidence = excluded.confidence,
                        message = excluded.message,
                        explanation = excluded.explanation,
                        remediation = excluded.remediation,
                        evidence = excluded.evidence,
                        validation_status = excluded.validation_status,
                        rejection_reason = excluded.rejection_reason
                    """,
                    (
                        fid,
                        analysis_id,
                        repo_name,
                        str(f.get("rule", "")),
                        str(f.get("severity", "low")),
                        float(f.get("confidence", 0.85)),
                        f.get("cwe"),
                        f.get("owasp"),
                        str(f.get("file", "")),
                        f.get("line"),
                        str(f.get("message", "")),
                        str(f.get("explanation", "")),
                        str(f.get("remediation", "")),
                        str(f.get("evidence", "")),
                        str(f.get("source", "deterministic")),
                        str(f.get("validation_status", "potential")),
                        str(f.get("triage_status", "open")),
                        f.get("rejection_reason"),
                        now,
                        tenant_id,
                    ),
                )

            commit_sha = (metadata or {}).get("commit_sha", "")
            conn.execute(
                """
                INSERT INTO repositories (
                    name, risk_score, last_commit_sha, created_at, updated_at, tenant_id
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, name) DO UPDATE SET
                    risk_score = excluded.risk_score,
                    last_commit_sha = COALESCE(NULLIF(excluded.last_commit_sha, ''), repositories.last_commit_sha),
                    updated_at = excluded.updated_at
                """,
                (repo_name, risk, commit_sha, now, now, tenant_id),
            )
            return analysis_id

    def list_analyses(
        self,
        limit: int = 25,
        offset: int = 0,
        repo_name: str | None = None,
        tenant_id: str = "default",
    ) -> list[dict[str, Any]]:
        clauses = ["tenant_id = ?"]
        params: list[Any] = [tenant_id]
        if repo_name:
            clauses.append("repo_name = ?")
            params.append(repo_name)
        params.extend([limit, offset])
        where = f"WHERE {' AND '.join(clauses)}"
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT id, title, risk, files_changed, lines_added, lines_removed, "
                f"policy_status, summary, findings_json, created_at, correlation_id, metadata_json, repo_name, tenant_id "
                f"FROM analyses {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
        return [
            {
                "id": r["id"],
                "title": r["title"],
                "repo_name": r["repo_name"],
                "tenant_id": r["tenant_id"],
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

    def get_analysis(
        self, analysis_id: int, tenant_id: str = "default"
    ) -> dict[str, Any] | None:
        with self._connect() as conn:
            r = conn.execute(
                "SELECT * FROM analyses WHERE id = ? AND tenant_id = ?",
                (analysis_id, tenant_id),
            ).fetchone()
        if r is None:
            return None
        return {
            "id": r["id"],
            "title": r["title"],
            "repo_name": r["repo_name"],
            "tenant_id": r["tenant_id"],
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

    def list_findings(
        self,
        limit: int = 50,
        offset: int = 0,
        severity: str | None = None,
        rule: str | None = None,
        source: str | None = None,
        validation_status: str | None = None,
        triage_status: str | None = None,
        search: str | None = None,
        tenant_id: str = "default",
    ) -> list[dict[str, Any]]:
        clauses: list[str] = ["tenant_id = ?"]
        params: list[Any] = [tenant_id]
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if rule:
            clauses.append("rule = ?")
            params.append(rule)
        if source:
            clauses.append("source = ?")
            params.append(source)
        if validation_status:
            clauses.append("validation_status = ?")
            params.append(validation_status)
        if triage_status:
            clauses.append("triage_status = ?")
            params.append(triage_status)
        if search:
            clauses.append("(rule LIKE ? OR file LIKE ? OR message LIKE ? OR COALESCE(cwe, '') LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like, like])

        where = f"WHERE {' AND '.join(clauses)}"
        params.extend([limit, offset])
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM findings {where} ORDER BY created_at DESC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def update_finding_status(
        self, finding_id: str, triage_status: str, tenant_id: str = "default"
    ) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE findings SET triage_status = ? WHERE id = ? AND tenant_id = ?",
                (triage_status, finding_id, tenant_id),
            )
            return cur.rowcount > 0

    def upsert_repository(
        self,
        name: str,
        default_branch: str = "main",
        last_commit_sha: str = "",
        risk_score: str = "low",
        status: str = "active",
        open_prs: int = 0,
        config: dict[str, Any] | None = None,
        tenant_id: str = "default",
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT id FROM repositories WHERE name = ? AND tenant_id = ?",
                (name, tenant_id),
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE repositories SET
                        default_branch = ?,
                        last_commit_sha = COALESCE(NULLIF(?, ''), last_commit_sha),
                        risk_score = ?,
                        status = ?,
                        open_prs = ?,
                        config_json = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        default_branch,
                        last_commit_sha,
                        risk_score,
                        status,
                        open_prs,
                        json.dumps(config or {}),
                        now,
                        existing["id"],
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO repositories (
                        name, default_branch, last_commit_sha, risk_score,
                        status, open_prs, config_json, created_at, updated_at, tenant_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        name,
                        default_branch,
                        last_commit_sha,
                        risk_score,
                        status,
                        open_prs,
                        json.dumps(config or {}),
                        now,
                        now,
                        tenant_id,
                    ),
                )
            row = conn.execute(
                "SELECT * FROM repositories WHERE name = ? AND tenant_id = ?",
                (name, tenant_id),
            ).fetchone()
        return self._format_repo(row)

    def list_repositories(
        self, search: str | None = None, tenant_id: str = "default"
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if search:
                rows = conn.execute(
                    "SELECT r.*, COUNT(a.id) AS review_count FROM repositories r "
                    "LEFT JOIN analyses a ON a.repo_name = r.name AND a.tenant_id = r.tenant_id "
                    "WHERE r.tenant_id = ? AND r.name LIKE ? GROUP BY r.id ORDER BY r.updated_at DESC",
                    (tenant_id, f"%{search}%"),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT r.*, COUNT(a.id) AS review_count FROM repositories r "
                    "LEFT JOIN analyses a ON a.repo_name = r.name AND a.tenant_id = r.tenant_id "
                    "WHERE r.tenant_id = ? GROUP BY r.id ORDER BY r.updated_at DESC",
                    (tenant_id,),
                ).fetchall()
        return [self._format_repo(r) for r in rows]

    @staticmethod
    def _format_repo(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["config"] = json.loads(d.pop("config_json", "{}") or "{}")
        return d

    def save_evaluation(self, report: dict[str, Any], tenant_id: str = "default") -> int:
        m = report["metrics"]
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO evaluations (
                    dataset_version, guardrail_version, precision, recall, f1,
                    fpr, severity_accuracy, evidence_accuracy, report_json, created_at, tenant_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    tenant_id,
                ),
            )
            return int(cur.lastrowid or 0)

    def list_evaluations(
        self, limit: int = 20, offset: int = 0, tenant_id: str = "default"
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, dataset_version, guardrail_version, precision, recall, f1, fpr, "
                "severity_accuracy, evidence_accuracy, report_json, created_at "
                "FROM evaluations WHERE tenant_id = ? ORDER BY id DESC LIMIT ? OFFSET ?",
                (tenant_id, limit, offset),
            ).fetchall()
        results = []
        for r in rows:
            item = dict(r)
            report = json.loads(item.pop("report_json", "{}"))
            item["mode"] = report.get("mode", "deterministic")
            item["model_name"] = report.get("model_name", "deterministic-rules")
            item["prompt_version"] = report.get("prompt_version", "none")
            item["metrics"] = report.get("metrics", {})
            item["cases"] = report.get("cases", [])
            results.append(item)
        return results

    def save_policy(
        self, name: str, version: str, config: dict[str, Any], tenant_id: str = "default"
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO policies (name, version, config_json, updated_at, tenant_id)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, name) DO UPDATE SET
                    version = excluded.version,
                    config_json = excluded.config_json,
                    updated_at = excluded.updated_at
                """,
                (name, version, json.dumps(config), now, tenant_id),
            )

    def get_policy(
        self, name: str = "default", tenant_id: str = "default"
    ) -> dict[str, Any] | None:
        with self._connect() as conn:
            r = conn.execute(
                "SELECT * FROM policies WHERE name = ? AND tenant_id = ?",
                (name, tenant_id),
            ).fetchone()
        if r is None:
            return None
        return {
            "name": name,
            "version": r["version"],
            "config": json.loads(r["config_json"]),
            "updated_at": r["updated_at"],
        }

    def record_audit(
        self,
        actor: str,
        action: str,
        resource: str,
        detail: str = "",
        tenant_id: str = "default",
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_logs (actor, action, resource, detail, created_at, tenant_id) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (actor, action, resource, detail, now, tenant_id),
            )

    def list_audit_logs(
        self,
        limit: int = 50,
        offset: int = 0,
        search: str | None = None,
        action: str | None = None,
        tenant_id: str = "default",
    ) -> list[dict[str, Any]]:
        clauses: list[str] = ["tenant_id = ?"]
        params: list[Any] = [tenant_id]
        if action:
            clauses.append("action = ?")
            params.append(action)
        if search:
            clauses.append("(actor LIKE ? OR action LIKE ? OR resource LIKE ? OR detail LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}"
        params.extend([limit, offset])
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM audit_logs {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def create_api_key(
        self,
        name: str,
        key_prefix: str,
        key_hash: str,
        role: str,
        tenant_id: str = "default",
    ) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO api_keys (name, key_prefix, key_hash, role, created_at, tenant_id) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (name, key_prefix, key_hash, role, now, tenant_id),
            )
            return int(cur.lastrowid or 0)

    def list_api_keys(self, tenant_id: str = "default") -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, name, key_prefix, role, tenant_id, created_at, revoked_at "
                "FROM api_keys WHERE tenant_id = ? ORDER BY id DESC",
                (tenant_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_active_api_key_records(self) -> dict[str, tuple[str, str]]:
        """Return mapping of key_hash -> (role, tenant_id) for all active DB keys."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT key_hash, role, tenant_id FROM api_keys WHERE revoked_at IS NULL"
            ).fetchall()
        return {r["key_hash"]: (r["role"], r["tenant_id"]) for r in rows}

    def revoke_api_key(self, key_id: int, tenant_id: str = "default") -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE api_keys SET revoked_at = ? WHERE id = ? AND tenant_id = ? AND revoked_at IS NULL",
                (now, key_id, tenant_id),
            )
            return cur.rowcount > 0

    def get_dashboard_stats(
        self, tenant_id: str = "default", days: int | None = None
    ) -> dict[str, Any]:
        """Compute live operational dashboard statistics from persisted tables."""
        cutoff_sql = ""
        params_scans: list[Any] = [tenant_id]
        params_findings: list[Any] = [tenant_id]
        if days is not None and days > 0:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
            cutoff_sql = " AND created_at >= ?"
            params_scans.append(cutoff)
            params_findings.append(cutoff)

        with self._connect() as conn:
            repo_count = conn.execute(
                "SELECT COUNT(*) FROM repositories WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()[0]
            scan_rows = conn.execute(
                f"SELECT id, policy_status, risk, metadata_json, created_at, repo_name "
                f"FROM analyses WHERE tenant_id = ?{cutoff_sql} ORDER BY id DESC",
                params_scans,
            ).fetchall()
            finding_rows = conn.execute(
                f"SELECT severity, validation_status, triage_status "
                f"FROM findings WHERE tenant_id = ?{cutoff_sql}",
                params_findings,
            ).fetchall()
            latest_eval = conn.execute(
                "SELECT f1, precision, recall, fpr FROM evaluations WHERE tenant_id = ? ORDER BY id DESC LIMIT 1",
                (tenant_id,),
            ).fetchone()

        total_scans = len(scan_rows)
        blocked_prs = sum(1 for r in scan_rows if r["policy_status"] in ("BLOCK", "FAIL"))
        policy_dist: dict[str, int] = {"PASS": 0, "WARN": 0, "BLOCK": 0, "ERROR": 0}
        total_latency = 0.0
        total_cost = 0.0
        ai_ok = 0
        ai_total = 0
        for r in scan_rows:
            st = r["policy_status"]
            policy_dist[st] = policy_dist.get(st, 0) + 1
            meta = json.loads(r["metadata_json"] or "{}")
            total_latency += float(meta.get("duration_ms", 0.0))
            total_cost += float(meta.get("estimated_cost_usd", 0.0))
            if meta.get("ai_status") in ("ok", "failed"):
                ai_total += 1
                if meta.get("ai_status") == "ok":
                    ai_ok += 1

        sev_dist: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        active_findings = 0
        for f in finding_rows:
            if f["validation_status"] != "rejected":
                active_findings += 1
                sev = f["severity"]
                sev_dist[sev] = sev_dist.get(sev, 0) + 1

        return {
            "is_demo": False,
            "tenant_id": tenant_id,
            "total_repositories": repo_count,
            "pull_requests_reviewed": total_scans,
            "total_findings": active_findings,
            "critical_findings": sev_dist["critical"],
            "high_findings": sev_dist["high"],
            "blocked_pull_requests": blocked_prs,
            "ai_success_rate": round(ai_ok / ai_total, 4) if ai_total else 1.0,
            "avg_review_latency_ms": round(total_latency / total_scans, 2) if total_scans else 0.0,
            "estimated_ai_cost_usd": round(total_cost, 6),
            "severity_distribution": sev_dist,
            "policy_distribution": policy_dist,
            "latest_eval": dict(latest_eval) if latest_eval else None,
        }

    def prune_old_records(self, retention_days: int = 90) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM findings WHERE analysis_id IN (SELECT id FROM analyses WHERE created_at < ?)",
                (cutoff,),
            )
            cur = conn.execute("DELETE FROM analyses WHERE created_at < ?", (cutoff,))
            return cur.rowcount
