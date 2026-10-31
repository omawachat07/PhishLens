"""
SQLite database storage and case history persistence (Milestone M8).

Guarantees:
- Strict use of parameterized SQL queries to prevent SQL injection.
- Relational schema linking cases, individual findings, and extracted observables.
- Thread-safe connection handling and transaction integrity.
"""

import json
import sqlite3
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional

from phishlens.reporting.report_generator import InvestigationReport


class InvestigationDatabase:
    """
    SQLite persistence manager for PhishLens investigations and indicator tracking.
    """

    def __init__(self, db_path: str = ":memory:"):
        self.db_path = db_path
        self._is_memory = db_path == ":memory:"
        self._memory_conn: Optional[sqlite3.Connection] = None
        if self._is_memory:
            self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._memory_conn.row_factory = sqlite3.Row
            self._memory_conn.execute("PRAGMA foreign_keys = ON")
        self.init_schema()

    @contextmanager
    def _get_connection(self) -> Iterator[sqlite3.Connection]:
        """Context manager providing configured SQLite connection."""
        if self._is_memory and self._memory_conn is not None:
            try:
                yield self._memory_conn
                self._memory_conn.commit()
            except Exception:
                self._memory_conn.rollback()
                raise
        else:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def init_schema(self) -> None:
        """Create tables and indexes if they do not already exist."""
        with self._get_connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS investigations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT UNIQUE NOT NULL,
                    sha256 TEXT NOT NULL,
                    subject TEXT,
                    from_address TEXT,
                    date_header TEXT,
                    risk_score REAL NOT NULL,
                    verdict TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    report_json TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    investigation_id INTEGER NOT NULL,
                    finding_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    title TEXT NOT NULL,
                    score_impact REAL NOT NULL,
                    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS observables (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    investigation_id INTEGER NOT NULL,
                    obs_type TEXT NOT NULL,
                    obs_value TEXT NOT NULL,
                    is_malicious INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_investigations_sha ON investigations(sha256);
                CREATE INDEX IF NOT EXISTS idx_investigations_case ON investigations(case_id);
                CREATE INDEX IF NOT EXISTS idx_findings_inv_id ON findings(investigation_id);
                CREATE INDEX IF NOT EXISTS idx_observables_inv_id ON observables(investigation_id);
                """
            )

    def save_investigation(self, report: InvestigationReport) -> int:
        """Persist a completed investigation report and associated findings."""
        with self._get_connection() as conn:
            report_dict = report.to_dict()
            report_json = json.dumps(report_dict)

            cursor = conn.cursor()
            cursor.execute("DELETE FROM investigations WHERE case_id = ?", (report.case_id,))
            cursor.execute(
                """
                INSERT INTO investigations (
                    case_id, sha256, subject, from_address, date_header,
                    risk_score, verdict, confidence, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.case_id,
                    report.email.sha256,
                    report.email.metadata.subject,
                    report.email.metadata.from_header,
                    report.email.metadata.date,
                    report.summary.risk_score,
                    report.summary.verdict.value,
                    report.summary.confidence.value,
                    report_json,
                ),
            )
            inv_id = cursor.lastrowid
            assert inv_id is not None

            # Persist individual findings
            for f in report.findings:
                cursor.execute(
                    """
                    INSERT INTO findings (
                        investigation_id, finding_id, category, severity,
                        confidence, title, score_impact
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        inv_id,
                        f.finding_id,
                        f.category.value,
                        f.severity.value,
                        f.confidence.value,
                        f.title,
                        f.score_impact,
                    ),
                )

            # Persist observables
            if report.attachment_report:
                for att in report.attachment_report.inspected_attachments:
                    is_mal = int(att.is_dangerous_extension or att.has_active_content)
                    cursor.execute(
                        """
                        INSERT INTO observables (
                            investigation_id, obs_type, obs_value, is_malicious
                        ) VALUES (?, 'attachment_hash', ?, ?)
                        """,
                        (inv_id, att.sha256, is_mal),
                    )

            if report.url_report:
                for u in report.url_report.extracted_urls:
                    cursor.execute(
                        """
                        INSERT INTO observables (
                            investigation_id, obs_type, obs_value, is_malicious
                        ) VALUES (?, 'url', ?, 0)
                        """,
                        (inv_id, u.raw_url),
                    )

            return inv_id

    def get_investigation_by_case_id(self, case_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve investigation record and full report by case identifier."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM investigations WHERE case_id = ?", (case_id,))
            row = cursor.fetchone()
            if not row:
                return None
            res = dict(row)
            res["report"] = json.loads(res["report_json"])
            return res

    def get_investigation_by_sha256(self, sha256: str) -> Optional[Dict[str, Any]]:
        """Retrieve the most recent investigation matching an email SHA-256."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM investigations WHERE sha256 = ? ORDER BY id DESC LIMIT 1",
                (sha256,),
            )
            row = cursor.fetchone()
            if not row:
                return None
            res = dict(row)
            res["report"] = json.loads(res["report_json"])
            return res

    def list_investigations(self, limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        """List summary case records in reverse chronological order."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT id, case_id, sha256, subject, from_address, date_header,
                       risk_score, verdict, confidence, created_at
                FROM investigations
                ORDER BY id DESC LIMIT ? OFFSET ?
                """,
                (limit, offset),
            )
            return [dict(row) for row in cursor.fetchall()]

    def get_statistics(self) -> Dict[str, Any]:
        """Calculate SOC metrics across stored investigations."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) AS total FROM investigations")
            total = cursor.fetchone()["total"]

            cursor.execute(
                """
                SELECT verdict, COUNT(*) AS count
                FROM investigations
                GROUP BY verdict
                """
            )
            verdict_counts = {row["verdict"]: row["count"] for row in cursor.fetchall()}

            cursor.execute("SELECT AVG(risk_score) AS avg_score FROM investigations")
            avg_row = cursor.fetchone()
            avg_score = float(avg_row["avg_score"] or 0.0)

            return {
                "total_investigations": total,
                "verdict_distribution": verdict_counts,
                "average_risk_score": round(avg_score, 1),
            }

    def delete_investigation(self, case_id: str) -> bool:
        """Delete an investigation and cascade delete associated findings/observables."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM investigations WHERE case_id = ?", (case_id,))
            return cursor.rowcount > 0
