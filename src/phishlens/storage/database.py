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

    def save_investigation(self, report: Any) -> int:
        """Persist a completed investigation report or serialized dict and associated findings."""
        with self._get_connection() as conn:
            if hasattr(report, "to_dict"):
                report_dict = report.to_dict()
                case_id = report.case_id
                sha256 = report.email.sha256
                subject = report.email.metadata.subject
                from_addr = report.email.metadata.from_header
                date_hdr = report.email.metadata.date
                risk_score = report.summary.risk_score
                verdict_val = (
                    report.summary.verdict.value
                    if hasattr(report.summary.verdict, "value")
                    else str(report.summary.verdict)
                )
                conf_val = (
                    report.summary.confidence.value
                    if hasattr(report.summary.confidence, "value")
                    else str(report.summary.confidence)
                )
                findings_to_persist = [
                    (
                        f.finding_id,
                        f.category.value if hasattr(f.category, "value") else str(f.category),
                        f.severity.value if hasattr(f.severity, "value") else str(f.severity),
                        f.confidence.value if hasattr(f.confidence, "value") else str(f.confidence),
                        f.title,
                        f.score_impact,
                    )
                    for f in report.findings
                ]
                att_list = (
                    report.attachment_report.inspected_attachments
                    if report.attachment_report
                    else []
                )
                url_list = report.url_report.extracted_urls if report.url_report else []
            elif isinstance(report, dict):
                report_dict = report
                case_id = report.get("case_id", "UNKNOWN_CASE")
                sha256 = report.get("target_sha256", "")
                subject = report.get("subject", "")
                from_addr = report.get("from", "")
                date_hdr = report.get("date", "")
                assessment = report.get("assessment", {})
                risk_score = assessment.get("risk_score", 0.0)
                verdict_val = assessment.get("verdict", "INCONCLUSIVE")
                conf_val = assessment.get("confidence", "MEDIUM")
                findings_to_persist = [
                    (
                        f.get("finding_id", ""),
                        f.get("category", ""),
                        f.get("severity", ""),
                        f.get("confidence", ""),
                        f.get("title", ""),
                        f.get("score_impact", 0.0),
                    )
                    for f in report.get("findings", [])
                ]
                att_data = report.get("attachment_inspection", {})
                att_list = (
                    att_data.get("inspected_attachments", []) if isinstance(att_data, dict) else []
                )
                url_data = report.get("url_analysis", {})
                url_list = url_data.get("extracted_urls", []) if isinstance(url_data, dict) else []
            else:
                raise TypeError(
                    f"Expected InvestigationReport or dict, got {type(report).__name__}"
                )

            report_json = json.dumps(report_dict)

            cursor = conn.cursor()
            cursor.execute("DELETE FROM investigations WHERE case_id = ?", (case_id,))
            cursor.execute(
                """
                INSERT INTO investigations (
                    case_id, sha256, subject, from_address, date_header,
                    risk_score, verdict, confidence, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    sha256,
                    subject,
                    from_addr,
                    date_hdr,
                    risk_score,
                    verdict_val,
                    conf_val,
                    report_json,
                ),
            )
            inv_id = cursor.lastrowid
            assert inv_id is not None

            # Persist individual findings
            for fid, fcat, fsev, fconf, ftitle, fimpact in findings_to_persist:
                cursor.execute(
                    """
                    INSERT INTO findings (
                        investigation_id, finding_id, category, severity,
                        confidence, title, score_impact
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (inv_id, fid, fcat, fsev, fconf, ftitle, fimpact),
                )

            # Persist observables
            for att in att_list:
                sha = att.sha256 if hasattr(att, "sha256") else att.get("sha256")
                is_dang = bool(
                    getattr(att, "is_dangerous_extension", False)
                    or (att.get("is_dangerous_extension") if isinstance(att, dict) else False)
                )
                has_act = bool(
                    getattr(att, "has_active_content", False)
                    or (att.get("has_active_content") if isinstance(att, dict) else False)
                )
                is_mal = 1 if (is_dang or has_act) else 0
                if sha:
                    cursor.execute(
                        """
                        INSERT INTO observables (
                            investigation_id, obs_type, obs_value, is_malicious
                        ) VALUES (?, 'attachment_hash', ?, ?)
                        """,
                        (inv_id, sha, is_mal),
                    )

            for u in url_list:
                raw_u = u.raw_url if hasattr(u, "raw_url") else u.get("raw_url")
                if raw_u:
                    cursor.execute(
                        """
                        INSERT INTO observables (
                            investigation_id, obs_type, obs_value, is_malicious
                        ) VALUES (?, 'url', ?, 0)
                        """,
                        (inv_id, raw_u),
                    )

            return inv_id

    def get_summary(self, case_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve lightweight summary record for a case."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT id, case_id, sha256, subject, from_address, date_header,
                       risk_score, verdict, confidence, created_at
                FROM investigations
                WHERE case_id = ?
                """,
                (case_id,),
            )
            row = cursor.fetchone()
            return dict(row) if row else None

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

    # Convenience aliases for workflow interoperability
    save_case = save_investigation
    get_case = get_investigation_by_case_id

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
