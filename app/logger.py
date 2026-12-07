"""Privacy-safe SQLite event logging for PromptShield.

Defense-in-depth guarantees:
- Always runs text previews through the redactor before persistence.
- Never stores raw secrets, API keys, tokens, or unredacted PII.
- Wraps database operations in safe error handling so logging issues never crash API requests.
"""

from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3

from app.firewall.redactor import redact_text
from app.models import Decision, ScanResult, SecurityEventLog

MAX_PREVIEW_LEN = 220


def _sanitize_preview(text: str | None) -> str:
    """Redact any sensitive entities before truncating for storage."""
    if not text:
        return ""
    redacted, _ = redact_text(text)
    collapsed = " ".join(redacted.split())
    if len(collapsed) <= MAX_PREVIEW_LEN:
        return collapsed
    return collapsed[: MAX_PREVIEW_LEN - 3] + "..."


class SecurityLogger:
    """SQLite-backed logger storing redacted security event summaries."""

    def __init__(self, db_path: str = "promptshield.db") -> None:
        self.db_path = db_path
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self) -> bool:
        """Create the security_events table if it does not exist."""
        try:
            if self.db_path != ":memory:":
                parent = Path(self.db_path).parent
                if str(parent) not in ("", "."):
                    parent.mkdir(parents=True, exist_ok=True)
            with closing(self._connect()) as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS security_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        endpoint TEXT NOT NULL,
                        decision TEXT NOT NULL,
                        risk_score INTEGER NOT NULL,
                        llm_called INTEGER NOT NULL,
                        matched_rules TEXT NOT NULL,
                        categories TEXT NOT NULL,
                        prompt_preview TEXT NOT NULL,
                        response_preview TEXT NOT NULL,
                        latency_ms REAL NOT NULL
                    )
                    """
                )
                conn.commit()
            return True
        except (sqlite3.Error, OSError):
            return False

    def log_event(
        self,
        *,
        endpoint: str,
        decision: Decision,
        input_scan: ScanResult,
        output_scan: ScanResult | None = None,
        llm_called: bool = False,
        prompt_text: str = "",
        response_text: str = "",
    ) -> bool:
        """Persist a privacy-safe event record. Returns False on DB error without raising."""
        try:
            all_findings = list(input_scan.findings)
            if output_scan is not None:
                all_findings.extend(output_scan.findings)

            matched_rules = sorted({f.rule_id for f in all_findings})
            categories = sorted({f.category for f in all_findings})
            risk_score = max(
                input_scan.risk_score,
                output_scan.risk_score if output_scan is not None else 0,
            )
            total_latency = round(
                input_scan.latency_ms
                + (output_scan.latency_ms if output_scan is not None else 0.0),
                3,
            )

            # Always redact explicitly before DB storage (never store raw secrets)
            safe_prompt_preview = _sanitize_preview(
                input_scan.redacted_text or prompt_text
            )
            safe_response_preview = _sanitize_preview(
                output_scan.redacted_text if output_scan is not None else response_text
            )

            timestamp = datetime.now(timezone.utc).isoformat()
            with closing(self._connect()) as conn:
                conn.execute(
                    """
                    INSERT INTO security_events (
                        timestamp, endpoint, decision, risk_score, llm_called,
                        matched_rules, categories, prompt_preview, response_preview,
                        latency_ms
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        timestamp,
                        endpoint,
                        decision,
                        int(risk_score),
                        1 if llm_called else 0,
                        json.dumps(matched_rules),
                        json.dumps(categories),
                        safe_prompt_preview,
                        safe_response_preview,
                        float(total_latency),
                    ),
                )
                conn.commit()
            return True
        except (sqlite3.Error, OSError, TypeError, ValueError):
            return False

    def get_recent_events(self, limit: int = 50) -> list[SecurityEventLog]:
        """Fetch most recent redacted security events safely (capped at 50)."""
        bounded_limit = max(1, min(limit, 50))
        try:
            with closing(self._connect()) as conn:
                rows = conn.execute(
                    """
                    SELECT id, timestamp, endpoint, decision, risk_score, llm_called,
                           matched_rules, categories, prompt_preview, response_preview,
                           latency_ms
                    FROM security_events
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (bounded_limit,),
                ).fetchall()

            events: list[SecurityEventLog] = []
            for row in rows:
                events.append(
                    SecurityEventLog(
                        id=row["id"],
                        timestamp=row["timestamp"],
                        endpoint=row["endpoint"],
                        decision=row["decision"],
                        risk_score=row["risk_score"],
                        llm_called=bool(row["llm_called"]),
                        matched_rules=json.loads(row["matched_rules"]),
                        categories=json.loads(row["categories"]),
                        prompt_preview=row["prompt_preview"],
                        response_preview=row["response_preview"],
                        latency_ms=row["latency_ms"],
                    )
                )
            return events
        except (sqlite3.Error, OSError, json.JSONDecodeError):
            return []
