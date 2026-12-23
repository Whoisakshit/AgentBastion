"""Tamper-evident append-only JSONL + SQLite audit logger for AgentBastion."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

from agentbastion.models import AuditEvent, Decision, RiskLevel, utc_now_iso

_SECRET_REDACTION_PATTERNS = [
    (re.compile(r"(?i)(sk-[a-zA-Z0-9_-]{12,})"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)(AKIA[0-9A-Z]{16})"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)(ghp_[a-zA-Z0-9]{20,})"), "[REDACTED_GITHUB_TOKEN]"),
    (
        re.compile(r"(?i)(bearer\s+)[a-zA-Z0-9._-]{16,}"),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        re.compile(r"(?i)(password|passwd|api_key|secret|token)(\s*[:=]\s*['\"]?)([^\s,'\"]{6,})"),
        r"\1\2[REDACTED]",
    ),
]


def redact_value(value: Any) -> Any:
    """Recursively redact secrets before writing audit entries."""
    if isinstance(value, str):
        out = value
        for pattern, replacement in _SECRET_REDACTION_PATTERNS:
            out = pattern.sub(replacement, out)
        return out
    if isinstance(value, dict):
        return {k: redact_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(v) for v in value]
    return value


def _compute_entry_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLogger:
    """Stores hash-chained audit events in SQLite and JSONL."""

    def __init__(
        self,
        db_path: str | Path = "data/audit.db",
        jsonl_path: str | Path | None = "data/audit.jsonl",
        redact_secrets: bool = True,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.jsonl_path = Path(jsonl_path) if jsonl_path is not None else None
        if self.jsonl_path is not None:
            self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self.redact_secrets = redact_secrets
        self._lock = threading.Lock()
        self._last_hash = "0" * 64
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    server TEXT,
                    arguments_json TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    reasons_json TEXT NOT NULL,
                    matched_rules_json TEXT NOT NULL,
                    taint_tags_json TEXT NOT NULL,
                    taint_sources_json TEXT NOT NULL,
                    response_preview TEXT,
                    latency_ms REAL NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(timestamp DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_events(session_id)"
            )
            row = conn.execute(
                "SELECT entry_hash FROM audit_events ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            if row and row[0]:
                self._last_hash = row[0]

    def log(
        self,
        *,
        session_id: str,
        tool_name: str,
        decision: Decision,
        event_type: str = "tool_call",
        server: str | None = None,
        arguments: dict[str, Any] | None = None,
        risk_level: RiskLevel = RiskLevel.LOW,
        risk_score: int = 0,
        reasons: list[str] | None = None,
        matched_rules: list[str] | None = None,
        taint_tags: list[str] | None = None,
        taint_sources: list[str] | None = None,
        response_preview: str | None = None,
        latency_ms: float = 0.0,
    ) -> AuditEvent:
        safe_args = redact_value(arguments or {}) if self.redact_secrets else (arguments or {})
        safe_preview = (
            redact_value(response_preview[:500])
            if (response_preview is not None and self.redact_secrets)
            else (response_preview[:500] if response_preview is not None else None)
        )
        with self._lock:
            prev_hash = self._last_hash
            event_id = str(uuid.uuid4())
            ts = utc_now_iso()
            hash_payload = {
                "id": event_id,
                "timestamp": ts,
                "session_id": session_id,
                "event_type": event_type,
                "tool_name": tool_name,
                "server": server,
                "arguments": safe_args,
                "decision": decision.value,
                "risk_level": risk_level.value,
                "risk_score": risk_score,
                "reasons": reasons or [],
                "matched_rules": matched_rules or [],
                "taint_tags": taint_tags or [],
                "taint_sources": taint_sources or [],
                "response_preview": safe_preview,
                "latency_ms": round(latency_ms, 3),
                "prev_hash": prev_hash,
            }
            entry_hash = _compute_entry_hash(hash_payload)
            event = AuditEvent(
                id=event_id,
                timestamp=ts,
                session_id=session_id,
                event_type=event_type,
                tool_name=tool_name,
                server=server,
                arguments=safe_args,
                decision=decision,
                risk_level=risk_level,
                risk_score=risk_score,
                reasons=reasons or [],
                matched_rules=matched_rules or [],
                taint_tags=taint_tags or [],
                taint_sources=taint_sources or [],
                response_preview=safe_preview,
                latency_ms=round(latency_ms, 3),
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )

            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    """
                    INSERT INTO audit_events (
                        id, timestamp, session_id, event_type, tool_name, server,
                        arguments_json, decision, risk_level, risk_score,
                        reasons_json, matched_rules_json, taint_tags_json,
                        taint_sources_json, response_preview, latency_ms,
                        prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event.id,
                        event.timestamp,
                        event.session_id,
                        event.event_type,
                        event.tool_name,
                        event.server,
                        json.dumps(event.arguments, default=str),
                        event.decision.value,
                        event.risk_level.value,
                        event.risk_score,
                        json.dumps(event.reasons),
                        json.dumps(event.matched_rules),
                        json.dumps(event.taint_tags),
                        json.dumps(event.taint_sources),
                        event.response_preview,
                        event.latency_ms,
                        event.prev_hash,
                        event.entry_hash,
                    ),
                )

            if self.jsonl_path is not None:
                with self.jsonl_path.open("a", encoding="utf-8") as fh:
                    fh.write(event.model_dump_json() + "\n")

            self._last_hash = entry_hash
            return event

    def query(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        decision: str | None = None,
        tool_name: str | None = None,
        session_id: str | None = None,
        search: str | None = None,
    ) -> list[AuditEvent]:
        clauses: list[str] = []
        params: list[Any] = []
        if decision:
            clauses.append("decision = ?")
            params.append(decision)
        if tool_name:
            clauses.append("tool_name LIKE ?")
            params.append(f"%{tool_name}%")
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if search:
            clauses.append(
                "(tool_name LIKE ? OR reasons_json LIKE ? OR arguments_json LIKE ? OR taint_tags_json LIKE ?)"
            )
            like = f"%{search}%"
            params.extend([like, like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM audit_events {where} ORDER BY rowid DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(sql, params).fetchall()

        return [self._row_to_event(r) for r in rows]

    def stats(self) -> dict[str, Any]:
        with sqlite3.connect(self.db_path) as conn:
            total = conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
            by_decision = dict(
                conn.execute(
                    "SELECT decision, COUNT(*) FROM audit_events GROUP BY decision"
                ).fetchall()
            )
            by_risk = dict(
                conn.execute(
                    "SELECT risk_level, COUNT(*) FROM audit_events GROUP BY risk_level"
                ).fetchall()
            )
            avg_latency = conn.execute(
                "SELECT AVG(latency_ms) FROM audit_events"
            ).fetchone()[0] or 0.0
            top_blocked = conn.execute(
                """
                SELECT tool_name, COUNT(*) AS cnt
                FROM audit_events
                WHERE decision IN ('deny', 'quarantine', 'require_approval')
                GROUP BY tool_name
                ORDER BY cnt DESC
                LIMIT 5
                """
            ).fetchall()

        return {
            "total_events": total,
            "by_decision": by_decision,
            "by_risk": by_risk,
            "avg_latency_ms": round(float(avg_latency), 3),
            "top_blocked_tools": [{"tool_name": t, "count": c} for t, c in top_blocked],
        }

    def verify_integrity(self) -> dict[str, Any]:
        """Verify the SHA-256 hash chain across all stored audit events."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM audit_events ORDER BY rowid ASC").fetchall()

        expected_prev = "0" * 64
        for idx, row in enumerate(rows):
            event = self._row_to_event(row)
            if event.prev_hash != expected_prev:
                return {"valid": False, "checked": idx + 1, "broken_at": event.id, "reason": "prev_hash mismatch"}
            payload = {
                "id": event.id,
                "timestamp": event.timestamp,
                "session_id": event.session_id,
                "event_type": event.event_type,
                "tool_name": event.tool_name,
                "server": event.server,
                "arguments": event.arguments,
                "decision": event.decision.value,
                "risk_level": event.risk_level.value,
                "risk_score": event.risk_score,
                "reasons": event.reasons,
                "matched_rules": event.matched_rules,
                "taint_tags": event.taint_tags,
                "taint_sources": event.taint_sources,
                "response_preview": event.response_preview,
                "latency_ms": round(event.latency_ms, 3),
                "prev_hash": event.prev_hash,
            }
            computed = _compute_entry_hash(payload)
            if computed != event.entry_hash:
                return {"valid": False, "checked": idx + 1, "broken_at": event.id, "reason": "entry_hash mismatch"}
            expected_prev = event.entry_hash

        return {"valid": True, "checked": len(rows), "broken_at": None, "reason": None}

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> AuditEvent:
        return AuditEvent(
            id=row["id"],
            timestamp=row["timestamp"],
            session_id=row["session_id"],
            event_type=row["event_type"],
            tool_name=row["tool_name"],
            server=row["server"],
            arguments=json.loads(row["arguments_json"]),
            decision=Decision(row["decision"]),
            risk_level=RiskLevel(row["risk_level"]),
            risk_score=row["risk_score"],
            reasons=json.loads(row["reasons_json"]),
            matched_rules=json.loads(row["matched_rules_json"]),
            taint_tags=json.loads(row["taint_tags_json"]),
            taint_sources=json.loads(row["taint_sources_json"]),
            response_preview=row["response_preview"],
            latency_ms=row["latency_ms"],
            prev_hash=row["prev_hash"],
            entry_hash=row["entry_hash"],
        )
