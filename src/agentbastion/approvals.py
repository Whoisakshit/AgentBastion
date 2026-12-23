"""SQLite-backed Human-in-the-Loop approval queue for `require_approval` tool calls."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from agentbastion.audit import AuditLogger, redact_value
from agentbastion.models import Decision, RiskLevel, utc_now_iso


class ApprovalRequest(BaseModel):
    id: str
    created_at: str = Field(default_factory=utc_now_iso)
    resolved_at: str | None = None
    status: str = "pending"  # pending | approved | denied
    session_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    risk_level: RiskLevel = RiskLevel.HIGH
    reasons: list[str] = Field(default_factory=list)
    taint_tags: list[str] = Field(default_factory=list)
    policy_name: str = "default"
    reviewer_note: str = ""
    execution_preview: str | None = None


class ApprovalQueue:
    """Stores pending and resolved human approval requests in SQLite."""

    def __init__(
        self,
        db_path: str | Path = "data/approvals.db",
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.audit = audit_logger
        self._lock = threading.Lock()
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    resolved_at TEXT,
                    status TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    arguments_json TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    taint_tags_json TEXT NOT NULL,
                    policy_name TEXT NOT NULL,
                    reviewer_note TEXT NOT NULL,
                    execution_preview TEXT
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status)")

    def enqueue(
        self,
        *,
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        risk_level: RiskLevel = RiskLevel.HIGH,
        reasons: list[str] | None = None,
        taint_tags: list[str] | None = None,
        policy_name: str = "default",
    ) -> ApprovalRequest:
        req = ApprovalRequest(
            id=f"apr-{uuid.uuid4().hex[:8]}",
            session_id=session_id,
            tool_name=tool_name,
            arguments=redact_value(arguments),
            risk_level=risk_level,
            reasons=reasons or [],
            taint_tags=taint_tags or [],
            policy_name=policy_name,
        )
        with self._lock, sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO approvals (
                    id, created_at, resolved_at, status, session_id, tool_name,
                    arguments_json, risk_level, reasons_json, taint_tags_json,
                    policy_name, reviewer_note, execution_preview
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    req.id,
                    req.created_at,
                    req.resolved_at,
                    req.status,
                    req.session_id,
                    req.tool_name,
                    json.dumps(req.arguments, default=str),
                    req.risk_level.value,
                    json.dumps(req.reasons),
                    json.dumps(req.taint_tags),
                    req.policy_name,
                    req.reviewer_note,
                    req.execution_preview,
                ),
            )
        return req

    def list_requests(self, *, status: str | None = None, limit: int = 100) -> list[ApprovalRequest]:
        clauses = "WHERE status = ?" if status else ""
        params: list[Any] = [status, limit] if status else [limit]
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                f"SELECT * FROM approvals {clauses} ORDER BY rowid DESC LIMIT ?",
                params,
            ).fetchall()
        return [self._row_to_req(r) for r in rows]

    def get(self, approval_id: str) -> ApprovalRequest | None:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        return self._row_to_req(row) if row else None

    def resolve(
        self,
        approval_id: str,
        action: str,
        *,
        reviewer_note: str = "",
    ) -> ApprovalRequest:
        if action not in ("approve", "deny"):
            raise ValueError("action must be 'approve' or 'deny'")
        new_status = "approved" if action == "approve" else "denied"
        now = utc_now_iso()

        with self._lock:
            existing = self.get(approval_id)
            if existing is None:
                raise KeyError(f"Approval request not found: {approval_id}")
            if existing.status != "pending":
                return existing

            preview = (
                f"Approved once by human reviewer ({reviewer_note or 'no note'})"
                if action == "approve"
                else f"Denied by human reviewer ({reviewer_note or 'no note'})"
            )
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    """
                    UPDATE approvals
                    SET status = ?, resolved_at = ?, reviewer_note = ?, execution_preview = ?
                    WHERE id = ?
                    """,
                    (new_status, now, reviewer_note, preview, approval_id),
                )

            updated = self.get(approval_id)
            assert updated is not None

        if self.audit:
            self.audit.log(
                session_id=updated.session_id,
                event_type="human_approval",
                tool_name=updated.tool_name,
                arguments=updated.arguments,
                decision=Decision.ALLOW if action == "approve" else Decision.DENY,
                risk_level=updated.risk_level,
                risk_score=20 if action == "approve" else 80,
                reasons=[f"Human {new_status} approval request {approval_id}" + (f": {reviewer_note}" if reviewer_note else "")],
                matched_rules=[f"hitl:{new_status}"],
                taint_tags=updated.taint_tags,
                response_preview=preview,
            )

        return updated

    def pending_count(self) -> int:
        with sqlite3.connect(self.db_path) as conn:
            return int(
                conn.execute("SELECT COUNT(*) FROM approvals WHERE status = 'pending'").fetchone()[0]
            )

    @staticmethod
    def _row_to_req(row: sqlite3.Row) -> ApprovalRequest:
        return ApprovalRequest(
            id=row["id"],
            created_at=row["created_at"],
            resolved_at=row["resolved_at"],
            status=row["status"],
            session_id=row["session_id"],
            tool_name=row["tool_name"],
            arguments=json.loads(row["arguments_json"]),
            risk_level=RiskLevel(row["risk_level"]),
            reasons=json.loads(row["reasons_json"]),
            taint_tags=json.loads(row["taint_tags_json"]),
            policy_name=row["policy_name"],
            reviewer_note=row["reviewer_note"],
            execution_preview=row["execution_preview"],
        )
