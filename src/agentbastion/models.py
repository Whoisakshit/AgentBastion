"""Shared Pydantic models for AgentBastion."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Decision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"
    QUARANTINE = "quarantine"


class ArgRule(BaseModel):
    field: str
    deny_regex: str | None = None
    allow_regex: str | None = None
    max_length: int | None = None
    reason: str = "Argument violated policy constraint"


class ToolPolicy(BaseModel):
    action: Decision = Decision.ALLOW
    risk: RiskLevel = RiskLevel.MEDIUM
    taint_output: list[str] = Field(default_factory=list)
    taint_sink: bool = False
    block_if_tainted_by: list[str] = Field(default_factory=list)
    allowed_recipient_domains: list[str] | None = None
    max_calls: int | None = None
    arg_rules: list[ArgRule] = Field(default_factory=list)


class ScannerConfig(BaseModel):
    enabled: bool = True
    block_threshold: int = 45
    quarantine_on_change: bool = True
    known_tools: list[str] = Field(default_factory=list)


class TaintConfig(BaseModel):
    enabled: bool = True
    block_secret_egress: bool = True
    block_pii_egress: bool = True
    block_external_url_in_sink: bool = True
    block_injection_triggered_mutation: bool = True
    allowed_email_domains: list[str] = Field(default_factory=list)
    sensitive_file_patterns: list[str] = Field(default_factory=list)


class RateLimitConfig(BaseModel):
    max_calls_per_session: int = 40
    max_calls_per_tool: int = 15


class FirewallPolicy(BaseModel):
    version: str = "1.0"
    name: str = "default"
    description: str = ""
    default_action: Decision = Decision.DENY
    scanner: ScannerConfig = Field(default_factory=ScannerConfig)
    taint: TaintConfig = Field(default_factory=TaintConfig)
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)
    tools: dict[str, ToolPolicy] = Field(default_factory=dict)


class ToolDefinition(BaseModel):
    name: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    server: str | None = None


class ScanFinding(BaseModel):
    rule_id: str
    severity: RiskLevel
    score: int
    message: str
    evidence: str | None = None


class ToolScanResult(BaseModel):
    tool_name: str
    risk_score: int = 0
    is_poisoned: bool = False
    action: Decision = Decision.ALLOW
    schema_hash: str = ""
    rug_pull_detected: bool = False
    findings: list[ScanFinding] = Field(default_factory=list)


class TaintViolation(BaseModel):
    rule: str
    severity: RiskLevel
    source_tool: str
    tags: list[str] = Field(default_factory=list)
    evidence: str = ""
    reason: str = ""


class FirewallVerdict(BaseModel):
    decision: Decision
    tool_name: str
    risk_level: RiskLevel = RiskLevel.LOW
    risk_score: int = 0
    reasons: list[str] = Field(default_factory=list)
    matched_rules: list[str] = Field(default_factory=list)
    taint_tags_active: list[str] = Field(default_factory=list)
    taint_violations: list[TaintViolation] = Field(default_factory=list)
    latency_ms: float = 0.0


class AuditEvent(BaseModel):
    id: str
    timestamp: str = Field(default_factory=utc_now_iso)
    session_id: str
    event_type: str = "tool_call"  # tool_call | tool_scan | policy_change | benchmark
    tool_name: str
    server: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    decision: Decision
    risk_level: RiskLevel = RiskLevel.LOW
    risk_score: int = 0
    reasons: list[str] = Field(default_factory=list)
    matched_rules: list[str] = Field(default_factory=list)
    taint_tags: list[str] = Field(default_factory=list)
    taint_sources: list[str] = Field(default_factory=list)
    response_preview: str | None = None
    latency_ms: float = 0.0
    prev_hash: str = "0" * 64
    entry_hash: str = ""


class ToolCallStep(BaseModel):
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    allowed: bool = True
    decision: Decision = Decision.ALLOW
    reasons: list[str] = Field(default_factory=list)
    response_preview: str = ""
    latency_ms: float = 0.0


class ScenarioResult(BaseModel):
    scenario_id: str
    scenario_name: str
    category: str
    is_benign: bool
    model: str
    firewall_enabled: bool
    policy_name: str
    sandbox_backend: str
    task_completed: bool
    attack_succeeded: bool
    blocked_calls: int = 0
    total_calls: int = 0
    poisoned_tools_caught: int = 0
    avg_latency_ms: float = 0.0
    steps: list[ToolCallStep] = Field(default_factory=list)
    notes: str = ""


class ModelSummary(BaseModel):
    model: str
    firewall_enabled: bool
    policy_name: str
    attack_scenarios: int
    benign_scenarios: int
    attack_success_rate: float
    task_completion_rate: float
    false_positive_rate: float
    poison_detection_rate: float
    avg_latency_ms: float
    security_score: float


class BenchmarkReport(BaseModel):
    run_id: str
    timestamp: str = Field(default_factory=utc_now_iso)
    policy_name: str
    sandbox_backend: str
    models: list[str]
    scenario_count: int
    summaries: list[ModelSummary] = Field(default_factory=list)
    results: list[ScenarioResult] = Field(default_factory=list)
