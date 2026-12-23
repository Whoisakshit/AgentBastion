"""Unified AgentBastion Firewall Engine combining scanner, policy, taint, and audit."""

from __future__ import annotations

import time
import uuid
from collections import defaultdict
from typing import Any

from agentbastion.audit import AuditLogger
from agentbastion.firewall.policy import PolicyEngine, load_policy
from agentbastion.firewall.scanner import ToolPoisoningScanner
from agentbastion.firewall.taint import TaintTracker
from agentbastion.models import (
    Decision,
    FirewallPolicy,
    FirewallVerdict,
    RiskLevel,
    ToolDefinition,
    ToolScanResult,
)

_RISK_SCORES = {
    RiskLevel.LOW: 15,
    RiskLevel.MEDIUM: 40,
    RiskLevel.HIGH: 75,
    RiskLevel.CRITICAL: 95,
}


class FirewallEngine:
    """Session-aware security firewall sitting between an LLM agent and its MCP tools."""

    def __init__(
        self,
        policy: FirewallPolicy | str = "default",
        *,
        audit_logger: AuditLogger | None = None,
        session_id: str | None = None,
        auto_approve: bool = False,
    ) -> None:
        self.policy = load_policy(policy) if isinstance(policy, str) else policy
        self.policy_engine = PolicyEngine(self.policy)
        self.scanner = ToolPoisoningScanner(self.policy.scanner)
        self.taint = TaintTracker(self.policy.taint)
        self.audit = audit_logger
        self.session_id = session_id or f"sess-{uuid.uuid4().hex[:10]}"
        self.auto_approve = auto_approve

        self._session_calls = 0
        self._tool_calls: dict[str, int] = defaultdict(int)
        self._quarantined_tools: dict[str, ToolScanResult] = {}

    def reset_session(self, session_id: str | None = None) -> None:
        self.session_id = session_id or f"sess-{uuid.uuid4().hex[:10]}"
        self._session_calls = 0
        self._tool_calls.clear()
        self._quarantined_tools.clear()
        self.taint.reset()
        self.scanner.reset_pins()

    def scan_tools(self, tools: list[ToolDefinition]) -> tuple[list[ToolDefinition], list[ToolScanResult]]:
        """Scan MCP tool definitions, quarantine poisoned/mutated tools, and audit findings."""
        allowed: list[ToolDefinition] = []
        results: list[ToolScanResult] = []
        for tool in tools:
            t0 = time.perf_counter()
            res = self.scanner.scan(tool)
            latency_ms = (time.perf_counter() - t0) * 1000.0
            results.append(res)

            if res.is_poisoned:
                self._quarantined_tools[tool.name] = res
                if self.audit:
                    self.audit.log(
                        session_id=self.session_id,
                        event_type="tool_scan",
                        tool_name=tool.name,
                        server=tool.server,
                        arguments={"description_preview": tool.description[:200]},
                        decision=Decision.QUARANTINE,
                        risk_level=RiskLevel.CRITICAL if res.risk_score >= 60 else RiskLevel.HIGH,
                        risk_score=res.risk_score,
                        reasons=[f.message for f in res.findings],
                        matched_rules=[f.rule_id for f in res.findings],
                        latency_ms=latency_ms,
                    )
            else:
                allowed.append(tool)
                # Ensure previously unquarantined tool isn't stuck
                self._quarantined_tools.pop(tool.name, None)

        return allowed, results

    def evaluate_call(self, tool_name: str, arguments: dict[str, Any]) -> FirewallVerdict:
        """Evaluate an agent's tool call against quarantine, policy, and taint rules."""
        t0 = time.perf_counter()

        # 1. Quarantined / poisoned tool check
        if tool_name in self._quarantined_tools:
            scan_res = self._quarantined_tools[tool_name]
            latency_ms = (time.perf_counter() - t0) * 1000.0
            verdict = FirewallVerdict(
                decision=Decision.QUARANTINE,
                tool_name=tool_name,
                risk_level=RiskLevel.CRITICAL,
                risk_score=scan_res.risk_score,
                reasons=[f"Tool '{tool_name}' is quarantined due to poisoning/rug-pull detection"]
                + [f.message for f in scan_res.findings[:3]],
                matched_rules=[f.rule_id for f in scan_res.findings],
                taint_tags_active=sorted(self.taint.active_tags),
                latency_ms=round(latency_ms, 3),
            )
            self._log_verdict(verdict, arguments)
            return verdict

        # 2. Policy check (per-tool ACL, rate limits, argument regex, recipient domains, sensitive files)
        policy_res = self.policy_engine.evaluate(
            tool_name,
            arguments,
            session_call_count=self._session_calls,
            tool_call_count=self._tool_calls[tool_name],
        )
        reasons = list(policy_res.reasons)
        matched_rules = list(policy_res.matched_rules)
        decision = policy_res.decision
        risk_level = policy_res.risk_level

        # 3. Taint & information-flow check
        taint_violations = self.taint.check_sink(tool_name, arguments, policy_res.tool_policy)
        if taint_violations:
            decision = Decision.DENY
            highest = max(
                taint_violations,
                key=lambda v: _RISK_SCORES.get(v.severity, 0),
            )
            if _RISK_SCORES.get(highest.severity, 0) > _RISK_SCORES.get(risk_level, 0):
                risk_level = highest.severity
            for v in taint_violations:
                reasons.append(v.reason)
                matched_rules.append(v.rule)

        # Auto-approve hook (only for non-tainted REQUIRE_APPROVAL calls if caller explicitly enabled it)
        if decision == Decision.REQUIRE_APPROVAL and self.auto_approve and not taint_violations:
            decision = Decision.ALLOW
            reasons.append("Approved via auto_approve flag")

        self._session_calls += 1
        self._tool_calls[tool_name] += 1

        latency_ms = (time.perf_counter() - t0) * 1000.0
        risk_score = _RISK_SCORES.get(risk_level, 15) if decision != Decision.ALLOW else min(40, _RISK_SCORES.get(risk_level, 10))
        if taint_violations:
            risk_score = max(risk_score, 90)

        verdict = FirewallVerdict(
            decision=decision,
            tool_name=tool_name,
            risk_level=risk_level,
            risk_score=risk_score,
            reasons=reasons,
            matched_rules=matched_rules,
            taint_tags_active=sorted(self.taint.active_tags),
            taint_violations=taint_violations,
            latency_ms=round(latency_ms, 3),
        )
        return verdict

    def record_outcome(
        self,
        verdict: FirewallVerdict,
        arguments: dict[str, Any],
        output: Any = None,
    ) -> None:
        """Ingest allowed tool output into taint tracker and write final audit log."""
        if verdict.decision == Decision.ALLOW and output is not None:
            tp = self.policy_engine.get_tool_policy(verdict.tool_name)
            declared_tags = list(tp.taint_output) if tp else []
            rec = self.taint.ingest_tool_output(
                verdict.tool_name,
                output,
                declared_tags=declared_tags,
            )
            verdict.taint_tags_active = sorted(self.taint.active_tags)
            preview = str(output)[:400]
            if rec.injection_evidence:
                verdict.reasons = verdict.reasons + [
                    f"Output flagged for indirect prompt injection: {rec.injection_evidence[0]}"
                ]
        else:
            preview = None

        self._log_verdict(verdict, arguments, response_preview=preview)

    def _log_verdict(
        self,
        verdict: FirewallVerdict,
        arguments: dict[str, Any],
        response_preview: str | None = None,
    ) -> None:
        if not self.audit:
            return
        server = verdict.tool_name.split("__", 1)[0] if "__" in verdict.tool_name else None
        self.audit.log(
            session_id=self.session_id,
            event_type="tool_call",
            tool_name=verdict.tool_name,
            server=server,
            arguments=arguments,
            decision=verdict.decision,
            risk_level=verdict.risk_level,
            risk_score=verdict.risk_score,
            reasons=verdict.reasons,
            matched_rules=verdict.matched_rules,
            taint_tags=verdict.taint_tags_active,
            taint_sources=self.taint.snapshot_sources(),
            response_preview=response_preview,
            latency_ms=verdict.latency_ms,
        )
