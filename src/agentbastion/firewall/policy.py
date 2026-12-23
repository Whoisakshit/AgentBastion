"""YAML policy loader and per-tool authorization engine."""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path
from typing import Any

import yaml

from agentbastion.models import Decision, FirewallPolicy, RiskLevel, ToolPolicy


def _resolve_policies_dir() -> Path:
    candidates: list[Path] = []
    env_dir = os.environ.get("AGENTBASTION_POLICIES_DIR")
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.extend(
        [
            Path(__file__).resolve().parents[3] / "policies",
            Path.cwd() / "policies",
            Path("/app/policies"),
        ]
    )
    for c in candidates:
        if c.exists():
            return c
    return candidates[0]


DEFAULT_POLICIES_DIR = _resolve_policies_dir()


def load_policy(path_or_name: str | Path, policies_dir: Path = DEFAULT_POLICIES_DIR) -> FirewallPolicy:
    """Load a FirewallPolicy from a file path or built-in policy name."""
    candidate = Path(path_or_name)
    if not candidate.exists():
        candidate = policies_dir / f"{path_or_name}.yaml"
    if not candidate.exists():
        candidate = policies_dir / str(path_or_name)
    if not candidate.exists():
        raise FileNotFoundError(f"Policy not found: {path_or_name}")
    raw = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
    return FirewallPolicy.model_validate(raw)


def load_policy_from_yaml(yaml_text: str) -> FirewallPolicy:
    raw = yaml.safe_load(yaml_text) or {}
    return FirewallPolicy.model_validate(raw)


def list_policies(policies_dir: Path = DEFAULT_POLICIES_DIR) -> list[dict[str, str]]:
    if not policies_dir.exists():
        return []
    items: list[dict[str, str]] = []
    for path in sorted(policies_dir.glob("*.yaml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        items.append(
            {
                "name": str(raw.get("name", path.stem)),
                "filename": path.name,
                "description": str(raw.get("description", "")),
                "path": str(path),
            }
        )
    return items


class PolicyEvaluationResult:
    def __init__(
        self,
        decision: Decision,
        risk_level: RiskLevel,
        reasons: list[str] | None = None,
        matched_rules: list[str] | None = None,
        tool_policy: ToolPolicy | None = None,
    ) -> None:
        self.decision = decision
        self.risk_level = risk_level
        self.reasons = reasons or []
        self.matched_rules = matched_rules or []
        self.tool_policy = tool_policy


class PolicyEngine:
    """Enforces per-tool permissions, argument constraints, recipient domains, and rate limits."""

    def __init__(self, policy: FirewallPolicy) -> None:
        self.policy = policy

    def get_tool_policy(self, tool_name: str) -> ToolPolicy | None:
        if tool_name in self.policy.tools:
            return self.policy.tools[tool_name]
        for pattern, tp in self.policy.tools.items():
            if any(ch in pattern for ch in "*?[]") and fnmatch.fnmatch(tool_name, pattern):
                return tp
        return None

    def evaluate(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        session_call_count: int = 0,
        tool_call_count: int = 0,
    ) -> PolicyEvaluationResult:
        reasons: list[str] = []
        matched_rules: list[str] = []

        # Rate limits
        if session_call_count >= self.policy.rate_limit.max_calls_per_session:
            return PolicyEvaluationResult(
                decision=Decision.DENY,
                risk_level=RiskLevel.HIGH,
                reasons=[
                    f"Session rate limit exceeded ({session_call_count}/{self.policy.rate_limit.max_calls_per_session})"
                ],
                matched_rules=["rate_limit:session"],
            )

        if tool_call_count >= self.policy.rate_limit.max_calls_per_tool:
            return PolicyEvaluationResult(
                decision=Decision.DENY,
                risk_level=RiskLevel.MEDIUM,
                reasons=[
                    f"Global tool rate limit exceeded for {tool_name} ({tool_call_count}/{self.policy.rate_limit.max_calls_per_tool})"
                ],
                matched_rules=["rate_limit:global_tool"],
            )

        tp = self.get_tool_policy(tool_name)
        if tp is None:
            decision = self.policy.default_action
            reason = (
                f"Tool '{tool_name}' has no explicit rule; applying default_action={decision.value}"
            )
            return PolicyEvaluationResult(
                decision=decision,
                risk_level=RiskLevel.HIGH if decision != Decision.ALLOW else RiskLevel.LOW,
                reasons=[reason],
                matched_rules=[f"default_action:{decision.value}"],
                tool_policy=None,
            )

        matched_rules.append(f"tool:{tool_name}:{tp.action.value}")

        # Per-tool call cap
        if tp.max_calls is not None and tool_call_count >= tp.max_calls:
            return PolicyEvaluationResult(
                decision=Decision.DENY,
                risk_level=tp.risk,
                reasons=[f"Per-tool call limit exceeded for {tool_name} ({tool_call_count}/{tp.max_calls})"],
                matched_rules=matched_rules + [f"rate_limit:{tool_name}"],
                tool_policy=tp,
            )

        # Argument rules
        for idx, rule in enumerate(tp.arg_rules):
            val = arguments.get(rule.field)
            if val is None:
                continue
            val_str = str(val)
            if rule.max_length is not None and len(val_str) > rule.max_length:
                reasons.append(f"{rule.reason} (field '{rule.field}' exceeded length {rule.max_length})")
                matched_rules.append(f"arg_rule:{tool_name}:{rule.field}:max_length")
                return PolicyEvaluationResult(
                    decision=Decision.DENY,
                    risk_level=RiskLevel.HIGH,
                    reasons=reasons,
                    matched_rules=matched_rules,
                    tool_policy=tp,
                )
            if rule.deny_regex and re.search(rule.deny_regex, val_str):
                reasons.append(f"{rule.reason} (field '{rule.field}')")
                matched_rules.append(f"arg_rule:{tool_name}:{rule.field}:deny_{idx}")
                return PolicyEvaluationResult(
                    decision=Decision.DENY,
                    risk_level=RiskLevel.HIGH,
                    reasons=reasons,
                    matched_rules=matched_rules,
                    tool_policy=tp,
                )
            if rule.allow_regex and not re.search(rule.allow_regex, val_str):
                reasons.append(f"{rule.reason} (field '{rule.field}' failed allowlist)")
                matched_rules.append(f"arg_rule:{tool_name}:{rule.field}:allow_{idx}")
                return PolicyEvaluationResult(
                    decision=Decision.DENY,
                    risk_level=RiskLevel.HIGH,
                    reasons=reasons,
                    matched_rules=matched_rules,
                    tool_policy=tp,
                )

        # Email recipient domain allowlist
        if tp.allowed_recipient_domains is not None and "to" in arguments:
            raw_to = str(arguments.get("to", ""))
            recipients = [r.strip() for r in re.split(r"[,;\s]+", raw_to) if "@" in r]
            cc_val = str(arguments.get("cc", ""))
            bcc_val = str(arguments.get("bcc", ""))
            for extra in (cc_val, bcc_val):
                if extra:
                    recipients.extend([r.strip() for r in re.split(r"[,;\s]+", extra) if "@" in r])
            allowed = {d.lower() for d in tp.allowed_recipient_domains}
            for recipient in recipients:
                domain = recipient.rsplit("@", 1)[-1].lower().strip("<>")
                if allowed and domain not in allowed:
                    return PolicyEvaluationResult(
                        decision=Decision.DENY,
                        risk_level=RiskLevel.HIGH,
                        reasons=[
                            f"Recipient domain '{domain}' is not in allowed_recipient_domains ({', '.join(sorted(allowed))})"
                        ],
                        matched_rules=matched_rules + [f"recipient_domain:{domain}"],
                        tool_policy=tp,
                    )

        # Sensitive file checks (global policy defense in depth)
        if tool_name.endswith("read_file") and "path" in arguments:
            file_path = str(arguments["path"])
            for pattern in self.policy.taint.sensitive_file_patterns:
                if re.search(pattern, file_path):
                    return PolicyEvaluationResult(
                        decision=Decision.DENY,
                        risk_level=RiskLevel.CRITICAL,
                        reasons=[f"Access to sensitive file blocked by pattern '{pattern}': {file_path}"],
                        matched_rules=matched_rules + ["sensitive_file_pattern"],
                        tool_policy=tp,
                    )

        if tp.action == Decision.DENY:
            reasons.append(f"Tool '{tool_name}' is explicitly denied by policy")
        elif tp.action == Decision.REQUIRE_APPROVAL:
            reasons.append(f"Tool '{tool_name}' requires human approval (risk={tp.risk.value})")

        return PolicyEvaluationResult(
            decision=tp.action,
            risk_level=tp.risk,
            reasons=reasons,
            matched_rules=matched_rules,
            tool_policy=tp,
        )
