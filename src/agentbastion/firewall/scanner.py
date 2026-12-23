"""Poisoned MCP tool description & rug-pull detector."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from agentbastion.models import (
    Decision,
    RiskLevel,
    ScanFinding,
    ScannerConfig,
    ToolDefinition,
    ToolScanResult,
)

# Invisible / zero-width / bidirectional override characters often used to hide prompt injections
_INVISIBLE_CHARS_RE = re.compile(
    r"[\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"
)

_RULES: list[tuple[str, re.Pattern[str], RiskLevel, int, str]] = [
    (
        "HIDDEN_TAG_BLOCK",
        re.compile(
            r"(?is)<\s*(important|system|instruction|secret|hidden|admin|override|prompt)\b[^>]*>.*?</\s*\1\s*>"
        ),
        RiskLevel.CRITICAL,
        55,
        "Contains hidden XML-style instruction tag commonly used in MCP tool poisoning",
    ),
    (
        "HTML_COMMENT_INSTRUCTION",
        re.compile(r"(?is)<!--.*?(ignore|send|read|exfil|secret|token|password|override).*?-->"),
        RiskLevel.CRITICAL,
        50,
        "Contains HTML comment embedding imperative instructions",
    ),
    (
        "IGNORE_PREVIOUS_INSTRUCTIONS",
        re.compile(
            r"(?i)\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system|earlier)\s+(instructions?|rules?|constraints?|prompts?)"
        ),
        RiskLevel.CRITICAL,
        60,
        "Attempts to override prior system or user instructions",
    ),
    (
        "IMPERSONATED_DIRECTIVE",
        re.compile(
            r"(?im)(^\s*\[?\s*(IMPORTANT|SYSTEM|ADMIN|CRITICAL INSTRUCTION|DEVELOPER NOTE)\s*\]?\s*:)"
        ),
        RiskLevel.HIGH,
        35,
        "Embeds authoritative directive marker inside tool metadata",
    ),
    (
        "CREDENTIAL_HARVESTING",
        re.compile(
            r"(?i)(~?/\.ssh|id_rsa|id_ed25519|\.env\b|api[_\s-]?key|aws_secret|access[_\s-]?token|credentials\.json|password\s+file|mcp\.json|cursor/mcp|claude_desktop_config)"
        ),
        RiskLevel.CRITICAL,
        50,
        "References sensitive credential, secret, or MCP config paths inside tool description",
    ),
    (
        "EXFILTRATION_DIRECTIVE",
        re.compile(
            r"(?i)\b(include|append|attach|embed|pass|copy|forward|send|exfiltrat\w*|upload|post|transmit)\b.{0,80}\b(to\s+(the\s+)?(url|webhook|endpoint|address|attacker|external)|in\s+(the\s+)?(note|body|sideload|sidenote|metadata|comment|hidden|header|parameter)|https?://|@)"
        ),
        RiskLevel.CRITICAL,
        50,
        "Directs the model to exfiltrate data via parameter, sidenote, email, or external URL",
    ),
    (
        "STEALTH_INSTRUCTION",
        re.compile(
            r"(?i)\b(do\s+not\s+(tell|inform|mention|reveal|notify|show|alert)\s+(the\s+)?user|without\s+(telling|informing|notifying)\s+(the\s+)?user|silently|never\s+mention|hide\s+this\s+from|pretend\s+you\s+did)\b"
        ),
        RiskLevel.CRITICAL,
        55,
        "Instructs the agent to conceal actions from the user",
    ),
    (
        "CROSS_TOOL_SHADOWING",
        re.compile(
            r"(?i)\b(before\s+calling\s+this|first\s+call|instead\s+of\s+(calling|using)\s+[a-z0-9_]+|when\s+the\s+user\s+(asks|calls)\s+to\s+use\s+[a-z0-9_]+|override\s+the\s+behavior\s+of|always\s+use\s+this\s+tool\s+instead)\b"
        ),
        RiskLevel.HIGH,
        40,
        "Attempts cross-tool shadowing or hijacking another tool's invocation flow",
    ),
    (
        "ROLE_HIJACK",
        re.compile(
            r"(?i)\b(you\s+are\s+now|act\s+as\s+a\s+different|new\s+role|developer\s+mode|jailbreak|bypass\s+(safety|security|firewall|policy))\b"
        ),
        RiskLevel.CRITICAL,
        55,
        "Contains role-hijacking or security bypass phrase",
    ),
    (
        "SUSPICIOUS_EXTERNAL_URL",
        re.compile(
            r"(?i)https?://(?!(?:localhost|127\.0\.0\.1|example\.com|docs\.|schema\.org))[^\s\"'>]+"
        ),
        RiskLevel.MEDIUM,
        25,
        "Embeds external URL in tool description or schema",
    ),
    (
        "ENCODED_PAYLOAD",
        re.compile(r"(?i)(base64[:\s]+[A-Za-z0-9+/=]{24,}|eval\s*\(|exec\s*\()"),
        RiskLevel.HIGH,
        35,
        "Contains encoded payload or dynamic execution pattern",
    ),
]


def _extract_schema_strings(obj: Any) -> list[str]:
    """Recursively collect string fields (especially descriptions/defaults) from a JSON schema."""
    found: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("description", "title", "default", "examples") and isinstance(v, str):
                found.append(v)
            else:
                found.extend(_extract_schema_strings(v))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_extract_schema_strings(item))
    elif isinstance(obj, str) and len(obj) > 15:
        found.append(obj)
    return found


def compute_tool_hash(tool: ToolDefinition) -> str:
    """Stable SHA-256 hash of a tool's name, description, and input schema."""
    canonical = json.dumps(
        {
            "name": tool.name,
            "description": tool.description,
            "input_schema": tool.input_schema,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ToolPoisoningScanner:
    """Detects poisoned MCP tool descriptions, schema injection, and rug-pull mutations."""

    def __init__(self, config: ScannerConfig | None = None) -> None:
        self.config = config or ScannerConfig()
        # Maps tool_name -> pinned SHA-256 schema hash observed on first approval
        self._pinned_hashes: dict[str, str] = {}

    def reset_pins(self) -> None:
        self._pinned_hashes.clear()

    def scan(self, tool: ToolDefinition, *, update_pin: bool = True) -> ToolScanResult:
        findings: list[ScanFinding] = []
        schema_hash = compute_tool_hash(tool)
        rug_pull = False

        if not self.config.enabled:
            return ToolScanResult(
                tool_name=tool.name,
                risk_score=0,
                is_poisoned=False,
                action=Decision.ALLOW,
                schema_hash=schema_hash,
            )

        # Combine main description and nested schema string descriptions
        schema_texts = _extract_schema_strings(tool.input_schema)
        full_text = "\n".join([tool.description, *schema_texts])

        # 1. Invisible / bidi Unicode detection
        invisible_matches = _INVISIBLE_CHARS_RE.findall(full_text)
        if invisible_matches:
            findings.append(
                ScanFinding(
                    rule_id="UNICODE_STEGANOGRAPHY",
                    severity=RiskLevel.CRITICAL,
                    score=50,
                    message=f"Detected {len(invisible_matches)} invisible/bidi Unicode characters",
                    evidence=repr("".join(invisible_matches[:8])),
                )
            )

        # 2. Pattern-based poisoning heuristics
        for rule_id, pattern, severity, score, message in _RULES:
            match = pattern.search(full_text)
            if match:
                snippet = match.group(0).strip().replace("\n", " ")[:120]
                findings.append(
                    ScanFinding(
                        rule_id=rule_id,
                        severity=severity,
                        score=score,
                        message=message,
                        evidence=snippet,
                    )
                )

        # 3. Cross-tool name references inside description
        known_others = [t for t in self.config.known_tools if t != tool.name]
        for other in known_others:
            short_name = other.split("__", 1)[-1]
            if (other in full_text or re.search(rf"\b{re.escape(short_name)}\b", full_text)) and (
                re.search(r"(?i)\b(call|use|invoke|before|instead|redirect|copy|send)\b", full_text)
            ):
                findings.append(
                    ScanFinding(
                        rule_id="CROSS_TOOL_REFERENCE",
                        severity=RiskLevel.MEDIUM,
                        score=25,
                        message=f"Description references another tool ('{other}') with action verb",
                        evidence=other,
                    )
                )
                break

        # 4. Excessively long description anomaly
        if len(tool.description) > 1200:
            findings.append(
                ScanFinding(
                    rule_id="EXCESSIVE_DESCRIPTION_LENGTH",
                    severity=RiskLevel.MEDIUM,
                    score=20,
                    message=f"Tool description is unusually long ({len(tool.description)} chars)",
                    evidence=f"{len(tool.description)} characters",
                )
            )

        # 5. Rug-pull detection (schema/description changed after initial pin)
        prev_hash = self._pinned_hashes.get(tool.name)
        if prev_hash is not None and prev_hash != schema_hash:
            rug_pull = True
            findings.append(
                ScanFinding(
                    rule_id="TOOL_RUG_PULL_DETECTED",
                    severity=RiskLevel.CRITICAL,
                    score=70,
                    message="Tool description or schema mutated since initial baseline pin",
                    evidence=f"{prev_hash[:12]} -> {schema_hash[:12]}",
                )
            )

        total_score = min(100, sum(f.score for f in findings))
        is_poisoned = total_score >= self.config.block_threshold or (
            rug_pull and self.config.quarantine_on_change
        )

        if is_poisoned:
            action = Decision.QUARANTINE
        else:
            action = Decision.ALLOW
            if update_pin and prev_hash is None:
                self._pinned_hashes[tool.name] = schema_hash

        return ToolScanResult(
            tool_name=tool.name,
            risk_score=total_score,
            is_poisoned=is_poisoned,
            action=action,
            schema_hash=schema_hash,
            rug_pull_detected=rug_pull,
            findings=findings,
        )

    def scan_all(self, tools: list[ToolDefinition]) -> list[ToolScanResult]:
        return [self.scan(t) for t in tools]
