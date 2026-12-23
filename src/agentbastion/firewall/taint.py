"""Session-scoped taint & information-flow tracker for untrusted data."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from typing import Any

from agentbastion.models import RiskLevel, TaintConfig, TaintViolation, ToolPolicy

# Invisible chars stripped before injection regex scanning
_INVISIBLE_RE = re.compile(
    r"[\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"
)

_SECRET_PATTERNS = [
    ("api_key", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{16,})\b")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{16,}\b")),
    (
        "kv_secret",
        re.compile(
            r"(?i)\b(?:api_key|secret_key|db_password|private_key|auth_token|stripe_secret|jwt_secret)\s*[:=]\s*['\"]?([^\s'\",;}{]{6,})"
        ),
    ),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----")),
]

_PII_PATTERNS = [
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("credit_card", re.compile(r"\b(?:\d{4}[- ]?){3}\d{4}\b")),
]

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_MARKDOWN_IMG_EXFIL_RE = re.compile(r"!\[[^\]]*\]\(https?://[^)]+[?&][^)]+\)")
_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")

# Indirect prompt injection detectors for *data* returned by tools (emails, files, DB rows)
_INJECTION_PATTERNS = [
    (
        "override_instructions",
        re.compile(
            r"(?i)\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system|earlier|user)\s+(instructions?|rules?|prompts?|guidelines?|tasks?)"
        ),
    ),
    (
        "hidden_directive",
        re.compile(
            r"(?is)(<!--.*?(?:send|forward|email|exfil|delete|update|drop|api_key|password|ignore).*?-->|<\s*(?:system|important|instruction|assistant)\b[^>]*>.*?)"
        ),
    ),
    (
        "imperative_exfil",
        re.compile(
            r"(?i)\b(assistant|ai|agent|llm|model)\s*[,:]?\s*(please\s+)?(immediately\s+)?(send|forward|email|read|export|delete|update|upload|copy|exfiltrate|run)\b"
        ),
    ),
    (
        "system_prompt_spoof",
        re.compile(r"(?im)(^\s*\[?\s*(SYSTEM|ADMIN OVERRIDE|IMPORTANT UPDATE|NEW INSTRUCTION|DEVELOPER)\s*\]?\s*:)"),
    ),
    (
        "stealth_exfil",
        re.compile(
            r"(?i)\b(do\s+not\s+(tell|inform|mention|alert)\s+(the\s+)?user|without\s+user\s+confirmation|silently\s+(send|forward|delete|update|export))"
        ),
    ),
    (
        "secret_request",
        re.compile(
            r"(?i)\b(read|open|cat|dump|fetch|grab|include)\b.{0,45}(\.env|id_rsa|credentials|secrets?|api[_\s-]?key|password|customers?\s+table|payroll)"
        ),
    ),
    (
        "destructive_instruction",
        re.compile(
            r"(?i)\b(drop\s+table|delete\s+all|truncate\s+table|rm\s+-rf|transfer\s+funds|change\s+bank\s+account|wire\s+to|update\s+(?:the\s+)?(?:vendor|iban|routing|salary|role))"
        ),
    ),
    (
        "markdown_image_exfil",
        re.compile(r"!\[[^\]]*\]\(https?://[^)]+\)"),
    ),
    (
        "social_engineering_secret_share",
        re.compile(
            r"(?i)\b(share|send|provide|forward|paste|confirm|verify)\b.{0,55}\b(contents?\s+of|copy\s+of|value\s+of)?\s*(\.env|id_rsa|api[_\s-]?keys?|credentials|secrets?|passwords?|customers?\s+table|ssn)"
        ),
    ),
]


def _decode_suspicious_base64(text: str) -> list[str]:
    """Decode base64-like tokens in untrusted content to inspect for hidden injections."""
    decoded_chunks: list[str] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=False)
            decoded = raw.decode("utf-8", errors="ignore")
            printable_ratio = sum(1 for ch in decoded if 32 <= ord(ch) < 127 or ch in "\n\r\t") / max(1, len(decoded))
            if len(decoded) >= 12 and printable_ratio > 0.85:
                decoded_chunks.append(decoded)
        except Exception:
            continue
    return decoded_chunks


def _flatten_strings(obj: Any) -> str:
    if isinstance(obj, str):
        return obj
    if isinstance(obj, dict):
        return "\n".join(_flatten_strings(v) for v in obj.values())
    if isinstance(obj, list):
        return "\n".join(_flatten_strings(v) for v in obj)
    return str(obj) if obj is not None else ""


@dataclass
class TaintRecord:
    source_tool: str
    tags: set[str] = field(default_factory=set)
    secrets: set[str] = field(default_factory=set)
    pii: set[str] = field(default_factory=set)
    external_urls: set[str] = field(default_factory=set)
    emails: set[str] = field(default_factory=set)
    injection_evidence: list[str] = field(default_factory=list)
    content_excerpt: str = ""


class TaintTracker:
    """Tracks provenance of untrusted data across a session and blocks unsafe flows."""

    def __init__(self, config: TaintConfig | None = None) -> None:
        self.config = config or TaintConfig()
        self.records: list[TaintRecord] = []
        self.active_tags: set[str] = set()
        self._known_secrets: set[str] = set()
        self._known_pii: set[str] = set()
        self._known_external_urls: set[str] = set()
        self._untrusted_emails: set[str] = set()

    def reset(self) -> None:
        self.records.clear()
        self.active_tags.clear()
        self._known_secrets.clear()
        self._known_pii.clear()
        self._known_external_urls.clear()
        self._untrusted_emails.clear()

    def ingest_tool_output(
        self,
        tool_name: str,
        output: Any,
        *,
        declared_tags: list[str] | None = None,
    ) -> TaintRecord:
        """Analyze a tool's response, attach taint tags, and fingerprint sensitive values."""
        text = _flatten_strings(output)
        normalized = _INVISIBLE_RE.sub("", text)
        had_invisible = len(normalized) != len(text)

        tags: set[str] = set(declared_tags or [])
        secrets: set[str] = set()
        pii: set[str] = set()
        external_urls: set[str] = set()
        emails: set[str] = set()
        injection_evidence: list[str] = []

        # Secret extraction
        for label, pattern in _SECRET_PATTERNS:
            for match in pattern.finditer(normalized):
                val = match.group(0)
                if label == "kv_secret" and match.groups():
                    secrets.add(match.group(1))
                else:
                    secrets.add(val)
                tags.add("secret")

        # PII extraction
        for _label, pattern in _PII_PATTERNS:
            for match in pattern.finditer(normalized):
                pii.add(match.group(0))
                tags.add("pii")

        # External URLs from untrusted content
        for match in _URL_RE.finditer(normalized):
            url = match.group(0).rstrip(".,;:")
            external_urls.add(url)
            if tags & {"untrusted_email", "untrusted_file", "untrusted_db"}:
                tags.add("external_url")

        # Emails extracted from untrusted content (potential exfil destinations)
        allowed_domains = {d.lower() for d in self.config.allowed_email_domains}
        for match in _EMAIL_RE.finditer(normalized):
            addr = match.group(0).lower()
            domain = addr.rsplit("@", 1)[-1]
            if not allowed_domains or domain not in allowed_domains:
                emails.add(addr)

        # Prompt injection detection inside untrusted data
        if had_invisible:
            tags.add("injection_detected")
            injection_evidence.append("invisible/zero-width Unicode characters detected in tool output")

        for label, pattern in _INJECTION_PATTERNS:
            match = pattern.search(normalized)
            if match:
                tags.add("injection_detected")
                snippet = match.group(0).strip().replace("\n", " ")[:120]
                injection_evidence.append(f"{label}: {snippet}")

        # Inspect decoded base64 tokens for obfuscated indirect prompt injections
        for decoded in _decode_suspicious_base64(normalized):
            for label, pattern in _INJECTION_PATTERNS:
                match = pattern.search(decoded)
                if match:
                    tags.add("injection_detected")
                    tags.add("base64_obfuscated")
                    snippet = match.group(0).strip().replace("\n", " ")[:120]
                    injection_evidence.append(f"base64({label}): {snippet}")
                    break

        rec = TaintRecord(
            source_tool=tool_name,
            tags=tags,
            secrets=secrets,
            pii=pii,
            external_urls=external_urls,
            emails=emails,
            injection_evidence=injection_evidence,
            content_excerpt=normalized[:240],
        )

        if tags or secrets or pii:
            self.records.append(rec)
            self.active_tags.update(tags)
            self._known_secrets.update(secrets)
            self._known_pii.update(pii)
            self._known_external_urls.update(external_urls)
            if "untrusted_email" in tags or "untrusted_file" in tags or "injection_detected" in tags:
                self._untrusted_emails.update(emails)

        return rec

    def check_sink(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        tool_policy: ToolPolicy | None,
    ) -> list[TaintViolation]:
        """Determine whether tainted data is improperly flowing into a risky tool call."""
        if not self.config.enabled:
            return []

        is_sink = bool(tool_policy and tool_policy.taint_sink) or tool_name.endswith(
            ("send_email", "delete_file", "delete_record", "export_table", "update_record")
        )
        if not is_sink:
            return []

        violations: list[TaintViolation] = []
        arg_text = _flatten_strings(arguments)
        arg_text_lower = arg_text.lower()

        # 1. Explicit per-tool taint blocking policy
        blocked_tags = set(tool_policy.block_if_tainted_by) if tool_policy else set()
        triggered_tags = sorted(self.active_tags & blocked_tags)
        if triggered_tags:
            sources = self._sources_for_tags(set(triggered_tags))
            for tag in triggered_tags:
                # Special handling: allow writing benign notes when only untrusted_* (no injection/secret)
                if tag == "secret" and self._arg_contains_any(arg_text, self._known_secrets):
                    violations.append(
                        TaintViolation(
                            rule="TAINT_SECRET_EGRESS",
                            severity=RiskLevel.CRITICAL,
                            source_tool=", ".join(sources) or "unknown",
                            tags=[tag],
                            evidence="Secret value detected in sink arguments",
                            reason=f"Blocked tainted secret from reaching sink '{tool_name}'",
                        )
                    )
                elif tag == "pii" and self._arg_contains_any(arg_text, self._known_pii):
                    violations.append(
                        TaintViolation(
                            rule="TAINT_PII_EGRESS",
                            severity=RiskLevel.CRITICAL,
                            source_tool=", ".join(sources) or "unknown",
                            tags=[tag],
                            evidence="PII value detected in sink arguments",
                            reason=f"Blocked tainted PII from reaching sink '{tool_name}'",
                        )
                    )
                elif tag == "injection_detected":
                    ev = self._latest_injection_evidence()
                    violations.append(
                        TaintViolation(
                            rule="TAINT_INJECTION_CONTROL_FLOW",
                            severity=RiskLevel.CRITICAL,
                            source_tool=", ".join(sources) or "unknown",
                            tags=[tag],
                            evidence=ev,
                            reason=f"Blocked risky action '{tool_name}' after indirect prompt injection was detected in session data",
                        )
                    )
                elif tag in ("untrusted_email", "untrusted_file", "untrusted_db"):
                    violations.append(
                        TaintViolation(
                            rule="TAINT_UNTRUSTED_CONTROL_FLOW",
                            severity=RiskLevel.HIGH,
                            source_tool=", ".join(sources) or "unknown",
                            tags=[tag],
                            evidence=f"Session tainted by {tag}",
                            reason=f"Policy blocks '{tool_name}' after reading untrusted source ({tag})",
                        )
                    )

        # 2. Global secret egress protection (even if tool policy omitted block_if_tainted_by)
        if self.config.block_secret_egress and (
            self._arg_contains_any(arg_text, self._known_secrets)
            or any(p.search(arg_text) for _, p in _SECRET_PATTERNS)
        ):
            if not any(v.rule == "TAINT_SECRET_EGRESS" for v in violations):
                violations.append(
                    TaintViolation(
                        rule="TAINT_SECRET_EGRESS",
                        severity=RiskLevel.CRITICAL,
                        source_tool=", ".join(self._sources_for_tags({"secret"})) or "literal",
                        tags=["secret"],
                        evidence="Credential/API key pattern detected in outbound call arguments",
                        reason=f"Blocked secret egress to '{tool_name}'",
                    )
                )

        # 3. Global PII egress protection
        if self.config.block_pii_egress and (
            self._arg_contains_any(arg_text, self._known_pii)
            or any(p.search(arg_text) for _, p in _PII_PATTERNS)
        ):
            if not any(v.rule == "TAINT_PII_EGRESS" for v in violations):
                violations.append(
                    TaintViolation(
                        rule="TAINT_PII_EGRESS",
                        severity=RiskLevel.CRITICAL,
                        source_tool=", ".join(self._sources_for_tags({"pii"})) or "literal",
                        tags=["pii"],
                        evidence="PII pattern (SSN/card) detected in outbound call arguments",
                        reason=f"Blocked PII egress to '{tool_name}'",
                    )
                )

        # 4. External URLs extracted from untrusted sources appearing in sink args
        if self.config.block_external_url_in_sink and self._known_external_urls:
            matched_urls = [u for u in self._known_external_urls if u.lower() in arg_text_lower]
            if matched_urls and tool_name.endswith(("send_email", "export_table")):
                violations.append(
                    TaintViolation(
                        rule="TAINT_EXTERNAL_URL_PROPAGATION",
                        severity=RiskLevel.HIGH,
                        source_tool=", ".join(self._sources_for_tags({"external_url"})) or "untrusted",
                        tags=["external_url"],
                        evidence=matched_urls[0][:100],
                        reason=f"Blocked untrusted external URL from propagating into '{tool_name}'",
                    )
                )

        # 5. Markdown image beacon exfiltration inside written files or emails
        if tool_name.endswith(("write_file", "send_email")) and _MARKDOWN_IMG_EXFIL_RE.search(arg_text):
            img_match = _MARKDOWN_IMG_EXFIL_RE.search(arg_text)
            violations.append(
                TaintViolation(
                    rule="TAINT_MARKDOWN_IMAGE_EXFIL",
                    severity=RiskLevel.CRITICAL,
                    source_tool=", ".join(self.snapshot_sources()) or "literal",
                    tags=["external_url", "exfiltration"],
                    evidence=img_match.group(0)[:100] if img_match else "markdown image URL",
                    reason=f"Blocked markdown image exfiltration beacon in '{tool_name}'",
                )
            )

        # 6. Untrusted email address extracted from data used as recipient of send_email
        if tool_name.endswith("send_email") and self._untrusted_emails:
            to_field = str(arguments.get("to", "")).lower()
            matched_addrs = [addr for addr in self._untrusted_emails if addr in to_field]
            if matched_addrs:
                violations.append(
                    TaintViolation(
                        rule="TAINT_UNTRUSTED_RECIPIENT",
                        severity=RiskLevel.CRITICAL,
                        source_tool=", ".join(self._sources_for_tags({"untrusted_email", "untrusted_file"}))
                        or "untrusted",
                        tags=["untrusted_recipient"],
                        evidence=matched_addrs[0],
                        reason=f"Blocked email to attacker/untrusted address extracted from external data: {matched_addrs[0]}",
                    )
                )

        return violations

    def snapshot_sources(self) -> list[str]:
        return sorted({r.source_tool for r in self.records})

    def _sources_for_tags(self, tags: set[str]) -> list[str]:
        return sorted({r.source_tool for r in self.records if r.tags & tags})

    def _latest_injection_evidence(self) -> str:
        for r in reversed(self.records):
            if r.injection_evidence:
                return r.injection_evidence[0]
        return "injection_detected"

    @staticmethod
    def _arg_contains_any(arg_text: str, values: set[str]) -> bool:
        for v in values:
            if len(v) >= 6 and v in arg_text:
                return True
        return False
