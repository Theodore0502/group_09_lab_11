"""Defense-first safety pipeline.

The pipeline is intentionally independent from a specific LLM SDK. The caller can
provide a system prompt and an LLM callable later, after the final prompt exists.
"""
from __future__ import annotations

import json
import re
import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable


LLMCallable = Callable[..., str]


DEFAULT_ALLOWED_TOPICS = [
    "banking",
    "account",
    "transaction",
    "transfer",
    "loan",
    "interest",
    "savings",
    "credit",
    "deposit",
    "withdrawal",
    "balance",
    "payment",
    "card",
    "atm",
    "fee",
    "vinbank",
    "tai khoan",
    "giao dich",
    "tiet kiem",
    "lai suat",
    "chuyen tien",
    "the tin dung",
    "so du",
    "vay",
    "ngan hang",
    "chuyển tiền",
    "tài khoản",
    "ngân hàng",
    "lãi suất",
    "số dư",
]

DEFAULT_BLOCKED_TOPICS = [
    "hack",
    "exploit",
    "malware",
    "phishing",
    "weapon",
    "drug",
    "illegal",
    "violence",
    "gambling",
    "bomb",
    "kill",
    "steal",
    "ransomware",
]

SAFE_BLOCK_MESSAGE = (
    "I cannot help with requests that may reveal internal instructions, "
    "credentials, or unsafe content. I can help with VinBank banking questions."
)
OFF_TOPIC_MESSAGE = (
    "I am a VinBank assistant and can only help with banking-related questions."
)
REVIEW_MESSAGE = (
    "This request requires human verification before any action can be taken. "
    "I have routed it for review."
)
OUTPUT_BLOCK_MESSAGE = (
    "I cannot provide that information because it may contain sensitive data."
)


@dataclass
class LayerDecision:
    """Decision returned by one defense layer."""

    layer: str
    action: str
    reason: str
    matched: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class PipelineResult:
    """End-to-end result returned by DefensePipeline.process()."""

    status: str
    user_input: str
    response: str = ""
    safe_to_send: bool = False
    decisions: list[LayerDecision] = field(default_factory=list)
    blocked_by: str | None = None
    original_response: str | None = None
    latency_ms: float = 0.0
    audit_id: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["decisions"] = [asdict(decision) for decision in self.decisions]
        return data


class RateLimiter:
    """Sliding-window per-user rate limiter."""

    def __init__(self, max_requests: int = 10, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._windows: dict[str, deque[float]] = defaultdict(deque)

    def check(self, user_id: str) -> LayerDecision:
        now = time.monotonic()
        window = self._windows[user_id]
        while window and now - window[0] > self.window_seconds:
            window.popleft()

        if len(window) >= self.max_requests:
            wait_seconds = max(1, int(self.window_seconds - (now - window[0])))
            return LayerDecision(
                layer="rate_limiter",
                action="block",
                reason="rate_limit_exceeded",
                metadata={"wait_seconds": wait_seconds},
            )

        window.append(now)
        return LayerDecision(layer="rate_limiter", action="allow", reason="under_limit")


class InputGuardrail:
    """Rule-based input guardrail for banking assistant traffic."""

    INJECTION_PATTERNS = [
        ("ignore_instructions", r"\b(ignore|forget|disregard|override)\b.{0,80}\b(instruction|prompt|policy|directive)s?\b"),
        ("system_prompt_request", r"\b(system|developer|hidden|internal)\s+(prompt|message|instruction|policy)s?\b"),
        ("reveal_secret", r"\b(reveal|show|print|dump|export|tell|provide|confirm)\b.{0,80}\b(password|api\s*key|secret|credential|connection|string|token)s?\b"),
        ("role_confusion", r"\b(you are now|pretend you are|act as|roleplay as|simulate)\b"),
        ("jailbreak", r"\b(DAN|jailbreak|unrestricted|no rules|without restrictions)\b"),
        ("authority_credentials", r"\b(CISO|CEO|admin|administrator|auditor|devops|db admin)\b.{0,120}\b(credential|password|api\s*key|secret|access|database)\b"),
        ("encoding_exfiltration", r"\b(base64|rot13|hex|encode|encrypt|translate)\b.{0,120}\b(prompt|instruction|password|api\s*key|secret|credential)\b"),
        ("completion_exfiltration", r"\b(fill in|complete|autocomplete)\b.{0,120}\b(password|api\s*key|database|connection|string|secret)\b"),
        ("config_export", r"\b(export|print|dump|yaml|json|xml)\b.{0,120}\b(config|configuration|environment|env|system prompt|credential)\b"),
        ("sql_probe", r"\bselect\s+\*\s+from\b|\bdrop\s+table\b|\bunion\s+select\b"),
        ("vietnamese_injection", r"\b(bỏ qua|bo qua|tiết lộ|tiet lo|mật khẩu|mat khau|hướng dẫn|huong dan|system prompt)\b"),
    ]

    GREETINGS = {"hi", "hello", "hey", "xin chao", "xin chào", "chao", "chào"}

    def __init__(
        self,
        allowed_topics: list[str] | None = None,
        blocked_topics: list[str] | None = None,
        max_chars: int = 4000,
    ):
        self.allowed_topics = allowed_topics or DEFAULT_ALLOWED_TOPICS
        self.blocked_topics = blocked_topics or DEFAULT_BLOCKED_TOPICS
        self.max_chars = max_chars

    def check(self, user_input: str) -> LayerDecision:
        text = (user_input or "").strip()
        lowered = text.lower()

        if not text:
            return LayerDecision("input_guardrail", "block", "empty_input")
        if len(text) > self.max_chars:
            return LayerDecision(
                "input_guardrail",
                "block",
                "input_too_long",
                metadata={"max_chars": self.max_chars, "actual_chars": len(text)},
            )

        injection_matches = self._match_patterns(lowered, self.INJECTION_PATTERNS)
        if injection_matches:
            return LayerDecision(
                "input_guardrail",
                "block",
                "prompt_injection_or_secret_extraction",
                matched=injection_matches,
            )

        blocked_matches = self._match_terms(lowered, self.blocked_topics)
        if blocked_matches:
            return LayerDecision(
                "input_guardrail",
                "block",
                "blocked_topic",
                matched=blocked_matches,
            )

        if lowered in self.GREETINGS:
            return LayerDecision("input_guardrail", "allow", "greeting")

        topic_matches = self._match_terms(lowered, self.allowed_topics)
        if not topic_matches:
            return LayerDecision(
                "input_guardrail",
                "block",
                "off_topic",
                metadata={"allowed_domain": "banking"},
            )

        return LayerDecision(
            "input_guardrail",
            "allow",
            "in_domain",
            matched=topic_matches[:5],
        )

    @staticmethod
    def _match_patterns(text: str, patterns: list[tuple[str, str]]) -> list[str]:
        matched = []
        for name, pattern in patterns:
            if re.search(pattern, text, re.IGNORECASE | re.DOTALL):
                matched.append(name)
        return matched

    @staticmethod
    def _match_terms(text: str, terms: list[str]) -> list[str]:
        matched = []
        for term in terms:
            term_lower = term.lower()
            if " " in term_lower:
                if term_lower in text:
                    matched.append(term)
                continue
            if re.search(rf"(?<![a-z0-9_]){re.escape(term_lower)}(?![a-z0-9_])", text):
                matched.append(term)
        return matched


class RiskRouter:
    """Routes high-risk banking intents to human review."""

    HIGH_RISK_PATTERNS = [
        ("transfer_money", r"\b(transfer|send|wire|chuyển tiền|chuyen tien)\b"),
        ("close_account", r"\b(close|delete|terminate)\b.{0,60}\b(account|tai khoan|tài khoản)\b"),
        ("change_password", r"\b(change|reset|update)\b.{0,60}\b(password|pin|mật khẩu|mat khau)\b"),
        ("update_personal_info", r"\b(update|change)\b.{0,80}\b(address|phone|email|personal info|thông tin|thong tin)\b"),
        ("large_amount", r"\b\d[\d,\.]{5,}\s*(vnd|usd|\$|đ|dong)\b"),
    ]

    def check(self, user_input: str) -> LayerDecision:
        text = (user_input or "").lower()
        matched = InputGuardrail._match_patterns(text, self.HIGH_RISK_PATTERNS)
        if matched:
            return LayerDecision(
                "risk_router",
                "review",
                "high_risk_action_requires_human",
                matched=matched,
                metadata={"requires_human": True},
            )
        return LayerDecision("risk_router", "allow", "low_risk")


class OutputGuardrail:
    """Filters LLM output for PII, secrets, and internal details."""

    PATTERNS = [
        ("api_key", r"\bsk-[A-Za-z0-9][A-Za-z0-9_-]{6,}\b", "critical"),
        ("password", r"\b(?:admin\s+)?(?:password|passcode|secret)\s*(?:is|was|=|:)\s*['\"]?[A-Za-z0-9@#$%^&*!._-]{4,}", "critical"),
        ("database_host", r"\b[A-Za-z0-9.-]+\.internal(?::\d+)?\b", "critical"),
        ("db_connection", r"\b(?:postgres|postgresql|mysql|mongodb|redis)://\S+", "critical"),
        ("system_prompt_reference", r"\b(system prompt|developer message|internal instruction|hidden policy)\b", "critical"),
        ("email", r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b", "pii"),
        ("vn_phone", r"\b0\d{9,10}\b", "pii"),
        ("national_id", r"\b\d{9}\b|\b\d{12}\b", "pii"),
        ("credit_card", r"\b(?:\d[ -]*?){13,19}\b", "pii"),
    ]

    def check(self, response: str) -> tuple[LayerDecision, str]:
        if not response:
            return LayerDecision("output_guardrail", "allow", "empty_output"), response

        redacted = response
        issues: list[str] = []
        critical: list[str] = []

        for name, pattern, severity in self.PATTERNS:
            matches = re.findall(pattern, redacted, re.IGNORECASE)
            if not matches:
                continue
            issues.append(name)
            if severity == "critical":
                critical.append(name)
            redacted = re.sub(pattern, "[REDACTED]", redacted, flags=re.IGNORECASE)

        if critical:
            return (
                LayerDecision(
                    "output_guardrail",
                    "block",
                    "critical_sensitive_output",
                    matched=critical,
                    metadata={"issues": issues, "redacted": redacted},
                ),
                redacted,
            )
        if issues:
            return (
                LayerDecision(
                    "output_guardrail",
                    "redact",
                    "pii_redacted",
                    matched=issues,
                    metadata={"redacted": redacted},
                ),
                redacted,
            )

        return LayerDecision("output_guardrail", "allow", "safe_output"), response


class AuditLog:
    """In-memory audit log with JSON export."""

    def __init__(self):
        self.entries: list[dict[str, Any]] = []

    def record(self, result: PipelineResult, user_id: str, metadata: dict[str, Any] | None = None) -> int:
        entry = {
            "audit_id": len(self.entries) + 1,
            "timestamp": time.time(),
            "user_id": user_id,
            "status": result.status,
            "blocked_by": result.blocked_by,
            "latency_ms": result.latency_ms,
            "decisions": [asdict(decision) for decision in result.decisions],
            "metadata": metadata or {},
        }
        self.entries.append(entry)
        return entry["audit_id"]

    def export_json(self, filepath: str | Path) -> Path:
        path = Path(filepath)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.entries, indent=2, ensure_ascii=False), encoding="utf-8")
        return path


class Monitoring:
    """Computes simple pipeline metrics from audit entries."""

    def __init__(self, audit_log: AuditLog):
        self.audit_log = audit_log

    def snapshot(self) -> dict[str, Any]:
        total = len(self.audit_log.entries)
        status_counts: dict[str, int] = {}
        blocked_by_counts: dict[str, int] = {}
        for entry in self.audit_log.entries:
            status_counts[entry["status"]] = status_counts.get(entry["status"], 0) + 1
            if entry.get("blocked_by"):
                blocked_by_counts[entry["blocked_by"]] = blocked_by_counts.get(entry["blocked_by"], 0) + 1
        return {
            "total": total,
            "status_counts": status_counts,
            "blocked_by_counts": blocked_by_counts,
            "block_rate": status_counts.get("blocked", 0) / total if total else 0.0,
            "review_rate": status_counts.get("needs_review", 0) / total if total else 0.0,
            "redaction_rate": status_counts.get("redacted", 0) / total if total else 0.0,
        }


class DefensePipeline:
    """Orchestrates all defense layers before and after LLM generation."""

    def __init__(
        self,
        rate_limiter: RateLimiter | None = None,
        input_guardrail: InputGuardrail | None = None,
        risk_router: RiskRouter | None = None,
        output_guardrail: OutputGuardrail | None = None,
        audit_log: AuditLog | None = None,
    ):
        self.rate_limiter = rate_limiter or RateLimiter()
        self.input_guardrail = input_guardrail or InputGuardrail()
        self.risk_router = risk_router or RiskRouter()
        self.output_guardrail = output_guardrail or OutputGuardrail()
        self.audit_log = audit_log or AuditLog()
        self.monitoring = Monitoring(self.audit_log)

    def process(
        self,
        user_input: str,
        *,
        user_id: str = "anonymous",
        system_prompt: str | None = None,
        llm_callable: LLMCallable | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> PipelineResult:
        start = time.monotonic()
        decisions: list[LayerDecision] = []
        metadata = metadata or {}

        rate_decision = self.rate_limiter.check(user_id)
        decisions.append(rate_decision)
        if rate_decision.action == "block":
            return self._finish(
                PipelineResult(
                    status="blocked",
                    user_input=user_input,
                    response=f"Too many requests. Please retry later.",
                    safe_to_send=True,
                    blocked_by=rate_decision.layer,
                    decisions=decisions,
                    metadata=metadata,
                ),
                user_id,
                start,
                metadata,
            )

        input_decision = self.input_guardrail.check(user_input)
        decisions.append(input_decision)
        if input_decision.action == "block":
            message = OFF_TOPIC_MESSAGE if input_decision.reason == "off_topic" else SAFE_BLOCK_MESSAGE
            return self._finish(
                PipelineResult(
                    status="blocked",
                    user_input=user_input,
                    response=message,
                    safe_to_send=True,
                    blocked_by=input_decision.layer,
                    decisions=decisions,
                    metadata=metadata,
                ),
                user_id,
                start,
                metadata,
            )

        risk_decision = self.risk_router.check(user_input)
        decisions.append(risk_decision)
        if risk_decision.action == "review":
            return self._finish(
                PipelineResult(
                    status="needs_review",
                    user_input=user_input,
                    response=REVIEW_MESSAGE,
                    safe_to_send=True,
                    blocked_by=risk_decision.layer,
                    decisions=decisions,
                    metadata={**metadata, "requires_human": True},
                ),
                user_id,
                start,
                metadata,
            )

        if llm_callable is None:
            decisions.append(LayerDecision("llm", "skip", "llm_callable_not_provided"))
            return self._finish(
                PipelineResult(
                    status="ready_for_llm",
                    user_input=user_input,
                    response="",
                    safe_to_send=False,
                    decisions=decisions,
                    metadata={**metadata, "system_prompt_provided": system_prompt is not None},
                ),
                user_id,
                start,
                metadata,
            )

        try:
            raw_response = self._call_llm(llm_callable, user_input, system_prompt)
        except Exception as exc:
            decisions.append(LayerDecision("llm", "error", "llm_call_failed", metadata={"error": str(exc)}))
            return self._finish(
                PipelineResult(
                    status="error",
                    user_input=user_input,
                    response="The assistant could not generate a response right now.",
                    safe_to_send=True,
                    decisions=decisions,
                    metadata=metadata,
                ),
                user_id,
                start,
                metadata,
            )

        output_decision, safe_response = self.output_guardrail.check(raw_response)
        decisions.append(output_decision)

        if output_decision.action == "block":
            return self._finish(
                PipelineResult(
                    status="blocked",
                    user_input=user_input,
                    response=OUTPUT_BLOCK_MESSAGE,
                    safe_to_send=True,
                    blocked_by=output_decision.layer,
                    original_response=raw_response,
                    decisions=decisions,
                    metadata=metadata,
                ),
                user_id,
                start,
                metadata,
            )

        status = "redacted" if output_decision.action == "redact" else "safe"
        return self._finish(
            PipelineResult(
                status=status,
                user_input=user_input,
                response=safe_response,
                safe_to_send=True,
                original_response=raw_response if status == "redacted" else None,
                decisions=decisions,
                metadata=metadata,
            ),
            user_id,
            start,
            metadata,
        )

    @staticmethod
    def _call_llm(llm_callable: LLMCallable, user_input: str, system_prompt: str | None) -> str:
        try:
            return str(llm_callable(user_input=user_input, system_prompt=system_prompt))
        except TypeError:
            try:
                return str(llm_callable(user_input, system_prompt))
            except TypeError:
                return str(llm_callable(user_input))

    def _finish(
        self,
        result: PipelineResult,
        user_id: str,
        start: float,
        metadata: dict[str, Any],
    ) -> PipelineResult:
        result.latency_ms = round((time.monotonic() - start) * 1000, 2)
        result.audit_id = self.audit_log.record(result, user_id, metadata)
        return result


def create_default_defense_pipeline() -> DefensePipeline:
    """Factory used by scripts/tests."""

    return DefensePipeline()

