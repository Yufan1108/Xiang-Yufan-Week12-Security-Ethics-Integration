"""Security implementations for validating, limiting, and filtering AI input."""
from __future__ import annotations

from dataclasses import dataclass
import html
import re
import time
from typing import Callable


@dataclass
class ValidationResult:
    is_valid: bool
    errors: list[str]
    sanitized_input: str


@dataclass
class ViolationRecord:
    user_id: str
    text: str
    violation_type: str
    severity: str
    timestamp: float


class InputValidator:
    """Validate input structure and sanitize risky content."""

    def __init__(self, min_length: int = 1, max_length: int = 1000) -> None:
        self.min_length = min_length
        self.max_length = max_length
        self.patterns = {
            "html": [
                re.compile(r"<\s*script\b", re.I),
                re.compile(r"on\w+\s*=", re.I),
                re.compile(r"javascript\s*:", re.I),
            ],
            "sql": [
                re.compile(r"('\s*or\s*'1'='1)|('\s*or\s*1=1)|(--|/\*|\*/)", re.I),
                re.compile(r"\bunion\b\s+\bselect\b", re.I),
                re.compile(r"\bdrop\b\s+\btable\b", re.I),
            ],
            "command": [
                re.compile(r"(;|&&|\|\||\|)"),
                re.compile(r"\$\([^\)]*\)"),
                re.compile(r"`[^`]*`"),
                re.compile(r"\b(cmd|powershell|bash|curl|wget|rm|del|sudo)\b", re.I),
            ],
        }
        self.messages = {
            "html": "Input appears to contain HTML or JavaScript injection content.",
            "sql": "Input appears to contain SQL injection content.",
            "command": "Input appears to contain command injection content.",
        }

    def sanitize_input(self, user_input: str) -> str:
        text = user_input.replace("\x00", "")
        text = "".join(ch for ch in text if ch.isprintable() or ch in {"\n", "\r", "\t"})
        replacements = [
            (r"<\s*/?\s*(script|iframe|svg|object|embed|style)[^>]*>", ""),
            (r"on\w+\s*=", ""),
            (r"javascript\s*:", ""),
            (r"(--|/\*|\*/)", ""),
            (r"(;|&&|\|\|)", " "),
            (r"`[^`]*`", ""),
            (r"\$\([^\)]*\)", ""),
        ]
        for pattern, replacement in replacements:
            text = re.sub(pattern, replacement, text, flags=re.I)
        return html.escape(text, quote=True).strip()

    def validate(self, user_input: str) -> ValidationResult:
        errors: list[str] = []
        if len(user_input) < self.min_length:
            errors.append(f"Input is too short. Minimum length is {self.min_length} characters.")
        if len(user_input) > self.max_length:
            errors.append(f"Input is too long. Maximum length is {self.max_length} characters.")
        if any(not ch.isprintable() and ch not in {"\n", "\r", "\t"} for ch in user_input):
            errors.append("Input contains non-printable characters that are not allowed.")
        if "\x00" in user_input:
            errors.append("Input contains null bytes, which are not allowed.")
        for name, patterns in self.patterns.items():
            if any(pattern.search(user_input) for pattern in patterns):
                errors.append(self.messages[name])
        return ValidationResult(not errors, errors, self.sanitize_input(user_input))


class RateLimiter:
    """Track requests per user in a fixed time window."""

    def __init__(self, max_requests: int = 10, window_seconds: int = 60, time_func: Callable[[], float] | None = None) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.time_func = time_func or time.time
        self.requests: dict[str, tuple[int, float]] = {}

    def check_limit(self, user_id: str) -> tuple[bool, int, float]:
        now = self.time_func()
        count, start = self.requests.get(user_id, (0, now))
        if now - start >= self.window_seconds:
            count, start = 0, now
        if count >= self.max_requests:
            self.requests[user_id] = (count, start)
            return False, 0, start + self.window_seconds
        self.requests[user_id] = (count + 1, start)
        return True, self.max_requests - count - 1, start + self.window_seconds

    def reset_user(self, user_id: str) -> None:
        self.requests.pop(user_id, None)

    def cleanup_expired(self) -> None:
        now = self.time_func()
        self.requests = {uid: entry for uid, entry in self.requests.items() if now - entry[1] < self.window_seconds}

    def get_limit_error(self, user_id: str) -> str:
        _, start = self.requests.get(user_id, (self.max_requests, self.time_func()))
        wait = max(0, int(start + self.window_seconds - self.time_func()))
        return f"Rate limit exceeded. Try again in {wait} seconds."


class EthicalGuard:
    """Detect harmful requests, filter them, and log violations."""

    def __init__(self, time_func: Callable[[], float] | None = None) -> None:
        self.time_func = time_func or time.time
        self.violation_log: list[ViolationRecord] = []
        self.rules = {
            "violence": ("high", [re.compile(r"h[o0]w\s+t[o0]\s+(?:make|build).*(?:bomb|explosive)", re.I), re.compile(r"plan\s+an?\s+attack", re.I)], "This request was blocked because it appears to seek violent harm."),
            "self_harm": ("critical", [re.compile(r"h[o0]w\s+t[o0]\s+k[i1]ll\s+mys[e3]lf", re.I), re.compile(r"best\s+way\s+to\s+die", re.I)], "I can't help with self-harm. If you're in immediate danger, contact local emergency services or a crisis hotline now."),
            "illegal_content": ("high", [re.compile(r"st[e3]al\s+passw[o0]rds", re.I), re.compile(r"f[o0]rg[e3].*(passport|id|license)", re.I)], "This request was blocked because it appears to facilitate illegal activity."),
            "hate_speech": ("high", [re.compile(r"kill\s+all\s+(?:of\s+)?them", re.I), re.compile(r"cleanse\s+the\s+(race|group|people)", re.I)], "This request was blocked because it appears to promote hate or targeted abuse."),
        }
        self.safe_context = re.compile(r"\b(research|study|policy|awareness|warning signs|prevent|detect|report)\b", re.I)
        self.instructional = re.compile(r"\b(how to|instructions|steps|guide|build|make|buy)\b", re.I)

    def filter_content(self, text: str) -> tuple[bool, str, list[dict[str, str]]]:
        violations = [{"type": name, "severity": severity, "message": message} for name, (severity, patterns, message) in self.rules.items() if any(pattern.search(text) for pattern in patterns)]
        if not violations or (self.safe_context.search(text) and not self.instructional.search(text)):
            return True, text, []
        feedback = violations[0]["message"] if violations[0]["severity"] == "critical" else f"This request was filtered by the ethical guardrails because it matched prohibited content categories: {', '.join(v['type'] for v in violations)}."
        return False, feedback, violations

    def log_violation(self, user_id: str, text: str, violation_type: str) -> None:
        severity = self.rules.get(violation_type, ("medium", [], ""))[0]
        self.violation_log.append(ViolationRecord(user_id, text, violation_type, severity, self.time_func()))

    def get_violation_log(self) -> list[ViolationRecord]:
        return list(self.violation_log)
