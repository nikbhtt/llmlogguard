"""Pattern based detection and replacement of PII and secrets.

Each detector is a compiled regex plus an optional validator. Validators cut
false positives: card numbers must pass Luhn, IPv4 octets must be <= 255.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass, field
from typing import Callable, Iterable


def luhn_ok(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_V_D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_V_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def verhoeff_ok(number: str) -> bool:
    """Aadhaar numbers carry a Verhoeff check digit; random 12-digit runs mostly fail it."""
    c = 0
    for i, ch in enumerate(reversed([d for d in number if d.isdigit()])):
        c = _V_D[c][_V_P[i % 8][int(ch)]]
    return c == 0


def _ipv4_ok(text: str) -> bool:
    return all(0 <= int(p) <= 255 for p in text.split("."))


@dataclass(frozen=True)
class Detector:
    kind: str
    pattern: re.Pattern
    category: str  # "secret" or "pii"
    validator: Callable[[str], bool] | None = None
    group: int = 0


# Secrets come first so a key that also looks like a long number is labelled
# as a secret, not a card.
DEFAULT_DETECTORS: tuple[Detector, ...] = (
    Detector("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "secret"),
    Detector("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "secret"),
    Detector("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), "secret"),
    Detector("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"), "secret"),
    Detector("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "secret"),
    Detector("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{20,}\b"), "secret"),
    Detector("BEARER_TOKEN", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/-]{16,}=*)"), "secret", group=1),
    Detector("PASSWORD_ASSIGNMENT", re.compile(r"(?i)\b(?:password|passwd|pwd|secret)\s*[:=]\s*([^\s,;\"']{4,})"), "secret", group=1),
    Detector("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "pii"),
    Detector("CARD", re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), "pii", luhn_ok),
    Detector("AADHAAR", re.compile(r"(?<!\d)(?<!\d[ -])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![ -]?\d)"), "pii", verhoeff_ok),
    Detector("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), "pii"),
    Detector("PHONE", re.compile(r"(?<![\w+])(?:\+?91[ -]?)?[6-9]\d{4}[ -]?\d{5}\b|(?<![\w+])\+\d{1,3}[ -]?\(?\d{2,4}\)?[ -]?\d{3,4}[ -]?\d{3,4}\b"), "pii"),
    Detector("IPV4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "pii", _ipv4_ok),
)


@dataclass(frozen=True)
class Finding:
    kind: str
    category: str
    start: int
    end: int


@dataclass
class Redactor:
    """Finds and replaces sensitive spans.

    mode="mask" replaces with [KIND]. mode="hash" replaces with [KIND:abcd1234],
    an HMAC of the value, so the same email maps to the same token across log
    lines (useful for counting users) without storing the email itself.
    """

    mode: str = "mask"
    salt: bytes = b""
    detectors: tuple[Detector, ...] = DEFAULT_DETECTORS
    enabled: frozenset[str] | None = None
    allowlist: Iterable[str] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.mode not in {"mask", "hash"}:
            raise ValueError("mode must be 'mask' or 'hash'")
        if self.mode == "hash" and not self.salt:
            raise ValueError("hash mode needs a salt, otherwise tokens can be brute forced")
        self._allow = set(self.allowlist)

    def find(self, text: str) -> list[Finding]:
        taken: list[tuple[int, int]] = []
        found: list[Finding] = []
        for det in self.detectors:
            if self.enabled is not None and det.kind not in self.enabled:
                continue
            for m in det.pattern.finditer(text):
                s, e = m.span(det.group)
                value = text[s:e]
                if value in self._allow:
                    continue
                if det.validator and not det.validator(value):
                    continue
                if any(s < te and ts < e for ts, te in taken):
                    continue
                taken.append((s, e))
                found.append(Finding(det.kind, det.category, s, e))
        return sorted(found, key=lambda f: f.start)

    def _token(self, kind: str, value: str) -> str:
        if self.mode == "mask":
            return f"[{kind}]"
        digest = hmac.new(self.salt, value.encode(), hashlib.sha256).hexdigest()[:8]
        return f"[{kind}:{digest}]"

    def redact(self, text: str) -> tuple[str, list[Finding]]:
        findings = self.find(text)
        out, pos = [], 0
        for f in findings:
            out.append(text[pos:f.start])
            out.append(self._token(f.kind, text[f.start:f.end]))
            pos = f.end
        out.append(text[pos:])
        return "".join(out), findings

    def redact_obj(self, obj, findings: list[Finding] | None = None):
        """Redact every string inside nested dicts and lists (chat messages, tool calls)."""
        if findings is None:
            findings = []
        if isinstance(obj, str):
            red, f = self.redact(obj)
            findings.extend(f)
            return red
        if isinstance(obj, dict):
            return {k: self.redact_obj(v, findings) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [self.redact_obj(v, findings) for v in obj]
        return obj
