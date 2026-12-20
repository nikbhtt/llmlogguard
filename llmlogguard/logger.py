"""The logging wrapper an LLM app calls around each model request."""
from __future__ import annotations

import functools
import hashlib
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Callable

from .policy import Policy
from .redact import Redactor
from .store import JsonlStore


def _keep(request_id: str, rate: float) -> bool:
    """Deterministic sampling: the same request id always gets the same answer."""
    if rate >= 1.0:
        return True
    if rate <= 0.0:
        return False
    bucket = int(hashlib.sha256(request_id.encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
    return bucket < rate


def _truncate(value: Any, limit: int) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + f"...[truncated {len(value) - limit} chars]"
    if isinstance(value, dict):
        return {k: _truncate(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [_truncate(v, limit) for v in value]
    return value


class LLMLogger:
    def __init__(self, store: JsonlStore, policy: Policy | None = None,
                 redactor: Redactor | None = None, clock: Callable[[], datetime] | None = None):
        self.store = store
        self.policy = policy or Policy()
        base = redactor or Redactor()
        if self.policy.disabled_detectors:
            kinds = {d.kind for d in base.detectors} - set(self.policy.disabled_detectors)
            base.enabled = frozenset(kinds)
        self.redactor = base
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.stats: Counter = Counter()

    def log(self, prompt: Any, response: Any = None, *, model: str = "", request_id: str | None = None,
            error: str | None = None, latency_ms: float | None = None,
            tokens: dict | None = None, metadata: dict | None = None) -> dict | None:
        request_id = request_id or uuid.uuid4().hex
        self.stats["calls"] += 1
        if not (error and self.policy.keep_errors) and not _keep(request_id, self.policy.sample_rate):
            self.stats["sampled_out"] += 1
            return None

        findings: list = []
        red_prompt = self.redactor.redact_obj(prompt, findings)
        prompt_findings = len(findings)
        red_response = self.redactor.redact_obj(response, findings)
        red_error = self.redactor.redact_obj(error, findings) if error else None
        meta = metadata or {}
        if self.policy.redact_metadata:
            meta = self.redactor.redact_obj(meta, findings)

        secret_in_prompt = any(f.category == "secret" for f in findings[:prompt_findings])
        if self.policy.drop_on_secret and secret_in_prompt:
            red_prompt = "[DROPPED: prompt contained a secret]"

        counts = Counter(f.kind for f in findings)
        record = {
            "ts": self.clock().isoformat(),
            "request_id": request_id,
            "model": model,
            "prompt": _truncate(red_prompt, self.policy.max_chars),
            "response": _truncate(red_response, self.policy.max_chars),
            "error": red_error,
            "latency_ms": latency_ms,
            "tokens": tokens or {},
            "metadata": meta,
            "redactions": dict(sorted(counts.items())),
        }
        self.store.append(record)
        self.stats["logged"] += 1
        self.stats.update({f"redacted_{k}": v for k, v in counts.items()})
        return record

    def wrap(self, model: str = "") -> Callable:
        """Decorator for a function fn(prompt, **kw) -> response. Exceptions are logged and re-raised."""
        def deco(fn: Callable) -> Callable:
            @functools.wraps(fn)
            def inner(prompt, *args, **kwargs):
                start = time.perf_counter()
                try:
                    result = fn(prompt, *args, **kwargs)
                except Exception as exc:
                    self.log(prompt, None, model=model, error=f"{type(exc).__name__}: {exc}",
                             latency_ms=round((time.perf_counter() - start) * 1000, 2))
                    raise
                self.log(prompt, result, model=model,
                         latency_ms=round((time.perf_counter() - start) * 1000, 2))
                return result
            return inner
        return deco
