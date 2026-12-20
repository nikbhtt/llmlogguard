"""Logging policy: what to keep, how much, and for how long."""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path


@dataclass
class Policy:
    sample_rate: float = 1.0          # share of normal calls to keep, 0..1
    keep_errors: bool = True          # errors are always kept, whatever the sample
    retention_days: int = 30          # files older than this are purged
    max_chars: int = 4000             # long prompts and responses are truncated
    redact_metadata: bool = True      # metadata strings are scanned too
    drop_on_secret: bool = False      # drop the prompt text entirely when a secret is found
    disabled_detectors: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not 0.0 <= self.sample_rate <= 1.0:
            raise ValueError("sample_rate must be between 0 and 1")
        if self.retention_days < 1:
            raise ValueError("retention_days must be at least 1")
        if self.max_chars < 100:
            raise ValueError("max_chars must be at least 100")

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        data = json.loads(Path(path).read_text())
        unknown = set(data) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"unknown policy keys: {sorted(unknown)}")
        return cls(**data)

    def to_dict(self) -> dict:
        return asdict(self)
