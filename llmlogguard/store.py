"""Append-only JSONL storage, one file per UTC day, with retention purge."""
from __future__ import annotations

import json
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

_NAME = re.compile(r"^llm-(\d{4}-\d{2}-\d{2})\.jsonl$")


class JsonlStore:
    def __init__(self, directory: str | Path):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def path_for(self, day: date) -> Path:
        return self.dir / f"llm-{day.isoformat()}.jsonl"

    def append(self, record: dict) -> Path:
        ts = datetime.fromisoformat(record["ts"])
        path = self.path_for(ts.astimezone(timezone.utc).date())
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        return path

    def files(self) -> list[tuple[date, Path]]:
        out = []
        for p in self.dir.iterdir():
            m = _NAME.match(p.name)
            if m:
                out.append((date.fromisoformat(m.group(1)), p))
        return sorted(out)

    def read(self) -> Iterator[dict]:
        for _, p in self.files():
            with p.open(encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        yield json.loads(line)

    def purge(self, retention_days: int, today: date | None = None, dry_run: bool = False) -> list[Path]:
        today = today or datetime.now(timezone.utc).date()
        cutoff = today - timedelta(days=retention_days)
        removed = [p for d, p in self.files() if d < cutoff]
        if not dry_run:
            for p in removed:
                p.unlink()
        return removed
