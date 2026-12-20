"""Command line: redact text, audit existing logs for leaks, purge old files, summarise a store."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from .policy import Policy
from .redact import Redactor
from .store import JsonlStore


def cmd_redact(args) -> int:
    text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
    red, findings = Redactor().redact(text)
    sys.stdout.write(red)
    if args.summary:
        print(json.dumps(dict(Counter(f.kind for f in findings))), file=sys.stderr)
    return 0


def cmd_scan(args) -> int:
    """Audit files that are already on disk. Exit 1 when anything sensitive is left in them."""
    r = Redactor()
    total = Counter()
    hits = []
    for name in args.paths:
        p = Path(name)
        files = sorted(p.rglob("*.jsonl")) + sorted(p.rglob("*.log")) if p.is_dir() else [p]
        for f in files:
            for lineno, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                for fd in r.find(line):
                    total[fd.kind] += 1
                    hits.append({"file": str(f), "line": lineno, "kind": fd.kind, "category": fd.category})
    if args.format == "json":
        print(json.dumps({"findings": hits, "counts": dict(sorted(total.items()))}, indent=2))
    else:
        for h in hits:
            print(f"{h['file']}:{h['line']}: {h['kind']} ({h['category']})")
        print(f"{len(hits)} finding(s)" + (f": {dict(sorted(total.items()))}" if hits else ""))
    return 1 if hits else 0


def cmd_purge(args) -> int:
    days = args.days or (Policy.from_file(args.policy).retention_days if args.policy else Policy().retention_days)
    removed = JsonlStore(args.dir).purge(days, dry_run=args.dry_run)
    verb = "would remove" if args.dry_run else "removed"
    for p in removed:
        print(f"{verb} {p.name}")
    print(f"{len(removed)} file(s) {verb} (retention {days} days)")
    return 0


def cmd_stats(args) -> int:
    store = JsonlStore(args.dir)
    n, errors, red = 0, 0, Counter()
    models = Counter()
    for rec in store.read():
        n += 1
        errors += 1 if rec.get("error") else 0
        models[rec.get("model") or "unknown"] += 1
        red.update(rec.get("redactions", {}))
    print(json.dumps({"records": n, "errors": errors, "models": dict(models),
                      "redactions": dict(sorted(red.items()))}, indent=2))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="llmlogguard", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("redact", help="redact a file or stdin to stdout")
    p.add_argument("file", nargs="?", default="-")
    p.add_argument("--summary", action="store_true", help="print counts to stderr")
    p.set_defaults(fn=cmd_redact)
    p = sub.add_parser("scan", help="audit existing log files; exit 1 if anything sensitive is found")
    p.add_argument("paths", nargs="+")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(fn=cmd_scan)
    p = sub.add_parser("purge", help="delete day files older than the retention period")
    p.add_argument("dir")
    p.add_argument("--days", type=int)
    p.add_argument("--policy")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(fn=cmd_purge)
    p = sub.add_parser("stats", help="summarise a log directory")
    p.add_argument("dir")
    p.set_defaults(fn=cmd_stats)
    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
