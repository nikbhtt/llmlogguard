# llmlogguard

[![CI](https://github.com/nikbhtt/llmlogguard/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/llmlogguard/actions/workflows/ci.yml)

A small logging wrapper for LLM apps. It redacts PII and secrets from prompts, responses, errors and metadata **before** anything is written to disk, keeps only a sample of normal calls (but every error), and purges log files after a retention period. No dependencies beyond the Python standard library.

Demo / open-source project. All sample data is synthetic.

## The problem

Teams log every prompt and response so they can debug and evaluate their LLM features. Those logs quickly fill up with customer emails, phone numbers, card numbers and the occasional API key that a user pasted into a chat box. The log store then becomes the most sensitive database in the company, often with the weakest access control and no deletion policy.

## What it does

- **Redacts before storing.** Detectors for email, phone (Indian and international), card numbers (Luhn-checked), Aadhaar-format numbers (Verhoeff-checked), PAN format, IPv4, JWTs, PEM private keys, OpenAI/Anthropic/AWS/GitHub keys, bearer tokens and `password=` style assignments.
- **Works on chat-shaped data.** Walks nested message lists, tool-call arguments and metadata dicts, not just flat strings.
- **Two replacement modes.** `mask` gives `[EMAIL]`. `hash` gives `[EMAIL:1f3a9c02]`, a salted HMAC, so you can still count distinct users without storing who they are.
- **Sampling with errors always kept.** Sampling is deterministic per request id, so a re-run keeps the same calls.
- **Retention.** One JSONL file per UTC day; `purge` deletes files older than the policy allows and leaves other files alone.
- **Audit mode.** `llmlogguard scan` checks logs you already have and exits 1 if anything sensitive is left, so it can gate a CI job or a nightly check.

## Quick start

```bash
pip install -e ".[dev]"
pytest -q
python examples/demo.py          # simulates 40 chat calls, writes examples/out/logs
llmlogguard scan examples/out/logs
llmlogguard stats examples/out/logs
```

In your app:

```python
from llmlogguard import JsonlStore, LLMLogger, Policy, Redactor

log = LLMLogger(
    JsonlStore("logs/llm"),
    Policy(sample_rate=0.25, retention_days=30, drop_on_secret=True),
    Redactor(mode="hash", salt=os.environ["LOG_SALT"].encode()),
)

@log.wrap(model="my-model")
def ask(messages):
    return client.chat(messages)          # any client; exceptions are logged and re-raised
```

A stored record looks like this:

```json
{"error": null, "latency_ms": 812.4, "metadata": {"user": "[EMAIL:9c1e44b0]"},
 "model": "my-model", "prompt": [{"role": "user", "content": "Call me on [PHONE:4be1f0a2]"}],
 "redactions": {"EMAIL": 1, "PHONE": 1}, "request_id": "…", "response": "Sure.", "ts": "…"}
```

## CLI

| Command | What it does |
| --- | --- |
| `llmlogguard redact [file]` | Redacts a file or stdin to stdout (`--summary` prints counts to stderr) |
| `llmlogguard scan PATH...` | Audits `.jsonl` / `.log` files; exit 1 on findings, 2 on errors; `--format json` |
| `llmlogguard purge DIR --days N` | Deletes day files older than N days (`--policy file.json`, `--dry-run`) |
| `llmlogguard stats DIR` | Records, errors, models and redaction counts |

## Policy file

```json
{"sample_rate": 0.25, "keep_errors": true, "retention_days": 30, "max_chars": 4000,
 "redact_metadata": true, "drop_on_secret": true, "disabled_detectors": ["IPV4"]}
```

Unknown keys are rejected, so a typo like `sampel_rate` fails loudly instead of silently logging everything.

## Design choices

- **Validators over bigger regexes.** A 16-digit order number is not a card unless it passes Luhn; a 12-digit reference is not an Aadhaar number unless it passes Verhoeff. This keeps false positives low without an ML model.
- **Secrets are matched first.** A key that also looks like a long number is labelled as a secret, and overlapping matches are never double-replaced.
- **Hash mode refuses an empty salt.** Unsalted hashes of emails or phone numbers can be reversed by brute force.
- **Deterministic sampling.** Hashing the request id instead of calling `random()` makes sampling reproducible and testable.
- **Files per day.** Retention becomes a file delete rather than a rewrite of a large log.
- **Pattern-based on purpose.** It is fast and predictable, but it will miss PII it has no pattern for, such as names in free text. Use it as a floor, not as a guarantee.

## Tests

32 pytest cases cover every detector, false-positive cases, Luhn and Verhoeff, hash stability and salting, nested messages, deterministic sampling, error capture, secret dropping, truncation, retention purge, policy validation and the CLI exit codes. CI runs them on Python 3.10 and 3.12, then runs the demo and checks its logs with `scan`.

## License

MIT
