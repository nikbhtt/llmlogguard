"""Simulates a small chat app logging 40 calls through llmlogguard.

All names, emails, numbers and keys below are synthetic test values.
Run: python examples/demo.py  (writes examples/out/)
"""
import random
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from llmlogguard import JsonlStore, LLMLogger, Policy, Redactor  # noqa: E402

OUT = Path(__file__).parent / "out"
shutil.rmtree(OUT, ignore_errors=True)

PROMPTS = [
    "Hi, I'm Asha, my email is asha.k@example.com, can you reset my plan?",
    "Call me on +91 98765 43210 about order 5521",
    "My card 4111 1111 1111 1111 was charged twice",
    "Debug this: requests.get(url, headers={'Authorization': 'Bearer abcdefghijklmnop1234567890'})",
    "Here is my config: OPENAI_API_KEY=sk-proj-AAAAbbbbCCCCddddEEEEffff1234",
    "Summarise our refund policy in two lines",
    "Server 10.20.30.40 returns 502 since morning",
    "PAN ABCDE1234F and Aadhaar 2345 6789 0124 for KYC",
    "What is the weather like for a picnic?",
]

random.seed(7)
start = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
now = [start]
logger = LLMLogger(JsonlStore(OUT / "logs"), Policy(sample_rate=0.5, retention_days=7),
                   Redactor(mode="hash", salt=b"demo-salt-not-for-production"), clock=lambda: now[0])

for i in range(40):
    now[0] = start + timedelta(hours=12 * i)
    prompt = [{"role": "system", "content": "You are a support assistant."},
              {"role": "user", "content": random.choice(PROMPTS)}]
    if i % 10 == 9:
        logger.log(prompt, None, model="demo-model", request_id=f"req-{i}", error="TimeoutError: upstream took 30s")
    else:
        logger.log(prompt, "Thanks, I have noted that.", model="demo-model", request_id=f"req-{i}",
                   tokens={"input": 42, "output": 8})

print("stats:", dict(sorted(logger.stats.items())))
removed = logger.store.purge(7, today=(start + timedelta(days=20)).date())
print("purged:", [p.name for p in removed])
print("kept:", [p.name for _, p in logger.store.files()])
