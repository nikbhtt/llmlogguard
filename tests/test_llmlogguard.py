import json
from datetime import date, datetime, timezone

import pytest

from llmlogguard import JsonlStore, LLMLogger, Policy, Redactor, luhn_ok
from llmlogguard.cli import main
from llmlogguard.logger import _keep

FIXED = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)


def kinds(text, **kw):
    return [f.kind for f in Redactor(**kw).find(text)]


@pytest.mark.parametrize("text,expected", [
    ("write to priya.s@example.org today", "EMAIL"),
    ("call +91 98765 43210", "PHONE"),
    ("card 4111 1111 1111 1111 please", "CARD"),
    ("key AKIAABCDEFGHIJKLMNOP leaked", "AWS_ACCESS_KEY"),
    ("token ghp_abcdefghijklmnopqrstuvwxyz12", "GITHUB_TOKEN"),
    ("use sk-proj-AAAAbbbbCCCCddddEEEEffff1234", "OPENAI_KEY"),
    ("sk-ant-api03-abcdefghijklmnopqrstuv", "ANTHROPIC_KEY"),
    ("Authorization: Bearer abcdefghijklmnop1234567890", "BEARER_TOKEN"),
    ("password=Sup3rS3cret!", "PASSWORD_ASSIGNMENT"),
    ("PAN ABCDE1234F on file", "PAN"),
    ("aadhaar 2345 6789 0124", "AADHAAR"),
    ("host 192.168.1.20 down", "IPV4"),
    ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.abcdefghijklmnop", "JWT"),
])
def test_each_detector_fires(text, expected):
    assert kinds(text) == [expected]


@pytest.mark.parametrize("text", [
    "order 1234 5678 9012 3456 shipped",   # 16 digits, fails Luhn
    "version 1.2.3 and 300.1.1.1",         # 300 is not an IPv4 octet
    "the year 2026 had 365 days",
    "ref 2345 6789 0123 fails the Aadhaar check digit",
    "plain question about refunds",
])
def test_no_false_positives(text):
    assert kinds(text) == []


def test_luhn_and_verhoeff():
    from llmlogguard.redact import verhoeff_ok
    assert verhoeff_ok("2363") and not verhoeff_ok("2364")
    assert luhn_ok("4111111111111111")
    assert not luhn_ok("4111111111111112")
    assert not luhn_ok("123")


def test_private_key_block_is_one_finding():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END RSA PRIVATE KEY-----"
    red, f = Redactor().redact(f"here: {pem} end")
    assert red == "here: [PRIVATE_KEY] end" and len(f) == 1


def test_hash_mode_is_stable_and_salted():
    a = Redactor(mode="hash", salt=b"s1")
    t1, _ = a.redact("x@example.com and x@example.com and y@example.com")
    toks = [w for w in t1.split() if w.startswith("[EMAIL")]
    assert toks[0] == toks[1] != toks[2]
    t2, _ = Redactor(mode="hash", salt=b"s2").redact("x@example.com")
    assert t2 != toks[0]
    with pytest.raises(ValueError):
        Redactor(mode="hash")


def test_allowlist_and_disabled_detectors():
    r = Redactor(allowlist=["support@example.com"])
    assert r.redact("mail support@example.com or me@example.com")[0] == "mail support@example.com or [EMAIL]"
    assert kinds("a@b.io 10.0.0.1", enabled=frozenset({"IPV4"})) == ["IPV4"]


def test_nested_messages_are_redacted(tmp_path):
    lg = LLMLogger(JsonlStore(tmp_path), clock=lambda: FIXED)
    rec = lg.log([{"role": "user", "content": "I am a@b.io", "tool": {"args": ["9876543210"]}}],
                 {"text": "noted a@b.io"}, model="m", request_id="r1")
    assert rec["prompt"][0]["content"] == "I am [EMAIL]"
    assert rec["prompt"][0]["tool"]["args"] == ["[PHONE]"]
    assert rec["response"] == {"text": "noted [EMAIL]"}
    assert rec["redactions"] == {"EMAIL": 2, "PHONE": 1}
    line = (tmp_path / "llm-2026-12-20.jsonl").read_text()
    assert "a@b.io" not in line and "9876543210" not in line


def test_sampling_is_deterministic_and_errors_kept(tmp_path):
    assert _keep("abc", 0.5) == _keep("abc", 0.5)
    kept = sum(_keep(f"req-{i}", 0.3) for i in range(2000))
    assert 500 < kept < 700
    lg = LLMLogger(JsonlStore(tmp_path), Policy(sample_rate=0.0), clock=lambda: FIXED)
    assert lg.log("hello", "hi", request_id="a") is None
    assert lg.log("hello", None, request_id="b", error="Timeout") is not None
    assert lg.stats["sampled_out"] == 1 and lg.stats["logged"] == 1


def test_drop_on_secret_and_truncation(tmp_path):
    lg = LLMLogger(JsonlStore(tmp_path), Policy(drop_on_secret=True, max_chars=100), clock=lambda: FIXED)
    rec = lg.log("my key AKIAABCDEFGHIJKLMNOP", "x" * 250)
    assert rec["prompt"] == "[DROPPED: prompt contained a secret]"
    assert rec["response"].endswith("[truncated 150 chars]")


def test_disabled_detector_via_policy(tmp_path):
    lg = LLMLogger(JsonlStore(tmp_path), Policy(disabled_detectors=["IPV4"]), clock=lambda: FIXED)
    rec = lg.log("server 10.0.0.5 and a@b.io")
    assert rec["prompt"] == "server 10.0.0.5 and [EMAIL]"


def test_metadata_and_errors_redacted(tmp_path):
    lg = LLMLogger(JsonlStore(tmp_path), clock=lambda: FIXED)
    rec = lg.log("q", None, error="401 for token ghp_abcdefghijklmnopqrstuvwxyz12",
                 metadata={"user": "a@b.io", "n": 3})
    assert rec["error"] == "401 for token [GITHUB_TOKEN]"
    assert rec["metadata"] == {"user": "[EMAIL]", "n": 3}


def test_wrap_decorator_logs_success_and_failure(tmp_path):
    lg = LLMLogger(JsonlStore(tmp_path), clock=lambda: FIXED)

    @lg.wrap(model="fake")
    def ask(prompt):
        if "boom" in prompt:
            raise RuntimeError("upstream failed for a@b.io")
        return "ok " + prompt

    assert ask("hi a@b.io") == "ok hi a@b.io"
    with pytest.raises(RuntimeError):
        ask("boom")
    recs = list(lg.store.read())
    assert [r["response"] for r in recs] == ["ok hi [EMAIL]", None]
    assert recs[1]["error"] == "RuntimeError: upstream failed for [EMAIL]"
    assert all(r["model"] == "fake" and r["latency_ms"] >= 0 for r in recs)


def test_purge_respects_retention(tmp_path):
    store = JsonlStore(tmp_path)
    for d in ("2026-12-01", "2026-12-10", "2026-12-19"):
        store.append({"ts": f"{d}T08:00:00+00:00", "x": 1})
    (tmp_path / "notes.txt").write_text("keep me")
    assert [p.name for p in store.purge(10, today=date(2026, 12, 20), dry_run=True)] == ["llm-2026-12-01.jsonl"]
    assert len(store.files()) == 3
    store.purge(10, today=date(2026, 12, 20))
    assert [d.isoformat() for d, _ in store.files()] == ["2026-12-10", "2026-12-19"]
    assert (tmp_path / "notes.txt").exists()


def test_policy_validation_and_file(tmp_path):
    with pytest.raises(ValueError):
        Policy(sample_rate=1.5)
    with pytest.raises(ValueError):
        Policy(retention_days=0)
    p = tmp_path / "p.json"
    p.write_text(json.dumps({"sample_rate": 0.2, "retention_days": 14}))
    assert Policy.from_file(p).retention_days == 14
    p.write_text(json.dumps({"sampel_rate": 0.2}))
    with pytest.raises(ValueError):
        Policy.from_file(p)


def test_cli_scan_exit_codes(tmp_path, capsys):
    leaky = tmp_path / "old.log"
    leaky.write_text("ok line\nuser a@b.io paid with 4111 1111 1111 1111\n")
    clean = tmp_path / "clean.jsonl"
    clean.write_text('{"prompt": "I am [EMAIL]"}\n')
    assert main(["scan", str(clean)]) == 0
    assert main(["scan", str(leaky), "--format", "json"]) == 1
    out = json.loads(capsys.readouterr().out.split("0 finding(s)\n", 1)[-1])
    assert out["counts"] == {"CARD": 1, "EMAIL": 1}
    assert out["findings"][0]["line"] == 2
    assert main(["scan", str(tmp_path / "missing.log")]) == 2


def test_cli_purge_and_stats(tmp_path, capsys):
    lg = LLMLogger(JsonlStore(tmp_path), clock=lambda: FIXED)
    lg.log("a@b.io", "x", model="m1")
    lg.log("q", None, model="m1", error="boom")
    assert main(["stats", str(tmp_path)]) == 0
    stats = json.loads(capsys.readouterr().out)
    assert stats == {"records": 2, "errors": 1, "models": {"m1": 2}, "redactions": {"EMAIL": 1}}
    assert main(["purge", str(tmp_path), "--days", "30", "--dry-run"]) == 0
    assert "0 file(s) would remove" in capsys.readouterr().out
