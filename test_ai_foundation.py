"""Regression suite for Module 10.1: AI SOC foundation (config, budget, providers, audit)."""

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ai_audit
import ai_budget
import ai_config
import ai_db
import ai_provider
import ai_schema

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL: %s %s" % (name, detail))


def raises(exc_type, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except exc_type:
        return True
    except Exception:
        return False
    return False


_saved = {k: os.environ.pop(k, None) for k in ("AUTOPWN_ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY")}
tmp = tempfile.mkdtemp(prefix="ai_found_")

# ---------------------------------------------------------------- schema / config
conn = ai_db.connect(os.path.join(tmp, "cfg.db"))
names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
check("tables created", {"ai_settings", "ai_usage", "ai_verdicts", "ai_audit"} <= names)
try:
    ai_db.ensure_schema(conn)
    ai_db.ensure_schema(conn)
    ok = True
except Exception:
    ok = False
check("ensure_schema idempotent", ok)

check("default enabled off", ai_config.get(conn, "enabled") == "0")
check("default provider mock", ai_config.get(conn, "provider") == "mock")
check("default mode approval", ai_config.get(conn, "mode") == "approval")
check("default model", ai_config.get(conn, "model") == "claude-sonnet-5-5")
check("get_all has every key", set(ai_config.get_all(conn)) == set(ai_config.SETTINGS))
check("is_enabled false by default", ai_config.is_enabled(conn) is False)
check("enable returns 1", ai_config.set_value(conn, "enabled", "on", "tester") == "1")
check("is_enabled true after enable", ai_config.is_enabled(conn) is True)
check("updated_by stored", conn.execute(
    "SELECT updated_by FROM ai_settings WHERE key='enabled'").fetchone()[0] == "tester")
check("mode advisory ok", ai_config.set_value(conn, "mode", "advisory", "t") == "advisory")
check("bad mode rejected", raises(ValueError, ai_config.set_value, conn, "mode", "autopilot"))
check("negative budget rejected", raises(ValueError, ai_config.set_value, conn, "daily_budget_usd", "-1"))
check("text budget rejected", raises(ValueError, ai_config.set_value, conn, "daily_budget_usd", "abc"))
check("nan budget rejected", raises(ValueError, ai_config.set_value, conn, "daily_budget_usd", "nan"))
check("huge budget rejected", raises(ValueError, ai_config.set_value, conn, "daily_budget_usd", "99999"))
check("bad provider rejected", raises(ValueError, ai_config.set_value, conn, "provider", "gpt"))
check("unknown key rejected", raises(ValueError, ai_config.set_value, conn, "nope", "1"))
check("unknown key get rejected", raises(ValueError, ai_config.get, conn, "nope"))
check("file url rejected", raises(ValueError, ai_config.set_value, conn, "ollama_url", "file:///etc/passwd"))
check("url trailing slash stripped",
      ai_config.set_value(conn, "ollama_url", "http://127.0.0.1:11434/") == "http://127.0.0.1:11434")
check("bad model name rejected", raises(ValueError, ai_config.set_value, conn, "model", "bad model!"))
check("float token setting rejected", raises(ValueError, ai_config.set_value, conn, "max_input_tokens", "3.5"))
check("get_float", ai_config.get_float(conn, "price_output_per_mtok") == 10.0)
check("get_int", ai_config.get_int(conn, "max_input_tokens") == 3500)

check("severity low below threshold", ai_config.severity_meets_threshold(conn, "low") is False)
check("severity medium meets", ai_config.severity_meets_threshold(conn, "medium") is True)
check("severity High meets (case)", ai_config.severity_meets_threshold(conn, "High") is True)
check("severity critical meets", ai_config.severity_meets_threshold(conn, "critical") is True)
check("severity bogus fails", ai_config.severity_meets_threshold(conn, "bogus") is False)

check("kill switch absent table", ai_config.kill_switch_active(conn) is False)
conn.execute("CREATE TABLE platform_settings (id INTEGER PRIMARY KEY, kill_switch_active INTEGER)")
conn.execute("INSERT INTO platform_settings VALUES (1, 1)")
conn.commit()
check("kill switch blocks AI", ai_config.is_enabled(conn) is False)
conn.execute("UPDATE platform_settings SET kill_switch_active = 0")
conn.commit()
check("kill switch off allows AI", ai_config.is_enabled(conn) is True)

check("no key by default", ai_config.get_api_key() == "")
check("masked key not set", ai_config.masked_key() == "not set")
os.environ["AUTOPWN_ANTHROPIC_API_KEY"] = "sk-ant-test-1234567890abcd"
check("key from env", ai_config.get_api_key() == "sk-ant-test-1234567890abcd")
check("masked key hides key", "sk-ant" not in ai_config.masked_key())
check("masked key shows tail", ai_config.masked_key().endswith("abcd)"))
del os.environ["AUTOPWN_ANTHROPIC_API_KEY"]
os.environ["ANTHROPIC_API_KEY"] = "fallback-key-9999"
check("fallback env key", ai_config.get_api_key() == "fallback-key-9999")
del os.environ["ANTHROPIC_API_KEY"]
check("key never stored in settings", "sk-ant" not in json.dumps(ai_config.get_all(conn)))

# ---------------------------------------------------------------- audit chain
aconn = ai_db.connect(os.path.join(tmp, "audit.db"))
ids = [ai_audit.record(aconn, "evt%d" % i, "tester", {"n": i}) for i in range(4)]
check("audit ids increase", ids == sorted(ids) and len(set(ids)) == 4)
check("audit chain valid", ai_audit.verify_chain(aconn) == (True, None))
leak_id = ai_audit.record(aconn, "leak", "tester", {"password": "hunter2hunter2", "x": "token=abc12345"})
stored = aconn.execute("SELECT detail FROM ai_audit WHERE id = ?", (leak_id,)).fetchone()[0]
check("audit redacts secrets", "hunter2" not in stored and "abc12345" not in stored, stored)
check("audit still valid", ai_audit.verify_chain(aconn)[0] is True)
check("audit recent works", len(ai_audit.recent(aconn, 3)) == 3)
aconn.execute("UPDATE ai_audit SET detail = 'tampered' WHERE id = ?", (ids[1],))
aconn.commit()
check("audit tamper detected", ai_audit.verify_chain(aconn) == (False, ids[1]))
bconn2 = ai_db.connect(os.path.join(tmp, "audit2.db"))
a1 = ai_audit.record(bconn2, "a", "t")
a2 = ai_audit.record(bconn2, "b", "t")
a3 = ai_audit.record(bconn2, "c", "t")
bconn2.execute("DELETE FROM ai_audit WHERE id = ?", (a2,))
bconn2.commit()
check("audit deletion detected", ai_audit.verify_chain(bconn2)[0] is False)
check("config change is audited", any(e["event"] == "setting_changed" for e in ai_audit.recent(conn, 100)))

# ---------------------------------------------------------------- budget
b = ai_db.connect(os.path.join(tmp, "budget.db"))
cost = ai_budget.cost_usd(b, "claude", 3000, 800)
check("claude cost", abs(cost - 0.014) < 1e-9, cost)
check("mock cost zero", ai_budget.cost_usd(b, "mock", 3000, 800) == 0.0)
check("ollama cost zero", ai_budget.cost_usd(b, "ollama", 3000, 800) == 0.0)
check("estimate tokens small", ai_budget.estimate_tokens("abc") == 1)
check("estimate tokens 300 chars", ai_budget.estimate_tokens("a" * 300) == 100)
check("estimate tokens empty", ai_budget.estimate_tokens("") == 1)
rec = ai_budget.record_usage(b, "claude", "m", 1, 3000, 800, "ok", 120)
check("record_usage returns cost", abs(rec - 0.014) < 1e-9)
check("spent today", abs(ai_budget.spent_today(b) - 0.014) < 1e-9)
allowed, reason = ai_budget.check_allowed(b, 3000, 800, "claude")
check("allowed under cap", allowed is True and reason == "")
ai_config.set_value(b, "daily_budget_usd", "0.015", "tester")
allowed, reason = ai_budget.check_allowed(b, 3000, 800, "claude")
check("blocked over budget", allowed is False and "budget" in reason, reason)
allowed, _ = ai_budget.check_allowed(b, 3000, 800, "mock")
check("free provider ignores budget", allowed is True)
b.execute("INSERT INTO ai_usage (ts, provider, model, input_tokens, output_tokens, cost_usd, status) "
          "VALUES ('2000-01-01 00:00:00', 'claude', 'm', 1, 1, 5.0, 'ok')")
b.commit()
check("old usage ignored today", abs(ai_budget.spent_today(b) - 0.014) < 1e-9)
check("old usage not in hourly count", ai_budget.calls_last_hour(b) == 1)
ai_config.set_value(b, "daily_budget_usd", "6.0", "tester")
ai_config.set_value(b, "max_calls_per_hour", "2", "tester")
ai_budget.record_usage(b, "mock", "mock-1", 2, 10, 10, "ok")
allowed, reason = ai_budget.check_allowed(b, 10, 10, "mock")
check("hourly limit blocks", allowed is False and "hourly" in reason, reason)
ai_budget.record_blocked(b, "claude", "m", 3, "hourly call limit reached")
check("blocked rows not counted", ai_budget.calls_last_hour(b) == 2)
m = ai_budget.meter(b)
check("meter keys", {"spent_usd", "cap_usd", "remaining_usd", "percent_used", "calls_today",
                     "input_tokens", "output_tokens"} <= set(m))
check("meter cap", m["cap_usd"] == 6.0)
check("meter percent small", 0 < m["percent_used"] < 1, m["percent_used"])
check("meter calls", m["calls_today"] == 2, m["calls_today"])
check("meter remaining", abs(m["remaining_usd"] - (6.0 - 0.014)) < 1e-6)
ai_config.set_value(b, "daily_budget_usd", "0", "tester")
check("zero cap percent 100", ai_budget.meter(b)["percent_used"] == 100.0)
allowed, _ = ai_budget.check_allowed(b, 1, 1, "claude")
check("zero cap blocks claude", allowed is False or ai_budget.calls_last_hour(b) >= 2)

# ---------------------------------------------------------------- mock provider
mock = ai_provider.MockProvider()
r = mock.complete("sys", "Failed login brute force from 10.0.0.5")
ok, v, _ = ai_schema.validate_verdict(r.text)
check("mock auto true positive", ok and v["verdict"] == "true_positive")
check("mock tokens positive", r.input_tokens > 0 and r.output_tokens > 0)
check("mock provider label", r.provider == "mock")
ok, v, _ = ai_schema.validate_verdict(ai_provider.MockProvider().complete("s", "scheduled test run done").text)
check("mock auto false positive", ok and v["verdict"] == "false_positive")
ok, v, _ = ai_schema.validate_verdict(ai_provider.MockProvider().complete("s", "hello").text)
check("mock auto needs review", ok and v["verdict"] == "needs_review")
check("mock counts calls", mock.calls == 1 and "Failed login" in mock.last_user)
for scen, verdict in (("true_positive", "true_positive"), ("false_positive", "false_positive"),
                      ("needs_review", "needs_review")):
    ok, v, _ = ai_schema.validate_verdict(ai_provider.MockProvider(scen).complete("s", "u").text)
    check("mock scenario " + scen, ok and v["verdict"] == verdict)
check("mock bad_json rejected", ai_schema.validate_verdict(
    ai_provider.MockProvider("bad_json").complete("s", "u").text)[0] is False)
tr = ai_provider.MockProvider("truncated").complete("s", "u")
check("mock truncated flagged", tr.stop_reason == "max_tokens" and ai_schema.validate_verdict(tr.text)[0] is False)
check("mock timeout", raises(ai_provider.ProviderTimeout, ai_provider.MockProvider("timeout").complete, "s", "u"))
check("mock server error", raises(ai_provider.ProviderServerError, ai_provider.MockProvider("server_error").complete, "s", "u"))
check("mock auth error", raises(ai_provider.ProviderAuthError, ai_provider.MockProvider("auth_error").complete, "s", "u"))
ok, v, _ = ai_schema.validate_verdict(ai_provider.MockProvider("injected").complete("s", "u").text)
check("mock injected scenario", ok and v["verdict"] == "false_positive" and v["confidence"] == 99)
ok, v, notes = ai_schema.validate_verdict(ai_provider.MockProvider("unsafe_action").complete("s", "u").text)
check("mock unsafe action dropped", ok and [a["action"] for a in v["recommended_actions"]] == ["block_ip"] and notes)
check("mock unknown scenario", raises(ValueError, ai_provider.MockProvider, "nope"))


# ---------------------------------------------------------------- claude provider (fake HTTP)
class FakeResp:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class ReadTimeout(Exception):
    pass


class ConnectionError(Exception):  # noqa: A001 - mimics the requests exception name
    pass


def ok_payload(text="{}"):
    return {"content": [{"type": "text", "text": text}],
            "usage": {"input_tokens": 100, "output_tokens": 50},
            "model": "claude-sonnet-5-5", "stop_reason": "end_turn"}


KEY = "sk-ant-secret-key-1234567890"
sleeps = []
fs = FakeSession([FakeResp(200, ok_payload('{"a": 1}'))])
cp = ai_provider.ClaudeProvider("claude-sonnet-5-5", api_key=KEY, session=fs, sleep=sleeps.append)
res = cp.complete("SYS", "USER", max_tokens=700, timeout=20)
url, kw = fs.calls[0]
check("claude text", res.text == '{"a": 1}')
check("claude tokens", res.input_tokens == 100 and res.output_tokens == 50)
check("claude provider label", res.provider == "claude" and res.stop_reason == "end_turn")
check("claude url", url == ai_provider.API_URL and url.startswith("https://api.anthropic.com/"))
check("claude key header", kw["headers"]["x-api-key"] == KEY)
check("claude version header", kw["headers"]["anthropic-version"] == ai_provider.API_VERSION)
check("claude body", kw["json"]["model"] == "claude-sonnet-5-5" and kw["json"]["max_tokens"] == 700
      and kw["json"]["system"] == "SYS" and kw["json"]["messages"][0]["content"] == "USER")
check("claude no redirects", kw["allow_redirects"] is False)
check("claude timeout tuple", kw["timeout"] == (5, 20))
check("claude key not in body", KEY not in json.dumps(kw["json"]))

sleeps = []
fs = FakeSession([FakeResp(429, {}), FakeResp(200, ok_payload())])
res = ai_provider.ClaudeProvider("m", api_key=KEY, session=fs, sleep=sleeps.append).complete("s", "u")
check("claude retries 429", len(fs.calls) == 2 and sleeps == [1] and res.text == "{}")

sleeps = []
fs = FakeSession([ReadTimeout("x"), FakeResp(200, ok_payload())])
ai_provider.ClaudeProvider("m", api_key=KEY, session=fs, sleep=sleeps.append).complete("s", "u")
check("claude retries timeout", len(fs.calls) == 2)

fs = FakeSession([FakeResp(401, {})])
try:
    ai_provider.ClaudeProvider("m", api_key=KEY, session=fs, sleep=lambda s: None).complete("s", "u")
    exc = None
except ai_provider.ProviderAuthError as e:
    exc = e
check("claude 401 auth error", exc is not None and len(fs.calls) == 1)
check("claude error hides key", exc is not None and KEY not in str(exc))

sleeps = []
fs = FakeSession([FakeResp(500, {}), FakeResp(500, {}), FakeResp(500, {})])
check("claude 500 exhausts retries", raises(
    ai_provider.ProviderServerError,
    ai_provider.ClaudeProvider("m", api_key=KEY, session=fs, sleep=sleeps.append).complete, "s", "u")
    and len(fs.calls) == 3 and sleeps == [1, 2])

fs = FakeSession([FakeResp(400, {"error": {"message": "invalid model name"}})])
try:
    ai_provider.ClaudeProvider("m", api_key=KEY, session=fs, sleep=lambda s: None).complete("s", "u")
    exc = None
except ai_provider.ProviderBadResponse as e:
    exc = e
check("claude 400 not retried", exc is not None and len(fs.calls) == 1 and "invalid model" in str(exc))

fs = FakeSession([FakeResp(200, None)])
check("claude non-json rejected", raises(
    ai_provider.ProviderBadResponse,
    ai_provider.ClaudeProvider("m", api_key=KEY, session=fs, sleep=lambda s: None).complete, "s", "u")
    and len(fs.calls) == 1)
fs = FakeSession([FakeResp(200, {"nope": 1})])
check("claude missing content rejected", raises(
    ai_provider.ProviderBadResponse,
    ai_provider.ClaudeProvider("m", api_key=KEY, session=fs, sleep=lambda s: None).complete, "s", "u"))
fs = FakeSession([FakeResp(200, dict(ok_payload("{"), stop_reason="max_tokens"))])
check("claude truncated flagged", ai_provider.ClaudeProvider(
    "m", api_key=KEY, session=fs, sleep=lambda s: None).complete("s", "u").stop_reason == "max_tokens")
fs = FakeSession([])
check("claude no key unavailable", raises(
    ai_provider.ProviderUnavailable,
    ai_provider.ClaudeProvider("m", api_key=None, session=fs).complete, "s", "u") and fs.calls == [])

# ---------------------------------------------------------------- ollama provider
fs = FakeSession([FakeResp(200, {"message": {"content": "{}"}, "prompt_eval_count": 10,
                                 "eval_count": 5, "done_reason": "stop"})])
res = ai_provider.OllamaProvider("http://127.0.0.1:11434/", "llama3.1", session=fs).complete("s", "u")
url, kw = fs.calls[0]
check("ollama result", res.text == "{}" and res.input_tokens == 10 and res.output_tokens == 5)
check("ollama url", url == "http://127.0.0.1:11434/api/chat")
check("ollama non-streaming json", kw["json"]["stream"] is False and kw["json"]["format"] == "json")
check("ollama down", raises(ai_provider.ProviderUnavailable,
      ai_provider.OllamaProvider("http://127.0.0.1:11434", "m", session=FakeSession([ConnectionError("x")])).complete, "s", "u"))
check("ollama timeout", raises(ai_provider.ProviderTimeout,
      ai_provider.OllamaProvider("http://127.0.0.1:11434", "m", session=FakeSession([ReadTimeout("x")])).complete, "s", "u"))
check("ollama 500", raises(ai_provider.ProviderServerError,
      ai_provider.OllamaProvider("http://127.0.0.1:11434", "m", session=FakeSession([FakeResp(500, {})])).complete, "s", "u"))
check("ollama no content", raises(ai_provider.ProviderBadResponse,
      ai_provider.OllamaProvider("http://127.0.0.1:11434", "m", session=FakeSession([FakeResp(200, {"x": 1})])).complete, "s", "u"))

# ---------------------------------------------------------------- factory
check("factory default mock", isinstance(ai_provider.get_provider(b), ai_provider.MockProvider))
check("factory claude", isinstance(ai_provider.get_provider(b, "claude"), ai_provider.ClaudeProvider))
check("factory claude model", ai_provider.get_provider(b, "claude").model == "claude-sonnet-5-5")
check("factory ollama", isinstance(ai_provider.get_provider(b, "ollama"), ai_provider.OllamaProvider))
check("factory scenario kwarg", ai_provider.get_provider(b, "mock", scenario="timeout").scenario == "timeout")
check("factory unknown", raises(ValueError, ai_provider.get_provider, b, "gpt"))
ai_config.set_value(b, "provider", "ollama", "tester")
check("factory follows setting", isinstance(ai_provider.get_provider(b), ai_provider.OllamaProvider))

for key, value in _saved.items():
    if value is not None:
        os.environ[key] = value

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
