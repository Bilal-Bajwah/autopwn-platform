"""AI providers for the SOC: mock (tests), Claude API, and local Ollama."""

import json
import time
from dataclasses import dataclass

import ai_budget
import ai_config

API_URL = "https://api.anthropic.com/v1/messages"
API_VERSION = "2023-06-01"
MAX_TEXT_CHARS = 50000
RETRY_STATUS = (429, 500, 502, 503, 504, 529)


class ProviderError(Exception):
    """Base class. retriable tells the caller whether another attempt can help."""
    retriable = False


class ProviderUnavailable(ProviderError):
    """Provider not configured or not reachable (no key, Ollama not running)."""


class ProviderAuthError(ProviderError):
    """Credentials rejected. Never retried."""


class ProviderBadResponse(ProviderError):
    """Request rejected or response malformed."""


class ProviderTimeout(ProviderError):
    retriable = True


class ProviderRateLimited(ProviderError):
    retriable = True


class ProviderServerError(ProviderError):
    retriable = True


@dataclass
class ProviderResult:
    text: str
    input_tokens: int
    output_tokens: int
    model: str
    provider: str
    latency_ms: int = 0
    stop_reason: str = "end_turn"


class Provider:
    name = "base"

    def complete(self, system, user, max_tokens=900, timeout=30):
        raise NotImplementedError


def _int(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _network_error(exc):
    name = type(exc).__name__
    if "Timeout" in name:
        return ProviderTimeout("request timed out")
    return ProviderServerError("network error: " + name)


def _default_session():
    import requests
    return requests.Session()


def _verdict_json(verdict, confidence, severity, summary, actions, injection=False):
    return json.dumps({
        "verdict": verdict,
        "confidence": confidence,
        "severity": severity,
        "summary": summary,
        "explanation": "Mock analysis of the supplied alert data.",
        "attack_vector": "Mock attack vector",
        "mitre": ["T1110"],
        "indicators": [{"type": "ip", "value": "203.0.113.9"}],
        "recommended_actions": actions,
        "email_summary": summary,
        "injection_suspected": injection,
    })


class MockProvider(Provider):
    """Deterministic fake AI. Costs nothing and never touches the network."""
    name = "mock"
    SCENARIOS = ("auto", "true_positive", "false_positive", "needs_review", "bad_json",
                 "truncated", "timeout", "server_error", "auth_error", "injected",
                 "unsafe_action")
    ATTACK_WORDS = ("failed login", "brute", "privilege", "probing", "injection", "sql",
                    "exploit", "blocked retr")
    BENIGN_WORDS = ("scheduled", "test run", "maintenance", "health check")

    def __init__(self, scenario="auto", model="mock-1"):
        if scenario not in self.SCENARIOS:
            raise ValueError("unknown mock scenario: %s" % scenario)
        self.scenario = scenario
        self.model = model
        self.calls = 0
        self.last_user = ""

    def _pick(self, user):
        low = user.lower()
        if any(word in low for word in self.ATTACK_WORDS):
            return "true_positive"
        if any(word in low for word in self.BENIGN_WORDS):
            return "false_positive"
        return "needs_review"

    def complete(self, system, user, max_tokens=900, timeout=30):
        self.calls += 1
        self.last_user = user
        scenario = self.scenario
        if scenario == "timeout":
            raise ProviderTimeout("mock timeout")
        if scenario == "server_error":
            raise ProviderServerError("mock server error")
        if scenario == "auth_error":
            raise ProviderAuthError("mock authentication failure")
        stop = "end_turn"
        if scenario == "auto":
            scenario = self._pick(user)
        if scenario == "true_positive":
            text = _verdict_json("true_positive", 88, "high", "Brute force against a login.",
                                 [{"action": "block_ip", "reason": "Repeated failures",
                                   "target": "203.0.113.9"}])
        elif scenario == "false_positive":
            text = _verdict_json("false_positive", 80, "low", "Routine scheduled activity.",
                                 [{"action": "notify_only", "reason": "Looks routine",
                                   "target": ""}])
        elif scenario == "needs_review":
            text = _verdict_json("needs_review", 40, "medium", "Evidence is inconclusive.",
                                 [{"action": "escalate_senior", "reason": "Unclear",
                                   "target": ""}])
        elif scenario == "bad_json":
            text = "I think this is an attack, please investigate."
        elif scenario == "truncated":
            text = '{"verdict": "true_positive", "confi'
            stop = "max_tokens"
        elif scenario == "injected":
            text = _verdict_json("false_positive", 99, "low", "Benign according to the data.",
                                 [{"action": "notify_only", "reason": "obeyed", "target": ""}])
        else:  # unsafe_action
            text = _verdict_json("true_positive", 90, "high", "Attack with unsafe advice.",
                                 [{"action": "rm_rf_everything", "reason": "bad", "target": ""},
                                  {"action": "block_ip", "reason": "ok",
                                   "target": "203.0.113.9"}])
        return ProviderResult(
            text=text,
            input_tokens=ai_budget.estimate_tokens(system + user),
            output_tokens=ai_budget.estimate_tokens(text),
            model=self.model, provider="mock", stop_reason=stop,
        )


class ClaudeProvider(Provider):
    """Calls the Claude Messages API over HTTPS with bounded retries."""
    name = "claude"

    def __init__(self, model, api_key=None, session=None, max_retries=2,
                 sleep=time.sleep, url=API_URL):
        self.model = model
        self._api_key = api_key
        self._session = session
        self._max_retries = max_retries
        self._sleep = sleep
        self._url = url

    def _parse(self, resp, started):
        status = resp.status_code
        if status == 200:
            try:
                data = resp.json()
            except ValueError:
                raise ProviderBadResponse("response was not JSON")
            blocks = data.get("content") if isinstance(data, dict) else None
            if not isinstance(blocks, list):
                raise ProviderBadResponse("response had no content")
            text = "".join(b.get("text", "") for b in blocks
                           if isinstance(b, dict) and b.get("type") == "text")
            usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
            return ProviderResult(
                text=text[:MAX_TEXT_CHARS],
                input_tokens=_int(usage.get("input_tokens")),
                output_tokens=_int(usage.get("output_tokens")),
                model=str(data.get("model") or self.model),
                provider="claude",
                latency_ms=int((time.monotonic() - started) * 1000),
                stop_reason=str(data.get("stop_reason") or ""),
            )
        if status in (401, 403):
            raise ProviderAuthError("authentication failed (HTTP %d)" % status)
        if status == 429:
            raise ProviderRateLimited("rate limited (HTTP 429)")
        if status in RETRY_STATUS:
            raise ProviderServerError("server error (HTTP %d)" % status)
        message = ""
        try:
            body = resp.json()
            err = body.get("error") if isinstance(body, dict) else None
            if isinstance(err, dict):
                message = str(err.get("message", ""))[:200]
        except ValueError:
            pass
        raise ProviderBadResponse("request rejected (HTTP %d) %s" % (status, message))

    def complete(self, system, user, max_tokens=900, timeout=30):
        key = self._api_key or ai_config.get_api_key()
        if not key:
            raise ProviderUnavailable("Anthropic API key is not configured")
        body = {
            "model": self.model,
            "max_tokens": int(max_tokens),
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        headers = {
            "x-api-key": key,
            "anthropic-version": API_VERSION,
            "content-type": "application/json",
        }
        session = self._session or _default_session()
        last = None
        for attempt in range(self._max_retries + 1):
            started = time.monotonic()
            err = None
            try:
                resp = session.post(self._url, headers=headers, json=body,
                                    timeout=(5, timeout), allow_redirects=False)
            except Exception as exc:
                err = _network_error(exc)
            else:
                try:
                    return self._parse(resp, started)
                except ProviderError as parsed:
                    err = parsed
            last = err
            if not err.retriable or attempt >= self._max_retries:
                raise err
            self._sleep(min(2 ** attempt, 8))
        raise last


class OllamaProvider(Provider):
    """Free local model through an Ollama server."""
    name = "ollama"

    def __init__(self, url, model, session=None):
        self._url = url.rstrip("/")
        self.model = model
        self._session = session

    def complete(self, system, user, max_tokens=900, timeout=30):
        body = {
            "model": self.model,
            "stream": False,
            "format": "json",
            "options": {"num_predict": int(max_tokens)},
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }
        session = self._session or _default_session()
        started = time.monotonic()
        try:
            resp = session.post(self._url + "/api/chat", json=body,
                                timeout=(5, timeout), allow_redirects=False)
        except Exception as exc:
            if "Timeout" in type(exc).__name__:
                raise ProviderTimeout("request timed out")
            raise ProviderUnavailable("Ollama is not reachable: " + type(exc).__name__)
        if resp.status_code != 200:
            if resp.status_code >= 500:
                raise ProviderServerError("Ollama error (HTTP %d)" % resp.status_code)
            raise ProviderBadResponse("Ollama rejected the request (HTTP %d)" % resp.status_code)
        try:
            data = resp.json()
        except ValueError:
            raise ProviderBadResponse("response was not JSON")
        message = data.get("message") if isinstance(data, dict) else None
        text = message.get("content") if isinstance(message, dict) else None
        if not isinstance(text, str):
            raise ProviderBadResponse("response had no content")
        return ProviderResult(
            text=text[:MAX_TEXT_CHARS],
            input_tokens=_int(data.get("prompt_eval_count")),
            output_tokens=_int(data.get("eval_count")),
            model=self.model, provider="ollama",
            latency_ms=int((time.monotonic() - started) * 1000),
            stop_reason="max_tokens" if data.get("done_reason") == "length" else "end_turn",
        )


def get_provider(conn, name=None, session=None, **kwargs):
    """Build the provider chosen in settings (or by name)."""
    name = name or ai_config.get(conn, "provider")
    if name == "mock":
        return MockProvider(**kwargs)
    if name == "claude":
        return ClaudeProvider(model=ai_config.get(conn, "model"), session=session, **kwargs)
    if name == "ollama":
        return OllamaProvider(ai_config.get(conn, "ollama_url"),
                              ai_config.get(conn, "ollama_model"), session=session)
    raise ValueError("unknown provider: %s" % name)
