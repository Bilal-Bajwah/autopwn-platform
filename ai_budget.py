"""Token and dollar ledger, daily cap and rate limiting for the AI SOC."""

import math

import ai_config


def estimate_tokens(text):
    """Cheap, conservative estimate: about three characters per token."""
    return max(1, int(math.ceil(len(text or "") / 3.0)))


def cost_usd(conn, provider, input_tokens, output_tokens):
    """Only the paid provider costs money; mock and ollama are free."""
    if provider != "claude":
        return 0.0
    price_in = ai_config.get_float(conn, "price_input_per_mtok")
    price_out = ai_config.get_float(conn, "price_output_per_mtok")
    return round(input_tokens / 1e6 * price_in + output_tokens / 1e6 * price_out, 6)


def spent_today(conn):
    row = conn.execute(
        "SELECT COALESCE(SUM(cost_usd), 0) FROM ai_usage WHERE date(ts) = date('now')"
    ).fetchone()
    return float(row[0])


def calls_last_hour(conn):
    row = conn.execute(
        "SELECT COUNT(*) FROM ai_usage "
        "WHERE ts >= datetime('now', '-1 hour') AND status != 'blocked'"
    ).fetchone()
    return int(row[0])


def check_allowed(conn, est_input_tokens, est_output_tokens, provider="claude"):
    """Return (allowed, reason). Reason is empty when allowed."""
    if calls_last_hour(conn) >= ai_config.get_int(conn, "max_calls_per_hour"):
        return False, "hourly call limit reached"
    estimate = cost_usd(conn, provider, est_input_tokens, est_output_tokens)
    cap = ai_config.get_float(conn, "daily_budget_usd")
    if estimate > 0 and spent_today(conn) + estimate > cap:
        return False, "daily budget would be exceeded"
    return True, ""


def record_usage(conn, provider, model, alert_id, input_tokens, output_tokens,
                 status, latency_ms=0):
    """Store one call. Status: ok, error, invalid or blocked. Returns the cost."""
    cost = cost_usd(conn, provider, input_tokens, output_tokens)
    conn.execute(
        "INSERT INTO ai_usage (provider, model, alert_id, input_tokens, output_tokens, "
        "cost_usd, status, latency_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (provider, model, alert_id, int(input_tokens), int(output_tokens), cost,
         status, int(latency_ms)),
    )
    conn.commit()
    return cost


def record_blocked(conn, provider, model, alert_id, reason):
    """Log a refused call (budget or rate limit); it costs nothing."""
    record_usage(conn, provider, model, alert_id, 0, 0, "blocked")
    return reason


def meter(conn):
    """Numbers for the dashboard budget meter."""
    cap = ai_config.get_float(conn, "daily_budget_usd")
    spent = spent_today(conn)
    row = conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0) "
        "FROM ai_usage WHERE date(ts) = date('now') AND status != 'blocked'"
    ).fetchone()
    return {
        "spent_usd": round(spent, 6),
        "cap_usd": cap,
        "remaining_usd": round(max(cap - spent, 0.0), 6),
        "percent_used": round(spent / cap * 100, 1) if cap > 0 else 100.0,
        "calls_today": int(row[0]),
        "input_tokens": int(row[1]),
        "output_tokens": int(row[2]),
    }
