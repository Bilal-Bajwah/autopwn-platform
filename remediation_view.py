"""Presentation helpers for remediation guidance.

Pure functions that attach remediation guidance to scanner findings, render
it as text or escaped HTML, and build a prioritised remediation roadmap.
Nothing here touches the database or the network.
"""
import html
import re

import remediation_kb as kb

_PRIORITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_EFFORT_RANK = {"low": 0, "medium": 1, "high": 2}
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_ENTRY_LABEL = {id(v): k for k, v in kb.REMEDIATION_KB.items()}
NO_GUIDANCE = "No remediation guidance available for this finding type."


def _label(ftype):
    base = re.sub(r"\s*\(.*\)\s*$", "", str(ftype or "")).strip()
    return base or "Unknown"


def enrich_finding(finding):
    """Return a copy of a finding with remediation guidance attached."""
    out = dict(finding or {})
    entry = kb.get_remediation(out.get("type"))
    out["remediation_available"] = entry is not None
    out["remediation"] = entry
    return out


def enrich_findings(findings):
    return [enrich_finding(f) for f in (findings or [])]


def render_text(entry):
    """Plain-text rendering (for CSV cells, logs, PDF text blocks)."""
    if not entry:
        return NO_GUIDANCE
    lines = [f"Summary: {entry['summary']}", f"Impact: {entry['impact']}", "Steps:"]
    lines += [f"  {i}. {s}" for i, s in enumerate(entry["steps"], 1)]
    lines.append(f"Verify: {entry['verify']}")
    lines.append(f"Effort: {entry['effort']} | Priority: {entry['priority']}")
    lines.append("References: " + ", ".join(entry["references"]))
    return "\n".join(lines)


def render_html(entry):
    """HTML rendering; every value is escaped before insertion."""
    if not entry:
        return f"<p>{html.escape(NO_GUIDANCE)}</p>"
    e = html.escape
    parts = [
        f"<p><strong>Summary:</strong> {e(entry['summary'])}</p>",
        f"<p><strong>Impact:</strong> {e(entry['impact'])}</p>",
        "<p><strong>Steps:</strong></p><ol>"
        + "".join(f"<li>{e(s)}</li>" for s in entry["steps"]) + "</ol>",
    ]
    for lang, code in entry["snippets"].items():
        parts.append(f"<p><em>{e(lang)}</em></p><pre><code>{e(code)}</code></pre>")
    parts.append(f"<p><strong>Verify:</strong> {e(entry['verify'])}</p>")
    parts.append(f"<p><strong>Effort:</strong> {e(entry['effort'])} &middot; "
                 f"<strong>Priority:</strong> {e(entry['priority'])}</p>")
    parts.append("<p><strong>References:</strong> " + e(", ".join(entry["references"])) + "</p>")
    return "\n".join(parts)


def build_roadmap(findings):
    """Group findings that share one fix and order them for action.

    Order: priority (critical first), then effort (cheapest first, so quick
    wins surface), then number of affected findings, then label.
    """
    groups = {}
    for f in findings or []:
        entry = kb.get_remediation(f.get("type"))
        key = ("kb", id(entry)) if entry is not None else ("none", _label(f.get("type")))
        label = _ENTRY_LABEL.get(id(entry)) if entry is not None else _label(f.get("type"))
        g = groups.setdefault(key, {"label": label, "entry": entry, "count": 0,
                                    "types": set(), "worst": "info"})
        g["count"] += 1
        g["types"].add(str(f.get("type")))
        sev = str(f.get("severity") or "info").lower()
        if _SEV_RANK.get(sev, 4) < _SEV_RANK.get(g["worst"], 4):
            g["worst"] = sev
    rows = []
    for g in groups.values():
        e = g["entry"]
        if e:
            priority, effort = e["priority"], e["effort"]
        else:
            priority = g["worst"] if g["worst"] in _PRIORITY_RANK else "low"
            effort = "medium"
        rows.append({
            "label": g["label"],
            "finding_count": g["count"],
            "finding_types": sorted(g["types"]),
            "priority": priority,
            "effort": effort,
            "quick_win": effort == "low" and priority in ("critical", "high"),
            "has_remediation": e is not None,
            "summary": e["summary"] if e else NO_GUIDANCE,
            "steps": list(e["steps"]) if e else [],
        })
    rows.sort(key=lambda r: (_PRIORITY_RANK[r["priority"]], _EFFORT_RANK[r["effort"]],
                             -r["finding_count"], r["label"]))
    for i, r in enumerate(rows, 1):
        r["order"] = i
    return rows
