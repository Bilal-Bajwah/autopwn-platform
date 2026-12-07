"""
report_charts.py - professional, print-safe chart engine for AutoPwn reports.

Contract shared by every chart_* function:
    chart_xxx(data..., output_path, title=...) -> output_path | None
None is returned only when matplotlib is unavailable. Empty input never
raises: a clean "No data available" panel is rendered instead.
Light theme, 200 dpi, value labels on every bar so printed black and white
copies stay readable.
"""
import base64
import math
import os

SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
SEV_COLORS = {
    "Critical": "#7b1113",
    "High": "#d9480f",
    "Medium": "#f59f00",
    "Low": "#1c7ed6",
    "Info": "#868e96",
}
STATUS_ORDER = ["Fixed", "Pending", "Open", "Other"]
STATUS_COLORS = {
    "Fixed": "#2f9e44",
    "Pending": "#f59f00",
    "Open": "#c92a2a",
    "Other": "#868e96",
}
INK = "#212529"
MUTED = "#6c757d"
GRID = "#dee2e6"
DPI = 200


# ---------------------------------------------------------------- helpers
def _plt():
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return None
    plt.rcParams.update({
        "font.size": 9,
        "axes.edgecolor": GRID,
        "axes.labelcolor": INK,
        "xtick.color": INK,
        "ytick.color": INK,
        "axes.spines.top": False,
        "axes.spines.right": False,
    })
    return plt


def normalize_severity(value):
    s = str(value or "").strip().title()
    if s in SEV_ORDER:
        return s
    if s.startswith("Info"):
        return "Info"
    return "Info"


def _merge_counts(counts):
    out = {s: 0 for s in SEV_ORDER}
    for k, v in (counts or {}).items():
        try:
            out[normalize_severity(k)] += int(v)
        except (TypeError, ValueError):
            pass
    return out


def _short(text, n=40):
    s = str(text)
    return s if len(s) <= n else s[: n - 1] + "\u2026"


def _save(plt, fig, path):
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fig.savefig(path, dpi=DPI, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return path


def _title(ax, text):
    if text:
        ax.set_title(text, fontsize=11, fontweight="bold", color=INK, pad=10)


def _empty(plt, path, title, msg="No data available"):
    fig, ax = plt.subplots(figsize=(5, 2.2))
    ax.axis("off")
    ax.text(0.5, 0.5, msg, ha="center", va="center", fontsize=11, color=MUTED,
            transform=ax.transAxes)
    _title(ax, title)
    return _save(plt, fig, path)


def to_data_uri(path):
    """PNG file -> data URI (for a future HTML report)."""
    with open(path, "rb") as fh:
        return "data:image/png;base64," + base64.b64encode(fh.read()).decode("ascii")


# ------------------------------------------------------- risk index helpers
def exposure_index(sev_counts):
    """Saturating 0-100 index from severity counts (fallback when the risk
    engine does not supply a score)."""
    c = _merge_counts(sev_counts)
    raw = 10 * c["Critical"] + 5 * c["High"] + 2 * c["Medium"] + 0.5 * c["Low"]
    return int(round(100 * (1 - math.exp(-raw / 40.0))))


def grade_for_index(score):
    s = float(score)
    if s < 25:
        return "Low"
    if s < 50:
        return "Moderate"
    if s < 75:
        return "High"
    return "Critical"


# ------------------------------------------------------------------ charts
def _fmt_gauge(value):
    """57.5 -> '57.5', 58.0 -> '58' (same figure the report prints)."""
    try:
        v = float(value)
    except (TypeError, ValueError):
        return "0"
    text = f"{v:.1f}"
    return text[:-2] if text.endswith(".0") else text


def chart_gauge(score, output_path, grade=None, title="Overall Risk",
                label="Risk score"):
    plt = _plt()
    if plt is None:
        return None
    from matplotlib.patches import Wedge, Circle
    try:
        s = float(score)
    except (TypeError, ValueError):
        s = 0.0
    s = max(0.0, min(100.0, s))
    fig, ax = plt.subplots(figsize=(4.2, 2.8))
    zones = [(0, 25, "#2f9e44"), (25, 50, "#f2c200"),
             (50, 75, "#f08c00"), (75, 100, "#c92a2a")]
    for lo, hi, col in zones:
        ax.add_patch(Wedge((0, 0), 1.0, 180 - hi * 1.8, 180 - lo * 1.8,
                           width=0.30, facecolor=col, edgecolor="white",
                           linewidth=2))
    ang = math.radians(180 - s * 1.8)
    ax.plot([0, 0.82 * math.cos(ang)], [0, 0.82 * math.sin(ang)],
            color=INK, linewidth=3, solid_capstyle="round")
    ax.add_patch(Circle((0, 0), 0.06, color=INK))
    ax.text(0, -0.22, _fmt_gauge(s), ha="center", va="center", fontsize=24,
            fontweight="bold", color=INK)
    ax.text(0, -0.44, f"{label}: {grade or grade_for_index(s)}", ha="center",
            va="center", fontsize=9, color=MUTED)
    ax.text(-1.0, -0.08, "0", ha="center", fontsize=8, color=MUTED)
    ax.text(1.0, -0.08, "100", ha="center", fontsize=8, color=MUTED)
    ax.set_xlim(-1.2, 1.2)
    ax.set_ylim(-0.62, 1.15)
    ax.set_aspect("equal")
    ax.axis("off")
    _title(ax, title)
    return _save(plt, fig, output_path)


def chart_severity_donut(sev_counts, output_path, title="Severity Distribution"):
    plt = _plt()
    if plt is None:
        return None
    c = _merge_counts(sev_counts)
    total = sum(c.values())
    if total == 0:
        return _empty(plt, output_path, title, "No findings recorded")
    keys = [k for k in SEV_ORDER if c[k] > 0]
    vals = [c[k] for k in keys]
    fig, ax = plt.subplots(figsize=(5.2, 3.0))
    ax.pie(vals, colors=[SEV_COLORS[k] for k in keys], startangle=90,
           counterclock=False,
           wedgeprops=dict(width=0.38, edgecolor="white", linewidth=2))
    ax.text(0, 0.06, str(total), ha="center", va="center", fontsize=22,
            fontweight="bold", color=INK)
    ax.text(0, -0.16, "findings", ha="center", va="center", fontsize=8,
            color=MUTED)
    labels = [f"{k}   {c[k]}  ({round(100.0 * c[k] / total)}%)" for k in keys]
    ax.legend(ax.patches, labels, loc="center left", bbox_to_anchor=(1.0, 0.5),
              frameon=False, fontsize=9)
    ax.set_aspect("equal")
    _title(ax, title)
    return _save(plt, fig, output_path)


def chart_severity_bar(sev_counts, output_path, title="Findings by Severity"):
    plt = _plt()
    if plt is None:
        return None
    c = _merge_counts(sev_counts)
    if sum(c.values()) == 0:
        return _empty(plt, output_path, title, "No findings recorded")
    keys = SEV_ORDER
    vals = [c[k] for k in keys]
    fig, ax = plt.subplots(figsize=(5.4, 3.0))
    bars = ax.bar(keys, vals, color=[SEV_COLORS[k] for k in keys], width=0.6)
    top = max(vals)
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v + top * 0.02, str(v),
                ha="center", va="bottom", fontsize=9, fontweight="bold",
                color=INK)
    ax.set_ylim(0, top * 1.18)
    ax.set_ylabel("Number of findings")
    ax.yaxis.grid(True, color=GRID)
    ax.set_axisbelow(True)
    _title(ax, title)
    return _save(plt, fig, output_path)


def chart_hbar(items, output_path, title="", xlabel="", colors=None,
               xmax=None, value_fmt="{:g}", empty_msg="No data available"):
    """Generic horizontal bar. items = [(label, value), ...], top first."""
    plt = _plt()
    if plt is None:
        return None
    items = [(str(l), float(v)) for l, v in (items or [])]
    if not items or max(v for _, v in items) <= 0:
        return _empty(plt, output_path, title, empty_msg)
    n = len(items)
    fig, ax = plt.subplots(figsize=(6.4, max(2.2, 0.4 * n + 1.1)))
    if isinstance(colors, (list, tuple)):
        cols = list(colors) + ["#1c7ed6"] * n
        cols = cols[:n]
    else:
        cols = [colors or "#1c7ed6"] * n
    ys = list(range(n))
    vals = [v for _, v in items]
    ax.barh(ys, vals, color=cols, height=0.62)
    ax.set_yticks(ys)
    ax.set_yticklabels([_short(l, 38) for l, _ in items])
    ax.invert_yaxis()
    top = xmax if xmax else max(vals) * 1.18
    ax.set_xlim(0, top)
    for y, v in zip(ys, vals):
        ax.text(v + top * 0.01, y, value_fmt.format(v), va="center",
                fontsize=9, fontweight="bold", color=INK)
    if xlabel:
        ax.set_xlabel(xlabel)
    ax.xaxis.grid(True, color=GRID)
    ax.set_axisbelow(True)
    _title(ax, title)
    return _save(plt, fig, output_path)


def chart_remediation_progress(status_counts, output_path,
                               title="Remediation Progress"):
    plt = _plt()
    if plt is None:
        return None
    counts = {k: max(0, int((status_counts or {}).get(k, 0))) for k in STATUS_ORDER}
    total = sum(counts.values())
    if total == 0:
        return _empty(plt, output_path, title, "No findings to remediate")
    pct_fixed = round(100.0 * counts["Fixed"] / total)
    fig, ax = plt.subplots(figsize=(6.5, 1.9))
    left = 0
    for k in STATUS_ORDER:
        v = counts[k]
        if v <= 0:
            continue
        ax.barh(0, v, left=left, color=STATUS_COLORS[k], edgecolor="white",
                height=0.55, label=f"{k} ({v})")
        if v / float(total) >= 0.08:
            ax.text(left + v / 2.0, 0, f"{round(100.0 * v / total)}%",
                    ha="center", va="center", color="white", fontsize=10,
                    fontweight="bold")
        left += v
    ax.set_xlim(0, total)
    ax.set_ylim(-0.6, 0.6)
    ax.axis("off")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, 0.05), ncol=4,
              frameon=False, fontsize=9)
    _title(ax, f"{title} - {pct_fixed}% fixed")
    return _save(plt, fig, output_path)


def chart_before_after(before, after, output_path,
                       title="Risk Before vs After Remediation"):
    plt = _plt()
    if plt is None:
        return None
    b = max(0.0, float(before or 0))
    a = max(0.0, float(after or 0))
    fig, ax = plt.subplots(figsize=(4.2, 3.0))
    bars = ax.bar(["Before", "After"], [b, a], color=["#c92a2a", "#2f9e44"],
                  width=0.5)
    for bar, v in zip(bars, (b, a)):
        ax.text(bar.get_x() + bar.get_width() / 2, v + 2, f"{v:.0f}",
                ha="center", fontsize=11, fontweight="bold", color=INK)
    ax.set_ylim(0, max(100.0, b * 1.15, a * 1.15))
    ax.set_ylabel("Exposure index (0-100)")
    ax.yaxis.grid(True, color=GRID)
    ax.set_axisbelow(True)
    if b > 0 and a < b:
        red = round(100.0 * (b - a) / b)
        ax.text(0.5, max(b, a) * 0.55, f"-{red}%", ha="center", fontsize=16,
                fontweight="bold", color="#2f9e44",
                transform=ax.get_xaxis_transform() if False else ax.transData)
    _title(ax, title)
    return _save(plt, fig, output_path)


def chart_trend(points, output_path, title="Risk Trend Across Scans",
                ylabel="Exposure index (0-100)"):
    """points = [(label, value), ...] oldest first."""
    plt = _plt()
    if plt is None:
        return None
    pts = [(str(l), float(v)) for l, v in (points or [])]
    if len(pts) < 2:
        return _empty(plt, output_path, title,
                      "Trend needs at least 2 scans of the same target")
    fig, ax = plt.subplots(figsize=(6.0, 3.0))
    xs = list(range(len(pts)))
    ys = [v for _, v in pts]
    ax.plot(xs, ys, color="#1c7ed6", marker="o", linewidth=2.2)
    ax.fill_between(xs, ys, color="#1c7ed6", alpha=0.10)
    for x, y in zip(xs, ys):
        ax.text(x, y + 3, f"{y:.0f}", ha="center", fontsize=9,
                fontweight="bold", color=INK)
    ax.set_xticks(xs)
    ax.set_xticklabels([l for l, _ in pts])
    ax.set_ylim(0, max(100.0, max(ys) * 1.15))
    ax.set_ylabel(ylabel)
    ax.set_xlabel("Scan")
    ax.yaxis.grid(True, color=GRID)
    ax.set_axisbelow(True)
    _title(ax, title)
    return _save(plt, fig, output_path)


def chart_heatmap(row_labels, matrix, output_path, title="",
                  col_labels=None):
    """Category x severity matrix of counts."""
    plt = _plt()
    if plt is None:
        return None
    cols = list(col_labels or SEV_ORDER)
    if not row_labels or not matrix:
        return _empty(plt, output_path, title, "No web findings recorded")
    import numpy as np
    data = np.array(matrix, dtype=float)
    fig, ax = plt.subplots(figsize=(6.2, max(2.4, 0.42 * len(row_labels) + 1.4)))
    vmax = max(1.0, float(data.max()))
    ax.imshow(data, cmap="OrRd", vmin=0, vmax=vmax, aspect="auto")
    ax.set_xticks(range(len(cols)))
    ax.set_xticklabels(cols)
    ax.set_yticks(range(len(row_labels)))
    ax.set_yticklabels([_short(r, 34) for r in row_labels])
    ax.xaxis.tick_top()
    ax.tick_params(length=0)
    for sp in ax.spines.values():
        sp.set_visible(False)
    for i in range(data.shape[0]):
        for j in range(data.shape[1]):
            v = int(data[i, j])
            if v:
                ax.text(j, i, str(v), ha="center", va="center",
                        fontweight="bold",
                        color="white" if v > vmax / 2.0 else INK)
    if title:
        ax.set_title(title, fontsize=11, fontweight="bold", color=INK, pad=24)
    return _save(plt, fig, output_path)


def _findings_label(n):
    if not n:
        return "none"
    return "1 finding" if n == 1 else f"{n} findings"


def chart_roadmap_timeline(sev_counts, output_path,
                           title="Remediation Roadmap"):
    plt = _plt()
    if plt is None:
        return None
    c = _merge_counts(sev_counts)
    # Same windows as the roadmap table in the report: 30 / 60 / 90 days.
    wins = [
        ("Critical / High (30 days)", "Critical" if c["Critical"] else "High",
         0, 30, c["Critical"] + c["High"]),
        ("Medium (60 days)", "Medium", 30, 60, c["Medium"]),
        ("Low / Info (90 days)", "Low", 60, 90, c["Low"] + c["Info"]),
    ]
    if sum(w[4] for w in wins) == 0:
        return _empty(plt, output_path, title, "No findings to schedule")
    fig, ax = plt.subplots(figsize=(6.5, 2.4))
    for i, (_, sev, a, b, n) in enumerate(wins):
        ax.barh(i, b - a, left=a, color=SEV_COLORS[sev] if n else GRID,
                height=0.55, edgecolor="white")
        ax.text(a + (b - a) / 2.0, i, _findings_label(n), ha="center",
                va="center", fontsize=9, fontweight="bold",
                color="white" if n else MUTED)
    ax.set_yticks(range(len(wins)))
    ax.set_yticklabels([w[0] for w in wins])
    ax.invert_yaxis()
    ax.set_xticks([0, 30, 60, 90])
    ax.set_xlim(0, 90)
    ax.set_xlabel("Days from report date")
    ax.xaxis.grid(True, color=GRID)
    ax.set_axisbelow(True)
    _title(ax, title)
    return _save(plt, fig, output_path)
