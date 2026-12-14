"""Design-v2 paired intervals and interpretable-null verdicts (docs/design_v2.md §6).

Computes block-paired mean differences with 90% paired-t confidence intervals
(pure stdlib) and classifies each cell against declared equivalence margins as
``effect``, ``no effect``, or ``unresolved``. With one block, reports point
estimates and ``n=1, no interval``.
"""

import json
import math
from pathlib import Path
import statistics

CI_LEVEL = 0.90

# Pre-registered margins (O47) live outside design_v2.json so its hash is unaffected.
MARGINS_PATH = Path(__file__).resolve().parents[1] / "configs" / "analysis_v2_prereg.json"


def load_margins(path=MARGINS_PATH):
    """Read the ``analysis_v2`` margins section; a missing or partial file is an error."""
    cfg = json.loads(Path(path).read_text(encoding="utf-8"))["analysis_v2"]
    return dict(
        bulk_goodput_mbps=float(cfg["bulk_goodput_0_3s_margin_mbps"]),
        delivery_gap_ms=float(cfg["bulk_cohort_max_gap_margin_ms"]),
        # (margin, placeholder) per page-load update; None = no equivalence margin (DU/DD use realized_fraction).
        pageload_plt_ms={case: (None if v is None else float(v), False)
                         for case, v in cfg["pageload_extra_plt_margin_ms"].items()},
        static_pageload_drift_ms={case: float(v) for case, v in cfg["static_pageload_drift_margin_ms"].items()},
    )


_MARGINS = load_margins()
BULK_GOODPUT_MARGIN_MBPS = _MARGINS["bulk_goodput_mbps"]
DELIVERY_GAP_MARGIN_MS = _MARGINS["delivery_gap_ms"]
PAGELOAD_PLT_MARGIN_MS = _MARGINS["pageload_plt_ms"]
STATIC_PAGELOAD_MARGIN_MS = _MARGINS["static_pageload_drift_ms"]


def _t_pdf(x, df):
    log_norm = (
        math.lgamma(0.5 * (df + 1.0))
        - math.lgamma(0.5 * df)
        - 0.5 * math.log(df * math.pi)
    )
    return math.exp(log_norm - 0.5 * (df + 1.0) * math.log(1.0 + (x * x) / df))


def _t_cdf_half(t, df, steps=200):
    """Integral of Student-t PDF from 0 to t via composite Simpson's rule."""
    if t <= 0.0:
        return 0.0
    h = t / steps
    total = _t_pdf(0.0, df) + _t_pdf(t, df)
    for i in range(1, steps):
        total += (4.0 if i % 2 else 2.0) * _t_pdf(i * h, df)
    return total * h / 3.0


def t_critical(df, level=CI_LEVEL):
    """Two-sided Student-t critical value for ``df >= 1`` and confidence ``level``."""
    if df < 1:
        raise ValueError("df must be >= 1")
    target = 0.5 * level
    lo, hi = 0.0, 2.0
    while _t_cdf_half(hi, df) < target:
        hi *= 2.0
    for _ in range(60):
        mid = 0.5 * (lo + hi)
        if _t_cdf_half(mid, df) < target:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def classify_verdict(ci_low, ci_high, margin):
    """Classify a 90% interval against symmetric equivalence margin ``[-margin, +margin]``.

    - ``no effect``: the entire 90% CI lies inside ``[-margin, +margin]``.
    - ``effect``: the 90% CI excludes 0 (and is not contained within the margin).
    - ``unresolved``: otherwise (including missing interval / n <= 1).

    With no pre-registered margin (``margin is None``) "no effect" is impossible,
    but the pre-registered rule still calls an interval that excludes 0 an effect.
    """
    if ci_low is None or ci_high is None:
        return "unresolved"
    if margin is None:
        return "effect" if (ci_low > 0.0 or ci_high < 0.0) else "unresolved"
    if ci_low >= -margin and ci_high <= margin:
        return "no effect"
    if ci_low > 0.0 or ci_high < 0.0:
        return "effect"
    return "unresolved"


def paired_interval(diffs, margin=None, margin_placeholder=False, level=CI_LEVEL):
    """Summarize block-paired differences with a 90% paired-t CI and null-rule verdict."""
    values = [float(d) for d in diffs if d is not None]
    n = len(values)
    out = dict(
        n=n,
        estimate=None,
        sd=None,
        ci_low=None,
        ci_high=None,
        ci_level=level,
        method=None,
        margin=margin,
        margin_placeholder=bool(margin_placeholder),
        verdict="unresolved",
        verdict_basis="equivalence margin" if margin is not None else "interval excludes 0 (no margin pre-registered)",
    )
    if n == 0:
        out["method"] = "no_data"
        return out
    mean = statistics.mean(values)
    out["estimate"] = mean
    if n == 1:
        out["method"] = "n=1, no interval"
        return out
    sd = statistics.stdev(values)
    out["sd"] = sd
    se = sd / math.sqrt(n)
    half = t_critical(n - 1, level=level) * se
    out["ci_low"] = mean - half
    out["ci_high"] = mean + half
    out["method"] = "paired_t"
    out["verdict"] = classify_verdict(out["ci_low"], out["ci_high"], margin)
    return out


def ols_slope_interval(xs, ys, margin=None, level=CI_LEVEL):
    """Simple OLS linear trend slope with a 90% Student-t CI and campaign-span margin flag.

    Flags drift when the CI excludes 0 AND ``|slope * (max(x) - min(x))| > margin``.
    """
    pts = [(float(x), float(y)) for x, y in zip(xs, ys) if x is not None and y is not None]
    n = len(pts)
    out = dict(
        n=n,
        slope=None,
        intercept=None,
        se_slope=None,
        ci_low=None,
        ci_high=None,
        ci_level=level,
        span=None,
        total_change=None,
        margin=margin,
        excludes_zero=False,
        exceeds_margin=False,
        flagged=False,
        method="insufficient_points",
    )
    if n < 2:
        return out
    x_vals = [p[0] for p in pts]
    y_vals = [p[1] for p in pts]
    x_bar = statistics.mean(x_vals)
    y_bar = statistics.mean(y_vals)
    s_xx = sum((x - x_bar) ** 2 for x in x_vals)
    if s_xx <= 0.0:
        out["method"] = "zero_x_variance"
        return out
    s_xy = sum((x - x_bar) * (y - y_bar) for x, y in pts)
    slope = s_xy / s_xx
    intercept = y_bar - slope * x_bar
    span = max(x_vals) - min(x_vals)
    total_change = slope * span
    out.update(slope=slope, intercept=intercept, span=span, total_change=total_change)
    if n < 3:
        out["method"] = "n=2, no interval"
        return out
    rss = sum((y - (intercept + slope * x)) ** 2 for x, y in pts)
    s2 = max(0.0, rss / float(n - 2))
    se_slope = math.sqrt(s2 / s_xx)
    half = t_critical(n - 2, level=level) * se_slope
    ci_low = slope - half
    ci_high = slope + half
    excludes_zero = (ci_low > 0.0) or (ci_high < 0.0)
    exceeds_margin = (margin is not None) and (abs(total_change) > margin)
    out.update(
        se_slope=se_slope,
        ci_low=ci_low,
        ci_high=ci_high,
        excludes_zero=excludes_zero,
        exceeds_margin=exceeds_margin,
        flagged=bool(excludes_zero and exceeds_margin),
        method="ols_t",
    )
    return out
