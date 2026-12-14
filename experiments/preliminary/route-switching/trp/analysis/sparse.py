"""Sparse outcomes (spec 6.6, 7.4): per-request latency, natural exposure, event-window versus
whole-run summaries, per-session variation, timeout/failure accounting and scheduling delay.

Latency is ``end - actual_start`` of successful (``ok``) steady-state requests: summaries are
conditional on success and always report their support. Timeouts and errors are counted
outcomes, never dropped or zero-filled. Empty windows yield null, not zero.

Exposure categories use half-open intervals relative to the epoch ``e``:
- ``active_at_event``: started before ``e`` and not finished at ``e`` (``start < e < end``; an unfinished
  request counts as active). A request ending exactly at ``e`` is not exposed.
- ``started_in_event_window``: ``e + w0 <= start < e + w1`` (sparse_event_window_ns).
- ``started_post_window``: ``e + p0 <= start < e + p1`` (sparse_post_window_ns).
- ``before_event`` / ``after_windows`` / ``between_windows`` otherwise; ``never_started`` with no start.
"""

import math
import statistics

LATENCY_LABEL = "request latency = terminal - actual start, successful steady-state requests (ms)"
_WINDOW_CATEGORIES = ("active_at_event", "started_in_event_window")
CATEGORIES = ("active_at_event", "started_in_event_window", "started_post_window", "before_event",
              "between_windows", "after_windows", "never_started")


def exposure_category(request, epoch, config):
    start, end = request["actual_start_offset_ns"], request["end_offset_ns"]
    if start is None:
        return "never_started"
    w0, w1 = (epoch + x for x in config["sparse_event_window_ns"])
    p0, p1 = (epoch + x for x in config["sparse_post_window_ns"])
    if start < epoch and (end is None or end > epoch):
        return "active_at_event"
    if w0 <= start < w1:
        return "started_in_event_window"
    if p0 <= start < p1:
        return "started_post_window"
    if start < epoch:
        return "before_event"
    if start < p0:
        return "between_windows"
    return "after_windows"


def _ms(ns):
    return ns / 1e6


def _p95(values):
    """Nearest-rank p95 (deterministic, no interpolation)."""
    ordered = sorted(values)
    return ordered[max(0, int(math.ceil(0.95 * len(ordered))) - 1)]


def sparse_outcomes(attempt, tl, align, horizon_ns, config):
    warmup = set(config["sparse_warmup_request_indices"])
    epoch = align["epoch_ns"]
    rows = []
    status_counts = {}
    for (sid, rid), req in sorted(tl.requests.items()):
        steady = req["request_index"] not in warmup
        latency = None
        if req["status"] == "ok" and req["actual_start_offset_ns"] is not None and req["end_offset_ns"] is not None:
            latency = _ms(req["end_offset_ns"] - req["actual_start_offset_ns"])
        sched = None
        if req["eligible_start_offset_ns"] is not None and req["actual_start_offset_ns"] is not None:
            sched = _ms(req["actual_start_offset_ns"] - req["eligible_start_offset_ns"])
        category = exposure_category(req, epoch, config) if epoch is not None else None
        eligible = req["eligible_start_offset_ns"]
        eligible_in_window = (epoch is not None and eligible is not None and
                              epoch + config["sparse_event_window_ns"][0] <= eligible
                              < epoch + config["sparse_event_window_ns"][1])
        rows.append(dict(session_id=sid, request_id=rid, request_index=req["request_index"], steady=steady,
                         status=req["status"], start_ns=req["actual_start_offset_ns"], end_ns=req["end_offset_ns"],
                         eligible_ns=eligible, latency_ms=latency, scheduling_delay_ms=sched,
                         category=category, eligible_in_event_window=eligible_in_window))
        if steady:
            status_counts[req["status"]] = status_counts.get(req["status"], 0) + 1
    steady = [r for r in rows if r["steady"]]
    ok = [r["latency_ms"] for r in steady if r["latency_ms"] is not None]
    out = dict(latency_label=LATENCY_LABEL, requests_recorded=len(rows), steady_requests=len(steady),
               warmup_requests=len(rows) - len(steady),
               steady_ok=status_counts.get("ok", 0), steady_timeout=status_counts.get("timeout", 0),
               steady_error=status_counts.get("error", 0), steady_censored=status_counts.get("censored", 0),
               steady_not_started=status_counts.get("not_started", 0),
               steady_unterminated=sum(v for k, v in status_counts.items()
                                       if k not in ("ok", "timeout", "error", "censored", "not_started")))
    attempted = len([r for r in steady if r["status"] in ("ok", "timeout", "error")])
    out["timeout_or_error_rate"] = ((out["steady_timeout"] + out["steady_error"]) / attempted) if attempted else None
    out["whole_run_mean_latency_ms"] = statistics.mean(ok) if ok else None
    out["whole_run_median_latency_ms"] = statistics.median(ok) if ok else None
    out["whole_run_latency_support"] = len(ok)
    if len(ok) >= config["sparse_min_requests_for_p95"]:
        out["whole_run_p95_latency_ms"], out["p95_status"] = _p95(ok), "ok"
    else:
        out["whole_run_p95_latency_ms"] = None
        out["p95_status"] = "insufficient_support ({} < {})".format(len(ok), config["sparse_min_requests_for_p95"])
    delays = [r["scheduling_delay_ms"] for r in steady if r["scheduling_delay_ms"] is not None]
    out["mean_scheduling_delay_ms"] = statistics.mean(delays) if delays else None
    out["max_scheduling_delay_ms"] = max(delays) if delays else None
    # Per-session variation (descriptive; sessions are nested in the run).
    sessions = {}
    for r in steady:
        if r["latency_ms"] is not None:
            sessions.setdefault(r["session_id"], []).append(r["latency_ms"])
    per_session = {sid: dict(n=len(v), mean_ms=statistics.mean(v)) for sid, v in sorted(sessions.items())}
    out["per_session"] = per_session
    means = [v["mean_ms"] for v in per_session.values()]
    out["session_mean_sd_ms"] = statistics.stdev(means) if len(means) >= 2 else None
    out["sessions_with_latency"] = len(means)
    # Exposure and windows.
    out["exposure_counts"] = {c: 0 for c in CATEGORIES}
    out["eligible_in_event_window"] = 0
    if epoch is None:
        out.update(window_status="no_epoch", transition_window_mean_latency_ms=None, window_latency_support=0,
                   window_timeout_or_error=None, post_window_mean_latency_ms=None, zero_exposure=None)
        out["requests"] = rows
        return out
    for r in steady:
        out["exposure_counts"][r["category"]] += 1
        out["eligible_in_event_window"] += 1 if r["eligible_in_event_window"] else 0
    window_end = epoch + config["sparse_event_window_ns"][1]
    post_end = epoch + config["sparse_post_window_ns"][1]
    exposed = [r for r in steady if r["category"] in _WINDOW_CATEGORIES]
    out["exposed_requests"] = len(exposed)
    out["zero_exposure"] = not exposed
    win_ok = [r["latency_ms"] for r in exposed if r["latency_ms"] is not None]
    out["window_timeout_or_error"] = len([r for r in exposed if r["status"] in ("timeout", "error")])
    out["window_censored"] = len([r for r in exposed if r["status"] == "censored"])
    out["window_latency_support"] = len(win_ok)
    if horizon_ns is None or horizon_ns < window_end:
        out["window_status"] = "window_not_fully_observed"
        out["transition_window_mean_latency_ms"] = None
    elif not exposed:
        out["window_status"] = "zero_exposure"
        out["transition_window_mean_latency_ms"] = None
    elif not win_ok:
        out["window_status"] = "no_successful_exposed_requests"
        out["transition_window_mean_latency_ms"] = None
    else:
        out["window_status"] = "ok"
        out["transition_window_mean_latency_ms"] = statistics.mean(win_ok)
    post_ok = [r["latency_ms"] for r in steady if r["category"] == "started_post_window" and r["latency_ms"] is not None]
    out["post_window_status"] = ("window_not_fully_observed" if horizon_ns is None or horizon_ns < post_end
                                 else "ok" if post_ok else "no_successful_requests")
    out["post_window_mean_latency_ms"] = statistics.mean(post_ok) if post_ok and out["post_window_status"] == "ok" \
        else None
    out["post_window_latency_support"] = len(post_ok)
    out["requests"] = rows
    return out
