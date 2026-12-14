"""Bulk outcomes (spec 7.2-7.3): application goodput bins, transition dip, stall, destination-relative
settling with explicit right-censoring, shortfall, and completion times.

Goodput uses only ``application_delivered`` progress. ``packet_payload`` progress is binned
separately and labelled as payload throughput; it never substitutes for goodput.
"""

import math
import statistics

from .timeline import STATIC_MODES, active_count

GOODPUT_LABEL = "application goodput (unique application body bytes, decimal Mbps)"
PAYLOAD_LABEL = "packet/transport payload throughput (NOT application goodput)"
_FAILED = ("error", "timeout")


def _mbps(byte_count, width_ns):
    return 8.0 * byte_count / (width_ns / 1e9) / 1e6


def _increments(series):
    previous = 0
    for t, cumulative in series:
        if cumulative > previous:
            yield t, cumulative - previous
            previous = cumulative


def _bin_series(series_by_key, origin, width, k0, k1):
    """Sum increments per bin; return (aggregate bytes, per-key bytes, bytes outside the grid)."""
    aggregate = [0] * max(0, k1 - k0 + 1)
    per_key, outside = {}, 0
    for key, series in sorted(series_by_key.items(), key=lambda kv: tuple(str(x) for x in kv[0])):
        bins = [0] * len(aggregate)
        for t, delta in _increments(series):
            k = (t - origin) // width
            if k0 <= k <= k1:
                bins[k - k0] += delta
                aggregate[k - k0] += delta
            else:
                outside += delta
        per_key[key] = bins
    return aggregate, per_key, outside


def _entity_key(key):
    _, session_id, request_id, flow_id = key
    return "{}/{}".format(session_id, flow_id or request_id)


def bulk_base(attempt, tl, align, horizon_ns, config):
    """Per-run series and run-local outcomes that do not need a reference."""
    width = config["bin_width_ns"]
    epoch = align["epoch_ns"]
    origin = epoch if epoch is not None else 0
    flows = dict(tl.flows) if tl.flows else {
        (sid, rid): req for (sid, rid), req in tl.requests.items()}
    cohort = attempt.planned_sessions or len(tl.sessions) or len(flows)
    intervals = []
    for snap in flows.values():
        end = snap["end_offset_ns"] if snap["status"] in ("ok",) + _FAILED else None
        intervals.append((snap["actual_start_offset_ns"], end))
    starts = [s for s, _ in intervals if s is not None]
    app = {k: v for k, v in tl.progress.items() if k[0] == "application_delivered"}
    payload = {k: v for k, v in tl.progress.items() if k[0] == "packet_payload"}
    first = min(starts + [s[0][0] for s in tl.progress.values() if s]) if (starts or tl.progress) else None
    out = dict(cohort_planned=cohort, flows_recorded=len(flows), bin_width_ns=width,
               goodput_label=GOODPUT_LABEL, payload_label=PAYLOAD_LABEL)
    counts = {}
    for snap in flows.values():
        counts[snap["status"]] = counts.get(snap["status"], 0) + 1
    out.update(flows_ok=counts.get("ok", 0), flows_failed=sum(counts.get(s, 0) for s in _FAILED),
               flows_censored=counts.get("censored", 0),
               flows_unterminated=sum(v for s, v in counts.items() if s not in ("ok", "censored") + _FAILED))
    # Completion outcomes (absolute seconds).
    ok = [(s["actual_start_offset_ns"], s["end_offset_ns"]) for s in flows.values() if s["status"] == "ok"]
    fcts = [(e - s) / 1e9 for s, e in ok]
    out["fct_success_subset_mean_s"] = statistics.mean(fcts) if fcts else None
    out["fct_support"] = len(fcts)
    if not flows:
        out["makespan_status"] = "no_flows"
    elif out["flows_failed"]:
        out["makespan_status"] = "flow_failed"
    elif len(ok) < len(flows) or len(flows) < cohort:
        out["makespan_status"] = "censored_observation_end"
    else:
        out["makespan_status"] = "complete"
    complete = out["makespan_status"] == "complete"
    # Whole-cohort outcomes are defined only when every planned flow completed; otherwise null + status.
    out["cohort_makespan_s"] = (max(e for _, e in ok) - min(s for s, _ in ok)) / 1e9 if complete else None
    out["mean_fct_s"] = statistics.mean(fcts) if complete else None
    out["median_fct_s"] = statistics.median(fcts) if complete else None
    out["completion_after_epoch_s"] = ((max(e for _, e in ok) - epoch) / 1e9
                                       if complete and epoch is not None else None)
    # Grid of full bins inside [first activity, horizon).
    series = dict(origin_ns=origin, k0=None, goodput_mbps=[], per_flow_mbps={}, payload_mbps=None,
                  active_flows=[], bin_starts_s=[])
    out["series"] = series
    problems = list(tl.problems)
    if first is None or horizon_ns is None:
        out["goodput_status"] = "no_activity"
        out["problems"] = problems
        out["intervals"] = intervals
        return out
    k0 = (first - origin) // width
    if epoch is not None:
        k0 = min(k0, 0)  # bins before first activity are observed zero delivery
    k1 = (horizon_ns - origin) // width - 1
    agg, per_key, outside = _bin_series(app, origin, width, k0, k1)
    series.update(k0=k0, bin_starts_s=[(k * width) / 1e9 for k in range(k0, k1 + 1)],
                  goodput_mbps=[_mbps(b, width) for b in agg],
                  per_flow_mbps={_entity_key(k): [_mbps(b, width) for b in v] for k, v in per_key.items()},
                  active_flows=[active_count(intervals, origin + k * width) for k in range(k0, k1 + 1)])
    if payload:
        pagg, _, _ = _bin_series(payload, origin, width, k0, k1)
        series["payload_mbps"] = [_mbps(b, width) for b in pagg]
    # Reconciliation: request terminal bytes vs progress, aggregate vs per-flow bins.
    terminal = 0
    for (sid, rid), req in tl.requests.items():
        last = [v for k, v in app.items() if k[1] == sid and k[2] == rid]
        cumulative = last[0][-1][1] if last and last[0] else 0
        if req["app_delivered_bytes"] is not None and req["status"] in ("ok", "error", "timeout", "censored") \
                and cumulative != req["app_delivered_bytes"]:
            problems.append("progress {} != terminal {} for {}/{}".format(
                cumulative, req["app_delivered_bytes"], sid, rid))
        terminal += req["app_delivered_bytes"] or 0
    binned = sum(agg)
    per_flow_total = sum(sum(v) for v in per_key.values())
    out["reconciliation"] = dict(terminal_request_bytes=terminal, binned_bytes=binned,
                                 bytes_outside_grid=outside, per_flow_bytes=per_flow_total,
                                 aggregate_equals_per_flow=binned == per_flow_total)
    if not app:
        out["goodput_status"] = "no_application_progress"
        series["goodput_mbps"] = []
        series["per_flow_mbps"] = {}
    elif problems:
        out["goodput_status"] = "progress_unreconciled"
    else:
        out["goodput_status"] = "ok"
    out["problems"] = problems
    out["intervals"] = intervals
    if epoch is not None:
        w0, w1 = (epoch + x for x in config["transition_window_ns"])
        out["delivery_times_ns"] = sorted({t for samples in app.values() for t, _ in _increments(samples)
                                           if w0 <= t < w1})
    # Drain: first time at/after the epoch the active cohort drops below threshold.
    threshold = int(math.ceil(config["drain_min_active_fraction"] * cohort)) if cohort else None
    out["drain_threshold"] = threshold
    out["drain_ns"] = None
    out["cohort_intact_at_epoch"] = None
    if epoch is not None and threshold:
        out["cohort_intact_at_epoch"] = active_count(intervals, epoch) >= threshold
        ends = sorted(e for _, e in intervals if e is not None and e >= epoch)
        for e in ends:
            if active_count(intervals, e) < threshold:
                out["drain_ns"] = e
                break
    # Operating level over the reference window (used when this run serves as a reference).
    out["operating_level_mbps"], out["operating_level_status"] = _window_level(
        out, config["reference_window_ns"], epoch, horizon_ns)
    return out


def _window_bins(base, window, epoch, limit_ns):
    """Goodput values for full bins in [epoch+w0, epoch+w1), or None if any bin is unobserved/past limit."""
    width = base["bin_width_ns"]
    series = base["series"]
    if series["k0"] is None or base.get("goodput_status") != "ok":
        return None
    first, last = window[0] // width, window[1] // width - 1
    k1 = series["k0"] + len(series["goodput_mbps"]) - 1
    if first < series["k0"] or last > k1 or epoch + (last + 1) * width > limit_ns:
        return None
    return series["goodput_mbps"][first - series["k0"]:last - series["k0"] + 1]


def _window_level(base, window, epoch, horizon_ns):
    if epoch is None:
        return None, "no_epoch"
    if base.get("goodput_status") != "ok":
        return None, base.get("goodput_status")
    if base["cohort_intact_at_epoch"] is False:
        return None, "cohort_not_intact_at_epoch"
    limit = horizon_ns if base["drain_ns"] is None else min(horizon_ns, base["drain_ns"])
    values = _window_bins(base, window, epoch, limit)
    if values is None:
        return None, "window_not_fully_observed_or_drained"
    return statistics.mean(values), "ok"


def _longest_zero_run(values):
    best = run = 0
    for v in values:
        run = run + 1 if v == 0 else 0
        best = max(best, run)
    return best


def bulk_transition(base, align, horizon_ns, reference, config):
    """Reference-relative transition outcomes. ``reference`` = (level_mbps or None, status, source)."""
    width = base["bin_width_ns"]
    epoch = align["epoch_ns"]
    level, ref_status, ref_source = reference
    out = dict(reference_mbps=level, reference_status=ref_status, reference_source=ref_source,
               pre_level_mbps=None, transition_min_mbps=None, transition_mean_mbps=None,
               dip_fraction_vs_reference=None, dip_fraction_vs_pre=None, stall_s=None, max_delivery_gap_s=None,
               window_status=None,
               shortfall_mbit=None, shortfall_status=None, recovery_s=None, settling_s=None,
               settling_status=None, settling_censor_s=None, settling_band_mbps=None)
    if epoch is None:
        for key in ("window_status", "shortfall_status", "settling_status"):
            out[key] = "no_epoch"
        return out
    if base.get("goodput_status") != "ok":
        for key in ("window_status", "shortfall_status", "settling_status"):
            out[key] = base.get("goodput_status")
        return out
    pre = _window_bins(base, config["pre_window_ns"], epoch, horizon_ns)
    out["pre_level_mbps"] = statistics.mean(pre) if pre else None
    # Transition window: observation horizon only (drain does not hide a dip).
    window = _window_bins(base, config["transition_window_ns"], epoch, horizon_ns)
    if window is None:
        out["window_status"] = "window_not_fully_observed"
    else:
        out["window_status"] = "ok"
        out["transition_min_mbps"] = min(window)
        out["transition_mean_mbps"] = statistics.mean(window)
        out["stall_s"] = _longest_zero_run(window) * width / 1e9
        # Clip the cohort progress gaps to the transition window.
        w0, w1 = (epoch + x for x in config["transition_window_ns"])
        edges = [w0] + base["delivery_times_ns"] + [w1]
        out["max_delivery_gap_s"] = max(b - a for a, b in zip(edges, edges[1:])) / 1e9
        if out["pre_level_mbps"]:
            out["dip_fraction_vs_pre"] = 1.0 - out["transition_min_mbps"] / out["pre_level_mbps"]
        if level:
            out["dip_fraction_vs_reference"] = 1.0 - out["transition_min_mbps"] / level
    if align["mode"] in STATIC_MODES:
        out["shortfall_status"] = out["settling_status"] = "not_applicable_control"
        return out
    # Reference checks shared by shortfall and settling.
    if level is None:
        out["shortfall_status"] = out["settling_status"] = "reference_unavailable"
        return out
    if level <= 0:
        out["shortfall_status"] = out["settling_status"] = "reference_zero"
        return out
    if base["cohort_intact_at_epoch"] is False:
        out["shortfall_status"] = out["settling_status"] = "cohort_not_intact_at_epoch"
        return out
    drained = base["drain_ns"] is not None and base["drain_ns"] < horizon_ns
    limit = base["drain_ns"] if drained else horizon_ns
    short = _window_bins(base, config["shortfall_window_ns"], epoch, limit)
    if short is None:
        out["shortfall_status"] = "suppressed_window_unobserved_or_cohort_drained"
    else:
        out["shortfall_status"] = "ok"
        # Signed net deficit (negative = excess). A positive-part integral would also count ordinary
        # per-bin burstiness, which is stack-dependent, as shortfall.
        out["shortfall_mbit"] = sum(level - g for g in short) * width / 1e9
    # Settling (destination-relative, sustained hold, right-censored).
    tol = config["settling_tolerance_fraction"]
    low, high = level * (1 - tol), level * (1 + tol)
    out["settling_band_mbps"] = [low, high]
    m = config["smoothing_bins"]
    hold = -(-config["settling_hold_ns"] // width)
    available_ns = limit - epoch
    if available_ns < max(config["min_post_observation_ns"], (m + hold - 1) * width):
        out["settling_status"] = "insufficient_post_observation"
        return out
    series = base["series"]
    start = -series["k0"]
    post = series["goodput_mbps"][start:start + available_ns // width]
    smooth = [statistics.mean(post[k:k + m]) for k in range(len(post) - m + 1)]
    inband = [low <= s <= high for s in smooth]
    out["smoothed_post_mbps"] = smooth
    # Recovery is the first entry into the band after the level has left it (0 if it never left).
    left = next((k for k, flag in enumerate(inband) if not flag), 0)
    out["recovery_s"] = next((k * width / 1e9 for k in range(left, len(inband)) if inband[k]), None)
    last_start = len(inband) - hold
    for k in range(last_start + 1):
        if all(inband[k:k + hold]):
            out["settling_s"] = k * width / 1e9
            out["settling_status"] = "settled"
            return out
    out["settling_status"] = "censored_drain" if drained else "censored_horizon"
    # Later onsets cannot be ruled out: their leading windows or hold extend beyond the data.
    out["settling_censor_s"] = last_start * width / 1e9
    return out
