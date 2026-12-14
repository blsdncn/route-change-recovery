"""Design-v2 bulk convergence estimator and cost metrics (docs/design_v2.md §6).

Reads ``application_delivered`` progress events from bulk attempt event streams
(``events/*.jsonl``), anchored on ``actual_event_offset_ns`` (data-rule install
completion for updates; recorded pseudo-event for statics).

Implements design_v2 §6:
- 100 ms bins and 500 ms trailing mean (5 bins);
- band ``±h`` where ``h = max(0.05, p95(|smoothed - level_B| / level_B))`` over
  static-B bins in ``[switch, switch + 8 s)``;
- convergence = start of the first 2 s in-band hold (20 consecutive bins),
  censored at ``switch + 12 s`` (or the observation end, if earlier); runs that never leave the band report
  ``no_excursion`` (not 0 s);
- CU and C3 use time until the 1 s trailing mean (10 bins) reaches ``0.9 * level_B``;
- costs: signed 0–3 s shortfall against B (Mbit and Mbit/s), and maximum
  delivery gap per flow and per cohort over the post-switch horizon;
- static pseudo-event validation of the hold rule.

The workload stops at the *scheduled* switch + 12 s, but updates are anchored on
the later install completion. The post-switch horizon is therefore clipped to the
observation end; bins after it are missing data, never zero goodput.
"""

import json
import statistics
from pathlib import Path

from ..schema import iter_events
from .counters import counter_window, load_quic_counters, load_tcp_counter_window
from .manipulation import load_packet_checks
from .pageload import actual_event_offset_ns, quantile

BIN_WIDTH_NS = 100_000_000          # 100 ms
SMOOTH_BINS = 5                     # 500 ms trailing mean
RAMP_SMOOTH_BINS = 10               # 1 s trailing mean (CU, C3)
HOLD_BINS = 20                      # 2 s in-band hold
BAND_WINDOW_BINS = 80               # [0, 8 s) for static-B level and ±h
HORIZON_BINS = 120                  # [0, 12 s) censoring horizon
SHORTFALL_BINS = 30                 # [0, 3 s) shortfall window
PRE_WINDOW_BINS = 30                # [-3, 0) s for aligned plots
BAND_FLOOR = 0.05                   # 5% minimum half-band
RAMP_FRACTION = 0.90                # 0.9 * level_B for CU and C3
RAMP_CONDITIONS = ("cu", "c3")
STATIC_NEAR_ZERO_S = 0.5            # threshold for flagging static hold-rule false excursions
QUIC_COUNTER_WINDOW_NS = 1_000_000_000


def _mbps(byte_count, width_ns=BIN_WIDTH_NS):
    return 8.0 * byte_count / (width_ns / 1e9) / 1e6


def _flow_key(data):
    return "{}/{}".format(data["session_id"], data.get("flow_id") or data.get("request_id") or "flow")


def extract_bulk_deliveries(rows):
    """Extract sorted ``application_delivered`` byte increments per flow.

    Returns ``{flow_key: [(event_offset_ns, delta_bytes), ...]}``.
    Only ``kind == "progress"`` with ``basis == "application_delivered"`` is used;
    ``packet_payload`` never substitutes for application goodput.
    """
    raw = {}
    for row in rows:
        if row.get("kind") != "progress":
            continue
        data = row.get("data") or {}
        if data.get("basis") != "application_delivered":
            continue
        key = _flow_key(data)
        raw.setdefault(key, []).append((int(row["event_offset_ns"]), int(data["cumulative_bytes"])))

    deliveries = {}
    for key, samples in sorted(raw.items()):
        samples.sort(key=lambda pair: pair[0])
        prev = 0
        incs = []
        for ts, cum in samples:
            if cum > prev:
                incs.append((ts, cum - prev))
                prev = cum
        deliveries[key] = incs
    return deliveries


def bin_deliveries(deliveries, event_offset_ns, k0=-PRE_WINDOW_BINS, k1=HORIZON_BINS - 1,
                   width_ns=BIN_WIDTH_NS, stop_offset_ns=None):
    """Aggregate delivery increments into fixed-width bins aligned on ``event_offset_ns``.

    Bin ``k`` covers ``[event_offset_ns + k * width_ns, event_offset_ns + (k + 1) * width_ns)``.
    ``horizon_ns`` is ``(k1 + 1) * width_ns`` clipped to ``stop_offset_ns`` (the
    observation end), and ``post_bins`` counts the complete bins inside it.
    """
    horizon_ns = (k1 + 1) * width_ns
    if stop_offset_ns is not None:
        horizon_ns = max(0, min(horizon_ns, int(stop_offset_ns) - int(event_offset_ns)))
    n_bins = max(0, k1 - k0 + 1)
    agg_bytes = [0] * n_bins
    for incs in deliveries.values():
        for ts, delta in incs:
            k = (ts - event_offset_ns) // width_ns
            if k0 <= k <= k1:
                agg_bytes[k - k0] += delta
    return dict(
        k0=k0,
        k1=k1,
        width_ns=width_ns,
        bin_starts_s=[(k * width_ns) / 1e9 for k in range(k0, k1 + 1)],
        goodput_mbps=[_mbps(b, width_ns) for b in agg_bytes],
        bytes_per_bin=agg_bytes,
        horizon_ns=horizon_ns,
        post_bins=horizon_ns // width_ns,
    )


def trailing_mean(values, window_bins):
    """Trailing arithmetic mean over up to ``window_bins`` bins ending at each index."""
    out = []
    running = 0.0
    for i, val in enumerate(values):
        running += val
        if i >= window_bins:
            running -= values[i - window_bins]
            out.append(running / float(window_bins))
        else:
            out.append(running / float(i + 1))
    return out


def _post_slice(binned, values, start_k, count):
    idx0 = start_k - binned["k0"]
    idx1 = idx0 + count
    if idx0 < 0 or idx1 > len(values):
        return None
    return values[idx0:idx1]


def compute_static_b_band(static_binned):
    """Compute static-B steady-state level and relative deviations over ``[0, 8 s)``.

    Returns dict with ``level_mbps``, ``rel_devs`` (list of 80 values), and
    single-run ``h = max(0.05, p95(rel_devs))``.
    """
    raw_8s = _post_slice(static_binned, static_binned["goodput_mbps"], 0, BAND_WINDOW_BINS)
    smoothed_all = trailing_mean(static_binned["goodput_mbps"], SMOOTH_BINS)
    smooth_8s = _post_slice(static_binned, smoothed_all, 0, BAND_WINDOW_BINS)
    if not raw_8s or not smooth_8s or static_binned.get("post_bins", HORIZON_BINS) < BAND_WINDOW_BINS:
        return dict(level_mbps=None, rel_devs=[], h=None, smoothed_mbps=smoothed_all)
    level = statistics.mean(raw_8s)
    if level <= 0.0:
        return dict(level_mbps=level, rel_devs=[], h=None, smoothed_mbps=smoothed_all)
    rel_devs = [abs(v - level) / level for v in smooth_8s]
    h = max(BAND_FLOOR, quantile(rel_devs, 0.95))
    return dict(level_mbps=level, rel_devs=rel_devs, h=h, smoothed_mbps=smoothed_all)


def pool_cell_band_h(static_bands):
    """Per-cell 95th percentile of relative deviations across static-B runs, 5% floor."""
    pooled = [d for band in static_bands if band and band.get("rel_devs") for d in band["rel_devs"]]
    if not pooled:
        return None
    return max(BAND_FLOOR, quantile(pooled, 0.95))


def max_delivery_gaps_ms(deliveries, event_offset_ns, window_ns=HORIZON_BINS * BIN_WIDTH_NS):
    """Maximum delivery gap (ms) over ``[event, event + window]`` per flow and per cohort."""
    w0 = int(event_offset_ns)
    w1 = w0 + int(window_ns)
    if w1 <= w0:
        return None, {}
    per_flow = {}
    cohort_times = []
    for key, incs in sorted(deliveries.items()):
        times = sorted({ts for ts, _ in incs if w0 <= ts < w1})
        cohort_times.extend(times)
        edges = [w0] + times + [w1]
        per_flow[key] = max(b - a for a, b in zip(edges, edges[1:])) / 1e6
    cohort_edges = [w0] + sorted(set(cohort_times)) + [w1]
    cohort_gap_ms = max(b - a for a, b in zip(cohort_edges, cohort_edges[1:])) / 1e6
    return cohort_gap_ms, per_flow


def estimate_bulk_convergence(update_binned, static_band, path_case, h_override=None,
                              update_deliveries=None, event_offset_ns=None,
                              static_deliveries=None, static_event_offset_ns=None,
                              static_horizon_ns=None):
    """Estimate design_v2 §6 convergence time, shortfall, and delivery gaps.

    Parameters
    ----------
    update_binned : dict from ``bin_deliveries`` for the update (or static validation) run.
    static_band : dict from ``compute_static_b_band`` for the same-block static-B run.
    path_case : e.g. ``"n0"``, ``"du"``, ``"dd"``, ``"cu"``, ``"cd"``, ``"c3"``, or a static case.
    h_override : optional cell-level ``h`` pooled across blocks; defaults to ``static_band["h"]``.
    """
    level_b = static_band.get("level_mbps") if static_band else None
    h = h_override if h_override is not None else (static_band.get("h") if static_band else None)
    post_bins = min(HORIZON_BINS, update_binned.get("post_bins", HORIZON_BINS))
    horizon_ns = min(HORIZON_BINS * BIN_WIDTH_NS, update_binned.get("horizon_ns", HORIZON_BINS * BIN_WIDTH_NS))
    smooth_500 = trailing_mean(update_binned["goodput_mbps"], SMOOTH_BINS)
    smooth_1000 = trailing_mean(update_binned["goodput_mbps"], RAMP_SMOOTH_BINS)
    post_500 = _post_slice(update_binned, smooth_500, 0, post_bins) if post_bins else None
    post_1000 = _post_slice(update_binned, smooth_1000, 0, post_bins) if post_bins else None
    post_raw_3s = (_post_slice(update_binned, update_binned["goodput_mbps"], 0, SHORTFALL_BINS)
                   if post_bins >= SHORTFALL_BINS else None)

    rule = "ramp_0.9xB" if path_case in RAMP_CONDITIONS else "band_hold_2s"
    out = dict(
        path_case=path_case,
        rule=rule,
        static_b_level_mbps=level_b,
        band_h=h,
        band_low_mbps=(level_b * (1.0 - h)) if (level_b is not None and h is not None) else None,
        band_high_mbps=(level_b * (1.0 + h)) if (level_b is not None and h is not None) else None,
        ramp_target_mbps=(RAMP_FRACTION * level_b) if level_b is not None else None,
        status=None,
        convergence_s=None,
        horizon_s=post_bins * BIN_WIDTH_NS / 1e9,
        shortfall_0_3s_mbit=None,
        goodput_0_3s_mbps=None,
        goodput_0_3s_delta_mbps=None,
        cohort_max_gap_ms=None,
        per_flow_max_gap_ms={},
        worst_flow_max_gap_ms=None,
        static_cohort_max_gap_ms=None,
        cohort_max_gap_delta_ms=None,
        smoothed_500ms_mbps=smooth_500,
        smoothed_1000ms_mbps=smooth_1000,
    )

    if update_deliveries is not None and event_offset_ns is not None:
        cg, pfg = max_delivery_gaps_ms(update_deliveries, event_offset_ns, horizon_ns)
        out["cohort_max_gap_ms"] = cg
        out["per_flow_max_gap_ms"] = pfg
        out["worst_flow_max_gap_ms"] = max(pfg.values()) if pfg else None
    if static_deliveries is not None and static_event_offset_ns is not None:
        scg, _ = max_delivery_gaps_ms(static_deliveries, static_event_offset_ns,
                                      static_horizon_ns or HORIZON_BINS * BIN_WIDTH_NS)
        out["static_cohort_max_gap_ms"] = scg
        if out["cohort_max_gap_ms"] is not None and scg is not None:
            out["cohort_max_gap_delta_ms"] = out["cohort_max_gap_ms"] - scg

    if level_b is None or level_b <= 0.0:
        out["status"] = "invalid_reference"
        return out

    if post_raw_3s is not None:
        mean_3s = statistics.mean(post_raw_3s)
        out["goodput_0_3s_mbps"] = mean_3s
        out["goodput_0_3s_delta_mbps"] = mean_3s - level_b
        # Signed 0-3 s shortfall against B (positive = delivered less than B).
        out["shortfall_0_3s_mbit"] = (level_b - mean_3s) * (SHORTFALL_BINS * BIN_WIDTH_NS / 1e9)

    horizon_s = out["horizon_s"]
    if rule == "ramp_0.9xB":
        if post_1000 is None:
            out["status"] = "incomplete_horizon"
            return out
        target = RAMP_FRACTION * level_b
        for k, val in enumerate(post_1000):
            if val >= target:
                out["status"] = "converged"
                # 1 s trailing mean at bin k covers data up to (k + 1) * 0.1 s.
                out["convergence_s"] = round((k + 1) * BIN_WIDTH_NS / 1e9, 6)
                return out
        out["status"] = "censored"
        out["convergence_s"] = horizon_s
        return out

    if h is None or post_500 is None:
        out["status"] = "incomplete_horizon" if post_500 is None else "invalid_reference"
        return out

    lo, hi = level_b * (1.0 - h), level_b * (1.0 + h)
    in_band = [lo <= v <= hi for v in post_500]
    if all(in_band):
        out["status"] = "no_excursion"
        out["convergence_s"] = None
        return out

    streak = 0
    for k, ok in enumerate(in_band):
        streak = streak + 1 if ok else 0
        if streak >= HOLD_BINS:
            hold_start = k - HOLD_BINS + 1
            out["status"] = "converged"
            out["convergence_s"] = round(hold_start * BIN_WIDTH_NS / 1e9, 6)
            return out

    out["status"] = "censored"
    out["convergence_s"] = horizon_s
    return out


def validate_static_hold_rule(static_binned, static_band, path_case, h_override=None):
    """Validate the hold rule at a static control's pseudo-event (design_v2 §6).

    A static control should report ``no_excursion`` or a near-zero convergence
    time (<= ``STATIC_NEAR_ZERO_S``). Returns the estimator result plus
    ``hold_check`` in ``{"pass_no_excursion", "pass_near_zero", "false_excursion", "unavailable"}``.
    """
    res = estimate_bulk_convergence(static_binned, static_band, path_case, h_override=h_override)
    status = res["status"]
    conv = res["convergence_s"]
    if status == "no_excursion":
        check = "pass_no_excursion"
    elif status == "converged" and conv is not None and conv <= STATIC_NEAR_ZERO_S:
        check = "pass_near_zero"
    elif status in ("converged", "censored"):
        check = "false_excursion"
    else:
        check = "unavailable"
    res["hold_check"] = check
    return res


def load_bulk_attempt(attempt_dir):
    """Load one bulk attempt directory and bin its ``application_delivered`` progress."""
    root = Path(attempt_dir)
    req_path = root / "pilot_request.json"
    if not req_path.is_file():
        raise FileNotFoundError("missing pilot_request.json in {}".format(root))
    request = json.loads(req_path.read_text(encoding="utf-8"))
    plan = request["workload_plan"]
    control_path = root / "control.json"
    control = json.loads(control_path.read_text(encoding="utf-8")) if control_path.is_file() else {}
    of_install_path = root / "instruments" / "of_install.json"
    of_install = json.loads(of_install_path.read_text(encoding="utf-8")) if of_install_path.is_file() else None
    event_offset_ns, switch_source = actual_event_offset_ns(control, of_install)

    events_dir = root / "events"
    rows = []
    if events_dir.is_dir():
        for ev_path in sorted(events_dir.glob("*.jsonl")):
            rows.extend(iter_events(ev_path, identity=plan["identity"]))

    deliveries = extract_bulk_deliveries(rows)
    binned = (bin_deliveries(deliveries, event_offset_ns, stop_offset_ns=plan.get("observation_end_offset_ns"))
              if event_offset_ns is not None else None)
    static_band = compute_static_b_band(binned) if binned is not None else None

    quic_counters = None
    if request.get("stack") in ("quiche", "mvfst"):
        try:
            qrows = load_quic_counters(root, request["stack"])
        except (OSError, ValueError) as error:
            quic_counters = dict(status="missing", error=str(error))
        else:
            quic_counters = None if event_offset_ns is None else counter_window(
                qrows, request["stack"], plan["monotonic_origin_ns"], event_offset_ns, QUIC_COUNTER_WINDOW_NS)

    tcp_counters = None
    if request.get("stack") == "tcp_tls" and event_offset_ns is not None:
        tcp_counters = load_tcp_counter_window(root, event_offset_ns)

    return dict(
        event_offset_ns=event_offset_ns,
        switch_source=switch_source,
        tcp_counters=tcp_counters,
        packet_checks=load_packet_checks(root),
        deliveries=deliveries,
        binned=binned,
        static_band=static_band,
        quic_counters=quic_counters,
        control=control,
        plan=plan,
    )
