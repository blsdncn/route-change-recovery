"""Design-v2 campaign discovery, static pairing, aggregation, and summary builder.

Pairs each update run to its same-block static controls per docs/design_v2.md §4,
runs the bulk convergence estimator and page-load comparisons (both global and
per-object partial-freeze thresholds), aggregates QUIC O40 counter bracketing,
and computes 90% paired-t intervals with interpretable-null verdicts.
"""

import hashlib
import json
import math
import statistics
from pathlib import Path

from ..campaign import V2_TRANSITIONS
from ..schema import INCLUDED_STATES, STACKS, V2_STATIC_CASES, V2_UPDATE_CASES
from .bulk import (
    estimate_bulk_convergence,
    load_bulk_attempt,
    pool_cell_band_h,
    validate_static_hold_rule,
)
from .counters import counter_window, load_quic_counters
from .evidence import summarize_manipulation, summarize_transport
from .pageload import (
    FREEZE_WINDOW_NS,
    MIN_FREEZE_GAP_NS,
    TARGET_PAGE_ID,
    _clip,
    _freeze_at_event,
    _gaps,
    _object_spans,
    actual_event_offset_ns,
    compare_pageload_runs,
    load_pageload_attempt,
    quantile,
    realized_fraction,
)
from .stats import (
    BULK_GOODPUT_MARGIN_MBPS,
    DELIVERY_GAP_MARGIN_MS,
    MARGINS_PATH,
    PAGELOAD_PLT_MARGIN_MS,
    STATIC_PAGELOAD_MARGIN_MS,
    ols_slope_interval,
    paired_interval,
)

V2_BULK_UPDATES = ("n0", "du", "dd", "cu", "cd", "c3")
V2_PAGELOAD_UPDATES = ("n0", "du", "dd")
V2_WORKLOADS = ("bulk", "pageload")
STALL_PRE_EVENT_NS = 500_000_000    # 0.5 s before event
STALL_POST_EVENT_NS = 1_500_000_000  # 1.5 s after event
STALL_DELTA_FLAG_FRAC = 0.10
EXCLUSION_FLAG_PP = 10.0             # flag cell exclusion rate > 10 pp from stack overall
CROSS_STACK_PAIRS = (("quiche", "tcp_tls"), ("mvfst", "tcp_tls"), ("mvfst", "quiche"))


def compute_per_object_thresholds_ns(static_run, page_threshold_ns, page_id=TARGET_PAGE_ID):
    """Per-object stall threshold: max(5 ms, p99 of that object's inter-read gaps in static).

    An object with fewer than two reads in the static has no gap distribution;
    it takes the page-wide threshold rather than the bare 5 ms floor. Returns
    ``(thresholds, fallback_object_ids)``.
    """
    requests = static_run.get("_requests") or {}
    progress_by_obj = static_run.get("_progress_by_obj") or {}
    thresholds, fallbacks = {}, []
    for oid, rec in requests.items():
        if rec["page_id"] != page_id:
            continue
        stamps = sorted(ts for ts, _ in progress_by_obj.get(oid, ()))
        if len(stamps) >= 2:
            gaps = [stamps[i + 1] - stamps[i] for i in range(len(stamps) - 1)]
            thresholds[oid] = max(MIN_FREEZE_GAP_NS, int(math.ceil(quantile(gaps, 0.99))))
        else:
            thresholds[oid] = page_threshold_ns
            fallbacks.append(oid)
    return thresholds, sorted(fallbacks)


def compute_partial_freeze_per_object(requests, progress_by_obj, switch_offset_ns,
                                      page_threshold_ns, per_obj_thresholds_ns,
                                      window_ns=FREEZE_WINDOW_NS, page_id=TARGET_PAGE_ID):
    """Partial freeze in [switch, switch + window] using per-object static p99 thresholds.

    Page-wide freeze (S_all) still uses ``page_threshold_ns``; each object's own
    stall gap uses ``per_obj_thresholds_ns[oid]`` (an object absent from the
    static falls back to ``page_threshold_ns``).
    """
    w_start = int(switch_offset_ns)
    w_end = w_start + int(window_ns)
    target = {oid: req for oid, req in requests.items() if req["page_id"] == page_id}
    spans = _object_spans(target, w_end)
    if len(spans) < 2:
        return 0
    deliveries = {oid: [ts for ts, _ in progress_by_obj.get(oid, ())] for oid, _, _ in spans}
    edges = []  # (time, kind, delta); 0=incomplete, 1=obj stalled, 2=page gap
    for oid, s, e in spans:
        obj_thresh = per_obj_thresholds_ns.get(oid, page_threshold_ns)
        for kind, intervals in ((0, [(s, e)]), (1, _gaps(s, e, deliveries[oid], obj_thresh))):
            for x, y in _clip(intervals, w_start, w_end):
                edges += [(x, kind, 1), (y, kind, -1)]
    page_gaps = _gaps(min(s for _, s, _ in spans), max(e for _, _, e in spans),
                      [t for ts in deliveries.values() for t in ts], page_threshold_ns)
    for x, y in _clip(page_gaps, w_start, w_end):
        edges += [(x, 2, 1), (y, 2, -1)]
    edges.sort()
    counts = [0, 0, 0]
    partial_ns = 0
    prev = None
    for t, kind, delta in edges:
        if prev is not None and t > prev:
            incomplete, stalled, page_gap = counts
            if incomplete >= 2 and not page_gap and 1 <= stalled < incomplete:
                partial_ns += t - prev
        counts[kind] += delta
        prev = t
    return partial_ns


def compare_pageload_both_thresholds(target_run, static_run):
    """Run ``compare_pageload_runs`` plus the per-object partial-freeze threshold variant."""
    comp = compare_pageload_runs(target_run, static_run)
    page_thresh = comp["freeze_threshold_ns"]
    per_obj_thresh, fallbacks = compute_per_object_thresholds_ns(
        static_run, page_thresh, page_id=static_run["target_page"])

    t_sw = target_run.get("switch_offset_ns")
    s_sw = static_run.get("switch_offset_ns")
    t_part = (None if t_sw is None else compute_partial_freeze_per_object(
        target_run["_requests"], target_run["_progress_by_obj"], t_sw,
        page_thresh, per_obj_thresh, page_id=target_run["target_page"]))
    s_part = (None if s_sw is None else compute_partial_freeze_per_object(
        static_run["_requests"], static_run["_progress_by_obj"], s_sw,
        page_thresh, per_obj_thresh, page_id=static_run["target_page"]))

    comp["partial_freeze_per_object_ns"] = t_part
    comp["static_partial_freeze_per_object_ns"] = s_part
    comp["extra_partial_freeze_per_object_ns"] = (
        None if t_part is None or s_part is None else t_part - s_part
    )
    comp["per_object_threshold_fallbacks"] = fallbacks
    comp["per_object_threshold_median_ns"] = (
        quantile(list(per_obj_thresh.values()), 0.5) if per_obj_thresh else None
    )
    return comp


def _classify_run_outcome(summary):
    """Return (is_valid, outcome_label) from a run's summary.json."""
    if summary is None:
        return False, "missing_summary"
    state = summary.get("state")
    elig = (summary.get("validation") or {}).get("eligibility")
    if state in INCLUDED_STATES and elig == "included":
        return True, "valid"
    fc = summary.get("infrastructure_failure_class")
    if fc:
        return False, fc
    return False, state or "unknown_invalid"


def discover_v2_runs(results_root):
    """Discover attempts under a ledger root (or attempts dir) and select the final attempt per run.

    Returns ``dict(campaign=..., runs=[...], total_attempts=int)`` where each entry in
    ``runs`` has ``run_id``, ``attempt_id``, ``attempt_dir``, ``cell``, ``summary``,
    ``valid``, ``outcome``, and ``attempts_count``.
    """
    root = Path(results_root)
    campaign_doc = None
    camp_path = root / "campaign.json"
    if camp_path.is_file():
        campaign_doc = json.loads(camp_path.read_text(encoding="utf-8"))

    claims_by_attempt = {}
    claims_dir = root / "claims"
    if claims_dir.is_dir():
        for cp in sorted(claims_dir.glob("*.json")):
            try:
                claim = json.loads(cp.read_text(encoding="utf-8"))
                claims_by_attempt[claim["attempt_id"]] = claim
            except (OSError, ValueError, KeyError):
                continue

    attempts_dir = root / "attempts"
    if attempts_dir.is_dir():
        candidate_dirs = sorted(p for p in attempts_dir.iterdir() if p.is_dir())
    elif (root / "summary.json").is_file() or (root / "pilot_request.json").is_file():
        candidate_dirs = [root]
    else:
        candidate_dirs = sorted(
            p for p in root.iterdir()
            if p.is_dir() and ((p / "summary.json").is_file() or (p / "pilot_request.json").is_file())
        )

    by_run = {}
    total_attempts = 0
    for adir in candidate_dirs:
        sum_path = adir / "summary.json"
        req_path = adir / "pilot_request.json"
        summary = json.loads(sum_path.read_text(encoding="utf-8")) if sum_path.is_file() else None
        req = json.loads(req_path.read_text(encoding="utf-8")) if req_path.is_file() else None
        if summary is None and req is None:
            continue
        total_attempts += 1
        attempt_id = (summary or {}).get("attempt_id") or adir.name
        claim = claims_by_attempt.get(attempt_id)
        run_id = ((summary or {}).get("run_id")
                  or (claim or {}).get("run_id")
                  or ((req or {}).get("workload_plan") or {}).get("identity", {}).get("run_id")
                  or attempt_id)
        cell = (summary or {}).get("cell") or (req or {}).get("cell") or {}
        valid, outcome = _classify_run_outcome(summary)
        order_key = (claim["index"] if claim and "index" in claim else -1, attempt_id)
        by_run.setdefault(run_id, []).append((order_key, dict(
            run_id=run_id,
            attempt_id=attempt_id,
            attempt_dir=adir,
            cell=cell,
            summary=summary,
            valid=valid,
            outcome=outcome,
            run_order=claim["index"] if claim and "index" in claim else None,
        )))

    runs = []
    attempts = []
    for run_id in sorted(by_run):
        entries = sorted(by_run[run_id], key=lambda pair: pair[0])
        chosen = entries[-1][1]
        chosen["attempts_count"] = len(entries)
        chosen["superseded_outcomes"] = [entry["outcome"] for _, entry in entries[:-1]]
        runs.append(chosen)
        attempts.extend(entry for _, entry in entries)

    # ``attempts`` keeps retried-away attempts so stalls behind a retry stay visible.
    return dict(campaign=campaign_doc, runs=runs, attempts=attempts, total_attempts=total_attempts)


def pair_block_runs(runs):
    """Map every update run to its same-block source and destination-B static controls (§4).

    Returns ``dict(paired=[...], unpaired=[...], statics=[...], invalid_updates=[...])``.
    A valid update whose source or destination static is missing or invalid is
    placed in ``unpaired`` with explicit reasons, never silently dropped.
    """
    static_index = {}   # (block_id, stack, workload, path_case) -> run
    statics = []
    updates = []

    for run in runs:
        cell = run["cell"]
        case = cell.get("path_case")
        key = (cell.get("block_id"), cell.get("stack"), cell.get("workload"), case)
        if case in V2_STATIC_CASES:
            static_index[key] = run
            statics.append(run)
        elif case in V2_UPDATE_CASES:
            updates.append(run)

    paired = []
    unpaired = []
    invalid_updates = []
    for run in updates:
        cell = run["cell"]
        block_id = cell.get("block_id")
        stack = cell.get("stack")
        workload = cell.get("workload")
        case = cell.get("path_case")
        if not run["valid"]:
            invalid_updates.append(run)
            continue
        source_case, dest_case = V2_TRANSITIONS[case]
        src_run = static_index.get((block_id, stack, workload, source_case))
        dst_run = static_index.get((block_id, stack, workload, dest_case))
        reasons = []
        if src_run is None:
            reasons.append("missing_static_source:{}".format(source_case))
        elif not src_run["valid"]:
            reasons.append("invalid_static_source:{} ({})".format(source_case, src_run["outcome"]))
        if dest_case != source_case:
            if dst_run is None:
                reasons.append("missing_static_b:{}".format(dest_case))
            elif not dst_run["valid"]:
                reasons.append("invalid_static_b:{} ({})".format(dest_case, dst_run["outcome"]))
        if reasons:
            unpaired.append(dict(
                run=run,
                source_case=source_case,
                dest_case=dest_case,
                reasons=reasons,
            ))
        else:
            paired.append(dict(
                block_id=block_id,
                stack=stack,
                workload=workload,
                path_case=case,
                update_run=run,
                source_case=source_case,
                dest_case=dest_case,
                source_static=src_run,
                dest_static=dst_run,
            ))

    return dict(paired=paired, unpaired=unpaired, statics=statics, invalid_updates=invalid_updates)


def _inspect_quic_counters_any(run):
    """Best-effort O40 QUIC counter bracketing check for any QUIC attempt."""
    stack = run["cell"].get("stack")
    if stack not in ("quiche", "mvfst"):
        return None
    adir = Path(run["attempt_dir"])
    req_path = adir / "pilot_request.json"
    if not req_path.is_file():
        return dict(status="missing", error="missing pilot_request.json")
    request = json.loads(req_path.read_text(encoding="utf-8"))
    plan = request.get("workload_plan") or {}
    origin_ns = plan.get("monotonic_origin_ns")
    ctrl_path = adir / "control.json"
    control = json.loads(ctrl_path.read_text(encoding="utf-8")) if ctrl_path.is_file() else {}
    of_path = adir / "instruments" / "of_install.json"
    of_install = json.loads(of_path.read_text(encoding="utf-8")) if of_path.is_file() else None
    event_ns, _ = actual_event_offset_ns(control, of_install)
    if event_ns is None or origin_ns is None:
        return dict(status="no_switch")
    try:
        rows = load_quic_counters(adir, stack)
    except (OSError, ValueError) as error:
        return dict(status="missing", error=str(error))
    return counter_window(rows, stack, origin_ns, event_ns, FREEZE_WINDOW_NS)


def _summarize_quic_bracketing(runs, loaded_counters):
    """Summarize O40 QUIC counter bracketing counts by (stack, workload)."""
    rows_out = {}
    for run in runs:
        stack = run["cell"].get("stack")
        workload = run["cell"].get("workload")
        if stack not in ("quiche", "mvfst"):
            continue
        key = (stack, workload)
        rec = rows_out.setdefault(key, dict(
            stack=stack, workload=workload,
            runs_total=0, runs_no_switch=0, runs_missing=0,
            conn_ok=0, conn_gap_too_wide=0, conn_unbracketed=0,
        ))
        rec["runs_total"] += 1
        qc = loaded_counters.get(run["attempt_id"])
        if qc is None:
            qc = _inspect_quic_counters_any(run)
        if not isinstance(qc, dict) or qc.get("status") == "no_switch":
            rec["runs_no_switch"] += 1
        elif qc.get("status") == "missing":
            rec["runs_missing"] += 1
        else:
            for conn_info in qc.values():
                if not isinstance(conn_info, dict):
                    continue
                st = conn_info.get("status")
                if st == "ok":
                    rec["conn_ok"] += 1
                elif st == "gap_too_wide":
                    rec["conn_gap_too_wide"] += 1
                elif st == "unbracketed":
                    rec["conn_unbracketed"] += 1
    return [rows_out[k] for k in sorted(rows_out)]


def _summarize_tcp_bracketing(runs, loaded):
    """TCP switch-window bracketing per (workload, endpoint) over loaded valid runs."""
    rows_out = {}
    for run in runs:
        if run["cell"].get("stack") != "tcp_tls" or run["attempt_id"] not in loaded:
            continue
        windows = loaded[run["attempt_id"]].get("tcp_counters")
        for host in ("h8", "h1"):
            key = (run["cell"].get("workload"), host)
            rec = rows_out.setdefault(key, dict(
                stack="tcp_tls", workload=key[0], host=host, runs_total=0, runs_no_switch=0,
                ok=0, gap_too_wide=0, unbracketed=0, counter_regressed=0))
            rec["runs_total"] += 1
            if windows is None:
                rec["runs_no_switch"] += 1
            else:
                status = (windows.get(host) or {}).get("status", "unbracketed")
                rec[status] = rec.get(status, 0) + 1
    return [rows_out[k] for k in sorted(rows_out)]


def _summarize_manipulation(runs, loaded):
    """One row per loaded valid N0/DU/DD update: packet-check status and per-flow results."""
    rows = []
    for run in runs:
        cell = run["cell"]
        if cell.get("path_case") not in ("n0", "du", "dd") or run["attempt_id"] not in loaded:
            continue
        checks = loaded[run["attempt_id"]].get("packet_checks") or {}
        flows = checks.get("flows") or {}
        ok = [f for f in flows.values() if f.get("status") == "ok"]
        captures = checks.get("captures") or {}

        def worst(field):
            vals = [f[field] for f in ok if f.get(field) is not None]
            return max(vals) if vals else None

        rows.append(dict(
            block_id=cell.get("block_id"), stack=cell.get("stack"), workload=cell.get("workload"),
            path_case=cell.get("path_case"), status=checks.get("status", "missing"),
            reason=checks.get("reason") or "; ".join(
                "{}: {}".format(h, c["error"]) for h, c in sorted(captures.items()) if c.get("error")) or None,
            flows_total=len(flows), flows_ok=len(ok),
            hole_packets_max=worst("hole_packets"),
            receiver_reordered_max=worst("receiver_reordered_packets"),
            ack_gap_ms_max=None if worst("ack_gap_ns") is None else worst("ack_gap_ns") / 1e6,
            overtaking_depth_max=worst("receiver_overtaking_depth"),
            capture_cpu_s=sum(c.get("child_cpu_seconds") or 0.0 for c in captures.values()) if captures else None,
            capture_bytes=sum(c.get("bytes") or 0 for c in captures.values()) if captures else None,
        ))
    return rows


def _summarize_outcomes(runs, unpaired):
    """Run-outcome summary by (stack, workload) and overall totals."""
    unpaired_ids = {item["run"]["run_id"] for item in unpaired}
    by_sw = {}
    totals = dict(total=0, valid=0, paired_valid=0, unpaired=0,
                  timing_stall=0, readiness_timeout=0, other_invalid=0, other_breakdown={},
                  superseded_attempts=0, superseded_timing_stall=0)

    for run in runs:
        cell = run["cell"]
        key = (cell.get("stack", "unknown"), cell.get("workload", "unknown"))
        rec = by_sw.setdefault(key, dict(
            stack=key[0], workload=key[1],
            total=0, valid=0, unpaired=0,
            timing_stall=0, readiness_timeout=0, other_invalid=0,
            superseded_attempts=0, superseded_timing_stall=0,
        ))
        rec["total"] += 1
        totals["total"] += 1
        # Earlier attempts replaced by a retry: counted here, never hidden.
        prior = run.get("superseded_outcomes") or []
        prior_stalls = sum(1 for out in prior if out == "timing_stall")
        for target in (rec, totals):
            target["superseded_attempts"] += len(prior)
            target["superseded_timing_stall"] += prior_stalls
        if run["valid"]:
            rec["valid"] += 1
            totals["valid"] += 1
            if run["run_id"] in unpaired_ids:
                rec["unpaired"] += 1
                totals["unpaired"] += 1
            else:
                totals["paired_valid"] += 1
        else:
            out = run["outcome"]
            if out == "timing_stall":
                rec["timing_stall"] += 1
                totals["timing_stall"] += 1
            elif out == "readiness_timeout":
                rec["readiness_timeout"] += 1
                totals["readiness_timeout"] += 1
            else:
                rec["other_invalid"] += 1
                totals["other_invalid"] += 1
                totals["other_breakdown"][out] = totals["other_breakdown"].get(out, 0) + 1

    unpaired_details = [
        dict(
            run_id=u["run"]["run_id"],
            block_id=u["run"]["cell"].get("block_id"),
            stack=u["run"]["cell"].get("stack"),
            workload=u["run"]["cell"].get("workload"),
            path_case=u["run"]["cell"].get("path_case"),
            source_case=u["source_case"],
            dest_case=u["dest_case"],
            reasons=u["reasons"],
        )
        for u in unpaired
    ]
    return dict(
        by_stack_workload=[by_sw[k] for k in sorted(by_sw)],
        totals=totals,
        unpaired_details=unpaired_details,
    )


def _safe_mean(values):
    nums = [v for v in values if v is not None]
    return statistics.mean(nums) if nums else None


def _mean_series(series_list):
    """Elementwise mean across equal-length numeric series (None if empty)."""
    if not series_list:
        return []
    length = min(len(s) for s in series_list)
    return [statistics.mean(s[i] for s in series_list) for i in range(length)]


def _dist_summary(values):
    nums = [float(v) for v in values if v is not None]
    if not nums:
        return dict(n=0, min=None, median=None, p95=None, max=None, values=[])
    return dict(
        n=len(nums),
        min=min(nums),
        median=quantile(nums, 0.5),
        p95=quantile(nums, 0.95),
        max=max(nums),
        values=nums,
    )


def _summarize_drift(runs, loaded_bulk, loaded_pageload, blocks):
    """O46 check (a): drift of key static metrics across block index and run order."""
    block_idx = {b: i for i, b in enumerate(blocks)}
    fallback_order = {r["attempt_id"]: i for i, r in enumerate(sorted(runs, key=lambda r: r["attempt_id"]))}
    grouped = {}
    for run in runs:
        if not run["valid"]:
            continue
        cell = run["cell"]
        case = cell.get("path_case")
        if case not in V2_STATIC_CASES:
            continue
        wl = cell.get("workload")
        aid = run["attempt_id"]
        if wl == "bulk":
            loaded = loaded_bulk.get(aid)
            val = (loaded.get("static_band") or {}).get("level_mbps") if loaded else None
            metric, unit, margin = "goodput_0_8s_mbps", "Mbit/s", BULK_GOODPUT_MARGIN_MBPS
        elif wl == "pageload":
            loaded = loaded_pageload.get(aid)
            p3 = loaded.get("p3") if loaded else None
            val = (p3["plt_ns"] / 1e6) if (p3 and p3.get("plt_ns") is not None) else None
            metric, unit = "p3_plt_ms", "ms"
            margin = STATIC_PAGELOAD_MARGIN_MS[case]
        else:
            continue
        if val is None:
            continue
        b_id = cell.get("block_id")
        b_i = block_idx.get(b_id)
        r_ord = run["run_order"] if run.get("run_order") is not None else fallback_order[aid]
        key = (cell.get("stack"), wl, case)
        grouped.setdefault(key, (metric, unit, margin, []))[3].append(
            dict(block_id=b_id, block_index=b_i, run_order=r_ord, value=float(val))
        )

    rows = []
    for (stack, wl, case), (metric, unit, margin, pts) in sorted(grouped.items()):
        pts.sort(key=lambda p: (p["block_index"] if p["block_index"] is not None else -1, p["run_order"]))
        by_block = ols_slope_interval(
            [p["block_index"] for p in pts], [p["value"] for p in pts], margin=margin
        )
        by_order = ols_slope_interval(
            [p["run_order"] for p in pts], [p["value"] for p in pts], margin=margin
        )
        rows.append(dict(
            stack=stack,
            workload=wl,
            path_case=case,
            metric=metric,
            unit=unit,
            margin=margin,
            n=len(pts),
            mean=statistics.mean(p["value"] for p in pts),
            by_block=by_block,
            by_run_order=by_order,
            flagged=bool(by_block["flagged"] or by_order["flagged"]),
            points=pts,
        ))
    return dict(
        flagged_count=sum(1 for r in rows if r["flagged"]),
        cells=rows,
    )


def _run_event_offset_ns(run, loaded_all):
    loaded = loaded_all.get(run["attempt_id"])
    if loaded is not None:
        if "event_offset_ns" in loaded:
            return loaded["event_offset_ns"]
        if "switch_offset_ns" in loaded:
            return loaded["switch_offset_ns"]
    adir = Path(run["attempt_dir"])
    ctrl_path = adir / "control.json"
    control = json.loads(ctrl_path.read_text(encoding="utf-8")) if ctrl_path.is_file() else {}
    of_path = adir / "instruments" / "of_install.json"
    of_install = json.loads(of_path.read_text(encoding="utf-8")) if of_path.is_file() else None
    event_ns, _ = actual_event_offset_ns(control, of_install)
    return event_ns


def _summarize_condition_stalls(runs, loaded_all):
    """O46 check (b): StallSampler events within [event - 0.5 s, event + 1.5 s] per condition.

    Pass every attempt (retried-away ones too): a stalled attempt is excluded and
    retried, so final attempts alone would almost never show a stall.
    """
    by_cond = {}
    for run in runs:
        cell = run["cell"]
        key = (cell.get("stack"), cell.get("workload"), cell.get("path_case"))
        rec = by_cond.setdefault(key, dict(
            stack=key[0], workload=key[1], path_case=key[2],
            runs_total=0, runs_checked=0, runs_missing=0, runs_with_stall_near_event=0,
        ))
        rec["runs_total"] += 1
        stall_path = Path(run["attempt_dir"]) / "instruments" / "stall_detector.json"
        event_ns = _run_event_offset_ns(run, loaded_all)
        if not stall_path.is_file() or event_ns is None:
            rec["runs_missing"] += 1
            continue
        try:
            doc = json.loads(stall_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            rec["runs_missing"] += 1
            continue
        rec["runs_checked"] += 1
        thresh = float(doc["threshold_ms"]) if doc.get("threshold_ms") is not None else 5.0
        lo = int(event_ns) - STALL_PRE_EVENT_NS
        hi = int(event_ns) + STALL_POST_EVENT_NS
        hit = False
        for item in doc.get("top_stalls") or ():
            ov = item.get("oversleep_ms")
            off = item.get("offset_ns")
            if ov is not None and float(ov) > thresh and off is not None and lo <= int(off) <= hi:
                hit = True
                break
        if hit:
            rec["runs_with_stall_near_event"] += 1

    per_condition = []
    for key in sorted(by_cond):
        rec = by_cond[key]
        rec["fraction"] = (
            rec["runs_with_stall_near_event"] / float(rec["runs_checked"])
            if rec["runs_checked"] > 0 else None
        )
        per_condition.append(rec)

    comparisons = []
    for (stack, wl, case), upd in sorted(by_cond.items()):
        if case not in V2_TRANSITIONS:
            continue
        src_case, dst_case = V2_TRANSITIONS[case]
        static_cases = sorted({src_case, dst_case})
        s_checked = 0
        s_hits = 0
        for sc in static_cases:
            srec = by_cond.get((stack, wl, sc))
            if srec:
                s_checked += srec["runs_checked"]
                s_hits += srec["runs_with_stall_near_event"]
        s_frac = (s_hits / float(s_checked)) if s_checked > 0 else None
        u_frac = upd["fraction"]
        delta_fraction = None if u_frac is None or s_frac is None else u_frac - s_frac
        comparisons.append(dict(
            stack=stack,
            workload=wl,
            path_case=case,
            update_checked=upd["runs_checked"],
            update_stalls=upd["runs_with_stall_near_event"],
            update_fraction=u_frac,
            paired_static_cases=static_cases,
            paired_static_checked=s_checked,
            paired_static_stalls=s_hits,
            paired_static_fraction=s_frac,
            delta_fraction=delta_fraction,
            flagged=delta_fraction is not None and abs(delta_fraction) > STALL_DELTA_FLAG_FRAC,
        ))

    return dict(
        window_pre_s=STALL_PRE_EVENT_NS / 1e9,
        window_post_s=STALL_POST_EVENT_NS / 1e9,
        per_condition=per_condition,
        update_vs_paired_static=comparisons,
    )


def _summarize_exclusion_by_condition(runs):
    """O46 check (c): excluded rate per stack x cell, flagged if >10 pp from stack overall.

    Pass every attempt: retries would otherwise hide condition-dependent failures.
    """
    by_stack = {}
    by_cell = {}
    for run in runs:
        cell = run["cell"]
        stack = cell.get("stack", "unknown")
        wl = cell.get("workload", "unknown")
        case = cell.get("path_case", "unknown")
        srec = by_stack.setdefault(stack, dict(stack=stack, total=0, excluded=0))
        crec = by_cell.setdefault((stack, wl, case), dict(stack=stack, workload=wl, path_case=case, total=0, excluded=0))
        srec["total"] += 1
        crec["total"] += 1
        if not run["valid"]:
            srec["excluded"] += 1
            crec["excluded"] += 1

    stack_rates = {}
    stack_rows = []
    for stack in sorted(by_stack):
        srec = by_stack[stack]
        rate = srec["excluded"] / float(srec["total"]) if srec["total"] else 0.0
        srec["excluded_rate"] = rate
        stack_rates[stack] = rate
        stack_rows.append(srec)

    cell_rows = []
    for key in sorted(by_cell):
        crec = by_cell[key]
        rate = crec["excluded"] / float(crec["total"]) if crec["total"] else 0.0
        srate = stack_rates[crec["stack"]]
        delta_pp = (rate - srate) * 100.0
        crec.update(
            excluded_rate=rate,
            stack_excluded_rate=srate,
            delta_pp=delta_pp,
            flagged=abs(delta_pp) > EXCLUSION_FLAG_PP,
        )
        cell_rows.append(crec)

    return dict(
        threshold_pp=EXCLUSION_FLAG_PP,
        unit="attempt",
        flagged_count=sum(1 for r in cell_rows if r["flagged"]),
        by_stack=stack_rows,
        by_cell=cell_rows,
    )


def _summarize_noise_floor(pairing, loaded_pageload, static_hold_rows):
    """O46 check (d): static runs' own freeze, partial freeze, and bulk band excursion."""
    bulk_grouped = {}
    for row in static_hold_rows:
        key = (row["stack"], row["path_case"])
        bulk_grouped.setdefault(key, []).append(row)

    bulk_floor = []
    for (stack, case), items in sorted(bulk_grouped.items()):
        n = len(items)
        no_exc = sum(1 for r in items if r["hold_check"] == "pass_no_excursion")
        near_zero = sum(1 for r in items if r["hold_check"] == "pass_near_zero")
        false_exc = sum(1 for r in items if r["hold_check"] == "false_excursion")
        unavail = sum(1 for r in items if r["hold_check"] == "unavailable")
        checked = n - unavail
        bulk_floor.append(dict(
            stack=stack,
            path_case=case,
            n=n,
            no_excursion=no_exc,
            near_zero=near_zero,
            false_excursion=false_exc,
            unavailable=unavail,
            excursion_rate=((near_zero + false_exc) / float(checked)) if checked > 0 else None,
            false_excursion_rate=(false_exc / float(checked)) if checked > 0 else None,
            band_h=items[0]["band_h"],
            convergence_values_s=[r["convergence_s"] for r in items],
        ))

    pl_grouped = {}
    for run in pairing["statics"]:
        if not run["valid"] or run["cell"].get("workload") != "pageload":
            continue
        loaded = loaded_pageload.get(run["attempt_id"])
        if not loaded or loaded.get("switch_offset_ns") is None:
            continue
        thresh_ns = max(MIN_FREEZE_GAP_NS, int(math.ceil(loaded.get("p99_inter_read_gap_ns") or 0.0)))
        fr_ns, part_global_ns = _freeze_at_event(loaded, thresh_ns)
        per_obj_thresh, _ = compute_per_object_thresholds_ns(loaded, thresh_ns, page_id=loaded["target_page"])
        part_per_obj_ns = compute_partial_freeze_per_object(
            loaded["_requests"], loaded["_progress_by_obj"], loaded["switch_offset_ns"],
            thresh_ns, per_obj_thresh, page_id=loaded["target_page"],
        )
        key = (run["cell"]["stack"], run["cell"]["path_case"])
        pl_grouped.setdefault(key, []).append(dict(
            freeze_ms=None if fr_ns is None else fr_ns / 1e6,
            partial_global_ms=None if part_global_ns is None else part_global_ns / 1e6,
            partial_per_object_ms=None if part_per_obj_ns is None else part_per_obj_ns / 1e6,
        ))

    pageload_floor = []
    for (stack, case), items in sorted(pl_grouped.items()):
        pageload_floor.append(dict(
            stack=stack,
            path_case=case,
            n=len(items),
            freeze_ms=_dist_summary([x["freeze_ms"] for x in items]),
            partial_freeze_global_ms=_dist_summary([x["partial_global_ms"] for x in items]),
            partial_freeze_per_object_ms=_dist_summary([x["partial_per_object_ms"] for x in items]),
        ))

    return dict(bulk=bulk_floor, pageload=pageload_floor)


def _campaign_provenance(results_root):
    root = Path(results_root)
    for path in (root / "campaign_manifest.json", root.parent / (root.name + ".campaign_manifest.json")):
        if path.is_file():
            manifest = json.loads(path.read_text(encoding="utf-8"))
            return {k: manifest.get(k) for k in (
                "commit", "source_tree", "config_sha256", "preregistration_sha256",
                "lock_files", "platform_qualification",
            )}
    return None


def _summarize_platform(attempts):
    maxima, steal = [], []
    for run in attempts:
        stall_path = Path(run["attempt_dir"]) / "instruments" / "stall_detector.json"
        try:
            stall = json.loads(stall_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            stall = {}
        extensions = (run["summary"] or {}).get("extensions") or {}
        fallback = extensions.get("stall_detector") or {}
        for key, values in (("max_oversleep_ms", maxima), ("steal_pct", steal)):
            value = (stall or {}).get(key)
            if value is None:
                value = fallback.get(key)
            if isinstance(value, (int, float)) and math.isfinite(value):
                values.append(value)
    return dict(
        attempts_total=len(attempts),
        attempts_with_stall_max=len(maxima),
        attempts_with_steal=len(steal),
        stall_max_ms=max(maxima, default=None),
        stall_max_p95_ms=quantile(maxima, 0.95),
        guest_steal_max_pct=max(steal, default=None),
    )


def analyze_v2_results(results_root):
    """Run the complete design-v2 analysis on ``results_root`` and return a JSON-safe dict."""
    discovered = discover_v2_runs(results_root)
    runs = discovered["runs"]
    pairing = pair_block_runs(runs)
    outcomes = _summarize_outcomes(runs, pairing["unpaired"])

    blocks = sorted({r["cell"].get("block_id") for r in runs if r["cell"].get("block_id")})
    campaign = discovered["campaign"] or {}
    meta = dict(
        results_root=str(Path(results_root)),
        campaign_id=(campaign.get("config") or {}).get("campaign_id")
                    or (runs[0]["summary"].get("campaign_id") if runs and runs[0]["summary"] else "unknown"),
        purpose=(campaign.get("config") or {}).get("purpose")
                or (runs[0]["summary"].get("purpose") if runs and runs[0]["summary"] else "unknown"),
        blocks=blocks,
        n_blocks=len(blocks),
        n_runs=len(runs),
        total_attempts=discovered["total_attempts"],
        provenance=_campaign_provenance(results_root),
        platform=_summarize_platform(discovered["attempts"]),
        banner="DEV / PRELIMINARY: not formal evidence",
        margins=dict(
            path=MARGINS_PATH.name,
            sha256=hashlib.sha256(MARGINS_PATH.read_bytes()).hexdigest(),
            bulk_goodput_0_3s_mbps=BULK_GOODPUT_MARGIN_MBPS,
            bulk_cohort_max_gap_ms=DELIVERY_GAP_MARGIN_MS,
            pageload_extra_plt_ms={k: v[0] for k, v in PAGELOAD_PLT_MARGIN_MS.items()},
            static_pageload_drift_ms=STATIC_PAGELOAD_MARGIN_MS,
        ),
    )

    loaded_bulk = {}
    loaded_pageload = {}
    loaded_counters = {}
    load_errors = []

    # Load all valid runs.
    for run in runs:
        if not run["valid"]:
            continue
        wl = run["cell"].get("workload")
        aid = run["attempt_id"]
        try:
            if wl == "bulk":
                loaded = load_bulk_attempt(run["attempt_dir"])
                loaded_bulk[aid] = loaded
                if loaded.get("quic_counters") is not None:
                    loaded_counters[aid] = loaded["quic_counters"]
            elif wl == "pageload":
                loaded = load_pageload_attempt(run["attempt_dir"])
                loaded_pageload[aid] = loaded
                if loaded.get("quic_counters") is not None:
                    loaded_counters[aid] = loaded["quic_counters"]
        except (OSError, ValueError, KeyError) as error:
            load_errors.append(dict(run_id=run["run_id"], attempt_id=aid, error=str(error)))

    # 1. Pool per-cell band h across valid static bulk runs.
    static_bands_by_cell = {}
    for run in pairing["statics"]:
        if not run["valid"] or run["cell"].get("workload") != "bulk":
            continue
        loaded = loaded_bulk.get(run["attempt_id"])
        if loaded and loaded.get("static_band"):
            cell_key = (run["cell"]["stack"], run["cell"]["path_case"])
            static_bands_by_cell.setdefault(cell_key, []).append(loaded["static_band"])
    cell_h = {k: pool_cell_band_h(bands) for k, bands in static_bands_by_cell.items()}

    # 2. Static hold-rule validation at pseudo-events.
    static_hold_rows = []
    for run in pairing["statics"]:
        if not run["valid"] or run["cell"].get("workload") != "bulk":
            continue
        loaded = loaded_bulk.get(run["attempt_id"])
        if not loaded or loaded["binned"] is None:
            continue
        stack = run["cell"]["stack"]
        case = run["cell"]["path_case"]
        res = validate_static_hold_rule(
            loaded["binned"], loaded["static_band"], case, h_override=cell_h.get((stack, case))
        )
        static_hold_rows.append(dict(
            block_id=run["cell"]["block_id"],
            stack=stack,
            path_case=case,
            status=res["status"],
            convergence_s=res["convergence_s"],
            band_h=res["band_h"],
            level_mbps=res["static_b_level_mbps"],
            hold_check=res["hold_check"],
        ))
    static_hold_summary = dict(
        total=len(static_hold_rows),
        pass_no_excursion=sum(1 for r in static_hold_rows if r["hold_check"] == "pass_no_excursion"),
        pass_near_zero=sum(1 for r in static_hold_rows if r["hold_check"] == "pass_near_zero"),
        false_excursion=sum(1 for r in static_hold_rows if r["hold_check"] == "false_excursion"),
        unavailable=sum(1 for r in static_hold_rows if r["hold_check"] == "unavailable"),
        rows=static_hold_rows,
    )

    unanalyzed = []

    def skip(pair, reason):
        run = pair["update_run"]
        unanalyzed.append(dict(run_id=run["run_id"], block_id=pair["block_id"], stack=pair["stack"],
                               workload=pair["workload"], path_case=pair["path_case"], reason=reason))

    # 3. Bulk paired estimates and per-(stack, condition) aggregation.
    bulk_pairs = []
    bulk_by_cell = {}
    for pair in pairing["paired"]:
        if pair["workload"] != "bulk":
            continue
        upd_loaded = loaded_bulk.get(pair["update_run"]["attempt_id"])
        dst_loaded = loaded_bulk.get(pair["dest_static"]["attempt_id"])
        if not upd_loaded or not dst_loaded:
            skip(pair, "update or static-B failed to load (see load errors)")
            continue
        if upd_loaded["binned"] is None or dst_loaded["binned"] is None:
            skip(pair, "no event time: update {}, static-B {}".format(
                upd_loaded["switch_source"], dst_loaded["switch_source"]))
            continue
        stack = pair["stack"]
        case = pair["path_case"]
        dst_case = pair["dest_case"]
        est = estimate_bulk_convergence(
            upd_loaded["binned"],
            dst_loaded["static_band"],
            case,
            h_override=cell_h.get((stack, dst_case)),
            update_deliveries=upd_loaded["deliveries"],
            event_offset_ns=upd_loaded["event_offset_ns"],
            static_deliveries=dst_loaded["deliveries"],
            static_event_offset_ns=dst_loaded["event_offset_ns"],
            static_horizon_ns=dst_loaded["binned"]["horizon_ns"],
        )
        rec = dict(
            block_id=pair["block_id"],
            stack=stack,
            path_case=case,
            source_case=pair["source_case"],
            dest_case=dst_case,
            rule=est["rule"],
            status=est["status"],
            convergence_s=est["convergence_s"],
            horizon_s=est["horizon_s"],
            static_b_level_mbps=est["static_b_level_mbps"],
            band_h=est["band_h"],
            band_low_mbps=est["band_low_mbps"],
            band_high_mbps=est["band_high_mbps"],
            ramp_target_mbps=est["ramp_target_mbps"],
            shortfall_0_3s_mbit=est["shortfall_0_3s_mbit"],
            goodput_0_3s_mbps=est["goodput_0_3s_mbps"],
            goodput_0_3s_delta_mbps=est["goodput_0_3s_delta_mbps"],
            cohort_max_gap_ms=est["cohort_max_gap_ms"],
            worst_flow_max_gap_ms=est["worst_flow_max_gap_ms"],
            per_flow_max_gap_ms=est["per_flow_max_gap_ms"],
            static_cohort_max_gap_ms=est["static_cohort_max_gap_ms"],
            cohort_max_gap_delta_ms=est["cohort_max_gap_delta_ms"],
            bin_starts_s=upd_loaded["binned"]["bin_starts_s"],
            smoothed_500ms_mbps=est["smoothed_500ms_mbps"],
            smoothed_1000ms_mbps=est["smoothed_1000ms_mbps"],
            static_smoothed_500ms_mbps=dst_loaded["static_band"]["smoothed_mbps"],
        )
        bulk_pairs.append(rec)
        bulk_by_cell.setdefault((stack, case), []).append(rec)

    bulk_cells = []
    for stack in STACKS:
        for case in V2_BULK_UPDATES:
            items = bulk_by_cell.get((stack, case), [])
            if not items:
                continue
            conv_vals = [x["convergence_s"] for x in items if x["status"] == "converged" and x["convergence_s"] is not None]
            status_counts = {}
            for x in items:
                status_counts[x["status"]] = status_counts.get(x["status"], 0) + 1
            shortfall_ci = paired_interval([x["shortfall_0_3s_mbit"] for x in items])
            goodput_delta_ci = paired_interval(
                [x["goodput_0_3s_delta_mbps"] for x in items],
                margin=BULK_GOODPUT_MARGIN_MBPS,
            )
            gap_delta_ci = paired_interval(
                [x["cohort_max_gap_delta_ms"] for x in items],
                margin=DELIVERY_GAP_MARGIN_MS,
            )
            mean_level_b = _safe_mean(x["static_b_level_mbps"] for x in items)
            band_h = items[0]["band_h"]
            bulk_cells.append(dict(
                stack=stack,
                path_case=case,
                source_case=items[0]["source_case"],
                dest_case=items[0]["dest_case"],
                rule=items[0]["rule"],
                n_paired=len(items),
                status_counts=status_counts,
                convergence_median_s=statistics.median(conv_vals) if conv_vals else None,
                convergence_values_s=[x["convergence_s"] for x in items],
                static_b_level_mbps=mean_level_b,
                band_h=band_h,
                band_low_mbps=(mean_level_b * (1.0 - band_h)) if (mean_level_b is not None and band_h is not None) else None,
                band_high_mbps=(mean_level_b * (1.0 + band_h)) if (mean_level_b is not None and band_h is not None) else None,
                ramp_target_mbps=(0.9 * mean_level_b) if mean_level_b is not None else None,
                shortfall_0_3s_mbit=shortfall_ci,
                goodput_0_3s_delta_mbps=goodput_delta_ci,
                cohort_max_gap_ms_mean=_safe_mean(x["cohort_max_gap_ms"] for x in items),
                worst_flow_max_gap_ms_mean=_safe_mean(x["worst_flow_max_gap_ms"] for x in items),
                cohort_max_gap_delta_ms=gap_delta_ci,
                series=dict(
                    bin_starts_s=items[0]["bin_starts_s"],
                    update_smoothed_500ms_mbps=_mean_series([x["smoothed_500ms_mbps"] for x in items]),
                    update_smoothed_1000ms_mbps=_mean_series([x["smoothed_1000ms_mbps"] for x in items]),
                    static_smoothed_500ms_mbps=_mean_series([x["static_smoothed_500ms_mbps"] for x in items]),
                ),
            ))

    # 4. Page-load paired comparisons and per-(stack, condition) aggregation.
    pageload_pairs = []
    pageload_by_cell = {}
    for pair in pairing["paired"]:
        if pair["workload"] != "pageload":
            continue
        upd_loaded = loaded_pageload.get(pair["update_run"]["attempt_id"])
        dst_loaded = loaded_pageload.get(pair["dest_static"]["attempt_id"])
        if not upd_loaded or not dst_loaded:
            skip(pair, "update or static-B failed to load (see load errors)")
            continue
        comp = compare_pageload_both_thresholds(upd_loaded, dst_loaded)
        # O47: A = source static, B = destination static (same block); N0 has A == B.
        src_loaded = loaded_pageload.get(pair["source_static"]["attempt_id"])
        src_p3 = (src_loaded or {}).get("p3") or {}
        source_plt_ns = src_p3.get("plt_ns")
        target_plt_ns = comp["target_plt_ns"]
        covariates = upd_loaded.get("covariates") or {}
        switch_into_p3_ns = covariates.get("switch_offset_from_p3_start_ns")
        # P3 per-object completion pairs (ms) for plotting.
        obj_pairs = []
        t_p3, s_p3 = upd_loaded.get("p3"), dst_loaded.get("p3")
        t_reqs = upd_loaded.get("_requests") or {}
        if t_p3 and s_p3:
            common = sorted(set(t_p3["object_completion_ns"]) & set(s_p3["object_completion_ns"]))
            for oid in common:
                obj_pairs.append(dict(
                    object_id=oid,
                    wave=(t_reqs.get(oid) or {}).get("wave") or "?",
                    static_ms=s_p3["object_completion_ns"][oid] / 1e6,
                    update_ms=t_p3["object_completion_ns"][oid] / 1e6,
                ))
        to_ms = lambda ns: None if ns is None else ns / 1e6
        rec = dict(
            block_id=pair["block_id"],
            stack=pair["stack"],
            path_case=pair["path_case"],
            source_case=pair["source_case"],
            dest_case=pair["dest_case"],
            extra_plt_ms=to_ms(comp["extra_plt_ns"]),
            source_plt_ms=to_ms(source_plt_ns),
            extra_vs_source_ms=(None if target_plt_ns is None or source_plt_ns is None
                                else to_ms(target_plt_ns - source_plt_ns)),
            realized_fraction=(None if pair["path_case"] == "n0"
                               else realized_fraction(target_plt_ns, source_plt_ns, comp["static_plt_ns"])),
            switch_into_p3_ms=to_ms(switch_into_p3_ns),
            switch_into_p3_fraction_of_source_plt=(
                None if switch_into_p3_ns is None or not source_plt_ns else switch_into_p3_ns / float(source_plt_ns)),
            slowest_object_delay_ms=to_ms(comp["slowest_object_delay_ns"]),
            extra_freeze_ms=to_ms(comp["extra_freeze_time_ns"]),
            extra_partial_freeze_global_ms=to_ms(comp["extra_partial_freeze_time_ns"]),
            extra_partial_freeze_per_object_ms=to_ms(comp["extra_partial_freeze_per_object_ns"]),
            target_plt_ms=to_ms(comp["target_plt_ns"]),
            static_plt_ms=to_ms(comp["static_plt_ns"]),
            freeze_threshold_global_ms=to_ms(comp["freeze_threshold_ns"]),
            per_object_threshold_median_ms=to_ms(comp["per_object_threshold_median_ns"]),
            per_object_threshold_fallbacks=comp["per_object_threshold_fallbacks"],
            scheduler_signature=comp["scheduler_signature"],
            object_completions=obj_pairs,
        )
        pageload_pairs.append(rec)
        pageload_by_cell.setdefault((pair["stack"], pair["path_case"]), []).append(rec)

    pageload_cells = []
    for stack in STACKS:
        for case in V2_PAGELOAD_UPDATES:
            items = pageload_by_cell.get((stack, case), [])
            if not items:
                continue
            margin_ms, is_placeholder = PAGELOAD_PLT_MARGIN_MS[case]
            sigs = [x["scheduler_signature"] for x in items if x["scheduler_signature"] is not None]
            # Average per-object completions across blocks if same object_ids recur, else first block's.
            obj_agg = {}
            for x in items:
                for o in x["object_completions"]:
                    obj_agg.setdefault(o["object_id"], []).append(o)
            mean_objects = [
                dict(
                    object_id=oid,
                    wave=entries[0]["wave"],
                    static_ms=statistics.mean(e["static_ms"] for e in entries),
                    update_ms=statistics.mean(e["update_ms"] for e in entries),
                )
                for oid, entries in sorted(obj_agg.items())
            ]
            pageload_cells.append(dict(
                stack=stack,
                path_case=case,
                source_case=items[0]["source_case"],
                dest_case=items[0]["dest_case"],
                n_paired=len(items),
                # N0: extra PLT vs S-20 (equivalence test). DU/DD: realized_fraction (O47);
                # their extra PLT vs the destination static is context only.
                primary_metric="extra_plt_ms" if case == "n0" else "realized_fraction",
                extra_plt_ms=paired_interval(
                    [x["extra_plt_ms"] for x in items],
                    margin=margin_ms,
                    margin_placeholder=is_placeholder,
                ),
                realized_fraction=paired_interval([x["realized_fraction"] for x in items]),
                extra_vs_source_ms=paired_interval([x["extra_vs_source_ms"] for x in items]),
                switch_into_p3_ms=_dist_summary([x["switch_into_p3_ms"] for x in items]),
                switch_into_p3_fraction_of_source_plt=_dist_summary(
                    [x["switch_into_p3_fraction_of_source_plt"] for x in items]),
                slowest_object_delay_ms=paired_interval([x["slowest_object_delay_ms"] for x in items]),
                extra_freeze_ms=paired_interval([x["extra_freeze_ms"] for x in items]),
                extra_partial_freeze_global_ms=paired_interval([x["extra_partial_freeze_global_ms"] for x in items]),
                extra_partial_freeze_per_object_ms=paired_interval([x["extra_partial_freeze_per_object_ms"] for x in items]),
                scheduler_signature_mean=statistics.mean(sigs) if sigs else None,
                object_completions=mean_objects,
            ))

    # O47: cross-stack realized_fraction differences, paired within block (same phi).
    rf_by = {(x["path_case"], x["stack"], x["block_id"]): x["realized_fraction"]
             for x in pageload_pairs if x["realized_fraction"] is not None}
    pageload_cross_stack = []
    for case in ("du", "dd"):
        for stack, minus in CROSS_STACK_PAIRS:
            blocks_both = sorted(b for (c, st, b) in rf_by if c == case and st == stack
                                 and (case, minus, b) in rf_by)
            if not blocks_both:
                continue
            pageload_cross_stack.append(dict(
                path_case=case, stack=stack, minus_stack=minus, metric="realized_fraction",
                blocks=blocks_both,
                difference=paired_interval([rf_by[(case, stack, b)] - rf_by[(case, minus, b)]
                                            for b in blocks_both]),
            ))

    quic_bracketing = _summarize_quic_bracketing(runs, loaded_counters)
    loaded_all = dict(loaded_bulk, **loaded_pageload)
    noise_checks = dict(
        drift=_summarize_drift(runs, loaded_bulk, loaded_pageload, blocks),
        condition_stalls=_summarize_condition_stalls(discovered["attempts"], loaded_all),
        exclusion_by_condition=_summarize_exclusion_by_condition(discovered["attempts"]),
        noise_floor=_summarize_noise_floor(pairing, loaded_pageload, static_hold_rows),
    )

    manipulation_checks = _summarize_manipulation(runs, loaded_all)
    return dict(
        meta=meta,
        outcomes=outcomes,
        noise_checks=noise_checks,
        unanalyzed_pairs=unanalyzed,
        quic_bracketing=quic_bracketing,
        tcp_bracketing=_summarize_tcp_bracketing(runs, loaded_all),
        manipulation_checks=manipulation_checks,
        manipulation_by_condition=summarize_manipulation(runs, loaded_all, manipulation_checks),
        transport=summarize_transport(runs, loaded_all, pairing),
        bulk=dict(
            cells=bulk_cells,
            pairs=bulk_pairs,
            static_hold_validation=static_hold_summary,
        ),
        pageload=dict(
            cells=pageload_cells,
            pairs=pageload_pairs,
            cross_stack=pageload_cross_stack,
        ),
        load_errors=load_errors,
    )
