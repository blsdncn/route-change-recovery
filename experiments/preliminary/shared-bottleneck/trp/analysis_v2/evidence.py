"""Condition-level evidence from loaded v2 counters and endpoint captures."""

from collections import defaultdict
from statistics import mean, median

from ..campaign import V2_TRANSITIONS
from ..schema import V2_STATIC_CASES
from .counters import COUNTER_FIELDS, RECOVERY_FIELDS, TCP_FIELDS, WINDOW_NS
from .stats import paired_interval

COUNT_FIELDS = RECOVERY_FIELDS + ("reno_reordering", "ts_reordering", "lost")
CWND = "cwnd_at_switch"
MANIP_FIELDS = {
    "n0": ("hole_packets_max", "receiver_reordered_max"),
    "du": ("ack_gap_ms_max",),
    "dd": ("overtaking_depth_max",),
}


def _run_counters(stack, workload, loaded):
    tcp = stack == "tcp_tls"
    windows = loaded.get("tcp_counters" if tcp else "quic_counters") or {}
    # A missing connection must not turn a two-flow total into a one-flow total.
    complete = (set(windows) == {"h1", "h8"} if tcp else
                "status" not in windows and len(windows) == (2 if workload == "bulk" else 1))
    if not complete or any(w["status"] != "ok" for w in windows.values()):
        return None

    counts = {}
    for field in COUNT_FIELDS:
        values = [(w.get("deltas") or {}).get(field) for w in windows.values()]
        if all(v is not None for v in values):
            counts[field] = sum(values)
    # Same sender cwnd convention as the page-load covariate, not a sum of windows.
    cwnds = ((windows["h8"].get(CWND) or {}).values() if tcp
             else (w.get(CWND) for w in windows.values()))
    counts[CWND] = max((v for v in cwnds if v is not None), default=None)
    return counts


def summarize_transport(runs, loaded, pairing):
    """Use all valid windows for cell means, and only complete block pairs for differences."""
    by_cell = defaultdict(list)
    by_attempt = {}
    for run in runs:
        cell = run["cell"]
        case = cell.get("path_case")
        if case not in V2_STATIC_CASES and case not in V2_TRANSITIONS:
            continue
        aid = run["attempt_id"]
        values = _run_counters(cell["stack"], cell["workload"], loaded.get(aid, {}))
        by_attempt[aid] = values or {}
        by_cell[cell["stack"], cell["workload"], case].append(values)

    cells = {}
    for (stack, workload, case), windows in sorted(by_cell.items()):
        ok = [w for w in windows if w is not None]
        metrics = {}
        for field in COUNT_FIELDS + (CWND,):
            vals = [w[field] for w in ok if w.get(field) is not None]
            metrics[field] = mean(vals) if vals else None
        cells[stack, workload, case] = dict(
            stack=stack, workload=workload, path_case=case,
            runs_total=len(windows), runs_ok=len(ok), runs_not_ok=len(windows) - len(ok),
            means=metrics,
        )

    paired_values = defaultdict(list)
    for pair in pairing["paired"]:
        for side in dict.fromkeys((pair["source_case"], pair["dest_case"])):
            static = pair["source_static"] if side == pair["source_case"] else pair["dest_static"]
            paired_values[pair["stack"], pair["workload"], pair["path_case"], side].append(
                (by_attempt[pair["update_run"]["attempt_id"]], by_attempt[static["attempt_id"]]))

    comparisons = []
    for stack, workload, case in cells:
        if case not in V2_TRANSITIONS:
            continue
        supported = TCP_FIELDS if stack == "tcp_tls" else COUNTER_FIELDS[stack]
        for static_case in dict.fromkeys(V2_TRANSITIONS[case]):
            pairs = paired_values[stack, workload, case, static_case]
            metrics = {}
            for field in COUNT_FIELDS + (CWND,):
                if field != CWND and field not in supported:
                    metrics[field] = None
                    continue
                values = [(u[field], s[field]) for u, s in pairs
                          if u.get(field) is not None and s.get(field) is not None]
                diff = paired_interval([u - s for u, s in values])
                verdict = None
                if case == "n0" and field != CWND and diff["n"]:
                    verdict = "excess" if diff["ci_low"] is not None and diff["ci_low"] > 0 else "no detected excess"
                metrics[field] = dict(
                    unit=("segments" if stack == "tcp_tls" else "bytes") if field == CWND else "count",
                    update_mean=mean(u for u, _ in values) if values else None,
                    static_mean=mean(s for _, s in values) if values else None,
                    difference=diff, verdict=verdict,
                )
            comparisons.append(dict(stack=stack, workload=workload, path_case=case,
                                    static_case=static_case, metrics=metrics))
    return dict(window_s=WINDOW_NS / 1e9, cells=list(cells.values()), comparisons=comparisons)


def summarize_manipulation(runs, loaded, run_checks):
    """Summarize worst conclusive flow per update; statics contribute coverage only."""
    checks = {(r["stack"], r["workload"], r["path_case"], r["block_id"]): r for r in run_checks}
    grouped = defaultdict(list)
    for run in runs:
        cell = run["cell"]
        case = cell.get("path_case")
        if case not in MANIP_FIELDS and case not in V2_STATIC_CASES:
            continue
        key = (cell["stack"], cell["workload"], case)
        if case in MANIP_FIELDS:
            row = checks.get(key + (cell.get("block_id"),), {})
        else:
            row = loaded.get(run["attempt_id"], {}).get("packet_checks") or {}
        grouped[key].append(row)

    out = []
    for (stack, workload, case), rows in sorted(grouped.items()):
        statuses = dict(ok=0, inconclusive=0, unavailable=0)
        metrics = {}
        for row in rows:
            status = row.get("status")
            statuses[status if status in statuses else "unavailable"] += 1
        for field in MANIP_FIELDS.get(case, ()):
            vals = [r[field] for r in rows if r.get("status") == "ok" and r.get(field) is not None]
            metrics[field] = dict(n=len(vals), median=median(vals) if vals else None,
                                  min=min(vals) if vals else None, max=max(vals) if vals else None)
        out.append(dict(stack=stack, workload=workload, path_case=case,
                        runs_total=len(rows), status_counts=statuses, metrics=metrics))
    return out
