"""Page-load workload metrics (docs/pageload_spec_v1.md §3).

Computes per-run and paired-against-static metrics on the target page (P3):
- Extra page load time (primary): target P3 PLT minus static P3 PLT.
- Slowest-object delay: p95 across P3's objects of (target completion - static completion).
- Freeze time (S_all): time in [switch, switch + 1 s] with >=2 incomplete objects
  and no object receiving bytes, counting gaps > max(5 ms, static p99 inter-read gap).
- Partial freeze time (S_part): time in [switch, switch + 1 s] with >=1 incomplete
  object stalled (same threshold) while at least one other incomplete object delivers.
- Context: scheduler signature (mean pairwise W1 byte-interval overlap), W1/W1-barrier/W2
  completion times, and switch covariates (wave in progress, P3 bytes fraction, server cwnd).

Reads the executed workload plan from ``pilot_request.json`` (not ``plan.json``).
"""

import json
import math
from pathlib import Path

from ..schema import iter_events
from .counters import counter_window, load_quic_counters, load_tcp_counter_window
from .manipulation import load_packet_checks

FREEZE_WINDOW_NS = 1_000_000_000
MIN_FREEZE_GAP_NS = 5_000_000
TARGET_PAGE_ID = "P3"


def quantile(values, q):
    """Linear-interpolation quantile (0 <= q <= 1) on a non-empty numeric sequence."""
    ordered = sorted(values)
    if not ordered:
        return None
    if len(ordered) == 1:
        return float(ordered[0])
    pos = q * (len(ordered) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(ordered[lo])
    frac = pos - lo
    return ordered[lo] * (1.0 - frac) + ordered[hi] * frac


def _object_meta_from_plan(plan):
    """Map object_id -> {page_id, wave, type, bytes} from the executed pageload plan."""
    meta = {}
    for page in plan.get("pages", []):
        pid = page["page_id"]
        for wave in page.get("waves", []):
            wname = wave["wave"]
            for obj in wave.get("objects", []):
                meta[obj["object_id"]] = dict(
                    page_id=pid,
                    wave=wname,
                    type=obj["type"],
                    bytes=obj["bytes"],
                )
    return meta


def _parse_events(rows, plan):
    """Group request lifecycles, progress deliveries, and page boundaries from events."""
    meta = _object_meta_from_plan(plan)
    req_order = plan["sessions"][0]["requests"] if plan.get("sessions") else []
    page_starts = {}
    page_ends = {}
    requests = {}       # object_id -> terminal/active record
    progress_by_obj = {}  # object_id -> list of (offset_ns, cumulative_bytes)
    req_id_to_obj = {}

    for row in rows:
        kind = row["kind"]
        data = row["data"]
        ext = row.get("extensions") or {}
        if kind == "page_start":
            page_starts[data["page_id"]] = data
        elif kind == "page_end":
            page_ends[data["page_id"]] = data
        elif kind == "request":
            idx = data["request_index"]
            oid = ext.get("object_id") or (req_order[idx] if idx < len(req_order) else data["request_id"])
            req_id_to_obj[data["request_id"]] = oid
            info = meta.get(oid, {})
            rec = requests.setdefault(oid, dict(
                object_id=oid,
                request_id=data["request_id"],
                page_id=ext.get("page_id") or info.get("page_id"),
                wave=ext.get("wave") or info.get("wave"),
                type=info.get("type"),
                expected_bytes=data.get("expected_bytes") or info.get("bytes"),
                actual_start_offset_ns=None,
                first_byte_offset_ns=None,
                last_byte_offset_ns=None,
                end_offset_ns=None,
                status=None,
            ))
            if data.get("actual_start_offset_ns") is not None:
                rec["actual_start_offset_ns"] = data["actual_start_offset_ns"]
            if data.get("first_byte_offset_ns") is not None:
                rec["first_byte_offset_ns"] = data["first_byte_offset_ns"]
            if data.get("last_byte_offset_ns") is not None:
                rec["last_byte_offset_ns"] = data["last_byte_offset_ns"]
            if data.get("end_offset_ns") is not None:
                rec["end_offset_ns"] = data["end_offset_ns"]
            if data["status"] != "active" or rec["status"] is None:
                rec["status"] = data["status"]
        elif kind == "progress":
            oid = ext.get("object_id") or req_id_to_obj.get(data.get("request_id"))
            if oid is not None:
                progress_by_obj.setdefault(oid, []).append((row["event_offset_ns"], data["cumulative_bytes"]))

    for stamps in progress_by_obj.values():
        stamps.sort(key=lambda pair: pair[0])

    return page_starts, page_ends, requests, progress_by_obj


def compute_scheduler_signature(requests, page_id=TARGET_PAGE_ID):
    """Mean pairwise overlap of [first_byte, last_byte] intervals among W1 objects.

    0.0 = sequential (no overlap); 1.0 = fully interleaved / round-robin.
    """
    intervals = []
    for rec in requests.values():
        if rec["page_id"] == page_id and rec["wave"] == "W1":
            f, l = rec["first_byte_offset_ns"], rec["last_byte_offset_ns"]
            if f is not None and l is not None:
                intervals.append((f, l))
    n = len(intervals)
    if n < 2:
        return None
    total = 0.0
    pairs = 0
    for i in range(n):
        fi, li = intervals[i]
        len_i = li - fi
        for j in range(i + 1, n):
            fj, lj = intervals[j]
            len_j = lj - fj
            shorter = min(len_i, len_j)
            if shorter > 0:
                ov = max(0, min(li, lj) - max(fi, fj))
                total += ov / float(shorter)
            else:
                overlaps = (fj <= fi <= lj) or (fi <= fj <= li)
                total += 1.0 if overlaps else 0.0
            pairs += 1
    return total / float(pairs)


def compute_p99_inter_read_gap_ns(requests, progress_by_obj, page_id=TARGET_PAGE_ID):
    """99th percentile of consecutive progress-event inter-read gaps on ``page_id``."""
    stamps = []
    for oid, rec in requests.items():
        if rec["page_id"] == page_id:
            for ts, _ in progress_by_obj.get(oid, ()):
                stamps.append(ts)
    if len(stamps) < 2:
        return 0.0
    stamps.sort()
    gaps = [stamps[i + 1] - stamps[i] for i in range(len(stamps) - 1)]
    return quantile(gaps, 0.99)


def _object_spans(target, w_end):
    """(object_id, dispatch, end) per dispatched object; an unfinished one runs to ``w_end``."""
    spans = []
    for oid, rec in target.items():
        s = rec["actual_start_offset_ns"]
        if s is None:
            continue
        e = rec["end_offset_ns"] if rec["end_offset_ns"] is not None else max(w_end, s)
        if s < e:
            spans.append((oid, s, e))
    return spans


def _gaps(start, end, deliveries, threshold_ns):
    """No-delivery spans in [start, end] strictly longer than ``threshold_ns``.

    Gap length is measured on the whole span, never on its part inside the window.
    """
    pts = [start] + sorted(t for t in deliveries if start < t < end) + [end]
    return [(x, y) for x, y in zip(pts, pts[1:]) if y - x > threshold_ns]


def _clip(intervals, lo, hi):
    return [(max(x, lo), min(y, hi)) for x, y in intervals if min(y, hi) > max(x, lo)]


def compute_freeze_metrics(requests, progress_by_obj, switch_offset_ns, threshold_ns,
                           window_ns=FREEZE_WINDOW_NS, page_id=TARGET_PAGE_ID):
    """Compute exact (freeze_time_ns, partial_freeze_time_ns) in [switch, switch + window].

    An object is incomplete from its dispatch to its end. A gap is a span with no
    delivery longer than ``threshold_ns``; only its part inside the window counts.
    - ``freeze_time_ns``: >=2 objects incomplete and the page as a whole is in a gap.
    - ``partial_freeze_time_ns``: >=2 objects incomplete, no page-wide gap, and at least
      one but not every incomplete object is in its own gap (another one receives bytes).
    """
    w_start = int(switch_offset_ns)
    w_end = w_start + int(window_ns)
    target = {oid: req for oid, req in requests.items() if req["page_id"] == page_id}
    spans = _object_spans(target, w_end)
    if len(spans) < 2:
        return 0, 0
    deliveries = {oid: [ts for ts, _ in progress_by_obj.get(oid, ())] for oid, _, _ in spans}
    edges = []  # (time, kind, delta); kind 0 = incomplete, 1 = object in gap, 2 = page in gap
    for oid, s, e in spans:
        for kind, intervals in ((0, [(s, e)]), (1, _gaps(s, e, deliveries[oid], threshold_ns))):
            for x, y in _clip(intervals, w_start, w_end):
                edges += [(x, kind, 1), (y, kind, -1)]
    page_gaps = _gaps(min(s for _, s, _ in spans), max(e for _, _, e in spans),
                      [t for ts in deliveries.values() for t in ts], threshold_ns)
    for x, y in _clip(page_gaps, w_start, w_end):
        edges += [(x, 2, 1), (y, 2, -1)]
    edges.sort()
    counts = [0, 0, 0]
    freeze_ns = partial_ns = 0
    prev = None
    for t, kind, delta in edges:
        if prev is not None and t > prev:
            incomplete, stalled, page_gap = counts
            if incomplete >= 2 and page_gap:
                freeze_ns += t - prev
            elif incomplete >= 2 and 1 <= stalled < incomplete:
                partial_ns += t - prev
        counts[kind] += delta
        prev = t
    return freeze_ns, partial_ns


def _server_cwnd_from_at_switch(at_switch):
    """Extract server-side (h8) TCP cwnd from instruments/at_switch.json if available."""
    if not isinstance(at_switch, dict):
        return None
    h8 = at_switch.get("h8")
    if not isinstance(h8, dict):
        return None
    sockets = h8.get("sockets") or {}
    cwnds = [info["cwnd"] for info in sockets.values()
             if isinstance(info, dict) and info.get("cwnd") is not None]
    if not cwnds:
        return None
    return max(cwnds)


def _page_metrics(page, page_starts, page_ends, requests):
    """Compute PLT and wave completions against every object in the executed plan."""
    page_id = page["page_id"]
    expected = [obj for wave in page["waves"] for obj in wave["objects"]]
    objs = [requests[obj["object_id"]] for obj in expected if obj["object_id"] in requests]
    if not objs:
        return None
    w0 = [r for r in objs if r["wave"] == "W0"]
    ps = page_starts.get(page_id)
    pe = page_ends.get(page_id)
    w0_dispatch = (w0[0]["actual_start_offset_ns"] if w0 and w0[0]["actual_start_offset_ns"] is not None
                   else (ps["actual_start_offset_ns"] if ps else None))
    if w0_dispatch is None:
        return None

    object_completion_ns = {
        r["object_id"]: r["end_offset_ns"] - w0_dispatch
        for r in objs if r["status"] == "ok" and r["end_offset_ns"] is not None
    }

    def completed_at(members):
        times = [object_completion_ns.get(obj["object_id"]) for obj in members]
        return max(times) if times and all(t is not None for t in times) else None

    plt_ns = completed_at(expected)
    w1 = next(w["objects"] for w in page["waves"] if w["wave"] == "W1")
    w2 = next(w["objects"] for w in page["waves"] if w["wave"] == "W2")
    return dict(
        page_id=page_id,
        w0_dispatch_ns=w0_dispatch,
        end_offset_ns=pe["end_offset_ns"] if pe else (w0_dispatch + plt_ns if plt_ns is not None else None),
        plt_ns=plt_ns,
        w1_completion_ns=completed_at(w1),
        w1_barrier_completion_ns=completed_at(obj for obj in w1 if obj["type"] in ("css", "js")),
        w2_completion_ns=completed_at(w2),
        late=pe["late"] if pe else (ps["late"] if ps else False),
        status=pe["status"] if pe else ("ok" if plt_ns is not None else "error"),
        completed_objects=len(object_completion_ns),
        total_objects=len(expected),
        object_completion_ns=object_completion_ns,
    )


def _switch_covariates(page_metrics, requests, progress_by_obj, switch_offset_ns, at_switch=None):
    """Compute switch covariates on P3: wave in progress, bytes fraction, and server cwnd."""
    if switch_offset_ns is None or page_metrics is None:
        return None
    p3_id = page_metrics["page_id"]
    p3_objs = [r for r in requests.values() if r["page_id"] == p3_id]
    p3_start = page_metrics["w0_dispatch_ns"]
    p3_end = page_metrics["end_offset_ns"]
    if switch_offset_ns < p3_start:
        wave_in_progress = "pre_p3"
    elif p3_end is not None and switch_offset_ns >= p3_end:
        wave_in_progress = "post_p3"
    else:
        wave_in_progress = "W0"
        for wname in ("W2", "W1", "W0"):
            started = [r for r in p3_objs if r["wave"] == wname
                       and r["actual_start_offset_ns"] is not None
                       and r["actual_start_offset_ns"] <= switch_offset_ns]
            if started:
                wave_in_progress = wname
                break

    delivered = 0
    expected = 0
    for rec in p3_objs:
        expected += int(rec["expected_bytes"] or 0)
        latest = 0
        for ts, cum in progress_by_obj.get(rec["object_id"], ()):
            if ts <= switch_offset_ns:
                latest = cum
            else:
                break
        delivered += latest

    return dict(
        switch_offset_ns=int(switch_offset_ns),
        switch_offset_from_p3_start_ns=int(switch_offset_ns) - p3_start,
        wave_in_progress=wave_in_progress,
        p3_bytes_delivered_at_switch=delivered,
        p3_bytes_total=expected,
        p3_bytes_delivered_fraction=(delivered / float(expected)) if expected > 0 else None,
        cwnd_at_switch=_server_cwnd_from_at_switch(at_switch),
        cwnd_unit="segments",  # TCP ss -ti; QUIC loads replace it with O40 bytes
    )


def analyze_pageload_run(rows, plan, switch_offset_ns=None, at_switch=None,
                         static_p99_gap_ns=None, target_page=TARGET_PAGE_ID):
    """Analyze a single pageload run from its event stream and executed plan."""
    page_starts, page_ends, requests, progress_by_obj = _parse_events(rows, plan)
    pages = {}
    for page in plan.get("pages", []):
        pid = page["page_id"]
        pm = _page_metrics(page, page_starts, page_ends, requests)
        if pm is not None:
            pages[pid] = pm

    p3 = pages.get(target_page)
    p99_gap_ns = compute_p99_inter_read_gap_ns(requests, progress_by_obj, page_id=target_page)
    threshold_ns = max(MIN_FREEZE_GAP_NS, int(math.ceil(static_p99_gap_ns)) if static_p99_gap_ns is not None else 0)
    if switch_offset_ns is not None:
        freeze_ns, partial_freeze_ns = compute_freeze_metrics(
            requests, progress_by_obj, switch_offset_ns, threshold_ns, page_id=target_page
        )
    else:
        freeze_ns, partial_freeze_ns = None, None

    return dict(
        target_page=target_page,
        switch_offset_ns=switch_offset_ns,
        pages=pages,
        p3=p3,
        late_pages=[pid for pid, pm in pages.items() if pm["late"]],
        scheduler_signature=compute_scheduler_signature(requests, page_id=target_page),
        p99_inter_read_gap_ns=p99_gap_ns,
        freeze_threshold_ns=threshold_ns,
        freeze_time_ns=freeze_ns,
        partial_freeze_time_ns=partial_freeze_ns,
        covariates=_switch_covariates(p3, requests, progress_by_obj, switch_offset_ns, at_switch=at_switch),
        _requests=requests,
        _progress_by_obj=progress_by_obj,
    )


def _freeze_at_event(run, threshold_ns):
    """(freeze, partial freeze) of a run at its own switch or pseudo-event; None without one."""
    if run.get("switch_offset_ns") is None:
        return None, None
    return compute_freeze_metrics(run["_requests"], run["_progress_by_obj"], run["switch_offset_ns"],
                                  threshold_ns, page_id=run["target_page"])


def _difference(target, static):
    return None if target is None or static is None else target - static


def compare_pageload_runs(target_run, static_run):
    """Compute paired spec §3 metrics comparing a target run against its block static run."""
    t_p3, s_p3 = target_run.get("p3"), static_run.get("p3")
    extra_plt_ns = None
    slowest_object_delay_ns = None
    if t_p3 and s_p3:
        if t_p3["plt_ns"] is not None and s_p3["plt_ns"] is not None:
            extra_plt_ns = t_p3["plt_ns"] - s_p3["plt_ns"]
        common = sorted(set(t_p3["object_completion_ns"]) & set(s_p3["object_completion_ns"]))
        if len(common) == t_p3["total_objects"] == s_p3["total_objects"]:
            deltas = [t_p3["object_completion_ns"][oid] - s_p3["object_completion_ns"][oid]
                      for oid in common]
            slowest_object_delay_ns = quantile(deltas, 0.95)

    static_p99 = static_run.get("p99_inter_read_gap_ns") or 0.0
    threshold_ns = max(MIN_FREEZE_GAP_NS, int(math.ceil(static_p99)))
    # Spec §3: every metric is compared with the block static; the static's freeze
    # and partial freeze are measured at its own pseudo-event with the same threshold.
    freeze_ns, partial_freeze_ns = _freeze_at_event(target_run, threshold_ns)
    static_freeze_ns, static_partial_ns = _freeze_at_event(static_run, threshold_ns)

    return dict(
        extra_plt_ns=extra_plt_ns,
        slowest_object_delay_ns=slowest_object_delay_ns,
        freeze_threshold_ns=threshold_ns,
        freeze_time_ns=freeze_ns,
        partial_freeze_time_ns=partial_freeze_ns,
        static_freeze_time_ns=static_freeze_ns,
        static_partial_freeze_time_ns=static_partial_ns,
        extra_freeze_time_ns=_difference(freeze_ns, static_freeze_ns),
        extra_partial_freeze_time_ns=_difference(partial_freeze_ns, static_partial_ns),
        target_plt_ns=t_p3["plt_ns"] if t_p3 else None,
        static_plt_ns=s_p3["plt_ns"] if s_p3 else None,
        scheduler_signature=static_run.get("scheduler_signature"),
        covariates=target_run.get("covariates"),
    )


def realized_fraction(update_plt_ns, source_plt_ns, dest_plt_ns):
    """Share of the source-to-destination static PLT difference the updated page took on (O47).

    DU: (U - A) / (B - A); DD: (A - U) / (A - B), the same expression with A the
    source static and B the destination static. Values outside [0, 1] are kept.
    """
    if update_plt_ns is None or source_plt_ns is None or dest_plt_ns is None or dest_plt_ns == source_plt_ns:
        return None
    return (update_plt_ns - source_plt_ns) / float(dest_plt_ns - source_plt_ns)


def actual_event_offset_ns(control, of_install):
    """Origin-relative time the path actually changed, with its source.

    Statics: the recorded pseudo-event. Updates: data-direction (l4) rule install
    completion; the requested time can precede it by hundreds of ms under load.
    Without install evidence an update has no usable event time (None, "missing").
    """
    if control.get("pseudo_event_offset_ns") is not None:
        return control["pseudo_event_offset_ns"], "pseudo_event"
    end = ((of_install or {}).get("data") or {}).get("end_offset_ns")
    if end is not None:
        return end, "data_rule_install_end"
    return None, "missing"


def load_pageload_attempt(attempt_dir):
    """Load an attempt directory using pilot_request.json for the executed plan."""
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
    switch_offset_ns, switch_source = actual_event_offset_ns(control, of_install)
    at_switch_path = root / "instruments" / "at_switch.json"
    at_switch = json.loads(at_switch_path.read_text(encoding="utf-8")) if at_switch_path.is_file() else None
    tcpext_path = root / "instruments" / "tcpext.json"
    tcpext = json.loads(tcpext_path.read_text(encoding="utf-8")) if tcpext_path.is_file() else None
    ev_path = root / "events" / "s0.jsonl"
    rows = list(iter_events(ev_path, identity=plan["identity"]))
    result = analyze_pageload_run(rows, plan, switch_offset_ns=switch_offset_ns, at_switch=at_switch)
    result["tcpext_deltas"] = (tcpext or {}).get("deltas")
    result["switch_source"] = switch_source
    result["packet_checks"] = load_packet_checks(root)
    if request["stack"] == "tcp_tls" and switch_offset_ns is not None:
        result["tcp_counters"] = load_tcp_counter_window(root, switch_offset_ns)
        if (root / "instruments" / "after_switch.json").is_file() and result["covariates"] is not None:
            sockets = result["tcp_counters"]["h8"]["cwnd_at_switch"] or {}
            cwnds = [cwnd for cwnd in sockets.values() if cwnd is not None]
            result["covariates"].update(cwnd_at_switch=max(cwnds) if cwnds else None, cwnd_unit="segments")
    if request["stack"] in ("quiche", "mvfst"):
        # O40 counters over the freeze window; a missing file is reported, not skipped.
        try:
            rows = load_quic_counters(root, request["stack"])
        except (OSError, ValueError) as error:
            result["quic_counters"] = dict(status="missing", error=str(error))
        else:
            result["quic_counters"] = None if switch_offset_ns is None else counter_window(
                rows, request["stack"], plan["monotonic_origin_ns"], switch_offset_ns, FREEZE_WINDOW_NS)
        if result["covariates"] is not None and isinstance(result["quic_counters"], dict):
            cwnds = [c["cwnd_bytes_before"] for c in result["quic_counters"].values()
                     if isinstance(c, dict) and c.get("cwnd_bytes_before") is not None]
            result["covariates"].update(cwnd_at_switch=max(cwnds) if cwnds else None, cwnd_unit="bytes")
    result["control"] = control
    return result
