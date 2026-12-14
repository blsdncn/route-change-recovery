"""Diagnostic figures (spec 11.1-11.2), regenerated purely from analysis results.

No historical constants: every number drawn comes from the loaded evidence or the analysis config.
"""

import statistics
from xml.sax.saxutils import escape

from .svg import Figure, Panel, fmt, legend

_STATUS_CLASS = dict(ok="f1", timeout="fcrit", error="fcrit", censored="fwarn")
_CATEGORY = (("active_at_event", "f1", "active at event"), ("started_in_event_window", "f2", "started in event window"),
             ("started_post_window", "f3", "started in post window"))


def _origin(detail):
    return detail["align"]["epoch_ns"] if detail["align"]["epoch_ns"] is not None else 0


def _rel(detail, ns):
    return None if ns is None else (ns - _origin(detail)) / 1e9


def _xlabel(detail):
    a = detail["align"]
    if a["epoch_ns"] is None:
        return "time since plan monotonic origin (s) — no alignment epoch recorded"
    return "time relative to alignment epoch (s), epoch = {}".format(a["epoch_basis"])


def _xlim(detail, extra=()):
    tl = detail["timeline"]
    times = [detail["horizon_ns"]] + list(extra)
    for snap in list(tl.sessions.values()) + list(tl.requests.values()):
        times += [snap["actual_start_offset_ns"], snap["end_offset_ns"]]
    times = [t for t in times if t is not None]
    if not times:
        return (-1.0, 1.0)
    lo, hi = _rel(detail, min(times)), _rel(detail, max(times))
    pad = max(0.05, (hi - lo) * 0.02)
    return (lo - pad, hi + pad)


def _markers(panel, detail, row_offset=0):
    a = detail["align"]
    if a["control_start_ns"] is not None:
        panel.span(_rel(detail, a["control_start_ns"]), _rel(detail, a["control_end_ns"] or detail["horizon_ns"]),
                   "span", "control operation interval" + ("" if a["control_end_ns"] else " (no recorded end)"))
    if a["observed_start_ns"] is not None:
        panel.span(_rel(detail, a["observed_start_ns"]), _rel(detail, a["observed_end_ns"] or detail["horizon_ns"]),
                   "span2", "observed transition ({})".format(a["observation_basis"]))
    panel.vline(_rel(detail, a["readiness_ns"]), "vmark2", "readiness", row_offset)
    if a["epoch_ns"] is not None:
        label = "pseudo-event (control)" if a["mode"] in ("static_a", "static_b") else "update epoch"
        panel.vline(0.0, "vmark", label, row_offset + 1)
    panel.vline(_rel(detail, detail["horizon_ns"]), "vmark2", "observation end", row_offset + 2)


def _footer(fig, y, detail, row):
    a = detail["align"]
    lines = [
        "attempt {} | run {} | cell {} | eligibility: {}".format(row["attempt_id"], row["run_id"], row["cell_id"],
                                                               row["eligibility"]),
        "transition status: {} | path verified: {} | evidence: {} | observation basis: {}".format(
            a["transition_status"], a["path_verified"], ", ".join(a["evidence"]) or "none", a["observation_basis"]),
        "horizon: {} | eligibility reasons: {}".format(row["horizon_basis"], row["eligibility_reasons"] or "none"),
    ]
    for i, line in enumerate(lines):
        fig.text(12, y + 14 * i, line[:220])


def run_timeline(detail, row):
    tl = detail["timeline"]
    sessions = sorted(tl.sessions)
    height = 110 + 22 * max(1, len(sessions)) + 70
    fig = Figure(980, height, "Per-run event timeline — " + str(row["run_id"]),
                 "Rows are sessions (one physical connection each). Bars: setup (grey), requests coloured by status.",
                 desc="Event timeline for attempt {}".format(row["attempt_id"]))
    top = 70
    panel = Panel(fig, 110, top, 840, 22 * max(1, len(sessions)), _xlim(detail), (0, max(1, len(sessions))),
                  _xlabel(detail), "", yticks=False)
    _markers(panel, detail)
    for i, sid in enumerate(sessions):
        y = top + 22 * i + 4
        fig.text(104, y + 11, sid, anchor="end")
        s = tl.sessions[sid]
        if s["actual_start_offset_ns"] is not None:
            setup_end = s["connection_ready_offset_ns"] or s["end_offset_ns"] or detail["horizon_ns"]
            panel.bar(_rel(detail, s["actual_start_offset_ns"]), _rel(detail, setup_end), y + 5, 4, "fmuted",
                      "session {} setup ({})".format(sid, s["status"]))
        ready = tl.session_ready.get(sid)
        if ready is not None:
            panel.bar(_rel(detail, ready), _rel(detail, ready), y, 14, "fmuted", "session {} readiness".format(sid))
        for (rs, rid), req in sorted(tl.requests.items()):
            if rs != sid or req["actual_start_offset_ns"] is None:
                continue
            end = req["end_offset_ns"] if req["end_offset_ns"] is not None else detail["horizon_ns"]
            panel.bar(_rel(detail, req["actual_start_offset_ns"]), _rel(detail, end), y + 2, 10,
                      _STATUS_CLASS.get(req["status"], "f4"),
                      "{}/{} {} start {} s end {} s bytes {}".format(
                          sid, rid, req["status"], fmt(_rel(detail, req["actual_start_offset_ns"])),
                          fmt(_rel(detail, req["end_offset_ns"])), req["app_delivered_bytes"]))
    ly = top + 22 * max(1, len(sessions)) + 50
    legend(fig, 110, ly, [("f1", "ok", "fill"), ("fcrit", "timeout / error", "fill"), ("fwarn", "censored", "fill"),
                          ("f4", "unterminated", "fill"), ("fmuted", "setup / readiness", "fill"),
                          ("span", "control interval", "fill")])
    _footer(fig, ly + 22, detail, row)
    fig.height = ly + 22 + 3 * 14 + 8
    return fig.render()


def run_bulk(detail, row, nominal):
    base, tr = detail["bulk"], detail.get("bulk_transition", {})
    series = base["series"]
    xs = series["bin_starts_s"]
    ys = series["goodput_mbps"] or []
    curves = [ys] + list(series["per_flow_mbps"].values()) + ([series["payload_mbps"]] if series["payload_mbps"] else [])
    refs = [v for v in [tr.get("reference_mbps")] + [n for n in nominal.values() if n] if v]
    ymax = max([max(c) for c in curves if c] + refs + [1.0]) * 1.1
    fig = Figure(980, 520, "Bulk goodput — " + str(row["run_id"]),
                 "{}; bin {} ms. Per-flow traces light; aggregate bold. Bins start at their x position.".format(
                     base["goodput_label"], fmt(base["bin_width_ns"] / 1e6)))
    xlim = _xlim(detail)
    top = Panel(fig, 80, 60, 870, 250, xlim, (0, ymax), _xlabel(detail), "Mbps")
    _markers(top, detail)
    band = tr.get("settling_band_mbps")
    if band:
        top.hband(band[0], band[1], "band", "settling tolerance band")
    for name, value in sorted(nominal.items()):
        top.hline(value, "lnom", "nominal {} forward capacity {} Mbps (configured, not measured)".format(name, fmt(value)))
    top.hline(tr.get("reference_mbps"), "lref", "static-B reference {} Mbps ({})".format(
        fmt(tr.get("reference_mbps")), tr.get("reference_source")))
    for key, flow in sorted(series["per_flow_mbps"].items()):
        top.line(xs, flow, "lmuted", "flow " + key)
    if series["payload_mbps"]:
        top.line(xs, series["payload_mbps"], "l2", base["payload_label"])
    top.line(xs, ys, "l1", "aggregate application goodput")
    if tr.get("settling_s") is not None:
        top.vline(tr["settling_s"], "vmark2", "settling onset (leading mean)", 3)
    if base.get("drain_ns") is not None:
        top.vline(_rel(detail, base["drain_ns"]), "vmark2", "cohort drain", 4)
    bottom = Panel(fig, 80, 360, 870, 70, xlim, (0, max(1, base["cohort_planned"] or 1)), "", "active flows")
    bottom.line(xs, series["active_flows"], "l3", "active flows at bin start")
    items = [("l1", "aggregate goodput", "line"), ("lmuted", "per-flow goodput", "line"),
             ("lref", "static-B reference", "line"), ("lnom", "nominal capacity", "line"),
             ("l3", "active flows", "line")]
    if series["payload_mbps"]:
        items.append(("l2", "payload throughput (not goodput)", "line"))
    legend(fig, 80, 462, items)
    fig.text(80, 482, "goodput {} | settling {} {} s (censor {} s) | max delivery gap {} s | shortfall {} Mbit ({})".format(
        base.get("goodput_status"), tr.get("settling_status"), fmt(tr.get("settling_s")),
        fmt(tr.get("settling_censor_s")), fmt(tr.get("max_delivery_gap_s")), fmt(tr.get("shortfall_mbit")),
        tr.get("shortfall_status")))
    fig.text(80, 498, "makespan {} s ({}) | flows ok {} / planned {} | problems: {}".format(
        fmt(base.get("cohort_makespan_s")), base.get("makespan_status"), base.get("flows_ok"),
        base.get("cohort_planned"), "; ".join(base.get("problems", [])) or "none"))
    return fig.render()


def run_sparse(detail, row):
    sp = detail["sparse"]
    reqs = sp["requests"]
    lat = [r["latency_ms"] for r in reqs if r["latency_ms"] is not None]
    terminal = [(r["end_ns"] - r["start_ns"]) / 1e6 for r in reqs
                if r["start_ns"] is not None and r["end_ns"] is not None]
    ymax = max(lat + terminal + [1.0]) * 1.15
    fig = Figure(980, 470, "Sparse requests — " + str(row["run_id"]),
                 sp["latency_label"] + ". Failures (x) plotted at time-to-terminal; warm-up in grey.")
    xlim = _xlim(detail)
    p = Panel(fig, 80, 60, 870, 280, xlim, (0, ymax), _xlabel(detail), "latency (ms)")
    _markers(p, detail)
    from_cfg = detail.get("windows")
    if from_cfg and detail["align"]["epoch_ns"] is not None:
        p.span(from_cfg["event"][0], from_cfg["event"][1], "span", "event window")
        p.span(from_cfg["post"][0], from_cfg["post"][1], "span2", "post window")
    classes = {c: cls for c, cls, _ in _CATEGORY}
    for r in reqs:
        x = _rel(detail, r["start_ns"])
        tip = "{}/{} idx {} {} lat {} ms cat {} sched delay {} ms".format(
            r["session_id"], r["request_id"], r["request_index"], r["status"], fmt(r["latency_ms"]), r["category"],
            fmt(r["scheduling_delay_ms"]))
        if r["status"] in ("timeout", "error") and r["start_ns"] is not None and r["end_ns"] is not None:
            p.point(x, (r["end_ns"] - r["start_ns"]) / 1e6, "fcrit", tip, shape="x")
        elif r["latency_ms"] is not None:
            p.point(x, r["latency_ms"], classes.get(r["category"], "fmuted") if r["steady"] else "fmuted", tip)
    legend(fig, 80, 392, [(cls, label, "fill") for _, cls, label in _CATEGORY] +
           [("fmuted", "other / warm-up", "fill"), ("scrit", "timeout / error", "x")])
    fig.text(80, 414, "steady ok {} | timeout {} | error {} | censored {} | not started {} | exposed {} | "
                      "window mean {} ms ({}, n={}) | whole-run mean {} ms (n={})".format(
                          sp["steady_ok"], sp["steady_timeout"], sp["steady_error"], sp["steady_censored"],
                          sp["steady_not_started"], sp.get("exposed_requests"),
                          fmt(sp.get("transition_window_mean_latency_ms")), sp.get("window_status"),
                          sp.get("window_latency_support"), fmt(sp["whole_run_mean_latency_ms"]),
                          sp["whole_run_latency_support"]))
    fig.text(80, 430, "per-session means (ms): " + ", ".join(
        "{}={} (n={})".format(k, fmt(v["mean_ms"]), v["n"]) for k, v in sp["per_session"].items())[:200])
    fig.text(80, 446, "eligibility {} | transition {}".format(row["eligibility"], detail["align"]["transition_status"]))
    return fig.render()


def run_queue(detail, row):
    tc = detail["tc"]
    if not tc["samples"]:
        return None
    devices = sorted(tc["samples"][0]["backlog"])
    height = 80 + 110 * len(devices) + 40
    fig = Figure(980, height, "Queue backlog samples — " + str(row["run_id"]),
                 "{}; median cadence {} ms, max gap {} ms; gaps/unknown samples break the line.".format(
                     tc["backlog_label"], fmt(tc["median_cadence_ms"]), fmt(tc["max_gap_ms"])))
    xs = [s["t_s"] for s in tc["samples"]]
    xlim = (min(xs) - 0.05, max(xs) + 0.05) if xs else (-1, 1)
    for i, device in enumerate(devices):
        ys = [s["backlog"].get(device) for s in tc["samples"]]
        known = [y for y in ys if y is not None]
        p = Panel(fig, 80, 60 + 110 * i, 870, 70, xlim, (0, max(known + [1]) * 1.1), "", device + " pkts")
        _markers(p, detail)
        p.line(xs, ys, "l1", device)
        for x, y in zip(xs, ys):
            if y is not None:
                p.point(x, y, "f1", "{} t={} s backlog {}".format(device, fmt(x), y))
        info = tc["devices"].get(device, {})
        fig.text(80, 60 + 110 * i + 100, "window drops delta {} | sent bytes delta {} | sampled max backlog {}".format(
            fmt(info.get("drops_delta")), fmt(info.get("sent_bytes_delta")), fmt(info.get("sampled_max_backlog_pkts"))))
    fig.text(80, height - 14, tc["drops_label"])
    return fig.render()


def cell_bulk_aggregate(cell_id, details, rows):
    width = details[0]["bulk"]["bin_width_ns"]
    grid = {}
    for d in details:
        s = d["bulk"]["series"]
        if d["bulk"]["goodput_status"] != "ok" or d["align"]["epoch_ns"] is None:
            continue
        for i, v in enumerate(s["goodput_mbps"]):
            grid.setdefault(s["k0"] + i, []).append(v)
    if not grid:
        return None
    ks = sorted(grid)
    xs = [k * width / 1e9 for k in ks]
    med = [statistics.median(grid[k]) for k in ks]
    count = [len(grid[k]) for k in ks]
    ymax = max(max(v) for v in grid.values()) * 1.1 or 1.0
    fig = Figure(980, 480, "Aligned aggregate goodput — " + cell_id,
                 "Light: each included run; bold: pointwise median across runs (spread, not uncertainty). "
                 "Bins exist only where a run observed them; see run count.")
    xlim = (xs[0] - 0.05, xs[-1] + 0.05)
    top = Panel(fig, 80, 60, 870, 250, xlim, (0, ymax), "time relative to alignment epoch (s)", "Mbps")
    ctrl = [(d["align"]["control_end_ns"] - d["align"]["epoch_ns"]) / 1e9 for d in details
            if d["align"]["control_end_ns"] is not None and d["align"]["epoch_ns"] is not None]
    if ctrl:
        top.span(0.0, statistics.median(ctrl), "span", "median control interval over {} runs".format(len(ctrl)))
    top.vline(0.0, "vmark", "epoch")
    refs = [d.get("bulk_transition", {}).get("reference_mbps") for d in details]
    refs = [r for r in refs if r is not None]
    if refs:
        top.hline(statistics.mean(refs), "lref", "mean matched static-B reference {} Mbps (n={})".format(
            fmt(statistics.mean(refs)), len(refs)))
    for d, r in zip(details, rows):
        s = d["bulk"]["series"]
        if d["bulk"]["goodput_status"] == "ok" and d["align"]["epoch_ns"] is not None:
            top.line([(s["k0"] + i) * width / 1e9 for i in range(len(s["goodput_mbps"]))], s["goodput_mbps"],
                     "lmuted", "{} ({})".format(r["attempt_id"], r["block_id"]))
    top.line(xs, med, "l1", "pointwise median")
    bottom = Panel(fig, 80, 360, 870, 60, xlim, (0, max(count) + 0.5), "", "runs")
    bottom.line(xs, count, "l3", "runs contributing")
    legend(fig, 80, 458, [("l1", "median across runs", "line"), ("lmuted", "individual runs", "line"),
                          ("lref", "matched static-B reference", "line"), ("l3", "runs contributing per bin", "line")])
    return fig.render()


def cell_sparse_aggregate(cell_id, rows):
    rows = sorted(rows, key=lambda r: (str(r["block_id"]), r["attempt_id"]))
    values = [v for r in rows for v in (r.get("whole_run_mean_latency_ms"), r.get("transition_window_mean_latency_ms"))
              if v is not None]
    ymax = max(values + [1.0]) * 1.15
    fig = Figure(980, 400, "Sparse latency by run — " + cell_id,
                 "Per included run: whole-run mean vs transition-window mean (successful steady requests). "
                 "Null windows (zero exposure) are labelled, not plotted as zero.")
    p = Panel(fig, 80, 60, 870, 230, (-0.5, len(rows) - 0.5), (0, ymax), "run (block order)", "mean latency (ms)")
    for i, r in enumerate(rows):
        p.point(i - 0.12, r.get("whole_run_mean_latency_ms"), "f1",
                "{} whole-run mean {} ms n={}".format(r["block_id"], fmt(r.get("whole_run_mean_latency_ms")),
                                                      r.get("whole_run_latency_support")))
        if r.get("transition_window_mean_latency_ms") is None:
            fig.text(p.px(i), 300 - 6, "{}".format(r.get("window_status")), anchor="middle", size=9)
        p.point(i + 0.12, r.get("transition_window_mean_latency_ms"), "f2",
                "{} window mean {} ms n={} exposed={}".format(
                    r["block_id"], fmt(r.get("transition_window_mean_latency_ms")), r.get("window_latency_support"),
                    r.get("exposed_requests")))
        fig.text(p.px(i), 336, str(r["block_id"]), anchor="middle", size=9)
    legend(fig, 80, 370, [("f1", "whole-run mean", "fill"), ("f2", "transition-window mean", "fill")])
    return fig.render()


def contrast_forest(workload, contrasts):
    rows = [c for c in contrasts
            if c["workload"] == workload and c["primary"] and c["control_role"] != "other_stack"]
    if not rows:
        return None
    vals = [v for c in rows for v in (c["mean_paired_difference"], c["diff_ci_low"], c["diff_ci_high"]) if v is not None]
    lo, hi = (min(vals + [0.0]), max(vals + [0.0])) if vals else (-1.0, 1.0)
    pad = (hi - lo) * 0.1 or 1.0
    height = 110 + 26 * len(rows) + 40
    metric = rows[0]["metric"]
    fig = Figure(980, height, "Primary contrasts ({}) — {}".format(workload, metric),
                 "Mean block-paired difference (update − control), {}% percentile block bootstrap; "
                 "intervals are null below the minimum block count.".format(int(rows[0]["ci_level"] * 100)))
    p = Panel(fig, 420, 60, 520, 26 * len(rows), (lo - pad, hi + pad), (0, len(rows)), "difference in " + metric,
              "", yticks=False)
    p.vline(0.0, "vmark2")
    for i, c in enumerate(rows):
        y = 60 + 26 * i + 13
        fig.text(410, y + 4, "{} vs {} ({})".format(c["cell_id"], c["control_role"], c["control_cell_id"])[-70:],
                 anchor="end", size=10)
        if c["diff_ci_low"] is not None:
            fig.add('<line class="l1" x1="{:.1f}" y1="{}" x2="{:.1f}" y2="{}"/>'.format(
                p.px(c["diff_ci_low"]), y, p.px(c["diff_ci_high"]), y))
        if c["mean_paired_difference"] is not None:
            fig.add('<circle class="f1 ring" cx="{:.1f}" cy="{}" r="4"><title>{}</title></circle>'.format(
                p.px(c["mean_paired_difference"]), y, escape("diff {} [{}, {}] paired blocks {} ({})".format(
                    fmt(c["mean_paired_difference"]), fmt(c["diff_ci_low"]), fmt(c["diff_ci_high"]),
                    c["n_paired_blocks"], c["diff_ci_method"]))))
        fig.text(p.x + p.w + 4, y + 4, "n={}".format(c["n_paired_blocks"]), size=9)
    return fig.render()


def run_order(rows, order_index, workload, metric):
    pts = [(order_index[r["run_id"]], r.get(metric), r) for r in rows
           if r["workload"] == workload and r["update_mode"] in ("static_a", "static_b")
           and r["eligibility"] == "included" and r["run_id"] in order_index]
    known = [p for p in pts if p[1] is not None]
    if not known:
        return None
    ys = [p[1] for p in known]
    fig = Figure(980, 360, "Run-order stability of controls ({}) — {}".format(workload, metric),
                 "Included static-A/static-B control runs in planned execution order; drift across blocks shows "
                 "as a trend. Static A blue, static B orange.")
    p = Panel(fig, 80, 60, 870, 220, (-0.5, max(o for o, _, _ in pts) + 0.5), (0, max(ys) * 1.15 or 1.0),
              "planned run order index", metric)
    for o, v, r in known:
        p.point(o, v, "f1" if r["update_mode"] == "static_a" else "f2",
                "{} {} {}={}".format(r["run_id"], r["block_id"], metric, fmt(v)))
    legend(fig, 80, 340, [("f1", "static A", "fill"), ("f2", "static B", "fill")])
    return fig.render()
