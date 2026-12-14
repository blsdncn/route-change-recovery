"""Supporting queue telemetry (spec 7.5), labelled honestly.

- Counter deltas cover the *bracketing sample interval* around a window, never interpolated,
  and are null across gaps or detected resets (shared reader ``trp.tc_samples``).
- Backlog maxima are sampled maxima, never true peaks, kept per device (never summed).
- Qdisc drops are egress-root qdisc drops only; they exclude OpenFlow blackhole drops and are
  not retransmissions or transport loss.
"""

import statistics

from ..tc_samples import counter_delta, counter_value

DROPS_LABEL = ("egress-root qdisc drop counter delta over the bracketing sample interval; excludes "
               "OpenFlow blackhole drops; not transport loss or retransmissions")
BACKLOG_LABEL = "sampled maximum backlog (packets) at poll times; not a guaranteed true peak"


def _offset(row, clock):
    t = row.get("t_epoch")
    if clock is None or type(t) not in (int, float):
        return None
    return int(round(t * 1e9)) - clock["epoch_origin_ns"]


def tc_window(attempt, align, config):
    clock = attempt.summary["clock"] if attempt.summary is not None else None
    rows = attempt.tc_rows
    out = dict(status=None, drops_label=DROPS_LABEL, backlog_label=BACKLOG_LABEL, devices={},
               sample_count=len(rows), median_cadence_ms=None, max_gap_ms=None, samples=[])
    if not rows:
        out["status"] = "no_tc_samples"
        return out
    if clock is None:
        out["status"] = "no_clock_mapping"
        return out
    timed = sorted(((_offset(r, clock), r) for r in rows if _offset(r, clock) is not None), key=lambda x: x[0])
    gaps = [b[0] - a[0] for a, b in zip(timed, timed[1:])]
    if gaps:
        out["median_cadence_ms"] = statistics.median(gaps) / 1e6
        out["max_gap_ms"] = max(gaps) / 1e6
    devices = sorted({d for _, r in timed for d in r["devs"]})
    origin = align["epoch_ns"] if align["epoch_ns"] is not None else 0
    out["samples"] = [dict(t_s=(t - origin) / 1e9,
                           backlog={d: counter_value(r["devs"].get(d, {}), "backlog_pkts") for d in devices})
                      for t, r in timed]
    if align["epoch_ns"] is None:
        out["status"] = "no_epoch"
        return out
    w0, w1 = (align["epoch_ns"] + x for x in config["transition_window_ns"])
    before = [i for i, (t, _) in enumerate(timed) if t <= w0]
    after = [i for i, (t, _) in enumerate(timed) if t >= w1]
    if not before or not after:
        out["status"] = "window_not_bracketed_by_samples"
        return out
    lo, hi = before[-1], after[0]
    bracket = [r for _, r in timed[lo:hi + 1]]
    out["status"] = "ok"
    out["bracket_s"] = [(timed[lo][0] - origin) / 1e9, (timed[hi][0] - origin) / 1e9]
    for device in devices:
        backlog = [counter_value(r["devs"].get(device, {}), "backlog_pkts") for r in bracket]
        known = [b for b in backlog if b is not None]
        out["devices"][device] = dict(
            drops_delta=counter_delta(bracket, device, "dropped"),
            sent_bytes_delta=counter_delta(bracket, device, "sent_bytes"),
            sampled_max_backlog_pkts=max(known) if known else None,
            backlog_samples_known=len(known), backlog_samples_total=len(backlog))
    return out
