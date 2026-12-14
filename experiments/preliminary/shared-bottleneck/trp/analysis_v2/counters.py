"""Sender recovery counters around the actual switch (docs/adapter_contract.md).

The servers write cumulative per-connection counters about every 100 ms, but
ticks slip under load (gaps up to 2.5 s were seen in the VM smoke). A count is
attributed to [event, event + window] only when real samples bracket that window
closely; otherwise the row says so and carries no attribution.
"""

import json
from pathlib import Path

# Shared name -> native field. cwnd is a level, not a counter.
COUNTER_FIELDS = {
    "quiche": dict(sent="sent", lost="lost", retrans="retrans", pto="total_pto_count",
                   spurious_lost="spurious_lost", cwnd_bytes="cwnd"),
    "mvfst": dict(sent="totalPacketsSent", lost="totalPacketsMarkedLost", retrans="packetsRetransmitted",
                  pto="totalPTOCount", spurious_lost="totalPacketsSpuriouslyMarkedLost",
                  cwnd_bytes="congestionWindow"),
}
MAX_BRACKET_GAP_NS = 200_000_000
WINDOW_NS = 1_000_000_000
TCP_FIELDS = dict(retrans="RetransSegs", rto="TCPTimeouts", tlp="TCPLossProbes",
                  spurious_rto="TCPSpuriousRTOs", dsack_undo="TCPDSACKUndo", dsack_recv="TCPDSACKRecv",
                  reordering="TCPSACKReorder", reno_reordering="TCPRenoReorder", ts_reordering="TCPTSReorder")
RECOVERY_FIELDS = ("retrans", "spurious_lost", "spurious_rto", "dsack_undo", "dsack_recv",
                   "tlp", "rto", "pto", "reordering")


def delta(before, after, fields):
    result = dict.fromkeys(RECOVERY_FIELDS)
    for name, key in fields.items():
        if key in before and key in after:
            diff = after[key] - before[key]
            if diff < 0:
                raise ValueError("counter regressed: " + key)
            result[name] = diff
    return result


def load_quic_counters(attempt_dir, stack):
    """Rows of ``instruments/<stack>-server.jsonl``; a missing or empty file raises."""
    path = Path(attempt_dir) / "instruments" / "{}-server.jsonl".format(stack)
    if not path.is_file():
        raise FileNotFoundError("missing O40 server counters: {}".format(path))
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not rows:
        raise ValueError("empty O40 server counters: {}".format(path))
    return rows


def counter_window(rows, stack, origin_ns, event_offset_ns, window_ns=WINDOW_NS,
                   max_gap_ns=MAX_BRACKET_GAP_NS):
    """Per connection: counter deltas from the last sample at or before the event to
    the first sample at or after event + window.

    The deltas cover [before, after], a superset of the window. ``status`` is "ok"
    only when both overhangs are within ``max_gap_ns``; "gap_too_wide" and
    "unbracketed" rows must not be attributed to the window.
    """
    fields = COUNTER_FIELDS[stack]
    window_end = event_offset_ns + window_ns
    by_conn = {}
    for row in rows:
        by_conn.setdefault(row["connection_id"], []).append((row["monotonic_ns"] - origin_ns, row))
    out = {}
    for cid, samples in sorted(by_conn.items()):
        samples.sort(key=lambda pair: pair[0])
        before = [pair for pair in samples if pair[0] <= event_offset_ns]
        after = [pair for pair in samples if pair[0] >= window_end]
        if not before or not after:
            out[cid] = dict(status="unbracketed", deltas=None, cwnd_bytes_before=None,
                            before_overhang_ns=None, after_overhang_ns=None,
                            cwnd_at_switch=None, cwnd_unit="bytes")
            continue
        (t_b, r_b), (t_a, r_a) = before[-1], after[0]
        overhang_b, overhang_a = event_offset_ns - t_b, t_a - window_end
        status = "ok" if max(overhang_b, overhang_a) <= max_gap_ns else "gap_too_wide"
        try:
            counts = delta(r_b, r_a, {name: key for name, key in fields.items() if name != "cwnd_bytes"})
        except ValueError:
            status, counts = "counter_regressed", None
        cwnd = r_b.get(fields["cwnd_bytes"]) if status == "ok" else None
        out[cid] = dict(status=status, before_overhang_ns=overhang_b, after_overhang_ns=overhang_a,
                        deltas=counts if status == "ok" else None,
                        cwnd_bytes_before=cwnd, cwnd_at_switch=cwnd, cwnd_unit="bytes")
    return out


def tcp_counter_window(before, after, event_offset_ns, window_ns=WINDOW_NS, max_gap_ns=MAX_BRACKET_GAP_NS):
    """Per namespace (including both TCP ends), plus per-socket cwnd in segments.

    docker exec start/end bound each unknown kernel read time. Only use a
    snapshot wholly on its intended side of the boundary, within the gap limit.
    """
    out = {}
    for host in ("h8", "h1"):
        b, a = before.get(host, {}), after.get(host, {})
        row = out[host] = dict(status="unbracketed", deltas=None, cwnd_at_switch=None, cwnd_unit="segments",
                               before_overhang_ns=None, after_overhang_ns=None)
        end = event_offset_ns + window_ns
        if (not b.get("tcpext") or not a.get("tcpext") or
                not b["before_offset_ns"] <= b["after_offset_ns"] <= event_offset_ns or
                not end <= a["before_offset_ns"] <= a["after_offset_ns"]):
            continue
        row.update(before_overhang_ns=event_offset_ns - b["before_offset_ns"],
                   after_overhang_ns=a["after_offset_ns"] - end)
        if max(row["before_overhang_ns"], row["after_overhang_ns"]) > max_gap_ns:
            row["status"] = "gap_too_wide"
            continue
        try:
            row["deltas"] = delta(b["tcpext"], a["tcpext"], TCP_FIELDS)
        except ValueError:
            row["status"] = "counter_regressed"
            continue
        row.update(status="ok", cwnd_at_switch={key: s.get("cwnd") for key, s in b["sockets"].items()})
    return out


def load_tcp_counter_window(attempt_dir, event_offset_ns):
    path = Path(attempt_dir) / "instruments"
    snapshots = [json.loads(f.read_text(encoding="utf-8")) if f.is_file() else {}
                 for f in (path / "at_switch.json", path / "after_switch.json")]
    return tcp_counter_window(*snapshots, event_offset_ns)
