"""Step 2: what happened during one download, and when.

Event                          What it marks
-----------------------------  ---------------------------------------------------------------
switch_earliest                The route cannot have switched before this
switch_latest                  The route had switched by this
last_packet_from_old_address   Last client packet from its old address to reach the server
first_packet_from_new_address  First client packet from its new address. For TCP, a new SYN
last_data_to_old_address       QUIC: last packet with file data that the server sent to the old address
path_challenge_sent            QUIC: the server's first check of the new address
path_confirmed                 QUIC: the client's answer arrives. TCP: the new handshake completes
first_data_to_new_address      First part of the file sent to the new address
window_reset                   QUIC: the sender restarted from its starting window
window_cut                     The window fell by 5% or more between two logged values
packets_lost                   The sender declared packets lost. Losses less than 50 ms apart share one
                               event, which ends at `until_ms`
packet_size_changed            The sender changed the size of its full packets
oversized_probe_dropped        neqo: the socket refused a batch that held a too large probe
client_detects_break           TCP: the client notices that its connection broke
tls_ready                      TCP: the new connection finishes its TLS handshake, at the server
resume_request_received        TCP: the request for the rest of the file reaches the server
client_resumes                 TCP: the client reads the first resumed byte
client_speed_recovered         First window in which the client receives at 90% of the speed that
                               the same sender reached in the same round without a switch
server_speed_recovered         End of the first window in which the client acknowledges data at
                               90% of this download's own speed before the switch
finish                         The client has the whole file, verified

Each event has `source` and, where it is known, `uncertainty_ms`. Events that apply to a
download but could not be measured are listed under `not_measured` with the reason.

`sent_to` splits lost packets by the address they went to, from their numbers in the server's
capture. `never_left_the_server` counts packets in the sender's log that the capture never saw.
"""

from bisect import bisect_left
from collections import Counter, defaultdict
import json
from math import isclose
from statistics import median

from .decode import MS, Ranges, read_decoded
from .windows import used_connections

SERVER_CAPTURE, SERVER_HEADERS = "server_capture", "server_capture_headers"
CLIENT_LOG, CLIENT_QLOG, SERVER_QLOG = "client_log", "client_qlog", "server_qlog"
LEAF_CAPTURE, SERVER_LOG, TCP_SAMPLER = "switch_capture", "server_log", "tcp_sampler"

RATE_BIN = 10 * MS
BASELINE_WINDOWS = 3
# nginx sends only small records before the file: tickets, settings and response headers.
TCP_FILE_SEGMENT = 1000
LOSS_GAP = 50 * MS     # losses declared closer together than this form one event
CUT_LOSSES = 5 * MS    # losses this close before a window cut belong to it
CUT = 0.95
RESET_WINDOWS = {"quic_go": 38400, "picoquic": 15360}
RESET_SEARCH = 3000 * MS
FINISH_ERROR = 10 * MS  # QUIC finish times come from a 10 ms clock
BREAKS = {"tls_eof": "connection closed", "no_body_progress_deadline": "no data for 1 s"}


class NotMeasured(ValueError):
    """The recordings cannot give this event. The message says why."""


# TCP. Packet rows are [time, from server, peer, sequence, ack, flags, length, selective acks].


def after(value, start):
    """Sequence number distance. Downloads are far smaller than half the sequence space."""
    return (value - start + (1 << 31)) % (1 << 32) - (1 << 31)


def is_syn(row):
    return not row[1] and row[5] & 0x17 == 2


def handshake(rows):
    """Return (completion time, server data start, client data start, round trip) or None."""
    syns, replies = set(), {}
    for t, server, _, seq, ack, flags, _, _ in rows:
        if not server and flags & 0x17 == 2:
            syns.add((seq + 1) % (1 << 32))
        elif server and flags & 0x17 == 0x12 and ack in syns:
            replies.setdefault((ack, (seq + 1) % (1 << 32)), t)
        elif not server and flags & 0x17 == 0x10 and (seq, ack) in replies:
            return t, ack, seq, t - replies[seq, ack]
    return None


def resume_milestones(rows, server_start, client_start, round_trip):
    """Find the end of the TLS handshake, the request and the first file bytes from headers alone.

    The client's first new bytes after the server's first reply finish the TLS 1.3 handshake.
    The file starts in the first server segment of 1,000 bytes or more after that. The request
    is the last new client data before it.
    """
    server_end = client_end = 0
    replied, ready, request = False, None, None
    for t, server, _, seq, _, flags, length, _ in rows:
        if length <= 0 or flags & 0x06:
            continue
        if server:
            end = after(seq, server_start) + length
            if end <= server_end:
                continue
            server_end, replied = end, True
            if ready is not None and length >= TCP_FILE_SEGMENT:
                if t - ready > round_trip:
                    raise NotMeasured("the file started more than a round trip after the TLS handshake")
                return dict(tls_ready=ready, resume_request_received=request, first_data_to_new_address=t)
        else:
            end = after(seq, client_start) + length
            if end <= client_end:
                continue
            client_end = end
            if replied:
                ready, request = t if ready is None else ready, t
    raise NotMeasured("no TLS handshake followed by file data in the new connection")


def tcp_acknowledged(rows, start):
    """Bytes newly acknowledged to the server, as {10 ms bin: bytes}."""
    sent, acked, bins, edge = Ranges(), Ranges(), Counter(), 0
    for t, server, _, seq, ack, flags, length, blocks in rows:
        if server and length > 0 and not flags & 0x06:
            low = after(seq, start)
            sent.add(low, low + length)
        elif not server and flags & 0x14 == 0x10 and after(ack, start) >= 0:
            new, top = 0, after(ack, start)
            for low, high in [(edge, top)] + [(after(a, start), after(b, start)) for a, b in blocks]:
                for a, b in sent.spans:
                    if a >= high:
                        break
                    new += sum(y - x for x, y in acked.add(max(low, a), min(high, b)))
            edge = max(edge, top)
            if new:
                bins[t // RATE_BIN * RATE_BIN] += new
    return bins


def tcp_capture_events(attempt, rows):
    """Return (times, problems, acknowledged bins, (first, last) packet time)."""
    times, problems, flows = {}, {}, defaultdict(list)
    old, new = tuple(attempt["old_address"]), tuple(attempt["new_address"])
    for row in rows:
        flows[tuple(row[2])].append(row)
    times["last_packet_from_old_address"] = max((r[0] for r in flows[old] if not r[1]), default=None)
    fresh = len(attempt["connections"]) > 1
    times["first_packet_from_new_address"] = min((r[0] for r in flows[new] if fresh and is_syn(r)), default=None)
    shakes = {address: handshake(flows[address]) for address in (old, new)}
    if shakes[new]:
        times["path_confirmed"], server_start, client_start, round_trip = shakes[new]
        resumed = attempt["connections"][1]
        try:
            if resumed["tls"] != "TLSv1.3":
                raise NotMeasured("the header rule needs TLS 1.3")
            if resumed["first_byte_ns"] is None:
                raise NotMeasured("the client read no resumed byte to check the header rule")
            found = resume_milestones(flows[new], server_start, client_start, round_trip)
            if found["first_data_to_new_address"] > resumed["first_byte_ns"] + attempt["capture_uncertainty_ns"]:
                raise NotMeasured("the file seems to start after the client had read from it")
            times.update(found)
        except NotMeasured as exc:
            problems.update(dict.fromkeys(("tls_ready", "resume_request_received", "first_data_to_new_address"), str(exc)))
    if not all(shakes.values()):
        return times, problems, None, None
    bins = Counter()
    for address, shake in shakes.items():
        bins.update(tcp_acknowledged(flows[address], shake[1]))
    moments = [r[0] for address in shakes for r in flows[address]]
    return times, problems, bins, (min(moments), max(moments))


# QUIC. Packets are the dicts from decode.quic_packet.


def quic_acknowledged(packets):
    """File bytes newly acknowledged to the server, as {10 ms bin: bytes}."""
    numbers = sorted({p["number"] for p in packets if p["server"]})
    sent, acked, delivered, bins = {}, Ranges(), Ranges(), Counter()
    for p in packets:
        if p["server"]:
            sent.setdefault(p["number"], p)
            continue
        for low, high in p.get("acks", ()):
            for a, b in acked.add(low, high):
                covered = numbers[bisect_left(numbers, a):bisect_left(numbers, b)]
                if len(covered) != b - a or any(n not in sent for n in covered):
                    raise NotMeasured("an acknowledgment names a packet missing from the capture")
                new = sum(y - x for n in covered for low_, high_ in sent[n].get("body", ())
                          for x, y in delivered.add(low_, high_))
                if new:
                    bins[p["t"] // RATE_BIN * RATE_BIN] += new
    return bins


def quic_capture_events(attempt, packets):
    """Return (times, acknowledged bins, (first, last) packet time)."""
    old, new = attempt["old_address"], attempt["new_address"]
    times, checks = {}, set()
    for p in packets:
        if p["peer"] == old:
            if not p["server"]:
                times["last_packet_from_old_address"] = p["t"]
            elif p.get("body"):
                times["last_data_to_old_address"] = p["t"]
        elif p["peer"] == new:
            if not p["server"]:
                times.setdefault("first_packet_from_new_address", p["t"])
                if checks.intersection(p.get("response", ())):
                    times.setdefault("path_confirmed", p["t"])
                continue
            if p.get("body"):
                times.setdefault("first_data_to_new_address", p["t"])
            if p.get("challenge"):
                times.setdefault("path_challenge_sent", p["t"])
                checks.update(p["challenge"])
    return times, quic_acknowledged(packets), (packets[0]["t"], packets[-1]["t"])


# Speed


def server_recovery(bins, span, switch, bracket, first_data, width):
    """End of the first full window at 90% of the download's own speed before the switch."""
    if None in (*bracket, first_data):
        raise NotMeasured("the switch or the first data to the new address was not measured")
    step = RATE_BIN
    edge = min(switch, bracket[0]) // step * step
    if span[0] > edge - BASELINE_WINDOWS * width:
        raise NotMeasured("no speed before the switch")
    usual = median(sum(bins.get(t, 0) for t in range(left, left + width, step))
                   for left in range(edge - BASELINE_WINDOWS * width, edge, width))
    if usual <= 0:
        raise NotMeasured("no speed before the switch")
    start = -(-max(switch, bracket[1], first_data) // step) * step
    for left in range(start, span[1] - width + 1, step):
        if 10 * sum(bins.get(t, 0) for t in range(left, left + width, step)) >= 9 * usual:
            return left + width
    raise NotMeasured("the speed did not recover before the end")


def client_progress(attempt, client):
    """Return (points, start, finish). A point is [time, new file bytes] at the client."""
    finish, moved = attempt["finish_ns"], attempt["change"] != "none"
    if "total_bytes" in client:
        connections = attempt["connections"]
        current = 1 if moved else 0
        if len(connections) <= current or connections[current]["first_byte_ns"] is None:
            raise NotMeasured("the client logged no first byte")
        start, prior = connections[current]["first_byte_ns"], connections[0]["bytes"] if moved else 0
        points = []
        for t, total in client["total_bytes"]:
            if t >= start:
                if total < prior:
                    raise NotMeasured("the client's byte count went down")
                if total > prior:
                    points.append((t, total - prior))
                prior = total
    else:
        if "reason" in client["clock"]:
            raise NotMeasured("the client's log has no usable clock")
        if not client["whole_file"]:
            raise NotMeasured("the client's log does not cover the whole file")
        shift = client["clock"]["origin_ns"]
        points = [(t + shift, n) for t, n in client["new_bytes"]]
        start = points[0][0]
    if not points or any(a > b for (a, _), (b, _) in zip(points, points[1:])):
        raise NotMeasured("the client's progress is missing or out of order")
    return points, start, finish


def sliding_rates(points, width, start, finish):
    """Yield (time, duration, bytes in the window) for the trailing window (time - width, time]."""
    changes = Counter()
    for t, n in points:
        if t < finish and t + width > start:
            changes[max(t, start)] += n
            changes[min(t + width, finish)] -= n
    moments = sorted({start, finish, *changes})
    total = 0
    for t, end in zip(moments, moments[1:]):
        total += changes[t]
        yield t, end - t, total


def steady_rate(points, width):
    """Median window over the middle half of a transfer that never switched."""
    first, last = points[0][0], points[-1][0]
    quarter = (last - first) // 4
    middle = sorted((n, span) for _, span, n in sliding_rates(points, width, first + quarter, last - quarter))
    duration, passed = sum(span for _, span in middle), 0
    for i, (n, span) in enumerate(middle):
        passed += span
        if 2 * passed > duration:
            return n
        if 2 * passed == duration:
            return (n + middle[i + 1][0]) / 2
    return None


def client_recovery(points, start, finish, width, target):
    """Start of the first full window that reaches the target."""
    ahead = ((t - width + 1, n) for t, n in points if t >= start)
    for t, _, n in sliding_rates(ahead, width, start, max(start, finish - width + 1)):
        if n >= target or isclose(n, target, rel_tol=1e-14):
            return t
    raise NotMeasured("the speed did not recover before the end")


# The sender's own log


def count_destinations(numbers, destinations):
    """Split lost packets by where they went, from their numbers in the server capture."""
    counts = Counter(destinations.get(n, "never_left_the_server") for n in numbers)
    return dict(sorted(counts.items()))


def packet_destinations(attempt, packets):
    """Packet number -> old_address, new_address, or both when a number appears twice."""
    names = {tuple(attempt["old_address"]): "old_address", tuple(attempt["new_address"]): "new_address"}
    seen = defaultdict(set)
    for p in packets:
        if p["server"]:
            seen[p["number"]].add(names[tuple(p["peer"])])
    return {n: "+".join(sorted(where)) for n, where in seen.items()}


def loss_events(lost, destinations):
    """Group losses that are close together. `lost` rows are [time, packet number, size]."""
    groups = []
    for row in lost:
        if groups and row[0] - groups[-1][-1][0] < LOSS_GAP:
            groups[-1].append(row)
        else:
            groups.append([row])
    for group in groups:
        event = dict(event="packets_lost", t=group[0][0], source=SERVER_QLOG, until=group[-1][0], packets=len(group))
        if destinations is not None:
            event["sent_to"] = count_destinations([n for _, n, _ in group], destinations)
        yield event


def window_events(attempt, log, lost, destinations, confirmed):
    """Window cuts and resets from every logged value, not from the thinned trace."""
    implementation, switch = attempt["implementation"], attempt["switch_ns"]
    if "connections" in log:
        for rows in used_connections(log["connections"]):
            for (t0, before, _), (t, window, _) in zip(rows, rows[1:]):
                if window <= CUT * before:
                    yield dict(event="window_cut", t=t, source=TCP_SAMPLER, uncertainty=t - t0,
                               before_bytes=before, after_bytes=window)
        return
    origin = log["clock"]["origin_ns"]
    rows = sorted(((t + origin, window) for t, window, _ in log["windows"] if window is not None), key=lambda r: r[0])
    reset = reset_row(implementation, rows, switch, confirmed) if attempt["change"] != "none" else None
    if reset is not None:
        event = dict(event="window_reset", t=rows[reset][0], source=SERVER_QLOG,
                     before_bytes=rows[reset - 1][1], after_bytes=rows[reset][1])
        if implementation not in RESET_WINDOWS:
            event["uncertainty"] = rows[reset][0] - confirmed  # logged late, see reset_row
        yield event
    if attempt["controller"] == "c4":
        return  # C4 moves its window up and down all the time, with or without losses
    for i, ((_, before), (t, window)) in enumerate(zip(rows, rows[1:]), 1):
        if window < CUT * before and i != reset:
            near = [n for moment, n, _ in lost if t - CUT_LOSSES <= moment <= t + MS // 10]
            event = dict(event="window_cut", t=t, source=SERVER_QLOG, before_bytes=before, after_bytes=window,
                         lost_packets=len(near))
            if destinations is not None and near:
                event["sent_to"] = count_destinations(near, destinations)
            yield event


def reset_row(implementation, rows, switch, confirmed):
    """Index of the first logged window after the sender restarted, or None if it did not restart.

    quic-go and picoquic log their exact starting window. neqo logs the new window only when the
    first packet on the new path is acknowledged, so it has already grown a little.
    """
    for i, ((_, before), (t, window)) in enumerate(zip(rows, rows[1:]), 1):
        if not switch < t < switch + RESET_SEARCH or window >= CUT * before:
            continue
        if implementation in RESET_WINDOWS:
            if window == RESET_WINDOWS[implementation]:
                return i
        elif confirmed is not None and t > confirmed:
            return i if implementation == "neqo" and window <= 2 * rows[0][1] else None
    return None


def sender_events(attempt, log, packets, confirmed):
    """Return (events, problems) from the sender's own log."""
    names = ("packets_lost", "window_cut", "packet_size_changed") + (
        ("window_reset",) if attempt["change"] != "none" else ())
    if "connections" in log:
        return list(window_events(attempt, log, [], None, None)), {
            "packets_lost": "the kernel keeps no record of single losses"}
    if "reason" in log["clock"]:
        return [], dict.fromkeys(names, log["clock"]["reason"])
    origin, error = log["clock"]["origin_ns"], log["clock"]["uncertainty_ns"] + 1000  # logs keep microseconds
    destinations = packet_destinations(attempt, packets) if packets is not None else None
    lost = sorted(([t + origin, n, size] for t, n, size in log["lost"]), key=lambda row: row[0])
    events = list(loss_events(lost, destinations))
    events += window_events(attempt, log, lost, destinations, confirmed)
    for t, before, size in log["packet_sizes"]:
        events.append(dict(event="packet_size_changed", t=t + origin, source=SERVER_QLOG,
                           **({} if before is None else {"from_bytes": before}), to_bytes=size))
    for event in events:
        event.setdefault("uncertainty", error)
    places = {tuple(attempt[k]): k for k in ("old_address", "new_address") if k in attempt}
    for row in log.get("send_failures", ()):
        event = dict(event="oversized_probe_dropped", t=row["t"], source=SERVER_LOG, uncertainty=error,
                     probe_bytes=row["probe_bytes"], batch_packets=row["batch_packets"], batch_bytes=row["batch_bytes"])
        if places:
            event["sent_to"] = places[tuple(row["peer"])]
        events.append(event)
    return events, {"window_cut": "C4 moves its window all the time"} if attempt["controller"] == "c4" else {}


def steady_client_rate(attempt, client, width):
    """The most file bytes a client usually received per window in a download that never switched."""
    return steady_rate(client_progress(attempt, client)[0], width)


def measure(attempt, log, client, packets, destination_ms, reference=None):
    """Return (events, problems) for one decoded download.

    `destination_ms` is the round trip time of the route after the switch. `reference` is the
    (attempt, client) pair of the same sender's download on that route in the same round.
    """
    switch, tcp = attempt["switch_ns"], attempt["implementation"] == "tcp_tls"
    capture_error = attempt["capture_uncertainty_ns"]
    finish = dict(event="finish", t=attempt["finish_ns"], source=CLIENT_LOG, uncertainty=0 if tcp else FINISH_ERROR)
    if attempt["change"] == "none":
        events, problems = sender_events(attempt, log, None, None)
        return events + [finish], problems

    width = max(100, destination_ms) * MS
    problems, bins, span = {}, None, None
    if tcp:
        times, problems, bins, span = tcp_capture_events(attempt, packets)
    else:
        try:
            times, bins, span = quic_capture_events(attempt, packets)
        except NotMeasured as exc:
            times, problems["server_speed_recovered"] = {}, str(exc)
    events, log_problems = sender_events(attempt, log, None if tcp else packets, times.get("path_confirmed"))
    problems.update(log_problems)
    events.append(finish)
    bracket = attempt.get("switch_bracket_ns") or (None, None)
    for name, t in zip(("switch_earliest", "switch_latest"), bracket):
        if t is None:
            problems[name] = attempt.get("switch_bracket_problem", "the switch captures are unusable")
        else:
            events.append(dict(event=name, t=t, source=LEAF_CAPTURE))
    expected = ["last_packet_from_old_address", "first_packet_from_new_address", "path_confirmed",
                "first_data_to_new_address"]
    expected += ["tls_ready", "resume_request_received"] if tcp else ["path_challenge_sent", "last_data_to_old_address"]
    for name in expected:
        if times.get(name) is None:
            problems.setdefault(name, "not seen in the server capture")
            continue
        by_rule = tcp and name in ("tls_ready", "resume_request_received", "first_data_to_new_address")
        events.append(dict(event=name, t=times[name], uncertainty=capture_error,
                           source=SERVER_HEADERS if by_rule else SERVER_CAPTURE))
    if tcp:
        cause, fresh = BREAKS.get(attempt["break_cause"]), attempt["connections"][1:]
        if cause and attempt["break_ns"] is not None:
            events.append(dict(event="client_detects_break", t=attempt["break_ns"], source=CLIENT_LOG, uncertainty=0,
                               cause=cause))
        else:
            problems["client_detects_break"] = "the client logged no broken connection"
        if fresh and fresh[0]["first_byte_ns"] is not None:
            events.append(dict(event="client_resumes", t=fresh[0]["first_byte_ns"], source=CLIENT_LOG, uncertainty=0))
        else:
            problems["client_resumes"] = "the client did not resume"
    if "server_speed_recovered" not in problems:
        try:
            if bins is None:
                raise NotMeasured("a connection's start is missing from the server capture")
            t = server_recovery(bins, span, switch, bracket, times.get("first_data_to_new_address"), width)
            events.append(dict(event="server_speed_recovered", t=t, source=SERVER_CAPTURE,
                               uncertainty=capture_error + RATE_BIN))
        except NotMeasured as exc:
            problems["server_speed_recovered"] = str(exc)
    try:
        if reference is None:
            raise NotMeasured("no download by the same sender in this round stayed on the new route")
        points, start, end = client_progress(attempt, client)
        if not tcp:
            start = times.get("path_confirmed")
            if start is None:
                raise NotMeasured("the new address was never confirmed")
        t = client_recovery(points, start, end, width, 0.9 * steady_client_rate(*reference, width))
        # TCP progress is logged every 25 ms. A QUIC log adds its clock and the server capture's.
        error = attempt["progress_interval_ns"] if tcp else (
            client["clock"]["uncertainty_ns"] + client["unit_ns"] + capture_error)
        events.append(dict(event="client_speed_recovered", t=t, source=CLIENT_LOG if tcp else CLIENT_QLOG,
                           uncertainty=error))
    except NotMeasured as exc:
        problems["client_speed_recovered"] = str(exc)
    return events, problems


def document(run_id, switch, events, problems):
    """The text of one events file: one event per line, in time order."""
    lines = []
    for event in sorted(events, key=lambda e: e["t"]):
        row = dict(event=event["event"], ms_since_switch=round((event["t"] - switch) / MS, 3), source=event["source"])
        if "uncertainty" in event:
            row["uncertainty_ms"] = round(event["uncertainty"] / MS, 3)
        if "until" in event:
            row["until_ms"] = round((event["until"] - switch) / MS, 3)
        row.update((k, v) for k, v in event.items() if k not in ("event", "t", "source", "uncertainty", "until"))
        lines.append(json.dumps(row))
    missing = [json.dumps(dict(event=name, reason=reason)) for name, reason in sorted(problems.items())]
    parts = ['"run_id": ' + json.dumps(run_id), '"events": [\n' + ",\n".join(lines) + "\n]"]
    if missing:
        parts.append('"not_measured": [\n' + ",\n".join(missing) + "\n]")
    return "{" + ",\n".join(parts) + "}\n"


def extract(decoded, path, run_id, route, reference=None):
    """Write the events of one decoded download. `route` is a public name such as 20-150."""
    attempt = read_decoded(decoded, "attempt.json")
    packets = read_decoded(decoded, "packets.json.gz") if attempt["change"] != "none" else None
    if reference is not None:
        reference = read_decoded(reference, "attempt.json"), read_decoded(reference, "client.json.gz")
    events, problems = measure(attempt, read_decoded(decoded, "server_log.json.gz"),
                               read_decoded(decoded, "client.json.gz"), packets,
                               int(route.split("-")[-1]), reference)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(document(run_id, attempt["switch_ns"], events, problems))
