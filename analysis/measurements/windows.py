"""Step 2: the sender's congestion window and smoothed RTT over time.

QUIC senders log every change. For TCP, a sampler read the kernel's values at the server
about every 50 ms. Rows are [ms since the switch, window in bytes, smoothed RTT in ms].
"""

import csv

from .decode import MS, read_decoded

BIN_MS = 10
# None publishes the whole download. A number starts that many ms before the switch.
PUBLISHED_START_MS = 1000
HEADER = ("ms_since_switch", "cwnd_bytes", "srtt_ms")


def since_switch(t, switch):
    return round((t - switch) / MS, 3)


def used_connections(connections):
    """TCP samples per connection, only while the download used it.

    The kernel keeps the broken connection for a while after the client has opened a new one.
    """
    first, *fresh = connections
    start = min((rows[0][0] for rows in fresh if rows), default=None)
    return [[row for row in first if start is None or row[0] < start], *fresh]


def logged_windows(attempt, log):
    """Return (rows on the run's clock, None) or (None, why there are none). A row is [time, window, RTT].

    Each row holds the last known value of both. A TCP client that reconnects gets a new
    connection, so its rows switch to that connection at its first sample.
    """
    if "connections" in log:
        rows = [row for part in used_connections(log["connections"]) for row in part]
        return (rows, None) if rows else (None, "the TCP sampler recorded no window")
    clock = log["clock"]
    if "reason" in clock:
        return None, clock["reason"]
    rows, window, rtt = [], None, None
    for t, new_window, new_rtt in sorted(log["windows"], key=lambda row: row[0]):
        window = window if new_window is None else new_window
        rtt = rtt if new_rtt is None else new_rtt
        rows.append([t + clock["origin_ns"], window, rtt])
    if log["end"] + clock["origin_ns"] < attempt["finish_ns"]:
        return None, "the sender's log ends before the download does"
    return rows, None


def trace(attempt, log, before_switch_ms=None):
    """Return (rows, None) or (None, reason).

    Keeps the last sample in each 10 ms, then only rows where a value changed, plus the first
    and last. `before_switch_ms` drops earlier samples and starts with the value at that moment.
    """
    rows, reason = logged_windows(attempt, log)
    if rows is None:
        return None, reason
    switch, finish = attempt["switch_ns"], attempt["finish_ns"]
    rows = [row for row in rows if row[1] is not None and row[0] <= finish]
    first, samples = None, {}
    start = None if before_switch_ms is None else switch - before_switch_ms * MS
    for t, window, rtt in rows:
        row = [since_switch(t, switch), window, rtt]
        if start is not None and t <= start:
            first = [since_switch(start, switch), window, rtt]
        else:
            samples[int(row[0] // BIN_MS)] = row
    samples = ([first] if first else []) + [samples[k] for k in sorted(samples)]
    if not samples:
        return None, "no window logged during the download"
    end = since_switch(finish, switch)
    if samples[-1][0] < end:
        samples.append([end, *samples[-1][1:]])
    last = len(samples) - 1
    return [row for i, row in enumerate(samples) if i in (0, last) or row[1:] != samples[i - 1][1:]], None


def write(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(HEADER)
        writer.writerows([t, window, "" if rtt is None else rtt] for t, window, rtt in rows)


def extract(decoded, path, before_switch_ms=None):
    """Write one download's trace. Returns the reason when the sender left none."""
    rows, reason = trace(read_decoded(decoded, "attempt.json"), read_decoded(decoded, "server_log.json.gz"),
                         before_switch_ms)
    if rows is None:
        path.unlink(missing_ok=True)
        return reason
    write(path, rows)
    return None
