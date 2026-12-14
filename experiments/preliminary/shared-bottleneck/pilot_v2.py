"""Design-v2 guest instruments (Python 3.6, stdlib only).

Transport and network evidence for design-v2 conditions, with no periodic ss
subprocesses: per-netns TCP counters and stamped `ss -ti` at both switch-window
edges, legacy whole-run TcpExt, bounded packet captures, the bottleneck
and spine backlog at the switch, per-direction OpenFlow install times, and the
CBR competitor's sent and received rates. Evidence the pinned images or the
controller cannot collect is recorded as not collected, with the reason.
Everything lands under ``instruments/`` (never top-level ``*.jsonl``), so the
runner's evidence classifier never mistakes a sidecar for a worker stream.
"""

import json
import os
import re
import subprocess
import threading

import pilot_v2_capture

INSTRUMENTS_DIR = "instruments"
# Start the at-switch snapshot this long before the flip: one docker exec per
# end (~0.1 s) then finishes near the switch, and the flip never waits for it.
AT_SWITCH_LEAD_NS = 150000000

TCP_TRACEPOINTS = ("tcp/tcp_retransmit_skb", "tcp/tcp_probe")
TRACEPOINT_REASON = ("not enabled: kernel tracepoints are host-global, need a trace reader and a "
                     "crash-safe disable owned by the root recovery path (root-side review)")
QLOG_REASON = ("not collected: the pinned Gate B quiche/mvfst images have no bounded, switch-windowed "
               "recovery qlog (stock quiche-server would write an unbounded full qlog), so QLOGDIR is "
               "not set; needs an image rebuild")

TCPEXT_KEYS = (
    "TCPTimeouts",
    "TCPLossProbes",
    "TCPLossProbeRecovery",
    "TCPSackRecovery",
    "TCPSackFailures",
    "TCPRenoRecovery",
    "TCPDSACKUndo",
    "TCPDSACKRecv",
    "TCPSpuriousRTOs",
    "TCPReordSeen",
    "TCPRetransSegs",
    "TCPOutSegs",
)
SS_TCP = "ss -tin '( sport = :443 or dport = :443 )'"
NETSTAT = "cat /proc/net/netstat"
SPLIT = "=====trp-v2====="

# Competitor (C3 and D-20+CBR): one-way UDP h7 -> h2 on path A. 1158 B payload
# plus 42 B UDP/IP/Ethernet headers is a 1200 B frame (what htb counts) every
# 0.96 ms = 10.0 Mbit/s. The receiver measures what actually got through.
CBR_PORT = 9000
CBR_PAYLOAD_BYTES = 1158
CBR_FRAME_OVERHEAD = 42
CBR_INTERVAL_NS = 960000
CBR_BIN_NS = 100000000
# Endpoint-side scripts run in the adapter images (Python 3.11+).
CBR_SENDER = r'''
import json, socket, sys, time
dst, port, payload, interval, stop = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
clock = lambda: time.clock_gettime_ns(time.CLOCK_MONOTONIC)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.connect((dst, port))
buf, sent, errors, skipped = bytes(payload), 0, 0, 0
start = due = clock()
while True:
    now = clock()
    if now >= stop:
        break
    if now < due:
        time.sleep(min(due - now, stop - now) / 1e9)
        continue
    if now - due > 5 * interval:  # stalled: skip the backlog instead of bursting
        missed = (now - due) // interval
        skipped += missed
        due += missed * interval
    try:
        sock.send(buf)
        sent += 1
    except OSError:
        errors += 1
    due += interval
print(json.dumps(dict(role="sender", start_ns=start, end_ns=clock(), sent=sent, errors=errors,
                      skipped=skipped, payload_bytes=payload, interval_ns=interval)), flush=True)
'''
CBR_RECEIVER = r'''
import json, socket, sys, time
port, stop, bin_ns = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
clock = lambda: time.clock_gettime_ns(time.CLOCK_MONOTONIC)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", port))
sock.settimeout(0.05)
buf, packets, payload, first, last, bins = bytearray(65536), 0, 0, None, None, {}
start = clock()
while clock() < stop:
    try:
        n = sock.recv_into(buf)
    except socket.timeout:
        continue
    at = clock()
    packets, payload = packets + 1, payload + n
    first = at if first is None else first
    last = at
    key = (at - start) // bin_ns
    bins[key] = bins.get(key, 0) + 1
print(json.dumps(dict(role="receiver", start_ns=start, end_ns=clock(), packets=packets, payload_bytes=payload,
                      first_ns=first, last_ns=last, bin_ns=bin_ns,
                      bins=[bins.get(i, 0) for i in range(max(bins) + 1)] if bins else [])), flush=True)
'''


def cbr_sender_argv(dst_ip, stop_ns):
    return ["python3", "-c", CBR_SENDER, dst_ip, str(CBR_PORT), str(CBR_PAYLOAD_BYTES),
            str(CBR_INTERVAL_NS), str(int(stop_ns))]


def cbr_receiver_argv(stop_ns):
    return ["python3", "-c", CBR_RECEIVER, str(CBR_PORT), str(int(stop_ns)), str(CBR_BIN_NS)]


def cbr_offered_mbps():
    """Offered layer-2 rate of the competitor (what the htb shaper counts)."""
    return (CBR_PAYLOAD_BYTES + CBR_FRAME_OVERHEAD) * 8.0 / (CBR_INTERVAL_NS / 1e9) / 1e6


def cbr_record(sender, receiver):
    """Offered, sent and received rates from the two endpoint reports (None if absent)."""
    frame = CBR_PAYLOAD_BYTES + CBR_FRAME_OVERHEAD

    def mbps(packets, start, end):
        if packets is None or start is None or end is None or end <= start:
            return None
        return packets * frame * 8.0 / ((end - start) / 1e9) / 1e6

    sender, receiver = sender or {}, receiver or {}
    return dict(
        offered_mbps=cbr_offered_mbps(), frame_bytes=frame, interval_ns=CBR_INTERVAL_NS,
        sent_mbps=mbps(sender.get("sent"), sender.get("start_ns"), sender.get("end_ns")),
        achieved_mbps=mbps(receiver.get("packets"), receiver.get("first_ns"), receiver.get("last_ns")),
        sender=sender or None, receiver=receiver or None,
        issues=[name + " report missing" for name, doc in (("sender", sender), ("receiver", receiver))
                if not doc])


def last_json_line(text):
    for line in reversed(text.splitlines()):
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        if isinstance(doc, dict):
            return doc
    return None


def parse_tcpext_snapshot(lines):
    """Parse /proc/net/netstat TcpExt header+value line pairs into a dict."""
    header, values = None, None
    for line in lines:
        parts = line.split()
        if not parts or parts[0] != "TcpExt:":
            continue
        if header is None:
            header = parts
        else:
            values = parts
    if header is None or values is None or len(header) != len(values):
        raise ValueError("bad TcpExt snapshot")
    return dict(zip(header[1:], [int(v) for v in values[1:]]))


def tcpext_deltas(before, after, keys=TCPEXT_KEYS):
    """Counter deltas over the keys present in both snapshots (None when absent)."""
    result = {}
    for key in keys:
        if key in before and key in after:
            delta = after[key] - before[key]
            if delta < 0:
                raise ValueError("TcpExt counter regressed: " + key)
            result[key] = delta
        else:
            result[key] = None
    return result


def parse_ss_at_switch(text):
    """Parse `ss -ti` output into per-socket {retrans, rto_ms, backoff, cwnd, ssthresh, rtt_ms}.

    One shot per end just before the switch; not a periodic sampler. Sockets
    are keyed "local peer" (the server's flows all share local port 443). ss
    omits `retrans` before the first retransmission and `ssthresh` during the
    first slow start, so those read None; only a missing cwnd is an issue.
    Returns (sockets, issues).
    """
    sockets, issues, current = {}, [], None

    def field(pattern, row):
        match = re.search(pattern, row)
        return float(match.group(1)) if match else None

    for line in text.splitlines():
        if line.startswith("ESTAB "):
            parts = line.split()
            current = "%s %s" % (parts[3], parts[4]) if len(parts) >= 5 else None
        elif line[:1].isspace() and current is not None:
            sockets[current] = dict(
                retrans=field(r"retrans:\d+/(\d+)", line),
                rto_ms=field(r"rto:(\d+(?:\.\d+)?)", line),
                backoff=field(r"backoff:(\d+)", line),
                cwnd=field(r"cwnd:(\d+)", line),
                ssthresh=field(r"ssthresh:(\d+)", line),
                rtt_ms=field(r"rtt:(\d+(?:\.\d+)?)", line),
            )
            if sockets[current]["cwnd"] is None:
                issues.append("unparsed TCP info for " + current)
            current = None
    return sockets, issues


def tracepoint_status(roots=("/sys/kernel/tracing", "/sys/kernel/debug/tracing")):
    """Read-only availability of the TCP tracepoints; they are never enabled here."""
    root = next((r for r in roots if os.path.isfile(os.path.join(r, "trace_pipe"))), None)
    available = {event: root is not None and os.path.isfile(os.path.join(root, "events", event, "enable"))
                 for event in TCP_TRACEPOINTS}
    return dict(status="not_enabled", reason=TRACEPOINT_REASON, tracefs=root, available=available)


class V2Instrument(object):
    """Guest-side v2 sidecars under instruments/ (on for every design-v2 request)."""

    def __init__(self, stack, out_dir, endpoints, origin_ns, mono_ns):
        self.stack, self.endpoints, self.origin, self.mono_ns = stack, endpoints, origin_ns, mono_ns
        self.path = os.path.join(out_dir, INSTRUMENTS_DIR)
        os.mkdir(self.path)
        self.tcp = stack == "tcp_tls"
        self.tcpext, self.tcpext_bounds = {}, {}
        self.thread = self.after_thread = None
        self.halt = threading.Event()
        self.capture = None
        self.install = {}

    def rel(self, mono_ns):
        return None if mono_ns is None else int(mono_ns) - self.origin

    def _write(self, name, doc):
        with open(os.path.join(self.path, name), "x") as stream:
            json.dump(doc, stream, sort_keys=True)

    def _tcpext(self, phase, host):
        before = self.mono_ns()
        try:
            rc, out, _ = self.endpoints.run(host, NETSTAT)
            return None if rc else parse_tcpext_snapshot(out.splitlines())
        except (OSError, subprocess.TimeoutExpired, ValueError):
            return None
        finally:
            self.tcpext_bounds.setdefault(phase, {})[host] = [self.rel(before), self.rel(self.mono_ns())]

    def start(self):
        """TcpExt before the run (TCP only) and the evidence-availability record."""
        if self.tcp:
            self.tcpext["before"] = {host: self._tcpext("before", host) for host in ("h1", "h8")}
        self._write("availability.json", dict(
            tcp_tracepoints=tracepoint_status() if self.tcp else None,
            quic_qlog=None if self.tcp else dict(status="not_collected", reason=QLOG_REASON)))

    def _host_at_switch(self, host, out):
        before = self.mono_ns()
        try:
            rc, text, err = self.endpoints.run(host, "%s; echo %s; %s; cat /proc/net/snmp" % (SS_TCP, SPLIT, NETSTAT))
        except (OSError, subprocess.TimeoutExpired) as error:
            rc, text, err = 1, "", str(error)
        after = self.mono_ns()
        ss_text, _, netstat = (text if not rc else "").partition(SPLIT)
        sockets, issues = parse_ss_at_switch(ss_text)
        try:
            tcpext = parse_tcpext_snapshot(netstat.splitlines())
            tcp = [line.split()[1:] for line in netstat.splitlines() if line.startswith("Tcp:")]
            if len(tcp) == 2 and len(tcp[0]) == len(tcp[1]):
                tcpext.update({key: int(value) for key, value in zip(*tcp)
                               if key == "RetransSegs"})
        except ValueError:
            tcpext = None
            issues.append("unparsed TcpExt")
        out[host] = dict(before_offset_ns=self.rel(before), after_offset_ns=self.rel(after),
                         sockets=sockets, tcpext=tcpext, issues=issues,
                         error=None if not rc else "exec failed: %s" % err.strip()[:200])

    def _snapshot(self, name, fabric=None):
        evidence = {}
        workers = [threading.Thread(target=self._host_at_switch, args=(host, evidence))
                   for host in (("h8", "h1") if self.tcp else ())]
        for worker in workers:
            worker.start()
        if fabric is not None:
            before = self.mono_ns()
            try:
                backlog = fabric.snapshot_v2_qdiscs()
            except Exception as error:  # never fail the attempt on a sidecar
                backlog = {"error": "%s: %s" % (type(error).__name__, error)}
            evidence["backlog"] = dict(before_offset_ns=self.rel(before), after_offset_ns=self.rel(self.mono_ns()),
                                       devs=backlog)
        for worker in workers:
            worker.join(timeout=10.0)
        self._write(name, evidence)

    def start_at_switch(self, fabric):
        """Snapshot in the background so the flip keeps its seeded time."""
        self.thread = threading.Thread(target=self._snapshot, args=("at_switch.json", fabric), daemon=True)
        self.thread.start()

    def start_after_switch(self, event_offset_ns):
        if not self.tcp:
            return

        def sample():
            delay = (self.origin + event_offset_ns + 1000000000 - self.mono_ns()) / 1e9
            if not self.halt.wait(max(0, delay)):
                self._snapshot("after_switch.json")

        self.after_thread = threading.Thread(target=sample, daemon=True)
        self.after_thread.start()

    def start_capture(self, case, switch_offset_ns):
        if case in pilot_v2_capture.CAPTURE_CASES:
            self.capture = pilot_v2_capture.Capture(self, case, switch_offset_ns)
            self.capture.start()

    def record_install(self, stamps):
        """Per-direction OpenFlow install times, origin-relative ns (l4 = data, l1 = ACKs)."""
        doc = dict(cookie=stamps.get("cookie"), out_port=stamps.get("out_port"))
        for direction, switch in (("data", "l4"), ("ack", "l1")):
            start = stamps.get("mono_install_%s_start" % direction)
            end = stamps.get("mono_install_%s_end" % direction)
            doc[direction] = dict(switch=switch,
                                  start_offset_ns=None if start is None else self.rel(round(start * 1e9)),
                                  end_offset_ns=None if end is None else self.rel(round(end * 1e9)))
        self.install = doc
        self._write("of_install.json", doc)

    def record_cbr(self, record):
        self._write("cbr.json", record)

    def stop(self, pseudo_event=None):
        """Finish bounded sidecars; historical whole-run deltas are not window counts."""
        self.halt.set()
        for worker in (self.thread, self.after_thread):
            if worker is not None:
                worker.join(timeout=10.0)
        self._write("packet_checks.json", self.capture.finish(self.install, pseudo_event) if self.capture else
                    dict(status="not_collected", reason="no capture scheduled for this case"))
        if not self.tcp:
            return
        self.tcpext["after"] = {host: self._tcpext("after", host) for host in ("h1", "h8")}
        deltas = {}
        for host in ("h1", "h8"):
            try:
                deltas[host] = tcpext_deltas(self.tcpext["before"][host] or {}, self.tcpext["after"][host] or {})
            except ValueError as error:
                deltas[host] = {"error": str(error)}
        self._write("tcpext.json", dict(snapshots=self.tcpext, bounds_offset_ns=self.tcpext_bounds, deltas=deltas))
