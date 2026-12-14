"""Bounded v2 packet evidence; Python 3.6 compatible inside Containernet."""

from bisect import bisect_left
import json
import os
import re
import struct
import subprocess
import threading
from collections import Counter

NS = 1000000000
# 2 interfaces x (24 + 38000 x (16 + 74)) B stays inside the 7.01 MB per-run reserve.
PACKET_LIMIT = 38000
BUFFER_KIB = 2048
TCP_SNAPLEN = 54  # Ethernet + IPv4 + base TCP header
# QUIC servers send from unconnected DF sockets, so Linux sets IP ID 0 and the UDP
# checksum alone collides within a window. Keep 32 B of the (header-protected,
# encrypted) QUIC packet: past a 20 B connection ID, enough pseudo-random bytes.
UDP_SNAPLEN = 74
# Edge guards for docker exec startup and install lateness. Summaries clip to the
# actual window, and an uncovered edge is not silently treated as zero traffic.
LEAD_NS = 1300000000
TAIL_NS = 2300000000
STATIC_CASES = ("s20", "s150")
CAPTURE_CASES = ("n0", "du", "dd") + STATIC_CASES

# Execute inside the endpoint so tcpdump sees its veth. Bound both time and
# records even if the controller aborts. Timestamp libpcap readiness, not Popen.
_CAPTURE = '''
import json, resource, signal, subprocess, sys, threading, time
end, iface = int(sys.argv[1]), sys.argv[2]
try:
    features = subprocess.check_output(['ethtool', '-k', iface], timeout=1, universal_newlines=True)
    offloads = dict(line.split(': ', 1) for line in features.splitlines() if ': ' in line)
    offloads = {key: offloads.get(key, '').split(' ', 1)[0] for key in (
        'tx-checksumming', 'tcp-segmentation-offload', 'generic-segmentation-offload',
        'generic-receive-offload', 'large-receive-offload')}
except (OSError, subprocess.SubprocessError):
    offloads = {}
mono = lambda: int(time.monotonic() * 1e9)
def clock():
    before = mono()
    realtime = int(time.time() * 1e9)
    return [before, realtime, mono()]
ready = []
start = clock()
p = subprocess.Popen(sys.argv[3:], stderr=subprocess.PIPE, universal_newlines=True)
def read_log():
    for line in p.stderr:
        if 'listening on ' in line:
            ready.append(mono())
        print(line, end='', flush=True)
t = threading.Thread(target=read_log, daemon=True)
t.start()
try:
    p.wait(timeout=max(0, (end - mono()) / 1e9))
except subprocess.TimeoutExpired:
    p.send_signal(signal.SIGINT)
    try:
        p.wait(timeout=1)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
stop = clock()
t.join(timeout=1)
usage = resource.getrusage(resource.RUSAGE_CHILDREN)
print(json.dumps(dict(start_clock=start, end_clock=stop, ready_ns=ready[0] if ready else None,
                      offloads=offloads, exit_code=p.returncode,
                      child_cpu_seconds=usage.ru_utime + usage.ru_stime)), flush=True)
'''


def read_packets(path, epoch_minus_mono_ns, origin_ns, protocol):
    """Classic Ethernet/IPv4 pcap; retain timestamps and immutable header keys."""
    layout = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
              b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1)}
    with open(path, "rb") as stream:
        header = stream.read(24)
        if len(header) != 24 or header[:4] not in layout:
            raise ValueError("not a classic pcap")
        order, tick_ns = layout[header[:4]]
        snaplen, linktype = struct.unpack(order + "II", header[16:])
        if linktype & 0xffff != 1 or snaplen > 96:
            raise ValueError("unexpected capture link type or snaplen")
        while True:
            record = stream.read(16)
            if not record:
                return
            sec, frac, captured, wire = struct.unpack(order + "IIII", record)
            if captured > snaplen or captured > wire:
                raise ValueError("invalid capture record length")
            raw = stream.read(captured)
            if len(raw) != captured or len(raw) < 34 or raw[12:15] != b"\x08\x00\x45":
                raise ValueError("incomplete/non-default IPv4 header")
            length, ip_id, frag = struct.unpack("!HHH", raw[16:22])
            if frag & 0x3fff or raw[23] != protocol:
                raise ValueError("fragmented or unexpected protocol")
            src, dst = struct.unpack("!II", raw[26:34])
            sport, dport = struct.unpack("!HH", raw[34:38])
            flow = sport if src == 0x0a000001 else dport
            data = src == 0x0a000008
            if protocol == 6:
                tcp = raw[34:54]
                if len(tcp) != 20:
                    raise ValueError("incomplete TCP header")
                payload = length - 20 - (tcp[12] >> 4) * 4
                ack = not data and payload == 0 and tcp[13] & 0x3f == 0x10
                # Ignore advertised window; include checksum and seq/ack, not just IP ID.
                signature = tcp[4:14] + tcp[16:18]
            else:
                if len(raw) < 42:
                    raise ValueError("incomplete UDP header")
                signature = raw[38:]
                ack = not data  # encrypted; reverse datagrams, not decoded ACKs
            key = (src, dst, sport, dport, length, ip_id, signature)
            yield sec * NS + frac * tick_ns - epoch_minus_mono_ns - origin_ns, flow, data, ack, key


def packet_metrics(case, traces, data_rule, ack_rule):
    """Match endpoint records per direction; never resolve duplicate header keys by guesswork."""
    begin, end = (data_rule if case != "du" else ack_rule)
    data = case != "du"
    tx = [r for r in traces["h8" if data else "h1"] if r[2] == data and (data or r[3])]
    rx = [r for r in traces["h1" if data else "h8"] if r[2] == data and (data or r[3])]
    lo, hi = end - NS, end + 2 * NS
    tx = [r for r in tx if lo <= r[0] <= hi]
    rx = [r for r in rx if lo <= r[0] <= hi]
    cnt_tx, cnt_rx = (Counter(r[4] for r in rows) for rows in (tx, rx))
    rx_index = {r[4]: (r[0], index) for index, r in enumerate(rx)}
    out = {}
    for flow in sorted({r[1] for r in tx} | {r[1] for r in rx}):
        sent = [r for r in tx if r[1] == flow]
        cohort = [r for r in sent if end - NS // 2 <= r[0] <= end + NS // 2]
        # A central send cohort has at least 1.5 s of post-send capture for matching.
        ambiguous = sum(cnt_tx[r[4]] > 1 or cnt_rx[r[4]] > 1 for r in cohort)
        missing = sum(cnt_rx[r[4]] == 0 for r in cohort)
        matches = [(r[0], rx_index[r[4]]) for r in cohort
                   if cnt_tx[r[4]] == cnt_rx[r[4]] == 1]
        old = [received for sent_at, received in matches if sent_at < begin]
        new = [received for sent_at, received in matches if sent_at > end]
        row = dict(status="ok" if old and new and not ambiguous else "inconclusive",
                   cohort_packets=len(cohort), unmatched_packets=missing, ambiguous_packets=ambiguous,
                   matched_pre=len(old), matched_post=len(new))
        if case == "n0" and row["status"] == "ok":
            last, reordered = None, 0
            for _, arrival in matches:
                if last is not None and arrival < last:
                    reordered += 1
                last = arrival if last is None else max(last, arrival)
            row.update(hole_packets=missing, receiver_reordered_packets=reordered)
        elif case == "dd" and row["status"] == "ok":
            arrivals = sorted(new)
            row["receiver_overtaking_depth"] = max(bisect_left(arrivals, arrival) for arrival in old)
        elif case == "du" and row["status"] == "ok":
            before, after = max(old)[0], min(new)[0]
            if before >= after:
                row["status"] = "inconclusive"  # no separated old/new arrival boundary
            else:
                times = sorted(r[0] for r in rx if r[1] == flow and before <= r[0] <= after)
                row["ack_gap_ns"] = max(b - a for a, b in zip(times, times[1:]))
        out[str(flow)] = row
    return out


class Capture(object):
    def __init__(self, instrument, case, target):
        self.instrument, self.case, self.target = instrument, case, target
        self.cancel = threading.Event()
        self.procs, self.errors = {}, {}
        self.snaplen = TCP_SNAPLEN if instrument.tcp else UDP_SNAPLEN
        self.threads = [threading.Thread(target=self._launch, args=(host,), daemon=True)
                        for host in ("h1", "h8")]

    def start(self):
        for thread in self.threads:
            thread.start()

    def _launch(self, host):
        i = self.instrument
        delay = (i.origin + self.target - LEAD_NS - i.mono_ns()) / NS
        if self.cancel.wait(max(0, delay)):
            return
        protocol = "tcp" if i.tcp else "udp"
        iface = host + "-eth0"
        argv = ["python3", "-c", _CAPTURE, str(i.origin + self.target + TAIL_NS), iface,
                "tcpdump", "-p", "-n", "-Z", "root", "-i", iface, "-B", str(BUFFER_KIB),
                "-s", str(self.snaplen), "-c", str(PACKET_LIMIT), "-w",
                "/run/trp/instruments/" + host + "-switch.pcap",
                "ip and host 10.0.0.1 and host 10.0.0.8 and " + protocol + " port 443"]
        try:
            self.procs[host] = i.endpoints.popen(host, argv, "/", {}, self._path(host, "log"))
        except OSError as error:
            self.errors[host] = str(error)

    def _path(self, host, suffix):
        return os.path.join(self.instrument.path, host + "-switch." + suffix)

    def finish(self, install, pseudo_event=None):
        self.cancel.set()
        i = self.instrument
        summary = dict(status="unavailable", case=self.case, snaplen_bytes=self.snaplen,
                       limit_packets_per_interface=PACKET_LIMIT, buffer_kib_per_interface=BUFFER_KIB,
                       scheduled_offsets_ns=[self.target - LEAD_NS, self.target + TAIL_NS], captures={},
                       ack_basis="TCP pure ACK" if i.tcp else "QUIC reverse UDP datagram proxy")
        rules = {d: (install.get(d, {}).get("start_offset_ns"), install.get(d, {}).get("end_offset_ns"))
                 for d in ("data", "ack")}
        static = self.case in STATIC_CASES
        anchor = pseudo_event if static else rules["ack" if self.case == "du" else "data"][1]
        if static:
            summary["pseudo_event_offset_ns"] = pseudo_event
        summary["install_offsets_ns"] = rules
        window = (anchor - NS, anchor + 2 * NS) if anchor is not None else None
        summary["analysis_offsets_ns"] = window
        traces = {}
        for thread in self.threads:
            thread.join(timeout=1)
        for host in ("h1", "h8"):
            row = summary["captures"][host] = {}
            proc = self.procs.get(host)
            try:
                if proc is None:
                    raise ValueError(self.errors.get(host, "capture not started"))
                timeout = max(2, (i.origin + self.target + TAIL_NS - i.mono_ns()) / NS + 2)
                try:
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=1)
                    raise ValueError("capture did not stop")
                with open(self._path(host, "log")) as stream:
                    log = stream.read()
                stats = json.loads(log.splitlines()[-1])
                ready = stats["ready_ns"]
                before, realtime, after = stats["start_clock"]
                b2, r2, a2 = stats["end_clock"]
                offset = realtime - (before + after) // 2
                clock_error = max(after - before, a2 - b2, abs(r2 - (b2 + a2) // 2 - offset))
                row.update(ready_offset_ns=i.rel(ready), stop_offset_ns=i.rel(a2),
                           clock_drift_or_bracket_ns=clock_error, bytes=os.path.getsize(self._path(host, "pcap")),
                           offloads=stats["offloads"], child_cpu_seconds=stats["child_cpu_seconds"])
                for key, label in (("captured", "packets? captured"),
                                   ("kernel_drops", "packets? dropped by kernel")):
                    match = re.search(r"(?m)^(\d+) " + label, log)
                    row[key] = int(match.group(1)) if match else None
                if stats["exit_code"] or row["kernel_drops"] != 0 or row["captured"] in (None, PACKET_LIMIT):
                    raise ValueError("capture failed, hit cap, or lost packets")
                if not row["offloads"] or set(row["offloads"].values()) != {"off"}:
                    raise ValueError("checksum/segmentation/coalescing offload not verified off")
                # Use programmed deadline, not shutdown completion, as the claimed end.
                if (not window or ready is None or i.rel(ready) > window[0]
                        or min(i.rel(b2), self.target + TAIL_NS) < window[1] or clock_error > 2000000):
                    raise ValueError("capture does not cover window or realtime clock shifted")
                packets = list(read_packets(self._path(host, "pcap"), offset, i.origin, 6 if i.tcp else 17))
                if len(packets) != row["captured"]:
                    raise ValueError("pcap length disagrees with capture statistics")
                traces[host] = packets
            except (OSError, ValueError, KeyError, IndexError, TypeError, struct.error, subprocess.TimeoutExpired) as error:
                row["error"] = str(error)
        if len(traces) == 2 and static:
            summary["status"] = "ok"  # Coverage only: no manipulation on a static.
        elif len(traces) == 2 and all(None not in rule for rule in rules.values()):
            summary["flows"] = packet_metrics(self.case, traces, rules["data"], rules["ack"])
            summary["status"] = "ok" if any(r["status"] == "ok" for r in summary["flows"].values()) else "inconclusive"
        return summary
