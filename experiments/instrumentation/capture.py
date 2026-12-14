"""Bounded packet captures around the route switch. Python 3.6 compatible.

capture_taps() in taps.py says where to capture and how much. Each tcpdump runs under a small
wrapper that records when it became ready, its clock readings, and that offloads are off.
"""

import json
import os
import re
import struct
import subprocess
import threading

from experiments.instrumentation.taps import FULL_SNAPLEN, QUIC_SNAPLEN

NS = 1000000000
CLOCK_LIMIT_NS = 2000000
BUFFER_KIB = 2048
# Guards at both edges, because tcpdump takes time to start and the switch can be slightly late.
# Captures start from the controller, which was up to 1 s late on our slowest machine.
LEAD_NS = 2300000000
TAIL_NS = 2300000000

# Capture errors that mean the clocks cannot be trusted. validation.py gives them their own class.
CLOCK_BRACKET_ERROR = "capture clock bracket wider than 2 ms"
CLOCK_SHIFT_ERROR = "realtime clock shifted during the capture"

# Runs tcpdump where it sees the tapped interface. Bound both time and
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


def read_packets(path, epoch_minus_mono_ns, origin_ns, protocol, max_snaplen=FULL_SNAPLEN):
    """Classic Ethernet/IPv4 pcap; retain timestamps and immutable header keys."""
    layout = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
              b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1)}
    with open(path, "rb") as stream:
        header = stream.read(24)
        if len(header) != 24 or header[:4] not in layout:
            raise ValueError("not a classic pcap")
        order, tick_ns = layout[header[:4]]
        snaplen, linktype = struct.unpack(order + "II", header[16:])
        if linktype & 0xffff != 1 or snaplen > max_snaplen:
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
                signature = raw[38:QUIC_SNAPLEN]
                ack = not data  # encrypted; reverse datagrams, not decoded ACKs
            key = (src, dst, sport, dport, length, ip_id, signature)
            yield sec * NS + frac * tick_ns - epoch_minus_mono_ns - origin_ns, flow, data, ack, key


def capture_clock_failure(ready_offset_ns, covered_until_offset_ns, required, start_clock, end_clock):
    """Coverage failure, else a clock failure, else None.

    Use the programmed deadline, not shutdown completion, as the claimed end."""
    before, realtime, after = start_clock
    b2, r2, a2 = end_clock
    drift = abs(r2 - (b2 + a2) // 2 - (realtime - (before + after) // 2))
    if ready_offset_ns is None or ready_offset_ns > required[0] or covered_until_offset_ns < required[1]:
        return "capture does not cover its window"
    if drift > CLOCK_LIMIT_NS:
        return CLOCK_SHIFT_ERROR
    if max(after - before, a2 - b2) > CLOCK_LIMIT_NS:
        return CLOCK_BRACKET_ERROR
    return None


class Capture(object):
    def __init__(self, instrument, target, taps, horizon, alias=None):
        self.instrument, self.target = instrument, target
        self.taps, self.horizon, self.alias = taps, horizon, alias
        self.cancel = threading.Event()
        self.procs, self.errors = {}, {}
        self.threads = [threading.Thread(target=self._launch, args=(tap,), daemon=True) for tap in taps]

    def start(self):
        for thread in self.threads:
            thread.start()

    def _settings(self, tap):
        scope, snap, limit = self.taps[tap]
        start = -LEAD_NS if scope == "whole" else self.target - LEAD_NS
        end = self.target + TAIL_NS if scope == "window" else self.horizon
        return start, end, snap, limit

    def _launch(self, host):
        i = self.instrument
        leaf = host.startswith(("l1-", "l4-"))
        try:
            pid = str(i.endpoints.pid("h8" if leaf else host))
        except Exception as error:  # endpoint lookup failures belong in the capture summary
            self.errors[host] = str(error)
            return
        start, end, snap, limit = self._settings(host)
        delay = (i.origin + start - i.mono_ns()) / NS
        if self.cancel.wait(max(0, delay)):
            return
        protocol = "tcp" if i.tcp else "udp"
        iface = host if leaf else host + "-eth0"
        client = "host 10.0.0.1"
        if (host == "h8" or leaf) and self.alias is not None:
            client = "(" + client + " or host " + self.alias + ")"
        path = "/run/trp/instruments/" + host + "-switch.pcap"
        argv = ["python3", "-c", _CAPTURE, str(i.origin + end), iface,
                "tcpdump", "-p", "-n", "-Z", "root", "-i", iface, "-B", str(BUFFER_KIB),
                "-s", str(snap), "-c", str(limit), "-w", path,
                "ip and " + client + " and host 10.0.0.8 and " + protocol + " port 443"]
        try:
            # For spine links use the endpoint's tcpdump but stay in the controller network namespace.
            enter = ["nsenter", "-t", pid]
            argv = (argv[:5] + enter + ["-m"] + argv[5:] if leaf else
                    enter + ["-n"] + argv[:5] + enter + ["-m", "-n"] + argv[5:])
            with open(self._path(host, "log"), "x") as log:
                self.procs[host] = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT)
        except OSError as error:
            self.errors[host] = str(error)

    def _path(self, host, suffix):
        return os.path.join(self.instrument.path, host + "-switch." + suffix)

    def finish(self, install, pseudo_event=None):
        self.cancel.set()
        i = self.instrument
        window = (self.target - NS, self.target + 2 * NS)
        summary = dict(buffer_kib_per_interface=BUFFER_KIB, pseudo_event_offset_ns=pseudo_event,
                       install_offsets_ns={d: (install.get(d, {}).get("start_offset_ns"),
                                               install.get(d, {}).get("end_offset_ns")) for d in ("data", "ack")},
                       analysis_offsets_ns=window, captures={})
        complete = 0
        for thread in self.threads:
            thread.join(timeout=1)
        for host in self.taps:
            row = summary["captures"][host] = {}
            start, end, snap, limit = self._settings(host)
            scope = self.taps[host][0]
            required = (0 if scope == "whole" else window[0], end if scope != "window" else window[1])
            row.update(scope=scope, scheduled_offsets_ns=[start, end], required_offsets_ns=required,
                       snaplen_bytes=snap, limit_packets=limit)
            proc = self.procs.get(host)
            try:
                if proc is None:
                    raise ValueError(self.errors.get(host, "capture not started"))
                timeout = max(2, (i.origin + end - i.mono_ns()) / NS + 2)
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
                row.update(clock_bracket_ns=[after - before, a2 - b2], clock_drift_ns=abs(r2 - (b2 + a2) // 2 - offset))
                row.update(ready_offset_ns=i.rel(ready), stop_offset_ns=i.rel(a2),
                           covered_until_offset_ns=min(i.rel(b2), end),
                           clock_drift_or_bracket_ns=clock_error, bytes=os.path.getsize(self._path(host, "pcap")),
                           offloads=stats["offloads"], child_cpu_seconds=stats["child_cpu_seconds"])
                for key, label in (("captured", "packets? captured"),
                                   ("kernel_drops", "packets? dropped by kernel")):
                    match = re.search(r"(?m)^(\d+) " + label, log)
                    row[key] = int(match.group(1)) if match else None
                if stats["exit_code"] or row["kernel_drops"] != 0 or (row["captured"] is None or row["captured"] >= limit):
                    raise ValueError("capture failed, hit cap, or lost packets")
                if not row["offloads"] or set(row["offloads"].values()) != {"off"}:
                    raise ValueError("checksum/segmentation/coalescing offload not verified off")
                failure = capture_clock_failure(None if ready is None else i.rel(ready),
                                                row["covered_until_offset_ns"], required, stats["start_clock"], stats["end_clock"])
                # Report a bad pcap before a bad clock bracket.
                if failure and failure != CLOCK_BRACKET_ERROR:
                    raise ValueError(failure)
                packets = sum(1 for _ in read_packets(self._path(host, "pcap"), offset, i.origin, 6 if i.tcp else 17))
                if packets != row["captured"]:
                    raise ValueError("pcap length disagrees with capture statistics")
                if failure:
                    raise ValueError(failure)
                complete += 1
            except (OSError, ValueError, KeyError, IndexError, TypeError, struct.error,
                    subprocess.TimeoutExpired) as error:
                row["error"] = str(error)
        summary["status"] = "coverage_only" if complete == len(self.taps) else "unavailable"
        return summary
