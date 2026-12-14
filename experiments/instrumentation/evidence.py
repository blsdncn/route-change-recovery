"""Evidence recorded beside the captures, written under instruments/. Python 3.6 compatible.

  h1-rx.jsonl          bytes the client interface received, every 100 ms
  at_switch.json       TCP state at both ends and every queue, just before the switch
  after_switch.json    TCP state one second after the switch
  tcpext.json          TCP counters for the complete download
  of_install.json      when the new rules were installed and the cached ones purged
  packet_checks.json   whether each capture is complete and its clock can be trusted
"""

import json
import os
import re
import subprocess
import threading

from experiments.instrumentation.capture import Capture

# Start the at-switch snapshot this long before the switch. One docker exec per
# end (~0.1 s) then finishes near the switch, and the switch never waits for it.
AT_SWITCH_LEAD_NS = 150000000
RX_SAMPLE_NAME = "h1-rx.jsonl"
RX_INTERVAL_NS = 100000000


class RxSampler(object):
    """h1-eth0 receive bytes every 100 ms on the origin grid, read by the controller from
    /proc/<h1 pid>/net/dev, so it never depends on the client image."""

    def __init__(self, out_dir, dev_file, origin, stop, mono_ns, iface="h1-eth0", step=RX_INTERVAL_NS):
        self.path = os.path.join(out_dir, RX_SAMPLE_NAME)
        self.dev_file, self.iface, self.origin, self.stop_ns, self.mono_ns = dev_file, iface, origin, stop, mono_ns
        self.step, self.error = step, None
        self.halt = threading.Event()
        self.thread = threading.Thread(target=self._run)
        self.thread.daemon = True

    def read(self):
        with open(self.dev_file) as stream:
            for line in stream:
                name, _, fields = line.partition(":")
                if name.strip() == self.iface:
                    return int(fields.split()[0])
        raise ValueError("no %s in %s" % (self.iface, self.dev_file))

    def _run(self):
        try:
            with open(self.path, "x") as out:
                due = self.origin - self.step
                while not self.halt.is_set():
                    now = self.mono_ns()
                    if now < due:
                        self.halt.wait((due - now) / 1e9)
                        continue
                    value = self.read()
                    now = self.mono_ns()
                    out.write(json.dumps(dict(offset_ns=now - self.origin, rx_bytes=value)) + "\n")
                    out.flush()
                    if now >= self.stop_ns:
                        return
                    due = min(self.stop_ns, self.origin + ((now - self.origin) // self.step + 1) * self.step)
        except Exception as error:  # recorded; the coverage check then fails the attempt
            self.error = "%s: %s" % (type(error).__name__, error)

    def start(self):
        self.thread.start()

    def finish(self, timeout_s=2.0):
        """Wait for the scheduled stop; after a failure, stop within timeout_s."""
        self.thread.join(timeout_s)
        self.halt.set()
        self.thread.join(1.0)


def interface_rx_check(path, start_offset_ns, end_offset_ns, max_gap_ns=2 * RX_INTERVAL_NS):
    """Coverage of the h1 receive-byte series: brackets [start, end], no reset, no gap > max_gap_ns."""
    try:
        # The sampler flushes each line; tolerate only an in-flight final line.
        with open(os.path.join(path, RX_SAMPLE_NAME)) as stream:
            rows = [json.loads(line) for line in stream if line.endswith("\n")]
    except (IOError, OSError, ValueError) as error:
        return dict(complete=False, samples=0, issues=["unreadable: %s" % error])
    issues = []
    if not rows:
        issues.append("no samples")
    else:
        if rows[0]["offset_ns"] > start_offset_ns:
            issues.append("first sample after the workload start")
        if rows[-1]["offset_ns"] < end_offset_ns:
            issues.append("last sample before the observation end")
    gap = max([b["offset_ns"] - a["offset_ns"] for a, b in zip(rows, rows[1:])] or [None])
    if gap is not None and gap > max_gap_ns:
        issues.append("sample gap %d ns" % gap)
    if any(b["rx_bytes"] < a["rx_bytes"] for a, b in zip(rows, rows[1:])):
        issues.append("rx_bytes regressed")
    return dict(complete=not issues, samples=len(rows), max_gap_ns=gap, issues=issues)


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
SPLIT = "=====trp-split====="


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
    """Parse `ss -ti` output into per-socket {retrans, rto_ms, backoff, cwnd, ssthresh, rtt_ms, busy/limited ms}.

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
                # Cumulative since connect (STATIC-100 window-limit check).
                busy_ms=field(r"busy:(\d+)ms", line),
                rwnd_limited_ms=field(r"rwnd_limited:(\d+)ms", line),
                sndbuf_limited_ms=field(r"sndbuf_limited:(\d+)ms", line),
            )
            if sockets[current]["cwnd"] is None:
                issues.append("unparsed TCP info for " + current)
            current = None
    return sockets, issues


class Evidence(object):
    """Collects the files listed above for one download."""

    def __init__(self, stack, out_dir, endpoints, origin_ns, mono_ns):
        self.stack, self.endpoints, self.origin, self.mono_ns = stack, endpoints, origin_ns, mono_ns
        self.path = os.path.join(out_dir, "instruments")
        os.mkdir(self.path)
        self.tcp = stack == "tcp"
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
        if self.tcp:
            self.tcpext["before"] = {host: self._tcpext("before", host) for host in ("h1", "h8")}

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
                backlog = fabric.snapshot_queues()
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

    def start_capture(self, switch_offset_ns, taps, horizon, alias=None):
        self.capture = Capture(self, switch_offset_ns, taps, horizon, alias=alias)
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
        if "mono_paired_bundle_confirmed" in stamps:
            doc["paired_bundle_confirmed_offset_ns"] = self.rel(round(stamps["mono_paired_bundle_confirmed"] * 1e9))
        if "cutover_variant" in stamps:
            doc["cutover_variant"] = stamps["cutover_variant"]
        if "mono_purge_end" in stamps:
            doc["datapath_purge"] = {
                key + "_offset_ns": self.rel(round(stamps["mono_purge_" + key] * 1e9))
                for key in ("start", "end")
            }
        self.install = doc
        self._write("of_install.json", doc)

    def stop(self, pseudo_event=None):
        self.halt.set()
        for worker in (self.thread, self.after_thread):
            if worker is not None:
                worker.join(timeout=10.0)
        self._write("packet_checks.json", self.capture.finish(self.install, pseudo_event) if self.capture else
                    dict(status="not_collected", reason="the download ended before its captures were scheduled"))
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
