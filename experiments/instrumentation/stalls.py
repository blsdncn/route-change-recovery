"""Watchdog for scheduling stalls. Python 3.6 compatible.

A thread asks to wake up every millisecond and records how late it wakes. A late timer means the
machine paused our code, so a capture or the route switch may have been late as well.
"""

import json
import os
import threading
import time

from experiments.testbed.common import mono_ns


def parse_proc_stat_line(text):
    """Parse the aggregate `cpu ...` line from /proc/stat into a tick dict."""
    fields = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")
    for line in text.splitlines():
        if line.startswith("cpu "):
            parts = line.split()[1:]
            return dict((name, int(parts[idx])) for idx, name in enumerate(fields) if idx < len(parts))
    return None


def _compute_steal_pct(start_ticks, end_ticks):
    if not start_ticks or not end_ticks:
        return None
    fields = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")
    deltas = dict((k, max(0, end_ticks.get(k, 0) - start_ticks.get(k, 0))) for k in fields)
    total = sum(deltas.values())
    if total <= 0:
        return None
    return round(100.0 * deltas["steal"] / float(total), 4)


class StallSampler(object):
    """Samples a 1 ms timer, and the CPU time the hypervisor took from this machine."""

    def __init__(self, path, origin_ns, period_ns=1000000, threshold_ms=5.0, proc_stat_path="/proc/stat"):
        self.path = path
        self.origin_ns = int(origin_ns)
        self.period_ns = int(period_ns)
        self.threshold_ms = float(threshold_ms)
        self.proc_stat_path = proc_stat_path
        self.priority = "default"
        self.error = None
        self.result = None
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run)
        self.thread.daemon = True

    def _read_proc_stat(self):
        try:
            with open(self.proc_stat_path, "r") as stream:
                return parse_proc_stat_line(stream.read())
        except (IOError, OSError):
            return None

    def _set_priority(self):
        for name, policy in (("sched_fifo:50", getattr(os, "SCHED_FIFO", None)),
                             ("sched_rr:50", getattr(os, "SCHED_RR", None))):
            if policy is None or not hasattr(os, "sched_setscheduler"):
                continue
            try:
                os.sched_setscheduler(0, policy, os.sched_param(50))
                self.priority = name
                return
            except OSError:
                continue

    def _run(self):
        self._set_priority()
        start_ticks = self._read_proc_stat()
        oversleeps = []
        top_stalls = []
        period_ns = self.period_ns
        next_target = mono_ns() + period_ns
        while not self.stop_event.is_set():
            remaining = next_target - mono_ns()
            if remaining > 0:
                time.sleep(remaining / 1e9)
            actual = mono_ns()
            over = actual - next_target
            if over < 0:
                over = 0
            oversleeps.append(over)
            if len(top_stalls) < 10 or over > top_stalls[-1][0]:
                top_stalls.append((over, actual - self.origin_ns))
                top_stalls.sort(key=lambda item: item[0], reverse=True)
                if len(top_stalls) > 10:
                    top_stalls.pop()
            next_target += period_ns
            if actual > next_target:
                next_target = actual + period_ns
        end_ticks = self._read_proc_stat()
        count = len(oversleeps)
        if count:
            ordered = sorted(oversleeps)
            max_ms = round(ordered[-1] / 1e6, 4)
            p99_idx = min(count - 1, max(0, int((count * 99 + 99) // 100) - 1))
            p50_idx = min(count - 1, max(0, int((count * 50 + 99) // 100) - 1))
            p99_ms = round(ordered[p99_idx] / 1e6, 4)
            p50_ms = round(ordered[p50_idx] / 1e6, 4)
            stalled = bool(max_ms > self.threshold_ms)
        else:
            max_ms = p99_ms = p50_ms = None
            stalled = False
        self.result = dict(
            schema_version=1,
            period_ms=round(period_ns / 1e6, 4),
            threshold_ms=self.threshold_ms,
            priority=self.priority,
            samples=count,
            max_oversleep_ms=max_ms,
            p99_oversleep_ms=p99_ms,
            p50_oversleep_ms=p50_ms,
            steal_pct=_compute_steal_pct(start_ticks, end_ticks),
            start_cpu_ticks=start_ticks,
            end_cpu_ticks=end_ticks,
            stalled=stalled,
            top_stalls=[dict(offset_ns=off, oversleep_ms=round(ov / 1e6, 4)) for ov, off in top_stalls],
        )
        try:
            with open(self.path, "x") as stream:
                json.dump(self.result, stream, indent=2, sort_keys=True)
        except Exception as error:
            self.error = str(error)

    def start(self):
        self.thread.start()

    def halt(self):
        self.stop_event.set()
        self.thread.join(timeout=5.0)
