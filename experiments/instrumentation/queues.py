"""Queue counters from `tc -s qdisc show`, read once or sampled in the background. Python 3.6 compatible."""

import json
import re
import subprocess
import threading
import time

from experiments.testbed.common import AttemptFailure

TC_FORMAT_VERSION = 2


def _run(argv):
    return subprocess.check_output(argv, stderr=subprocess.PIPE, universal_newlines=True)


def parse_tc_qdisc_text(dev, text):
    """Parse one interface's text snapshot; never add parent and child counters."""
    from decimal import Decimal, ROUND_HALF_UP

    sent_fields = ("sent_bytes", "sent_pkts", "dropped", "overlimits", "requeues")
    backlog_fields = ("backlog_bytes", "backlog_pkts")
    fields = sent_fields + backlog_fields
    stats = dict.fromkeys(fields)
    stats.update(dev=dev, qdiscs=[], issues=[], summary_scope=None)
    if text is None or not text.strip():
        stats["status"] = "missing"
        return stats

    header = re.compile(r"qdisc\s+(\S+)\s+([0-9a-fA-F]*:[0-9a-fA-F]*)\s+"
                        r"(?:(root)\b|parent\s+([0-9a-fA-F]*:[0-9a-fA-F]*)(?=\s|$))")
    sent = re.compile(r"Sent\s+(\d+)\s+bytes\s+(\d+)\s+pkts?\s*"
                      r"\(\s*dropped\s+(\d+)\s*,\s*overlimits\s+(\d+)\s+requeues\s+(\d+)\s*\)")
    backlog = re.compile(r"backlog\s+(\d+(?:\.\d+)?)\s*([KMGT]?b)\s+(\d+)\s*p(?=\s|$)", re.I)
    scale = {unit: 1024 ** i for i, unit in enumerate(("b", "kb", "mb", "gb", "tb"))}
    current = None
    seen = set()
    stats_seen = set()
    malformed = False
    for raw in text.splitlines():
        line = raw.strip()
        if line == "qdisc" or line.startswith(("qdisc ", "qdisc\t")):
            match = header.match(line)
            current = None
            stats_seen = set()
            if not match:
                stats["issues"].append("malformed qdisc header")
                malformed = True
                continue
            kind, handle, root, parent = match.groups()
            identity = (kind, handle.lower(), bool(root), parent.lower() if parent else None)
            if identity in seen:
                stats["issues"].append("duplicate qdisc identity: %s %s" % (kind, handle))
                malformed = True
            seen.add(identity)
            current = dict.fromkeys(fields)
            current.update(kind=kind, handle=identity[1], root=identity[2], parent=identity[3])
            stats["qdiscs"].append(current)
        elif line.startswith(("Sent", "backlog")):
            is_sent = line.startswith("Sent")
            label = "Sent" if is_sent else "backlog"
            match = (sent if is_sent else backlog).match(line)
            keys = sent_fields if is_sent else backlog_fields
            if current is None or not match or label in stats_seen:
                stats["issues"].append("missing header, malformed or duplicate %s line" % label)
                if current is not None:
                    current.update(dict.fromkeys(keys))
                    stats_seen.add(label)
                malformed = True
                continue
            stats_seen.add(label)
            if is_sent:
                current.update(zip(keys, map(int, match.groups())))
            else:
                size, unit, packets = match.groups()
                # iproute2 can print scaled/rounded queue bytes, not exact bytes.
                size = Decimal(size) * scale[unit.lower()]
                current.update(backlog_bytes=int(size.to_integral_value(rounding=ROUND_HALF_UP)),
                               backlog_pkts=int(packets))

    roots = [q for q in stats["qdiscs"] if q["root"] and q["kind"] not in ("ingress", "clsact")]
    if len(roots) != 1:
        stats["issues"].append("expected one egress root; found %d" % len(roots))
    if not stats["qdiscs"] or malformed or len(roots) > 1:
        stats["status"] = "malformed"
    else:
        if roots:
            stats.update((key, roots[0][key]) for key in fields)
            stats["summary_scope"] = "egress_root_qdisc"
        for qdisc in stats["qdiscs"]:
            if any(qdisc[key] is None for key in fields):
                stats["issues"].append("incomplete stats for %s %s" % (qdisc["kind"], qdisc["handle"]))
        stats["status"] = "partial" if stats["issues"] else "ok"
    return stats


def parse_tc_qdisc_dev(dev):
    """Sample one device; represent failed collection as missing, not zero."""
    try:
        out = _run(["tc", "-s", "qdisc", "show", "dev", dev])
    except (OSError, subprocess.SubprocessError):
        stats = parse_tc_qdisc_text(dev, None)
        stats["issues"].append("tc command failed")
        return stats
    return parse_tc_qdisc_text(dev, out)


class TcSampler(object):
    """Writes one row of counters for every shaped port, every 50 ms."""

    def __init__(self, path, snapshot, interval_s=0.05):
        self.path, self.snapshot, self.interval_s = path, snapshot, interval_s
        self.rows, self.error = 0, None
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run)
        self.thread.daemon = True

    def _run(self):
        try:
            with open(self.path, "x") as stream:
                while not self.stop_event.is_set():
                    row = {"tc_samples_format_version": TC_FORMAT_VERSION, "t_epoch": time.time(),
                           "devs": self.snapshot()}
                    stream.write(json.dumps(row, sort_keys=True) + "\n")
                    stream.flush()
                    self.rows += 1
                    self.stop_event.wait(self.interval_s)
        except Exception as error:  # surfaced as capture_loss by stop()
            self.error = str(error)

    def start(self):
        self.thread.start()

    def halt(self):
        self.stop_event.set()
        self.thread.join(timeout=5.0)

    def check(self):
        if self.thread.is_alive() or self.error or not self.rows:
            raise AttemptFailure("capture_loss", "tc sampler failed (rows=%d): %s" % (self.rows, self.error))
