"""Read congestion window traces and measure them.

The files keep the last sample in each 10 ms, counted from the scheduled switch. A crossing
is therefore known to lie between the start of its 10 ms and the sample itself.
"""

import csv
from decimal import Decimal
from pathlib import Path

from .statistics import ComparisonError, nanoseconds

STEP_MS = 10


class Trace:
    def __init__(self, path, download):
        with open(path, newline="", encoding="utf-8") as f:
            rows = [(Decimal(r["ms_since_switch"]), int(r["cwnd_bytes"])) for r in csv.DictReader(f)]
        if not rows or rows != sorted(rows, key=lambda r: r[0]):
            raise ComparisonError("%s is empty or out of order" % path)
        self.run_id, self.round = download["run_id"], int(download["round"])
        self.samples = rows
        # Time from the switch to the end of the download.
        self.recovery_ns = nanoseconds(download["finish_s"]) - nanoseconds(download["switch_s"])

    def after(self, start_ms=0, end_ms=None):
        return [(t, w) for t, w in self.samples if t >= start_ms and (end_ms is None or t <= end_ms)]

    def reaches(self, size):
        """Earliest and latest time, in ms, that fit the first sample at or above a size. None if it never gets there."""
        for t, window in self.after():
            if window >= size:
                return t // STEP_MS * STEP_MS, t
        return None

    def largest_cut(self, start_ms, end_ms):
        """Window before and after the largest drop between two samples in an interval."""
        samples = self.after(start_ms, end_ms)
        return max(zip(samples, samples[1:]), key=lambda pair: pair[0][1] - pair[1][1])


def traces(study, sender, route, change):
    """Every recorded trace of one condition, in round order."""
    found = []
    for row in study.downloads:
        path = Path(study.folder) / "windows" / (row["run_id"] + ".csv")
        if (row["sender"], row["route"], row["change"]) == (sender, route, change) and path.exists():
            found.append(Trace(path, row))
    return sorted(found, key=lambda t: t.round)


def middle(runs):
    """The run with the median time from switch to finish. The figures draw it in bold."""
    return sorted(runs, key=lambda t: t.recovery_ns)[len(runs) // 2]
