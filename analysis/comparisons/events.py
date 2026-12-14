"""Read what happened in each download: losses, window cuts, resets and address changes."""

from decimal import Decimal
import json
from pathlib import Path

from .statistics import ComparisonError


class Events:
    """The events of one download. Times are in ms since the scheduled switch."""

    def __init__(self, path, download):
        with open(path, encoding="utf-8") as f:
            self.events = json.load(f, parse_float=Decimal)["events"]
        self.run_id, self.round = download["run_id"], int(download["round"])

    def all(self, name, after_ms=0, before_ms=None):
        return [e for e in self.events if e["event"] == name and e["ms_since_switch"] > after_ms
                and (before_ms is None or e["ms_since_switch"] < before_ms)]

    def first(self, name, after_ms=0):
        found = self.all(name, after_ms)
        if not found:
            raise ComparisonError("%s has no %s after %s ms" % (self.run_id, name, after_ms))
        return found[0]

    def between(self, start, end):
        """Time in ms from the first event called `start` to the first called `end`."""
        return Decimal(self.first(end)["ms_since_switch"]) - Decimal(self.first(start)["ms_since_switch"])


def cut_size(cut):
    """The share of the window that a window_cut event took away."""
    return 1 - Decimal(cut["after_bytes"]) / cut["before_bytes"]


def all_sent_to(cut, *places):
    """Were all the lost packets behind a cut sent to one of these places?"""
    return bool(cut.get("sent_to")) and set(cut["sent_to"]) <= set(places)


def events(study, sender, route, change):
    """The events of one condition, in round order."""
    return sorted((Events(Path(study.folder) / "events" / (row["run_id"] + ".json"), row) for row in study.downloads
                   if (row["sender"], row["route"], row["change"]) == (sender, route, change)), key=lambda e: e.round)
