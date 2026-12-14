"""Medians, paired differences and rounding. No other file computes them.

Two kinds of number must stay apart:
- A condition median is the middle of the times for one condition.
- A paired median is the middle of the differences within each round.

Times are integer nanoseconds. Nothing is rounded until a value is printed. Then it is
rounded once, to the nearest printed digit, with ties away from zero.
"""

import csv
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
import statistics

PAPER_ROUNDS = (1, 2, 3, 4, 5)
NS = 10**9


class ComparisonError(ValueError):
    """Two sets of downloads cannot be compared, or a condition is incomplete."""


@dataclass(frozen=True)
class Times:
    """One time or difference per round, in nanoseconds, from one study."""

    study: str
    condition: str
    rounds: dict

    def values(self):
        return [self.rounds[r] for r in sorted(self.rounds)]


class Study:
    """The downloads of one measurement folder."""

    def __init__(self, folder, name=None):
        self.folder = Path(folder)
        self.name = name or self.folder.name
        with open(self.folder / "downloads.csv", newline="", encoding="utf-8") as f:
            self.downloads = list(csv.DictReader(f))
        self._times = {}
        for row in self.downloads:
            condition = row["sender"], row["route"], row["change"]
            rounds = self._times.setdefault(condition, {})
            number = int(row["round"])
            if number in rounds:
                raise ComparisonError("%s has two downloads for round %d of %s" % (self.name, number, " ".join(condition)))
            rounds[number] = nanoseconds(row["finish_s"])

    def conditions(self):
        return list(self._times)

    def times(self, sender, route, change):
        condition = sender, route, change
        if condition not in self._times:
            raise ComparisonError("%s has no downloads for %s" % (self.name, " ".join(condition)))
        return Times(self.name, " ".join(condition), self._times[condition])

    def attempts(self):
        with open(self.folder / "attempts.csv", newline="", encoding="utf-8") as f:
            return list(csv.DictReader(f))


def nanoseconds(text):
    """Seconds as printed in the data files, such as 19.384421830, to an exact integer."""
    value = Decimal(text) * NS
    if value != value.to_integral_value():
        raise ComparisonError("Expected at most 9 decimals in %s" % text)
    return int(value)


def require_paper_rounds(times):
    """The paper's comparisons need all five rounds."""
    if tuple(sorted(times.rounds)) != PAPER_ROUNDS:
        raise ComparisonError("%s: %s has rounds %s, and the paper uses rounds 1 to 5" % (
            times.study, times.condition, ", ".join(map(str, sorted(times.rounds)))))
    return times


def median(times):
    """Median of Times, or of any plain list of exact numbers."""
    values = times.values() if isinstance(times, Times) else list(times)
    return statistics.median([Decimal(v) for v in values])


def _check_pair(a, b):
    if a.study != b.study:
        raise ComparisonError("A round belongs to one study. Cannot pair %s (%s) with %s (%s)" % (
            a.condition, a.study, b.condition, b.study))
    if a.rounds.keys() != b.rounds.keys():
        raise ComparisonError("%s: %s has rounds %s but %s has rounds %s" % (
            a.study, a.condition, sorted(a.rounds), b.condition, sorted(b.rounds)))


def paired(a, b):
    """a minus b within each round."""
    _check_pair(a, b)
    return Times(a.study, "%s minus %s" % (a.condition, b.condition), {r: a.rounds[r] - b.rounds[r] for r in a.rounds})


def shared_rounds(a, b):
    """Both conditions with only the rounds they have in common. For unfinished new runs only."""
    both = a.rounds.keys() & b.rounds.keys()
    return tuple(Times(t.study, t.condition, {r: t.rounds[r] for r in both}) for t in (a, b))


def slower(a, b):
    """The longer of two control times in each round."""
    _check_pair(a, b)
    return Times(a.study, "slower of %s and %s" % (a.condition, b.condition),
                 {r: max(a.rounds[r], b.rounds[r]) for r in a.rounds})


def rounded(value, step="0.01"):
    """Round once, to a multiple of a power of ten such as 0.01, 1 or 1E1."""
    return Decimal(value).quantize(Decimal(step), rounding=ROUND_HALF_UP)


def seconds(value_ns, places=2):
    """Nanoseconds as printed seconds."""
    return str(rounded(Decimal(value_ns) / NS, Decimal(1).scaleb(-places)))
