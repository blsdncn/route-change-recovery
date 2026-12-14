"""Recompute the numbers the paper states in its text, and compare printed values."""

from decimal import Decimal
import re

from . import statistics as st
from . import windows
from .events import all_sent_to, cut_size, events
from .sources import STUDY_FOLDERS

FULL_WINDOW = 375_000  # bytes in flight that fill the 150 ms path at 20 Mbit/s


class Data:
    """The published studies, read once. Paper results always need five rounds."""

    def __init__(self, root):
        self.root = root
        self._studies = {}

    def study(self, name):
        if name not in self._studies:
            self._studies[name] = st.Study(self.root / STUDY_FOLDERS[name])
        return self._studies[name]

    def times(self, condition):
        study, *rest = condition
        return st.require_paper_rounds(self.study(study).times(*rest))

    def paper_downloads(self, name):
        return [row for row in self.study(name).downloads if row["in_paper"] == "yes"]

    def paper_attempts(self, name):
        rows = {row["run_id"]: row for row in self.paper_downloads(name)}
        return [(attempt, rows[attempt["run_id"]]) for attempt in self.study(name).attempts() if attempt["run_id"] in rows]

    def paired(self, a, b):
        return st.paired(self.times(a), self.times(b))

    def controls(self, condition):
        """Times on the path before and the path after the switch, for the same sender."""
        return [self.times(condition._replace(route=path, change="none")) for path in condition.route.split("-")]

    def extra(self, condition):
        """Time beyond the slower control, within each round."""
        return st.paired(self.times(condition), st.slower(*self.controls(condition)))

    def traces(self, condition):
        study, *rest = condition
        runs = windows.traces(self.study(study), *rest)
        if tuple(run.round for run in runs) != st.PAPER_ROUNDS:
            raise st.ComparisonError("Expected one window trace per round for %s" % condition)
        return runs

    def events(self, *conditions):
        """Events of every download in these conditions, round by round."""
        found = []
        for study, *rest in conditions:
            runs = events(self.study(study), *rest)
            if tuple(run.round for run in runs) != st.PAPER_ROUNDS:
                raise st.ComparisonError("Expected one events file per round for %s %s" % (study, " ".join(rest)))
            found += runs
        return found


def _count(values):
    values = list(values)
    return "%d of %d" % (sum(values), len(values))


def _reach(data, condition, pick):
    """Earliest and latest crossing time, in ns, that fit the 10 ms samples."""
    crossings = [run.reaches(FULL_WINDOW) for run in data.traces(condition)]
    if None in crossings:
        raise st.ComparisonError("A run of %s never reached 375 kB" % condition)
    return tuple(pick([c[side] for c in crossings]) * 10**6 for side in (0, 1))


def _cuts(run, options):
    """Reductions of more than a fifth between samples in an interval, first to last."""
    samples = run.after(options["after_ms"], options["before_ms"])
    return [(before, after) for (_, before), (_, after) in zip(samples, samples[1:]) if after < before * Decimal("0.8")]


def _cut_windows(data, condition, options, last):
    found = []
    for run in data.traces(condition):
        cuts = _cuts(run, options)
        if len(cuts) != options["cuts"]:
            raise st.ComparisonError("%s has %d window cuts, expected %d" % (run.run_id, len(cuts), options["cuts"]))
        found.append(cuts[-1][1] if last else cuts[0][0])
    return st.median(found)


def _cut_sizes(data, condition, options):
    sizes = []
    for run in data.traces(condition):
        (_, before), (_, after) = run.largest_cut(options["after_ms"], options["before_ms"])
        sizes.append(1 - Decimal(after) / before)
    return sizes


def _switch_rounds(data, name):
    for number in st.PAPER_ROUNDS:
        times = {Decimal(row["switch_s"]) for row in data.paper_downloads(name) if int(row["round"]) == number}
        yield len(times) == 1 and 6 <= min(times) <= 9


def _second_tries(data, name):
    retried = {a["run_id"] for a, _ in data.paper_attempts(name) if a["accepted"] == "no"}
    return _count(a["attempt"] == "2" for a, _ in data.paper_attempts(name) if a["accepted"] == "yes" and a["run_id"] in retried)


def _rejected_of(data, name, options):
    senders = options.get("sender", ())
    senders = (senders,) if isinstance(senders, str) else senders
    return _count(a["accepted"] == "no" for a, row in data.paper_attempts(name)
                  if (not senders or row["sender"] in senders) and row["change"] == options.get("change", row["change"]))


def _after_loss(data, condition):
    """Windows after the first cut, which follows the losses at the old port."""
    return [run.first("window_cut")["after_bytes"] for run in data.events(condition)]


def _cut_before_adopting(run):
    """Did the sender lose 30% to packets sent to the old address, before it sent data to the new one?"""
    cut = run.first("window_cut")
    return (st.rounded(cut_size(cut)) == Decimal("0.30") and all_sent_to(cut, "old_address")
            and cut["ms_since_switch"] < run.first("first_data_to_new_address")["ms_since_switch"])


def _early_cuts(data, conditions, options):
    """Cuts in an interval, as (cut, run) pairs."""
    return [cut for run in data.events(*conditions) for cut in run.all("window_cut", options["after_ms"], options["before_ms"])]


def _probe_sizes(data, conditions):
    sizes = {e["probe_bytes"] for run in data.events(*conditions) for e in run.all("oversized_probe_dropped")}
    if len(sizes) != 1:
        raise st.ComparisonError("Expected one probe size, found %s" % sorted(sizes))
    return sizes.pop()


def _tcp_first_cuts(data, condition):
    """Window before the first cut on the new connection."""
    return [run.first("window_cut", run.first("tls_ready")["ms_since_switch"])["before_bytes"] for run in data.events(condition)]


def _conditions_per_sender(data, name):
    counts = {}
    for row in data.paper_downloads(name):
        counts.setdefault(row["sender"], set()).add((row["route"], row["change"]))
    sizes = {len(v) for v in counts.values()}
    if len(sizes) != 1:
        raise st.ComparisonError("Senders in %s have different numbers of conditions" % name)
    return sizes.pop()


# Each method takes (data, conditions, options) and returns nanoseconds, bytes, a count, a
# fraction or "x of y" text. A pair is the earliest and latest value that fit the samples.
TIME_METHODS = {
    "median": lambda d, c, o: st.median(d.times(*c)),
    "lowest median": lambda d, c, o: min(st.median(d.times(x)) for x in c),
    "highest median": lambda d, c, o: max(st.median(d.times(x)) for x in c),
    "paired median": lambda d, c, o: st.median(d.paired(*c)),
    "paired minimum": lambda d, c, o: min(d.paired(*c).values()),
    "paired maximum": lambda d, c, o: max(d.paired(*c).values()),
    "paired rounds": lambda d, c, o: _count(v > 0 for v in d.paired(*c).values()),
    "smallest paired median": lambda d, c, o: min(st.median(d.paired(*pair)) for pair in c),
    "positive paired medians": lambda d, c, o: _count(st.median(d.paired(*pair)) > 0 for pair in c),
    "extra median": lambda d, c, o: st.median(d.extra(*c)),
    "extra minimum": lambda d, c, o: min(d.extra(*c).values()),
    "extra maximum": lambda d, c, o: max(d.extra(*c).values()),
    "extra rounds": lambda d, c, o: _count(v > 0 for v in d.extra(*c).values()),
    "largest extra median": lambda d, c, o: max(abs(st.median(d.extra(x))) for x in c),
    "rounds between controls": lambda d, c, o: _count(
        min(a, b) < t < max(a, b) for t, a, b in zip(d.times(*c).values(), *(x.values() for x in d.controls(*c)))),
    "medians below slower control": lambda d, c, o: _count(
        st.median(d.times(x)) < max(st.median(t) for t in d.controls(x)) for x in c),
    "largest gap between medians": lambda d, c, o: max(abs(st.median(d.times(a)) - st.median(d.times(b))) for a, b in c),
}
WINDOW_METHODS = {
    "smallest window": lambda d, c, o: st.median([min(w for _, w in run.after()) for run in d.traces(*c)]),
    "time to 375 kB": lambda d, c, o: _reach(d, *c, st.median),
    "slowest time to 375 kB": lambda d, c, o: _reach(d, *c, max),
    "runs reaching 375 kB": lambda d, c, o: _count(run.reaches(FULL_WINDOW) is not None for run in d.traces(*c)),
    "runs with cuts": lambda d, c, o: _count(len(_cuts(run, o)) == o["cuts"] for run in d.traces(*c)),
    "window before cuts": lambda d, c, o: _cut_windows(d, *c, o, last=False),
    "window after cuts": lambda d, c, o: _cut_windows(d, *c, o, last=True),
    "size of cut": lambda d, c, o: st.median(_cut_sizes(d, *c, o)),
    "runs with cut size": lambda d, c, o: _count(Decimal(o["low"]) <= size <= Decimal(o["high"]) for size in _cut_sizes(d, *c, o)),
}
OTHER_METHODS = {
    "window after first cut": lambda d, c, o: st.median(_after_loss(d, *c)),
    "difference after first cut": lambda d, c, o: st.median(_after_loss(d, c[0])) - st.median(_after_loss(d, c[1])),
    "windows at 375 kB after first cut": lambda d, c, o: _count(w >= FULL_WINDOW for w in _after_loss(d, *c)),
    "cut by 30% before new address": lambda d, c, o: _count(map(_cut_before_adopting, d.events(*c))),
    "probe size": lambda d, c, o: _probe_sizes(d, c),
    "cuts from unsent packets": lambda d, c, o: _count(
        all_sent_to(cut, "never_left_the_server") for cut in _early_cuts(d, c, o)),
    "cuts from old address": lambda d, c, o: _count(all_sent_to(cut, "old_address") for cut in _early_cuts(d, c, o)),
    "size of logged cuts": lambda d, c, o: st.median([cut_size(cut) for cut in _early_cuts(d, c, o)]),
    "first cut time": lambda d, c, o: st.median([run.first("window_cut")["ms_since_switch"] * 10**6 for run in d.events(*c)]),
    "reset before validation": lambda d, c, o: st.median([
        run.between("window_reset", "path_confirmed") * 10**6 for run in d.events(*c)]),
    "shortest use of old port": lambda d, c, o: min(
        run.between("first_packet_from_new_address", "last_data_to_old_address") for run in d.events(*c)) * 10**6,
    "longest use of old port": lambda d, c, o: max(
        run.between("first_packet_from_new_address", "last_data_to_old_address") for run in d.events(*c)) * 10**6,
    "smallest TCP first cut": lambda d, c, o: min(_tcp_first_cuts(d, *c)),
    "largest TCP first cut": lambda d, c, o: max(_tcp_first_cuts(d, *c)),
    "downloads": lambda d, c, o: sum(len(d.paper_downloads(name)) for name in c),
    "conditions per sender": lambda d, c, o: _conditions_per_sender(d, *c),
    "rounds sharing a switch time": lambda d, c, o: _count(_switch_rounds(d, *c)),
    "attempts": lambda d, c, o: sum(len(d.paper_attempts(name)) for name in c),
    "rejected attempts": lambda d, c, o: sum(a["accepted"] == "no" for name in c for a, _ in d.paper_attempts(name)),
    "rejected of attempts": lambda d, c, o: _rejected_of(d, *c, o),
    "second tries": lambda d, c, o: _second_tries(d, *c),
    "studies": lambda d, c, o: sum(bool(d.paper_downloads(name)) for name in c),
}
METHODS = {**TIME_METHODS, **WINDOW_METHODS, **OTHER_METHODS}

UNITS = {"s": Decimal(10**9), "ms": Decimal(10**6), "kB": Decimal(1000), "%": Decimal("0.01"), "": Decimal(1)}


def check(number, data):
    """Return (matches, rounded value, unrounded value) for one KeyNumber."""
    value = METHODS[number.how](data, number.conditions, number.options)
    if isinstance(value, str):
        return value == number.printed, value, value
    limit, digits, unit = re.fullmatch(r"(< )?([\d.]+) ?(s|ms|kB|%)?", number.printed).groups()
    low, high = (Decimal(v) / UNITS[unit or ""] for v in (value if isinstance(value, tuple) else (value, value)))
    unit = "" if unit is None else unit if unit == "%" else " " + unit
    step = number.options.get("step", Decimal(1).scaleb(Decimal(digits).as_tuple().exponent))
    shown = [str(int(v) if v == v.to_integral_value() and "." not in digits else v) for v in (st.rounded(low, step), st.rounded(high, step))]
    exact = " to ".join("%.4f" % v if v % 1 else str(int(v)) for v in ((low,) if low == high else (low, high))) + unit
    if limit:
        return high < Decimal(digits), number.printed if high < Decimal(digits) else exact, exact
    matches = st.rounded(low, step) <= Decimal(digits) <= st.rounded(high, step)
    # When the 10 ms samples allow two roundings, show the one the paper prints if it is possible.
    text = digits if matches else shown[0] if shown[0] == shown[1] else " to ".join(shown)
    return matches, text + unit, exact
