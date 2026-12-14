"""Compare a new run with the published measurements.

    python -m analysis.analyze runs/<folder>

Reads <folder>/measurements, which has the same files as data/, and writes plots to <folder>/figures.
It never changes data/. Two optional files add context:
- config.yaml with a `study` name, so that the same published study is used where possible.
- warnings.json, a list of {"run_id", "message", "paper_policy_excludes"} entries. Downloads with
  paper_policy_excludes true are marked.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

import yaml

from analysis.comparisons import statistics as st
from analysis.comparisons import windows
from analysis.comparisons.sources import CHANGES, MAIN, STUDY_FOLDERS
from analysis.figures.style import BAND, CHANGE_MARKS, DASHED, INK, ORANGE, PLAIN, plt, save
from analysis.figures.windows import FULL_KB, draw_windows

ROOT = Path(__file__).resolve().parents[1]
CHANGE_NAMES = {change: name for name, change in CHANGES}
# Senders the paper compares with each other. The first is the slower one after 20 to 150 ms with a new IP and port.
SENDER_PAIRS = (("quic-go-keep", "quic-go-reset"), ("neqo", "neqo-no-discovery"), ("picoquic-cubic", "picoquic-c4"),
                ("picoquic-cubic", "picoquic-updated-cubic"), ("picoquic-updated-c4", "picoquic-c4"))


def describe(condition):
    sender, route, change = condition
    before, _, after = route.partition("-")
    if not after:
        return "%s, %s ms, no switch" % (sender, before)
    return "%s, %s to %s ms, %s" % (sender, before, after, CHANGE_NAMES[change][0].lower() + CHANGE_NAMES[change][1:])


def read_run(folder):
    """Return the measurements, the study name and the warnings of one run folder."""
    measurements = folder / "measurements"
    if not (measurements / "downloads.csv").exists():
        raise SystemExit("%s has no measurements/downloads.csv. Give the folder of a finished run, such as runs/<folder>." % folder)
    config = folder / "config.yaml"
    settings = yaml.safe_load(config.read_text(encoding="utf-8")) if config.exists() else None
    name = settings.get("study") if isinstance(settings, dict) else None
    warnings = folder / "warnings.json"
    entries = json.loads(warnings.read_text(encoding="utf-8")) if warnings.exists() else None
    if entries is not None and (not isinstance(entries, list) or not all("run_id" in entry for entry in entries)):
        raise SystemExit("%s must be a list of entries with a run_id" % warnings)
    run = st.Study(measurements, "this run")
    if not run.downloads:
        raise SystemExit("%s has no accepted downloads" % measurements)
    return run, name, entries


class Published:
    """Finds the published study to compare with: the run's own study first, then the main study."""

    def __init__(self, root, preferred):
        names = sorted(STUDY_FOLDERS, key=lambda name: (name != preferred, name != MAIN))
        self.studies = [st.Study(root / STUDY_FOLDERS[name]) for name in names]

    def times(self, *conditions):
        """Times of these conditions from the first study that has them all, or None."""
        for study in self.studies:
            if all(condition in study.conditions() for condition in conditions):
                return [study.times(*condition) for condition in conditions]
        return None


def condition_lines(run, published, excluded):
    lines = ["| Condition | Rounds | Median (s) | Range (s) | Published median (s) | Published range (s) | Study |",
             "|---|---:|---:|---:|---:|---:|---|"]
    marked = Counter((row["sender"], row["route"], row["change"]) for row in run.downloads if row["run_id"] in excluded)
    for condition in run.conditions():
        times = run.times(*condition)
        found = published.times(condition)
        numbers = [len(times.rounds), st.seconds(st.median(times)), span(times)]
        numbers += [st.seconds(st.median(found[0])), span(found[0]), found[0].study] if found else ["-", "-", "none"]
        name = describe(condition) + (" (*%d)" % marked[condition] if marked[condition] else "")
        lines.append("| %s | %s |" % (name, " | ".join(map(str, numbers))))
    return lines


def span(times):
    low, high = st.seconds(min(times.values())), st.seconds(max(times.values()))
    return low if len(times.rounds) == 1 else "%s to %s" % (low, high)


def comparisons(conditions):
    """Pairs worth comparing, as (text, slower, baseline)."""
    present = set(conditions)
    for sender, route, change in conditions:
        before, _, after = route.partition("-")
        if change != "none":
            yield "%s, %s to %s ms: %s against route only" % (sender, before, after, CHANGE_NAMES[change].replace("New", "new")), (
                sender, route, change), (sender, route, "none")
        elif after:
            yield "%s, %s to %s ms: route only against the %s ms path" % (sender, before, after, after), (
                sender, route, "none"), (sender, after, "none")
        for a, b in SENDER_PAIRS:
            if sender == a and (b, route, change) in present:
                yield "%s against %s" % (describe((a, route, change)), b), (a, route, change), (b, route, change)


def difference_lines(run, published):
    rows = []
    for text, a, b in comparisons(run.conditions()):
        if b not in run.conditions():
            continue
        x, y = st.shared_rounds(run.times(*a), run.times(*b))
        if not x.rounds:
            rows.append("| %s | 0 | - | - | - | - |" % text)
            continue
        new = st.paired(x, y)
        found = published.times(a, b)
        old = st.paired(*found) if found else None
        rows.append("| %s | %d | %s | %s | %s | %s |" % (
            text, len(new.rounds), signed(st.median(new)), agreement(new), signed(st.median(old)) if old else "-",
            agreement(old) if old else "-"))
    if not rows:
        return ["No pair of conditions here can be compared within a round."]
    return ["| Comparison | Rounds | Median difference (s) | Rounds longer | Published (s) | Published rounds longer |",
            "|---|---:|---:|---:|---:|---:|", *rows]


def signed(value):
    """A difference in seconds, to the millisecond when it is small."""
    return "%+.*f" % ((3, st.rounded(value / st.NS, "0.001")) if abs(value) < st.NS // 10 else (2, st.rounded(value / st.NS)))


def agreement(differences):
    return "%d of %d" % (sum(v > 0 for v in differences.values()), len(differences.rounds))


def draw_finish_times(run, published, excluded, out):
    """New runs as dots over the published range and median."""
    conditions = run.conditions()
    excluded_rounds = {(r["sender"], r["route"], r["change"], int(r["round"])) for r in run.downloads if r["run_id"] in excluded}
    with plt.rc_context(PLAIN):
        fig, ax = plt.subplots(figsize=(7, 1.1 + .24 * len(conditions)), layout="constrained")
        ax.use_sticky_edges = False  # Keep a margin beside the bars
        for y, condition in enumerate(conditions):
            found = published.times(condition)
            if found:
                values = [v / st.NS for v in found[0].values()]
                ax.barh(y, max(values) - min(values), left=min(values), height=.62, color=BAND, edgecolor="#a0a6ad", lw=.6,
                        label="Published range")
                ax.plot([float(st.median(found[0])) / st.NS] * 2, [y - .31, y + .31], color=INK, lw=1.2, label="Published median")
            for number, value in run.times(*condition).rounds.items():
                marked = (*condition, number) in excluded_rounds
                ax.plot(value / st.NS, y, "o", ms=4.5, color=ORANGE, mfc="white" if marked else ORANGE, zorder=3,
                        label="This run, paper policy would exclude" if marked else "This run")
        ax.set(yticks=range(len(conditions)), yticklabels=[describe(c) for c in conditions], ylim=(len(conditions) - .4, -.6),
               xlabel="Download time (s)")
        ax.tick_params(axis="y", length=0)
        ax.grid(axis="x", color="#e5e7ea", lw=.55)
        ax.set_axisbelow(True)
        handles = dict(zip(*reversed(ax.get_legend_handles_labels())))
        fig.legend(handles.values(), handles.keys(), loc="outside upper center", ncol=len(handles), frameon=False)
        save(fig, out, "finish-times")


def draw_sender_windows(run, out):
    """One file per sender with one panel per route. Returns the file names."""
    traces = {c: windows.traces(run, *c) for c in run.conditions()}
    traces = {c: runs for c, runs in traces.items() if runs}
    names = []
    for sender in dict.fromkeys(c[0] for c in traces):
        routes = list(dict.fromkeys(c[1] for c in traces if c[0] == sender))
        with plt.rc_context(PLAIN):
            fig, axes = plt.subplots(len(routes), 1, figsize=(6, .5 + 1.8 * len(routes)), sharex=True, squeeze=False,
                                     layout="constrained")
            for ax, route in zip(axes[:, 0], routes):
                for (who, where, change), runs in traces.items():
                    if (who, where) == (sender, route):
                        label = CHANGE_NAMES[change] if "-" in route else "No switch"
                        draw_windows([ax], runs, label, CHANGE_MARKS[change][0] if "-" in route else DASHED)
                path = route.split("-")[-1]
                if path == "150":
                    ax.axhline(FULL_KB, lw=.8, ls="--", color=DASHED, label="Fills the path: %d kB" % FULL_KB)
                ax.set(title="%s, %s ms" % (sender, route.replace("-", " to ")), ylabel="Window (kB)", ylim=(0, None))
                ax.legend(frameon=False, ncol=3, fontsize=7)
            axes[-1, 0].set(xlabel="Seconds since the scheduled switch", xlim=(0, None))
            names.append("windows-" + sender)
            save(fig, out, names[-1])
    return names


def analyze(folder, root=ROOT):
    """Print the comparison and write it with the plots. Returns the text."""
    folder = Path(folder)
    run, name, warnings = read_run(folder)
    published = Published(root / "data", name)
    excluded = {w["run_id"] for w in warnings or [] if w.get("paper_policy_excludes")}
    counts = [len(run.times(*condition).rounds) for condition in run.conditions()]
    lines = ["# New run beside the published results", "", "%d downloads in %d conditions, from %s" % (
        len(run.downloads), len(counts), folder), "", *condition_lines(run, published, excluded)]
    if excluded:
        shown = sorted(excluded & {row["run_id"] for row in run.downloads})
        lines += ["", "(*) The paper's timing rule would have excluded %d of these downloads: %s" % (len(shown), ", ".join(shown))]
    elif warnings is None:
        lines += ["", "This run has no warnings.json, so downloads that the paper's timing rule would exclude are not marked."]
    lines += ["", "Differences within each round. A minus sign means that the first one finished sooner:", "", *difference_lines(run, published)]
    if min(counts) < len(st.PAPER_ROUNDS):
        lines += ["", "Too few rounds for the paper's comparison. The paper uses five rounds per condition, and this run has %s." % (
            "1" if set(counts) == {1} else "%d to %d" % (min(counts), max(counts)) if min(counts) < max(counts) else counts[0]),
                  "Read the differences as single examples, not as a result."]
    lines += ["", "Another machine can give other times. Compare the direction and rough size, not the last digit."]

    out = folder / "figures"
    draw_finish_times(run, published, excluded, out)
    files = ["finish-times", *draw_sender_windows(run, out)]
    if len(files) == 1:
        lines += ["", "No window traces were found in measurements/windows, so only finish times are plotted."]
    text = "\n".join(lines) + "\n"
    (out / "comparison.md").write_text(text, encoding="utf-8")
    return text + "\nWrote %s as PDF and PNG, and comparison.md, to %s\n" % (", ".join(files), out)


def main(arguments=None):
    parser = argparse.ArgumentParser(prog="python -m analysis.analyze", description="Compare a new run with the published results.")
    parser.add_argument("folder", help="a run folder, such as runs/<folder>")
    folder = parser.parse_args(arguments).folder
    if not folder:
        parser.error("give a run folder, such as: make analyze RUN=runs/<folder>")
    try:
        print(analyze(folder), end="")
    except (st.ComparisonError, KeyError, ValueError) as problem:
        print("Could not analyze %s. %s" % (folder, problem), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
