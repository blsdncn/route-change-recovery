"""Figures 2 and 3. Download times in the main study."""

from decimal import Decimal
from math import ceil, floor

from matplotlib.lines import Line2D
from matplotlib.patches import Rectangle

from analysis.comparisons import statistics as st
from analysis.comparisons.sources import CHANGES, FIGURE_2_ROUTES, FIGURE_3_ROUTE, MAIN, MAIN_SENDERS, Condition

from .style import BAND, CHANGE_MARKS, GRID, INK, MUTED, SOFT, plt, save

BAND_EDGE = "#a0a6ad"


def excess_label(data, condition):
    """The extra seconds over the slower control, or None when the median is not above both."""
    top = max(st.median(control) for control in data.controls(condition))
    if st.median(data.times(condition)) <= top:
        return None
    extra = st.median(data.extra(condition)) / st.NS
    if abs(extra) < Decimal("0.005"):
        return "≈0"
    places = 2 if abs(extra) < Decimal("0.1") else 1
    return "%+.*f" % (places, st.rounded(extra, Decimal(1).scaleb(-places)))


def _seconds(value):
    return float(value) / st.NS


def figure_2(data, out):
    """Medians of every route and change, beside the band between the two controls."""
    shown = [float(row["finish_s"]) for row in data.paper_downloads(MAIN)]
    low, high = min(shown), max(shown)
    limits = max(0, floor(low) - 1), high + max(1, (high - low) * .20)
    step = max(1, ceil((limits[1] - limits[0]) / 2.5))
    with plt.rc_context(SOFT):
        fig, axes = plt.subplots(len(MAIN_SENDERS), len(FIGURE_2_ROUTES), sharey=True, figsize=(7, 3.85))
        fig.subplots_adjust(left=.17, right=.977, top=.83, bottom=.16, wspace=.09, hspace=.25)
        fig.text(.035, .965, "Download time with a path switch vs. without", va="top", fontsize=12, weight="bold")
        fig.legend(handles=[
            Rectangle((0, 0), 1, 1, facecolor=BAND, edgecolor=BAND_EDGE, label="No switch (start path or new path)"),
            Line2D([], [], marker="o", color=INK, linestyle="none", label="Repeats agree"),
            Line2D([], [], marker="o", color=INK, markerfacecolor="white", linestyle="none", label="Repeats split"),
        ], loc="upper left", bbox_to_anchor=(.035, .91), ncol=3, fontsize=7, frameon=False, borderaxespad=0,
            handlelength=1.3, columnspacing=1.2)
        fig.text(.035, .475, "Download time (s)", rotation=90, va="center", ha="center", fontsize=7)
        fig.text(.5, .035, "Change at the switch", ha="center", fontsize=7, color=MUTED)
        axes[0, 0].set_yticks(range(ceil(limits[0]), floor(limits[1]) + 1, step))
        for i, (name, sender) in enumerate(MAIN_SENDERS):
            row = axes[i]
            box = row[0].get_position()
            fig.text(.06, (box.y0 + box.y1) / 2, name, va="center", fontsize=7, weight="bold")
            for ax, route in zip(row, FIGURE_2_ROUTES):
                if i == 0:
                    ax.set_title("%s → %s ms" % tuple(route.split("-")), fontsize=7, pad=4)
                _draw_cell(ax, data, sender, route, limits, first=ax is row[0], last=i == len(MAIN_SENDERS) - 1)
        save(fig, out, "figure-2")


def _draw_cell(ax, data, sender, route, limits, first, last):
    ax.set(xlim=(-.55, 2.55), ylim=limits, xticks=range(len(CHANGES)))
    ax.set_xticklabels(["Route\nonly", "New\nport", "New IP\n+ port"], fontsize=7 * .85, linespacing=.95)
    ax.tick_params(axis="x", bottom=False, labelbottom=last, pad=2)
    ax.tick_params(axis="y", left=first, labelsize=7, pad=1)
    ax.spines.left.set_visible(first)
    ax.spines.bottom.set_color(BAND_EDGE)
    ax.set_axisbelow(True)
    ax.grid(axis="y", color=GRID, linewidth=.6)
    conditions = [Condition(MAIN, sender, route, change) for _, change in CHANGES]
    bottom, top = sorted(_seconds(st.median(control)) for control in data.controls(conditions[0]))
    ax.axhspan(bottom, top, facecolor=BAND, edgecolor=BAND_EDGE, linewidth=.6)
    for x, condition in enumerate(conditions):
        dot = _seconds(st.median(data.times(condition)))
        longer = [v > 0 for v in data.extra(condition).values()]
        ax.plot(x, dot, "o", markersize=4, markeredgewidth=.65, markeredgecolor=INK,
                markerfacecolor="white" if len(set(longer)) > 1 else INK)
        label = excess_label(data, condition)
        if label:
            ax.annotate(label, (x, dot), xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontsize=7)


# Notes in Figure 3: which changes they point at, the text, and where the box sits in the axes.
FIGURE_3_NOTES = {
    "tcp": ((("none",), "Same connection:\nkeeps its window + RTT", (.08568, .38948)),
            (("port", "ip-port"), "Breaks and reconnects.\nNew connection: 10-packet window,\nRTT from its handshake",
             (.12608, .80246))),
    "quic-go": ((("none",), "Keeps its\nwindow + RTT", (.38535, .69958)),
                (("port", "ip-port"), "Resets: 32-packet window,\n100 ms RTT guess", (.40375, .35166))),
    "neqo": ((("none",), "Keeps its\nwindow + RTT", (.5675, .3959)),
             (("port", "ip-port"), "Resets: 10-packet window,\nRTT seeded from old path", (.65375, .88866))),
    "picoquic-c4": ((("none", "port", "ip-port"),
                     "Never resets: keeps window + RTT,\nwhich adapt as new ACKs arrive", (.875, .36344)),),
}


def figure_3(data, out):
    """The five runs of each change for the 20 to 150 ms switch."""
    with plt.rc_context(SOFT):
        fig, ax = plt.subplots(figsize=(7, 3.6))
        fig.subplots_adjust(left=.075, right=.985, top=.8, bottom=.1)
        fig.text(.03, .955, "%s → %s ms: how each stack reacts to an address change" % tuple(FIGURE_3_ROUTE.split("-")),
                 fontsize=7.2 * 1.65, weight="bold", va="top")
        low, high = [], []
        for i, (_, sender) in enumerate(MAIN_SENDERS):
            controls = data.controls(Condition(MAIN, sender, FIGURE_3_ROUTE, "none"))
            bottom, top = sorted(_seconds(st.median(control)) for control in controls)
            ax.add_patch(Rectangle((i - .4, bottom), .8, top - bottom, facecolor=BAND, edgecolor=BAND_EDGE, lw=.6))
            medians = {}
            for j, (_, change) in enumerate(CHANGES):
                color, marker = CHANGE_MARKS[change]
                times = data.times(Condition(MAIN, sender, FIGURE_3_ROUTE, change))
                x, values = i + (j - 1) * .23, [_seconds(v) for v in times.values()]
                medians[change] = x, _seconds(st.median(times))
                ax.scatter([x] * len(values), values, s=9, marker=marker, color=color, alpha=.35, linewidths=0)
                ax.scatter(*medians[change], s=36, marker=marker, color=color, edgecolors="white", linewidths=.8, zorder=6)
                low.append(min(bottom, *values))
                high.append(max(top, *values))
            for changes, text, position in FIGURE_3_NOTES[sender]:
                note = ax.text(*position, text, transform=ax.transAxes, ha="center", va="center", fontsize=7.2 * .8,
                               linespacing=1.15, zorder=5,
                               bbox=dict(boxstyle="round,pad=.35", facecolor="white", edgecolor="#b8bec5", lw=.7))
                for change in changes:
                    ax.annotate("", medians[change], xytext=position, textcoords=ax.transAxes, zorder=4,
                                arrowprops=dict(arrowstyle="-", color="#8a9199", lw=.7, patchA=note.get_bbox_patch(),
                                                shrinkA=0, shrinkB=3.3))
        low, high = min(low), max(high)
        ax.set(xlim=(-.5, len(MAIN_SENDERS) - .5), xticks=range(len(MAIN_SENDERS)),
               ylim=(max(0, low - .5), high + max(1, (high - low) * .25)))
        ax.set_xticklabels([name + ("\n(original build)" if name == "picoquic" else "") for name, _ in MAIN_SENDERS],
                           fontsize=7.2 * 1.1, weight="bold")
        ax.tick_params(axis="x", length=0, pad=6)
        ax.tick_params(axis="y", labelsize=7.2)
        ax.set_ylabel("Download time (s)", fontsize=7.2)
        ax.spines.bottom.set_visible(False)
        ax.grid(axis="y", color=GRID, lw=.6)
        ax.set_axisbelow(True)
        handles = [Rectangle((0, 0), 1, 1, facecolor=BAND, edgecolor=BAND_EDGE, label="No switch (start or new path)")]
        handles += [Line2D([], [], color=CHANGE_MARKS[change][0], marker=CHANGE_MARKS[change][1], ls="none", ms=4.8,
                           label=name) for name, change in CHANGES]
        fig.legend(handles=handles, loc="upper left", bbox_to_anchor=(.03, .885), ncol=4, frameon=False, fontsize=7.2,
                   handlelength=1.2, columnspacing=1.4)
        save(fig, out, "figure-3")
