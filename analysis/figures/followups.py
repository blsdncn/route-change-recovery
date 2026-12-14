"""Figure 8. The 20 to 150 ms switch for every variant, beside the original implementation."""

from matplotlib.lines import Line2D
from matplotlib.patches import Patch, Rectangle

from analysis.comparisons.sources import CHANGES, FIGURE_8
from analysis.comparisons.statistics import NS, median

from .style import BAND, CHANGE_MARKS, PLAIN, plt, save

EDGE = "#929aa4"


def figure_8(data, out):
    with plt.rc_context(PLAIN):
        fig, ax = plt.subplots(figsize=(7, 3.1))
        fig.subplots_adjust(left=.077, right=.988, bottom=.235, top=.875)
        below = ax.get_xaxis_transform()
        x = 0
        for stack, columns in FIGURE_8:
            width = .8 if len(columns) == 1 else .8 * 2 / 3
            left = x
            for name, conditions in columns:
                times = {key: data.times(condition) for key, condition in conditions.items()}
                low, high = (float(median(times[path, "none"])) / NS for path in ("20", "150"))
                ax.add_patch(Rectangle((x, low), width, high - low, fc=BAND, ec=EDGE, lw=.6))
                middle = x + width / 2
                for j, (_, change) in enumerate(CHANGES):
                    color, marker = CHANGE_MARKS[change]
                    place, runs = middle + (j - 1) * width * .29, times["20-150", change]
                    ax.scatter([place] * 5, [v / NS for v in runs.values()], marker=marker, s=12, color=color, alpha=.38,
                               linewidths=0, zorder=3)
                    ax.scatter(place, float(median(runs)) / NS, marker=marker, s=40, color=color, edgecolors="white", lw=.7,
                               zorder=4)
                ax.text(middle, -.045, name, transform=below, ha="center", va="top", fontsize=7.5, linespacing=1.1)
                x += width + .055
            right = x - .055
            ax.plot([left, right], [-.2] * 2, transform=below, color=EDGE, lw=.6, clip_on=False)
            ax.text((left + right) / 2, -.225, stack, transform=below, ha="center", va="top", weight="bold", fontsize=8.5)
            x += .18
        ax.set(xlim=(-.065, right + .065), ylim=(16.45, 31), yticks=range(18, 31, 2), ylabel="Download time (s)", xticks=[])
        ax.spines["bottom"].set_visible(False)
        ax.grid(axis="y", color="#e5e7ea", lw=.55)
        ax.set_axisbelow(True)
        handles = [Patch(facecolor=BAND, edgecolor=EDGE, label="No switch (either path)")]
        handles += [Line2D([], [], color=CHANGE_MARKS[c][0], marker=CHANGE_MARKS[c][1], ls="none", ms=5, label=name)
                    for name, c in CHANGES]
        fig.legend(handles=handles, ncol=4, frameon=False, loc="upper center", fontsize=7.5, handlelength=1.1,
                   columnspacing=1.1, handletextpad=.5)
        save(fig, out, "figure-8")
