"""Figure 5. What a new IP and port cost neqo, with path MTU discovery on and off."""

from analysis.comparisons.sources import FIGURE_5
from analysis.comparisons.statistics import NS

from .style import ORANGE, PLAIN, TEAL, plt, save


def figure_5(data, out):
    (on_label, *on_pair), (off_label, *off_pair) = FIGURE_5
    on, off = ([float(v) / NS for v in data.paired(*pair).values()] for pair in (on_pair, off_pair))
    with plt.rc_context(PLAIN):
        fig, ax = plt.subplots(figsize=(3.35, 1.95), layout="constrained")
        y = range(5, 0, -1)
        ax.hlines(y, off, on, color="#bbc4ca", lw=1.2)
        ax.axvline(0, color="#49545a", lw=.8, ls="--")
        ax.scatter(off, y, marker="s", color=TEAL, s=21, label=off_label, zorder=3)
        ax.scatter(on, y, marker="o", color=ORANGE, s=25, label=on_label, zorder=3)
        ax.set(yticks=y, yticklabels=range(1, 6), ylabel="Round", ylim=(.4, 5.6), xticks=range(-4, 5, 2), xlim=(-5, 5),
               xlabel="Download time, IP + port change − route only (s)")
        ax.legend(loc="lower center", bbox_to_anchor=(.5, 1), ncol=2, handletextpad=.3, handlelength=1, frameon=False)
        ax.tick_params(axis="y", length=0)
        ax.spines.left.set_visible(False)
        save(fig, out, "figure-5")
