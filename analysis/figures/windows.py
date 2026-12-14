"""Figures 4, 6 and 7. Congestion windows after the switch."""

from analysis.comparisons.sources import FIGURE_4, FIGURE_6, FIGURE_7
from analysis.comparisons.windows import middle

from .style import DASHED, GRAY, ORANGE, PLAIN, TEAL, plt, save

FULL_KB = 375  # 20 Mbit/s for 150 ms


def draw_windows(axes, runs, label, color, width=1.4):
    """One condition's runs. The bold line is the run with the median time from switch to finish."""
    bold = middle(runs)
    for run in runs:
        main = run is bold
        times = [float(t) / 1000 for t, _ in run.samples]
        sizes = [w / 1000 for _, w in run.samples]
        for ax in axes:
            ax.step(times, sizes, where="post", color=color, lw=width if main else .7, alpha=1 if main else .3,
                    label=label if main else None, zorder=3 if main else 2)
            ax.plot(times[-1], sizes[-1], "o", color=color, ms=3)


def figure_4(data, out):
    """quic-go for the 20 to 150 ms switch, with and without a new port."""
    with plt.rc_context(PLAIN):
        fig, ax = plt.subplots(figsize=(3.35, 1.95), layout="constrained")
        for (label, condition), color in zip(FIGURE_4, (ORANGE, TEAL)):
            draw_windows([ax], data.traces(condition), label, color, width=1.3)
        ax.axhline(FULL_KB, ls="--", color=DASHED, lw=.8)
        ax.text(21, FULL_KB + 20, "New path: %d kB" % FULL_KB, ha="right")
        ax.set(xlim=(0, 21.5), ylim=(0, 600), yticks=range(0, 601, 150), xlabel="Seconds since route change",
               ylabel="Congestion window (kB)")
        ax.legend(loc="upper right", ncol=2, frameon=False, handlelength=1.5)
        save(fig, out, "figure-4")


def figure_6(data, out):
    """neqo with path MTU discovery on and off. The left panel enlarges the first two seconds."""
    with plt.rc_context(PLAIN):
        fig, axes = plt.subplots(1, 2, figsize=(7, 2.16), sharey=True)
        fig.subplots_adjust(left=.08, right=.985, bottom=.2, top=.87, wspace=.1)
        for (label, condition), color in zip(FIGURE_6, (ORANGE, TEAL)):
            draw_windows(axes, data.traces(condition), label, color)
        for ax, end, ticks in zip(axes, (2, 20), ([0, .5, 1, 1.5, 2], range(0, 21, 5))):
            ax.axhline(FULL_KB, lw=.8, ls="--", color=DASHED, label="New path: %d kB" % FULL_KB)
            ax.set(xlim=(0, end), xticks=ticks, ylim=(0, 800), yticks=range(0, 801, 200), xlabel="Seconds since route change")
        axes[0].set_ylabel("Congestion window (kB)")
        fig.legend(*axes[0].get_legend_handles_labels(), loc="upper center", ncol=3, frameon=False)
        save(fig, out, "figure-6")


def figure_7(data, out):
    """picoquic with CUBIC, before and after the fix."""
    with plt.rc_context(PLAIN):
        fig, ax = plt.subplots(figsize=(3.35, 2.25), layout="constrained")
        for (label, condition), color in zip(FIGURE_7, (ORANGE, GRAY, TEAL)):
            draw_windows([ax], data.traces(condition), label, color)
        ax.axhline(FULL_KB, lw=.8, ls="--", color=DASHED, label="New path: %d kB" % FULL_KB)
        ax.set(xlim=(0, 18), ylim=(0, 750), yticks=range(0, 751, 150), xticks=range(0, 19, 3),
               xlabel="Seconds since route change", ylabel="Congestion window (kB)")
        fig.legend(loc="outside upper center", ncol=2, frameon=False, fontsize=7, handlelength=1.5, columnspacing=1)
        save(fig, out, "figure-7")
