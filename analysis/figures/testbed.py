"""Figure 1. The emulated network. It shows settings, not measurements."""

from .style import PLAIN, plt, save

NODES = {"Server": (0, 0), "Leaf 2": (1.35, 0), "Spine A": (2.8, .8), "Spine B": (2.8, -.8),
         "Leaf 1": (4.25, 0), "Client": (6.1, 0)}
OLD, NEW, SHARED = "#1d4ed8", "#c2410c", "#525c68"


def _link(ax, names, color, style="-", width=1.6):
    ax.plot(*zip(*(NODES[n] for n in names)), color=color, ls=style, lw=width, zorder=1)


def figure_1(data, out):
    with plt.rc_context(PLAIN):
        fig, ax = plt.subplots(figsize=(3.35, 1.45))
        fig.subplots_adjust(left=0, right=1, bottom=0, top=1)
        _link(ax, ("Server", "Leaf 2"), SHARED)
        _link(ax, ("Leaf 2", "Spine A", "Leaf 1"), OLD)
        _link(ax, ("Leaf 2", "Spine B", "Leaf 1"), NEW, "--")
        _link(ax, ("Leaf 1", "Client"), SHARED, width=3.2)
        for name, (x, y) in NODES.items():
            ax.text(x, y, name, ha="center", va="center", fontsize=7.5,
                    bbox=dict(boxstyle="round,pad=.3", fc="white", ec=SHARED, lw=.8))
        ax.text(2.8, 1.27, "Before: 20 ms RTT", ha="center", va="center", fontsize=7, color=OLD)
        ax.text(2.8, -1.27, "After: 150 ms RTT", ha="center", va="center", fontsize=7, color=NEW)
        ax.text(5.2, .5, "20 Mbit/s\n50 kB queue", ha="center", va="center", fontsize=7, color=SHARED)
        ax.set(xlim=(-.55, 6.6), ylim=(-1.5, 1.5))
        ax.axis("off")
        save(fig, out, "figure-1")
