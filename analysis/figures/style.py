"""Colors, markers and saving, shared by the figures."""

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

INK, MUTED, GRID = "#20242b", "#505760", "#e4e7eb"
BAND = "#dce0e4"  # Gray band between the two no-switch medians
# Color and marker for each change at the switch.
CHANGE_MARKS = {"none": ("#c2410c", "o"), "port": ("#0f766e", "s"), "ip-port": ("#6d28d9", "D")}
ORANGE, TEAL, GRAY, DASHED = "#b54812", "#08756e", "#6b7280", "#525c68"

PLAIN = {"font.family": "DejaVu Sans", "font.size": 8, "pdf.fonttype": 42,
         "axes.spines.top": False, "axes.spines.right": False}
# Figures 2 and 3 use softer axes than the rest.
SOFT = {**PLAIN, "text.color": INK, "axes.labelcolor": INK, "axes.linewidth": .6, "xtick.color": MUTED,
        "ytick.color": MUTED, "xtick.major.size": 2.5, "ytick.major.size": 2.5}


def save(fig, out, name):
    """Write PDF and PNG. The PDF carries no date, so a rebuild gives the same file."""
    out.mkdir(parents=True, exist_ok=True)
    fig.savefig(out / (name + ".pdf"), metadata={"CreationDate": None})
    fig.savefig(out / (name + ".png"), dpi=200)
    plt.close(fig)
