"""Table 4. Keeping or resetting congestion state after a new IP address and port."""

from analysis.comparisons.sources import TABLE_4

from .output import write

NOTES = """\
Each cell is the median of five rounds. Keep and Reset in one row come from the same study. The
paper's differences are medians of paired differences, so they can differ from the gap between two
cells. For NewReno the paired difference is 9.89 s, not 9.95 s."""


def build(data, out):
    return write(TABLE_4, "table-4", data, out, NOTES)
