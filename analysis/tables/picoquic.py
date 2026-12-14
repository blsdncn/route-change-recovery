"""Table 3. Two picoquic builds under two congestion controllers."""

from analysis.comparisons.sources import TABLE_3

from .output import write

NOTES = """\
Each cell is the median of five rounds. The cells come from several studies, so do not subtract
them. The original build with C4 and a new port comes from the main study, which the paper marks
with an asterisk."""


def build(data, out):
    return write(TABLE_3, "table-3", data, out, NOTES)
