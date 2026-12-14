"""Table 5. Extra download time when the address changed between two 150 ms paths."""

from analysis.comparisons.sources import TABLE_5

from .output import write

NOTES = """\
Each cell is the median of five differences from rerouting alone, taken within each round of one
study. quic-go Keep uses the default server's route-only runs, because Keep acts only when the
address changes. We did not test Keep with a new IP and port."""


def build(data, out):
    return write(TABLE_5, "table-5", data, out, NOTES)
