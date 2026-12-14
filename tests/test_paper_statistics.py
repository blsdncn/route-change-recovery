"""The rules for medians, pairing and rounding."""

import unittest

from analysis.comparisons import statistics as st
from analysis.comparisons.windows import Trace


def times(study, values, first_round=1):
    return st.Times(study, "a condition", dict(enumerate(values, first_round)))


class Pairing(unittest.TestCase):
    def test_refuses_two_studies(self):
        with self.assertRaisesRegex(st.ComparisonError, "one study"):
            st.paired(times("migration", [1, 2, 3]), times("equal-delay", [1, 2, 3]))
        with self.assertRaisesRegex(st.ComparisonError, "one study"):
            st.slower(times("migration", [1, 2, 3]), times("equal-delay", [1, 2, 3]))

    def test_refuses_a_missing_round(self):
        with self.assertRaisesRegex(st.ComparisonError, "rounds"):
            st.paired(times("migration", [1, 2, 3]), times("migration", [1, 2]))
        with self.assertRaisesRegex(st.ComparisonError, "rounds 1 to 5"):
            st.require_paper_rounds(times("migration", [1, 2, 3, 4]))

    def test_paired_median_is_not_the_gap_between_medians(self):
        a, b = times("s", [10, 20, 30, 40, 50]), times("s", [9, 1, 29, 2, 49])
        self.assertEqual(st.median(st.paired(a, b)), 1)
        self.assertEqual(st.median(a) - st.median(b), 21)


class Rounding(unittest.TestCase):
    def test_reads_exact_nanoseconds(self):
        self.assertEqual(st.nanoseconds("19.384421830"), 19384421830)
        with self.assertRaises(st.ComparisonError):
            st.nanoseconds("19.3844218301")

    def test_rounds_once_with_ties_away_from_zero(self):
        self.assertEqual(st.seconds(19_255_000_000), "19.26")
        self.assertEqual(st.seconds(19_254_999_999), "19.25")
        self.assertEqual(st.seconds(-1_005_000_000), "-1.01")
        self.assertEqual(st.median(times("s", [1, 2])), st.Decimal("1.5"))


class Windows(unittest.TestCase):
    def test_crossing_is_known_to_ten_milliseconds(self):
        trace = Trace.__new__(Trace)
        trace.samples = [(st.Decimal("-5"), 400_000), (st.Decimal("3.5"), 10), (st.Decimal("1208.350"), 375_000)]
        self.assertEqual(trace.reaches(375_000), (1200, st.Decimal("1208.350")))
        self.assertIsNone(trace.reaches(400_000))


if __name__ == "__main__":
    unittest.main()
