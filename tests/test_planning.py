"""Choosing part of a study, and refusing one that cannot be planned."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from experiments.runner import planning


class PlanningTests(unittest.TestCase):
    def test_part_of_a_study_keeps_its_order(self):
        full = planning.build_plan("migration")
        self.assertEqual(len(full.downloads), 360)
        self.assertEqual((full.shuffled_rounds, full.skipped_senders), ((), ("ngtcp2",)))
        part = planning.build_plan("migration", sender="neqo, quic-go", rounds=2)
        self.assertEqual(part.downloads, tuple(
            d for d in full.downloads if d.round <= 2 and d.sender in ("neqo", "quic-go")))
        self.assertEqual((set(part.senders), part.skipped_senders), ({"neqo", "quic-go"}, ()))
        self.assertLess(part.disk_bytes, full.disk_bytes)

    def test_ngtcp2_runs_only_when_asked(self):
        plan = planning.build_plan("migration", sender="ngtcp2", rounds=1)
        self.assertEqual({d.sender for d in plan.downloads}, {"ngtcp2"})

    def test_every_study_has_a_plan_and_one_switch_time_per_round(self):
        for name in planning.studies():
            with self.subTest(name):
                plan = planning.build_plan(name)
                self.assertEqual(len({d.run_id for d in plan.downloads}), len(plan.downloads))
                for number in {d.round for d in plan.downloads}:
                    times = {d.switch_ns for d in plan.downloads if d.round == number}
                    self.assertEqual(len(times), 1)
                    self.assertTrue(6e9 <= times.pop() < 9e9)

    def test_a_study_without_an_order_is_shuffled_the_same_way_each_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "mine.yaml").write_text((planning.STUDIES / "migration.yaml").read_text())
            mine = planning.build_plan("mine", studies_dir=tmp)
            again = planning.build_plan("mine", studies_dir=tmp)
        published = planning.build_plan("migration")
        self.assertEqual(mine, again)
        self.assertEqual(mine.shuffled_rounds, tuple(range(1, 6)))
        self.assertEqual({d.run_id for d in mine.downloads}, {d.run_id for d in published.downloads})
        self.assertNotEqual([d.run_id for d in mine.downloads], [d.run_id for d in published.downloads])

    def test_the_tcp_client_accepts_our_plan(self):
        # The client checks its plan strictly, so ask its own loader.
        plan = planning.build_plan("migration", sender="tcp", rounds=1)
        request = planning.build_request(plan, plan.downloads[0], origin_ns=time.monotonic_ns(), attempt_id="a" * 32)
        tcp = planning.ROOT / "endpoints" / "tcp"
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "plan.json").write_text(json.dumps(request["workload_plan"]))
            result = subprocess.run(
                [sys.executable, "-B", "-c", "import sys; sys.path[:0] = sys.argv[1:3]; from plan import load_plan; "
                 "print(load_plan(sys.argv[3], 's0')[1]['session_id'])", str(tcp / "clients" / "tcp-adapter"),
                 str(tcp), tmp + "/plan.json"], capture_output=True, text=True)
        self.assertEqual(result.stdout, "s0\n", result.stderr)

    def test_errors_name_the_choices(self):
        for args, words in ((("nothing",), "migration"), (("migration", "bbr"), "quic-go"),
                            (("migration", ","), "quic-go"), (("migration", None, 6), "1 to 5"),
                            (("migration", None, 0), "1 to 5")):
            with self.subTest(args), self.assertRaisesRegex(planning.PlanError, words):
                planning.build_plan(*args)


if __name__ == "__main__":
    unittest.main()
