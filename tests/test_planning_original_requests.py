"""The planner must rebuild every request we sent for the published measurements.

tests/fixtures/original_requests.json.gz holds all 830 original requests in their original order.
These fields were changed or left out when the fixture was made, because only their names differ:

  identity, workload_plan.identity       study name, configuration hash and run name, left out
  workload_plan.draw_algorithm           a sentence describing the switch draw, left out
  reference.spec                         path of the file that held the endpoint commands, left out
  reference.*.image_id                   checked against the image digest, then left out
  endpoint_image, reference.*.image      image references, replaced by their keys in images.lock.json
  stack, path_case, transition.binding   labels, replaced by the public names
  commands                               two temporary file names and two error messages in the
                                         edited neqo and picoquic server commands

The original plans also stored the client's start and stop times as nanoseconds from the start of
the run. The test converts ours the same way. Nothing else is normalized.
"""

from decimal import Decimal
import gzip
import json
from pathlib import Path
import unittest

from experiments.runner import planning

FIXTURE = Path(__file__).parent / "fixtures/original_requests.json.gz"


def normalized(request):
    request = json.loads(json.dumps(request))
    work = request["workload_plan"]
    del request["identity"], work["identity"], work["draw_algorithm"]
    if "reference" in request:
        del request["reference"]["spec"]
        for role in ("client", "server"):
            del request["reference"][role]["image_id"]
        argv = request["commands"][1]["argv"]
        argv[4:6] = [int(Decimal(value) * 10 ** 9) - work["monotonic_origin_ns"] for value in argv[4:6]]
    work["monotonic_origin_ns"] = None
    return request


class OriginalRequestTest(unittest.TestCase):
    maxDiff = None

    def test_all_nine_studies_rebuild_the_original_requests_in_order(self):
        with gzip.open(FIXTURE, "rt") as stream:
            original = json.load(stream)
        self.assertEqual(set(original), set(planning.studies()) - {"demo"})
        matched = 0
        for study, rows in original.items():
            plan = planning.build_plan(study)
            if plan.skipped_senders:
                everyone = sorted({d.sender for d in plan.downloads} | set(plan.skipped_senders))
                plan = planning.build_plan(study, sender=",".join(everyone))
            self.assertEqual(plan.shuffled_rounds, ())
            self.assertEqual([d.run_id for d in plan.downloads], [row["run_id"] for row in rows])
            self.assertEqual([d.order for d in plan.downloads], list(range(1, len(rows) + 1)))
            for download, row in zip(plan.downloads, rows):
                with self.subTest(study=study, run=download.run_id):
                    expected = row["request"]
                    expected["workload_plan"].setdefault("monotonic_origin_ns", None)
                    self.assertEqual(normalized(planning.build_request(plan, download, origin_ns=123456789)), expected)
                    self.assertEqual(download.allowance_bytes, row["allowance_bytes"])
                    matched += 1
        self.assertEqual(matched, 830)


if __name__ == "__main__":
    unittest.main()
