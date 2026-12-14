"""Judging, retrying, storing and reporting downloads. A fake launcher writes the recordings."""

import contextlib
import io
import json
from pathlib import Path
import shlex
import shutil
import struct
import tarfile
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

from analysis.analyze import analyze, read_run
from experiments.runner import __main__ as command, execution, measure, planning, storage, validation
from experiments.testbed import host
from tests.test_testbed_fabric_check import (
    CLIENT, EPOCH, FLOWS, NEW_PORT, NS, OUTSIDE, PORT, SERVER, down, udp, up, write_tap)

MS = 10**6
DEFAULT, PAPER = validation.load_policy("default"), validation.load_policy("paper")
FIXTURE = Path(__file__).parent / "fixtures" / "paper-demo-run"
ROOMY = lambda folder: types.SimpleNamespace(free=10**12)  # noqa: E731  hides the disk reserve of this machine


def write(path, value):
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(value) + "\n")


def frames(request, post_ms=12, peer=None):
    """A packet each way just before and after the switch. The spine taps see them after netem."""
    event = request["switch_offset_ns"]
    change = request["transition"]["binding"]
    tcp = request["stack"] == "tcp"
    ip = OUTSIDE if change == "ip-port" else CLIENT
    port = (42345 if tcp else NEW_PORT) if change != "none" else PORT
    before = event - 2 * MS
    packets = {"h1": [(before, up(1))], "h8": [(before, down(2))],
               "l1-eth3": [(before, up(1))], "l4-eth4": [(before, down(2))]}
    a = int(request["paths"]["a"]["hop_delay_ms"] * MS)
    packets["l1-eth1"] = [(before + a, up(1))]
    packets["l4-eth1"] = [(before + a, down(2))]
    packets["h8"].insert(0, (event - 500 * MS, up(0)))
    packets["h8"].append((before + 2 * a, up(1)))
    if post_ms is not None:
        after = event + post_ms * MS
        b = int((request["paths"]["b"] or request["paths"]["a"])["hop_delay_ms"] * MS)
        local = port if tcp else PORT
        packets["h1"].append((after, up(3, CLIENT, local)))
        packets["h8"].extend([(after + 2 * b, up(3, *(peer or (ip, port)))),
                              (after + 2 * b + MS, udp(SERVER, ip, 443, port, 4))])
        if post_ms < 1900:
            if not tcp:
                packets["l1-eth3"].append((after, up(3)))
                packets["l1-eth2"] = [(after + b, up(3, ip, port))]
            packets["l4-eth4"].append((after, down(5)))
            packets["l4-eth2"] = [(after + b, down(5))]
    if tcp:
        def segment(frame):
            header = struct.pack("!IIHHHH", frame[-1], 0, 0x5010, 65535, 0, 0)
            return frame[:16] + struct.pack("!H", 40) + frame[18:23] + b"\x06" + frame[24:38] + header
        packets = {tap: [(at, segment(frame)) for at, frame in rows] for tap, rows in packets.items()}
    return packets


def record(folder, stall_ms=1.0, top_stalls=(), bad_clock=None, drops=None, code=0, failure=None, bytes_=None,
           empty=(), post_ms=12, peer=None, step_back_ns=0):
    """Write what the testbed leaves behind for the request in this folder."""
    request = json.loads((folder / "pilot_request.json").read_text())
    work, switch = request["workload_plan"], request["switch_offset_ns"]
    packets = frames(request, post_ms, peer)
    if step_back_ns:
        at, frame = packets["h8"][-1]
        packets["h8"].append((at - step_back_ns, frame))
    static = request["update_mode"] == "static_b"
    inst = folder / "instruments"
    write(inst / "stall_detector.json", dict(max_oversleep_ms=stall_ms, top_stalls=list(top_stalls)))
    write(inst / "packet_checks.json", dict(captures={
        tap: dict(write_tap(inst, tap, settings, () if tap in empty else packets.get(tap, ()),
                            drops=int(tap == drops),
                            bracket=4_400_000 if tap == bad_clock else 200_000, origin=work["monotonic_origin_ns"],
                            event=switch, horizon=work["observation_end_offset_ns"]),
                  **({"error": "capture clock bracket wider than 2 ms"} if tap == bad_clock else {}))
        for tap, settings in request["migration_taps"].items()}))
    side = dict(start_offset_ns=switch, end_offset_ns=switch + 5 * MS)
    write(inst / "of_install.json", dict(out_port=None) if static else dict(
        out_port=2, data=side, ack=side, datapath_purge=dict(start_offset_ns=switch + 6 * MS,
                                                            end_offset_ns=switch + 8 * MS)))
    write(folder / "forwarding/flows.json", FLOWS)
    epoch = (EPOCH + work["monotonic_origin_ns"] + switch) / NS
    counts = [(100, 0), (200, 0), (300, 0)] if static else [(100, 0), (150, 50), (150, 150)]
    with (folder / "tc_samples.jsonl").open("w") as stream:
        for delta, pair in zip((-1, 2, 4), counts):
            devs = {"l4-eth%d" % i: dict(status="ok", sent_bytes=n) for i, n in enumerate(pair, 1)}
            print(json.dumps(dict(tc_samples_format_version=2, t_epoch=epoch + delta, devs=devs)), file=stream)
    change = request["transition"]["binding"]
    control = dict(failure=failure and dict(failure_class=failure[0], reason=failure[1]), path_verified=True,
                   readiness_offset_ns=NS, setup=dict(server_ready_offset_ns=-17 * NS))
    if change != "none":
        control["binding_tuple"] = dict(client_port=PORT, external_port=NEW_PORT,
                                        external_ip=OUTSIDE if change == "ip-port" else CLIENT)
    if request["stack"] == "tcp":
        write(folder / "events/s0.jsonl", tcp_result(request))
        control["tcp_sender_cc"] = "cubic"
    else:
        wanted = work["objects"]["bulk"]
        start = work["monotonic_origin_ns"] / NS
        end = work["observation_end_offset_ns"] / NS if code == 124 else 19
        write(inst / "interop-window-s0.json", dict(rc=code, start_uptime_s=start + 0.5, end_uptime_s=start + end,
              body_bytes=wanted["bytes"] if bytes_ is None else bytes_, body_sha256=wanted["sha256"]))
        control.update(interface_rx_complete=True, interop_logs={"server": "archived", "s0": "archived"})
        for role in control["interop_logs"]:
            with tarfile.open(inst / f"interop-{role}-logs.tgz", "w:gz") as archive:
                archive.addfile(tarfile.TarInfo(f"interop-{role}/endpoint.log"))
    write(folder / "control.json", control)


class RecordingTests(unittest.TestCase):
    def attempt(self, sender="quic-go", route="20-150", change="port", **options):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.inst = self.folder / "instruments"
        study = "equal-delay" if route == "150-150" else "migration"
        plan = planning.build_plan(study, sender=sender, rounds=1)
        download = next(d for d in plan.downloads if (d.route, d.change) == (route, change))
        request = planning.build_request(plan, download, attempt_id="a")
        request["workload_plan"]["monotonic_origin_ns"] = 100 * NS
        write(self.folder / "pilot_request.json", request)
        record(self.folder, **options)

    def verdict(self, failure=None):
        findings = validation.inspect(self.folder)
        for policy in (DEFAULT, PAPER):
            result = validation.judge(findings, policy)
            self.assertEqual((result.accepted, result.failure), (failure is None, failure), result.problems)

    def test_switch_and_static_must_name_the_planned_output(self):
        for route, wrong in (("150", 2), ("20-20", 1), ("150-150", None)):
            self.attempt("tcp", route, "none")
            self.verdict()
            path = self.inst / "of_install.json"
            write(path, dict(storage.read_json(path), out_port=wrong))
            self.verdict("ovs_flow_install")

    def test_version_alone_is_not_a_queue_record(self):
        self.attempt()
        write(self.folder / "tc_samples.jsonl", dict(tc_samples_format_version=2))
        self.verdict("capture_loss")

    def test_uplink_counters_contradict_the_route(self):
        for route, wrong in (("20", "l4-eth2"), ("20-150", "l4-eth1")):
            self.attempt("neqo", route, "none")
            self.verdict()
            path = self.folder / "tc_samples.jsonl"
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            rows[-1]["devs"][wrong]["sent_bytes"] += 100
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            self.verdict("ovs_flow_install")

    def test_wrong_server_peer_even_with_a_correct_control_record(self):
        for change, peer in (("port", (CLIENT, 30000)), ("ip-port", (CLIENT, NEW_PORT)),
                             ("none", (CLIENT, NEW_PORT))):
            self.attempt("quic-go-reset", "150-150", change, peer=peer)
            self.verdict("ovs_flow_install")
        self.attempt(change="ip-port")
        path = self.folder / "control.json"
        control = storage.read_json(path)
        control["binding_tuple"]["external_ip"] = CLIENT
        write(path, control)
        self.verdict("ovs_flow_install")

    def test_tcp_retry_keeps_its_fresh_port_and_changes_the_ip_only_when_planned(self):
        for change, ip in (("ip-port", OUTSIDE), ("port", CLIENT)):
            self.attempt("tcp", "20-36", change)
            self.verdict()
            self.attempt("tcp", "20-36", change, peer=(ip, NEW_PORT))
            self.verdict("ovs_flow_install")

    def test_late_reveal_and_unavailable_skew(self):
        for sender in ("ngtcp2", "quic-go"):
            self.attempt(sender, "20-20", "port", post_ms=6000)
            self.verdict()
            self.attempt(sender, "20-20", "port", post_ms=6000, peer=(CLIENT, PORT))
            self.verdict("ovs_flow_install")
        self.attempt("picoquic-c4", "150-20", "ip-port", code=124, post_ms=None)
        self.verdict()

    def test_server_capture_must_show_traffic_even_when_the_counters_agree(self):
        self.attempt(empty=["h8"])
        self.verdict("capture_loss")

    def test_server_capture_out_of_order(self):
        clock = "capture_clock"
        for step, default, paper, warned in ((MS, None, None, []), (MS + 1000, None, clock, [clock]),
                                             (10 * MS, None, clock, [clock]), (10 * MS + 1000, clock, clock, [])):
            self.attempt(step_back_ns=step)
            findings = validation.inspect(self.folder)
            verdict = validation.judge(findings, DEFAULT)
            self.assertEqual((verdict.failure, [kind for kind, _ in verdict.warnings]), (default, warned))
            self.assertEqual(validation.judge(findings, PAPER).failure, paper)

    def test_tcp_needs_no_interop_archive(self):
        self.attempt(sender="tcp")
        self.verdict()

    def test_quic_needs_both_readable_archives(self):
        self.attempt()
        self.verdict()
        server = self.inst / "interop-server-logs.tgz"
        server.write_bytes(server.read_bytes()[:-1])
        self.verdict("capture_loss")
        self.attempt()
        (self.inst / "interop-s0-logs.tgz").unlink()
        self.verdict("capture_loss")
        self.attempt()
        path = self.folder / "control.json"
        control = storage.read_json(path)
        control["interop_logs"]["s0"] = "missing: no role log directory"
        write(path, control)
        self.verdict("capture_loss")

    def test_completed_quic_needs_a_usable_finish_time(self):
        self.attempt()
        path = self.inst / "interop-window-s0.json"
        report = storage.read_json(path)
        del report["end_uptime_s"]
        write(path, report)
        self.verdict("capture_loss")
        write(path, dict(report, end_uptime_s=99))
        self.verdict("capture_loss")


class RunTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.stop = types.SimpleNamespace(signum=None)
        self.said = []

    def run_plan(self, script=(), policy=DEFAULT, study="demo", usage=ROOMY):
        """Run a plan. `script` gives, per attempt, what record() writes or the (failure, reason) of the launcher."""
        self.folder, self.plan = storage.new_run_folder(self.tmp, study), planning.build_plan(study, rounds=1)
        self.attempts, steps = 0, iter(script)

        def launch(attempt_dir, attempt_id):
            self.attempts += 1
            step = next(steps, {})
            if isinstance(step, tuple):
                return step
            record(attempt_dir, **step)
            return None

        return execution.execute(self.folder, self.plan, policy, {}, launch, self.stop, self.said.append, usage)

    def summary(self, number):
        return json.loads((self.folder / "raw" / self.plan.downloads[0].run_id / f"attempt-{number}" /
                           "summary.json").read_text())

    def test_a_clean_run(self):
        results, stopped = self.run_plan()
        self.assertEqual([(r.accepted, r.finished, r.attempts, r.warnings) for r in results],
                         [(True, True, 1, ())] * len(self.plan.downloads))
        self.assertIsNone(stopped)
        self.assertEqual((self.summary(1)["state"], self.summary(1)["paper_policy_excludes"]), ("completed_valid", False))

    def test_a_stall_warns_by_default_and_retries_under_the_paper_policy(self):
        results, _ = self.run_plan([dict(stall_ms=7.1)])
        self.assertEqual((results[0].accepted, results[0].attempts, results[0].paper_excludes), (True, 1, True))
        self.assertEqual(results[0].warnings[0][0], "timing_stall")

    def test_the_paper_policy_allows_five_stall_retries(self):
        results, stopped = self.run_plan([dict(stall_ms=7.1)] * 6, PAPER)
        self.assertEqual((results[0].accepted, results[0].failures), (False, ["timing_stall"] * 6))
        self.assertTrue(results[1].accepted)
        self.assertIsNone(stopped)

    def test_a_stall_never_hides_a_bad_capture_clock(self):
        both = dict(stall_ms=7.1, bad_clock="h1")
        results, _ = self.run_plan([both])
        self.assertEqual((results[0].failures, results[0].accepted, results[0].attempts), (["capture_clock"], True, 2))
        self.assertEqual([w["kind"] for w in self.summary(1)["warnings"]], ["timing_stall"])
        shutil.rmtree(self.folder)
        self.run_plan([both], PAPER)
        self.assertEqual([p["failure"] for p in self.summary(1)["problems"]], ["capture_clock", "timing_stall"])

    def test_a_bad_clock_is_also_found_after_another_failure(self):
        self.run_plan([dict(failure=("endpoint_failure", "client failed"), bad_clock="h1", stall_ms=9.0)], PAPER)
        self.assertEqual([p["failure"] for p in self.summary(1)["problems"]],
                         ["endpoint_failure", "capture_clock", "timing_stall"])

    def test_other_failures_get_two_retries(self):
        results, _ = self.run_plan([dict(drops="h1"), dict(code=1), dict(bytes_=5)])
        self.assertEqual(results[0].failures, ["capture_loss", "endpoint_failure", "wrong_file"])
        self.assertFalse(results[0].accepted)
        self.assertEqual(self.attempts, 3 + len(self.plan.downloads) - 1)

    def test_out_of_time_is_kept(self):
        results, _ = self.run_plan([dict(code=124, bytes_=5)])
        self.assertEqual((results[0].accepted, results[0].finished), (True, False))
        self.assertEqual(self.summary(1)["state"], "completed_with_outcomes")

    def test_a_cleanup_failure_stops_the_run(self):
        results, stopped = self.run_plan([("unclean_teardown", "a link is left")])
        self.assertEqual((self.attempts, len(results)), (1, 1))
        self.assertIn("Cleanup failed", stopped)

    def test_stopping(self):
        self.stop.signum = 2
        self.assertEqual(self.run_plan(), ([], "You stopped it."))
        shutil.rmtree(self.folder)
        self.stop.signum = None
        results, stopped = self.run_plan(usage=lambda folder: types.SimpleNamespace(free=10**9))
        self.assertEqual((results, self.attempts), ([], 0))
        self.assertIn("Not enough disk space", stopped)

    def test_three_invalid_downloads_in_a_row_stop_the_run(self):
        results, stopped = self.run_plan([("container_start", "no image")] * 9, study="quicgo-reset")
        self.assertEqual((len(results), self.attempts), (3, 9))
        self.assertIn("3 downloads in a row", stopped)

    def test_a_stalling_machine_stops_the_paper_policy_only(self):
        self.assertFalse(PAPER.too_many_stalls(99, 99))
        self.assertFalse(PAPER.too_many_stalls(25, 100))
        self.assertTrue(PAPER.too_many_stalls(26, 100))
        self.assertFalse(DEFAULT.too_many_stalls(100, 100))

    def test_the_run_folder_is_what_the_analysis_reads(self):
        results, stopped = self.run_plan([dict(stall_ms=7.1), ("container_start", "Docker said no"), {},
                                          dict(code=124, bytes_=5)])
        with patch.object(storage, "_output", return_value=None):
            storage.start_run(self.folder, self.plan, "default", {"quic-go": "sha256:1"}, dict(sender=None, rounds=1))
        text = storage.finish_run(self.folder, self.plan, "default", results, stopped)
        for line in ("It is not a study.", "- Downloads planned: 3", "- Completed and verified: 2",
                     "- Kept with a timing warning: 1", "- Did not finish within 30 s of the switch: 1",
                     "- Invalid measurements: 0", "- Not run: 0", "- Attempts rejected: 1 (container_start 1)",
                     "would have excluded 1 of the 3 kept downloads"):
            self.assertIn(line, text)
        self.assertEqual((self.folder / "report.md").read_text(), text)
        self.assertEqual({p.name for p in self.folder.iterdir()},
                         {"config.yaml", "plan.json", "environment.json", "warnings.json", "report.md", "raw"})
        shutil.copytree(FIXTURE / "measurements", self.folder / "measurements")
        _, name, warnings = read_run(self.folder)
        self.assertEqual((name, [w["run_id"] for w in warnings]), ("demo", [self.plan.downloads[0].run_id]))
        self.assertIs(warnings[0]["paper_policy_excludes"], True)
        self.assertIn("would have excluded 1 of these downloads: " + self.plan.downloads[0].run_id, analyze(self.folder))

    def test_records_are_strict_and_never_replaced(self):
        path = self.tmp / "x.json"
        storage.write_json(path, dict(a=1))
        with self.assertRaises(FileExistsError):
            storage.write_json(path, dict(a=2))
        self.assertEqual(storage.read_json(path), dict(a=1))
        for text in ('{"a": 1, "a": 2}', '{"a": NaN}', '{"a": 1'):
            path.write_text(text)
            with self.assertRaises(storage.StorageError):
                storage.read_json(path)


def tcp_result(request):
    work = request["workload_plan"]
    wanted = work["objects"]["bulk"]
    resume = request["transition"]["binding"] != "none"
    legs = [dict(local_addr="10.0.0.1:41234", bytes_delivered=10**7 if resume else wanted["bytes"])]
    if resume:
        legs.append(dict(local_addr="10.0.0.1:42345", http_status=206, range_start=10**7,
                         tls_version="TLSv1.3", session_reused=False))
    data = dict(session_id="s0", connection_id="tcp-1", http_version="h2", scheduled_start_offset_ns=500 * MS,
                eligible_start_offset_ns=600 * MS, actual_start_offset_ns=600 * MS, connection_ready_offset_ns=600 * MS,
                first_byte_offset_ns=700 * MS, last_byte_offset_ns=18999 * MS, end_offset_ns=19000 * MS,
                app_delivered_bytes=wanted["bytes"], expected_bytes=wanted["bytes"], status="ok", error=None,
                timeout_ns=work["request_timeout_ns"], request_id="r0", flow_id="f0", request_index=0,
                think_time_ns=None, http_status=206 if resume else 200)
    extra = dict(body_sha256=wanted["sha256"], no_progress_deadline_ns=request["tcp_deadline_ms"] * MS,
                 retry_count=int(resume), legs=legs)
    return dict(work["identity"], record_type="event", seq=0, kind="request", event_offset_ns=data["end_offset_ns"],
                data=data, extensions=extra)


class TcpResultTests(unittest.TestCase):
    def check(self, change="none", torn=False, omit=(), **changes):
        plan = planning.build_plan("migration", sender="tcp", rounds=1)
        request = planning.build_request(plan, next(d for d in plan.downloads if d.change == change), attempt_id="a")
        wanted = request["workload_plan"]["objects"]["bulk"]
        row = tcp_result(request)
        for key, value in changes.items():
            target = row if key in row else row["data"] if key in row["data"] else row["extensions"]
            target[key] = value
        for key in omit:
            del row[key]
        findings = validation.Findings()
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "events").mkdir()
            Path(tmp, "events/s0.jsonl").write_text(json.dumps(row) + ("" if torn else "\n"))
            validation._check_tcp_result(Path(tmp), request, wanted, findings)
        return findings.finished, [failure for failure, _ in findings.problems]

    def test_tcp_rebinding_needs_a_fresh_connection_and_a_range_resume(self):
        self.assertEqual(self.check("ip-port"), (True, []))
        self.assertEqual(self.check("port", retry_count=0)[1], ["endpoint_failure"])
        self.assertEqual(self.check("port", legs=[{}, {}])[1], ["corrupt_event_stream"])

    def test_tcp_results(self):
        self.assertEqual(self.check(), (True, []))
        self.assertEqual(self.check("port", retry_count=1), (True, []))
        self.assertEqual(self.check(retry_count=1)[1], ["endpoint_failure"])
        self.assertEqual(self.check(status="timeout"), (False, ["endpoint_failure"]))
        self.assertEqual(self.check(app_delivered_bytes=5), (False, ["wrong_file"]))
        self.assertEqual(self.check(no_progress_deadline_ns=5)[1], ["endpoint_failure"])
        for broken in (dict(torn=True), dict(seq=1), dict(omit=["kind"]), dict(end_offset_ns=None),
                       dict(omit=["record_type", "event_offset_ns"]), dict(end_offset_ns=-42)):
            self.assertEqual(self.check(**broken), (False, ["corrupt_event_stream"]))


class PolicyTests(unittest.TestCase):
    def stalled(self, top, switch_ns, longest=6.0):
        findings = validation.Findings(stall=dict(max_oversleep_ms=longest, top_stalls=top), switch_ns=switch_ns,
                                       capture_starts_ns=(1000,))
        return validation.stall_message(findings, PAPER) is not None

    def test_a_short_pause_while_a_capture_starts_is_allowed(self):
        pause = [dict(offset_ns=1000 + 100 * MS, oversleep_ms=6.0)]
        self.assertFalse(self.stalled(pause, 700 * MS))
        self.assertTrue(self.stalled(pause, 600 * MS))  # the window must end 500 ms before the switch
        self.assertTrue(self.stalled(pause, None))
        self.assertTrue(self.stalled([dict(offset_ns=1001 + 100 * MS, oversleep_ms=6.0)], 700 * MS))
        self.assertTrue(self.stalled(None, 700 * MS))
        self.assertFalse(self.stalled([], None, longest=5.0))
        for length, expected in ((20.0, False), (20.5, True)):
            self.assertEqual(self.stalled([dict(offset_ns=2000, oversleep_ms=length)], 700 * MS, length), expected)
        # Only ten stalls are recorded. When all ten are long, there may have been more.
        self.assertTrue(self.stalled([dict(offset_ns=2000 + i, oversleep_ms=6.0) for i in range(10)], 700 * MS))

    def test_retry_limits(self):
        stall, other = "timing_stall", "capture_loss"
        for failures, default, paper in (([stall], True, True), ([stall] * 5, False, True), ([stall] * 6, False, False),
                                         ([other] * 2, True, True), ([other] * 3, False, False),
                                         ([other, other, stall], False, True), (["unclean_teardown"], False, False)):
            with self.subTest(failures):
                self.assertEqual((DEFAULT.may_retry(failures), PAPER.may_retry(failures)), (default, paper))

    def test_bad_policy_files(self):
        with self.assertRaisesRegex(validation.PolicyError, "default, paper"):
            validation.load_policy("strict")
        good = (validation.POLICIES / "default.yaml").read_text()
        for text in (good.replace("warn  ", "ignore"), good + "extra: 1\n", good.replace("stall_retries: 0", "")):
            with tempfile.TemporaryDirectory() as tmp, self.assertRaises(validation.PolicyError):
                Path(tmp, "mine.yaml").write_text(text)
                validation.load_policy("mine", tmp)


class CommandTests(unittest.TestCase):
    def call(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = command.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_time_estimate_includes_analysis(self):
        self.assertEqual(command.estimate_minutes(1), 2)
        self.assertEqual(command.estimate_minutes(3), 5)
        self.assertEqual(command.estimate_minutes(12), 17)
        with patch.object(command, "become_root"):
            code, out, _ = self.call("--study", "demo", "--plan")
        self.assertEqual(code, 0)
        self.assertIn("Time: about 5 minutes, including analysis, without retries.", out)

    def test_plan_needs_neither_root_nor_docker(self):
        # `make run` passes every option, also the empty ones.
        with patch.object(command, "become_root") as root:
            code, out, _ = self.call("--study", "migration", "--sender", "", "--rounds", "", "--policy", "",
                                     "--runs", "", "--plan")
        root.assert_not_called()
        self.assertEqual(code, 0)
        self.assertIn("Study migration: 360 downloads, 5 round(s), policy default.", out)
        self.assertIn("Skipped unless you ask: ngtcp2.", out)
        self.assertIn("r1-quic-go-36-20-ip-port", out)
        self.assertNotIn("Skipped", self.call("--study", "migration", "--sender", "neqo", "--plan")[1])

    def test_mistakes_stop_before_root(self):
        with patch.object(command, "become_root") as root, tempfile.TemporaryDirectory() as tmp:
            for argv, words in ((("--study", "nothing"), "unknown study"),
                                (("--study", "demo", "--policy", "strict"), "unknown policy"),
                                (("--study", "demo", "--rounds", "9"), "--rounds must be")):
                code, _, err = self.call(*argv, "--runs", tmp)
                self.assertEqual(code, 2)
                self.assertIn(words, err)
            with patch.object(execution, "disk_problem", return_value="not enough disk space"):
                self.assertEqual(self.call("--study", "demo", "--runs", tmp)[0], 2)
            for argv in (("--study", ""), ("--study", "demo", "--rounds", "two")):
                with self.assertRaises(SystemExit):
                    self.call(*argv)
        root.assert_not_called()

    def test_a_whole_demo_run_with_a_fake_testbed(self):
        for failure, measured, expected in ((None, True, 0), (None, False, 1),
                                            (("unclean_teardown", "a link is left"), True, 1)):
            launch = Mock(side_effect=lambda folder, *a: failure or record(folder))
            with self.subTest(failure=failure, measured=measured), tempfile.TemporaryDirectory() as tmp, \
                    patch.multiple(host, HostLock=contextlib.nullcontext, prepare=Mock(), check=Mock(),
                                   image_ids=lambda: {}, launch=launch), \
                    patch.object(command.os, "geteuid", return_value=0), \
                    patch.object(command, "caller", return_value=None), \
                    patch.object(execution, "disk_problem", return_value=None), \
                    patch.object(storage, "_output", return_value=None), \
                    patch.object(measure, "measure", return_value=measured) as measurements:
                code, out, _ = self.call("--study", "demo", "--runs", tmp)
                self.assertEqual(code, expected)
                folder, = Path(tmp).iterdir()
                self.assertIn((folder / "report.md").read_text(), out)
                self.assertEqual(measurements.called, failure is None)
                self.assertEqual(launch.call_count, 1 if failure else 3)

    def test_measuring_stops_at_the_first_failure_and_says_how_to_repeat(self):
        calls, folder, err = [], Path("/runs/demo 1"), io.StringIO()

        def call(argv, **_):
            calls.append(argv[3])
            return types.SimpleNamespace(returncode=1)

        with contextlib.redirect_stderr(err):
            self.assertFalse(measure.measure(folder, Path("/runs"), call=call))
        self.assertEqual(calls, ["analysis.measurements"])
        self.assertEqual(shlex.split(err.getvalue().split("Try again with: ")[1]),
                         measure.commands(folder, Path("/runs"))[0][1])
        self.assertTrue(measure.measure(folder, Path("/runs"), call=lambda *a, **k: types.SimpleNamespace(returncode=0)))


if __name__ == "__main__":
    unittest.main()
